use autobot_local_log_reader::Cursor;
use rusqlite::{Connection, OpenFlags, OptionalExtension, TransactionBehavior, params};
use std::{fs, io, path::Path};

const SCHEMA_VERSION: i64 = 1;

#[derive(Debug)]
pub enum CheckpointError {
    Io(io::Error),
    Sqlite(rusqlite::Error),
    Invalid(&'static str),
    UnsupportedSchema(i64),
    Changed,
}

impl std::fmt::Display for CheckpointError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(error) => write!(f, "checkpoint file: {error}"),
            Self::Sqlite(error) => write!(f, "checkpoint database: {error}"),
            Self::Invalid(message) => write!(f, "invalid checkpoint: {message}"),
            Self::UnsupportedSchema(version) => {
                write!(f, "unsupported checkpoint schema version {version}")
            }
            Self::Changed => write!(f, "source checkpoint changed during import"),
        }
    }
}

impl std::error::Error for CheckpointError {}

impl From<io::Error> for CheckpointError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<rusqlite::Error> for CheckpointError {
    fn from(error: rusqlite::Error) -> Self {
        Self::Sqlite(error)
    }
}

pub struct CheckpointStore(Connection);

pub fn valid_source_id(source_id: &str) -> bool {
    !source_id.trim().is_empty()
        && source_id.len() <= 256
        && !source_id.chars().any(char::is_control)
}

fn validate_identity(source_id: &str, canonical_path: &str) -> Result<(), CheckpointError> {
    if !valid_source_id(source_id)
        || canonical_path.is_empty()
        || canonical_path.len() > 4096
        || canonical_path.chars().any(char::is_control)
    {
        return Err(CheckpointError::Invalid("source identity is out of range"));
    }
    Ok(())
}

fn prepare_file(path: &Path) -> Result<(), CheckpointError> {
    if !path.is_absolute() {
        return Err(CheckpointError::Invalid("database path must be absolute"));
    }
    #[cfg(unix)]
    let parent = path
        .parent()
        .ok_or(CheckpointError::Invalid("database has no parent"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let metadata = fs::symlink_metadata(parent)?;
        if !metadata.is_dir()
            || metadata.file_type().is_symlink()
            || metadata.permissions().mode() & 0o077 != 0
        {
            return Err(CheckpointError::Invalid(
                "database parent must be a private directory",
            ));
        }
        match fs::symlink_metadata(path) {
            Ok(metadata) => {
                if !metadata.is_file()
                    || metadata.file_type().is_symlink()
                    || metadata.permissions().mode() & 0o077 != 0
                {
                    return Err(CheckpointError::Invalid(
                        "database must be a private regular file",
                    ));
                }
                Ok(())
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(path)?;
                Ok(())
            }
            Err(error) => Err(error.into()),
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        match fs::symlink_metadata(path) {
            Ok(metadata) => {
                if !metadata.is_file()
                    || metadata.file_type().is_symlink()
                    || metadata.file_attributes() & 0x400 != 0
                {
                    return Err(CheckpointError::Invalid("database must be a regular file"));
                }
                Ok(())
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(path)?;
                Ok(())
            }
            Err(error) => Err(error.into()),
        }
    }
}

impl CheckpointStore {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, CheckpointError> {
        let path = path.as_ref();
        prepare_file(path)?;
        let connection = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
        connection.busy_timeout(std::time::Duration::from_secs(3))?;
        let version: i64 = connection.pragma_query_value(None, "user_version", |row| row.get(0))?;
        if version == 0 {
            let user_tables: i64 = connection.query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'",
                [],
                |row| row.get(0),
            )?;
            if user_tables != 0 {
                return Err(CheckpointError::UnsupportedSchema(version));
            }
            connection.execute_batch(
                "BEGIN;
                 CREATE TABLE source_checkpoints (
                   source_id TEXT PRIMARY KEY,
                   canonical_path TEXT NOT NULL,
                   file_instance_id TEXT NOT NULL,
                   next_offset INTEGER NOT NULL CHECK(next_offset >= 0)
                 );
                 CREATE TABLE event_store_binding (
                   id INTEGER PRIMARY KEY CHECK(id = 1),
                   file_instance_id TEXT NOT NULL
                 );
                 PRAGMA user_version = 1;
                 COMMIT;",
            )?;
        } else if version != SCHEMA_VERSION {
            return Err(CheckpointError::UnsupportedSchema(version));
        }
        connection.prepare("SELECT source_id,canonical_path,file_instance_id,next_offset FROM source_checkpoints LIMIT 0")?;
        connection
            .prepare("SELECT file_instance_id FROM event_store_binding WHERE id=1 LIMIT 0")?;
        Ok(Self(connection))
    }

    pub fn has_event_store_binding(&self) -> Result<bool, CheckpointError> {
        Ok(self
            .0
            .query_row("SELECT 1 FROM event_store_binding WHERE id=1", [], |_| {
                Ok(())
            })
            .optional()?
            .is_some())
    }

    pub fn verify_event_store(&self, file_instance_id: &str) -> Result<(), CheckpointError> {
        if file_instance_id.is_empty() || file_instance_id.len() > 256 {
            return Err(CheckpointError::Invalid("event store identity is invalid"));
        }
        let current: Option<String> = self
            .0
            .query_row(
                "SELECT file_instance_id FROM event_store_binding WHERE id=1",
                [],
                |row| row.get(0),
            )
            .optional()?;
        if current.is_some_and(|existing| existing != file_instance_id) {
            return Err(CheckpointError::Invalid("event database was replaced"));
        }
        Ok(())
    }

    pub fn bind_event_store(&mut self, file_instance_id: &str) -> Result<(), CheckpointError> {
        if file_instance_id.is_empty() || file_instance_id.len() > 256 {
            return Err(CheckpointError::Invalid("event store identity is invalid"));
        }
        let transaction = self
            .0
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let current: Option<String> = transaction
            .query_row(
                "SELECT file_instance_id FROM event_store_binding WHERE id=1",
                [],
                |row| row.get(0),
            )
            .optional()?;
        match current {
            Some(existing) if existing == file_instance_id => {}
            Some(_) => return Err(CheckpointError::Invalid("event database was replaced")),
            None => {
                transaction.execute(
                    "INSERT INTO event_store_binding(id,file_instance_id) VALUES(1,?1)",
                    [file_instance_id],
                )?;
            }
        }
        transaction.commit()?;
        Ok(())
    }

    pub fn load(
        &self,
        source_id: &str,
        canonical_path: &str,
    ) -> Result<Option<Cursor>, CheckpointError> {
        validate_identity(source_id, canonical_path)?;
        let record: Option<(String, String, i64)> = self
            .0
            .query_row(
                "SELECT canonical_path,file_instance_id,next_offset FROM source_checkpoints WHERE source_id=?1",
                [source_id],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()?;
        let Some((stored_path, file_instance_id, next_offset)) = record else {
            return Ok(None);
        };
        if stored_path != canonical_path || file_instance_id.is_empty() || next_offset < 0 {
            return Err(CheckpointError::Invalid(
                "source identity or stored cursor changed",
            ));
        }
        Ok(Some(Cursor {
            file_instance_id,
            next_offset: next_offset as u64,
        }))
    }

    pub fn save(
        &mut self,
        source_id: &str,
        canonical_path: &str,
        expected: Option<&Cursor>,
        next: &Cursor,
    ) -> Result<(), CheckpointError> {
        validate_identity(source_id, canonical_path)?;
        let next_offset = i64::try_from(next.next_offset)
            .map_err(|_| CheckpointError::Invalid("cursor offset is out of range"))?;
        if next.file_instance_id.is_empty()
            || expected.is_some_and(|old| {
                old.file_instance_id != next.file_instance_id || old.next_offset > next.next_offset
            })
        {
            return Err(CheckpointError::Invalid("cursor continuity failed"));
        }
        let transaction = self
            .0
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let current: Option<(String, String, i64)> = transaction
            .query_row(
                "SELECT canonical_path,file_instance_id,next_offset FROM source_checkpoints WHERE source_id=?1",
                [source_id],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()?;
        let matches_expected = match (current.as_ref(), expected) {
            (None, None) => true,
            (Some((path, instance, offset)), Some(cursor)) => {
                path == canonical_path
                    && instance == &cursor.file_instance_id
                    && *offset >= 0
                    && *offset as u64 == cursor.next_offset
            }
            _ => false,
        };
        if !matches_expected {
            return Err(CheckpointError::Changed);
        }
        if current.is_none() {
            transaction.execute(
                "INSERT INTO source_checkpoints(source_id,canonical_path,file_instance_id,next_offset) VALUES(?1,?2,?3,?4)",
                params![source_id, canonical_path, next.file_instance_id, next_offset],
            )?;
        } else {
            transaction.execute(
                "UPDATE source_checkpoints SET file_instance_id=?2,next_offset=?3 WHERE source_id=?1",
                params![source_id, next.file_instance_id, next_offset],
            )?;
        }
        transaction.commit()?;
        Ok(())
    }
}
