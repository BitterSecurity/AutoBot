use chrono::DateTime;
use rusqlite::{Connection, OpenFlags, OptionalExtension, TransactionBehavior, params};
use std::{collections::HashSet, fs, io, path::Path, time::Duration};

const SCHEMA_VERSION: i64 = 1;
const MAX_CANDIDATES: usize = 100;

#[derive(Debug)]
pub enum JournalError {
    Io(io::Error),
    Sqlite(rusqlite::Error),
    Invalid(&'static str),
    Changed,
    UnsupportedSchema(i64),
}

impl std::fmt::Display for JournalError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(error) => write!(f, "incident journal file: {error}"),
            Self::Sqlite(error) => write!(f, "incident journal database: {error}"),
            Self::Invalid(message) => write!(f, "invalid incident journal request: {message}"),
            Self::Changed => write!(f, "incident journal source or revision changed"),
            Self::UnsupportedSchema(version) => {
                write!(f, "unsupported incident journal schema version {version}")
            }
        }
    }
}

impl std::error::Error for JournalError {}

impl From<io::Error> for JournalError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<rusqlite::Error> for JournalError {
    fn from(error: rusqlite::Error) -> Self {
        Self::Sqlite(error)
    }
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct CandidateKey {
    pub event_seq: i64,
    pub event_id: String,
    pub source: String,
    pub rule_id: String,
    pub rule_revision: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CandidateInput {
    pub key: CandidateKey,
    pub observed_at: String,
    pub evidence_sha256: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CandidatePage {
    pub after: i64,
    pub next_cursor: i64,
    pub candidates: Vec<CandidateInput>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DecisionState {
    Candidate,
    Dismissed,
    ProvisionalIncident,
}

impl DecisionState {
    fn as_db(self) -> &'static str {
        match self {
            Self::Candidate => "candidate",
            Self::Dismissed => "dismissed",
            Self::ProvisionalIncident => "provisional_incident",
        }
    }

    fn from_db(value: &str) -> Result<Self, JournalError> {
        match value {
            "candidate" => Ok(Self::Candidate),
            "dismissed" => Ok(Self::Dismissed),
            "provisional_incident" => Ok(Self::ProvisionalIncident),
            _ => Err(JournalError::Invalid(
                "stored decision state is unsupported",
            )),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CandidateSnapshot {
    pub input: CandidateInput,
    pub state: DecisionState,
    pub decision_revision: i64,
    pub decision_actor: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DecisionRequest {
    pub key: CandidateKey,
    pub expected_evidence_sha256: String,
    pub expected_revision: i64,
    pub actor: String,
    pub state: DecisionState,
}

pub struct IncidentJournal(Connection);

pub struct IncidentJournalReader(Connection);

fn bounded_text(value: &str, max: usize) -> bool {
    !value.is_empty()
        && value.len() <= max
        && value.trim() == value
        && !value.chars().any(char::is_control)
}

fn digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn validate_key(key: &CandidateKey) -> Result<(), JournalError> {
    if key.event_seq <= 0
        || !bounded_text(&key.event_id, 256)
        || !bounded_text(&key.source, 256)
        || !bounded_text(&key.rule_id, 256)
        || !bounded_text(&key.rule_revision, 128)
    {
        return Err(JournalError::Invalid("candidate identity is out of range"));
    }
    Ok(())
}

fn validate_candidate(input: &CandidateInput) -> Result<(), JournalError> {
    validate_key(&input.key)?;
    if input.observed_at.len() > 128
        || DateTime::parse_from_rfc3339(&input.observed_at).is_err()
        || !digest(&input.evidence_sha256)
    {
        return Err(JournalError::Invalid("candidate evidence is invalid"));
    }
    Ok(())
}

fn validate_binding(binding: &str) -> Result<(), JournalError> {
    if !bounded_text(binding, 256) {
        return Err(JournalError::Invalid(
            "event store identity is out of range",
        ));
    }
    Ok(())
}

fn validate_local_path(path: &Path) -> Result<(), JournalError> {
    if !path.is_absolute() {
        return Err(JournalError::Invalid("database path must be absolute"));
    }
    #[cfg(windows)]
    {
        use std::path::{Component, Prefix};
        if !matches!(
            path.components().next(),
            Some(Component::Prefix(prefix)) if matches!(prefix.kind(), Prefix::Disk(_))
        ) {
            return Err(JournalError::Invalid(
                "database path must be a plain drive path",
            ));
        }
    }
    Ok(())
}

#[cfg(windows)]
fn validate_parent_ancestors(parent: &Path) -> Result<(), JournalError> {
    use std::os::windows::fs::MetadataExt;

    for ancestor in parent.ancestors().skip(1) {
        let metadata = fs::symlink_metadata(ancestor)?;
        if !metadata.is_dir() || metadata.file_type().is_symlink() {
            return Err(JournalError::Invalid("database parent must be a directory"));
        }
        if metadata.file_attributes() & 0x400 != 0 {
            return Err(JournalError::Invalid(
                "database parent must not be a reparse point",
            ));
        }
    }
    Ok(())
}

fn prepare_file(path: &Path) -> Result<(), JournalError> {
    validate_local_path(path)?;
    let parent = path
        .parent()
        .ok_or(JournalError::Invalid("database path has no parent"))?;
    let parent_metadata = fs::symlink_metadata(parent)?;
    if !parent_metadata.is_dir() || parent_metadata.file_type().is_symlink() {
        return Err(JournalError::Invalid("database parent must be a directory"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
        if parent_metadata.permissions().mode() & 0o077 != 0 {
            return Err(JournalError::Invalid("database parent must be private"));
        }
        match fs::symlink_metadata(path) {
            Ok(metadata) if metadata.is_file() && !metadata.file_type().is_symlink() => {
                if metadata.permissions().mode() & 0o077 != 0 || metadata.nlink() != 1 {
                    return Err(JournalError::Invalid("database file must be private"));
                }
            }
            Ok(_) => return Err(JournalError::Invalid("database must be a regular file")),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(path)?;
            }
            Err(error) => return Err(error.into()),
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if parent_metadata.file_attributes() & 0x400 != 0 {
            return Err(JournalError::Invalid(
                "database parent must not be a reparse point",
            ));
        }
        validate_parent_ancestors(parent)?;
        match fs::symlink_metadata(path) {
            Ok(metadata)
                if metadata.is_file()
                    && !metadata.file_type().is_symlink()
                    && metadata.file_attributes() & 0x400 == 0 => {}
            Ok(_) => return Err(JournalError::Invalid("database must be a regular file")),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(path)?;
            }
            Err(error) => return Err(error.into()),
        }
    }
    Ok(())
}

fn open_connection(path: &Path, flags: OpenFlags) -> Result<Connection, JournalError> {
    let connection = Connection::open_with_flags(path, flags)?;
    connection.busy_timeout(Duration::from_secs(3))?;
    Ok(connection)
}

fn version(connection: &Connection) -> Result<i64, JournalError> {
    Ok(connection.pragma_query_value(None, "user_version", |row| row.get(0))?)
}

fn bound_cursor(connection: &Connection, binding: &str) -> Result<i64, JournalError> {
    let current: Option<(String, i64)> = connection
        .query_row(
            "SELECT event_store_identity, cursor FROM journal_state WHERE id=1",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;
    match current {
        Some((current_binding, cursor)) if current_binding == binding && cursor >= 0 => Ok(cursor),
        _ => Err(JournalError::Changed),
    }
}

fn snapshot(
    connection: &Connection,
    key: &CandidateKey,
) -> Result<Option<CandidateSnapshot>, JournalError> {
    validate_key(key)?;
    let row: Option<(String, String, String, i64, Option<String>)> = connection
        .query_row(
            "SELECT observed_at,evidence_sha256,decision_state,decision_revision,decision_actor
             FROM candidates WHERE event_seq=?1 AND event_id=?2 AND source=?3
             AND rule_id=?4 AND rule_revision=?5",
            params![
                key.event_seq,
                key.event_id,
                key.source,
                key.rule_id,
                key.rule_revision
            ],
            |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                ))
            },
        )
        .optional()?;
    row.map(
        |(observed_at, evidence_sha256, state, decision_revision, decision_actor)| {
            let input = CandidateInput {
                key: key.clone(),
                observed_at,
                evidence_sha256,
            };
            validate_candidate(&input)?;
            let state = DecisionState::from_db(&state)?;
            let undecided = state == DecisionState::Candidate
                && decision_revision == 0
                && decision_actor.is_none();
            let decided = state != DecisionState::Candidate
                && decision_revision == 1
                && decision_actor
                    .as_deref()
                    .is_some_and(|actor| bounded_text(actor, 256));
            if !undecided && !decided {
                return Err(JournalError::Invalid(
                    "stored decision transition is invalid",
                ));
            }
            Ok(CandidateSnapshot {
                input,
                state,
                decision_revision,
                decision_actor,
            })
        },
    )
    .transpose()
}

impl IncidentJournal {
    pub fn open(path: impl AsRef<Path>, event_store_identity: &str) -> Result<Self, JournalError> {
        validate_binding(event_store_identity)?;
        let path = path.as_ref();
        prepare_file(path)?;
        let mut connection = open_connection(path, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
        let schema = version(&connection)?;
        if schema == 0 {
            let user_tables: i64 = connection.query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'",
                [],
                |row| row.get(0),
            )?;
            if user_tables != 0 {
                return Err(JournalError::UnsupportedSchema(0));
            }
            let transaction =
                connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
            transaction.execute_batch(
                "CREATE TABLE journal_state (
                   id INTEGER PRIMARY KEY CHECK(id=1),
                   event_store_identity TEXT NOT NULL,
                   cursor INTEGER NOT NULL CHECK(cursor>=0),
                   last_after INTEGER NOT NULL CHECK(last_after>=0),
                   last_count INTEGER NOT NULL CHECK(last_count>=0)
                 );
                 CREATE TABLE candidates (
                   event_seq INTEGER NOT NULL CHECK(event_seq>0),
                   event_id TEXT NOT NULL,
                   source TEXT NOT NULL,
                   rule_id TEXT NOT NULL,
                   rule_revision TEXT NOT NULL,
                   observed_at TEXT NOT NULL,
                   evidence_sha256 TEXT NOT NULL,
                   decision_state TEXT NOT NULL CHECK(decision_state IN ('candidate','dismissed','provisional_incident')),
                   decision_revision INTEGER NOT NULL CHECK(decision_revision>=0),
                   decision_actor TEXT,
                   PRIMARY KEY(event_seq,event_id,source,rule_id,rule_revision)
                 );",
            )?;
            transaction.execute(
                "INSERT INTO journal_state(id,event_store_identity,cursor,last_after,last_count)
                 VALUES(1,?1,0,0,0)",
                [event_store_identity],
            )?;
            transaction.execute_batch("PRAGMA user_version=1;")?;
            transaction.commit()?;
        } else if schema != SCHEMA_VERSION {
            return Err(JournalError::UnsupportedSchema(schema));
        }
        bound_cursor(&connection, event_store_identity)?;
        Ok(Self(connection))
    }

    pub fn cursor(&self, event_store_identity: &str) -> Result<i64, JournalError> {
        validate_binding(event_store_identity)?;
        bound_cursor(&self.0, event_store_identity)
    }

    pub fn candidate(
        &self,
        event_store_identity: &str,
        key: &CandidateKey,
    ) -> Result<Option<CandidateSnapshot>, JournalError> {
        validate_binding(event_store_identity)?;
        bound_cursor(&self.0, event_store_identity)?;
        snapshot(&self.0, key)
    }

    pub fn ingest_page(
        &mut self,
        event_store_identity: &str,
        page: &CandidatePage,
    ) -> Result<usize, JournalError> {
        validate_binding(event_store_identity)?;
        if page.after < 0 || page.next_cursor < page.after || page.candidates.len() > MAX_CANDIDATES
        {
            return Err(JournalError::Invalid("candidate page is out of range"));
        }
        let mut seen = HashSet::new();
        let mut previous_seq = page.after;
        for input in &page.candidates {
            validate_candidate(input)?;
            if input.key.event_seq <= page.after
                || input.key.event_seq > page.next_cursor
                || input.key.event_seq < previous_seq
                || !seen.insert(input.key.clone())
            {
                return Err(JournalError::Invalid("candidate page is inconsistent"));
            }
            previous_seq = input.key.event_seq;
        }
        let transaction = self
            .0
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let cursor = bound_cursor(&transaction, event_store_identity)?;
        if cursor != page.after && cursor != page.next_cursor {
            return Err(JournalError::Changed);
        }
        if page.after == page.next_cursor {
            transaction.commit()?;
            return Ok(0);
        }
        let replay = cursor == page.next_cursor && cursor != page.after;
        if replay {
            let (last_after, last_count): (i64, i64) = transaction.query_row(
                "SELECT last_after,last_count FROM journal_state WHERE id=1",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )?;
            if last_after != page.after || last_count != page.candidates.len() as i64 {
                return Err(JournalError::Changed);
            }
        }
        let mut inserted = 0;
        for input in &page.candidates {
            if !replay {
                inserted += transaction.execute(
                    "INSERT OR IGNORE INTO candidates
                     (event_seq,event_id,source,rule_id,rule_revision,observed_at,evidence_sha256,decision_state,decision_revision,decision_actor)
                     VALUES(?1,?2,?3,?4,?5,?6,?7,'candidate',0,NULL)",
                    params![input.key.event_seq, input.key.event_id, input.key.source,
                            input.key.rule_id, input.key.rule_revision, input.observed_at,
                            input.evidence_sha256],
                )?;
            }
            let stored = snapshot(&transaction, &input.key)?.ok_or(JournalError::Changed)?;
            if stored.input != *input {
                return Err(JournalError::Changed);
            }
        }
        if !replay {
            let changed = transaction.execute(
                "UPDATE journal_state SET cursor=?1,last_after=?2,last_count=?3
                 WHERE id=1 AND cursor=?2",
                params![page.next_cursor, page.after, page.candidates.len() as i64],
            )?;
            if changed != 1 {
                return Err(JournalError::Changed);
            }
        }
        transaction.commit()?;
        Ok(inserted)
    }

    pub fn decide(
        &mut self,
        event_store_identity: &str,
        request: &DecisionRequest,
    ) -> Result<CandidateSnapshot, JournalError> {
        validate_binding(event_store_identity)?;
        validate_key(&request.key)?;
        if !digest(&request.expected_evidence_sha256)
            || request.expected_revision != 0
            || !bounded_text(&request.actor, 256)
            || request.state == DecisionState::Candidate
        {
            return Err(JournalError::Invalid("decision transition is unsupported"));
        }
        let transaction = self
            .0
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        bound_cursor(&transaction, event_store_identity)?;
        let current = snapshot(&transaction, &request.key)?.ok_or(JournalError::Changed)?;
        if current.input.evidence_sha256 != request.expected_evidence_sha256 {
            return Err(JournalError::Changed);
        }
        if current.state != DecisionState::Candidate || current.decision_revision != 0 {
            if current.state == request.state
                && current.decision_revision == 1
                && current.decision_actor.as_deref() == Some(&request.actor)
            {
                transaction.commit()?;
                return Ok(current);
            }
            return Err(JournalError::Changed);
        }
        let changed = transaction.execute(
            "UPDATE candidates SET decision_state=?1,decision_actor=?2,decision_revision=1
             WHERE event_seq=?3 AND event_id=?4 AND source=?5 AND rule_id=?6
             AND rule_revision=?7 AND decision_state='candidate' AND decision_revision=0",
            params![
                request.state.as_db(),
                request.actor,
                request.key.event_seq,
                request.key.event_id,
                request.key.source,
                request.key.rule_id,
                request.key.rule_revision
            ],
        )?;
        if changed != 1 {
            return Err(JournalError::Changed);
        }
        let decided = snapshot(&transaction, &request.key)?.ok_or(JournalError::Changed)?;
        transaction.commit()?;
        Ok(decided)
    }
}

impl IncidentJournalReader {
    pub fn open_existing(
        path: impl AsRef<Path>,
        event_store_identity: &str,
    ) -> Result<Self, JournalError> {
        validate_binding(event_store_identity)?;
        let path = path.as_ref();
        validate_local_path(path)?;
        let metadata = fs::symlink_metadata(path)?;
        if !metadata.is_file() || metadata.file_type().is_symlink() {
            return Err(JournalError::Invalid("database must be a regular file"));
        }
        let parent = path
            .parent()
            .ok_or(JournalError::Invalid("database path has no parent"))?;
        let parent_metadata = fs::symlink_metadata(parent)?;
        if !parent_metadata.is_dir() || parent_metadata.file_type().is_symlink() {
            return Err(JournalError::Invalid("database parent must be a directory"));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::{MetadataExt, PermissionsExt};
            if metadata.permissions().mode() & 0o077 != 0
                || metadata.nlink() != 1
                || parent_metadata.permissions().mode() & 0o077 != 0
            {
                return Err(JournalError::Invalid("database must be private"));
            }
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            if metadata.file_attributes() & 0x400 != 0
                || parent_metadata.file_attributes() & 0x400 != 0
            {
                return Err(JournalError::Invalid(
                    "database must not be a reparse point",
                ));
            }
            validate_parent_ancestors(parent)?;
        }
        let connection = open_connection(path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        if version(&connection)? != SCHEMA_VERSION {
            return Err(JournalError::UnsupportedSchema(version(&connection)?));
        }
        bound_cursor(&connection, event_store_identity)?;
        Ok(Self(connection))
    }

    pub fn cursor(&self, event_store_identity: &str) -> Result<i64, JournalError> {
        validate_binding(event_store_identity)?;
        bound_cursor(&self.0, event_store_identity)
    }

    pub fn candidate(
        &self,
        event_store_identity: &str,
        key: &CandidateKey,
    ) -> Result<Option<CandidateSnapshot>, JournalError> {
        validate_binding(event_store_identity)?;
        bound_cursor(&self.0, event_store_identity)?;
        snapshot(&self.0, key)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn private_dir() -> TempDir {
        let dir = tempfile::tempdir().unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        }
        dir
    }

    fn candidate() -> CandidateInput {
        CandidateInput {
            key: CandidateKey {
                event_seq: 7,
                event_id: "event-7".into(),
                source: "app-log".into(),
                rule_id: "rule-1".into(),
                rule_revision: "sha256:rule-v1".into(),
            },
            observed_at: "2026-12-13T10:00:00Z".into(),
            evidence_sha256: "a".repeat(64),
        }
    }

    fn page(input: CandidateInput) -> CandidatePage {
        CandidatePage {
            after: 0,
            next_cursor: 7,
            candidates: vec![input],
        }
    }

    fn decision(input: &CandidateInput, actor: &str, state: DecisionState) -> DecisionRequest {
        DecisionRequest {
            key: input.key.clone(),
            expected_evidence_sha256: input.evidence_sha256.clone(),
            expected_revision: 0,
            actor: actor.into(),
            state,
        }
    }

    #[test]
    fn candidate_replay_and_decision_survive_restart_without_promotion() {
        let dir = private_dir();
        let path = dir.path().join("incidents.sqlite3");
        let input = candidate();
        let first_page = page(input.clone());
        let mut journal = IncidentJournal::open(&path, "event-store-1").unwrap();
        assert_eq!(
            journal.ingest_page("event-store-1", &first_page).unwrap(),
            1
        );
        assert_eq!(journal.cursor("event-store-1").unwrap(), 7);
        assert_eq!(
            journal
                .candidate("event-store-1", &input.key)
                .unwrap()
                .unwrap()
                .state,
            DecisionState::Candidate
        );
        drop(journal);

        let mut reopened = IncidentJournal::open(&path, "event-store-1").unwrap();
        assert_eq!(
            reopened.ingest_page("event-store-1", &first_page).unwrap(),
            0
        );
        let dismissed = reopened
            .decide(
                "event-store-1",
                &decision(&input, "operator-1", DecisionState::Dismissed),
            )
            .unwrap();
        assert_eq!(
            (dismissed.state, dismissed.decision_revision),
            (DecisionState::Dismissed, 1)
        );
        assert_eq!(dismissed.decision_actor.as_deref(), Some("operator-1"));
        assert_eq!(
            reopened.ingest_page("event-store-1", &first_page).unwrap(),
            0
        );
        assert_eq!(
            reopened
                .candidate("event-store-1", &input.key)
                .unwrap()
                .unwrap(),
            dismissed
        );
        drop(reopened);

        let reader = IncidentJournalReader::open_existing(&path, "event-store-1").unwrap();
        assert_eq!(reader.cursor("event-store-1").unwrap(), 7);
        assert_eq!(
            reader
                .candidate("event-store-1", &input.key)
                .unwrap()
                .unwrap(),
            dismissed
        );
        assert!(matches!(
            reader.candidate("event-store-2", &input.key),
            Err(JournalError::Changed)
        ));
    }

    #[test]
    fn explicit_open_is_provisional_and_stale_decisions_fail() {
        let dir = private_dir();
        let path = dir.path().join("incidents.sqlite3");
        let input = candidate();
        let mut writer_a = IncidentJournal::open(&path, "event-store-1").unwrap();
        let mut writer_b = IncidentJournal::open(&path, "event-store-1").unwrap();
        writer_a
            .ingest_page("event-store-1", &page(input.clone()))
            .unwrap();
        let open = decision(&input, "operator-1", DecisionState::ProvisionalIncident);
        let first = writer_a.decide("event-store-1", &open).unwrap();
        assert_eq!(first.state, DecisionState::ProvisionalIncident);
        assert_eq!(writer_b.decide("event-store-1", &open).unwrap(), first);
        let stale = decision(&input, "operator-2", DecisionState::Dismissed);
        assert!(matches!(
            writer_b.decide("event-store-1", &stale),
            Err(JournalError::Changed)
        ));
        assert_eq!(
            writer_b
                .candidate("event-store-1", &input.key)
                .unwrap()
                .unwrap(),
            first
        );
    }

    #[test]
    fn changed_store_and_conflicting_replay_keep_cursor_and_evidence() {
        let dir = private_dir();
        let path = dir.path().join("incidents.sqlite3");
        let input = candidate();
        let mut journal = IncidentJournal::open(&path, "event-store-1").unwrap();
        journal
            .ingest_page("event-store-1", &page(input.clone()))
            .unwrap();
        let omitted_replay = CandidatePage {
            after: 0,
            next_cursor: 7,
            candidates: vec![],
        };
        assert!(matches!(
            journal.ingest_page("event-store-1", &omitted_replay),
            Err(JournalError::Changed)
        ));
        let mut changed = input.clone();
        changed.evidence_sha256 = "b".repeat(64);
        assert!(matches!(
            journal.ingest_page("event-store-1", &page(changed)),
            Err(JournalError::Changed)
        ));
        assert_eq!(journal.cursor("event-store-1").unwrap(), 7);
        assert_eq!(
            journal
                .candidate("event-store-1", &input.key)
                .unwrap()
                .unwrap()
                .input,
            input
        );
        drop(journal);
        assert!(matches!(
            IncidentJournal::open(&path, "event-store-2"),
            Err(JournalError::Changed)
        ));
        assert!(matches!(
            IncidentJournalReader::open_existing(&path, "event-store-2"),
            Err(JournalError::Changed)
        ));
    }

    #[test]
    fn missing_binding_is_not_silently_recreated() {
        let dir = private_dir();
        let path = dir.path().join("incidents.sqlite3");
        drop(IncidentJournal::open(&path, "event-store-1").unwrap());
        let connection = Connection::open(&path).unwrap();
        connection.execute("DELETE FROM journal_state", []).unwrap();
        drop(connection);
        assert!(matches!(
            IncidentJournal::open(&path, "event-store-2"),
            Err(JournalError::Changed)
        ));
    }

    #[test]
    fn empty_page_advances_only_its_bound_cursor_and_invalid_pages_do_not_write() {
        let dir = private_dir();
        let path = dir.path().join("incidents.sqlite3");
        let mut journal = IncidentJournal::open(&path, "event-store-1").unwrap();
        let empty = CandidatePage {
            after: 0,
            next_cursor: 5,
            candidates: vec![],
        };
        assert_eq!(journal.ingest_page("event-store-1", &empty).unwrap(), 0);
        assert_eq!(journal.ingest_page("event-store-1", &empty).unwrap(), 0);
        let mut wrong = candidate();
        wrong.key.event_seq = 4;
        let invalid = CandidatePage {
            after: 5,
            next_cursor: 7,
            candidates: vec![wrong],
        };
        assert!(matches!(
            journal.ingest_page("event-store-1", &invalid),
            Err(JournalError::Invalid(_))
        ));
        assert_eq!(journal.cursor("event-store-1").unwrap(), 5);
        assert!(
            journal
                .candidate("event-store-1", &candidate().key)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn no_progress_poll_preserves_the_previous_page_replay() {
        let dir = private_dir();
        let path = dir.path().join("incidents.sqlite3");
        let first_page = page(candidate());
        let no_progress = CandidatePage {
            after: 7,
            next_cursor: 7,
            candidates: vec![],
        };
        let mut journal = IncidentJournal::open(&path, "event-store-1").unwrap();
        assert_eq!(
            journal.ingest_page("event-store-1", &first_page).unwrap(),
            1
        );
        assert_eq!(
            journal.ingest_page("event-store-1", &no_progress).unwrap(),
            0
        );
        assert_eq!(
            journal.ingest_page("event-store-1", &first_page).unwrap(),
            0
        );
        drop(journal);

        let mut reopened = IncidentJournal::open(&path, "event-store-1").unwrap();
        assert_eq!(
            reopened.ingest_page("event-store-1", &no_progress).unwrap(),
            0
        );
        assert_eq!(
            reopened.ingest_page("event-store-1", &first_page).unwrap(),
            0
        );
        assert_eq!(reopened.cursor("event-store-1").unwrap(), 7);
    }

    #[test]
    fn decision_requires_known_evidence_actor_and_one_way_state() {
        let dir = private_dir();
        let path = dir.path().join("incidents.sqlite3");
        let input = candidate();
        let mut journal = IncidentJournal::open(&path, "event-store-1").unwrap();
        journal
            .ingest_page("event-store-1", &page(input.clone()))
            .unwrap();
        let mut wrong_digest = decision(&input, "operator-1", DecisionState::Dismissed);
        wrong_digest.expected_evidence_sha256 = "b".repeat(64);
        assert!(matches!(
            journal.decide("event-store-1", &wrong_digest),
            Err(JournalError::Changed)
        ));
        let mut no_actor = decision(&input, "", DecisionState::Dismissed);
        assert!(matches!(
            journal.decide("event-store-1", &no_actor),
            Err(JournalError::Invalid(_))
        ));
        no_actor.actor = "operator-1".into();
        no_actor.state = DecisionState::Candidate;
        assert!(matches!(
            journal.decide("event-store-1", &no_actor),
            Err(JournalError::Invalid(_))
        ));
        assert_eq!(
            journal
                .candidate("event-store-1", &input.key)
                .unwrap()
                .unwrap()
                .state,
            DecisionState::Candidate
        );
    }

    #[cfg(windows)]
    #[test]
    fn journal_rejects_network_and_device_paths_before_open() {
        for raw in [
            r"\\server\share\incidents.sqlite3",
            r"\\?\C:\private\incidents.sqlite3",
            r"\\.\C:\private\incidents.sqlite3",
        ] {
            let path = Path::new(raw);
            assert!(matches!(
                validate_local_path(path),
                Err(JournalError::Invalid(_))
            ));
            assert!(matches!(
                IncidentJournal::open(path, "event-store-1"),
                Err(JournalError::Invalid(_))
            ));
            assert!(matches!(
                IncidentJournalReader::open_existing(path, "event-store-1"),
                Err(JournalError::Invalid(_))
            ));
        }
    }

    #[cfg(windows)]
    #[test]
    fn journal_rejects_a_reparse_ancestor_before_read_or_create() {
        let dir = private_dir();
        let real = dir.path().join("real");
        let nested = real.join("nested");
        fs::create_dir_all(&nested).unwrap();
        let existing = nested.join("existing.sqlite3");
        drop(IncidentJournal::open(&existing, "event-store-1").unwrap());

        let junction = dir.path().join("junction");
        let output = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(&junction)
            .arg(&real)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "junction fixture could not be created"
        );

        let via_junction = junction.join("nested");
        let existing_alias = via_junction.join("existing.sqlite3");
        assert!(matches!(
            IncidentJournalReader::open_existing(&existing_alias, "event-store-1"),
            Err(JournalError::Invalid(_))
        ));

        let new_alias = via_junction.join("new.sqlite3");
        assert!(matches!(
            IncidentJournal::open(&new_alias, "event-store-1"),
            Err(JournalError::Invalid(_))
        ));
        assert!(!nested.join("new.sqlite3").exists());
    }
}
