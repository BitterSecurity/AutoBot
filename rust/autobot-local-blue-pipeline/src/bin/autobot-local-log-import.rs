use autobot_local_blue_pipeline::{
    Source,
    checkpoint::{CheckpointStore, valid_source_id},
    ingest_page,
};
use autobot_local_events::LocalEventStore;
use autobot_local_log_reader::begin;
use chrono::{DateTime, Utc};
use serde_json::{Value, json};
use std::{env, fs::File, path::PathBuf, process::ExitCode, time::SystemTime};

const MAX_LIMIT: usize = 128;

struct Options {
    log: PathBuf,
    events_db: PathBuf,
    state_db: PathBuf,
    source_id: String,
    limit: usize,
}

fn parse() -> Result<Options, String> {
    let mut args = env::args_os().skip(1);
    let (mut log, mut events_db, mut state_db, mut source_id, mut limit) =
        (None, None, None, None, None);
    while let Some(flag) = args.next() {
        let value = args.next().ok_or("missing flag value")?;
        match flag.to_str() {
            Some("--log") if log.is_none() => log = Some(PathBuf::from(value)),
            Some("--events-db") if events_db.is_none() => events_db = Some(PathBuf::from(value)),
            Some("--state-db") if state_db.is_none() => state_db = Some(PathBuf::from(value)),
            Some("--source-id") if source_id.is_none() => {
                source_id = Some(value.into_string().map_err(|_| "source ID must be UTF-8")?)
            }
            Some("--limit") if limit.is_none() => {
                limit = Some(
                    value
                        .to_str()
                        .ok_or("limit must be a number")?
                        .parse::<usize>()
                        .map_err(|_| "limit must be a number")?,
                );
            }
            _ => return Err("unknown or duplicate option".into()),
        }
    }
    let options = Options {
        log: log.ok_or("--log is required")?,
        events_db: events_db.ok_or("--events-db is required")?,
        state_db: state_db.ok_or("--state-db is required")?,
        source_id: source_id.ok_or("--source-id is required")?,
        limit: limit.unwrap_or(64),
    };
    if !options.log.is_absolute()
        || !options.events_db.is_absolute()
        || !options.state_db.is_absolute()
    {
        return Err("all paths must be absolute".into());
    }
    if !(1..=MAX_LIMIT).contains(&options.limit) {
        return Err(format!("limit must be between 1 and {MAX_LIMIT}"));
    }
    if !valid_source_id(&options.source_id) {
        return Err("source ID must be 1 to 256 non-control bytes".into());
    }
    Ok(options)
}

fn normalized_destination(path: &std::path::Path) -> Result<PathBuf, Box<dyn std::error::Error>> {
    let parent = path.parent().ok_or("database path has no parent")?;
    let name = path.file_name().ok_or("database path has no file name")?;
    Ok(parent.canonicalize()?.join(name))
}

fn run(options: Options) -> Result<Value, Box<dyn std::error::Error>> {
    if normalized_destination(&options.events_db)? == normalized_destination(&options.state_db)? {
        return Err("event and checkpoint databases must be separate".into());
    }
    let canonical = options.log.canonicalize()?;
    let display_path = canonical.to_str().ok_or("log path must be valid Unicode")?;
    if display_path.len() > 4096 || display_path.chars().any(char::is_control) {
        return Err("log path is out of range".into());
    }
    let mut file = File::open(&canonical)?;
    let mut checkpoints = CheckpointStore::open(&options.state_db)?;
    let expected = checkpoints.load(&options.source_id, display_path)?;
    if !options.events_db.exists()
        && (expected.is_some() || checkpoints.has_event_store_binding()?)
    {
        return Err("event database is missing while a checkpoint exists".into());
    }
    let mut events = LocalEventStore::open(&options.events_db)?;
    let event_db_identity = begin(&File::open(&options.events_db)?)?.file_instance_id;
    checkpoints.bind_event_store(&event_db_identity)?;
    let cursor = match &expected {
        Some(cursor) => cursor.clone(),
        None => begin(&file)?,
    };
    let result = ingest_page(
        &mut file,
        &cursor,
        Source {
            source_id: &options.source_id,
            display_path,
            read_at: DateTime::<Utc>::from(SystemTime::now()),
        },
        &mut events,
        options.limit,
    )?;
    checkpoints.save(
        &options.source_id,
        display_path,
        expected.as_ref(),
        &result.next,
    )?;
    Ok(json!({"schema_version": 1, "data": {
        "observed": result.observed,
        "accepted": result.accepted,
        "not_inserted": result.not_inserted,
        "next_offset": result.next.next_offset,
        "incomplete_tail": result.incomplete_tail,
        "has_more": result.has_more
    }}))
}

fn main() -> ExitCode {
    let options = match parse() {
        Ok(options) => options,
        Err(error) => {
            eprintln!(
                "{error}. Usage: autobot-local-log-import --log PATH --events-db PATH --state-db PATH --source-id ID [--limit N]"
            );
            return ExitCode::from(2);
        }
    };
    match run(options) {
        Ok(receipt) => {
            println!("{receipt}");
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("{error}");
            ExitCode::FAILURE
        }
    }
}
