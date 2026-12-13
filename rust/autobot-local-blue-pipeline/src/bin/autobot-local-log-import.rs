use autobot_local_blue_pipeline::{
    Source,
    checkpoint::{CheckpointStore, valid_source_id},
    ingest_page,
};
use autobot_local_events::LocalEventStore;
use autobot_local_log_reader::begin;
use chrono::{DateTime, Utc};
use serde_json::{Value, json};
use std::{
    env,
    fs::{self, File, OpenOptions},
    io::{self, BufReader, Read},
    path::PathBuf,
    process::ExitCode,
    sync::mpsc,
    thread,
    time::{Duration, SystemTime},
};

const MAX_LIMIT: usize = 128;
const MIN_INTERVAL_MS: u64 = 100;
const MAX_INTERVAL_MS: u64 = 60_000;

#[derive(Clone, Copy)]
enum Mode {
    Once,
    Follow { interval: Duration },
}

struct Options {
    log: PathBuf,
    events_db: PathBuf,
    state_db: PathBuf,
    source_id: String,
    limit: usize,
    mode: Mode,
}

fn parse() -> Result<Options, String> {
    let mut args = env::args_os().skip(1);
    let (mut log, mut events_db, mut state_db, mut source_id, mut limit) =
        (None, None, None, None, None);
    let (mut follow, mut interval_ms) = (false, None);
    while let Some(flag) = args.next() {
        if flag == "--follow" {
            if follow {
                return Err("unknown or duplicate option".into());
            }
            follow = true;
            continue;
        }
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
            Some("--interval-ms") if interval_ms.is_none() => {
                interval_ms = Some(
                    value
                        .to_str()
                        .ok_or("interval must be a number")?
                        .parse::<u64>()
                        .map_err(|_| "interval must be a number")?,
                );
            }
            _ => return Err("unknown or duplicate option".into()),
        }
    }
    let mode = match (follow, interval_ms) {
        (false, None) => Mode::Once,
        (true, Some(milliseconds))
            if (MIN_INTERVAL_MS..=MAX_INTERVAL_MS).contains(&milliseconds) =>
        {
            Mode::Follow {
                interval: Duration::from_millis(milliseconds),
            }
        }
        (true, None) => return Err("--follow requires --interval-ms".into()),
        (false, Some(_)) => return Err("--interval-ms requires --follow".into()),
        (true, Some(_)) => {
            return Err(format!(
                "interval must be between {MIN_INTERVAL_MS} and {MAX_INTERVAL_MS} milliseconds"
            ));
        }
    };
    let options = Options {
        log: log.ok_or("--log is required")?,
        events_db: events_db.ok_or("--events-db is required")?,
        state_db: state_db.ok_or("--state-db is required")?,
        source_id: source_id.ok_or("--source-id is required")?,
        limit: limit.unwrap_or(64),
        mode,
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
    let destination = parent.canonicalize()?.join(name);
    #[cfg(windows)]
    let destination = PathBuf::from(destination.to_string_lossy().to_lowercase());
    Ok(destination)
}

fn existing_identity(path: &std::path::Path) -> Result<Option<String>, Box<dyn std::error::Error>> {
    match File::open(path) {
        Ok(file) => Ok(Some(begin(&file)?.file_instance_id)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error.into()),
    }
}

fn preflight_paths(options: &Options, log: &File) -> Result<(), Box<dyn std::error::Error>> {
    let destinations = [
        normalized_destination(&options.log)?,
        normalized_destination(&options.events_db)?,
        normalized_destination(&options.state_db)?,
    ];
    let identities = [
        Some(begin(log)?.file_instance_id),
        existing_identity(&options.events_db)?,
        existing_identity(&options.state_db)?,
    ];
    for left in 0..destinations.len() {
        for right in left + 1..destinations.len() {
            if destinations[left] == destinations[right]
                || identities[left]
                    .as_ref()
                    .is_some_and(|identity| identities[right].as_ref() == Some(identity))
            {
                return Err("log, event and checkpoint files must be separate".into());
            }
        }
    }
    Ok(())
}

fn run(options: &Options) -> Result<Value, Box<dyn std::error::Error>> {
    let canonical = options.log.canonicalize()?;
    if matches!(options.mode, Mode::Follow { .. }) {
        if !fs::metadata(&canonical)?.is_file() {
            return Err("follow source must be a regular file".into());
        }
        #[cfg(windows)]
        {
            use std::path::{Component, Prefix};
            if !matches!(
                canonical.components().next(),
                Some(Component::Prefix(prefix))
                    if matches!(prefix.kind(), Prefix::Disk(_) | Prefix::VerbatimDisk(_))
            ) {
                return Err("follow source must be on a local disk path".into());
            }
        }
    }
    let display_path = canonical.to_str().ok_or("log path must be valid Unicode")?;
    if display_path.len() > 4096 || display_path.chars().any(char::is_control) {
        return Err("log path is out of range".into());
    }
    #[cfg(unix)]
    let mut file = if matches!(options.mode, Mode::Follow { .. }) {
        use std::os::unix::fs::OpenOptionsExt;
        OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(&canonical)?
    } else {
        File::open(&canonical)?
    };
    #[cfg(not(unix))]
    let mut file = File::open(&canonical)?;
    if matches!(options.mode, Mode::Follow { .. }) && !file.metadata()?.is_file() {
        return Err("follow source handle must be a regular file".into());
    }
    preflight_paths(options, &file)?;
    let mut checkpoints = CheckpointStore::open(&options.state_db)?;
    let expected = checkpoints.load(&options.source_id, display_path)?;
    if !options.events_db.exists()
        && (expected.is_some() || checkpoints.has_event_store_binding()?)
    {
        return Err("event database is missing while a checkpoint exists".into());
    }
    if let Some(identity) = existing_identity(&options.events_db)? {
        checkpoints.verify_event_store(&identity)?;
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

fn stop_channel() -> mpsc::Receiver<()> {
    let (sender, receiver) = mpsc::sync_channel(1);
    thread::spawn(move || {
        let stdin = io::stdin();
        let reader = BufReader::new(stdin.lock());
        let mut line = Vec::with_capacity(6);
        for byte in reader.bytes() {
            match byte {
                Ok(b'\n') => {
                    if line == b"stop" || line == b"stop\r" {
                        break;
                    }
                    line.clear();
                }
                Ok(value) if line.len() < 6 => line.push(value),
                Ok(_) => {}
                Err(_) => break,
            }
        }
        let _ = sender.send(());
    });
    receiver
}

fn follow(options: &Options, interval: Duration) -> Result<(), Box<dyn std::error::Error>> {
    let stop = stop_channel();
    let mut polls = 0u64;
    loop {
        let _ = run(options)?;
        polls = polls.saturating_add(1);
        if polls == 1 {
            println!(
                "{}",
                json!({"schema_version": 1, "data": {"state": "following"}})
            );
        }
        match stop.recv_timeout(interval) {
            Ok(()) | Err(mpsc::RecvTimeoutError::Disconnected) => break,
            Err(mpsc::RecvTimeoutError::Timeout) => {}
        }
    }
    println!(
        "{}",
        json!({"schema_version": 1, "data": {"state": "stopped", "polls": polls}})
    );
    Ok(())
}

fn main() -> ExitCode {
    let options = match parse() {
        Ok(options) => options,
        Err(error) => {
            eprintln!(
                "{error}. Usage: autobot-local-log-import --log PATH --events-db PATH --state-db PATH --source-id ID [--limit N] [--follow --interval-ms 100..60000]"
            );
            return ExitCode::from(2);
        }
    };
    let result = match options.mode {
        Mode::Once => run(&options).map(|receipt| println!("{receipt}")),
        Mode::Follow { interval } => follow(&options, interval),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{error}");
            ExitCode::FAILURE
        }
    }
}
