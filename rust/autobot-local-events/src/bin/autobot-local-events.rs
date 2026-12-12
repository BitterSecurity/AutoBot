use autobot_local_events::LocalEventReader;
use serde_json::json;
use std::{env, path::PathBuf, process::ExitCode};

const MAX_CLI_PAGE: usize = 50;

enum Command {
    Status {
        db: PathBuf,
    },
    Page {
        db: PathBuf,
        after: i64,
        limit: usize,
    },
}

fn parse() -> Result<Command, String> {
    let mut args = env::args_os().skip(1);
    let action = args.next().ok_or("expected status or page")?;
    let action = action.to_str().ok_or("invalid command encoding")?;
    if action != "status" && action != "page" {
        return Err("expected status or page".into());
    }
    let (mut db, mut after, mut limit) = (None, None, None);
    while let Some(flag) = args.next() {
        let value = args.next().ok_or("missing flag value")?;
        match flag.to_str() {
            Some("--db") if db.is_none() => db = Some(PathBuf::from(value)),
            Some("--after") if action == "page" && after.is_none() => {
                after = Some(
                    value
                        .to_str()
                        .ok_or("invalid after encoding")?
                        .parse::<i64>()
                        .map_err(|_| "after must be a nonnegative integer")?,
                );
            }
            Some("--limit") if action == "page" && limit.is_none() => {
                limit = Some(
                    value
                        .to_str()
                        .ok_or("invalid limit encoding")?
                        .parse::<usize>()
                        .map_err(|_| "limit must be an integer")?,
                );
            }
            _ => return Err("unknown, duplicate, or inapplicable option".into()),
        }
    }
    let db = db.ok_or("--db is required")?;
    if db.as_os_str().is_empty() {
        return Err("--db must not be empty".into());
    }
    if action == "status" {
        return Ok(Command::Status { db });
    }
    let after = after.unwrap_or(0);
    let limit = limit.unwrap_or(20);
    if after < 0 {
        return Err("after must be nonnegative".into());
    }
    if !(1..=MAX_CLI_PAGE).contains(&limit) {
        return Err(format!("limit must be between 1 and {MAX_CLI_PAGE}"));
    }
    Ok(Command::Page { db, after, limit })
}

fn run(command: Command) -> Result<serde_json::Value, Box<dyn std::error::Error>> {
    let value = match command {
        Command::Status { db } => {
            let reader = LocalEventReader::open(db)?;
            let metrics = reader.status()?;
            json!({"schema_version": 1, "data": {
                "events_total": metrics.events_total,
                "latest_seq": metrics.latest_seq,
                "oldest_seq": metrics.oldest_seq,
                "rejected_total": metrics.rejected_total
            }})
        }
        Command::Page { db, after, limit } => {
            let reader = LocalEventReader::open(db)?;
            let page = reader.page(after, limit)?;
            json!({"schema_version": 1, "data": {
                "events": page.events,
                "next_cursor": page.next_cursor,
                "has_more": page.has_more
            }})
        }
    };
    Ok(value)
}

fn main() -> ExitCode {
    let command = match parse() {
        Ok(command) => command,
        Err(error) => {
            eprintln!(
                "{error}. Usage: autobot-local-events <status|page> --db PATH [--after N --limit N]"
            );
            return ExitCode::from(2);
        }
    };
    match run(command) {
        Ok(value) => {
            println!("{value}");
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("{error}");
            ExitCode::FAILURE
        }
    }
}
