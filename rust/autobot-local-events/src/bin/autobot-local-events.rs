use autobot_local_events::{LocalEventReader, SearchField};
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
    Search {
        db: PathBuf,
        field: SearchField,
        value: String,
        before: Option<i64>,
        limit: usize,
    },
}

fn parse() -> Result<Command, String> {
    let mut args = env::args_os().skip(1);
    let action = args.next().ok_or("expected status, page, or search")?;
    let action = action.to_str().ok_or("invalid command encoding")?;
    if !matches!(action, "status" | "page" | "search") {
        return Err("expected status, page, or search".into());
    }
    let (mut db, mut after, mut before, mut limit, mut field, mut search_value) =
        (None, None, None, None, None, None);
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
            Some("--before") if action == "search" && before.is_none() => {
                before = Some(
                    value
                        .to_str()
                        .ok_or("invalid before encoding")?
                        .parse::<i64>()
                        .map_err(|_| "before must be a positive integer")?,
                );
            }
            Some("--field") if action == "search" && field.is_none() => {
                field = Some(
                    SearchField::parse(value.to_str().ok_or("invalid field encoding")?)
                        .ok_or("field must be source, request_id, or trace_id")?,
                );
            }
            Some("--value") if action == "search" && search_value.is_none() => {
                search_value = Some(
                    value
                        .into_string()
                        .map_err(|_| "search value must be UTF-8")?,
                );
            }
            Some("--limit") if action != "status" && limit.is_none() => {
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
    let limit = limit.unwrap_or(20);
    if !(1..=MAX_CLI_PAGE).contains(&limit) {
        return Err(format!("limit must be between 1 and {MAX_CLI_PAGE}"));
    }
    if action == "page" {
        let after = after.unwrap_or(0);
        if after < 0 {
            return Err("after must be nonnegative".into());
        }
        return Ok(Command::Page { db, after, limit });
    }
    let field = field.ok_or("--field is required")?;
    let value = search_value.ok_or("--value is required")?;
    if value.is_empty() || value.len() > 256 {
        return Err("search value must be 1 to 256 bytes".into());
    }
    if before.is_some_and(|cursor| cursor <= 0) {
        return Err("before must be positive".into());
    }
    Ok(Command::Search {
        db,
        field,
        value,
        before,
        limit,
    })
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
        Command::Search {
            db,
            field,
            value,
            before,
            limit,
        } => {
            let reader = LocalEventReader::open(db)?;
            let page = reader.search(field, &value, limit, before)?;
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
                "{error}. Usage: autobot-local-events <status|page|search> --db PATH [--after N] [--field source|request_id|trace_id --value VALUE --before N] [--limit N]"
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
