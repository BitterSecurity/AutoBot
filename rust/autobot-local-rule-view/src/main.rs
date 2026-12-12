use autobot_blue::RuleSet;
use autobot_local_events::LocalEventReader;
use serde::Serialize;
use serde_json::Value;
use std::{env, error::Error, fs, io::Read, path::PathBuf, process::ExitCode};

const MAX_RULE_BYTES: u64 = 1024 * 1024;
const MAX_RULES: usize = 128;
const MAX_PAGE: usize = 50;
const MAX_CANDIDATES: usize = 100;
const MAX_OUTPUT_BYTES: usize = 256 * 1024;

struct Args {
    db: PathBuf,
    rules: PathBuf,
    after: i64,
    limit: usize,
}

#[derive(Serialize)]
struct Candidate {
    event_seq: i64,
    event_id: String,
    source: String,
    observed_at: String,
    rule_id: String,
    title: String,
    level: String,
    mitre: Vec<String>,
}

#[derive(Serialize)]
struct Response {
    schema_version: u8,
    status: &'static str,
    provenance: &'static str,
    candidates: Vec<Candidate>,
    next_cursor: Option<i64>,
    has_more: bool,
}

fn parse_args() -> Result<Args, String> {
    let mut db = None;
    let mut rules = None;
    let mut after = None;
    let mut limit = None;
    let mut args = env::args_os().skip(1);
    while let Some(flag) = args.next() {
        let value = args.next().ok_or("missing option value")?;
        match flag.to_str() {
            Some("--db") if db.is_none() => db = Some(PathBuf::from(value)),
            Some("--rules") if rules.is_none() => rules = Some(PathBuf::from(value)),
            Some("--after") if after.is_none() => {
                after = Some(
                    value
                        .to_str()
                        .ok_or("invalid after encoding")?
                        .parse::<i64>()
                        .map_err(|_| "after must be a nonnegative integer")?,
                );
            }
            Some("--limit") if limit.is_none() => {
                limit = Some(
                    value
                        .to_str()
                        .ok_or("invalid limit encoding")?
                        .parse::<usize>()
                        .map_err(|_| "limit must be an integer")?,
                );
            }
            _ => return Err("unknown or duplicate option".into()),
        }
    }
    let db = db.ok_or("--db is required")?;
    let rules = rules.ok_or("--rules is required")?;
    if !db.is_absolute() || !rules.is_absolute() {
        return Err("--db and --rules must be absolute paths".into());
    }
    let after = after.unwrap_or(0);
    let limit = limit.unwrap_or(20);
    if after < 0 || !(1..=MAX_PAGE).contains(&limit) {
        return Err(format!(
            "after must be nonnegative and limit must be 1..={MAX_PAGE}"
        ));
    }
    Ok(Args {
        db,
        rules,
        after,
        limit,
    })
}

fn read_rules(path: &PathBuf) -> Result<String, Box<dyn Error>> {
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.is_file() || metadata.file_type().is_symlink() || metadata.len() > MAX_RULE_BYTES {
        return Err("rules must be an existing regular file of at most 1 MiB".into());
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if metadata.file_attributes() & 0x400 != 0 {
            return Err("rules must not be a reparse point".into());
        }
    }
    let file = fs::File::open(path)?;
    let mut bytes = Vec::new();
    file.take(MAX_RULE_BYTES + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_RULE_BYTES {
        return Err("rules exceed 1 MiB".into());
    }
    let document = String::from_utf8(bytes)?;
    let count = document
        .lines()
        .filter(|line| !line.trim().is_empty())
        .count();
    if count == 0 || count > MAX_RULES {
        return Err(format!("rules must contain 1..={MAX_RULES} nonempty lines").into());
    }
    Ok(document)
}

fn required_text(event: &Value, field: &str) -> Result<String, Box<dyn Error>> {
    let value = event
        .get(field)
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| format!("stored event has no {field}"))?;
    Ok(value.to_owned())
}

fn run(args: Args) -> Result<Vec<u8>, Box<dyn Error>> {
    let rules = RuleSet::from_jsonl(&read_rules(&args.rules)?)?;
    let reader = LocalEventReader::open(&args.db)?;
    let page = reader.page(args.after, args.limit)?;
    let mut candidates = Vec::new();
    for event in &page.events {
        let event_seq = event
            .get("seq")
            .and_then(Value::as_i64)
            .filter(|seq| *seq > args.after)
            .ok_or("stored event has invalid seq")?;
        let event_id = required_text(event, "event_id")?;
        let source = required_text(event, "source")?;
        let observed_at = required_text(event, "observed_at")?;
        // RuleSet's fallback timestamp is synthetic. Discard its time fields and
        // report only the original, unverified observation string.
        for hit in rules.detect(event, 0.0) {
            if candidates.len() == MAX_CANDIDATES {
                return Err(format!(
                    "page exceeds {MAX_CANDIDATES} candidate matches; use a smaller limit"
                )
                .into());
            }
            candidates.push(Candidate {
                event_seq,
                event_id: event_id.clone(),
                source: source.clone(),
                observed_at: observed_at.clone(),
                rule_id: hit.rule_id,
                title: hit.title,
                level: hit.level,
                mitre: hit.mitre,
            });
        }
    }
    let output = serde_json::to_vec(&Response {
        schema_version: 1,
        status: "unverified_candidate_matches",
        provenance: "source_supplied_unverified",
        candidates,
        next_cursor: page.next_cursor,
        has_more: page.has_more,
    })?;
    if output.len() > MAX_OUTPUT_BYTES {
        return Err(format!(
            "output exceeds {MAX_OUTPUT_BYTES} bytes; use a smaller limit or rules file"
        )
        .into());
    }
    Ok(output)
}

fn main() -> ExitCode {
    let args = match parse_args() {
        Ok(args) => args,
        Err(error) => {
            eprintln!(
                "{error}. Usage: autobot-local-rule-view --db ABSOLUTE_PATH --rules ABSOLUTE_PATH [--after N --limit N]"
            );
            return ExitCode::from(2);
        }
    };
    match run(args) {
        Ok(output) => {
            println!(
                "{}",
                String::from_utf8(output).expect("JSON serialization uses UTF-8")
            );
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("{error}");
            ExitCode::FAILURE
        }
    }
}
