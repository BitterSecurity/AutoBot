use autobot_local_events::LocalEventReader;
use autobot_triage::SeverityId;
use chrono::{DateTime, SecondsFormat, Utc};
use serde::Serialize;
use serde_json::Value;
use std::{collections::BTreeMap, env, error::Error, fmt::Write, path::PathBuf, process::ExitCode};

const MAX_WINDOW_SECONDS: i64 = 31 * 24 * 60 * 60;
const MAX_BUCKETS: i64 = 168;
const SEVERITIES: [u8; 8] = [0, 1, 2, 3, 4, 5, 6, 99];

struct Args {
    db: PathBuf,
    start: DateTime<Utc>,
    end: DateTime<Utc>,
    bucket_seconds: i64,
    limit: usize,
    format: Format,
}

#[derive(Clone, Copy)]
enum Format {
    Text,
    Json,
    Html,
}

fn timestamp(value: &str) -> Option<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(value).ok().map(|v| v.with_timezone(&Utc))
}

fn parse_args() -> Result<Args, &'static str> {
    let (mut db, mut start, mut end, mut bucket, mut limit, mut format) = (None, None, None, None, None, None);
    let mut args = env::args_os().skip(1);
    while let Some(flag) = args.next() {
        let value = args.next().ok_or("missing option value")?;
        match flag.to_str() {
            Some("--db") if db.is_none() => db = Some(PathBuf::from(value)),
            Some("--start") if start.is_none() => start = Some(timestamp(value.to_str().ok_or("invalid --start")?).ok_or("invalid --start")?),
            Some("--end") if end.is_none() => end = Some(timestamp(value.to_str().ok_or("invalid --end")?).ok_or("invalid --end")?),
            Some("--bucket-seconds") if bucket.is_none() => bucket = Some(value.to_str().and_then(|s| s.parse::<i64>().ok()).ok_or("invalid --bucket-seconds")?),
            Some("--limit") if limit.is_none() => limit = Some(value.to_str().and_then(|s| s.parse::<usize>().ok()).ok_or("invalid --limit")?),
            Some("--format") if format.is_none() => format = Some(match value.to_str() { Some("json") => Format::Json, Some("text") => Format::Text, Some("html") => Format::Html, _ => return Err("--format must be text, json or html") }),
            _ => return Err("unknown or duplicate option"),
        }
    }
    let db = db.ok_or("--db is required")?;
    if !db.is_absolute() { return Err("--db must be an absolute path"); }
    let start = start.ok_or("--start is required")?;
    let end = end.ok_or("--end is required")?;
    let bucket_seconds = bucket.ok_or("--bucket-seconds is required")?;
    let limit = limit.unwrap_or(500);
    if !(1..=500).contains(&limit) { return Err("--limit must be from 1 to 500"); }
    let duration = end.signed_duration_since(start);
    let seconds = duration.num_seconds();
    if start.timestamp_subsec_nanos() != 0 || end.timestamp_subsec_nanos() != 0 || seconds <= 0 || seconds > MAX_WINDOW_SECONDS || bucket_seconds <= 0 || seconds % bucket_seconds != 0 || seconds / bucket_seconds > MAX_BUCKETS {
        return Err("window must have whole-second bounds, span at most 31 days and divide evenly into 1 to 168 positive buckets");
    }
    Ok(Args { db, start, end, bucket_seconds, limit, format: format.unwrap_or(Format::Text) })
}

#[derive(Serialize)]
struct Bucket {
    start: String,
    end: String,
    events: usize,
    events_by_severity: BTreeMap<u8, usize>,
}

#[derive(Serialize)]
struct Trends {
    schema_version: u8,
    provenance: &'static str,
    scanned: usize,
    has_more: bool,
    unusable_timestamps: usize,
    complete: bool,
    buckets: Vec<Bucket>,
}

fn iso(time: DateTime<Utc>) -> String { time.to_rfc3339_opts(SecondsFormat::Secs, true) }

fn severity(event: &Value) -> Result<u8, &'static str> {
    match event.get("severity_id") {
        None | Some(Value::Null) => Ok(0),
        Some(value) => {
            let id = value.as_u64().and_then(|n| u8::try_from(n).ok()).ok_or("stored event has invalid severity_id")?;
            SeverityId::try_from(id).map_err(|_| "stored event has invalid severity_id")?;
            Ok(id)
        }
    }
}

fn run(args: &Args) -> Result<Trends, Box<dyn Error>> {
    let page = LocalEventReader::open(&args.db)?.page(0, args.limit)?;
    let count = args.end.signed_duration_since(args.start).num_seconds() / args.bucket_seconds;
    let mut buckets: Vec<_> = (0..count).map(|i| {
        let start = args.start + chrono::Duration::seconds(i * args.bucket_seconds);
        Bucket { start: iso(start), end: iso(start + chrono::Duration::seconds(args.bucket_seconds)), events: 0, events_by_severity: SEVERITIES.into_iter().map(|id| (id, 0)).collect() }
    }).collect();
    let mut unusable_timestamps = 0;
    for event in &page.events {
        let severity = severity(event)?;
        let Some(observed) = event.get("observed_at").and_then(Value::as_str).and_then(timestamp) else {
            unusable_timestamps += 1;
            continue;
        };
        if observed < args.start || observed >= args.end { continue; }
        // Chrono encodes a leap second as extra nanos within the preceding
        // timestamp second. Keep it in that bucket, including at the window end.
        let index = ((observed.timestamp() - args.start.timestamp()) / args.bucket_seconds) as usize;
        let bucket = &mut buckets[index];
        bucket.events += 1;
        *bucket.events_by_severity.get_mut(&severity).expect("validated severity") += 1;
    }
    Ok(Trends { schema_version: 1, provenance: "source_supplied_unverified", scanned: page.events.len(), has_more: page.has_more, unusable_timestamps, complete: !page.has_more && unusable_timestamps == 0, buckets })
}

fn html(trends: &Trends) -> String {
    // Only generated UTC timestamps and numeric aggregates enter this document.
    let total: usize = trends.buckets.iter().map(|bucket| bucket.events).sum();
    let mut output = String::from(r##"<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Historical event trends</title>
<style>
:root{color-scheme:light dark;font-family:system-ui,sans-serif;line-height:1.5}
body{max-width:75rem;margin:auto;padding:1rem}
h1,h2{line-height:1.2} section{margin-block:2rem}
.notice{border-inline-start:.3rem solid #a45c00;padding:.5rem 1rem;background:light-dark(#fff4dd,#392900)}
.metrics{display:flex;flex-wrap:wrap;gap:1rem}.metric{border:1px solid;padding:.7rem;flex:1 1 10rem}
details{border:1px solid;margin:.5rem 0;padding:.5rem .75rem}
summary{cursor:pointer;font-weight:600} summary:focus-visible{outline:3px solid;outline-offset:3px}
ul{padding-inline-start:1.5rem} li{margin:.25rem 0;overflow-wrap:anywhere}
</style></head><body><main>
<h1>Historical event trends</h1>
<p>Explore offline using the expandable severity and time sections. Times are UTC; each bucket includes its start and excludes its end.</p>
"##);
    write!(output, "<div class=\"metrics\"><p class=\"metric\"><strong>{total}</strong><br>Events in window</p><p class=\"metric\"><strong>{}</strong><br>Events scanned</p><p class=\"metric\"><strong>{}</strong><br>Unusable timestamps</p></div>", trends.scanned, trends.unusable_timestamps).unwrap();
    write!(output, "<section class=\"notice\" aria-labelledby=\"completeness\"><h2 id=\"completeness\">Completeness and limitations</h2><p>Complete for retained events: <strong>{}</strong>. More events beyond scanned page: <strong>{}</strong>. Unusable timestamps: <strong>{}</strong>.</p><p>Storage order determines the page before time filtering; timestamps may be out of order. Unusable timestamps cannot be placed in a bucket. Even a complete page excludes events never collected or already evicted. Counts are events, not incidents or rule matches. Severity is source-supplied and unverified, not established impact. Timestamps and small counts can reveal activity; review before sharing.</p></section>", if trends.complete { "Yes" } else { "No" }, if trends.has_more { "Yes" } else { "No" }, trends.unusable_timestamps).unwrap();
    output.push_str("<section aria-labelledby=\"severity\"><h2 id=\"severity\">Explore by severity</h2><p>Open a severity to see its counts over time. Severity 0 includes missing or null values.</p>");
    for id in SEVERITIES {
        let severity_total: usize = trends.buckets.iter().map(|bucket| bucket.events_by_severity[&id]).sum();
        let unit = if severity_total == 1 { "event" } else { "events" };
        write!(output, "<details><summary>Severity {id}: {severity_total} {unit}</summary><ul>").unwrap();
        for bucket in &trends.buckets {
            write!(output, "<li><time datetime=\"{0}\">{0}</time> to <time datetime=\"{1}\">{1}</time>: {2}</li>", bucket.start, bucket.end, bucket.events_by_severity[&id]).unwrap();
        }
        output.push_str("</ul></details>");
    }
    output.push_str("</section><section aria-labelledby=\"timeline\"><h2 id=\"timeline\">Chronological buckets</h2><p>Open a bucket for its severity breakdown, including zero counts.</p>");
    for bucket in &trends.buckets {
        let unit = if bucket.events == 1 { "event" } else { "events" };
        write!(output, "<details><summary><time datetime=\"{0}\">{0}</time> to <time datetime=\"{1}\">{1}</time>: {2} {unit}</summary><ul>", bucket.start, bucket.end, bucket.events).unwrap();
        for id in SEVERITIES {
            write!(output, "<li>Severity {id}: {}</li>", bucket.events_by_severity[&id]).unwrap();
        }
        output.push_str("</ul></details>");
    }
    output.push_str("</section></main></body></html>\n");
    output
}

fn main() -> ExitCode {
    let args = match parse_args() {
        Ok(args) => args,
        Err(error) => { eprintln!("{error}. Usage: autobot-local-trends --db ABSOLUTE_PATH --start RFC3339 --end RFC3339 --bucket-seconds N [--limit N] [--format text|json|html]"); return ExitCode::from(2); }
    };
    match run(&args) {
        Ok(trends) => {
            match args.format {
                Format::Json => println!("{}", serde_json::to_string_pretty(&trends).expect("serializable trend")),
                Format::Html => print!("{}", html(&trends)),
                Format::Text => {
                    println!("Source-supplied unverified events; scanned: {}, has more: {}, unusable timestamps: {}, complete for retained events: {}", trends.scanned, trends.has_more, trends.unusable_timestamps, trends.complete);
                    for bucket in &trends.buckets {
                        println!("{} to {}: {} events; severity counts {:?}", bucket.start, bucket.end, bucket.events, bucket.events_by_severity);
                    }
                }
            }
            ExitCode::SUCCESS
        }
        Err(_) => { eprintln!("Unable to read or aggregate the local event page (including invalid source severity)."); ExitCode::FAILURE }
    }
}
