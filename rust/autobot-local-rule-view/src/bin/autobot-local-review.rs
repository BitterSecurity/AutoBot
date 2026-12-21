use autobot_blue::RuleSet;
use autobot_local_events::LocalEventReader;
use autobot_local_rule_view::read_rules;
use autobot_triage::{cluster_findings, EvidenceObservation, HeuristicTriage, SeverityId, TriageContext, TriageDisposition};
use serde::Serialize;
use serde_json::Value;
use std::{collections::BTreeMap, env, error::Error, io, path::PathBuf, process::ExitCode};

#[path = "review/html.rs"]
mod html;

const MAX_PAGE: usize = 50;
const MAX_MATCHES: usize = 100;

enum Format {
    Text,
    Json,
    Html,
    SummaryHtml,
    SummaryJson,
}

struct Args {
    db: PathBuf,
    rules: PathBuf,
    after: i64,
    limit: usize,
    rule: Option<String>,
    format: Format,
}

fn parse_args() -> Result<Args, String> {
    let mut db = None;
    let mut rules = None;
    let mut after = None;
    let mut limit = None;
    let mut rule = None;
    let mut format = None;
    let mut args = env::args_os().skip(1);
    while let Some(flag) = args.next() {
        let value = args.next().ok_or("missing option value")?;
        match flag.to_str() {
            Some("--db") if db.is_none() => db = Some(PathBuf::from(value)),
            Some("--rules") if rules.is_none() => rules = Some(PathBuf::from(value)),
            Some("--after") if after.is_none() => after = Some(value.to_str().ok_or("invalid --after encoding")?.parse::<i64>().map_err(|_| "--after must be a nonnegative integer")?),
            Some("--limit") if limit.is_none() => limit = Some(value.to_str().ok_or("invalid --limit encoding")?.parse::<usize>().map_err(|_| "--limit must be an integer from 1 to 50")?),
            Some("--rule") if rule.is_none() => {
                let text = value.into_string().map_err(|_| "invalid --rule encoding")?;
                if text.is_empty() || text.len() > 1024 || text.chars().any(char::is_control) {
                    return Err("--rule must be a nonempty rule ID of at most 1024 bytes without control characters".into());
                }
                rule = Some(text);
            }
            Some("--format") if format.is_none() => format = Some(match value.to_str() {
                Some("text") => Format::Text,
                Some("json") => Format::Json,
                Some("html") => Format::Html,
                Some("summary-html") => Format::SummaryHtml,
                Some("summary-json") => Format::SummaryJson,
                _ => return Err("--format must be text, json, html, summary-html or summary-json".into()),
            }),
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
        return Err("--after must be nonnegative and --limit must be from 1 to 50".into());
    }
    Ok(Args { db, rules, after, limit, rule, format: format.unwrap_or(Format::Text) })
}

#[derive(Serialize)]
struct Cluster {
    cluster: usize,
    event_seqs: Vec<i64>,
    disposition: TriageDisposition,
    severity_id: SeverityId,
    confidence: f64,
}

#[derive(Serialize)]
struct Queue {
    #[serde(skip)]
    events_by_severity: BTreeMap<SeverityId, usize>,
    #[serde(skip)]
    scanned: usize,
    schema_version: u8,
    status: &'static str,
    provenance: &'static str,
    clusters: Vec<Cluster>,
    next_cursor: Option<i64>,
    has_more: bool,
}

// Aggregate renderers never receive the private queue or its sequence numbers.
#[derive(Serialize)]
struct Summary<'a> {
    schema_version: u8,
    status: &'static str,
    provenance: &'static str,
    rule_filtered: bool,
    has_more: bool,
    scanned: usize,
    matched_events: usize,
    clusters: usize,
    repeated_clusters: usize,
    events_by_severity: &'a BTreeMap<SeverityId, usize>,
}

impl Queue {
    fn summary(&self, rule_filtered: bool) -> Summary<'_> {
        Summary {
            schema_version: 1,
            status: self.status,
            provenance: self.provenance,
            rule_filtered,
            has_more: self.has_more,
            scanned: self.scanned,
            matched_events: self.events_by_severity.values().sum(),
            clusters: self.clusters.len(),
            repeated_clusters: self.clusters.iter().filter(|c| c.event_seqs.len() > 1).count(),
            events_by_severity: &self.events_by_severity,
        }
    }
}

fn text<'a>(event: &'a Value, key: &str) -> Option<&'a str> {
    event.get(key).and_then(Value::as_str).filter(|s| !s.is_empty())
}

fn run(args: &Args) -> Result<Queue, Box<dyn Error>> {
    let document = read_rules(&args.rules)?;
    // Rule parsing errors may contain source-supplied text; do not echo it.
    let rules = RuleSet::from_jsonl(&document).map_err(|_| "invalid rules document")?;
    let reader = LocalEventReader::open(&args.db)?;
    let page = reader.page(args.after, args.limit)?;
    let mut contexts = Vec::new();
    let mut matches = 0;
    let mut events_by_severity = BTreeMap::new();
    for event in &page.events {
        let seq = event.get("seq").and_then(Value::as_i64).filter(|n| *n > args.after).ok_or("stored event has invalid sequence")?;
        let hits = rules.detect(event, 0.0);
        matches += hits.len();
        if matches > MAX_MATCHES {
            return Err("page exceeds 100 candidate matches; use a smaller limit".into());
        }
        if hits.is_empty() || args.rule.as_ref().is_some_and(|id| !hits.iter().any(|hit| &hit.rule_id == id)) {
            continue;
        }
        let severity = match event.get("severity_id") {
            None | Some(Value::Null) => SeverityId::Unknown,
            Some(value) => {
                let id = value.as_u64().and_then(|n| u8::try_from(n).ok()).ok_or("stored event has invalid severity_id")?;
                SeverityId::try_from(id).map_err(|_| "stored event has invalid severity_id")?
            }
        };
        // Count once per included event, before clustering collapses mixed severities.
        if matches!(args.format, Format::Html | Format::SummaryHtml | Format::SummaryJson) {
            *events_by_severity.entry(severity).or_default() += 1;
        }
        contexts.push(TriageContext {
            finding_id: seq.to_string(),
            rule_names: hits.into_iter().map(|hit| hit.rule_id).collect(),
            evidence: vec![EvidenceObservation {
                event_id: seq.to_string(),
                source: text(event, "source").ok_or("stored event has no source")?.to_owned(),
                src_ip: text(event, "src_ip").map(str::to_owned),
                actor_user: text(event, "actor_user").map(str::to_owned),
                device_host: text(event, "device_host").map(str::to_owned),
                severity_id: severity,
            }],
        });
    }
    let groups = cluster_findings(&contexts);
    let mut clusters = Vec::with_capacity(groups.len());
    for (_sensitive_key, ids) in groups {
        let mut severity = SeverityId::Unknown;
        let mut event_seqs = Vec::with_capacity(ids.len());
        let mut first_verdict = None;
        for id in ids {
            let context = contexts.iter().find(|context| context.finding_id == id).expect("cluster contains input IDs");
            let verdict = HeuristicTriage::assess(context);
            severity = severity.max(verdict.severity);
            first_verdict.get_or_insert(verdict);
            event_seqs.push(id.parse::<i64>().expect("IDs are event sequences"));
        }
        let verdict = first_verdict.expect("clusters are nonempty");
        clusters.push(Cluster {
            cluster: clusters.len() + 1,
            event_seqs,
            disposition: verdict.disposition,
            severity_id: severity,
            confidence: verdict.confidence,
        });
    }
    Ok(Queue {
        events_by_severity,
        scanned: page.events.len(),
        schema_version: 1,
        status: "unverified_observations",
        provenance: "source_supplied_unverified",
        clusters,
        next_cursor: page.next_cursor,
        has_more: page.has_more,
    })
}

fn main() -> ExitCode {
    let args = match parse_args() {
        Ok(args) => args,
        Err(error) => {
            eprintln!("{error}. Usage: autobot-local-review --db ABSOLUTE_PATH --rules ABSOLUTE_PATH [--after N] [--limit N] [--rule ID] [--format text|json|html|summary-html|summary-json]");
            return ExitCode::from(2);
        }
    };
    match run(&args) {
        Ok(queue) => {
            match args.format {
                Format::Html | Format::SummaryHtml => {
                    let summary = queue.summary(args.rule.is_some());
                    let out = io::stdout().lock();
                    let result = if matches!(args.format, Format::SummaryHtml) {
                        html::aggregate(&summary, out)
                    } else {
                        html::render(&queue, &summary, out)
                    };
                    if let Err(error) = result {
                        eprintln!("could not write review: {error}");
                        return ExitCode::FAILURE;
                    }
                }
                Format::SummaryJson => {
                    let summary = queue.summary(args.rule.is_some());
                    println!("{}", serde_json::to_string(&summary).expect("summary serializes"));
                }
                Format::Json => println!("{}", serde_json::to_string(&queue).expect("queue serializes")),
                Format::Text => {
                    println!("Unverified observations (page-local clusters; not confirmed findings)");
                    for cluster in &queue.clusters {
                        println!("Cluster {}: {} event(s), sequences {:?}, severity {}, disposition {:?}, confidence {}", cluster.cluster, cluster.event_seqs.len(), cluster.event_seqs, u8::from(cluster.severity_id), cluster.disposition, cluster.confidence);
                    }
                    println!("Next cursor: {}; more events: {}", queue.next_cursor.map_or_else(|| "none".to_owned(), |n| n.to_string()), queue.has_more);
                }
            }
            ExitCode::SUCCESS
        }
        Err(error) => { eprintln!("{error}"); ExitCode::FAILURE }
    }
}
