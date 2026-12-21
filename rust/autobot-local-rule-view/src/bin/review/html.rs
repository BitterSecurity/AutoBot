use super::{Cluster, Queue, SeverityId, Summary, TriageDisposition};
use std::io::{self, Write};

// The report is an allow-list: interpolate only numbers and fixed labels. Do not
// pass rule names, entity keys, database paths or the original event into HTML.
fn header(summary: &Summary<'_>, title: &'static str, badge: &'static str, out: &mut impl Write) -> io::Result<()> {
    write!(out, r#"<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{title} · AutoBot</title><style>{}</style></head>
<body><header><div class="wrap bar">
<strong><svg aria-hidden="true" viewBox="0 0 32 32" width="30" height="30" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linejoin="round"><path d="M16 2 29 7v8q0 9-13 15Q3 24 3 15V7Z"/><path d="M7 16h5l3-6 3 11 3-5h4"/></svg>AutoBot</strong>
<span class="badge">{badge}</span></div></header>
<main class="wrap"><h1>{title}</h1>
<p>These rule matches are unverified observations, not confirmed incidents.</p>
<dl class="stats panel"><div><dt>Events scanned</dt><dd>{}</dd></div>
<div><dt>Matched events</dt><dd>{}</dd></div>
<div><dt>Clusters</dt><dd>{}</dd></div></dl>
<div class="layout">"#,
        include_str!("review.css"), summary.scanned, summary.matched_events, summary.clusters)
}

fn page_details(summary: &Summary<'_>, cursor: Option<i64>, out: &mut impl Write) -> io::Result<()> {
    let scope = if summary.rule_filtered { "One selected rule" } else { "All rules" };
    let repeated = summary.repeated_clusters;
    write!(out, r#"<section class="panel notes"><h2 id="page-details" tabindex="-1">Page details</h2>
<dl><div><dt>Scope</dt><dd>{scope}</dd></div><div><dt>Repeated clusters</dt><dd>{repeated}</dd></div></dl>"#)?;
    match (summary.has_more, cursor) {
        (true, Some(n)) => write!(out, "<p>More events remain. Continue with the same filters and <code>--after {n}</code>.</p>")?,
        (true, None) => write!(out, "<p>More events remain. Counts cover this page only.</p>")?,
        (false, _) => write!(out, "<p>End of the recorded history.</p>")?,
    }
    write!(out, "</section>")
}

fn empty_message(summary: &Summary<'_>) -> &'static str {
    if summary.scanned == 0 { "No events on this page." } else { "No matches on this page." }
}

fn distribution(summary: &Summary<'_>, out: &mut impl Write) -> io::Result<()> {
    write!(out, r#"<section class="panel notes distribution" aria-labelledby="mix">
<h2 id="mix">Matched events by source severity</h2>"#)?;
    if summary.matched_events == 0 {
        write!(out, "<p>{}</p>", empty_message(summary))?;
    } else {
        write!(out, r#"<dl class="mix">"#)?;
        for (&level, &count) in summary.events_by_severity {
            let percent = count * 100 / summary.matched_events;
            write!(out, r#"<div data-level="{}"><dt>{}</dt>
<dd><span class="track" aria-hidden="true"><span style="width:{percent}%"></span></span>{count}</dd></div>"#,
                u8::from(level), severity_label(level))?;
        }
        write!(out, "</dl><p>Each matched event counts once, even if several rules matched it.</p>")?;
    }
    write!(out, "</section>")
}

pub(super) fn aggregate(summary: &Summary<'_>, mut out: impl Write) -> io::Result<()> {
    header(summary, "Observation summary", "Aggregate only", &mut out)?;
    distribution(summary, &mut out)?;
    write!(out, "<aside>")?;
    page_details(summary, None, &mut out)?;
    write!(out, r#"<section class="notes guide"><h2>Reading the totals</h2>
<p>Repeated clusters contain more than one event on this page. The same group may appear on other pages.</p>
<p>Source severity is not a measure of verified impact.</p></section></aside></div></main>
<footer class="wrap">No event identifiers or sequence numbers are included. Small counts can still reveal activity.</footer></body></html>"#)
}

pub(super) fn render(queue: &Queue, summary: &Summary<'_>, mut out: impl Write) -> io::Result<()> {
    header(summary, "Observation queue", "Read-only snapshot", &mut out)?;
    let repeated = summary.repeated_clusters;
    write!(out, r#"<section class="panel queue" aria-labelledby="clusters">
<div class="bar"><h2 id="clusters">Clusters on this page</h2>"#)?;
    if queue.clusters.is_empty() {
        let message = empty_message(summary);
        write!(out, "</div><p class=\"empty\">{message}</p>")?;
    } else {
        write!(out, r##"<a class="skip-clusters" href="#page-details">Skip cluster list to page details</a>"##)?;
        if repeated > 0 && repeated < queue.clusters.len() {
            write!(out, r#"<label><input type="checkbox" autocomplete="off" aria-controls="rows"> Repeated only ({repeated})</label>"#)?;
        }
        write!(out, r#"</div><div id="rows"><div class="columns labels" aria-hidden="true"><span>Cluster</span><span>Source severity</span><span>Events</span></div>"#)?;
        for cluster in &queue.clusters {
            row(cluster, &mut out)?;
        }
        write!(out, "</div>")?;
    }
    write!(out, "</section><aside>")?;
    page_details(summary, queue.next_cursor, &mut out)?;
    if summary.matched_events != 0 {
        distribution(summary, &mut out)?;
    }
    write!(out, r#"<section class="notes guide"><h2>Reading the queue</h2>
<p>Expand a cluster to see local event sequences. A repeated cluster groups multiple matches on this page only.</p>
<p>Severity comes from the source. It does not establish impact or confidence.</p>
</section></aside></div></main>
<footer class="wrap">Keep this report private. Sequence numbers can identify records in the original database.</footer></body></html>"#)
}

fn severity_label(level: SeverityId) -> &'static str {
    match level {
        SeverityId::Unknown => "Unknown",
        SeverityId::Informational => "Informational",
        SeverityId::Low => "Low",
        SeverityId::Medium => "Medium",
        SeverityId::High => "High",
        SeverityId::Critical => "Critical",
        SeverityId::Fatal => "Fatal",
        SeverityId::Other => "Other",
    }
}

fn row(cluster: &Cluster, out: &mut impl Write) -> io::Result<()> {
    let id = cluster.cluster;
    let count = cluster.event_seqs.len();
    let class = if count == 1 { "single" } else { "repeat" };
    let label = severity_label(cluster.severity_id);
    let disposition = match cluster.disposition {
        TriageDisposition::MatchedObservation => "Matched observation",
        TriageDisposition::NeedsReview => "Needs review",
        _ => return Err(io::Error::new(io::ErrorKind::InvalidData, "not an observation")),
    };
    let noun = if count == 1 { "event" } else { "events" };
    write!(out, r#"<details class="{class}"><summary class="columns"><strong>Cluster {id:02}</strong>
<span class="severity" data-level="{}"><span class="severity-prefix">Source severity: </span>{label}</span>
<span>{count} {noun}</span></summary>
<div class="body"><b>{disposition}</b><p>Local event sequences</p><ul>"#, u8::from(cluster.severity_id))?;
    for seq in &cluster.event_seqs {
        write!(out, "<li>#{seq}</li>")?;
    }
    write!(out, "</ul></div></details>")
}
