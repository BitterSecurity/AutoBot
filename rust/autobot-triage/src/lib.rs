use indexmap::IndexMap;
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Default, Eq, Ord, PartialEq, PartialOrd, Deserialize, Serialize)]
#[repr(u8)]
#[serde(try_from = "u8", into = "u8")]
pub enum SeverityId {
    #[default]
    Unknown = 0,
    Informational = 1,
    Low = 2,
    Medium = 3,
    High = 4,
    Critical = 5,
    Fatal = 6,
    Other = 99,
}

impl TryFrom<u8> for SeverityId {
    type Error = String;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(Self::Unknown),
            1 => Ok(Self::Informational),
            2 => Ok(Self::Low),
            3 => Ok(Self::Medium),
            4 => Ok(Self::High),
            5 => Ok(Self::Critical),
            6 => Ok(Self::Fatal),
            99 => Ok(Self::Other),
            _ => Err(format!("unsupported OCSF severity ID {value}")),
        }
    }
}

impl From<SeverityId> for u8 {
    fn from(value: SeverityId) -> Self {
        value as u8
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[repr(u8)]
#[serde(try_from = "u8", into = "u8")]
pub enum ResponseGrade {
    Notify = 0,
    DeployDetection = 1,
    Block = 2,
    Isolate = 3,
    Destroy = 4,
}

impl TryFrom<u8> for ResponseGrade {
    type Error = String;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(Self::Notify),
            1 => Ok(Self::DeployDetection),
            2 => Ok(Self::Block),
            3 => Ok(Self::Isolate),
            4 => Ok(Self::Destroy),
            _ => Err(format!("unsupported AutoBot response grade {value}")),
        }
    }
}

impl From<ResponseGrade> for u8 {
    fn from(value: ResponseGrade) -> Self {
        value as u8
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct EvidenceObservation {
    pub event_id: String,
    pub source: String,
    pub src_ip: Option<String>,
    pub actor_user: Option<String>,
    pub device_host: Option<String>,
    #[serde(default)]
    pub severity_id: SeverityId,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct TriageContext {
    pub finding_id: String,
    pub rule_names: Vec<String>,
    pub evidence: Vec<EvidenceObservation>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TriageDisposition {
    MatchedObservation,
    SuspectedIssue,
    TruePositive,
    FalsePositive,
    Benign,
    NeedsReview,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct TriageVerdict {
    pub finding_id: String,
    pub disposition: TriageDisposition,
    pub confidence: f64,
    pub severity: SeverityId,
    pub dedup_cluster: String,
    pub rationale: String,
    pub recommended_response: ResponseGrade,
    pub evidence_event_ids: Vec<String>,
}

pub fn dedupe_key(rule_names: &[String], evidence: &[EvidenceObservation]) -> String {
    let mut rules = rule_names.to_vec();
    rules.sort();
    let joined = rules.join("+");
    let rules = if joined.is_empty() {
        "unknown".to_owned()
    } else {
        joined
    };
    let entity = evidence
        .iter()
        .find_map(|event| {
            [
                event.src_ip.as_deref(),
                event.actor_user.as_deref(),
                event.device_host.as_deref(),
                Some(event.source.as_str()),
            ]
            .into_iter()
            .flatten()
            .find(|value| !value.is_empty())
        })
        .unwrap_or("");
    format!("{rules}:{entity}")
}

pub fn cluster_findings(contexts: &[TriageContext]) -> IndexMap<String, Vec<String>> {
    let mut clusters = IndexMap::new();
    for context in contexts {
        clusters
            .entry(dedupe_key(&context.rule_names, &context.evidence))
            .or_insert_with(Vec::new)
            .push(context.finding_id.clone());
    }
    clusters
}

pub struct HeuristicTriage;

impl HeuristicTriage {
    pub fn assess(context: &TriageContext) -> TriageVerdict {
        let has_evidence = !context.evidence.is_empty();
        let joined = context.rule_names.join(", ");
        let rule_label = if joined.is_empty() {
            "rule".to_owned()
        } else {
            joined
        };
        let rationale = if has_evidence {
            format!(
                "matched {rule_label} on {} event(s)",
                context.evidence.len()
            )
        } else {
            format!("no evidence supplied for {rule_label}")
        };
        TriageVerdict {
            finding_id: context.finding_id.clone(),
            disposition: if has_evidence {
                TriageDisposition::MatchedObservation
            } else {
                TriageDisposition::NeedsReview
            },
            confidence: 0.0,
            severity: context
                .evidence
                .iter()
                .map(|event| event.severity_id)
                .max()
                .unwrap_or_default(),
            dedup_cluster: dedupe_key(&context.rule_names, &context.evidence),
            rationale,
            recommended_response: ResponseGrade::Notify,
            evidence_event_ids: context
                .evidence
                .iter()
                .map(|event| event.event_id.clone())
                .collect(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        EvidenceObservation, HeuristicTriage, ResponseGrade, SeverityId, TriageContext,
        TriageDisposition, TriageVerdict, cluster_findings, dedupe_key,
    };
    use serde::Deserialize;

    #[derive(Deserialize)]
    struct PythonCase {
        context: TriageContext,
        verdict: serde_json::Value,
    }

    #[test]
    fn matches_recorded_python_heuristic_verdicts() {
        let cases: Vec<PythonCase> =
            serde_json::from_str(include_str!("../fixtures/python_heuristic.json")).unwrap();
        for case in cases {
            let verdict = HeuristicTriage::assess(&case.context);
            let expected: TriageVerdict = serde_json::from_value(case.verdict.clone()).unwrap();
            assert_eq!(verdict, expected);
            assert_eq!(serde_json::to_value(verdict).unwrap(), case.verdict);
        }
    }

    #[test]
    fn groups_repeated_matches_by_rule_and_primary_entity() {
        let event = |id: &str, ip: &str| EvidenceObservation {
            event_id: id.into(),
            source: "sensor-a".into(),
            src_ip: Some(ip.into()),
            actor_user: None,
            device_host: None,
            severity_id: SeverityId::High,
        };
        let context = |id: &str, event: EvidenceObservation| TriageContext {
            finding_id: id.into(),
            rule_names: vec!["rule-a".into()],
            evidence: vec![event],
        };
        let contexts = vec![
            context("f1", event("e1", "10.0.0.9")),
            context("f2", event("e2", "10.0.0.9")),
            context("f3", event("e3", "10.0.0.1")),
        ];
        assert_eq!(
            dedupe_key(&contexts[0].rule_names, &contexts[0].evidence),
            dedupe_key(&contexts[1].rule_names, &contexts[1].evidence)
        );
        let sizes: Vec<_> = cluster_findings(&contexts).values().map(Vec::len).collect();
        assert_eq!(sizes, vec![2, 1]);
    }

    #[test]
    fn never_promotes_an_unverified_match_to_a_verified_issue() {
        let context = TriageContext {
            finding_id: "f1".into(),
            rule_names: vec!["rule-a".into()],
            evidence: vec![EvidenceObservation {
                event_id: "e1".into(),
                source: "sensor-a".into(),
                src_ip: None,
                actor_user: None,
                device_host: None,
                severity_id: SeverityId::Critical,
            }],
        };
        let verdict = HeuristicTriage::assess(&context);
        assert_eq!(verdict.disposition, TriageDisposition::MatchedObservation);
        assert_eq!(verdict.confidence, 0.0);
        assert_eq!(verdict.recommended_response, ResponseGrade::Notify);
        assert_eq!(verdict.severity, SeverityId::Critical);
    }

    #[test]
    fn rejects_unknown_numeric_contract_values() {
        assert!(serde_json::from_str::<SeverityId>("7").is_err());
        assert!(serde_json::from_str::<ResponseGrade>("5").is_err());
        assert!(serde_json::from_str::<SeverityId>("\"4\"").is_err());
        assert!(serde_json::from_str::<SeverityId>("4.0").is_err());
    }
}
