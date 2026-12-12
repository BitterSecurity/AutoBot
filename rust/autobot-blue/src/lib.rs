use regex::{Regex, RegexBuilder};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleError {
    pub line: usize,
    pub message: String,
}

impl std::fmt::Display for RuleError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "rule line {}: {}", self.line, self.message)
    }
}

impl std::error::Error for RuleError {}

#[derive(Debug, Deserialize)]
struct RawRule {
    id: String,
    title: Option<String>,
    level: Option<String>,
    #[serde(default)]
    mitre: Vec<String>,
    #[serde(rename = "match")]
    match_fields: Option<BTreeMap<String, String>>,
    selections: Option<BTreeMap<String, BTreeMap<String, String>>>,
    condition: Option<String>,
}

#[derive(Debug)]
struct CompiledRule {
    id: String,
    title: String,
    level: String,
    mitre: Vec<String>,
    selections: BTreeMap<String, BTreeMap<String, Regex>>,
    condition: Vec<Token>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DetectionHit {
    pub rule_id: String,
    pub title: String,
    pub level: String,
    pub mitre: Vec<String>,
    pub matched_fields: BTreeMap<String, String>,
    pub event_ts: f64,
    pub detection_ts: f64,
}

#[derive(Debug)]
pub struct RuleSet {
    rules: Vec<CompiledRule>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Token {
    Name(String),
    And,
    Or,
    Not,
    Open,
    Close,
}

fn tokenize(expression: &str) -> Result<Vec<Token>, String> {
    let mut tokens = Vec::new();
    let mut chars = expression.chars().peekable();
    while let Some(&next) = chars.peek() {
        if next.is_whitespace() {
            chars.next();
            continue;
        }
        if next == '(' || next == ')' {
            tokens.push(if chars.next() == Some('(') {
                Token::Open
            } else {
                Token::Close
            });
            if tokens.len() > 256 {
                return Err("condition exceeds 256 tokens".into());
            }
            continue;
        }
        if !next.is_alphanumeric() && next != '_' {
            return Err(format!("unsupported condition character {next:?}"));
        }
        let mut word = String::new();
        while chars
            .peek()
            .is_some_and(|c| c.is_alphanumeric() || *c == '_')
        {
            word.push(chars.next().expect("peeked character"));
        }
        tokens.push(match word.as_str() {
            "and" => Token::And,
            "or" => Token::Or,
            "not" => Token::Not,
            _ => Token::Name(word),
        });
        if tokens.len() > 256 {
            return Err("condition exceeds 256 tokens".into());
        }
    }
    if tokens.is_empty() {
        return Err("empty condition".into());
    }
    Ok(tokens)
}

struct Condition<'a> {
    tokens: &'a [Token],
    cursor: usize,
    values: &'a BTreeMap<String, bool>,
}

impl Condition<'_> {
    fn parse(mut self) -> Result<bool, String> {
        let result = self.or(0)?;
        if self.cursor != self.tokens.len() {
            return Err("unexpected condition token".into());
        }
        Ok(result)
    }

    fn or(&mut self, depth: usize) -> Result<bool, String> {
        let mut value = self.and(depth)?;
        while self.tokens.get(self.cursor) == Some(&Token::Or) {
            self.cursor += 1;
            let right = self.and(depth)?;
            value |= right;
        }
        Ok(value)
    }

    fn and(&mut self, depth: usize) -> Result<bool, String> {
        let mut value = self.atom(depth)?;
        while self.tokens.get(self.cursor) == Some(&Token::And) {
            self.cursor += 1;
            let right = self.atom(depth)?;
            value &= right;
        }
        Ok(value)
    }

    fn atom(&mut self, depth: usize) -> Result<bool, String> {
        if depth > 32 {
            return Err("condition nesting exceeds 32 levels".into());
        }
        let token = self.tokens.get(self.cursor).ok_or("incomplete condition")?;
        self.cursor += 1;
        match token {
            Token::Name(name) => self
                .values
                .get(name)
                .copied()
                .ok_or_else(|| format!("unknown selection {name}")),
            Token::Not => Ok(!self.atom(depth + 1)?),
            Token::Open => {
                let value = self.or(depth + 1)?;
                if self.tokens.get(self.cursor) != Some(&Token::Close) {
                    return Err("unclosed condition group".into());
                }
                self.cursor += 1;
                Ok(value)
            }
            _ => Err("expected a selection or not".into()),
        }
    }
}

fn event_field(event: &Value, path: &str) -> String {
    let mut current = event;
    for part in path.split('.') {
        let Some(value) = current.get(part) else {
            return String::new();
        };
        current = value;
    }
    match current {
        Value::Null => String::new(),
        Value::String(value) => value.clone(),
        Value::Array(values) => values
            .iter()
            .map(|value| {
                value
                    .as_str()
                    .map(str::to_owned)
                    .unwrap_or_else(|| value.to_string())
            })
            .collect::<Vec<_>>()
            .join(" "),
        value => value.to_string(),
    }
}

impl RuleSet {
    pub fn from_jsonl(document: &str) -> Result<Self, RuleError> {
        let mut rules = Vec::new();
        for (index, line) in document.lines().enumerate() {
            if line.trim().is_empty() {
                continue;
            }
            let number = index + 1;
            let raw: RawRule = serde_json::from_str(line).map_err(|error| RuleError {
                line: number,
                message: error.to_string(),
            })?;
            if raw.id.trim().is_empty() {
                return Err(RuleError {
                    line: number,
                    message: "empty rule id".into(),
                });
            }
            let (selections, expression) = if let Some(fields) = raw.match_fields {
                (
                    BTreeMap::from([("selection".to_owned(), fields)]),
                    raw.condition.unwrap_or_else(|| "selection".into()),
                )
            } else {
                (
                    raw.selections.unwrap_or_default(),
                    raw.condition.unwrap_or_default(),
                )
            };
            if selections.is_empty() || selections.values().any(BTreeMap::is_empty) {
                return Err(RuleError {
                    line: number,
                    message: "rule has no field selection".into(),
                });
            }
            let expression = if expression.trim().is_empty() {
                selections.keys().cloned().collect::<Vec<_>>().join(" and ")
            } else {
                expression
            };
            let condition = tokenize(&expression).map_err(|message| RuleError {
                line: number,
                message,
            })?;
            let known = selections.keys().map(|key| (key.clone(), false)).collect();
            Condition {
                tokens: &condition,
                cursor: 0,
                values: &known,
            }
            .parse()
            .map_err(|message| RuleError {
                line: number,
                message,
            })?;
            let mut compiled = BTreeMap::new();
            for (name, fields) in selections {
                let mut patterns = BTreeMap::new();
                for (field, pattern) in fields {
                    let source = pattern
                        .strip_prefix("re:")
                        .map(str::to_owned)
                        .unwrap_or_else(|| regex::escape(&pattern));
                    let regex = RegexBuilder::new(&source)
                        .case_insensitive(true)
                        .size_limit(1024 * 1024)
                        .build()
                        .map_err(|error| RuleError {
                            line: number,
                            message: format!("{name}.{field}: {error}"),
                        })?;
                    patterns.insert(field, regex);
                }
                compiled.insert(name, patterns);
            }
            let id = raw.id;
            rules.push(CompiledRule {
                title: raw.title.unwrap_or_else(|| id.clone()),
                level: raw.level.unwrap_or_else(|| "medium".into()),
                id,
                mitre: raw.mitre,
                selections: compiled,
                condition,
            });
        }
        Ok(Self { rules })
    }

    pub fn detect(&self, event: &Value, detection_ts: f64) -> Vec<DetectionHit> {
        let event_ts = event
            .get("ts")
            .and_then(|value| {
                value
                    .as_f64()
                    .or_else(|| value.as_str()?.parse::<f64>().ok())
            })
            .filter(|timestamp| timestamp.is_finite())
            .unwrap_or(detection_ts);
        let mut hits = Vec::new();
        for rule in &self.rules {
            let mut values = BTreeMap::new();
            let mut matched_fields = BTreeMap::new();
            for (name, fields) in &rule.selections {
                let mut selection_matches = BTreeMap::new();
                for (field, pattern) in fields {
                    let value = event_field(event, field);
                    if let Some(found) = pattern.find(&value) {
                        selection_matches
                            .insert(format!("{name}.{field}"), found.as_str().to_owned());
                    } else {
                        selection_matches.clear();
                        break;
                    }
                }
                values.insert(name.clone(), !selection_matches.is_empty());
                matched_fields.extend(selection_matches);
            }
            if (Condition {
                tokens: &rule.condition,
                cursor: 0,
                values: &values,
            })
            .parse()
                == Ok(true)
            {
                hits.push(DetectionHit {
                    rule_id: rule.id.clone(),
                    title: rule.title.clone(),
                    level: rule.level.clone(),
                    mitre: rule.mitre.clone(),
                    matched_fields,
                    event_ts,
                    detection_ts,
                });
            }
        }
        hits
    }
}

#[cfg(test)]
mod tests {
    use super::RuleSet;
    use serde_json::json;

    #[test]
    fn matches_literal_and_boolean_regex_selections() {
        let rules = RuleSet::from_jsonl(concat!(
            "{\"id\":\"one\",\"match\":{\"actor.process\":\"monitor\"}}\n",
            "{\"id\":\"two\",\"selections\":{\"a\":{\"event.outcome\":\"re:fail(?:ed)?\"},\"b\":{\"actor.process\":\"ignored\"}},\"condition\":\"a and not b\"}\n"
        )).unwrap();
        let event =
            json!({"ts": 10.0, "actor":{"process":"Monitor"}, "event":{"outcome":"failed"}});
        let hits = rules.detect(&event, 12.0);
        assert_eq!(hits.len(), 2);
        assert_eq!(hits[0].rule_id, "one");
        assert_eq!(hits[1].matched_fields["a.event.outcome"], "failed");
        assert_eq!(hits[0].event_ts, 10.0);
    }

    #[test]
    fn rejects_bad_condition_or_regex_at_load() {
        let bad_condition = r#"{"id":"one","match":{"raw":"x"},"condition":"missing"}"#;
        assert!(
            RuleSet::from_jsonl(bad_condition)
                .unwrap_err()
                .message
                .contains("unknown selection")
        );
        let bad_regex = r#"{"id":"one","match":{"raw":"re:("}}"#;
        assert!(
            RuleSet::from_jsonl(bad_regex)
                .unwrap_err()
                .message
                .contains("raw")
        );
    }

    #[test]
    fn loads_the_existing_sample_rules_without_a_synthetic_alert() {
        let rules = RuleSet::from_jsonl(include_str!(
            "../../../packages/autobot/autobot/bluecell/sample_rules.jsonl"
        ))
        .unwrap();
        assert_eq!(rules.rules.len(), 10);
        assert!(
            rules
                .detect(
                    &json!({"ts": 20.0, "actor": {"command_line": "health check"}}),
                    21.0
                )
                .is_empty()
        );
    }

    #[test]
    fn rejects_excessive_condition_nesting_before_evaluation() {
        let boundary = format!("{}selection{}", "(".repeat(32), ")".repeat(32));
        let document = json!({"id":"boundary", "match":{"raw":"x"}, "condition":boundary});
        assert!(RuleSet::from_jsonl(&document.to_string()).is_ok());
        for condition in [
            format!("{}selection{}", "(".repeat(40), ")".repeat(40)),
            format!("{}selection", "not ".repeat(40)),
        ] {
            let document = json!({"id":"deep", "match":{"raw":"x"}, "condition":condition});
            assert!(
                RuleSet::from_jsonl(&document.to_string())
                    .unwrap_err()
                    .message
                    .contains("nesting exceeds")
            );
        }
    }

    #[test]
    fn accepts_numeric_string_event_timestamp() {
        let rules = RuleSet::from_jsonl(r#"{"id":"one","match":{"raw":"x"}}"#).unwrap();
        let hits = rules.detect(&json!({"ts":"10.5", "raw":"x"}), 12.0);
        assert_eq!(hits[0].event_ts, 10.5);
    }

    #[test]
    fn condition_precedence_and_parentheses_are_distinct() {
        let rules = RuleSet::from_jsonl(concat!(
            "{\"id\":\"precedence\",\"selections\":{\"a\":{\"a\":\"x\"},\"b\":{\"b\":\"y\"},\"c\":{\"c\":\"z\"}},\"condition\":\"a or b and c\"}\n",
            "{\"id\":\"grouped\",\"selections\":{\"a\":{\"a\":\"x\"},\"b\":{\"b\":\"y\"},\"c\":{\"c\":\"z\"}},\"condition\":\"( a or b ) and c\"}\n"
        )).unwrap();
        assert_eq!(rules.detect(&json!({"a":"x"}), 1.0).len(), 1);
        assert!(rules.detect(&json!({"b":"y"}), 1.0).is_empty());
        assert_eq!(rules.detect(&json!({"b":"y", "c":"z"}), 1.0).len(), 2);
    }
}
