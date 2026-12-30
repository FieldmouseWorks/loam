use std::collections::BTreeMap;

use serde::de::{MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};

pub const FORBIDDEN_SECRET_MARKERS: &[&str] = &[
    "-----BEGIN OPENSSH PRIVATE KEY-----",
    "-----BEGIN PRIVATE KEY-----",
    "-----BEGIN RSA PRIVATE KEY-----",
    "-----BEGIN EC PRIVATE KEY-----",
    "AGE-SECRET-KEY-",
];

/// Returns `true` if `text` contains any forbidden plaintext secret / private
/// key marker (`I8`).
pub fn contains_forbidden_secret_marker(text: &str) -> bool {
    FORBIDDEN_SECRET_MARKERS
        .iter()
        .any(|marker| text.contains(marker))
}

/// Scrubs any secret marker and its following token/payload from diagnostic
/// text or span labels so rejected secret inputs are never echoed (`I8`, S7).
pub fn redact_secrets_in_text(text: &str) -> String {
    if !contains_forbidden_secret_marker(text) {
        return text.to_string();
    }
    if text.contains("-----BEGIN ") {
        return "[REDACTED SECRET]".to_string();
    }
    let mut out = text.to_string();
    for marker in FORBIDDEN_SECRET_MARKERS {
        while let Some(pos) = out.find(marker) {
            let tail = &out[pos..];
            let end_rel = tail
                .find(|c: char| {
                    c.is_whitespace() || matches!(c, '\'' | '"' | '`' | ',' | ')' | ']')
                })
                .unwrap_or(tail.len());
            out.replace_range(pos..pos + end_rel, "[REDACTED SECRET]");
        }
    }
    out
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Error,
    Warning,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Span {
    pub file: String,
    pub line: usize,
    pub col: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
}

impl Span {
    pub fn sanitize(&mut self) {
        if let Some(label) = &mut self.label {
            *label = redact_secrets_in_text(label);
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Diagnostic {
    pub code: String,
    pub severity: Severity,
    pub message: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub spans: Vec<Span>,
}

impl Diagnostic {
    pub fn error(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            severity: Severity::Error,
            message: redact_secrets_in_text(&message.into()),
            spans: Vec::new(),
        }
    }

    pub fn with_span(mut self, mut span: Span) -> Self {
        span.sanitize();
        self.spans.push(span);
        self
    }

    pub fn with_spans(mut self, spans: impl IntoIterator<Item = Span>) -> Self {
        for mut sp in spans {
            sp.sanitize();
            self.spans.push(sp);
        }
        self
    }

    pub fn sanitize(&mut self) {
        self.message = redact_secrets_in_text(&self.message);
        for sp in &mut self.spans {
            sp.sanitize();
        }
    }
}

/// Converts a 0-based byte offset in `src` to a 1-indexed `(line, col)` pair.
pub fn byte_offset_to_line_col(src: &str, byte_offset: usize) -> (usize, usize) {
    let clamped = byte_offset.min(src.len());
    let prefix = &src[..clamped];
    let line = prefix.bytes().filter(|&b| b == b'\n').count() + 1;
    let col = match prefix.rfind('\n') {
        Some(pos) => prefix[pos + 1..].chars().count() + 1,
        None => prefix.chars().count() + 1,
    };
    (line, col)
}

/// Sidecar TOML source-location index built directly from `toml::Spanned`
/// byte spans so bare, single-quoted, double-quoted, Unicode-escaped, dotted,
/// and implicit-parent TOML declarations retain exact `(line, col)` spans (R3-5).
#[derive(Debug, Clone, Default)]
pub struct SourceMap {
    file: String,
    entries: BTreeMap<String, (usize, usize)>,
}

impl SourceMap {
    pub fn from_toml(file: impl Into<String>, src: &str) -> Self {
        let file = file.into();
        let mut entries = BTreeMap::new();
        if let Ok(root) = toml::from_str::<SpannedNode>(src) {
            index_node(src, "", &root, &mut entries);
        }
        Self { file, entries }
    }

    pub fn file(&self) -> &str {
        &self.file
    }

    pub fn span_for(&self, key: &str, owner: Option<&str>, label: Option<&str>) -> Span {
        let (line, col) = self.entries.get(key).copied().unwrap_or((1, 1));
        Span {
            file: self.file.clone(),
            line,
            col,
            owner: owner.map(ToString::to_string),
            label: label.map(redact_secrets_in_text),
        }
    }

    pub fn has_key(&self, key: &str) -> bool {
        self.entries.contains_key(key)
    }
}

enum SpannedNode {
    Table(Vec<(toml::Spanned<String>, SpannedNode)>),
    Array(Vec<SpannedNode>),
    Str(String),
    Other,
}

impl<'de> Deserialize<'de> for SpannedNode {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(SpannedNodeVisitor)
    }
}

struct SpannedNodeVisitor;

impl<'de> Visitor<'de> for SpannedNodeVisitor {
    type Value = SpannedNode;

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("any TOML value")
    }

    fn visit_bool<E>(self, _: bool) -> Result<Self::Value, E> {
        Ok(SpannedNode::Other)
    }
    fn visit_i64<E>(self, _: i64) -> Result<Self::Value, E> {
        Ok(SpannedNode::Other)
    }
    fn visit_u64<E>(self, _: u64) -> Result<Self::Value, E> {
        Ok(SpannedNode::Other)
    }
    fn visit_f64<E>(self, _: f64) -> Result<Self::Value, E> {
        Ok(SpannedNode::Other)
    }
    fn visit_str<E>(self, v: &str) -> Result<Self::Value, E> {
        Ok(SpannedNode::Str(v.to_string()))
    }
    fn visit_string<E>(self, v: String) -> Result<Self::Value, E> {
        Ok(SpannedNode::Str(v))
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        let mut items = Vec::new();
        while let Some(elem) = seq.next_element::<SpannedNode>()? {
            items.push(elem);
        }
        Ok(SpannedNode::Array(items))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let mut pairs = Vec::new();
        while let Some(key) = map.next_key::<toml::Spanned<String>>()? {
            let val = map.next_value::<SpannedNode>()?;
            pairs.push((key, val));
        }
        Ok(SpannedNode::Table(pairs))
    }
}

fn first_span_start(node: &SpannedNode) -> Option<usize> {
    match node {
        SpannedNode::Table(pairs) => pairs.iter().map(|(k, _)| k.span().start).min(),
        SpannedNode::Array(elems) => elems.iter().filter_map(first_span_start).min(),
        SpannedNode::Str(_) | SpannedNode::Other => None,
    }
}

fn index_node(
    src: &str,
    prefix: &str,
    node: &SpannedNode,
    entries: &mut BTreeMap<String, (usize, usize)>,
) {
    match node {
        SpannedNode::Table(pairs) => {
            for (k, v) in pairs {
                let full_key = if prefix.is_empty() {
                    k.get_ref().clone()
                } else {
                    format!("{prefix}.{}", k.get_ref())
                };
                let loc = byte_offset_to_line_col(src, k.span().start);
                entries.entry(full_key.clone()).or_insert(loc);
                index_node(src, &full_key, v, entries);
            }
        }
        SpannedNode::Array(elems) => {
            for (idx, elem) in elems.iter().enumerate() {
                let elem_key = format!("{prefix}[{idx}]");
                let loc = first_span_start(elem)
                    .map(|off| byte_offset_to_line_col(src, off))
                    .unwrap_or_else(|| entries.get(prefix).copied().unwrap_or((1, 1)));
                entries.entry(elem_key.clone()).or_insert(loc);
                if let SpannedNode::Table(pairs) = elem
                    && let Some((_, name_val)) = pairs.iter().find(|(k, _)| k.get_ref() == "name")
                    && let SpannedNode::Str(name_str) = name_val
                {
                    entries.entry(format!("{prefix}.{name_str}")).or_insert(loc);
                }
                index_node(src, &elem_key, elem, entries);
            }
        }
        SpannedNode::Str(_) | SpannedNode::Other => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn source_map_indexes_quoted_unicode_and_dotted_toml_keys() {
        let src = include_str!("../../../fixtures/m1-host.toml");
        let map = SourceMap::from_toml("fixtures/m1-host.toml", src);
        assert!(map.has_key("schema"));
        assert!(map.has_key("host.target"));
        assert!(map.has_key("accounts.users.dev"));
        assert!(map.has_key("modules.app_service.message"));
        assert!(map.has_key("runner[0]"));
        assert!(map.has_key("runner[5]"));
        assert!(map.has_key("runner.host-actions-runner"));
        assert!(map.has_key("runner.career-actions-runner"));

        // Single-quoted, Unicode-escaped double-quoted, and dotted implicit-parent keys (R3-5).
        let tricky = "\
accounts.users.'ci-a' = { uid = 2001 }
accounts.users.\"\\u0063i-b\" = { uid = 2001 }
[accounts.'groups']
'ci' = 2001
";
        let qmap = SourceMap::from_toml("tricky.toml", tricky);
        assert_eq!(qmap.span_for("accounts.users.ci-a", None, None).line, 1);
        assert_eq!(qmap.span_for("accounts.users.ci-b", None, None).line, 2);
        assert_eq!(qmap.span_for("accounts.groups.ci", None, None).line, 4);

        assert_eq!(byte_offset_to_line_col("abc\ndef\nghi", 5), (2, 2));
        let red = redact_secrets_in_text("bad value 'AGE-SECRET-KEY-1FOOBAR' here");
        assert!(!red.contains("AGE-SECRET-KEY"));
        assert!(!red.contains("1FOOBAR"));
    }
}
