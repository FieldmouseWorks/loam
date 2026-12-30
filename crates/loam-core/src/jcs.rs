use std::collections::BTreeSet;
use std::fmt;

use anyhow::{Result, bail};
use serde::Serialize;
use serde::de::{self, DeserializeSeed, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::Value;

/// Rejects any JSON input containing duplicate keys in any object (at any
/// nesting depth) or trailing non-whitespace tokens.
pub fn reject_duplicate_json_keys(input: &[u8]) -> Result<()> {
    let mut de = serde_json::Deserializer::from_slice(input);
    DupCheckSeed
        .deserialize(&mut de)
        .map_err(|e| anyhow::anyhow!("JSON duplicate-key/syntax check failed: {e}"))?;
    de.end()
        .map_err(|e| anyhow::anyhow!("trailing data after JSON value: {e}"))?;
    Ok(())
}

struct DupCheckSeed;

impl<'de> DeserializeSeed<'de> for DupCheckSeed {
    type Value = ();

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        deserializer.deserialize_any(DupCheckVisitor)
    }
}

struct DupCheckVisitor;

impl<'de> Visitor<'de> for DupCheckVisitor {
    type Value = ();

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("any valid JSON value without duplicate object keys")
    }

    fn visit_bool<E: de::Error>(self, _: bool) -> Result<(), E> {
        Ok(())
    }
    fn visit_i64<E: de::Error>(self, _: i64) -> Result<(), E> {
        Ok(())
    }
    fn visit_u64<E: de::Error>(self, _: u64) -> Result<(), E> {
        Ok(())
    }
    fn visit_f64<E: de::Error>(self, _: f64) -> Result<(), E> {
        Ok(())
    }
    fn visit_str<E: de::Error>(self, _: &str) -> Result<(), E> {
        Ok(())
    }
    fn visit_unit<E: de::Error>(self) -> Result<(), E> {
        Ok(())
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
        while seq.next_element_seed(DupCheckSeed)?.is_some() {}
        Ok(())
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        let mut seen = BTreeSet::new();
        while let Some(key) = map.next_key::<String>()? {
            if !seen.insert(key.clone()) {
                return Err(de::Error::custom(format!("duplicate JSON key '{key}'")));
            }
            map.next_value_seed(DupCheckSeed)?;
        }
        Ok(())
    }
}

/// Serializes `value` canonically per RFC 8785 (JSON Canonicalization Scheme).
///
/// Object keys are sorted by UTF-16 code unit order (RFC 8785 §3.2.3), strings
/// are minimally escaped per RFC 8785 §3.2.2.2, and floating-point numbers are
/// rejected because loam manifests use integer/string schemas exclusively.
pub fn to_jcs_bytes<T: Serialize>(value: &T) -> Result<Vec<u8>> {
    let val = serde_json::to_value(value)?;
    let mut out = Vec::new();
    write_jcs_value(&val, &mut out)?;
    Ok(out)
}

/// Maximum IEEE-754 safe integer for RFC 8785 (JCS) interoperability (`2^53 - 1`).
pub const JCS_MAX_SAFE_INT: i64 = (1i64 << 53) - 1;
/// Minimum IEEE-754 safe integer for RFC 8785 (JCS) interoperability (`-(2^53 - 1)`).
pub const JCS_MIN_SAFE_INT: i64 = -JCS_MAX_SAFE_INT;

fn write_jcs_value(val: &Value, out: &mut Vec<u8>) -> Result<()> {
    match val {
        Value::Null => out.extend_from_slice(b"null"),
        Value::Bool(true) => out.extend_from_slice(b"true"),
        Value::Bool(false) => out.extend_from_slice(b"false"),
        Value::Number(num) => {
            if let Some(i) = num.as_i64() {
                if !(JCS_MIN_SAFE_INT..=JCS_MAX_SAFE_INT).contains(&i) {
                    bail!(
                        "integer {i} exceeds RFC 8785 interoperable safe range [{JCS_MIN_SAFE_INT}, {JCS_MAX_SAFE_INT}]"
                    );
                }
                out.extend_from_slice(i.to_string().as_bytes());
            } else if let Some(u) = num.as_u64() {
                if u > JCS_MAX_SAFE_INT as u64 {
                    bail!(
                        "integer {u} exceeds RFC 8785 interoperable safe range [0, {JCS_MAX_SAFE_INT}]"
                    );
                }
                out.extend_from_slice(u.to_string().as_bytes());
            } else {
                bail!("floating-point numbers are not permitted in canonical loam manifests");
            }
        }
        Value::String(s) => write_jcs_string(s, out),
        Value::Array(items) => {
            out.push(b'[');
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push(b',');
                }
                write_jcs_value(item, out)?;
            }
            out.push(b']');
        }
        Value::Object(map) => {
            let mut entries: Vec<(&String, &Value)> = map.iter().collect();
            entries.sort_by(|(a, _), (b, _)| a.encode_utf16().cmp(b.encode_utf16()));
            out.push(b'{');
            for (idx, (k, v)) in entries.into_iter().enumerate() {
                if idx > 0 {
                    out.push(b',');
                }
                write_jcs_string(k, out);
                out.push(b':');
                write_jcs_value(v, out)?;
            }
            out.push(b'}');
        }
    }
    Ok(())
}

fn write_jcs_string(s: &str, out: &mut Vec<u8>) {
    out.push(b'"');
    for ch in s.chars() {
        match ch {
            '"' => out.extend_from_slice(b"\\\""),
            '\\' => out.extend_from_slice(b"\\\\"),
            '\u{0008}' => out.extend_from_slice(b"\\b"),
            '\u{000C}' => out.extend_from_slice(b"\\f"),
            '\n' => out.extend_from_slice(b"\\n"),
            '\r' => out.extend_from_slice(b"\\r"),
            '\t' => out.extend_from_slice(b"\\t"),
            c if (c as u32) < 0x20 => {
                let code = c as u32;
                let esc = format!("\\u{code:04x}");
                out.extend_from_slice(esc.as_bytes());
            }
            c => {
                let mut buf = [0u8; 4];
                out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
            }
        }
    }
    out.push(b'"');
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn jcs_sorts_keys_by_utf16_order_per_rfc8785() {
        // RFC 8785 §3.2.3: U+10000 encodes as surrogate pair [0xD800, 0xDC00],
        // which sorts BEFORE U+E000 [0xE000] in UTF-16 even though U+E000 < U+10000 in UTF-8.
        let val = json!({
            "\u{E000}": "pua",
            "\u{10000}": "astral",
            "b": 2,
            "a": 1
        });
        let bytes = to_jcs_bytes(&val).unwrap();
        let text = String::from_utf8(bytes).unwrap();
        assert_eq!(
            text,
            "{\"a\":1,\"b\":2,\"\u{10000}\":\"astral\",\"\u{E000}\":\"pua\"}"
        );
    }

    #[test]
    fn rejects_duplicate_keys_at_root_and_nested_objects() {
        assert!(reject_duplicate_json_keys(br#"{"a":1,"b":2}"#).is_ok());
        assert!(reject_duplicate_json_keys(br#"{"a":1,"a":2}"#).is_err());
        assert!(reject_duplicate_json_keys(br#"{"outer":{"k":1,"k":2}}"#).is_err());
        assert!(reject_duplicate_json_keys(br#"{"a":1} trailing"#).is_err());
    }

    #[test]
    fn rejects_non_interoperable_jcs_integers_and_floats() {
        assert!(to_jcs_bytes(&json!({"ok": JCS_MAX_SAFE_INT})).is_ok());
        assert!(to_jcs_bytes(&json!({"ok": JCS_MIN_SAFE_INT})).is_ok());
        assert!(to_jcs_bytes(&json!({"too_big": (1u64 << 53)})).is_err());
        assert!(to_jcs_bytes(&json!({"too_small": -(1i64 << 53)})).is_err());
        assert!(to_jcs_bytes(&json!({"float": 1.5})).is_err());
    }
}
