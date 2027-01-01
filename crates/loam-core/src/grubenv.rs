//! Single owner of strict 1024-byte GRUB Environment Block (`grubenv`)
//! parsing, validation, and atomic durable persistence (`M3_SPEC.md` §6.2).
//!
//! Never invokes `grub-editenv` in place, eliminating the mid-write 0-byte
//! truncation race on signal interruption.

use std::collections::BTreeMap;
use std::path::Path;

use anyhow::{Context, Result};
use thiserror::Error;

use crate::durable::{read_confined_root_owned_file_under, write_atomic_durable_no_chmod_under};

pub const GRUBENV_LEN: usize = 1024;
pub const GRUBENV_HEADER: &str = "# GRUB Environment Block\n";
pub const GRUBENV_NEXT_ENTRY_KEY: &str = "next_entry";

#[derive(Debug, Error, PartialEq, Eq)]
pub enum GrubEnvError {
    #[error("E_GRUBENV_CORRUPT: {0}")]
    Corrupt(String),
    #[error("E_GRUBENV_OVERFLOW: encoded block requires {needed} bytes (limit {limit})")]
    Overflow { needed: usize, limit: usize },
    #[error("invalid grubenv key '{0}'")]
    InvalidKey(String),
    #[error("invalid grubenv value for '{0}'")]
    InvalidValue(String),
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GrubEnv {
    entries: BTreeMap<String, String>,
}

impl GrubEnv {
    pub fn new() -> Self {
        Self::default()
    }

    /// Parses and strictly validates an exact 1024-byte GRUB Environment Block.
    pub fn parse(bytes: &[u8]) -> std::result::Result<Self, GrubEnvError> {
        if bytes.len() != GRUBENV_LEN {
            return Err(GrubEnvError::Corrupt(format!(
                "grubenv length {} != required {GRUBENV_LEN}",
                bytes.len()
            )));
        }
        let header = GRUBENV_HEADER.as_bytes();
        if !bytes.starts_with(header) {
            return Err(GrubEnvError::Corrupt(
                "missing '# GRUB Environment Block\\n' header".into(),
            ));
        }
        let mut entries = BTreeMap::new();
        let mut pos = header.len();
        while pos < GRUBENV_LEN {
            if bytes[pos] == b'#' {
                if bytes[pos..].iter().all(|&b| b == b'#') {
                    return Ok(Self { entries });
                }
                return Err(GrubEnvError::Corrupt(format!(
                    "non-'#' byte in grubenv padding starting at offset {pos}"
                )));
            }
            let rel_nl = bytes[pos..]
                .iter()
                .position(|&b| b == b'\n')
                .ok_or_else(|| {
                    GrubEnvError::Corrupt(format!("unterminated entry at offset {pos}"))
                })?;
            let line = std::str::from_utf8(&bytes[pos..pos + rel_nl])
                .map_err(|_| GrubEnvError::Corrupt(format!("non-UTF-8 entry at offset {pos}")))?;
            let (key, val) = line.split_once('=').ok_or_else(|| {
                GrubEnvError::Corrupt(format!("entry missing '=' at offset {pos}"))
            })?;
            validate_grubenv_key(key)?;
            validate_grubenv_value(key, val)?;
            if entries.insert(key.to_string(), val.to_string()).is_some() {
                return Err(GrubEnvError::Corrupt(format!(
                    "duplicate grubenv key '{key}'"
                )));
            }
            pos += rel_nl + 1;
        }
        Ok(Self { entries })
    }

    /// Encodes the environment block into a strict 1024-byte `#`-padded buffer.
    pub fn encode(&self) -> std::result::Result<[u8; GRUBENV_LEN], GrubEnvError> {
        let mut buf = [b'#'; GRUBENV_LEN];
        let header = GRUBENV_HEADER.as_bytes();
        buf[..header.len()].copy_from_slice(header);
        let mut pos = header.len();
        for (key, val) in &self.entries {
            validate_grubenv_key(key)?;
            validate_grubenv_value(key, val)?;
            let needed = pos + key.len() + 1 + val.len() + 1;
            if needed > GRUBENV_LEN {
                return Err(GrubEnvError::Overflow {
                    needed,
                    limit: GRUBENV_LEN,
                });
            }
            buf[pos..pos + key.len()].copy_from_slice(key.as_bytes());
            pos += key.len();
            buf[pos] = b'=';
            pos += 1;
            buf[pos..pos + val.len()].copy_from_slice(val.as_bytes());
            pos += val.len();
            buf[pos] = b'\n';
            pos += 1;
        }
        Ok(buf)
    }

    pub fn entries(&self) -> &BTreeMap<String, String> {
        &self.entries
    }

    pub fn get(&self, key: &str) -> Option<&str> {
        self.entries.get(key).map(String::as_str)
    }

    pub fn set(
        &mut self,
        key: impl Into<String>,
        val: impl Into<String>,
    ) -> std::result::Result<(), GrubEnvError> {
        let key = key.into();
        let val = val.into();
        validate_grubenv_key(&key)?;
        validate_grubenv_value(&key, &val)?;
        let prev = self.entries.insert(key.clone(), val);
        // Verify resulting block fits within 1024 bytes immediately; roll back on overflow.
        if let Err(err) = self.encode() {
            match prev {
                Some(old) => {
                    self.entries.insert(key, old);
                }
                None => {
                    self.entries.remove(&key);
                }
            }
            return Err(err);
        }
        Ok(())
    }

    pub fn remove(&mut self, key: &str) -> Option<String> {
        self.entries.remove(key)
    }

    /// Returns non-empty `next_entry` if armed.
    pub fn next_entry(&self) -> Option<&str> {
        self.get(GRUBENV_NEXT_ENTRY_KEY).filter(|v| !v.is_empty())
    }

    pub fn set_next_entry(
        &mut self,
        entry_id: impl Into<String>,
    ) -> std::result::Result<(), GrubEnvError> {
        let entry_id = entry_id.into();
        if entry_id.is_empty() {
            return Err(GrubEnvError::InvalidValue(GRUBENV_NEXT_ENTRY_KEY.into()));
        }
        self.set(GRUBENV_NEXT_ENTRY_KEY, entry_id)
    }

    pub fn clear_next_entry(&mut self) {
        self.entries.remove(GRUBENV_NEXT_ENTRY_KEY);
    }
}

/// Reads and validates a confined root-owned `grubenv` file under `esp_root`.
pub fn read_grubenv_confined(esp_root: &Path, rel: &Path) -> Result<GrubEnv> {
    let raw = read_confined_root_owned_file_under(esp_root, rel)
        .with_context(|| format!("reading confined grubenv {}", rel.display()))?;
    GrubEnv::parse(&raw).map_err(Into::into)
}

/// Atomically and durably writes a validated 1024-byte `grubenv` under
/// `esp_root` via temp-write + `fsync` + `renameat` + parent-dir `fsync`.
pub fn write_grubenv_atomic(esp_root: &Path, rel: &Path, env: &GrubEnv) -> Result<()> {
    let encoded = env.encode()?;
    write_atomic_durable_no_chmod_under(esp_root, rel, &encoded)
        .with_context(|| format!("writing atomic durable grubenv {}", rel.display()))
}

fn validate_grubenv_key(key: &str) -> std::result::Result<(), GrubEnvError> {
    if key.is_empty() || !key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
        return Err(GrubEnvError::InvalidKey(key.to_string()));
    }
    Ok(())
}

fn validate_grubenv_value(key: &str, val: &str) -> std::result::Result<(), GrubEnvError> {
    if !val
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':' | b'/'))
    {
        return Err(GrubEnvError::InvalidValue(key.to_string()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_empty_and_next_entry_strict_1024_bytes() {
        let mut env = GrubEnv::new();
        let empty = env.encode().unwrap();
        assert_eq!(empty.len(), GRUBENV_LEN);
        assert_eq!(GrubEnv::parse(&empty).unwrap().next_entry(), None);

        let entry_id = format!("loam-boot-{}", "a".repeat(64));
        env.set_next_entry(&entry_id).unwrap();
        let armed = env.encode().unwrap();
        assert_eq!(armed.len(), GRUBENV_LEN);
        let parsed = GrubEnv::parse(&armed).unwrap();
        assert_eq!(parsed.next_entry(), Some(entry_id.as_str()));

        // Clearing next_entry restores clean empty block.
        env.clear_next_entry();
        assert_eq!(env.encode().unwrap(), empty);
    }

    #[test]
    fn accepts_grub_cleared_empty_next_entry_assignment() {
        // GRUB `set next_entry=""; save_env next_entry` may leave `next_entry=\n`.
        let mut buf = [b'#'; GRUBENV_LEN];
        let content = b"# GRUB Environment Block\nnext_entry=\n";
        buf[..content.len()].copy_from_slice(content);
        let parsed = GrubEnv::parse(&buf).unwrap();
        assert_eq!(parsed.next_entry(), None);
        assert_eq!(parsed.get("next_entry"), Some(""));
    }

    #[test]
    fn rejects_corrupt_truncated_or_overflowing_blocks() {
        assert!(matches!(GrubEnv::parse(&[]), Err(GrubEnvError::Corrupt(_))));
        assert!(matches!(
            GrubEnv::parse(&[b'#'; 1023]),
            Err(GrubEnvError::Corrupt(_))
        ));
        assert!(matches!(
            GrubEnv::parse(&[b'#'; 1025]),
            Err(GrubEnvError::Corrupt(_))
        ));

        let mut bad_pad = GrubEnv::new().encode().unwrap();
        bad_pad[1020] = b'X';
        assert!(matches!(
            GrubEnv::parse(&bad_pad),
            Err(GrubEnvError::Corrupt(_))
        ));

        let mut dup = [b'#'; GRUBENV_LEN];
        let raw = b"# GRUB Environment Block\nnext_entry=a\nnext_entry=b\n";
        dup[..raw.len()].copy_from_slice(raw);
        assert!(matches!(
            GrubEnv::parse(&dup),
            Err(GrubEnvError::Corrupt(_))
        ));

        let mut env = GrubEnv::new();
        env.set("next_entry", "good").unwrap();
        assert!(matches!(
            env.set("next_entry", "x".repeat(1000)),
            Err(GrubEnvError::Overflow { .. })
        ));
        assert_eq!(env.get("next_entry"), Some("good"));
        assert!(matches!(
            env.set("bad-key", "ok"),
            Err(GrubEnvError::InvalidKey(_))
        ));
        assert!(matches!(
            env.set("next_entry", "bad\nline"),
            Err(GrubEnvError::InvalidValue(_))
        ));
    }
}
