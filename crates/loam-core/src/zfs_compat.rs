//! Single owner of OpenZFS `I9` pool-feature safety verification and
//! source-derived feature manifest extraction (`M3_SPEC.md` §3.2–§3.3,
//! `S11`, `R2-10`).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::disk::validate_feature_guid;

pub const ZFS_FEATURES_SCHEMA: u32 = 1;
pub const ZFS_FEATURES_USR_REL: &str = "share/loam/zfs-features.json";

/// Single-owner OpenZFS `./configure` flags shared by host `base` cache
/// fingerprinting (`crates/loam/src/cache.rs`) and the disposable KVM builder
/// (`crates/loam-agent/src/openzfs.rs`) so build inputs and cache keys never
/// drift (`I1`, `M3_SPEC.md` §3.2).
pub const OPENZFS_CONFIGURE_FLAGS: &[&str] = &[
    "--prefix=/usr",
    "--sysconfdir=/etc",
    "--localstatedir=/var",
    "--sbindir=/usr/bin",
    "--libdir=/usr/lib",
    "--libexecdir=/usr/lib/zfs",
    "--with-udevdir=/usr/lib/udev",
    "--with-systemdunitdir=/usr/lib/systemd/system",
    "--with-systemdpresetdir=/usr/lib/systemd/system-preset",
    "--with-systemdgeneratordir=/usr/lib/systemd/system-generators",
    "--with-systemdmodulesloaddir=/usr/lib/modules-load.d",
    "--with-mounthelperdir=/usr/bin",
    "--with-config=all",
    "--enable-systemd",
    "--disable-sysvinit",
    "--disable-pyzfs",
    "--disable-static",
    "--disable-rpath",
];

/// Single-owner OpenZFS deterministic build environment and compression inputs
/// shared by host `base` fingerprinting (`crates/loam/src/cache.rs`) and the
/// disposable KVM builder (`crates/loam-agent/src/openzfs.rs`, `S4`, `I1`).
pub const OPENZFS_DETERMINISTIC_ENV: &[(&str, &str)] = &[
    ("LC_ALL", "C"),
    ("TZ", "UTC"),
    ("SOURCE_DATE_EPOCH", "0"),
    ("ZERO_AR_DATE", "1"),
    ("KBUILD_BUILD_TIMESTAMP", "Thu Jan 1 00:00:00 UTC 1970"),
    ("KBUILD_BUILD_USER", "loam"),
    ("KBUILD_BUILD_HOST", "loam"),
    (
        "CFLAGS",
        "-O2 -g0 -ffile-prefix-map=/build/zfs-src=. -fdebug-prefix-map=/build/zfs-src=. -fmacro-prefix-map=/build/zfs-src=.",
    ),
    ("LDFLAGS", "-Wl,--build-id=none"),
    (
        "KCFLAGS",
        "-ffile-prefix-map=/build/zfs-src=. -fdebug-prefix-map=/build/zfs-src=.",
    ),
];
pub const OPENZFS_MODULE_ZSTD_ARGS: &[&str] = &["-T1", "-9"];

/// Canonical OpenZFS feature manifest written at `/usr/share/loam/zfs-features.json`
/// inside finalized `base` (and inside rescue initrd), derived mechanically
/// from the locked OpenZFS `zfeature_common.c` and `compatibility.d/` profiles.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ZfsFeaturesManifest {
    pub schema: u32,
    pub openzfs_version: String,
    pub kernel_release: String,
    /// Features this OpenZFS build can import read-write (`short_name -> canonical_guid`).
    pub supported_rw_features: BTreeMap<String, String>,
    /// Subset of features marked `ZFEATURE_FLAG_READONLY_COMPAT` (`short_name -> canonical_guid`).
    pub supported_ro_features: BTreeMap<String, String>,
    /// Compatibility profiles loaded from `compatibility.d/` (`profile_name -> set of short_names`).
    pub compatibility_profiles: BTreeMap<String, BTreeSet<String>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PoolFeatureState {
    Disabled,
    Enabled,
    Active,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnsupportedFeatureState {
    Inactive,
    Readonly,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedPoolFeatures {
    pub compatibility: Option<String>,
    pub features: BTreeMap<String, PoolFeatureState>,
    pub unsupported: BTreeMap<String, UnsupportedFeatureState>,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ZfsCompatError {
    #[error("E_ZFS_FEATURE_INCOMPATIBLE: unsupported pool feature '{guid}' ({state:?})")]
    UnsupportedFeature {
        guid: String,
        state: UnsupportedFeatureState,
    },
    #[error("E_ZFS_FEATURE_INCOMPATIBLE: pool compatibility '{observed}' != pinned '{expected}'")]
    CompatibilityProfileDrift { observed: String, expected: String },
    #[error("E_ZFS_FEATURE_INCOMPATIBLE: unknown enabled/active pool feature '{name}'")]
    UnknownPoolFeature { name: String },
    #[error(
        "E_ZFS_FEATURE_INCOMPATIBLE: pool feature '{name}' ({guid}) is outside pinned compatibility profile"
    )]
    OutOfProfileFeature { name: String, guid: String },
    #[error(
        "E_ZFS_FEATURE_INCOMPATIBLE: kernel '{kernel_label}' lacks RW support for enabled/active feature '{name}' ({guid})"
    )]
    MissingKernelSupport {
        kernel_label: String,
        name: String,
        guid: String,
    },
    #[error("invalid zpool property output: {0}")]
    ParseError(String),
}

impl ZfsFeaturesManifest {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.schema == ZFS_FEATURES_SCHEMA,
            "unsupported zfs-features.json schema {} (expected {ZFS_FEATURES_SCHEMA})",
            self.schema
        );
        ensure!(
            !self.openzfs_version.is_empty() && !self.kernel_release.is_empty(),
            "zfs-features.json openzfs_version and kernel_release must not be empty"
        );
        ensure!(
            !self.supported_rw_features.is_empty(),
            "zfs-features.json supported_rw_features must not be empty"
        );
        for (name, guid) in &self.supported_rw_features {
            validate_feature_name(name)?;
            validate_feature_guid(guid)?;
        }
        for (name, guid) in &self.supported_ro_features {
            validate_feature_name(name)?;
            validate_feature_guid(guid)?;
            ensure!(
                self.supported_rw_features.get(name) == Some(guid),
                "supported_ro_features entry '{name}' -> '{guid}' mismatches supported_rw_features"
            );
        }
        for (profile, names) in &self.compatibility_profiles {
            ensure!(
                !profile.is_empty() && !profile.contains('/'),
                "invalid compatibility profile name '{profile}'"
            );
            for name in names {
                ensure!(
                    self.supported_rw_features.contains_key(name),
                    "compatibility profile '{profile}' references unknown feature '{name}'"
                );
            }
        }
        Ok(())
    }

    /// Resolves a named compatibility profile into its canonical OpenZFS feature GUID set.
    pub fn profile_feature_guids(&self, profile: &str) -> Result<BTreeSet<String>> {
        let names = self
            .compatibility_profiles
            .get(profile)
            .with_context(|| format!("compatibility profile '{profile}' not found in manifest"))?;
        let mut guids = BTreeSet::new();
        for name in names {
            let guid = self
                .supported_rw_features
                .get(name)
                .with_context(|| format!("profile feature '{name}' missing GUID"))?;
            guids.insert(guid.clone());
        }
        Ok(guids)
    }
}

/// Mechanically parses all `zfeature_register(...)` entries from OpenZFS's
/// `module/zcommon/zfeature_common.c`, returning `(supported_rw, supported_ro)`.
pub fn parse_zfeature_common_c(
    src: &str,
) -> Result<(BTreeMap<String, String>, BTreeMap<String, String>)> {
    let stripped = strip_c_comments(src);
    let mut rw = BTreeMap::new();
    let mut ro = BTreeMap::new();
    let needle = "zfeature_register(";
    let mut offset = 0usize;

    while let Some(rel) = stripped[offset..].find(needle) {
        let start = offset + rel + needle.len();
        let (call_body, end_pos) = extract_balanced_parens(&stripped, start)?;
        offset = end_pos;

        let args = split_c_args(call_body)?;
        // Skip the function definition itself (`spa_feature_t fid, const char *guid, ...`).
        if args.len() < 5 || !args[1].trim().starts_with('"') {
            continue;
        }
        let guid = parse_c_string_literal(args[1].trim())
            .with_context(|| format!("parsing feature GUID in zfeature_register({call_body})"))?;
        let name = parse_c_string_literal(args[2].trim())
            .with_context(|| format!("parsing feature name in zfeature_register({call_body})"))?;
        let flags = args[4].trim();
        validate_feature_name(&name)?;
        validate_feature_guid(&guid)?;
        ensure!(
            rw.insert(name.clone(), guid.clone()).is_none(),
            "duplicate zfeature_register name '{name}'"
        );
        if flags.contains("ZFEATURE_FLAG_READONLY_COMPAT") {
            ro.insert(name, guid);
        }
    }

    ensure!(
        !rw.is_empty(),
        "parsed zero zfeature_register() entries from zfeature_common.c"
    );
    Ok((rw, ro))
}

/// Builds a verified `ZfsFeaturesManifest` from the locked OpenZFS source
/// (`zfeature_common.c`) and the installed `compatibility.d/` directory.
pub fn extract_zfs_features_from_source(
    zfeature_common_c: &str,
    compat_dir: &Path,
    openzfs_version: &str,
    kernel_release: &str,
) -> Result<ZfsFeaturesManifest> {
    let (supported_rw_features, supported_ro_features) =
        parse_zfeature_common_c(zfeature_common_c)?;
    let canon_dir = fs::canonicalize(compat_dir)
        .with_context(|| format!("canonicalizing compatibility.d {}", compat_dir.display()))?;
    let mut compatibility_profiles = BTreeMap::new();

    for entry in fs::read_dir(&canon_dir)
        .with_context(|| format!("reading compatibility.d {}", canon_dir.display()))?
    {
        let entry = entry?;
        let fname = entry.file_name().to_string_lossy().into_owned();
        let path = entry.path();
        let resolved = fs::canonicalize(&path)
            .with_context(|| format!("resolving compatibility profile {}", path.display()))?;
        ensure!(
            resolved.starts_with(&canon_dir),
            "compatibility profile '{}' escapes '{}'",
            path.display(),
            canon_dir.display()
        );
        if !resolved.is_file() {
            continue;
        }
        let text = fs::read_to_string(&resolved)
            .with_context(|| format!("reading compatibility profile {}", resolved.display()))?;
        let mut features = BTreeSet::new();
        for raw_line in text.lines() {
            let line = raw_line.split('#').next().unwrap_or("").trim();
            if line.is_empty() {
                continue;
            }
            validate_feature_name(line)?;
            ensure!(
                supported_rw_features.contains_key(line),
                "compatibility profile '{fname}' lists feature '{line}' absent from zfeature_common.c"
            );
            features.insert(line.to_string());
        }
        compatibility_profiles.insert(fname, features);
    }

    let manifest = ZfsFeaturesManifest {
        schema: ZFS_FEATURES_SCHEMA,
        openzfs_version: openzfs_version.to_string(),
        kernel_release: kernel_release.to_string(),
        supported_rw_features,
        supported_ro_features,
        compatibility_profiles,
    };
    manifest.validate()?;
    Ok(manifest)
}

/// Parses `zpool get -Hp -o property,value all <pool>` output, capturing
/// `compatibility`, every `feature@<name>`, and every `unsupported@<guid>`.
pub fn parse_zpool_get_all_output(
    stdout: &str,
) -> std::result::Result<ParsedPoolFeatures, ZfsCompatError> {
    let mut compatibility = None;
    let mut features = BTreeMap::new();
    let mut unsupported = BTreeMap::new();

    for raw_line in stdout.lines() {
        let line = raw_line.trim_end_matches('\r');
        if line.is_empty() {
            continue;
        }
        let (prop, val) = line.split_once('\t').ok_or_else(|| {
            ZfsCompatError::ParseError(format!("missing tab separator in line '{line}'"))
        })?;
        if prop == "compatibility" {
            compatibility = Some(val.to_string());
        } else if let Some(name) = prop.strip_prefix("feature@") {
            let state = match val {
                "disabled" => PoolFeatureState::Disabled,
                "enabled" => PoolFeatureState::Enabled,
                "active" => PoolFeatureState::Active,
                other => {
                    return Err(ZfsCompatError::ParseError(format!(
                        "unexpected state '{other}' for feature@{name}"
                    )));
                }
            };
            features.insert(name.to_string(), state);
        } else if let Some(guid) = prop.strip_prefix("unsupported@") {
            let state = match val {
                "inactive" => UnsupportedFeatureState::Inactive,
                "readonly" => UnsupportedFeatureState::Readonly,
                other => {
                    return Err(ZfsCompatError::ParseError(format!(
                        "unexpected state '{other}' for unsupported@{guid}"
                    )));
                }
            };
            unsupported.insert(guid.to_string(), state);
        }
    }

    Ok(ParsedPoolFeatures {
        compatibility,
        features,
        unsupported,
    })
}

/// Enforces `I9` pool-feature safety across candidate, every retained fallback,
/// and signed independent rescue (`M3_SPEC.md` §3.3, `S11`, `R2-10`).
pub fn verify_pool_feature_compatibility(
    pool: &ParsedPoolFeatures,
    expected_compatibility: &str,
    pinned_profile_feature_guids: &BTreeSet<String>,
    feature_name_to_guid: &BTreeMap<String, String>,
    kernel_rw_sets: &[(&str, &BTreeMap<String, String>)],
) -> std::result::Result<(), ZfsCompatError> {
    if let Some((guid, &state)) = pool.unsupported.iter().next() {
        return Err(ZfsCompatError::UnsupportedFeature {
            guid: guid.clone(),
            state,
        });
    }

    let observed_compat = pool.compatibility.as_deref().unwrap_or("");
    if observed_compat != expected_compatibility {
        return Err(ZfsCompatError::CompatibilityProfileDrift {
            observed: observed_compat.to_string(),
            expected: expected_compatibility.to_string(),
        });
    }

    let kernel_guid_sets: Vec<(&str, BTreeSet<&str>)> = kernel_rw_sets
        .iter()
        .map(|(label, map)| (*label, map.values().map(String::as_str).collect()))
        .collect();

    for (name, &state) in &pool.features {
        if state == PoolFeatureState::Disabled {
            continue;
        }
        let Some(guid) = feature_name_to_guid.get(name) else {
            return Err(ZfsCompatError::UnknownPoolFeature { name: name.clone() });
        };
        if !pinned_profile_feature_guids.contains(guid) {
            return Err(ZfsCompatError::OutOfProfileFeature {
                name: name.clone(),
                guid: guid.clone(),
            });
        }
        for (label, supported_guids) in &kernel_guid_sets {
            if !supported_guids.contains(guid.as_str()) {
                return Err(ZfsCompatError::MissingKernelSupport {
                    kernel_label: (*label).to_string(),
                    name: name.clone(),
                    guid: guid.clone(),
                });
            }
        }
    }
    Ok(())
}

fn validate_feature_name(name: &str) -> Result<()> {
    ensure!(
        !name.is_empty()
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-')),
        "invalid OpenZFS feature name '{name}'"
    );
    Ok(())
}

fn strip_c_comments(src: &str) -> String {
    let bytes = src.as_bytes();
    let mut out = String::with_capacity(src.len());
    let mut i = 0usize;
    let mut in_str = false;
    while i < bytes.len() {
        if in_str {
            let c = bytes[i] as char;
            out.push(c);
            if bytes[i] == b'\\' && i + 1 < bytes.len() {
                i += 1;
                out.push(bytes[i] as char);
            } else if bytes[i] == b'"' {
                in_str = false;
            }
            i += 1;
            continue;
        }
        if bytes[i] == b'"' {
            in_str = true;
            out.push('"');
            i += 1;
        } else if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(bytes.len());
            out.push(' ');
        } else if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'/' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
        } else {
            out.push(bytes[i] as char);
            i += 1;
        }
    }
    out
}

fn extract_balanced_parens(src: &str, start: usize) -> Result<(&str, usize)> {
    let bytes = src.as_bytes();
    let mut depth = 1usize;
    let mut i = start;
    let mut in_str = false;
    while i < bytes.len() {
        if in_str {
            if bytes[i] == b'\\' && i + 1 < bytes.len() {
                i += 2;
                continue;
            }
            if bytes[i] == b'"' {
                in_str = false;
            }
            i += 1;
            continue;
        }
        match bytes[i] {
            b'"' => in_str = true,
            b'(' => depth += 1,
            b')' => {
                depth -= 1;
                if depth == 0 {
                    return Ok((&src[start..i], i + 1));
                }
            }
            _ => {}
        }
        i += 1;
    }
    bail!("unterminated zfeature_register(...) call")
}

fn split_c_args(body: &str) -> Result<Vec<&str>> {
    let bytes = body.as_bytes();
    let mut parts = Vec::new();
    let mut start = 0usize;
    let mut depth = 0usize;
    let mut in_str = false;
    let mut i = 0usize;
    while i < bytes.len() {
        if in_str {
            if bytes[i] == b'\\' && i + 1 < bytes.len() {
                i += 2;
                continue;
            }
            if bytes[i] == b'"' {
                in_str = false;
            }
            i += 1;
            continue;
        }
        match bytes[i] {
            b'"' => in_str = true,
            b'(' => depth += 1,
            b')' => depth = depth.saturating_sub(1),
            b',' if depth == 0 => {
                parts.push(&body[start..i]);
                start = i + 1;
            }
            _ => {}
        }
        i += 1;
    }
    parts.push(&body[start..]);
    Ok(parts)
}

fn parse_c_string_literal(raw: &str) -> Result<String> {
    let mut out = String::new();
    let bytes = raw.as_bytes();
    let mut i = 0usize;
    let mut saw_quote = false;
    while i < bytes.len() {
        if bytes[i].is_ascii_whitespace() {
            i += 1;
            continue;
        }
        ensure!(bytes[i] == b'"', "expected C string literal, got '{raw}'");
        saw_quote = true;
        i += 1;
        while i < bytes.len() && bytes[i] != b'"' {
            if bytes[i] == b'\\' && i + 1 < bytes.len() {
                i += 1;
            }
            out.push(bytes[i] as char);
            i += 1;
        }
        ensure!(
            i < bytes.len() && bytes[i] == b'"',
            "unterminated C string literal '{raw}'"
        );
        i += 1;
    }
    ensure!(saw_quote, "empty C string literal '{raw}'");
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_ZFEATURE_C: &str = r#"
void zfeature_register(spa_feature_t fid, const char *guid, const char *name,
    const char *desc, zfeature_flags_t flags, zfeature_type_t type,
    const spa_feature_t *deps,
    const struct zfs_mod_supported_features *sfeatures) {}

void init_features(void) {
    zfeature_register(SPA_FEATURE_ASYNC_DESTROY,
        "com.delphix:async_destroy", "async_destroy",
        "Destroy filesystems asynchronously.",
        ZFEATURE_FLAG_READONLY_COMPAT, ZFEATURE_TYPE_BOOLEAN, NULL, sfeatures);

    zfeature_register(SPA_FEATURE_ZSTD_COMPRESS,
        "org.freebsd:zstd_compress", "zstd_compress",
        "zstd compression algorithm support.",
        ZFEATURE_FLAG_PER_DATASET, ZFEATURE_TYPE_BOOLEAN, NULL, sfeatures);

    zfeature_register(SPA_FEATURE_DYNAMIC_GANG_HEADER,
        "com.klarasystems:dynamic_gang_header", "dynamic_gang_header",
        "Dynamic gang header.",
        0, ZFEATURE_TYPE_BOOLEAN, NULL, sfeatures);
}
"#;

    #[test]
    fn parses_zfeature_common_c_guids_and_ro_flags() {
        let (rw, ro) = parse_zfeature_common_c(SAMPLE_ZFEATURE_C).unwrap();
        assert_eq!(rw.len(), 3);
        assert_eq!(
            rw.get("zstd_compress").map(String::as_str),
            Some("org.freebsd:zstd_compress")
        );
        assert_eq!(
            ro.get("async_destroy").map(String::as_str),
            Some("com.delphix:async_destroy")
        );
        assert!(!ro.contains_key("zstd_compress"));
    }

    #[test]
    fn verifies_pool_features_and_rejects_unsupported_drift_and_missing_kernel() {
        let (rw, _) = parse_zfeature_common_c(SAMPLE_ZFEATURE_C).unwrap();
        let profile_guids = BTreeSet::from([
            "com.delphix:async_destroy".into(),
            "org.freebsd:zstd_compress".into(),
        ]);
        let good_out = "\
compatibility\topenzfs-2.2-linux
feature@async_destroy\tenabled
feature@zstd_compress\tactive
feature@dynamic_gang_header\tdisabled
";
        let parsed = parse_zpool_get_all_output(good_out).unwrap();
        verify_pool_feature_compatibility(
            &parsed,
            "openzfs-2.2-linux",
            &profile_guids,
            &rw,
            &[("candidate", &rw), ("fallback", &rw), ("rescue", &rw)],
        )
        .unwrap();

        // Inactive unsupported@ feature must fail closed (S11).
        let unsup = parse_zpool_get_all_output(
            "compatibility\topenzfs-2.2-linux\nunsupported@com.future:new_feat\tinactive\n",
        )
        .unwrap();
        assert_eq!(
            verify_pool_feature_compatibility(
                &unsup,
                "openzfs-2.2-linux",
                &profile_guids,
                &rw,
                &[("candidate", &rw)],
            ),
            Err(ZfsCompatError::UnsupportedFeature {
                guid: "com.future:new_feat".into(),
                state: UnsupportedFeatureState::Inactive,
            })
        );

        // Pool compatibility profile drift must fail closed (R2-10).
        let drifted =
            parse_zpool_get_all_output("compatibility\toff\nfeature@zstd_compress\tactive\n")
                .unwrap();
        assert_eq!(
            verify_pool_feature_compatibility(
                &drifted,
                "openzfs-2.2-linux",
                &profile_guids,
                &rw,
                &[("candidate", &rw)],
            ),
            Err(ZfsCompatError::CompatibilityProfileDrift {
                observed: "off".into(),
                expected: "openzfs-2.2-linux".into(),
            })
        );

        // Enabled feature outside pinned profile fails closed even if kernel supports it.
        let out_of_prof = parse_zpool_get_all_output(
            "compatibility\topenzfs-2.2-linux\nfeature@dynamic_gang_header\tenabled\n",
        )
        .unwrap();
        assert_eq!(
            verify_pool_feature_compatibility(
                &out_of_prof,
                "openzfs-2.2-linux",
                &profile_guids,
                &rw,
                &[("candidate", &rw)],
            ),
            Err(ZfsCompatError::OutOfProfileFeature {
                name: "dynamic_gang_header".into(),
                guid: "com.klarasystems:dynamic_gang_header".into(),
            })
        );

        // Missing RW support in rescue fails closed (I9).
        let mut old_rescue = rw.clone();
        old_rescue.remove("zstd_compress");
        assert_eq!(
            verify_pool_feature_compatibility(
                &parsed,
                "openzfs-2.2-linux",
                &profile_guids,
                &rw,
                &[("candidate", &rw), ("rescue", &old_rescue)],
            ),
            Err(ZfsCompatError::MissingKernelSupport {
                kernel_label: "rescue".into(),
                name: "zstd_compress".into(),
                guid: "org.freebsd:zstd_compress".into(),
            })
        );
    }
}
