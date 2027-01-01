//! Single owner of deterministic hardened hybrid BIOS+UEFI `grub.cfg`
//! rendering and verification (`M3_SPEC.md` §6.1–§6.2, `S5`, `R3-7`).

use std::collections::BTreeSet;

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};

use crate::disk::{StoreBackend, validate_pool_name};
use crate::seed::strip_digest_prefix;

pub const GRUB_CFG_FORMAT: u32 = 2;
pub const GRUB_RESCUE_ENTRY_ID: &str = "loam-rescue";
pub const DEFAULT_GRUB_TIMEOUT_SECS: u32 = 3;

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct GrubBootEntry {
    /// Complete `"sha256:<64-hex>"` boot deployment identity.
    pub boot_id: String,
    /// Human-readable role tag (e.g. `"confirmed"`, `"fallback"`, `"pinned"`, `"staged"`).
    pub role_label: String,
    /// True when the signed Seed for this `boot_id` pins `products.base.microcode_sha256`.
    pub has_microcode: bool,
}

/// Complete deterministic input set for `grub.cfg` rendering (`R3-7`), sourced
/// strictly from `authorized.json`, authenticated `boot-identity.json`,
/// resolved signed Seed metadata, and signed `rescue-manifest.json`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrubCfgInputs {
    pub host: String,
    pub pool_name: String,
    pub store_backend: StoreBackend,
    pub default_boot_id: String,
    pub entries: Vec<GrubBootEntry>,
    pub rescue_has_microcode: bool,
    pub timeout_secs: u32,
}

/// Formats the canonical GRUB `--id` for a `boot_id` (`"sha256:<hex>"` -> `"loam-boot-<hex>"`).
pub fn grub_entry_id_for_boot(boot_id: &str) -> Result<String> {
    let hex = strip_digest_prefix(boot_id, "sha256:")
        .with_context(|| format!("invalid boot_id '{boot_id}' for GRUB entry ID"))?;
    Ok(format!("loam-boot-{hex}"))
}

/// Renders the canonical hardened `grub.cfg`:
/// 1. Whitelists ONLY `next_entry` on `load_env` (never letting `grubenv` override `default`/`timeout`).
/// 2. Selects `default="${loam_candidate}"` ONLY inside `if save_env ...; then` so
///    torn/read-only/failing GRUB writes stay safely on the confirmed default.
/// 3. Validates `${loam_candidate}` against the exact statically generated entry IDs.
/// 4. Uses ESP-local paths (`$prefix`, `/loam/...`) with zero cross-disk UUID references.
/// 5. Emits `microcode.img` before `initrd` whenever signed microcode is present.
pub fn render_grub_cfg(inputs: &GrubCfgInputs) -> Result<String> {
    validate_grub_inputs(inputs)?;
    let default_id = grub_entry_id_for_boot(&inputs.default_boot_id)?;
    let mut entry_ids = Vec::with_capacity(inputs.entries.len());
    for e in &inputs.entries {
        entry_ids.push((e, grub_entry_id_for_boot(&e.boot_id)?));
    }

    let mut out = String::new();
    out.push_str(&format!(
        "# Generated deterministically by loam-boot (format={GRUB_CFG_FORMAT})\n"
    ));
    out.push_str("serial --unit=0 --speed=115200\n");
    out.push_str("terminal_input console serial\n");
    out.push_str("terminal_output console serial\n\n");
    out.push_str(&format!("set default=\"{default_id}\"\n"));
    out.push_str(&format!("set timeout={}\n", inputs.timeout_secs));
    out.push_str("set next_entry=\"\"\n\n");

    out.push_str("if [ -s \"$prefix/grubenv\" ]; then\n");
    out.push_str("  load_env --file \"$prefix/grubenv\" next_entry\n");
    out.push_str("fi\n\n");

    out.push_str("if [ -n \"${next_entry}\" ]; then\n");
    out.push_str("  set loam_candidate=\"${next_entry}\"\n");
    out.push_str("  set next_entry=\"\"\n");
    out.push_str("  if save_env --file \"$prefix/grubenv\" next_entry; then\n");
    for (_, id) in &entry_ids {
        out.push_str(&format!(
            "    if [ \"${{loam_candidate}}\" = \"{id}\" ]; then\n"
        ));
        out.push_str("      set default=\"${loam_candidate}\"\n");
        out.push_str("    fi\n");
    }
    out.push_str("  fi\n");
    out.push_str("fi\n");

    for (entry, id) in &entry_ids {
        let hex = strip_digest_prefix(&entry.boot_id, "sha256:")?;
        let short = &hex[..12];
        out.push('\n');
        out.push_str(&format!(
            "menuentry \"Loam {} ({} {})\" --id \"{id}\" {{\n",
            inputs.host, entry.role_label, short
        ));
        out.push_str(&format!(
            "  linux /loam/boots/{hex}/vmlinuz loam.boot={} loam.zfs_pool={} loam.store={} panic=10 console=tty0 console=ttyS0,115200n8 consoleblank=0\n",
            entry.boot_id,
            inputs.pool_name,
            inputs.store_backend.as_str()
        ));
        if entry.has_microcode {
            out.push_str(&format!(
                "  initrd /loam/boots/{hex}/microcode.img /loam/boots/{hex}/initrd\n"
            ));
        } else {
            out.push_str(&format!("  initrd /loam/boots/{hex}/initrd\n"));
        }
        out.push_str("}\n");
    }

    out.push('\n');
    out.push_str(&format!(
        "menuentry \"Loam Rescue ({} - Independent Out-of-Band)\" --id \"{GRUB_RESCUE_ENTRY_ID}\" {{\n",
        inputs.host
    ));
    out.push_str(&format!(
        "  linux /loam/rescue/vmlinuz loam.mode=rescue loam.zfs_pool={} loam.store={} panic=10 console=tty0 console=ttyS0,115200n8 consoleblank=0\n",
        inputs.pool_name,
        inputs.store_backend.as_str()
    ));
    if inputs.rescue_has_microcode {
        out.push_str("  initrd /loam/rescue/microcode.img /loam/rescue/initrd\n");
    } else {
        out.push_str("  initrd /loam/rescue/initrd\n");
    }
    out.push_str("}\n");
    Ok(out)
}

/// Verifies an existing `grub.cfg` matches the exact canonical rendering of
/// `expected_inputs` byte-for-byte.
pub fn verify_grub_cfg_matches(actual: &str, expected_inputs: &GrubCfgInputs) -> Result<()> {
    let expected = render_grub_cfg(expected_inputs)?;
    ensure!(
        actual == expected,
        "E_ESP_DIVERGENCE: grub.cfg differs from canonical rendering"
    );
    Ok(())
}

fn validate_grub_inputs(inputs: &GrubCfgInputs) -> Result<()> {
    ensure!(
        !inputs.host.is_empty()
            && inputs.host.len() <= 64
            && inputs
                .host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.')),
        "invalid GRUB host token '{}'",
        inputs.host
    );
    validate_pool_name(&inputs.pool_name)?;
    ensure!(
        inputs.timeout_secs <= 60,
        "GRUB timeout_secs {} exceeds 60",
        inputs.timeout_secs
    );
    let _ = grub_entry_id_for_boot(&inputs.default_boot_id)?;
    ensure!(
        !inputs.entries.is_empty(),
        "GRUB config must include at least one boot entry"
    );
    let mut seen = BTreeSet::new();
    for entry in &inputs.entries {
        let _ = grub_entry_id_for_boot(&entry.boot_id)?;
        ensure!(
            seen.insert(entry.boot_id.as_str()),
            "duplicate boot_id '{}' in GRUB entries",
            entry.boot_id
        );
        ensure!(
            !entry.role_label.is_empty()
                && entry.role_label.len() <= 32
                && entry
                    .role_label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_')),
            "invalid GRUB role_label '{}'",
            entry.role_label
        );
    }
    ensure!(
        seen.contains(inputs.default_boot_id.as_str()),
        "default_boot_id '{}' missing from GRUB entries",
        inputs.default_boot_id
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_inputs(with_microcode: bool) -> GrubCfgInputs {
        let boot_a = format!("sha256:{}", "a".repeat(64));
        let boot_b = format!("sha256:{}", "b".repeat(64));
        GrubCfgInputs {
            host: "m1-lab".into(),
            pool_name: "rpool".into(),
            store_backend: StoreBackend::Zvol,
            default_boot_id: boot_a.clone(),
            entries: vec![
                GrubBootEntry {
                    boot_id: boot_a,
                    role_label: "confirmed".into(),
                    has_microcode: with_microcode,
                },
                GrubBootEntry {
                    boot_id: boot_b,
                    role_label: "staged".into(),
                    has_microcode: false,
                },
            ],
            rescue_has_microcode: with_microcode,
            timeout_secs: DEFAULT_GRUB_TIMEOUT_SECS,
        }
    }

    #[test]
    fn renders_hardened_grub_cfg_with_and_without_microcode() {
        let no_ucode = sample_inputs(false);
        let cfg_plain = render_grub_cfg(&no_ucode).unwrap();
        assert!(cfg_plain.contains("load_env --file \"$prefix/grubenv\" next_entry\n"));
        assert!(cfg_plain.contains("if save_env --file \"$prefix/grubenv\" next_entry; then\n"));
        assert!(!cfg_plain.contains(" || "));
        let hex_a = "a".repeat(64);
        let hex_b = "b".repeat(64);
        assert!(cfg_plain.contains(&format!(
            "    if [ \"${{loam_candidate}}\" = \"loam-boot-{hex_a}\" ]; then\n"
        )));
        assert!(cfg_plain.contains(&format!(
            "    if [ \"${{loam_candidate}}\" = \"loam-boot-{hex_b}\" ]; then\n"
        )));
        assert!(cfg_plain.contains("loam.zfs_pool=rpool loam.store=zvol"));
        assert!(!cfg_plain.contains("microcode.img"));
        assert!(!cfg_plain.contains("search --fs-uuid"));
        verify_grub_cfg_matches(&cfg_plain, &no_ucode).unwrap();

        let with_ucode = sample_inputs(true);
        let cfg_ucode = render_grub_cfg(&with_ucode).unwrap();
        let hex_a = "a".repeat(64);
        assert!(cfg_ucode.contains(&format!(
            "initrd /loam/boots/{hex_a}/microcode.img /loam/boots/{hex_a}/initrd\n"
        )));
        assert!(cfg_ucode.contains("initrd /loam/rescue/microcode.img /loam/rescue/initrd\n"));
        verify_grub_cfg_matches(&cfg_ucode, &with_ucode).unwrap();
        assert!(verify_grub_cfg_matches(&cfg_plain, &with_ucode).is_err());
    }

    #[test]
    fn rejects_default_missing_or_duplicate_entries() {
        let mut bad = sample_inputs(false);
        bad.default_boot_id = format!("sha256:{}", "c".repeat(64));
        assert!(render_grub_cfg(&bad).is_err());

        let mut dup = sample_inputs(false);
        dup.entries.push(dup.entries[0].clone());
        assert!(render_grub_cfg(&dup).is_err());
    }
}
