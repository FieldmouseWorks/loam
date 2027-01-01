//! ELF64 x86_64 dynamic-linking, `ldd -r`, and `.gnu.version_r` (`VERNEED`)
//! ABI verification inside the finalized target `base` chroot.

use std::collections::BTreeSet;
use std::path::Path;
use std::process::Command;

use anyhow::{Context, Result, ensure};

/// Validates ELF64 x86_64 architecture, PT_INTERP, zero `/nix/store`,
/// dynamic loader resolution (`ldd -r` checking all relocations & symbols),
/// and explicit `.gnu.version_r` (`VERNEED`) against target library `VERDEF`.
pub(crate) fn verify_elf_abi_in_base(
    base_root: &Path,
    guest_bin_path: &str,
) -> Result<(String, Vec<String>, usize)> {
    let out = Command::new("/usr/bin/chroot")
        .arg(base_root)
        .args(["/usr/bin/readelf", "-h", "-l", "-d", "-V", guest_bin_path])
        .output()
        .with_context(|| format!("running chroot readelf on {guest_bin_path}"))?;
    ensure!(
        out.status.success(),
        "readelf {guest_bin_path} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    ensure!(
        !stdout.contains("/nix/store"),
        "built binary '{guest_bin_path}' contains /nix/store reference"
    );
    ensure!(
        stdout.contains("Class:") && stdout.contains("ELF64"),
        "binary '{guest_bin_path}' is not ELF64"
    );
    ensure!(
        stdout.contains("2's complement, little endian"),
        "binary '{guest_bin_path}' is not little-endian ELF"
    );
    ensure!(
        stdout.contains("Advanced Micro Devices X86-64"),
        "binary '{guest_bin_path}' is not x86_64 ELF"
    );

    let mut interp = None;
    let mut needed = Vec::new();
    for line in stdout.lines() {
        if let Some(rest) = line.split("Requesting program interpreter: ").nth(1) {
            interp = Some(rest.trim_end_matches(']').trim().to_string());
        }
        if line.contains("(NEEDED)")
            && let Some(start) = line.find('[')
            && let Some(end) = line.rfind(']')
        {
            let lib = &line[start + 1..end];
            ensure!(
                !lib.contains('/'),
                "DT_NEEDED must be a bare soname without '/': '{lib}'"
            );
            needed.push(lib.to_string());
        }
        ensure!(
            !line.contains("(RPATH)") && !line.contains("(RUNPATH)"),
            "unexpected RPATH/RUNPATH in binary '{guest_bin_path}': {line}"
        );
    }
    let interp = interp.with_context(|| format!("missing PT_INTERP on {guest_bin_path}"))?;
    ensure!(
        interp == "/lib64/ld-linux-x86-64.so.2",
        "unexpected PT_INTERP '{interp}' on {guest_bin_path}"
    );

    verify_elf_ldd_in_base(base_root, guest_bin_path, &needed)?;
    let verneed_count = verify_elf_verneed_in_base(base_root, &stdout)?;
    Ok((interp, needed, verneed_count))
}

fn verify_elf_ldd_in_base(base_root: &Path, guest_bin_path: &str, needed: &[String]) -> Result<()> {
    let ldd = Command::new("/usr/bin/chroot")
        .arg(base_root)
        .args(["/usr/bin/ldd", "-r", guest_bin_path])
        .output()
        .with_context(|| format!("running chroot ldd -r on {guest_bin_path}"))?;
    let ldd_out = String::from_utf8_lossy(&ldd.stdout);
    let ldd_err = String::from_utf8_lossy(&ldd.stderr);
    ensure!(
        ldd.status.success()
            && !ldd_out.contains("not found")
            && !ldd_out.contains("undefined symbol")
            && !ldd_err.contains("undefined symbol")
            && !ldd_err.contains("not found"),
        "ldd -r ABI check failed for {guest_bin_path} ({}):\nstdout: {ldd_out}\nstderr: {ldd_err}",
        ldd.status
    );
    let mut resolved_guest_paths = Vec::new();
    let mut seen_ldd_names = BTreeSet::new();
    for line in ldd_out.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        // Only skip the exact unmapped kernel vDSO entry (never a mapped `=>` dependency).
        if !trimmed.contains(" => ")
            && let Some(lhs) = strip_ldd_addr_suffix(trimmed)
            && lhs == "linux-vdso.so.1"
        {
            continue;
        }
        if let Some((lhs, rhs)) = trimmed.split_once(" => ") {
            let soname = lhs.trim();
            let resolved = strip_ldd_addr_suffix(rhs.trim())
                .with_context(|| format!("unexpected ldd mapping format: '{trimmed}'"))?;
            ensure!(
                resolved.starts_with('/'),
                "ldd entry '{trimmed}' did not resolve to an absolute library path"
            );
            seen_ldd_names.insert(soname.to_string());
            if let Some(base_name) = soname.rsplit('/').next() {
                seen_ldd_names.insert(base_name.to_string());
            }
            resolved_guest_paths.push(resolved.to_string());
        } else {
            let direct = strip_ldd_addr_suffix(trimmed)
                .with_context(|| format!("unexpected unresolved ldd line: '{trimmed}'"))?;
            ensure!(
                direct.starts_with('/'),
                "unexpected non-absolute ldd line: '{trimmed}'"
            );
            if let Some(fname) = direct.rsplit('/').next() {
                seen_ldd_names.insert(fname.to_string());
            }
            resolved_guest_paths.push(direct.to_string());
        }
    }
    for req in needed {
        ensure!(
            seen_ldd_names.contains(req),
            "DT_NEEDED '{req}' was not accounted for in ldd output for {guest_bin_path}"
        );
    }
    ensure!(
        !resolved_guest_paths.is_empty(),
        "ldd reported zero resolved libraries for {guest_bin_path}"
    );
    let rp = Command::new("/usr/bin/chroot")
        .arg(base_root)
        .args(["/usr/bin/realpath", "-e", "--"])
        .args(&resolved_guest_paths)
        .output()
        .context("resolving ldd library paths inside base_root")?;
    ensure!(
        rp.status.success(),
        "chroot realpath -e failed for ldd libraries ({}): {}",
        rp.status,
        String::from_utf8_lossy(&rp.stderr)
    );
    for resolved in String::from_utf8_lossy(&rp.stdout).lines() {
        ensure!(
            resolved.starts_with("/usr/lib/"),
            "ldd resolved library outside /usr/lib/: '{resolved}'"
        );
    }
    Ok(())
}

/// Strips the trailing ` (0x<hex>)` load-address suffix from an `ldd` field
/// without truncating paths that contain spaces.
fn strip_ldd_addr_suffix(field: &str) -> Option<&str> {
    let without_paren = field.strip_suffix(')')?;
    let (head, addr) = without_paren.rsplit_once(" (0x")?;
    if !addr.is_empty() && addr.bytes().all(|b| b.is_ascii_hexdigit()) && !head.is_empty() {
        Some(head)
    } else {
        None
    }
}

pub(crate) fn verify_elf_verneed_in_base(base_root: &Path, readelf_out: &str) -> Result<usize> {
    let verneeds = parse_readelf_verneed(readelf_out);
    ensure!(
        !verneeds.is_empty(),
        "expected non-empty ELF VERNEED entries on dynamically linked binary"
    );
    for (lib, ver) in &verneeds {
        let lib_guest = format!("/usr/lib/{lib}");
        let v_out = Command::new("/usr/bin/chroot")
            .arg(base_root)
            .args(["/usr/bin/readelf", "-V", &lib_guest])
            .output()
            .with_context(|| format!("running readelf -V on {lib_guest}"))?;
        ensure!(
            v_out.status.success(),
            "readelf -V {lib_guest} failed: {}",
            String::from_utf8_lossy(&v_out.stderr)
        );
        let lib_verdefs = parse_readelf_verdef(&String::from_utf8_lossy(&v_out.stdout));
        ensure!(
            lib_verdefs.contains(ver),
            "target base library {lib_guest} lacks required ELF symbol version '{ver}'"
        );
    }
    Ok(verneeds.len())
}

fn parse_readelf_verneed(readelf_v: &str) -> BTreeSet<(String, String)> {
    let mut out = BTreeSet::new();
    let mut in_verneed = false;
    let mut current_file: Option<String> = None;
    for line in readelf_v.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("Version needs section") {
            in_verneed = true;
            current_file = None;
            continue;
        }
        if trimmed.starts_with("Version ") && !trimmed.starts_with("Version needs section") {
            in_verneed = false;
            continue;
        }
        if !in_verneed {
            continue;
        }
        if let Some(rest) = trimmed.split("File: ").nth(1) {
            current_file = Some(rest.split_whitespace().next().unwrap_or("").to_string());
        } else if let Some(rest) = trimmed.split("Name: ").nth(1)
            && let Some(file) = &current_file
        {
            let ver = rest.split_whitespace().next().unwrap_or("");
            if !ver.is_empty() {
                out.insert((file.clone(), ver.to_string()));
            }
        }
    }
    out
}

fn parse_readelf_verdef(readelf_v: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let mut in_verdef = false;
    for line in readelf_v.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("Version definition section") {
            in_verdef = true;
            continue;
        }
        if trimmed.starts_with("Version ") && !trimmed.starts_with("Version definition section") {
            in_verdef = false;
            continue;
        }
        if !in_verdef {
            continue;
        }
        if let Some(rest) = trimmed.split("Name: ").nth(1) {
            let ver = rest.split_whitespace().next().unwrap_or("");
            if !ver.is_empty() {
                out.insert(ver.to_string());
            }
        }
    }
    out
}
