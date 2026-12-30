use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Context, Result, bail, ensure};

/// Validates a managed systemd service unit name (strict `[A-Za-z0-9._-]+.service`).
pub fn validate_unit_name(name: &str) -> Result<()> {
    ensure!(
        name.ends_with(".service") && name.len() > ".service".len(),
        "unit name '{name}' must end with .service"
    );
    ensure!(
        name.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
            && !name.contains(".."),
        "invalid characters in unit name '{name}'"
    );
    Ok(())
}

/// Validates a managed runtime Unix socket path strictly inside the managed
/// `/run/m1-probe/` runtime directory (single filename, no traversal or shell/unit
/// metacharacters).
pub fn validate_runtime_socket(socket: &str) -> Result<()> {
    let fname = socket
        .strip_prefix("/run/m1-probe/")
        .with_context(|| format!("socket '{socket}' must live directly inside /run/m1-probe/"))?;
    ensure!(
        !fname.is_empty() && !fname.contains('/') && fname != "." && fname != "..",
        "socket '{socket}' must be a single filename directly inside /run/m1-probe/"
    );
    ensure!(
        !socket.bytes().any(|b| b.is_ascii_control()
            || b.is_ascii_whitespace()
            || matches!(b, b'"' | b'\'' | b'\\' | b'$' | b'%')),
        "unsafe characters in socket path '{socket}'"
    );
    Ok(())
}

/// Validates a finite positive stop timeout (`<1..=300>s`), rejecting
/// whitespace, newlines, `infinity`, or arbitrary directives.
pub fn validate_finite_stop_timeout(timeout: &str) -> Result<u64> {
    let digits = timeout
        .strip_suffix('s')
        .with_context(|| format!("stop_timeout '{timeout}' must be finite seconds (e.g. '15s')"))?;
    ensure!(
        !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()),
        "invalid stop_timeout '{timeout}'"
    );
    let secs: u64 = digits.parse().context("parsing stop_timeout seconds")?;
    ensure!(
        (1..=300).contains(&secs),
        "stop_timeout {secs}s out of bounded range 1..=300s"
    );
    Ok(secs)
}

/// Rejects NUL and ASCII control characters (including newlines) in service
/// message values so they can never inject unit directives or break protocols.
pub fn validate_service_message(msg: &str) -> Result<()> {
    ensure!(
        !msg.bytes().any(|b| b.is_ascii_control()),
        "service message must not contain ASCII control characters or newlines"
    );
    Ok(())
}

/// Quotes a single argument for systemd `ExecStart=` per `systemd.syntax(7)`:
/// wraps in double quotes, escapes `\` and `"`, doubles `$` (`$$`) to prevent
/// environment variable expansion, and doubles `%` (`%%`) to prevent specifier
/// expansion. Rejects ASCII control characters.
pub fn systemd_quote_exec_arg(arg: &str) -> Result<String> {
    ensure!(
        !arg.bytes().any(|b| b.is_ascii_control()),
        "systemd ExecStart argument must not contain control characters"
    );
    let mut out = String::with_capacity(arg.len() + 2);
    out.push('"');
    for ch in arg.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '$' => out.push_str("$$"),
            '%' => out.push_str("%%"),
            other => out.push(other),
        }
    }
    out.push('"');
    Ok(out)
}

/// Resolves the topological load order of kernel modules from finalized
/// `modules.dep` and `modules.builtin`, skipping any module already built in.
/// Returns relative paths under `usr/lib/modules/<rel>/` (e.g.
/// `kernel/fs/netfs/netfs.ko.zst`) in dependency-first load order.
pub fn resolve_modules_dep_order(
    modules_dep: &str,
    modules_builtin: &str,
    requested_names: &[&str],
) -> Result<Vec<String>> {
    let builtins: BTreeSet<String> = modules_builtin
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(module_canonical_name)
        .collect();

    let mut by_name: BTreeMap<String, String> = BTreeMap::new();
    let mut deps_map: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for line in modules_dep.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Some((mod_path, deps_str)) = trimmed.split_once(':') else {
            bail!("malformed modules.dep line: '{trimmed}'");
        };
        let mod_path = mod_path.trim().to_string();
        let deps: Vec<String> = deps_str
            .split_whitespace()
            .map(ToString::to_string)
            .collect();
        let name = module_canonical_name(&mod_path);
        by_name.insert(name, mod_path.clone());
        deps_map.insert(mod_path, deps);
    }

    let mut visiting = BTreeSet::new();
    let mut visited = BTreeSet::new();
    let mut order = Vec::new();

    for req in requested_names {
        let canon = req.replace('-', "_");
        if builtins.contains(&canon) {
            continue;
        }
        let mod_path = by_name
            .get(&canon)
            .with_context(|| {
                format!("requested module '{req}' not found in modules.dep or modules.builtin")
            })?
            .clone();
        visit_module(
            &mod_path,
            &deps_map,
            &mut visiting,
            &mut visited,
            &mut order,
        )?;
    }

    Ok(order)
}

fn visit_module(
    mod_path: &str,
    deps_map: &BTreeMap<String, Vec<String>>,
    visiting: &mut BTreeSet<String>,
    visited: &mut BTreeSet<String>,
    order: &mut Vec<String>,
) -> Result<()> {
    if visited.contains(mod_path) {
        return Ok(());
    }
    ensure!(
        visiting.insert(mod_path.to_string()),
        "cycle detected in modules.dep involving '{mod_path}'"
    );
    if let Some(deps) = deps_map.get(mod_path) {
        for dep in deps {
            ensure!(
                deps_map.contains_key(dep),
                "dependency '{dep}' of '{mod_path}' missing from modules.dep"
            );
            visit_module(dep, deps_map, visiting, visited, order)?;
        }
    }
    visiting.remove(mod_path);
    visited.insert(mod_path.to_string());
    order.push(mod_path.to_string());
    Ok(())
}

fn module_canonical_name(path: &str) -> String {
    let fname = path.rsplit('/').next().unwrap_or(path);
    let stripped = fname
        .strip_suffix(".ko.zst")
        .or_else(|| fname.strip_suffix(".ko.xz"))
        .or_else(|| fname.strip_suffix(".ko.gz"))
        .or_else(|| fname.strip_suffix(".ko"))
        .unwrap_or(fname);
    stripped.replace('-', "_")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quotes_systemd_exec_args_and_rejects_control_chars_and_bad_directives() {
        assert_eq!(
            systemd_quote_exec_arg("hello world \"100%\" $HOME \\x").unwrap(),
            "\"hello world \\\"100%%\\\" $$HOME \\\\x\""
        );
        assert!(systemd_quote_exec_arg("line1\nExecStartPost=/bin/evil").is_err());
        assert!(validate_service_message("hello with spaces & quotes!").is_ok());
        assert!(validate_service_message("bad\ninjection").is_err());
        assert!(validate_runtime_socket("/run/m1-probe/probe.sock").is_ok());
        assert!(validate_runtime_socket("/run/m1-probe/../escape.sock").is_err());
        assert!(validate_runtime_socket("/run/m1-probe/sub/probe.sock").is_err());
        assert!(validate_runtime_socket("/run/systemd/notify").is_err());
        assert!(validate_runtime_socket("/tmp/outside.sock").is_err());
        assert!(validate_runtime_socket("/run/m1-probe/has space.sock").is_err());
        assert_eq!(validate_finite_stop_timeout("15s").unwrap(), 15);
        assert!(validate_finite_stop_timeout("infinity").is_err());
        assert!(validate_finite_stop_timeout("15s\nUser=root").is_err());
        assert!(validate_unit_name("m1-probe.service").is_ok());
        assert!(validate_unit_name("../evil.service").is_err());
    }

    #[test]
    fn resolves_modules_dep_topological_order_and_skips_builtins() {
        let dep = "\
kernel/fs/netfs/netfs.ko.zst:
kernel/fs/erofs/erofs.ko.zst: kernel/fs/netfs/netfs.ko.zst
kernel/fs/overlayfs/overlay.ko.zst:
kernel/net/9p/9pnet.ko.zst:
kernel/net/9p/9pnet_virtio.ko.zst: kernel/net/9p/9pnet.ko.zst
kernel/fs/9p/9p.ko.zst: kernel/fs/netfs/netfs.ko.zst kernel/net/9p/9pnet.ko.zst
";
        let builtins = "kernel/fs/ext4/ext4.ko\nkernel/drivers/block/virtio_blk.ko\n";
        let order = resolve_modules_dep_order(
            dep,
            builtins,
            &["ext4", "erofs", "overlay", "9p", "9pnet-virtio"],
        )
        .unwrap();
        assert_eq!(
            order,
            vec![
                "kernel/fs/netfs/netfs.ko.zst",
                "kernel/fs/erofs/erofs.ko.zst",
                "kernel/fs/overlayfs/overlay.ko.zst",
                "kernel/net/9p/9pnet.ko.zst",
                "kernel/fs/9p/9p.ko.zst",
                "kernel/net/9p/9pnet_virtio.ko.zst",
            ]
        );
        assert!(resolve_modules_dep_order(dep, builtins, &["missing_mod"]).is_err());
    }
}
