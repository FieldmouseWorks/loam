use std::collections::BTreeMap;
use std::ffi::CString;
use std::fs;
use std::io::Write;
use std::path::Path;
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, ensure};
use rustix::io::Errno;
use rustix::mount::{MountFlags, UnmountFlags, mount, unmount};
use rustix::system::{RebootCommand, init_module, reboot};

const BUILTIN_REQUIRED: &[&str] = &[
    "kernel/fs/ext4/ext4.ko",
    "kernel/drivers/block/virtio_blk.ko",
    "kernel/drivers/virtio/virtio_pci.ko",
    "kernel/drivers/char/virtio_console.ko",
];

pub const SPIKE0_MODULES: &[&str] = &["netfs.ko.zst", "erofs.ko.zst", "overlay.ko.zst"];
pub const BUILDER_AND_TIER3_MODULES: &[&str] = &[
    "netfs.ko.zst",
    "erofs.ko.zst",
    "overlay.ko.zst",
    "9pnet.ko.zst",
    "9pnet_virtio.ko.zst",
    "9p.ko.zst",
];

pub fn mount_early_filesystems() -> Result<()> {
    for dir in [
        "/proc",
        "/sys",
        "/dev",
        "/run",
        "/mnt",
        "/mnt/store",
        "/mnt/view",
        "/mnt/manifest",
        "/mnt/persist",
        "/mnt/builder",
        "/sysroot",
    ] {
        fs::create_dir_all(dir).with_context(|| format!("creating {dir}"))?;
    }
    mount_ignore_busy(
        "proc",
        "/proc",
        "proc",
        MountFlags::NOSUID | MountFlags::NOEXEC | MountFlags::NODEV,
    )?;
    mount_ignore_busy(
        "sysfs",
        "/sys",
        "sysfs",
        MountFlags::NOSUID | MountFlags::NOEXEC | MountFlags::NODEV,
    )?;
    mount_ignore_busy("devtmpfs", "/dev", "devtmpfs", MountFlags::NOSUID)?;
    mount_ignore_busy(
        "tmpfs",
        "/run",
        "tmpfs",
        MountFlags::NOSUID | MountFlags::NODEV,
    )?;
    Ok(())
}

fn mount_ignore_busy(source: &str, target: &str, fstype: &str, flags: MountFlags) -> Result<()> {
    match mount(source, target, fstype, flags, None) {
        Ok(()) | Err(Errno::BUSY) => Ok(()),
        Err(err) => Err(err).with_context(|| format!("mounting {fstype} on {target}")),
    }
}

pub fn load_storage_modules() -> Result<()> {
    load_modules(SPIKE0_MODULES)
}

/// Loads kernel modules strictly in the topological order recorded in
/// `/usr/lib/modules/load-order.txt` (derived from finalized `modules.dep`).
pub fn load_modules_from_order_file(order_path: &Path) -> Result<()> {
    let raw = fs::read_to_string(order_path)
        .with_context(|| format!("reading module load order {}", order_path.display()))?;
    let names: Vec<String> = raw
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(|rel| rel.rsplit('/').next().unwrap_or(rel).to_string())
        .collect();
    ensure!(!names.is_empty(), "empty module load order file");
    let refs: Vec<&str> = names.iter().map(String::as_str).collect();
    load_modules(&refs)
}

pub fn load_modules(modules: &[&str]) -> Result<()> {
    load_modules_with_params(modules, &BTreeMap::new(), &[])
}

/// Loads kernel modules in exact order, skipping any module in `skip_canonical`
/// (normalized `-` -> `_`) and passing module parameters from `param_overrides`
/// (keyed by canonical name, e.g. `"zfs"` -> `"zfs_arc_max=..."`).
pub fn load_modules_with_params(
    modules: &[&str],
    param_overrides: &BTreeMap<String, String>,
    skip_canonical: &[&str],
) -> Result<()> {
    let builtins = fs::read_to_string("/usr/lib/modules/modules.builtin")
        .context("reading /usr/lib/modules/modules.builtin")?;
    for req in BUILTIN_REQUIRED {
        ensure!(
            builtins.lines().any(|line| line.trim() == *req),
            "required built-in module '{req}' missing from modules.builtin"
        );
    }

    for module in modules {
        let canon = canonical_module_stem(module);
        if skip_canonical.iter().any(|s| s.replace('-', "_") == canon) {
            continue;
        }
        let params = param_overrides
            .get(&canon)
            .map(String::as_str)
            .unwrap_or("");
        load_single_module_file(module, params)?;
    }
    Ok(())
}

pub fn load_single_module_file(module_filename: &str, params: &str) -> Result<()> {
    let path = format!("/usr/lib/modules/{module_filename}");
    let compressed = fs::read(&path).with_context(|| format!("reading {path}"))?;
    let raw = zstd::stream::decode_all(compressed.as_slice())
        .with_context(|| format!("decompressing {path}"))?;
    let c_params = CString::new(params)
        .with_context(|| format!("invalid NUL byte in module params for {module_filename}"))?;
    match init_module(&raw, &c_params) {
        Ok(()) | Err(Errno::EXIST) => Ok(()),
        Err(err) => Err(err).with_context(|| {
            format!("init_module failed for {module_filename} (params='{params}')")
        }),
    }
}

pub fn canonical_module_stem(filename: &str) -> String {
    let base = filename.rsplit('/').next().unwrap_or(filename);
    let stem = base
        .strip_suffix(".ko.zst")
        .or_else(|| base.strip_suffix(".ko.xz"))
        .or_else(|| base.strip_suffix(".ko.gz"))
        .or_else(|| base.strip_suffix(".ko"))
        .unwrap_or(base);
    stem.replace('-', "_")
}

pub fn parse_cmdline() -> Result<BTreeMap<String, String>> {
    let raw = fs::read_to_string("/proc/cmdline").context("reading /proc/cmdline")?;
    Ok(parse_cmdline_str(&raw))
}

pub fn parse_cmdline_str(raw: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for token in raw.split_whitespace() {
        if let Some((k, v)) = token.split_once('=') {
            map.insert(k.to_string(), v.to_string());
        }
    }
    map
}

pub fn kernel_release() -> String {
    fs::read_to_string("/proc/sys/kernel/osrelease")
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|_| "unknown".to_string())
}

pub fn wait_for_device(path: &Path, timeout: Duration) -> Result<()> {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if path.exists() {
            return Ok(());
        }
        thread::sleep(Duration::from_millis(25));
    }
    ensure!(
        path.exists(),
        "timed out waiting for device {}",
        path.display()
    );
    Ok(())
}

pub fn mount_ext4(device: &str, target: &str, read_only: bool) -> Result<()> {
    let flags = if read_only {
        MountFlags::RDONLY
    } else {
        MountFlags::empty()
    };
    mount(device, target, "ext4", flags, None)
        .with_context(|| format!("mounting {device} on {target} (ro={read_only})"))
}

pub fn mount_erofs_ro(device: &str, target: &str) -> Result<()> {
    mount(device, target, "erofs", MountFlags::RDONLY, None)
        .with_context(|| format!("mounting erofs {device} on {target}"))
}

pub fn mount_9p_ro(tag: &str, target: &str) -> Result<()> {
    fs::create_dir_all(target).with_context(|| format!("creating {target}"))?;
    mount(
        tag,
        target,
        "9p",
        MountFlags::RDONLY,
        Some(c"trans=virtio,version=9p2000.L,msize=262144,cache=loose"),
    )
    .with_context(|| format!("mounting 9p tag '{tag}' at {target}"))
}

pub fn mount_9p_ro_uncached(tag: &str, target: &str) -> Result<()> {
    fs::create_dir_all(target).with_context(|| format!("creating {target}"))?;
    mount(
        tag,
        target,
        "9p",
        MountFlags::RDONLY,
        Some(c"trans=virtio,version=9p2000.L,msize=262144,cache=none"),
    )
    .with_context(|| format!("mounting uncached ro 9p tag '{tag}' at {target}"))
}

pub fn mount_9p_rw(tag: &str, target: &str) -> Result<()> {
    fs::create_dir_all(target).with_context(|| format!("creating {target}"))?;
    mount(
        tag,
        target,
        "9p",
        MountFlags::NOSUID | MountFlags::NODEV,
        Some(c"trans=virtio,version=9p2000.L,msize=262144,cache=none"),
    )
    .with_context(|| format!("mounting rw 9p tag '{tag}' at {target}"))
}

pub fn unmount_clean(target: &str) -> Result<()> {
    unmount(target, UnmountFlags::empty()).with_context(|| format!("unmounting {target}"))
}

pub fn reboot_now() -> ! {
    let _ = std::io::stdout().flush();
    let _ = std::io::stderr().flush();
    rustix::fs::sync();
    thread::sleep(Duration::from_secs(2));
    let _ = reboot(RebootCommand::Restart);
    loop {
        thread::sleep(Duration::from_secs(1));
    }
}

pub fn power_off() -> ! {
    let _ = std::io::stdout().flush();
    let _ = std::io::stderr().flush();
    rustix::fs::sync();
    let _ = reboot(RebootCommand::PowerOff);
    loop {
        thread::sleep(Duration::from_secs(1));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_loam_cmdline_keys() {
        let map = parse_cmdline_str(
            "console=ttyS0 quiet loam.mode=spike0-verify loam.expected=abcd1234 panic=-1",
        );
        assert_eq!(
            map.get("loam.mode").map(String::as_str),
            Some("spike0-verify")
        );
        assert_eq!(
            map.get("loam.expected").map(String::as_str),
            Some("abcd1234")
        );
        assert!(!map.contains_key("quiet"));
    }
}
