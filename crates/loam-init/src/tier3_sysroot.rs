use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::ErrorKind;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::Path;

use anyhow::{Context, Result, ensure};
use loam_core::app_ref::AppRef;
use loam_core::seed::SeedManifest;
use loam_core::systemd::{
    systemd_quote_exec_arg, validate_finite_stop_timeout, validate_runtime_socket,
    validate_service_message, validate_unit_name,
};
use rustix::fs::{Gid, Uid, chown};
use rustix::mount::{MountFlags, mount};
use serde::Deserialize;

use crate::sys;
use crate::tier3::{InitFailure, MANIFEST_MNT, MountedProducts, SYSROOT};

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ConfigHost {
    name: String,
    machine_id: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ConfigAccounts {
    groups: BTreeMap<String, u32>,
    users: BTreeMap<String, ConfigUser>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ConfigUser {
    uid: u32,
    gid: u32,
    home: String,
    #[serde(default)]
    shell: Option<String>,
    #[serde(default)]
    login: bool,
    #[serde(default)]
    system: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ConfigAppService {
    unit_name: String,
    app_ref: AppRef,
    socket: String,
    message: String,
    stop_timeout: String,
    abort_timeout: String,
}

struct VendorAccountsText {
    passwd: String,
    group: String,
    shadow: String,
    gshadow: String,
}

pub(crate) fn init_sysroot_skeleton() -> Result<()> {
    mount(
        "tmpfs",
        SYSROOT,
        "tmpfs",
        MountFlags::empty(),
        Some(c"size=2G,mode=0755"),
    )
    .context("mounting writable tmpfs at /sysroot")?;

    for rel in [
        "usr",
        "etc",
        "etc/loam",
        "etc/systemd/system",
        "etc/systemd/system/multi-user.target.wants",
        "var",
        "var/lib",
        "var/log",
        "var/tmp",
        "tmp",
        "run",
        "proc",
        "sys",
        "dev",
        "root",
        "home",
        "opt",
        "opt/loam",
        "opt/loam/apps",
        "opt/loam/configs",
        "mnt",
    ] {
        fs::create_dir_all(Path::new(SYSROOT).join(rel))?;
    }
    fs::set_permissions(
        Path::new(SYSROOT).join("tmp"),
        fs::Permissions::from_mode(0o1777),
    )?;
    fs::set_permissions(
        Path::new(SYSROOT).join("var/tmp"),
        fs::Permissions::from_mode(0o1777),
    )?;
    fs::set_permissions(
        Path::new(SYSROOT).join("root"),
        fs::Permissions::from_mode(0o700),
    )?;

    for (link, target) in [
        ("bin", "usr/bin"),
        ("sbin", "usr/bin"),
        ("lib", "usr/lib"),
        ("lib64", "usr/lib"),
        ("var/run", "../run"),
    ] {
        symlink(target, Path::new(SYSROOT).join(link))
            .with_context(|| format!("symlinking /sysroot/{link} -> {target}"))?;
    }
    Ok(())
}

pub(crate) fn prepare_sysroot(
    manifest: &SeedManifest,
    mounted: &MountedProducts,
    enable_e1: bool,
) -> std::result::Result<(), InitFailure> {
    let sysroot = Path::new(SYSROOT);
    let vendor_etc = sysroot.join("usr/share/loam/vendor-etc");
    let etc = sysroot.join("etc");
    let insecure = Some(mounted.detected_insecure);

    // S3: isolate opening and reading the targeted base backing object so
    // unrelated CA cert reads or destination writes cannot masquerade as it.
    let ld_cache = fs::read(vendor_etc.join("ld.so.cache"))
        .context("reading retained base ld.so.cache")
        .map_err(|e| {
            InitFailure::from_anyhow("read_base_ld_cache", "read_base_error", insecure, e)
        })?;

    let vendor_accounts = project_base_vendor_etc(&vendor_etc, &etc, &ld_cache).map_err(|e| {
        InitFailure::from_anyhow("project_base_etc", "project_base_error", insecure, e)
    })?;

    // S3: isolate opening and reading the targeted config backing object.
    let accounts_raw = fs::read(mounted.config_sysroot_path.join("accounts.json"))
        .context("reading config accounts.json")
        .map_err(|e| {
            InitFailure::from_anyhow("read_config_accounts", "read_config_error", insecure, e)
        })?;

    let (host_cfg, accounts, app_svc) = project_config_etc(
        &mounted.config_sysroot_path,
        sysroot,
        &etc,
        vendor_accounts,
        &accounts_raw,
    )
    .map_err(|e| {
        InitFailure::from_anyhow("project_config_etc", "project_config_error", insecure, e)
    })?;

    stage_run_loam_current(mounted)
        .map_err(|e| InitFailure::from_anyhow("prepare_sysroot", "sysroot_error", insecure, e))?;

    let (resolved_in_sysroot, runtime_exec, stop_secs, abort_secs) =
        resolve_app_service_exec(manifest, mounted, sysroot, &app_svc).map_err(|e| {
            InitFailure::from_anyhow("resolve_app_ref", "resolve_app_error", insecure, e)
        })?;

    // S3: isolate opening and cold-reading the targeted apps backing object.
    cold_read_verified_app_binary(&resolved_in_sysroot)
        .map_err(|e| InitFailure::from_anyhow("read_apps_exec", "read_apps_error", insecure, e))?;

    write_app_service_unit(sysroot, &app_svc, &runtime_exec, stop_secs, abort_secs)
        .map_err(|e| InitFailure::from_anyhow("write_app_unit", "write_unit_error", insecure, e))?;

    let unit_dir = etc.join("systemd/system");
    for masked in [
        "systemd-sysusers.service",
        "systemd-firstboot.service",
        "serial-getty@ttyS0.service",
        "getty@tty1.service",
    ] {
        symlink("/dev/null", unit_dir.join(masked)).map_err(|e| {
            InitFailure::from_anyhow("prepare_sysroot", "sysroot_error", insecure, e.into())
        })?;
    }

    if enable_e1 {
        stage_tier3_e1_probe(
            mounted,
            &host_cfg,
            &accounts,
            &app_svc,
            &runtime_exec,
            &unit_dir,
        )
        .map_err(|e| InitFailure::from_anyhow("prepare_sysroot", "sysroot_error", insecure, e))?;
    }

    Ok(())
}

fn project_base_vendor_etc(
    vendor_etc: &Path,
    etc: &Path,
    ld_cache: &[u8],
) -> Result<VendorAccountsText> {
    fs::write(etc.join("ld.so.cache"), ld_cache).context("writing /sysroot/etc/ld.so.cache")?;
    copy_tree(
        &vendor_etc.join("ca-certificates/extracted"),
        &etc.join("ca-certificates/extracted"),
    )
    .context("projecting retained ca-certificates")?;
    copy_tree(&vendor_etc.join("ssl"), &etc.join("ssl")).context("projecting retained etc/ssl")?;

    Ok(VendorAccountsText {
        passwd: fs::read_to_string(vendor_etc.join("passwd"))
            .context("reading retained vendor passwd")?,
        group: fs::read_to_string(vendor_etc.join("group"))
            .context("reading retained vendor group")?,
        shadow: fs::read_to_string(vendor_etc.join("shadow"))
            .context("reading retained vendor shadow")?,
        gshadow: fs::read_to_string(vendor_etc.join("gshadow"))
            .context("reading retained vendor gshadow")?,
    })
}

fn project_config_etc(
    config_dir: &Path,
    sysroot: &Path,
    etc: &Path,
    vendor_accounts: VendorAccountsText,
    accounts_raw: &[u8],
) -> Result<(ConfigHost, ConfigAccounts, ConfigAppService)> {
    let accounts: ConfigAccounts =
        serde_json::from_slice(accounts_raw).context("parsing config accounts.json")?;
    materialize_accounts(vendor_accounts, sysroot, &accounts)?;

    let host_raw = fs::read(config_dir.join("host.json")).context("reading config host.json")?;
    let host_cfg: ConfigHost =
        serde_json::from_slice(&host_raw).context("parsing config host.json")?;
    fs::write(etc.join("hostname"), format!("{}\n", host_cfg.name))?;
    let mid_path = etc.join("machine-id");
    fs::write(&mid_path, format!("{}\n", host_cfg.machine_id))?;
    fs::set_permissions(&mid_path, fs::Permissions::from_mode(0o444))?;
    symlink("../usr/lib/os-release", etc.join("os-release"))?;
    fs::write(
        etc.join("nsswitch.conf"),
        "passwd: files\ngroup: files\nshadow: files\ngshadow: files\nhosts: files\n",
    )?;
    let boot_raw = fs::read(config_dir.join("boot.json")).context("reading config boot.json")?;
    fs::write(etc.join("loam/boot.json"), boot_raw).context("projecting boot.json")?;

    let health_src = config_dir.join("health.d");
    if health_src.is_dir() {
        copy_tree(&health_src, &etc.join("loam/health.d")).context("projecting health.d probes")?;
    }
    for name in ["state-contracts.json", "runners.json", "deploy.json"] {
        let src = config_dir.join(name);
        if src.is_file() {
            let bytes = fs::read(&src).with_context(|| format!("reading config {name}"))?;
            fs::write(etc.join("loam").join(name), bytes)
                .with_context(|| format!("projecting {name}"))?;
        }
    }

    let app_svc_raw =
        fs::read(config_dir.join("app-service.json")).context("reading config app-service.json")?;
    let app_svc: ConfigAppService =
        serde_json::from_slice(&app_svc_raw).context("parsing config app-service.json")?;
    Ok((host_cfg, accounts, app_svc))
}

fn stage_run_loam_current(mounted: &MountedProducts) -> Result<()> {
    let run_loam = Path::new("/run/loam");
    let run_cur = run_loam.join("current");
    fs::create_dir_all(&run_cur)?;
    fs::copy(
        Path::new(MANIFEST_MNT).join("seed.json"),
        run_loam.join("booted-seed.json"),
    )?;
    symlink(
        format!("/opt/loam/apps/{}", mounted.apps_hex),
        run_cur.join("apps"),
    )?;
    symlink(
        format!("/opt/loam/configs/{}", mounted.config_hex),
        run_cur.join("config"),
    )?;
    symlink("/run/loam/booted-seed.json", run_cur.join("seed.json"))?;
    Ok(())
}

fn resolve_app_service_exec(
    manifest: &SeedManifest,
    mounted: &MountedProducts,
    sysroot: &Path,
    app_svc: &ConfigAppService,
) -> Result<(std::path::PathBuf, String, u64, u64)> {
    validate_unit_name(&app_svc.unit_name)?;
    validate_runtime_socket(&app_svc.socket)?;
    let stop_secs = validate_finite_stop_timeout(&app_svc.stop_timeout)?;
    let abort_secs = validate_finite_stop_timeout(&app_svc.abort_timeout)?;
    validate_service_message(&app_svc.message)?;

    let entry = manifest
        .products
        .apps
        .entries
        .get(&app_svc.app_ref.app)
        .with_context(|| {
            format!(
                "app '{}' missing from seed apps.entries",
                app_svc.app_ref.app
            )
        })?;
    let resolved_in_sysroot = app_svc
        .app_ref
        .resolve_on_mounted_root(&mounted.apps_sysroot_path, entry)?;
    let rel_exec = resolved_in_sysroot
        .strip_prefix(sysroot)
        .context("resolved AppRef path not inside /sysroot")?;
    let runtime_exec = format!("/{}", rel_exec.display());
    Ok((resolved_in_sysroot, runtime_exec, stop_secs, abort_secs))
}

fn cold_read_verified_app_binary(resolved_in_sysroot: &Path) -> Result<()> {
    let mut app_file = fs::File::open(resolved_in_sysroot).with_context(|| {
        format!(
            "opening verified app binary '{}'",
            resolved_in_sysroot.display()
        )
    })?;
    let read_bytes = std::io::copy(&mut app_file, &mut std::io::sink()).with_context(|| {
        format!(
            "cold-reading verified app binary '{}'",
            resolved_in_sysroot.display()
        )
    })?;
    ensure!(
        read_bytes > 0,
        "verified app binary '{}' is empty",
        resolved_in_sysroot.display()
    );
    Ok(())
}

fn write_app_service_unit(
    sysroot: &Path,
    app_svc: &ConfigAppService,
    runtime_exec: &str,
    stop_secs: u64,
    abort_secs: u64,
) -> Result<()> {
    let unit_dir = sysroot.join("etc/systemd/system");
    let wants_dir = unit_dir.join("multi-user.target.wants");
    let q_exec = systemd_quote_exec_arg(runtime_exec)?;
    let q_sock = systemd_quote_exec_arg(&app_svc.socket)?;
    let q_msg = systemd_quote_exec_arg(&app_svc.message)?;
    let svc_unit = format!(
        "[Unit]\n\
         Description=Loam M1 Probe Service\n\
         After=local-fs.target\n\
         \n\
         [Service]\n\
         Type=simple\n\
         RuntimeDirectory=m1-probe\n\
         ExecStart={q_exec} --socket {q_sock} --message {q_msg}\n\
         TimeoutStopSec={stop_secs}s\n\
         TimeoutAbortSec={abort_secs}s\n\
         \n\
         [Install]\n\
         WantedBy=multi-user.target\n"
    );
    fs::write(unit_dir.join(&app_svc.unit_name), svc_unit)?;
    symlink(
        format!("../{}", app_svc.unit_name),
        wants_dir.join(&app_svc.unit_name),
    )?;
    Ok(())
}

fn stage_tier3_e1_probe(
    mounted: &MountedProducts,
    host_cfg: &ConfigHost,
    accounts: &ConfigAccounts,
    app_svc: &ConfigAppService,
    runtime_exec: &str,
    unit_dir: &Path,
) -> Result<()> {
    sys::mount_9p_ro("loam_rustup", "/sysroot/mnt/rustup-mirror")?;
    let probe_dst = Path::new("/run/loam/tier3-probe.sh");
    fs::copy("/etc/loam/e1/tier3-probe.sh", probe_dst)
        .context("staging authenticated tier3-probe.sh from verifier initrd")?;
    fs::set_permissions(probe_dst, fs::Permissions::from_mode(0o755))?;
    // Deliver expected message, resolved executable path, machine-id, all
    // declared accounts, and E1 account/toolchain via files (S5).
    fs::write("/run/loam/expected-message.txt", &app_svc.message)
        .context("writing /run/loam/expected-message.txt")?;
    fs::write("/run/loam/probe-exec.txt", runtime_exec)
        .context("writing /run/loam/probe-exec.txt")?;
    fs::write("/run/loam/expected-machine-id.txt", &host_cfg.machine_id)
        .context("writing /run/loam/expected-machine-id.txt")?;
    let mut accounts_tsv = String::new();
    for (name, user) in &accounts.users {
        accounts_tsv.push_str(&format!(
            "{name}\t{}\t{}\t{}\n",
            user.uid, user.gid, user.home
        ));
    }
    fs::write("/run/loam/expected-accounts.tsv", &accounts_tsv)
        .context("writing /run/loam/expected-accounts.tsv")?;
    let dev_user = accounts
        .users
        .get("dev")
        .context("E1 probe requires declared 'dev' user in accounts.json")?;
    fs::write(
        "/run/loam/e1-account.tsv",
        format!("{}\t{}\t{}\n", dev_user.uid, dev_user.gid, dev_user.home),
    )
    .context("writing /run/loam/e1-account.tsv")?;
    fs::copy(
        "/etc/loam/e1/e1-toolchain.txt",
        "/run/loam/e1-toolchain.txt",
    )
    .context("staging authenticated /run/loam/e1-toolchain.txt from verifier initrd")?;

    let probe_unit = format!(
        "[Unit]\n\
         Description=Loam M1 Tier 3 Cold-Boot & E1 Verification Probe\n\
         After=multi-user.target {}\n\
         Wants={}\n\
         SuccessAction=poweroff-immediate\n\
         FailureAction=poweroff-immediate\n\
         \n\
         [Service]\n\
         Type=oneshot\n\
         Environment=LOAM_PROBE_UNIT={}\n\
         Environment=LOAM_PROBE_SOCKET={}\n\
         Environment=LOAM_APPS_DIGEST={}\n\
         Environment=LOAM_CONFIG_DIGEST={}\n\
         ExecStart=/run/loam/tier3-probe.sh\n\
         StandardOutput=tty\n\
         StandardError=tty\n\
         TTYPath=/dev/ttyS0\n\
         \n\
         [Install]\n\
         WantedBy=multi-user.target\n",
        app_svc.unit_name,
        app_svc.unit_name,
        app_svc.unit_name,
        app_svc.socket,
        mounted.apps_hex,
        mounted.config_hex
    );
    fs::write(unit_dir.join("loam-tier3-probe.service"), probe_unit)?;
    symlink(
        "../loam-tier3-probe.service",
        unit_dir.join("multi-user.target.wants/loam-tier3-probe.service"),
    )?;
    Ok(())
}

fn materialize_accounts(
    vendor: VendorAccountsText,
    sysroot: &Path,
    cfg: &ConfigAccounts,
) -> Result<()> {
    let mut passwd = vendor.passwd;
    let mut group = vendor.group;
    let mut shadow = vendor.shadow;
    let mut gshadow = vendor.gshadow;

    let mut seen_uids = collect_ids(&passwd)?;
    let mut seen_gids = collect_ids(&group)?;

    for (name, &gid) in &cfg.groups {
        ensure!(
            seen_gids.insert(gid),
            "duplicate GID {gid} for group '{name}'"
        );
        if !group.ends_with('\n') {
            group.push('\n');
        }
        group.push_str(&format!("{name}:x:{gid}:\n"));
        if !gshadow.ends_with('\n') {
            gshadow.push('\n');
        }
        gshadow.push_str(&format!("{name}:*::\n"));
    }

    for (name, user) in &cfg.users {
        ensure!(
            seen_uids.insert(user.uid),
            "duplicate UID {} for user '{name}'",
            user.uid
        );
        let shell = user
            .shell
            .as_deref()
            .unwrap_or(if user.system || !user.login {
                "/usr/bin/nologin"
            } else {
                "/usr/bin/bash"
            });
        if !passwd.ends_with('\n') {
            passwd.push('\n');
        }
        passwd.push_str(&format!(
            "{name}:x:{}:{}:{name}:{}:{shell}\n",
            user.uid, user.gid, user.home
        ));
        if !shadow.ends_with('\n') {
            shadow.push('\n');
        }
        shadow.push_str(&format!("{name}:!:::::::\n"));

        materialize_safe_home_dir(sysroot, name, &user.home, user.uid, user.gid)?;
    }

    let etc = sysroot.join("etc");
    fs::write(etc.join("passwd"), passwd)?;
    fs::write(etc.join("group"), group)?;
    fs::write(etc.join("shadow"), shadow)?;
    fs::write(etc.join("gshadow"), gshadow)?;
    fs::set_permissions(etc.join("shadow"), fs::Permissions::from_mode(0o600))?;
    fs::set_permissions(etc.join("gshadow"), fs::Permissions::from_mode(0o600))?;
    Ok(())
}

/// Validates and creates an account-owned home directory strictly as a single
/// child component directly beneath `/home/<name>` or `/var/lib/<name>`
/// (excluding protected system dirs), refusing symlinks along the path,
/// refusing to `chown` any pre-existing directory, and explicitly applying the
/// declared `0750` mode (R2-4, R3-3).
fn materialize_safe_home_dir(
    sysroot: &Path,
    user_name: &str,
    home: &str,
    uid: u32,
    gid: u32,
) -> Result<()> {
    let approved = if let Some(rest) = home.strip_prefix("/home/") {
        !rest.is_empty() && !rest.contains('/')
    } else if let Some(rest) = home.strip_prefix("/var/lib/") {
        !rest.is_empty() && !rest.contains('/') && !matches!(rest, "loam" | "systemd" | "pacman")
    } else {
        false
    };
    ensure!(
        approved
            && !home.ends_with('/')
            && !home
                .bytes()
                .any(|b| b == b':' || b.is_ascii_whitespace() || b.is_ascii_control()),
        "user '{user_name}' has unapproved or unsafe home directory '{home}'"
    );
    let segments: Vec<&str> = home[1..].split('/').collect();
    ensure!(
        ((segments.len() == 2 && segments[0] == "home")
            || (segments.len() == 3 && segments[0] == "var" && segments[1] == "lib"))
            && segments
                .iter()
                .all(|s| !s.is_empty() && *s != "." && *s != ".."),
        "user '{user_name}' home '{home}' must be a single child beneath /home or /var/lib"
    );

    let mut cur = sysroot.to_path_buf();
    for seg in &segments[..segments.len() - 1] {
        cur.push(seg);
        match fs::symlink_metadata(&cur) {
            Ok(meta) => ensure!(
                !meta.file_type().is_symlink() && meta.file_type().is_dir(),
                "home parent '{}' is a symlink or non-directory",
                cur.display()
            ),
            Err(e) if e.kind() == ErrorKind::NotFound => {
                fs::create_dir(&cur)
                    .with_context(|| format!("creating home parent {}", cur.display()))?;
            }
            Err(e) => return Err(e).with_context(|| format!("lstat {}", cur.display())),
        }
    }
    cur.push(segments[segments.len() - 1]);
    ensure!(
        matches!(fs::symlink_metadata(&cur), Err(e) if e.kind() == ErrorKind::NotFound),
        "refusing to chown pre-existing path or symlink at '{}'",
        cur.display()
    );
    fs::create_dir(&cur).with_context(|| format!("creating home {}", cur.display()))?;
    fs::set_permissions(&cur, fs::Permissions::from_mode(0o750))
        .with_context(|| format!("chmod 0750 on {}", cur.display()))?;
    chown(&cur, Some(Uid::from_raw(uid)), Some(Gid::from_raw(gid)))
        .with_context(|| format!("chowning {}", cur.display()))?;
    Ok(())
}

fn collect_ids(content: &str) -> Result<BTreeSet<u32>> {
    let mut ids = BTreeSet::new();
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let cols: Vec<&str> = trimmed.split(':').collect();
        ensure!(cols.len() >= 3, "malformed account line: '{trimmed}'");
        let id: u32 = cols[2].parse()?;
        ids.insert(id);
    }
    Ok(ids)
}

fn copy_tree(src: &Path, dst: &Path) -> Result<()> {
    let meta =
        fs::symlink_metadata(src).with_context(|| format!("lstat source {}", src.display()))?;
    if meta.file_type().is_symlink() {
        let target = fs::read_link(src)?;
        if let Some(parent) = dst.parent() {
            fs::create_dir_all(parent)?;
        }
        symlink(&target, dst)?;
        return Ok(());
    }
    if meta.file_type().is_dir() {
        fs::create_dir_all(dst)?;
        for entry in fs::read_dir(src)? {
            let entry = entry?;
            copy_tree(&entry.path(), &dst.join(entry.file_name()))?;
        }
        return Ok(());
    }
    if meta.file_type().is_file() {
        if let Some(parent) = dst.parent() {
            fs::create_dir_all(parent)?;
        }
        let data = fs::read(src).with_context(|| format!("reading {}", src.display()))?;
        fs::write(dst, data).with_context(|| format!("writing {}", dst.display()))?;
        fs::set_permissions(dst, meta.permissions())?;
    }
    Ok(())
}
