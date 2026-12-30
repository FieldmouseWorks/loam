use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::ErrorKind;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::Path;

use anyhow::{Context, Result, bail, ensure};
use loam_core::app_ref::AppRef;
use loam_core::durable::kernel_boot_id;
use loam_core::etc_reconcile::{EtcManifest, init_boot_etc_symlinks};
use loam_core::jcs::to_jcs_bytes;
use loam_core::manifests::{
    BOOT_CONTEXT_SCHEMA, BOOT_CRITICAL_MASKS, BootContext, MOUNT_REGISTRY_SCHEMA,
    TrustedInitrdProbe, VerifiedMountRecord, VerifiedMountRegistry,
};
use loam_core::seed::{SeedManifest, sha256_hex};
use loam_core::systemd::{validate_service_message, validate_unit_name};
use loam_core::units_manifest::{
    ManagedUnitExec, UnitsManifest, validate_strict_runtime_socket_or_path,
};
use rustix::fs::{Gid, Uid, chown};
use rustix::mount::{MountFlags, mount, mount_remount};
use serde::Deserialize;

use crate::boot_mode::ResolvedBootAuth;
use crate::sys;
use crate::tier3::{InitFailure, MountedProducts, SYSROOT};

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

struct ProbeServiceConfig {
    unit_name: String,
    app_ref: AppRef,
    socket: String,
    message: String,
    stop_secs: u64,
    abort_secs: u64,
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
        "persist",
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum InitrdProbeMode {
    None,
    Tier3E1,
    M2Boot,
    M2SwitchSmoke,
    M2FaultSuite {
        scenario: crate::m2_probes_a::M2ProbeScenario,
        fault_partial_gen: bool,
    },
}

pub(crate) fn prepare_sysroot(
    auth: &ResolvedBootAuth,
    mounted: &MountedProducts,
    probe_mode: InitrdProbeMode,
) -> std::result::Result<(), InitFailure> {
    let manifest = &auth.manifest;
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
        &auth.seed_sha256,
    )
    .map_err(|e| {
        InitFailure::from_anyhow("project_config_etc", "project_config_error", insecure, e)
    })?;

    let (resolved_in_sysroot, runtime_exec) =
        resolve_app_service_exec(manifest, mounted, sysroot, &app_svc).map_err(|e| {
            InitFailure::from_anyhow("resolve_app_ref", "resolve_app_error", insecure, e)
        })?;

    // S3: isolate opening and cold-reading the targeted apps backing object.
    cold_read_verified_app_binary(&resolved_in_sysroot)
        .map_err(|e| InitFailure::from_anyhow("read_apps_exec", "read_apps_error", insecure, e))?;

    // Pre-PID-1 mandatory vendor masks in /run/systemd/system (M2_SPEC.md §3.4, R2-8).
    let run_unit_dir = Path::new("/run/systemd/system");
    fs::create_dir_all(run_unit_dir).map_err(|e| {
        InitFailure::from_anyhow("prepare_sysroot", "sysroot_error", insecure, e.into())
    })?;
    for masked in BOOT_CRITICAL_MASKS {
        symlink("/dev/null", run_unit_dir.join(masked)).map_err(|e| {
            InitFailure::from_anyhow("prepare_sysroot", "sysroot_error", insecure, e.into())
        })?;
    }

    let trusted_initrd_probe = stage_optional_initrd_probe(
        probe_mode,
        sysroot,
        auth,
        mounted,
        &host_cfg,
        &accounts,
        &app_svc,
        &runtime_exec,
        run_unit_dir,
    )
    .map_err(|e| InitFailure::from_anyhow("prepare_sysroot", "sysroot_error", insecure, e))?;

    stage_run_loam_runtime(auth, mounted, trusted_initrd_probe)
        .map_err(|e| InitFailure::from_anyhow("prepare_sysroot", "sysroot_error", insecure, e))?;

    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn stage_optional_initrd_probe(
    probe_mode: InitrdProbeMode,
    sysroot: &Path,
    auth: &ResolvedBootAuth,
    mounted: &MountedProducts,
    host_cfg: &ConfigHost,
    accounts: &ConfigAccounts,
    app_svc: &ProbeServiceConfig,
    runtime_exec: &str,
    run_unit_dir: &Path,
) -> Result<Option<TrustedInitrdProbe>> {
    match probe_mode {
        InitrdProbeMode::Tier3E1 => Ok(Some(stage_tier3_e1_probe(
            mounted,
            host_cfg,
            accounts,
            app_svc,
            runtime_exec,
            run_unit_dir,
        )?)),
        InitrdProbeMode::M2Boot => Ok(Some(stage_m2_boot_probe(
            auth,
            mounted,
            accounts,
            app_svc,
            runtime_exec,
            run_unit_dir,
        )?)),
        InitrdProbeMode::M2SwitchSmoke => {
            write_primary_user_probe_account(accounts)?;
            Ok(Some(crate::m2_smoke::stage_m2_switch_smoke_probe(
                auth,
                &app_svc.unit_name,
                &app_svc.socket,
                &app_svc.message,
                runtime_exec,
                run_unit_dir,
            )?))
        }
        InitrdProbeMode::M2FaultSuite {
            scenario,
            fault_partial_gen,
        } => {
            write_primary_user_probe_account(accounts)?;
            Ok(Some(crate::m2_probes_a::stage_m2_fault_probe(
                scenario,
                fault_partial_gen,
                sysroot,
                auth,
                &app_svc.unit_name,
                &app_svc.socket,
                &app_svc.message,
                runtime_exec,
                run_unit_dir,
            )?))
        }
        InitrdProbeMode::None => Ok(None),
    }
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
    copy_tree(&vendor_etc.join("pam.d"), &etc.join("pam.d"))
        .context("projecting retained etc/pam.d")?;
    copy_tree(&vendor_etc.join("security"), &etc.join("security"))
        .context("projecting retained etc/security")?;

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
    generation_seed: &str,
) -> Result<(ConfigHost, ConfigAccounts, ProbeServiceConfig)> {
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

    // Project live-managed /etc symlinks from etc-manifest.json and seed
    // /run/loam/etc-state/managed-etc.json with verified inodes (M2_SPEC.md §3.4 & §5.3).
    let etc_manifest_raw = fs::read(config_dir.join("etc-manifest.json"))
        .context("reading config etc-manifest.json")?;
    let etc_manifest: EtcManifest =
        serde_json::from_slice(&etc_manifest_raw).context("parsing config etc-manifest.json")?;
    let etc_state_dir = Path::new("/run/loam/etc-state");
    fs::create_dir_all(etc_state_dir)?;
    fs::set_permissions(etc_state_dir, fs::Permissions::from_mode(0o700))?;
    init_boot_etc_symlinks(
        etc,
        etc_state_dir,
        &etc_manifest,
        "/run/loam/current/config",
        generation_seed,
    )
    .context("initializing live-managed /etc symlinks from etc-manifest.json")?;

    let units_raw = fs::read(config_dir.join("units-manifest.json"))
        .context("reading config units-manifest.json")?;
    let units_manifest: UnitsManifest =
        serde_json::from_slice(&units_raw).context("parsing config units-manifest.json")?;
    let app_svc = extract_probe_service_config(&units_manifest)?;
    Ok((host_cfg, accounts, app_svc))
}

fn extract_probe_service_config(units_manifest: &UnitsManifest) -> Result<ProbeServiceConfig> {
    let unit = units_manifest
        .units
        .iter()
        .find(|u| u.name == "m1-probe.service" && !u.inert)
        .context("units-manifest.json missing active m1-probe.service")?;
    let Some(ManagedUnitExec::AppRef { app_ref, args }) = &unit.exec else {
        bail!("m1-probe.service in units-manifest.json must use AppRef exec");
    };
    let mut socket = None;
    let mut message = None;
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--socket" => socket = iter.next().cloned(),
            "--message" => message = iter.next().cloned(),
            _ => {}
        }
    }
    Ok(ProbeServiceConfig {
        unit_name: unit.name.clone(),
        app_ref: app_ref.clone(),
        socket: socket.context("m1-probe.service missing --socket arg")?,
        message: message.context("m1-probe.service missing --message arg")?,
        stop_secs: unit
            .timeout_stop_secs
            .context("m1-probe.service missing timeout_stop_secs")?,
        abort_secs: unit
            .timeout_abort_secs
            .context("m1-probe.service missing timeout_abort_secs")?,
    })
}

/// Materializes the unified M2 runtime layout under `/run/loam/` before
/// `/run` is moved into `/sysroot/run`:
/// - immutable `/run/loam/generations/<seed_sha256>/{apps,config,seed.json}`
/// - symlink `/run/loam/current -> /run/loam/generations/<seed_sha256>` (S20)
/// - read-only bind-mounted `/run/loam/trust/{pubkey.ed25519,expect.json,boot-context.json}`
/// - `STATX_MNT_ID_UNIQUE` mount registry `/run/loam/mounts.json` (R2-11)
fn stage_run_loam_runtime(
    auth: &ResolvedBootAuth,
    mounted: &MountedProducts,
    trusted_initrd_probe: Option<TrustedInitrdProbe>,
) -> Result<()> {
    let run_loam = Path::new("/run/loam");
    let gen_dir = run_loam.join("generations").join(&auth.seed_sha256);
    fs::create_dir_all(&gen_dir)?;
    fs::set_permissions(&gen_dir, fs::Permissions::from_mode(0o755))?;
    for priv_sub in ["tx", "tx/done", "gc-roots", "user-reexec"] {
        let p = run_loam.join(priv_sub);
        fs::create_dir_all(&p)?;
        fs::set_permissions(&p, fs::Permissions::from_mode(0o700))?;
    }

    let seed_dst = gen_dir.join("seed.json");
    fs::write(&seed_dst, &auth.seed_bytes)?;
    fs::set_permissions(&seed_dst, fs::Permissions::from_mode(0o444))?;
    symlink(
        format!("/opt/loam/apps/{}", mounted.apps_hex),
        gen_dir.join("apps"),
    )?;
    symlink(
        format!("/opt/loam/configs/{}", mounted.config_hex),
        gen_dir.join("config"),
    )?;
    symlink(
        format!("/run/loam/generations/{}", auth.seed_sha256),
        run_loam.join("current"),
    )?;

    let kboot = kernel_boot_id()?;
    let boot_ctx = BootContext {
        schema: BOOT_CONTEXT_SCHEMA,
        boot_mode: auth.mode,
        boot_selection: auth.selection,
        boot_id: auth.boot_id.clone(),
        kernel_boot_id: kboot.clone(),
        booted_seed_sha256: auth.seed_sha256.clone(),
        base_erofs_verity_digest: auth.manifest.products.base.erofs_verity_digest.clone(),
        base_abi_id: auth.manifest.products.base.abi_id.clone(),
        boot_critical_digest: auth.manifest.products.config.boot_critical_digest.clone(),
        state_digest: auth.manifest.products.state.digest.clone(),
        store_repo_path: "/run/loam/store/repo".to_string(),
        persist_root: auth.persist_mounted.then(|| "/persist".to_string()),
        consumed_trial_id: auth.consumed_trial_id.clone(),
        boot_critical_masks: BOOT_CRITICAL_MASKS
            .iter()
            .map(|s| (*s).to_string())
            .collect(),
        trusted_initrd_probe,
    };

    let trust_dir = run_loam.join("trust");
    fs::create_dir_all(&trust_dir)?;
    fs::set_permissions(&trust_dir, fs::Permissions::from_mode(0o755))?;
    let pk_dst = trust_dir.join("pubkey.ed25519");
    fs::write(&pk_dst, auth.pubkey)?;
    fs::set_permissions(&pk_dst, fs::Permissions::from_mode(0o444))?;
    let exp_dst = trust_dir.join("expect.json");
    fs::write(&exp_dst, to_jcs_bytes(&auth.expectation)?)?;
    fs::set_permissions(&exp_dst, fs::Permissions::from_mode(0o444))?;
    let ctx_dst = trust_dir.join("boot-context.json");
    fs::write(&ctx_dst, to_jcs_bytes(&boot_ctx)?)?;
    fs::set_permissions(&ctx_dst, fs::Permissions::from_mode(0o444))?;

    // Bind-mount /run/loam/trust onto itself read-only before switch_root.
    mount(&trust_dir, &trust_dir, "", MountFlags::BIND, None)
        .context("bind-mounting /run/loam/trust")?;
    mount_remount(
        &trust_dir,
        MountFlags::BIND
            | MountFlags::RDONLY
            | MountFlags::NOSUID
            | MountFlags::NODEV
            | MountFlags::NOEXEC,
        "",
    )
    .context("remounting /run/loam/trust read-only")?;

    write_mount_registry(run_loam, kboot, mounted)
}

fn write_mount_registry(run_loam: &Path, kboot: String, mounted: &MountedProducts) -> Result<()> {
    let mut mounts = BTreeMap::new();
    mounts.insert(
        "/usr".to_string(),
        VerifiedMountRecord {
            kind: "base".to_string(),
            erofs_verity_digest: format!("fsverity-sha256:{}", mounted.base_hex),
            mnt_id_unique: mounted.base_mnt_id_unique,
        },
    );
    mounts.insert(
        format!("/opt/loam/apps/{}", mounted.apps_hex),
        VerifiedMountRecord {
            kind: "apps".to_string(),
            erofs_verity_digest: format!("fsverity-sha256:{}", mounted.apps_hex),
            mnt_id_unique: mounted.apps_mnt_id_unique,
        },
    );
    mounts.insert(
        format!("/opt/loam/configs/{}", mounted.config_hex),
        VerifiedMountRecord {
            kind: "config".to_string(),
            erofs_verity_digest: format!("fsverity-sha256:{}", mounted.config_hex),
            mnt_id_unique: mounted.config_mnt_id_unique,
        },
    );
    let mount_reg = VerifiedMountRegistry {
        schema: MOUNT_REGISTRY_SCHEMA,
        kernel_boot_id: kboot,
        mounts,
    };
    let reg_dst = run_loam.join("mounts.json");
    fs::write(&reg_dst, to_jcs_bytes(&mount_reg)?)?;
    fs::set_permissions(&reg_dst, fs::Permissions::from_mode(0o644))?;
    Ok(())
}

const M2_BOOT_PROBE_SCRIPT: &str = r#"#!/usr/bin/bash
set -euo pipefail
KREL="$(uname -r)"
PID1_COMM="$(cat /proc/1/comm 2>/dev/null || echo unknown)"
STEP="init"
emit_fail() {
  local bv=""
  if [ -r /run/loam/boot-verify-result.json ]; then
    bv=" bv=$(tr -d '\n' </run/loam/boot-verify-result.json)"
  fi
  local msg="failed at step ${STEP}${bv}"
  msg="${msg//\"/\'}"
  msg="${msg//\\/\/}"
  printf '\nLOAM_REPORT_BEGIN\n{"ok":false,"mode":"m2-boot-probe","kernel_release":"%s","pid1_comm":"%s","failed_step":"%s","error":"%s"}\nLOAM_REPORT_END\n' \
    "$KREL" "$PID1_COMM" "$STEP" "$msg"
}
trap 'if [ $? -ne 0 ]; then emit_fail; fi' EXIT

STEP="check_current_symlink"
[ -L /run/loam/current ]
CUR_TARGET="$(readlink /run/loam/current)"
[ "$CUR_TARGET" = "/run/loam/generations/${LOAM_BOOTED_SEED}" ]
[ "$(readlink /run/loam/current/apps)" = "/opt/loam/apps/${LOAM_APPS_DIGEST}" ]
[ "$(readlink /run/loam/current/config)" = "/opt/loam/configs/${LOAM_CONFIG_DIGEST}" ]
[ -s /run/loam/current/seed.json ]

STEP="check_trust_ro"
TRUST_OPTS="$(awk '$2 == "/run/loam/trust" { print $4; exit }' /proc/mounts)"
[[ ",$TRUST_OPTS," == *",ro,"* ]]
if touch /run/loam/trust/should-fail 2>/dev/null; then
  exit 1
fi
[ -s /run/loam/trust/pubkey.ed25519 ]
[ -s /run/loam/trust/expect.json ]
[ -s /run/loam/trust/boot-context.json ]

STEP="check_mounts_registry"
[ -s /run/loam/mounts.json ]
grep -Fq '"/usr"' /run/loam/mounts.json
grep -Fq '"mnt_id_unique":' /run/loam/mounts.json

STEP="check_persist_rw"
PERSIST_LINE="$(awk '$2 == "/persist" { print $3 " " $4; exit }' /proc/mounts)"
[[ "$PERSIST_LINE" == ext4\ * ]]
[[ ",${PERSIST_LINE#* }," == *",rw,"* ]]
[ -s /persist/var/lib/loam/deployments/authorized.json ]

STEP="check_pre_pid1_masks"
[ "$(systemctl show -p LoadState --value systemd-sysusers.service)" = "masked" ]
[ "$(systemctl show -p LoadState --value systemd-firstboot.service)" = "masked" ]

STEP="check_boot_verify_and_generator"
[ -z "$(ls -A /etc/systemd/system)" ]
systemctl is-active --quiet loam-boot-verify.service
[ -s /run/loam/boot-verify-result.json ]
BOOT_VERIFY_JSON="$(cat /run/loam/boot-verify-result.json)"
[ "$(systemctl show -p FragmentPath --value "$LOAM_PROBE_UNIT")" = "/run/systemd/generator/${LOAM_PROBE_UNIT}" ]
[ -s /run/loam/etc-state/managed-etc.json ]
[ -L /etc/loam/boot.json ]
[ "$(readlink /etc/loam/boot.json)" = "/run/loam/current/config/boot.json" ]

STEP="check_pam_user_manager"
IFS=$'\t' read -r E1_UID_EXP E1_GID_EXP E1_HOME_EXP < /run/loam/e1-account.tsv
[ -n "$E1_UID_EXP" ] && [ -n "$E1_GID_EXP" ] && [ -n "$E1_HOME_EXP" ]
systemctl start "user@${E1_UID_EXP}.service"
systemctl is-active --quiet "user@${E1_UID_EXP}.service"
[ -S "/run/user/${E1_UID_EXP}/systemd/private" ]
setpriv --reuid="$E1_UID_EXP" --regid="$E1_GID_EXP" --clear-groups -- \
  env HOME="$E1_HOME_EXP" XDG_RUNTIME_DIR="/run/user/${E1_UID_EXP}" \
  systemd-run --user --wait true

STEP="check_probe_service"
LOAM_PROBE_EXEC="$(cat /run/loam/probe-exec.txt)"
for _ in $(seq 1 40); do
  if systemctl is-active --quiet "$LOAM_PROBE_UNIT" && [ -S "$LOAM_PROBE_SOCKET" ]; then
    break
  fi
  sleep 0.1
done
systemctl is-active --quiet "$LOAM_PROBE_UNIT"
PROBE_MSG_JSON="$("$LOAM_PROBE_EXEC" --query "$LOAM_PROBE_SOCKET" --expect-message-file /run/loam/expected-message.txt)"
BOOT_CTX_JSON="$(cat /run/loam/trust/boot-context.json)"
AUTH_JSON="$(cat /persist/var/lib/loam/deployments/authorized.json)"
MOUNTS_JSON="$(cat /run/loam/mounts.json)"

trap - EXIT
printf '\nLOAM_REPORT_BEGIN\n{"ok":true,"mode":"m2-boot-probe","kernel_release":"%s","pid1_comm":"%s","current_target":"%s","trust_ro":true,"persist_rw":true,"sysusers_masked":true,"pam_user_manager_ok":true,"probe_message":%s,"boot_context":%s,"boot_verify":%s,"authorized":%s,"mounts":%s}\nLOAM_REPORT_END\n' \
  "$KREL" "$PID1_COMM" "$CUR_TARGET" "$PROBE_MSG_JSON" "$BOOT_CTX_JSON" "$BOOT_VERIFY_JSON" "$AUTH_JSON" "$MOUNTS_JSON"
"#;

fn write_primary_user_probe_account(accounts: &ConfigAccounts) -> Result<()> {
    let dev_user = accounts
        .users
        .get("dev")
        .context("PAM/E1 probe requires declared 'dev' user in accounts.json")?;
    fs::write(
        "/run/loam/e1-account.tsv",
        format!("{}\t{}\t{}\n", dev_user.uid, dev_user.gid, dev_user.home),
    )
    .context("writing /run/loam/e1-account.tsv")
}

fn stage_m2_boot_probe(
    auth: &ResolvedBootAuth,
    mounted: &MountedProducts,
    accounts: &ConfigAccounts,
    app_svc: &ProbeServiceConfig,
    runtime_exec: &str,
    run_unit_dir: &Path,
) -> Result<TrustedInitrdProbe> {
    let probe_dst = Path::new("/run/loam/m2-boot-probe.sh");
    fs::write(probe_dst, M2_BOOT_PROBE_SCRIPT)?;
    fs::set_permissions(probe_dst, fs::Permissions::from_mode(0o755))?;
    fs::write("/run/loam/expected-message.txt", &app_svc.message)?;
    fs::write("/run/loam/probe-exec.txt", runtime_exec)?;
    write_primary_user_probe_account(accounts)?;

    let probe_unit = format!(
        "[Unit]\n\
         Description=Loam M2 Boot Auth & Generator Verification Probe\n\
         After=multi-user.target loam-boot-verify.service {}\n\
         SuccessAction=poweroff-immediate\n\
         FailureAction=poweroff-immediate\n\
         \n\
         [Service]\n\
         Type=oneshot\n\
         Environment=LOAM_PROBE_UNIT={}\n\
         Environment=LOAM_PROBE_SOCKET={}\n\
         Environment=LOAM_BOOTED_SEED={}\n\
         Environment=LOAM_APPS_DIGEST={}\n\
         Environment=LOAM_CONFIG_DIGEST={}\n\
         ExecStart=/run/loam/m2-boot-probe.sh\n\
         StandardOutput=tty\n\
         StandardError=tty\n\
         TTYPath=/dev/ttyS0\n\
         \n\
         [Install]\n\
         WantedBy=multi-user.target\n",
        app_svc.unit_name,
        app_svc.unit_name,
        app_svc.socket,
        auth.seed_sha256,
        mounted.apps_hex,
        mounted.config_hex
    );
    let unit_name = "loam-m2-boot-probe.service".to_string();
    let unit_sha256 = sha256_hex(probe_unit.as_bytes());
    let wants_dir = run_unit_dir.join("multi-user.target.wants");
    fs::create_dir_all(&wants_dir)?;
    let unit_path = run_unit_dir.join(&unit_name);
    fs::write(&unit_path, &probe_unit)?;
    fs::set_permissions(&unit_path, fs::Permissions::from_mode(0o644))?;
    symlink(format!("../{unit_name}"), wants_dir.join(&unit_name))?;
    Ok(TrustedInitrdProbe {
        unit_name,
        unit_sha256,
        ordered_after_service: app_svc.unit_name.clone(),
        wanted_by_basic: false,
    })
}

fn resolve_app_service_exec(
    manifest: &SeedManifest,
    mounted: &MountedProducts,
    sysroot: &Path,
    app_svc: &ProbeServiceConfig,
) -> Result<(std::path::PathBuf, String)> {
    validate_unit_name(&app_svc.unit_name)?;
    validate_strict_runtime_socket_or_path(&app_svc.socket)?;
    ensure!(
        (1..=300).contains(&app_svc.stop_secs) && (1..=300).contains(&app_svc.abort_secs),
        "m1-probe.service timeouts out of bounds"
    );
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
    Ok((resolved_in_sysroot, runtime_exec))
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

fn stage_tier3_e1_probe(
    mounted: &MountedProducts,
    host_cfg: &ConfigHost,
    accounts: &ConfigAccounts,
    app_svc: &ProbeServiceConfig,
    runtime_exec: &str,
    run_unit_dir: &Path,
) -> Result<TrustedInitrdProbe> {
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
    write_primary_user_probe_account(accounts)?;
    fs::copy(
        "/etc/loam/e1/e1-toolchain.txt",
        "/run/loam/e1-toolchain.txt",
    )
    .context("staging authenticated /run/loam/e1-toolchain.txt from verifier initrd")?;

    // M2_SPEC.md §7.1: NO Wants=m1-probe.service here so E8 genuinely proves
    // generator-driven multi-user.target.wants/m1-probe.service enablement.
    let probe_unit = format!(
        "[Unit]\n\
         Description=Loam M1 Tier 3 Cold-Boot & E1 Verification Probe\n\
         After=multi-user.target loam-boot-verify.service {}\n\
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
        app_svc.unit_name, app_svc.unit_name, app_svc.socket, mounted.apps_hex, mounted.config_hex
    );
    let unit_name = "loam-tier3-probe.service".to_string();
    let unit_sha256 = sha256_hex(probe_unit.as_bytes());
    let wants_dir = run_unit_dir.join("multi-user.target.wants");
    fs::create_dir_all(&wants_dir)?;
    let unit_path = run_unit_dir.join(&unit_name);
    fs::write(&unit_path, &probe_unit)?;
    fs::set_permissions(&unit_path, fs::Permissions::from_mode(0o644))?;
    symlink(format!("../{unit_name}"), wants_dir.join(&unit_name))?;
    Ok(TrustedInitrdProbe {
        unit_name,
        unit_sha256,
        ordered_after_service: app_svc.unit_name.clone(),
        wanted_by_basic: false,
    })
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
