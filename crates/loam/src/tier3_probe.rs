use serde::{Deserialize, Serialize};

use crate::builder::EXPECTED_KERNEL_RELEASE;

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct BootJsonPayload {
    pub format: u32,
    pub runners: Vec<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct Tier3HappyReport {
    pub ok: bool,
    pub mode: String,
    pub kernel_release: String,
    #[serde(default)]
    pub pid1_comm: Option<String>,
    #[serde(default)]
    pub base_mount_ok: bool,
    #[serde(default)]
    pub apps_mount_ok: bool,
    #[serde(default)]
    pub config_mount_ok: bool,
    #[serde(default)]
    pub current_links_ok: bool,
    #[serde(default)]
    pub probe_service_active: bool,
    #[serde(default)]
    pub probe_exec_confined: bool,
    #[serde(default)]
    pub probe_main_pid: Option<u32>,
    #[serde(default)]
    pub probe_message: Option<String>,
    #[serde(default)]
    pub boot_json_runners: usize,
    #[serde(default)]
    pub boot_json: Option<BootJsonPayload>,
    #[serde(default)]
    pub health_probe_ok: bool,
    #[serde(default)]
    pub ca_bundle_ok: bool,
    #[serde(default)]
    pub ld_so_cache_ok: bool,
    #[serde(default)]
    pub accounts_ok: bool,
    #[serde(default)]
    pub verified_accounts_count: usize,
    #[serde(default)]
    pub machine_id_ok: bool,
    #[serde(default)]
    pub machine_id: Option<String>,
    #[serde(default)]
    pub e1_uid: Option<u32>,
    #[serde(default)]
    pub e1_run_output: Option<String>,
    #[serde(default)]
    pub e1_elf_interp: Option<String>,
    #[serde(default)]
    pub e1_no_nix_store: bool,
    #[serde(default)]
    pub boot_verify_ok: bool,
    #[serde(default)]
    pub generator_fragment_ok: bool,
    #[serde(default)]
    pub etc_managed_symlinks_ok: bool,
    #[serde(default)]
    pub pam_user_manager_ok: bool,
    #[serde(default)]
    pub failed_step: Option<String>,
    #[serde(default)]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct Tier3InitRejectionReport {
    pub ok: bool,
    pub mode: String,
    pub kernel_release: String,
    #[serde(default)]
    pub detected_insecure: Option<bool>,
    pub failed_phase: Option<String>,
    pub error_kind: Option<String>,
    #[serde(default)]
    pub errno: Option<i32>,
    pub error: Option<String>,
}

pub struct Tier3HappyExpectation<'a> {
    pub expected_message: &'a str,
    pub expected_machine_id: &'a str,
    pub expected_dev_uid: u32,
    pub expected_accounts_count: usize,
    pub expected_boot_blockers: &'a [&'a str],
}

pub fn evaluate_happy_tier3(report: &Tier3HappyReport, exp: &Tier3HappyExpectation<'_>) -> bool {
    let boot_json_exact = report.boot_json.as_ref().is_some_and(|bj| {
        bj.format == 1
            && bj
                .runners
                .iter()
                .map(String::as_str)
                .eq(exp.expected_boot_blockers.iter().copied())
    });
    report.ok
        && report.kernel_release == EXPECTED_KERNEL_RELEASE
        && report.pid1_comm.as_deref() == Some("systemd")
        && report.base_mount_ok
        && report.apps_mount_ok
        && report.config_mount_ok
        && report.current_links_ok
        && report.probe_service_active
        && report.probe_exec_confined
        && report.probe_main_pid.is_some_and(|pid| pid > 1)
        && report.probe_message.as_deref() == Some(exp.expected_message)
        && report.boot_json_runners == exp.expected_boot_blockers.len()
        && boot_json_exact
        && report.health_probe_ok
        && report.ca_bundle_ok
        && report.ld_so_cache_ok
        && report.accounts_ok
        && report.verified_accounts_count == exp.expected_accounts_count
        && exp.expected_accounts_count > 0
        && report.machine_id_ok
        && report.machine_id.as_deref() == Some(exp.expected_machine_id)
        && report.e1_uid == Some(exp.expected_dev_uid)
        && report.e1_run_output.as_deref() == Some("E1_NATIVE_RUST_OK")
        && report.e1_elf_interp.as_deref() == Some("/lib64/ld-linux-x86-64.so.2")
        && report.e1_no_nix_store
        && report.boot_verify_ok
        && report.generator_fragment_ok
        && report.etc_managed_symlinks_ok
        && report.pam_user_manager_ok
}

pub fn evaluate_tier3_rejection(
    report: &Tier3InitRejectionReport,
    expected_phase: &str,
    expected_kind: &str,
) -> bool {
    !report.ok
        && report.mode == "tier3-boot"
        && report.kernel_release == EXPECTED_KERNEL_RELEASE
        && report.failed_phase.as_deref() == Some(expected_phase)
        && report.error_kind.as_deref() == Some(expected_kind)
}

pub fn evaluate_tier3_storage_rejection(
    report: &Tier3InitRejectionReport,
    expected_mode: &str,
    expected_phase: &str,
    expected_kind: &str,
    expected_errno: Option<i32>,
    expected_insecure: bool,
) -> bool {
    if report.ok
        || report.mode != expected_mode
        || report.kernel_release != EXPECTED_KERNEL_RELEASE
        || report.failed_phase.as_deref() != Some(expected_phase)
        || report.error_kind.as_deref() != Some(expected_kind)
        || report.detected_insecure != Some(expected_insecure)
    {
        return false;
    }
    if let Some(code) = expected_errno
        && report.errno != Some(code)
    {
        return false;
    }
    true
}

pub const TIER3_PROBE_SCRIPT: &str = r#"#!/usr/bin/bash
set -euo pipefail

KREL="$(uname -r)"
PID1_COMM="$(cat /proc/1/comm 2>/dev/null || echo unknown)"
STEP="init"
FAIL_ERR=""

emit_fail() {
  local extra=""
  if [ -s /tmp/dev-e1/rustup.log ]; then
    extra=" rustup_log=$(tail -n 8 /tmp/dev-e1/rustup.log | tr '\n' ' ')"
  fi
  if [ -s /tmp/dev-e1/cargo.log ]; then
    extra="${extra} cargo_log=$(tail -n 8 /tmp/dev-e1/cargo.log | tr '\n' ' ')"
  fi
  local msg="${FAIL_ERR:-command failed at step $STEP}${extra}"
  msg="${msg//\"/\'}"
  msg="${msg//\\/\/}"
  msg="${msg//$'\n'/ }"
  printf '\nLOAM_REPORT_BEGIN\n{"ok":false,"mode":"tier3-boot","kernel_release":"%s","pid1_comm":"%s","failed_step":"%s","error":"%s"}\nLOAM_REPORT_END\n' \
    "$KREL" "$PID1_COMM" "$STEP" "$msg"
}
trap 'if [ $? -ne 0 ]; then emit_fail; fi' EXIT

check_composefs_mount() {
  local mp="$1"
  local line
  line="$(awk -v m="$mp" '$2 == m { print $3 " " $4; exit }' /proc/mounts)"
  local fstype="${line%% *}"
  local opts="${line#* }"
  [ "$fstype" = "overlay" ] || return 1
  [[ ",$opts," == *",ro,"* ]] || return 1
  [[ ",$opts," == *",verity=require,"* ]] || return 1
  [[ ",$opts," != *",upperdir="* ]] || return 1
}

STEP="check_mounts"
check_composefs_mount "/usr"
check_composefs_mount "/opt/loam/apps/${LOAM_APPS_DIGEST}"
check_composefs_mount "/opt/loam/configs/${LOAM_CONFIG_DIGEST}"

STEP="check_current_links"
[ "$(readlink /run/loam/current/apps)" = "/opt/loam/apps/${LOAM_APPS_DIGEST}" ]
[ "$(readlink /run/loam/current/config)" = "/opt/loam/configs/${LOAM_CONFIG_DIGEST}" ]
[ -s /run/loam/current/seed.json ]

STEP="check_probe_service"
LOAM_PROBE_EXEC="$(cat /run/loam/probe-exec.txt)"
for _ in $(seq 1 40); do
  if systemctl is-active --quiet "$LOAM_PROBE_UNIT" && [ -S "$LOAM_PROBE_SOCKET" ]; then
    break
  fi
  sleep 0.1
done
systemctl is-active --quiet "$LOAM_PROBE_UNIT"
MAIN_PID="$(systemctl show -p MainPID --value "$LOAM_PROBE_UNIT")"
[ "$MAIN_PID" -gt 1 ]
ACTUAL_EXE="$(readlink -f "/proc/${MAIN_PID}/exe")"
[ "$ACTUAL_EXE" = "$LOAM_PROBE_EXEC" ]
[[ "$ACTUAL_EXE" == "/opt/loam/apps/${LOAM_APPS_DIGEST}/"* ]]
PROBE_MSG_JSON="$("$LOAM_PROBE_EXEC" --query "$LOAM_PROBE_SOCKET" --expect-message-file /run/loam/expected-message.txt)"

STEP="check_etc_and_accounts"
[ -s /etc/ca-certificates/extracted/tls-ca-bundle.pem ]
[ -s /etc/ssl/certs/ca-certificates.crt ]
[ -s /etc/ld.so.cache ]
LD_OUT="$(ldconfig -p)"
for req_lib in libc.so.6 libgcc_s.so.1; do
  LIB_TARGET="$(printf '%s\n' "$LD_OUT" | awk -v lib="$req_lib" '$1 == lib { print $NF; exit }')"
  [[ "$LIB_TARGET" == /usr/lib/* ]]
  [ -r "$LIB_TARGET" ]
done
EXPECTED_MACHINE_ID="$(tr -d '\r\n' </run/loam/expected-machine-id.txt)"
ACTUAL_MACHINE_ID="$(tr -d '\r\n' </etc/machine-id)"
[ -n "$EXPECTED_MACHINE_ID" ]
[ "$ACTUAL_MACHINE_ID" = "$EXPECTED_MACHINE_ID" ]
VERIFIED_ACCOUNTS=0
while IFS=$'\t' read -r acct_name acct_uid acct_gid acct_home; do
  [ -n "$acct_name" ]
  [ "$(id -u "$acct_name")" = "$acct_uid" ]
  [ "$(id -g "$acct_name")" = "$acct_gid" ]
  [ -d "$acct_home" ]
  [ "$(stat -c '%u:%g:%a' "$acct_home")" = "${acct_uid}:${acct_gid}:750" ]
  VERIFIED_ACCOUNTS=$((VERIFIED_ACCOUNTS + 1))
done < /run/loam/expected-accounts.tsv
[ "$VERIFIED_ACCOUNTS" -gt 0 ]
[ -s /etc/loam/deploy.json ]
cmp -s /etc/loam/boot.json "/opt/loam/configs/${LOAM_CONFIG_DIGEST}/boot.json"
BOOT_JSON_RAW="$(tr -d '\r\n' </etc/loam/boot.json)"
RUNNERS_COUNT="$(grep -o '"[^"]*\.service"' /etc/loam/boot.json | wc -l || true)"
[ -s /etc/loam/health.d/m1-probe.json ]
grep -Fq "\"unit\":\"${LOAM_PROBE_UNIT}\"" /etc/loam/health.d/m1-probe.json
grep -Fq "\"socket\":\"${LOAM_PROBE_SOCKET}\"" /etc/loam/health.d/m1-probe.json
[ -s /etc/loam/state-contracts.json ]

STEP="check_generator_and_boot_verify"
[ -z "$(ls -A /etc/systemd/system)" ]
systemctl is-active --quiet loam-boot-verify.service
[ -s /run/loam/boot-verify-result.json ]
grep -Fq '"ok":true' /run/loam/boot-verify-result.json
FRAG_PATH="$(systemctl show -p FragmentPath --value "$LOAM_PROBE_UNIT")"
[ "$FRAG_PATH" = "/run/systemd/generator/${LOAM_PROBE_UNIT}" ]
grep -Fq 'TimeoutStopSec=' "$FRAG_PATH"
grep -Fq 'TimeoutAbortSec=' "$FRAG_PATH"
EFF_STOP="$(systemctl show -p TimeoutStopUSec --value "$LOAM_PROBE_UNIT")"
EFF_ABORT="$(systemctl show -p TimeoutAbortUSec --value "$LOAM_PROBE_UNIT")"
[ -n "$EFF_STOP" ] && [ "$EFF_STOP" != "infinity" ]
[ -n "$EFF_ABORT" ] && [ "$EFF_ABORT" != "infinity" ]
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

STEP="e1_offline_rustup"
E1_TOOLCHAIN="$(tr -d '\r\n' </run/loam/e1-toolchain.txt)"
[ -n "$E1_TOOLCHAIN" ]
mkdir -p /tmp/dev-e1
chown "${E1_UID_EXP}:${E1_GID_EXP}" /tmp/dev-e1
E1_TOOLCHAIN="$E1_TOOLCHAIN" E1_UID_EXP="$E1_UID_EXP" E1_HOME_EXP="$E1_HOME_EXP" \
  setpriv --reuid="$E1_UID_EXP" --regid="$E1_GID_EXP" --clear-groups -- /usr/bin/bash -euo pipefail -c '
  export HOME="$E1_HOME_EXP"
  export RUSTUP_HOME="${HOME}/.rustup"
  export CARGO_HOME="${HOME}/.cargo"
  export TMPDIR=/tmp/dev-e1
  export RUSTUP_DIST_SERVER=file:///mnt/rustup-mirror
  export RUSTUP_UPDATE_ROOT=file:///mnt/rustup-mirror/rustup
  export RUSTUP_INIT_SKIP_PATH_CHECK=yes
  export PATH="${CARGO_HOME}/bin:/usr/bin"

  [ "$(id -u)" = "$E1_UID_EXP" ]
  cp /mnt/rustup-mirror/rustup-init "$TMPDIR/rustup-init"
  chmod 0755 "$TMPDIR/rustup-init"
  "$TMPDIR/rustup-init" -y --no-modify-path --profile minimal --default-toolchain none >/tmp/dev-e1/rustup.log 2>&1
  "${CARGO_HOME}/bin/rustup" set auto-self-update disable >>/tmp/dev-e1/rustup.log 2>&1
  "${CARGO_HOME}/bin/rustup" toolchain install "$E1_TOOLCHAIN" --profile minimal --no-self-update >>/tmp/dev-e1/rustup.log 2>&1
  "${CARGO_HOME}/bin/rustup" default "$E1_TOOLCHAIN" >>/tmp/dev-e1/rustup.log 2>&1

  mkdir -p "$TMPDIR/hello/src"
  cat >"$TMPDIR/hello/Cargo.toml" <<EOF
[package]
name = "e1-hello"
version = "0.1.0"
edition = "2024"
EOF
  cat >"$TMPDIR/hello/src/main.rs" <<EOF
fn main() {
    println!("E1_NATIVE_RUST_OK");
}
EOF
  cd "$TMPDIR/hello"
  "${CARGO_HOME}/bin/cargo" build --offline --release >/tmp/dev-e1/cargo.log 2>&1
  ./target/release/e1-hello >/tmp/dev-e1/run.out
'

E1_UID="$(stat -c %u /tmp/dev-e1/hello/target/release/e1-hello)"
E1_OUT="$(tr -d '\r\n' </tmp/dev-e1/run.out)"
E1_READELF="$(readelf -l -d /tmp/dev-e1/hello/target/release/e1-hello)"
E1_LDD="$(ldd /tmp/dev-e1/hello/target/release/e1-hello)"
E1_INTERP="$(printf '%s\n' "$E1_READELF" | sed -n 's/.*Requesting program interpreter: \([^]]*\)\].*/\1/p')"
NO_NIX=true
if printf '%s\n%s\n' "$E1_READELF" "$E1_LDD" | grep -q '/nix/store'; then
  NO_NIX=false
fi
if [ -e /nix/store ] || [ -e /run/current-system ]; then
  NO_NIX=false
fi

trap - EXIT
printf '\nLOAM_REPORT_BEGIN\n{"ok":true,"mode":"tier3-boot","kernel_release":"%s","pid1_comm":"%s","base_mount_ok":true,"apps_mount_ok":true,"config_mount_ok":true,"current_links_ok":true,"probe_service_active":true,"probe_exec_confined":true,"probe_main_pid":%s,"probe_message":%s,"boot_json_runners":%s,"boot_json":%s,"health_probe_ok":true,"ca_bundle_ok":true,"ld_so_cache_ok":true,"accounts_ok":true,"verified_accounts_count":%s,"machine_id_ok":true,"machine_id":"%s","e1_uid":%s,"e1_run_output":"%s","e1_elf_interp":"%s","e1_no_nix_store":%s,"boot_verify_ok":true,"generator_fragment_ok":true,"etc_managed_symlinks_ok":true,"pam_user_manager_ok":true}\nLOAM_REPORT_END\n' \
  "$KREL" "$PID1_COMM" "$MAIN_PID" "$PROBE_MSG_JSON" "$RUNNERS_COUNT" "$BOOT_JSON_RAW" "$VERIFIED_ACCOUNTS" "$ACTUAL_MACHINE_ID" "$E1_UID" "$E1_OUT" "$E1_INTERP" "$NO_NIX"
"#;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tier3_evaluators_enforce_exact_fields() {
        let mut good = Tier3HappyReport {
            ok: true,
            mode: "tier3-boot".into(),
            kernel_release: EXPECTED_KERNEL_RELEASE.into(),
            pid1_comm: Some("systemd".into()),
            base_mount_ok: true,
            apps_mount_ok: true,
            config_mount_ok: true,
            current_links_ok: true,
            probe_service_active: true,
            probe_exec_confined: true,
            probe_main_pid: Some(123),
            probe_message: Some("hello-from-m1-v1".into()),
            boot_json_runners: 6,
            boot_json: Some(BootJsonPayload {
                format: 1,
                runners: crate::tier1::EXPECTED_SIX_RUNNERS
                    .iter()
                    .map(|s| (*s).to_string())
                    .collect(),
            }),
            health_probe_ok: true,
            ca_bundle_ok: true,
            ld_so_cache_ok: true,
            accounts_ok: true,
            verified_accounts_count: 5,
            machine_id_ok: true,
            machine_id: Some("0123456789abcdef0123456789abcdef".into()),
            e1_uid: Some(1001),
            e1_run_output: Some("E1_NATIVE_RUST_OK".into()),
            e1_elf_interp: Some("/lib64/ld-linux-x86-64.so.2".into()),
            e1_no_nix_store: true,
            boot_verify_ok: true,
            generator_fragment_ok: true,
            etc_managed_symlinks_ok: true,
            pam_user_manager_ok: true,
            failed_step: None,
            error: None,
        };
        let exp = Tier3HappyExpectation {
            expected_message: "hello-from-m1-v1",
            expected_machine_id: "0123456789abcdef0123456789abcdef",
            expected_dev_uid: 1001,
            expected_accounts_count: 5,
            expected_boot_blockers: crate::tier1::EXPECTED_SIX_RUNNERS,
        };
        assert!(evaluate_happy_tier3(&good, &exp));
        good.probe_main_pid = Some(1);
        assert!(!evaluate_happy_tier3(&good, &exp));
        good.probe_main_pid = Some(123);
        good.verified_accounts_count = 4;
        assert!(!evaluate_happy_tier3(&good, &exp));
        good.verified_accounts_count = 5;
        good.machine_id = Some("ffffffffffffffffffffffffffffffff".into());
        assert!(!evaluate_happy_tier3(&good, &exp));
        good.machine_id = Some("0123456789abcdef0123456789abcdef".into());
        good.boot_json.as_mut().unwrap().runners[0] = "wrong-runner.service".into();
        assert!(!evaluate_happy_tier3(&good, &exp));
    }

    #[test]
    fn tier3_rejection_evaluators_enforce_exact_mode_phase_kind_errno_and_insecure() {
        let rej = Tier3InitRejectionReport {
            ok: false,
            mode: "tier3-boot".into(),
            kernel_release: EXPECTED_KERNEL_RELEASE.into(),
            detected_insecure: None,
            failed_phase: Some("verify_seed".into()),
            error_kind: Some("replay_rejected".into()),
            errno: None,
            error: Some("retired epoch".into()),
        };
        assert!(evaluate_tier3_rejection(
            &rej,
            "verify_seed",
            "replay_rejected"
        ));
        assert!(!evaluate_tier3_rejection(
            &rej,
            "verify_seed",
            "invalid_signature"
        ));

        let storage_rej = Tier3InitRejectionReport {
            ok: false,
            mode: "tier3-boot".into(),
            kernel_release: EXPECTED_KERNEL_RELEASE.into(),
            detected_insecure: Some(false),
            failed_phase: Some("read_apps".into()),
            error_kind: Some("io_eio".into()),
            errno: Some(5),
            error: Some("EIO".into()),
        };
        assert!(evaluate_tier3_storage_rejection(
            &storage_rej,
            "tier3-boot",
            "read_apps",
            "io_eio",
            Some(5),
            false,
        ));
        assert!(!evaluate_tier3_storage_rejection(
            &storage_rej,
            "tier3-boot",
            "read_apps",
            "io_eio",
            Some(5),
            true,
        ));
        assert!(!evaluate_tier3_storage_rejection(
            &storage_rej,
            "tier3-boot",
            "read_base",
            "io_eio",
            Some(5),
            false,
        ));
        assert!(!evaluate_tier3_storage_rejection(
            &storage_rej,
            "tier3-verify-explicit-only",
            "read_apps",
            "io_eio",
            Some(5),
            false,
        ));
    }
}
