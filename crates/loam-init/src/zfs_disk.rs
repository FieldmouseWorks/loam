//! Suite-gated M3 cold-boot smoke probe staging (`M3_SPEC.md` §5.1).
//!
//! Pure-Rust GPT/ext4/FAT32 binary header parsers and ZFS/ZVOL/mdraid1
//! discovery helpers live in `loam_core::disk_ops` (single shared owner).

use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::Path;

use anyhow::Result;
use loam_core::manifests::TrustedInitrdProbe;
use loam_core::seed::sha256_hex;

/// Stages the suite-gated M3 cold-boot / `@blank` / SeaBIOS+OVMF smoke probe
/// unit (ONLY when `/etc/loam/m2/fault-suite-enabled` is embedded in a test
/// initrd).
pub(crate) fn stage_m3_smoke_probe(
    run_unit_dir: &Path,
    probe_unit_name: &str,
    probe_socket: &str,
    message: &str,
    runtime_exec: &str,
) -> Result<TrustedInitrdProbe> {
    let script_path = Path::new("/run/loam/m3-smoke-probe.sh");
    fs::write(script_path, M3_SMOKE_PROBE_SCRIPT)?;
    fs::set_permissions(script_path, fs::Permissions::from_mode(0o755))?;
    // Copy /init to root-only /run/loam/m3-test-helper strictly inside
    // suite-gated test initrds for pure-Rust M3-E3 stress workloads.
    if Path::new("/init").is_file() {
        let helper_dst = Path::new("/run/loam/m3-test-helper");
        fs::copy("/init", helper_dst)?;
        fs::set_permissions(helper_dst, fs::Permissions::from_mode(0o700))?;
    }
    fs::write("/run/loam/expected-message.txt", message)?;
    fs::write("/run/loam/probe-exec.txt", runtime_exec)?;

    // Strictly inside suite-gated test initrds: install an ephemeral udev rule
    // that configures any attached offline QEMU virtio-net-pci interface
    // (10.0.2.15/24 + default via 10.0.2.2) before loam-boot-settle runs so
    // Step 4/Step 5 network reachability probes exercise real TCP routing (S13).
    // No-op when QEMU runs with `-nic none`.
    let net_script = Path::new("/run/loam/m3-test-net-up.sh");
    fs::write(
        net_script,
        "#!/usr/bin/bash\nset -e\nDEV=\"$1\"\n[ -n \"$DEV\" ] && [ \"$DEV\" != \"lo\" ] || exit 0\n/usr/bin/ip link set \"$DEV\" up\n/usr/bin/ip addr replace 10.0.2.15/24 dev \"$DEV\"\n/usr/bin/ip route replace default via 10.0.2.2 dev \"$DEV\"\n",
    )?;
    fs::set_permissions(net_script, fs::Permissions::from_mode(0o755))?;
    let udev_rules_dir = Path::new("/run/udev/rules.d");
    fs::create_dir_all(udev_rules_dir)?;
    fs::write(
        udev_rules_dir.join("99-loam-m3-test-net.rules"),
        "SUBSYSTEM==\"net\", ACTION==\"add\", KERNEL!=\"lo\", RUN+=\"/usr/bin/bash /run/loam/m3-test-net-up.sh $name\"\n",
    )?;

    let unit_text = format!(
        "[Unit]\n\
         Description=Loam M3 Cold-Boot & Wipe-On-Boot Verification Probe\n\
         After=multi-user.target loam-boot-verify.service loam-boot-settle.service {probe_unit_name}\n\
         \n\
         [Service]\n\
         Type=oneshot\n\
         Environment=LOAM_PROBE_UNIT={probe_unit_name}\n\
         Environment=LOAM_PROBE_SOCKET={probe_socket}\n\
         ExecStart=/run/loam/m3-smoke-probe.sh\n\
         StandardOutput=tty\n\
         StandardError=tty\n\
         TTYPath=/dev/ttyS0\n\
         \n\
         [Install]\n\
         WantedBy=multi-user.target\n"
    );
    let unit_name = "loam-m3-smoke-probe.service".to_string();
    let unit_sha256 = sha256_hex(unit_text.as_bytes());
    let wants_dir = run_unit_dir.join("multi-user.target.wants");
    fs::create_dir_all(&wants_dir)?;
    let dst = run_unit_dir.join(&unit_name);
    fs::write(&dst, &unit_text)?;
    fs::set_permissions(&dst, fs::Permissions::from_mode(0o644))?;
    symlink(format!("../{unit_name}"), wants_dir.join(&unit_name))?;
    Ok(TrustedInitrdProbe {
        unit_name,
        unit_sha256,
        ordered_after_service: probe_unit_name.to_string(),
        wanted_by_basic: false,
    })
}

const M3_SMOKE_PROBE_SCRIPT: &str = r#"#!/usr/bin/bash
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
  printf '\nLOAM_REPORT_BEGIN\n{"ok":false,"mode":"m3-smoke-probe","kernel_release":"%s","pid1_comm":"%s","failed_step":"%s","error":"%s"}\nLOAM_REPORT_END\n' \
    "$KREL" "$PID1_COMM" "$STEP" "$msg"
}
trap 'if [ $? -ne 0 ]; then emit_fail; sync; systemctl --no-block poweroff || poweroff -f; fi' EXIT

STEP="wait_boot_verify_and_settle"
systemctl is-active --quiet loam-boot-verify.service
systemctl is-active --quiet loam-boot-settle.service

# If the offline KVM harness attached a read-only loam_test 9p share, mount it
# AFTER boot-verify and boot-settle have passed and delegate to its scenario.
mkdir -p /mnt/loam-test
modprobe 9pnet_virtio 2>/dev/null || true
modprobe 9p 2>/dev/null || true
if mount -t 9p -o trans=virtio,version=9p2000.L,ro,cache=none loam_test /mnt/loam-test 2>/dev/null; then
  if [ -r /mnt/loam-test/run.sh ]; then
    trap - EXIT
    exec /usr/bin/bash /mnt/loam-test/run.sh
  fi
  umount /mnt/loam-test 2>/dev/null || true
fi

STEP="check_zfs_and_arc"
POOL_HEALTH="$(zpool get -Hp -o value health rpool)"
[ "$POOL_HEALTH" = "ONLINE" ]
ARC_MAX="$(cat /sys/module/zfs/parameters/zfs_arc_max)"
[ -n "$ARC_MAX" ]

STEP="check_efi_or_bios"
FIRMWARE="bios"
if [ -d /sys/firmware/efi ]; then
  FIRMWARE="uefi"
fi

STEP="check_watchdog_conf"
[ -s /run/systemd/system.conf.d/10-loam-watchdog.conf ]

STEP="check_store_rw_0700"
STORE_RW_STAT="$(stat -c '%u:%g:%a' /run/loam/store-rw)"
[ "$STORE_RW_STAT" = "0:0:700" ]

STEP="check_esps_and_identities"
[ -s /boot/grub/grub.cfg ]
[ -s /boot-fallback/grub/grub.cfg ]
cmp -s /boot/grub/grub.cfg /boot-fallback/grub/grub.cfg
[ -s /etc/machine-id ]
[ -s /etc/hostid ]
[ -s /etc/ssh/ssh_host_ed25519_key ]

STEP="check_wipe_on_boot"
VANISH_PRESENT=false
if [ -e /should-vanish ]; then
  VANISH_PRESENT=true
fi
PERSIST_PROBE_PRESENT=false
if [ -s /persist/m3-smoke-probe.txt ]; then
  PERSIST_PROBE_PRESENT=true
fi
echo "ephemeral" > /should-vanish
echo "durable" > /persist/m3-smoke-probe.txt
sync

STEP="check_loam_boot_status_pre_repair"
PRE_STATUS_JSON="$(/usr/bin/loam-boot status --json)"

STEP="check_loam_boot_repair_esp"
REPAIR_ESP_JSON="$(/usr/bin/loam-boot repair-esp --json)"

STEP="check_loam_boot_status_post_repair"
BOOT_STATUS_JSON="$(/usr/bin/loam-boot status --json)"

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

trap - EXIT
printf '\nLOAM_REPORT_BEGIN\n{"ok":true,"mode":"m3-smoke-probe","kernel_release":"%s","pid1_comm":"%s","firmware":"%s","pool_health":"%s","zfs_arc_max":%s,"store_rw_stat":"%s","should_vanish_present":%s,"persist_probe_present":%s,"probe_message":%s,"pre_repair_status":%s,"repair_esp":%s,"boot_status":%s}\nLOAM_REPORT_END\n' \
  "$KREL" "$PID1_COMM" "$FIRMWARE" "$POOL_HEALTH" "$ARC_MAX" "$STORE_RW_STAT" "$VANISH_PRESENT" "$PERSIST_PROBE_PRESENT" "$PROBE_MSG_JSON" "$PRE_STATUS_JSON" "$REPAIR_ESP_JSON" "$BOOT_STATUS_JSON"
sync
systemctl --no-block poweroff || poweroff -f
"#;
