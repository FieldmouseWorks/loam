# Loam — Milestone 3 Specification

Concrete engineering specification for **M3: Two-Disk `disk.toml` ZFS Mirror Installer, Builder-Compiled OpenZFS `2.4.5`, ZVOL vs. `mdraid1` Stress Gate, Dual-ESP Hybrid BIOS+UEFI GRUB Trial Boots, Independent Rescue, and Store GC**.

- **Authoritative canon:** [docs/CANON.md](CANON.md) (invariants `I1`–`I12`, especially §3, §4, §5, §6, §7, §8, §10).
- **Baseline:** Milestone 1 (`E1`–`E8`) and Milestone 2 (`M2-E1`–`M2-E8`) complete on `main` (`e4500a2`). Every M1 and M2 invariant, tamper check, and fault-injection criterion remains enforced throughout M3 with zero regressions.
- **Safety boundary (`AGENTS.md` M1–M3):** All development, builds, target virtual disks, and installer/boot rehearsals live strictly inside `/data/scratch/loam-m1/`. Zero host `zfs`/`zpool` commands, zero host block-device opens, zero host mounts or `sudo`, zero writes outside workspace/scratch, and zero real host secrets.
- **Hard M3 Exit Gate (`CANON.md` §10):**
  1. Two-disk `disk.toml` install boots cleanly under **both** legacy BIOS (SeaBIOS) and UEFI (OVMF) with `rpool` mirror, builder-compiled OpenZFS `2.4.5` against `linux-lts-headers`, and `@blank` wipe-on-boot root.
  2. Empirical ZVOL + `ext4 -O verity` memory-pressure stress gate (`M3-E3`, including `CANON.md` §5's 8 GiB ARC cap qualification) passes its quantitative thresholds (or qualifies `mdraid1` fallback and runs the full M3 suite on the winning backend; fails hard if both fail), with functional concurrency & degraded-write qualification on **both** backends.
  3. Candidate, fallback, and independent rescue kernels **all import `rpool` read-write after candidate writes** (`I9`).
  4. Dual-ESP divergence detection, BIOS+UEFI trial-boot promotion, interrupted/panicking/hung/early-stall trial fallback, hardware watchdog reset, degraded-mirror failover + disk replacement resilver, corrupted `seed-store` rescue recovery, and verified store GC all pass offline in KVM (`M3-E1`–`M3-E8`).

---

## 1. M3 Scope & Deliberate Boundaries

| Deliverable | Disposition |
|---|---|
| Strict `disk.toml` schema & static validator (`loam_core::disk`) cleanly separated from `hosts/<name>.toml` (`CANON.md` §1, §7) | **In M3** |
| Builder-compiled OpenZFS `2.4.5` from PGP-verified upstream release tarball against locked `linux-lts-headers` (`6.18.71-2-lts`) inside disposable KVM builder (`I1`, `I3`, `I9`) | **In M3** |
| `StoreBackend` abstraction (`zvol` = `rpool/local/seed-store` ZVOL vs. `mdraid1` = mirrored RAID1 `ext4 -O verity` partition) + mandatory memory-pressure stress gate (`M3-E3a` tight-RAM + `M3-E3b` 8 GiB ARC cap + `M3-E3c` cross-backend concurrency/degraded-write fixture) | **In M3** |
| Disposable KVM two-disk installer (`loam install`) partitioning GPT, creating mirrored `rpool` with pinned compatibility profile, snapshotting `@blank`, formatting `ext4 -O verity` store, seeding `/persist` (including durable `/persist/var/lib/loam/boot-payloads/`), emitting non-destructive `boot-identity.json`, and installing hybrid BIOS (`i386-pc`) + UEFI (`x86_64-efi --removable --no-nvram`) GRUB on both ESPs | **In M3** |
| Unified `authorized.json` (`format = 2`) with global ordered boot selection, durable `staged_boots`, single-file atomic `TrialRecord` lifecycle (`Arming -> Armed -> Consumed -> Failed`), conservative `min_policy_epoch` ratchet, and shared authorization-root enumerator | **In M3** |
| Production two-disk ZFS mirror boot mode in `loam-init` (bounded udev-free discovery, `nowayout=1` `O_CLOEXEC` watchdog handoff, `zfs_arc_max` at module load, GUID-pinned pool/dataset/snapshot verification + plain `zfs rollback`, authorization BEFORE product mounts, `/run/loam/store-rw` + read-only `/run/loam/store`, confined identity checks, production reboot on fatal error) | **In M3** |
| Pure-Rust atomic 1024-byte `grubenv` engine (`loam_core::grubenv`), hardened hybrid `grub.cfg` generator (`loam_core::grub_cfg`), source-derived canonical-GUID `I9` pool-feature verifier (`loam_core::zfs_compat`), and detached signed `rescue-manifest.json` (`loam/rescue/v1\0`) | **In M3** |
| Trusted base `loam-boot` binary (`/usr/bin/loam-boot`) & trusted base units (`loam-boot-settle.service`, `loam-trial-watchdog.timer`, `loam-boot-settle-timeout.service`), with full M2->M3 reserved-unit/Stage-B/override-scanner/live-admission/lock-sharing contract migration | **In M3** |
| Independent out-of-band rescue image (`/loam/rescue/{vmlinuz,initrd[,microcode.img],rescue-manifest.json}` on both ESPs) + full authorized-closure `rescue-rebuild-store` recovery verified end-to-end on corrupted `seed-store` | **In M3** |
| Verified store GC (`loam-boot gc`) delegating EROFS traversal & namespace-wide mounted-image protection to `composefs` `0.10.1` `Repository::gc` under a shared global lock order and bounded supervision | **In M3** |
| Complete offline KVM M3 test harness (`loam test --tier m3`, `M3-E1`–`M3-E8`) exercising SeaBIOS + OVMF (`edk2-x86_64-code.fd` + `edk2-i386-vars.fd`), `-device i6300esb`, QMP `RESET`/`WATCHDOG` verification, power-loss matrix, and M1+M2 zero-regression sign-off | **In M3** |
| Age/`sops` credential staging (`/run/loam/secrets/<gen>`), full `remi`/`burrow`/`Conary` service modules, `fork`/`clone --new-identity`, bare-metal physical cutover | **Deferred to M4** |

---

## 2. Workspace Layout & Single-Owner Boundaries

Every `.rs` file stays modular (`<= 1,000` non-test lines per `house/file-size`), `#![forbid(unsafe_code)]`, zero clippy warnings (`-D warnings`). Nix is never required by any runtime or host binary (OVMF firmware paths are discovered relative to `qemu-system-x86_64`'s `../share/qemu/` and standard Linux `/usr/share/{edk2,OVMF}` locations).

```text
crates/
├── loam-core/
│   └── src/
│       ├── boot_auth.rs     # EXTENDED: Unified authorized.json (format = 2), ordered boot_ids, staged_boots, TrialRecord, shared root enumerator & ratchet
│       ├── manifests.rs     # EXTENDED: 6 STATIC_TRUSTED_BASE_UNITS, loam-trial-watchdog prefix, BootContext M3 fields, BootSettledMarker, RescueManifest
│       ├── state_contract.rs# EXTENDED: Bidirectional post-promotion I7 check across all automatic fallbacks
│       ├── disk.rs          # NEW: Single owner of disk.toml (schema = 1), BootIdentity (non-destructive), DiskLayout, StoreBackend & validation
│       ├── grubenv.rs       # NEW: Single owner of strict 1024-byte GRUB Environment Block parse/validate & atomic durable writes
│       ├── grub_cfg.rs      # NEW: Single owner of deterministic hardened dual-ESP BIOS+UEFI grub.cfg rendering & parsing
│       ├── zfs_compat.rs    # NEW: Single owner of source-derived canonical-GUID I9 pool-feature manifest & feature@*/unsupported@* verification
│       ├── boot_trial.rs    # NEW: Shared /run/loam/tx/switch.lock + active live-tx guard, boot-failed.json, pstore summary, BootBlocker & GcRootPin DTOs
│       └── ...              # Existing durable.rs, etc_reconcile*, seed.rs, rpc.rs, units_manifest.rs, vendor_units.rs
├── loam-boot/               # NEW: Trusted base binary -> /usr/bin/loam-boot
│   └── src/
│       ├── main.rs          # CLI: status | stage | trial | repair-esp | settle | gc | disk-replace | rescue-rebuild-store | internal-trial-timeout
│       ├── esp.rs           # Dual-ESP mount/fsync/divergence audit, durable boot-payloads sync, grub.cfg/grubenv/rescue sync, BIOS+UEFI grub-install
│       ├── stage.rs         # Offline bundle auth, store-rw verity ingest, I7/I9 checks, durable Seed + boot-payloads + staged_boots persistence, ESP sync
│       ├── trial.rs         # BootBlocker/boot-failed/I7/I9/ESP pre-checks, active-tx & revision revalidation under lock, atomic Armed + grubenv update
│       ├── settle.rs        # Serialized commit-point arbitration (settle vs internal-trial-timeout), network/watchdog/pool probes, reconciliation for all BootSelections
│       ├── gc.rs            # Locked pin-root snapshot, complete image+object pre-check, bounded composefs 0.10.1 Repository::gc delegation
│       └── recover.rs       # Degraded disk-replace (ZFS + mdraid1 resync + layout update) & rescue-rebuild-store full-closure recovery
├── loam-init/               # Extended: production ZFS mirror boot (bounded udev-free discovery, watchdog handoff, GUID-pinned @blank, store-rw/ro) + rescue mode
├── loam-agent/              # Extended: OpenZFS 2.4.5 deterministic build, full vendor surface audit, InstallTwoDisk, per-image closure packing
├── loam-switch/             # Extended: S6 contract migration, shared /run/loam/tx/switch.lock + store.lock GC-pin protocol, promoted-trial live admission
├── loam-generator/          # Unchanged systemd generator
└── loam/                    # Extended: seed.lock [zfs] + M3 Arch closure, `loam install`, `loam build --boot-identity`, OVMF/SeaBIOS/QMP launcher, `--tier m3`
```

### Forbidden Duplications Preserved (`CANON.md` §8)

1. **`grubenv.rs` is the sole owner** of reading/writing GRUB `grubenv` files via `durable::write_atomic_durable_under` + `BoundedFlock`. Never invoke `grub-editenv` in place.
2. **`zfs_compat.rs` is the sole owner** of `I9` ZFS pool-feature checking across `loam install`, `loam-boot stage`/`trial`/`settle`/`rescue-rebuild-store`, and `M3-E5`.
3. **`AuthorizedDeployments::all_authorized_seed_digests()`** in `boot_auth.rs` is the single authorization-root enumerator shared by GC, `rescue-rebuild-store`, and `min_policy_epoch` ratcheting.
4. **`loam_core::boot_trial` owns `/run/loam/tx/switch.lock`** and the active live-transaction check shared by `loam-switch` and `loam-boot` (zero duplicated lock paths!).
5. **`composefs 0.10.1`'s `Repository::gc`** is the sole owner of EROFS external backing-object traversal, namespace-wide mounted-image `LOCK_SH` probing, and object deletion.
6. **`/etc/loam/boot.json`** (emitted by `loam`'s linker from `Capability::BootBlocker` + declared network/health probes) is the sole inventory read by `loam-boot trial` and `loam-boot settle`.
7. **Destructive `disk.toml` isolation (`CANON.md` §7):** `disk.toml` is loaded **only** by `loam install` and `loam test --tier m3`. `loam build` accepts only non-destructive `boot-identity.json` (`--boot-identity`) for packing host-bound production/rescue initrds; `loam build`, `loam-switch`, and `loam-boot stage`/`trial`/`settle` have zero disk-partitioning or ZFS-pool-destruction interface.

---

## 3. Builder-Compiled OpenZFS `2.4.5`, Vendor Surface & Pool Feature Safety (`I1`, `I3`, `I9`)

### 3.1 Cryptographically Pinned Source Closure (`seed.lock` `[zfs]`)

`fixtures/seed.lock` adds a `[zfs]` table verified offline via `crates/loam/src/pgp.rs` (`sequoia-openpgp`, subkey-pinned, zero `gpg` binary dependency):

```toml
[zfs]
version = "2.4.5"
tarball_url = "https://github.com/openzfs/zfs/releases/download/zfs-2.4.5/zfs-2.4.5.tar.gz"
tarball_filename = "zfs-2.4.5.tar.gz"
tarball_sha256 = "d67b9492c4457e0825fe9265e5a5fd4d7563b0d0a75ca91e5bcf9674f1d3dfec"
sig_url = "https://github.com/openzfs/zfs/releases/download/zfs-2.4.5/zfs-2.4.5.tar.gz.asc"
sig_filename = "zfs-2.4.5.tar.gz.asc"
sig_sha256 = "da4a06ba490238dae31f9d9526ff35100ebb29485380ae19a4c14bf8c16aaa80"
signing_key_file = "openzfs-release-keys.asc"
signing_key_fpr = "<exact verified signing subkey fingerprint from zfs-2.4.5.tar.gz.asc>"
```

- `loam fetch-lock` downloads and verifies `zfs-2.4.5.tar.gz` + `.asc` into `/data/scratch/loam-m1/cache/zfs/` using subkey-pinned `sequoia-openpgp` verification against `fixtures/openzfs-release-keys.asc`.
- `fixtures/seed.lock` pins the M3 Arch `2026-12-28` runtime closure (adding `grub 2:2.16-1`, `efibootmgr 18-4`, `dosfstools 4.2-5`, `gptfdisk 1.0.10-3`, `mdadm 4.6-2`, `openssh 10.6p2-1`, and transitive runtime deps, all `TrustedOnly` PGP-verified) plus the minimal 7 build-only `[[zfs_build_package]]` closure (`linux-lts-headers 6.18.71-2`, `make 4.4.1-3`, `bc 1.08.2-1`, `pahole 1:1.32-1`, `xxhash 0.8.4-1`, `guile 3.0.12-1`, `gc 8.2.12-2`; the upstream release tarball ships pre-generated autotools scripts, so `autoconf`/`automake`/`libtool`/`m4` are not required).

### 3.2 Deterministic OpenZFS Build, Finalization Order & Base Fingerprint (`I1`, `I3`)

Inside the disposable KVM builder (`loam-agent`):
1. Extract the verified OpenZFS tarball into fixed path `/build/zfs-src`.
2. Configure and build userspace + kernel modules against locked `/usr/lib/modules/6.18.71-2-lts/build` with merged-usr paths (`--prefix=/usr --sbindir=/usr/bin --libdir=/usr/lib --libexecdir=/usr/lib/zfs --with-udevdir=/usr/lib/udev --with-systemdunitdir=/usr/lib/systemd/system --with-systemdgeneratordir=/usr/lib/systemd/system-generators --with-mounthelperdir=/usr/bin --with-config=all --disable-pyzfs --disable-static`) and normalized build environment (`SOURCE_DATE_EPOCH=0`, `KBUILD_BUILD_TIMESTAMP="Thu Jan 1 00:00:00 UTC 1970"`, `KBUILD_BUILD_USER=loam`, `KBUILD_BUILD_HOST=loam`, `ZERO_AR_DATE=1`, `-ffile-prefix-map=/build/zfs-src=. -Wl,--build-id=none`, normalized `zstd` module compression, epoch-0 mtimes).
3. Install ALL Arch packages AND compiled OpenZFS `2.4.5` userspace, kernel modules, `/usr/lib/udev/zvol_id`, compatibility profiles, and vendor systemd artifacts into the target `base` root **BEFORE** running `finalize_arch_base`:
   - Run `depmod -b <target_root> 6.18.71-2-lts`; assert `modinfo` on `zfs.ko.zst`/`spl.ko.zst` matches `vermagic=6.18.71-2-lts` and `version=2.4.5*` with zero unresolved dependencies.
   - **Complete vendor surface audit (`I3`):** `finalize_arch_base` audits the ENTIRE resulting `/usr/lib/systemd/system/` (every unit, timer, target, `.wants`/`.requires` symlink, alias, preset from Arch + OpenZFS + `mdadm` + `grub`), `/usr/lib/systemd/system-generators/` (explicitly auditing or stripping unreviewed vendor generators such as `zfs-mount-generator` so `loam-init` + `loam-generator` retain sole mount/unit ownership), `/usr/lib/systemd/system.conf.d/`, and `/usr/local/lib/systemd/{system,system-generators}` against `fixtures/vendor-units.lock.toml`.
   - Assert zero vendor package ships reserved binaries (`usr/bin/loam-switch`, `usr/bin/loam-boot` once introduced in Step 3, `usr/lib/systemd/system-generators/loam-generator`) or any `STATIC_TRUSTED_BASE_UNITS` before Loam installs them into `/usr`.
   - **Source-derived OpenZFS Feature Manifest (`/usr/share/loam/zfs-features.json`):** Parse `zfeature_register(...)` calls directly from the locked OpenZFS `2.4.5` source (`module/zcommon/zfeature_common.c`, capturing exact upstream GUIDs such as `org.freebsd:zstd_compress` and read-only compatibility flags) AND the compiled `/usr/share/zfs/compatibility.d/` files to emit canonical sorted `/usr/share/loam/zfs-features.json` inside `base` (and inside rescue initrd): `{ schema: 1, openzfs_version, kernel_release, supported_rw_features: BTreeMap<name, canonical_guid>, supported_ro_features: BTreeMap<name, canonical_guid>, compatibility_profiles: BTreeMap<profile, BTreeSet<name>> }`. Never hand-code GUID mappings!
4. **Shared `base` fingerprint & `I1` proof:** `compute_base_inputs_fingerprint` (`crates/loam/src/cache.rs`) hashes cold and warm build inputs together: in Step 2, `[zfs]` (`version`, `tarball_sha256`, `sig_sha256`, `signing_key_fpr`), OpenZFS configure/determinism flags, `vendor-units.lock.toml`, and locked Arch/Rust closures (verified with `[zfs]` cache-invalidation negative and two genuinely independent clean builds proving identical `base.erofs_verity_digest`); in Step 3, extended alongside introducing `crates/loam-boot` and its 3 new trusted base units (verified with `loam-boot` and trusted-unit cache-invalidation negatives).

### 3.3 Canonical-GUID Pool Feature Safety (`I9`) & Authenticated Rescue Capabilities

- `disk.toml` pins `[pool].compatibility` (default `"openzfs-2.2-linux"`). **Automatic `zpool upgrade` is strictly forbidden** everywhere.
- `boot-identity.json` carries both the independently pinned `pool_compatibility` name AND the pinned profile's exact canonical feature GUID set (`pinned_profile_feature_guids: BTreeSet<String>`) into **both** production and rescue initrds (so runtime verification never trusts mutable pool properties alone!).
- **`loam_core::zfs_compat::verify_pool_feature_compatibility`** parses `zpool get -Hp -o property,value all <pool>`:
  1. **Reject `unsupported@*` immediately:** ANY property matching `unsupported@<guid>` (whether `inactive` OR `readonly`) fails closed with `E_ZFS_FEATURE_INCOMPATIBLE`.
  2. **Independent profile enforcement:** Verify `zpool get -Hp -o value compatibility <pool> == boot_identity.pool_compatibility` AND verify every `feature@<name>` whose value is `enabled` or `active` maps via source-derived GUID tables to a GUID inside `boot_identity.pinned_profile_feature_guids`. Reject any unknown feature, profile drift (`compatibility=off`), or out-of-profile enabled feature!
  3. **Intersection across all retained kernels:** Every `enabled` or `active` pool feature GUID MUST appear in the intersection of `supported_rw_features.values()` for:
     - Candidate's **fs-verity-verified `base` product** (`/usr/share/loam/zfs-features.json`),
     - Every retained deployment's (`active_boot_id`, `previous_boot_id`, `pinned_boot_id`) **fs-verity-verified `base` product** (never unverified ESP sidecars!), AND
     - The installed **detached Ed25519-signed `/loam/rescue/rescue-manifest.json`** (`loam/rescue/v1\0`, verified against `/run/loam/trust/pubkey.ed25519` + `expect.json`, `rescue_epoch >= authorized.min_rescue_epoch`, and exact SHA-256 match against `/loam/rescue/{vmlinuz,initrd[,microcode.img]}` on mounted ESPs).
  4. **Detached signed `rescue-manifest.json` (`format = 1`):** Canonical RFC 8785 JSON signed with domain `b"loam/rescue/v1\0"` binding `{ format: 1, host, target, rescue_epoch, kernel_sha256, initrd_sha256, microcode_sha256, openzfs_version, supported_rw_features, signature }`. Any unsigned, wrong-host, downgraded, or tampered rescue manifest or binary fails closed (`E_RESCUE_SIGNATURE_INVALID` / `E_ESP_DIVERGENCE`).

---

## 4. Declarative `disk.toml`, Non-Destructive `boot-identity.json` & Installer (`loam install`)

### 4.1 `disk.toml` Schema (`schema = 1`, `#[serde(deny_unknown_fields)]`)

```toml
schema = 1
host = "m1-lab"             # MUST match compiled host.name
target = "x86_64-linux-gnu" # MUST match compiled host.target
host_id = "654b177f"        # 8 lowercase hex chars -> 4-byte LE /etc/hostid

[[disk]]
role = "primary"
serial = "loam-disk-a"      # Matched directly via /sys/block/<dev>/serial (udev-free)
esp_mount = "/boot"
esp_label = "LOAM-ESP-A"
bios_boot_mib = 1
esp_mib = 512

[[disk]]
role = "fallback"
serial = "loam-disk-b"
esp_mount = "/boot-fallback"
esp_label = "LOAM-ESP-B"
bios_boot_mib = 1
esp_mib = 512

[pool]
name = "rpool"
mode = "mirror"
ashift = 12
autotrim = true
compatibility = "openzfs-2.2-linux"
arc_max_bytes = 268435456   # 256 MiB in M3-E1/E3a VM fixture; 8589934592 (8 GiB) in M3-E3b & bare metal
compression = "zstd"
acltype = "posixacl"
xattr = "sa"
dnodesize = "auto"
atime = "off"

[store]
backend = "zvol"            # "zvol" (rpool/local/seed-store) | "mdraid1" (mirrored partition p3 + ZFS on p4)
size_mib = 4096             # Sized from measured M3 closure (~2 GiB warm) + 3 retained deployments + staging headroom
volblocksize = "16K"        # Used when backend = "zvol"

[watchdog]
driver = "i6300esb"         # Kernel module: "iTCO_wdt" on Intel bare metal; "i6300esb" in KVM
identity = "i6300ESB timer" # Exact /sys/class/watchdog/watchdog*/identity string (distinct from driver!)
initrd_timeout_secs = 60
runtime_timeout_secs = 30
trial_settle_secs = 180     # 30 in KVM trial/fault fixtures

[datasets]
# Required core datasets: local/root (@blank), safe/persist (/persist), safe/home (/home), safe/data (/data), reserved
reserved_bytes = 21474836480
min_pool_bytes_for_reserve = 214748364800

[[datasets.extra]]
name = "local/scratch"
mountpoint = "/data/scratch"
auto_snapshot = false

[[datasets.extra]]
name = "local/cache"
mountpoint = "/data/cache"
auto_snapshot = false
```

### 4.2 Static `disk.toml` Validation Rules (`loam_core::disk`)

Rejects:
- `schema != 1`, unknown fields, `disk.host != host.name` or `disk.target != host.target`, invalid `host_id` (not 8 lowercase hex chars or `"00000000"`).
- Anything other than 2 disks (`"primary"` + `"fallback"`), duplicate `serial`/`esp_mount`/`esp_label`, invalid serial characters, `bios_boot_mib < 1`, `esp_mib < 256`.
- `ashift` outside `9..=16`, invalid `pool.name`, empty `compatibility`, `arc_max_bytes < 64 MiB`.
- `store.size_mib < 2048`, invalid `volblocksize`, unsupported watchdog driver (`iTCO_wdt`, `i6300esb`, `softdog`), missing/invalid `watchdog.identity` (including driver-name-only mismatches such as `identity = "i6300esb"` or `identity = "softdog"`), `initrd_timeout_secs` outside `15..=300`, `runtime_timeout_secs` outside `10..=120`, `trial_settle_secs` outside `15..=600`.
- **Strict extra-dataset mountpoint confinement:** normalize every `datasets.extra[].mountpoint` (reject `..`, `//`, trailing slash, non-absolute) and allow ONLY direct subtrees under `/data/<child>`, `/var/lib/<child>`, or `/var/cache/<child>` — structurally blocking any shadow over `/`, `/usr`, `/etc`, `/opt`, `/run`, `/dev`, `/proc`, `/sys`, `/boot`, `/boot-fallback`, `/persist`, `/home`, or `/root`.

### 4.3 Two-Disk Partition Layouts

| Partition | `backend = "zvol"` (Primary) | `backend = "mdraid1"` (Empirical Fallback) |
|---|---|---|
| **`p1`** | `1 MiB` BIOS Boot (`EF02`, GRUB `i386-pc` `core.img`) | `1 MiB` BIOS Boot (`EF02`) |
| **`p2`** | `esp_mib` ESP (`EF00`, FAT32, `/boot` or `/boot-fallback`) | `esp_mib` ESP (`EF00`, FAT32) |
| **`p3`** | Remaining space ZFS mirror member (`BF00`, `rpool`); holds ZVOL `rpool/local/seed-store` (`ext4 -O verity`) | `store.size_mib` Linux RAID (`FD00`, mdadm 1.2 RAID1 `loam-seed-store`, `ext4 -O verity`) |
| **`p4`** | *(none)* | Remaining space ZFS mirror member (`BF00`, `rpool`) |

### 4.4 Disposable KVM Installer (`loam install`) & Non-Circular Manifest Signing

`loam install <host.toml> --disk-config <disk.toml> --lock <seed.lock> --disk-a <scratch-raw-a> --disk-b <scratch-raw-b> --out-dir <scratch-dir>` (strictly confined inside `/data/scratch/loam-m1/` during M3; sparse 10 GiB raw disks):

1. Builds verified `base` (with OpenZFS `2.4.5`, `/usr/share/loam/zfs-features.json`, `loam-boot`, `loam-switch`, `loam-generator`, and 6 trusted base units), `apps`, and `config` (`base.erofs_verity_digest` remains 100% host-independent per `I1`).
2. **Phase A (Disk layout & immutable identity capture inside disposable KVM installer `loam-agent` `InstallTwoDisk`):**
   - Discovers target disks udev-free via `/sys/block/{vd*,nvme*,sd*}/serial` (bounded `15s` wait), verifying two distinct devices and refusing non-empty disks unless `wipe = true`.
   - Writes 4-byte LE `/etc/hostid` from `disk.host_id` BEFORE `zpool create`.
   - Partitions both disks (`sgdisk --zap-all` + aligned GPT), waits (bounded `15s`) for kernel `devtmpfs` partition nodes, formats both ESPs (`mkfs.vfat -F 32 -n <esp_label>`), and records each ESP's FAT volume UUID.
   - Creates `rpool` mirror (`-o ashift=12 -o autotrim=on -o compatibility=<profile> -o cachefile=none -R /mnt/install-root`), creates all core + extra datasets, and immediately takes `zfs snapshot rpool/local/root@blank` while `local/root` is empty.
   - Captures immutable 64-bit ZFS GUIDs (`pool_guid`, `root_dataset_guid`, `blank_snapshot_guid`), formats `seed-store` (`zvol` via `zvol_id` or `mdraid1` via `mdadm --create` capturing `mdraid_uuid`) with pinned `store_fs_uuid` (`mkfs.ext4 -F -O verity,^metadata_csum_seed -b 4096 -U <store_fs_uuid> -L loam-store`), and emits **`boot-identity.json`**:
     `{ schema: 1, host, target, host_id, pool_name, pool_guid, pool_compatibility, pinned_profile_feature_guids, root_dataset_guid, blank_snapshot_guid, store_backend, store_fs_uuid, mdraid_uuid, initial_member_serials, esp_part_num, zfs_part_num, raid_part_num, watchdog, arc_max_bytes, extra_datasets }`.
3. **Phase B (Non-circular initrd packing & detached signing on host — zero circular hashes!):**
   - Pack production `initrd` embedding ONLY immutable trust inputs: `/etc/loam/trust/{pubkey.ed25519, expect.json, boot-identity.json}` (NEVER `seed.json`!) -> finalize and hash `initrd_sha256` (plus `kernel_sha256` and optional `microcode_sha256`).
   - Pack independent rescue `initrd` embedding ONLY immutable trust inputs: `/etc/loam/trust/{pubkey.ed25519, expect.json, boot-identity.json}` + `/usr/share/loam/zfs-features.json` (NEVER `rescue-manifest.json`!) -> finalize and hash rescue `initrd_sha256` (and rescue `kernel_sha256`).
   - Sign **detached** canonical `seed.json` (`loam/manifest/v1\0`, binding `kernel_sha256`, `initrd_sha256`, optional `microcode_sha256`, `base`, `apps`, `config`, `state`) and **detached** canonical `rescue-manifest.json` (`loam/rescue/v1\0`, binding rescue `kernel_sha256`, rescue `initrd_sha256`, optional `microcode_sha256`, `openzfs_version`, `supported_rw_features`).
   - *(Subsequent `loam build --boot-identity <boot-identity.json>` reuses this exact non-destructive Phase B contract to build candidate boot bundles without ever reading `disk.toml`!)*
4. **Phase C (Store ingest, `/persist` seeding & dual-ESP installation):**
   - Ingests initial Seed's `base`, `apps`, and `config` into `seed-store` (`repo.require_verity()` + `IntegrityPolicy::Explicit(VerityState::Enabled)`), verifies all three with `open_digest` + `objects_for_image` + `open_object`, and executes mandatory **`repo.sync()`** (`syncfs`) BEFORE writing `authorized.json`.
   - Writes `/persist`:
     - `/persist/var/lib/loam/deployments/authorized.json` (`format = 2`, `revision = 1`, `active_boot_id = initial_boot_id`, `min_rescue_epoch = 1`, `trial = None`),
     - `/persist/var/lib/loam/seeds/<seed_sha256>.json` (`0444`),
     - Durable verified boot payload store: `/persist/var/lib/loam/boot-payloads/boots/<initial_boot_id_hex>/{vmlinuz, initrd[, microcode.img]}` (`0444`) and `/persist/var/lib/loam/boot-payloads/rescue/{vmlinuz, initrd[, microcode.img], rescue-manifest.json}` (`0444`),
     - `/persist/var/lib/loam/disk-layout.json` (`0644`, ESP FAT UUIDs/labels/mounts, active member serials, partition numbers — updated atomically by `disk-replace`),
     - `/persist/etc/machine-id` (`0444`, exact `host.machine_id`), `/persist/etc/hostid` (`0444`, exact 4-byte LE `disk.host_id`), `/persist/etc/ssh/ssh_host_ed25519_key` (`0600`) & `.pub` (`0644`).
   - Installs hybrid BIOS (`grub-install --target=i386-pc --boot-directory=<esp> --recheck <disk>`) + UEFI removable (`grub-install --target=x86_64-efi --efi-directory=<esp> --boot-directory=<esp> --removable --no-nvram`) independently on **both** Disk A and Disk B, copies verified `/loam/boots/<initial_boot_id_hex>/*` and `/loam/rescue/*`, writes hardened `grub.cfg` and clean 1024-byte `grubenv` to both ESPs, `fsync`s, unmounts, and runs `zpool export rpool`.

---

## 5. `loam-init` Production ZFS Boot, Independent Rescue & Image Closures

### 5.1 Production Two-Disk ZFS Boot Sequence (`loam.zfs_pool=`)

M1 (`loam.seed=`) and M2 single-disk (`loam.boot=` without `loam.zfs_pool=`) remain unchanged. Preserves `crates/loam-init/src/tier3.rs:244`'s strict **authorization-before-product-mount** sequence:

1. **Bounded Driver+Identity-Pinned Hardware Watchdog Arming & Clean Handoff:**
   - Load embedded `/etc/loam/trust/{pubkey.ed25519, expect.json, boot-identity.json}` and verify `loam.zfs_pool == boot_identity.pool_name` and `loam.store == boot_identity.store_backend`.
   - Load the pinned watchdog kernel module `boot_identity.watchdog.driver` (`i6300esb`, `iTCO_wdt`, or `softdog`) via `finit_module` with **`nowayout=1`**.
   - Scan `/sys/class/watchdog/watchdog*` and require **exactly one** device whose trimmed `/sys/class/watchdog/watchdogN/identity` equals `boot_identity.watchdog.identity` (rejecting missing, ambiguous, or driver-name-only mismatches — never hardcode `/dev/watchdog0`!). Capture its resolved `(dev_path, major, minor)` from `/sys/class/watchdog/watchdogN/dev`.
   - Open `<dev_path>` with **`O_RDWR | O_CLOEXEC`**, verify `fstat` character-device `(major, minor)` matches sysfs, set `WDIOC_SETTIMEOUT` to `boot_identity.watchdog.initrd_timeout_secs`, and perform NO unconstrained background keepalive loop.
   - Right before `execve("/sbin/init")`, send one final `WDIOC_KEEPALIVE` and **close `<dev_path>` WITHOUT writing magic-close `'V'`** (`nowayout=1` keeps hardware armed while releasing exclusive open so PID 1 acquires `<dev_path>` cleanly).
   - Project `/run/systemd/system.conf.d/10-loam-watchdog.conf` (`WatchdogDevice=<resolved_path>`, `RuntimeWatchdogSec=<N>s`, `0644` root-owned) BEFORE `switch_root` and record `{ driver, identity, dev_path, major, minor, runtime_timeout_secs, system_conf_sha256 }` in read-only `/run/loam/trust/boot-context.json`.
   - **Production fatal-error disposition:** On any fatal error in `loam.zfs_pool=` mode (unless test-only `loam.on_failure=poweroff` is explicitly set under the suite capability), emit the structured JSON error report, `sync()`, pause `2s` for serial flush, and call **`sys::reboot()`** (`RB_AUTOBOOT`) rather than `power_off()`.

2. **Deterministic Modules, `zfs_arc_max`, Constrained Member Discovery & GUID-Pinned Pool Import:**
   - Load kernel modules in topological `modules.dep` dependency order (resolved via `resolve_modules_dep_order`, automatically loading transitive dependencies such as `nvme-auth`/`nvme-keyring`, `iTCO_vendor_support`/`intel_pmc_bxt`, `reed_solomon`, `spl`, `zfs`), passing `zfs_arc_max=<boot_identity.arc_max_bytes>` directly to `finit_module` for `zfs.ko.zst`.
   - Write 4-byte LE `/etc/hostid` from `boot_identity.host_id` before calling `zpool`.
   - **Constrained udev-free member discovery (bounded `15s` wait):** Scan `/sys/block/{vd*,nvme*,sd*}` (never loop/ram/dm), verify GPT partition table type GUID `6A898CC3-1DD2-11B2-99A6-080020736631` (`BF00`) at `boot_identity.zfs_part_num`, and populate private `/run/loam/import-devs/` exclusively with validated `BF00` partition nodes (admitting initial serials AND any replacement member carrying the exact `pool_guid` ZFS label — explicit disk-replacement policy without requiring an initrd rebuild!).
   - Import **strictly by numeric 64-bit `pool_guid`**: `zpool import -N -o cachefile=none -d /run/loam/import-devs <pool_guid>` (bounded `15s` retry, never `-f`). Then query **`zpool get -Hp -o value guid <boot_identity.pool_name>`** (passing the expected pool **name**, not numeric GUID!) and assert exact 64-bit equality with `boot_identity.pool_guid`! Handles healthy 2-disk and degraded 1-disk mirrors while rejecting any foreign same-name pool!

3. **GUID-Pinned `@blank` Verification & Plain Rollback:**
   - Verify `zfs get -Hp -o value guid <pool>/local/root == boot_identity.root_dataset_guid`.
   - List ALL snapshots and bookmarks (`zfs list -H -t snapshot,bookmark -o name,guid -d 1 <pool>/local/root`): require **EXACTLY ONE entry** matching `<pool>/local/root@blank` and `guid == boot_identity.blank_snapshot_guid`. Reject any substituted `@blank` or extra snapshot/bookmark!
   - Execute plain `zfs rollback <pool>/local/root@blank` (**never `-r`**) and mount `<pool>/local/root` at `/sysroot`.

4. **Mount `/persist`, Resolve/Consume Authorization & Authenticate Exact Seed (BEFORE Mounting Products!):**
   - Mount `<pool>/safe/persist` at `/mnt/persist` (and bind into `/sysroot/persist`).
   - Under `authorized.lock`, resolve `loam.boot=<boot_id>` against `authorized.json` (`format = 2`), with **trial-first precedence** (enforcing disjointness of `staged_boots`/`trial` from `deployments`):
     - `trial == Some(Armed)` matching `loam_boot` -> `BootSelection::PendingTrial`; **atomically in ONE durable write** of `authorized.json`, transition `trial.phase = Consumed` and set `trial.kernel_boot_id = Some(live_kboot)`. (A non-consumable `trial.phase == Arming` is NEVER bootable and fails closed with `boot_id_not_authorized` -> reboot!)
     - `loam_boot == active_boot_id` -> `BootSelection::Confirmed`.
     - `loam_boot == previous_boot_id` -> `BootSelection::FallbackPrevious`.
     - `loam_boot == pinned_boot_id` -> `BootSelection::FallbackPinned`.
   - **Initrd-time abandoned-trial invalidation (BEFORE `switch_root`):** On ANY non-trial resolution (`Confirmed`, `FallbackPrevious`, or `FallbackPinned`), if `authorized.trial` is `Some(t)` with `t.phase` in `Arming | Armed | Consumed`, `loam-init` IMMEDIATELY commits `t.phase = Failed { reason: "abandoned_trial_on_non_trial_boot" }` in ONE durable atomic write under `authorized.lock` BEFORE `switch_root` — ensuring that even a crash before userspace `loam-boot settle` runs can NEVER leave an abandoned trial replayable on Disk B!
   - Load `/mnt/persist/var/lib/loam/seeds/<seed_sha256>.json` (confined root-owned) and authenticate Ed25519 signature (`I11`), `host`/`target` against embedded `expect.json`, `policy_epoch >= min_policy_epoch`, `compute_boot_id(&seed) == loam_boot`, and `apps.requires_base == base.abi_id` (`I12`).
   - On `PendingTrial`: record `trial_consumed_mono_ns` and `trial_deadline_mono_ns = trial_consumed_mono_ns + trial_settle_secs * 1e9` in read-only `/run/loam/trust/boot-context.json`, create marker `/run/loam/trust/pending-trial`, and write authenticated `/run/systemd/system/loam-trial-watchdog.timer.d/10-deadline.conf` resetting `OnBootSec=` before assigning `<ceil_secs>s` (SHA-256 recorded in `boot-context.json`).

5. **Mount Writable Backing `seed-store`, Read-Only Bind & Authenticated Three Products (`I2`):**
   - Discover `seed-store` udev-free (bounded `15s` wait):
     - `zvol`: scan `/dev/zd*`, invoke packed `/usr/lib/udev/zvol_id /dev/zd<N>` matching exact `<pool>/local/seed-store`.
     - `mdraid1`: collect validated GPT `FD00` (`A19D880F-05FC-4D3B-A006-743F0F84911E`) partition nodes at `boot_identity.raid_part_num` from `/sys/block/{vd*,nvme*,sd*}` and run `mdadm --assemble --uuid=<boot_identity.mdraid_uuid> --run /dev/md/loam-seed-store <validated_fd00_devs>` (bounded `15s` wait, degraded-safe read-write).
   - Verify the resolved block device's `ext4` superblock UUID equals `boot_identity.store_fs_uuid` before mounting!
   - Mount `seed-store` `ext4` (`rw,nodev,nosuid,noexec,errors=remount-ro`) at root-only (`0700`) `/run/loam/store-rw` (allowing clean ext4 journal recovery after power loss), assert `repo.require_verity()` + `IntegrityPolicy::Explicit(VerityState::Enabled)`, create read-only bind mount at `/run/loam/store` (`MS_BIND`, then `MS_REMOUNT | MS_BIND | MS_RDONLY | MS_NODEV | MS_NOSUID | MS_NOEXEC`), and mount the authenticated Seed's exact `base` (`/sysroot/usr`), `apps`, and `config` strictly through `/run/loam/store/repo` with `IntegrityPolicy::Explicit(VerityState::Enabled)` and `verity=require`. Record `store_repo_path: "/run/loam/store/repo"` and `store_rw_repo_path: Some("/run/loam/store-rw/repo")` in `boot-context.json`.

6. **Unconditional Boot-Time `I7`, Remaining Datasets, Surviving ESPs & Confined Identity Projection:**
   - Enforce boot-time `I7` state contracts across booted + all retained slots (from verified `composefs` mounts).
   - Mount `safe/home`, `safe/data`, and declared `extra_datasets`; scan GPT `EF00` partitions (bounded `10s`) matching FAT volume UUIDs in `/mnt/persist/var/lib/loam/disk-layout.json` and mount surviving ESPs (`/boot`, `/boot-fallback`, `vfat,umask=0077,noexec,nosuid,nodev`), continuing cleanly in degraded mode if one disk is detached.
   - Open `/mnt/persist/etc/{machine-id, hostid}` and `/mnt/persist/etc/ssh/ssh_host_ed25519_key{,.pub}` via confined `O_PATH | O_NOFOLLOW` descriptors, verifying regular-file type, root ownership (`0:0`), strict modes (`0444`, `0600`/`0644`, root-owned `0755` parent dirs), exact `machine-id == host.machine_id`, and exact `hostid == boot_identity.host_id` before materializing `/sysroot/etc/{machine-id,hostid}` and binding `/sysroot/etc/ssh`.
   - Project `/run/loam/trust/`, `/run/loam/mounts.json`, `/run/loam/current`, pre-PID-1 mandatory masks, and `switch_root` into systemd.

### 5.2 Independent Out-of-Band Rescue & Full-Closure Recovery (`CANON.md` §5)

- **Boot isolation:** `/loam/rescue/{vmlinuz,initrd[,microcode.img],rescue-manifest.json}` on both ESPs. Booting `loam.mode=rescue` NEVER mounts, reads, or depends on `seed-store`, `composefs`, or `/usr`. Automated rescue-probe hooks are gated behind the M2 suite-only `/etc/loam/m2/fault-suite-enabled` capability.
- **Fail-closed full-closure `loam-boot rescue-rebuild-store --bundle <dir> [--reconcile-abandoned-trial]`:**
  1. Imports `rpool` by pinned `pool_guid` via constrained `BF00` discovery, verifies `zpool get guid <pool_name> == pool_guid` and `I9` against rescue's own `zfs-features.json` + `boot-identity.json`'s `pinned_profile_feature_guids`, and mounts `/persist` read-only first to load `authorized.json` (`format = 2`, binding-checked against embedded `expect.json`).
  2. Enumerates the complete target Seed closure using the shared **`AuthorizedDeployments::all_authorized_seed_digests()`** (covering ALL `deployments[*]`, `staged_boots[*]`, AND `trial`!).
     - If `--reconcile-abandoned-trial` is passed and `trial`/`staged_boots` are unpromoted/abandoned, computes the complete confirmed `deployments[*]` closure instead, verifies it 100% first, and atomically reconciles abandoned `trial -> Failed -> boot-failed.json -> None` + clears `staged_boots` + clears ESP `next_entry` / regenerates `grub.cfg` BEFORE formatting — guaranteeing `authorized.json` NEVER retains dangling references to missing products!
  3. **BEFORE any destructive write to the store device:** verifies EVERY Seed in the target closure inside `<bundle>` against embedded `pubkey.ed25519`, `expect.json`, `min_policy_epoch`, `retired_seeds`, `compute_boot_id`, `apps.requires_base == base.abi_id`, AND verifies EVERY referenced `base`, `apps`, `config` EROFS image + every referenced backing object's pure-Rust fs-verity digest in `<bundle>`. Any missing retained/staged/trial Seed or product, wrong host, retired Seed, or tampered object fails closed with ZERO writes!
  4. Only after 100% pre-verification: formats the verified target store device (`zvol` via `zvol_id` or `mdraid1` via pinned `mdraid_uuid` over validated `FD00` partitions) with `mkfs.ext4 -F -O verity,^metadata_csum_seed -b 4096 -U <boot_identity.store_fs_uuid> -L loam-store`, mounts ONLY that freshly initialized target at `/run/loam/rescue-target`, asserts `repo.require_verity()`, sets `IntegrityPolicy::Explicit(VerityState::Enabled)`, ingests the entire verified closure, verifies every image with `open_digest` + `objects_for_image` + `open_object`, `repo.sync()`, unmounts, reconciles any missing verified Seed JSON files under `/persist/var/lib/loam/seeds/`, and exports `rpool`.

### 5.3 Per-Image Executable, Kernel-Module, Data-Asset & Library Closure Inventory

Every packed initrd/appliance image undergoes three mandatory build-time closure verifications (with explicit build-time negative tests for a missing ELF shared library, a missing kernel module dependency in `modules.dep`, AND a missing GRUB platform directory or OpenZFS compatibility profile!):
1. **ELF dynamic closure (`ldd`):** copies the dynamic loader and every resolved shared library from finalized `base`, rejecting any missing `.so`, broken symlink, or unresolved interpreter.
2. **Recursive kernel-module dependency closure (`resolve_modules_dep_order`):** resolves EVERY root module's complete transitive dependency closure from finalized `modules.dep` + `modules.builtin` (capturing transitive dependencies such as `nvme-auth`/`nvme-keyring` for `nvme-core`, `iTCO_vendor_support`/`intel_pmc_bxt` for `iTCO_wdt`, and `reed_solomon` for `ramoops`) and packs every non-builtin `.ko.zst` plus `modules.dep`/`modules.builtin`.
3. **Explicit non-ELF runtime data assets:** verifies and packs required non-ELF runtime directories (GRUB `i386-pc` & `x86_64-efi` platform modules/boot images and OpenZFS `compatibility.d/` profiles).

| Image | Packed Executables & Helpers | Root Kernel Modules (recursively resolved via `modules.dep`) | Non-ELF Runtime Data & Embedded Trust/Config |
|---|---|---|---|
| **Disposable Installer (`loam-agent`)** | `loam-agent`, `loam-boot`, `bash`, coreutils, `sgdisk`, `mkfs.vfat`, `mkfs.ext4`, `zpool`, `zfs`, `zvol_id`, `mdadm`, `grub-install`, `grub-mkimage`, `ssh-keygen`, `mount`, `umount`, `pacman` | `virtio_blk`, `virtio_scsi`, `sd_mod`, `nvme`, `vfat`, `nls_iso8859-1`, `ext4`, `erofs`, `overlay`, `md-mod`, `raid1`, `zfs`, `9p`, `9pnet_virtio` | `/usr/lib/grub/i386-pc/`, `/usr/lib/grub/x86_64-efi/`, `/usr/share/grub/`, `/usr/share/zfs/compatibility.d/` (ephemeral; no host trust keys) |
| **Production Initrd (`loam-init`)** | `loam-init`, `zpool`, `zfs`, `zvol_id`, `mdadm` | `virtio_blk`, `virtio_scsi`, `sd_mod`, `nvme`, `vfat`, `nls_iso8859-1`, `ext4`, `erofs`, `overlay`, `md-mod`, `raid1`, `zfs`, `i6300esb`, `iTCO_wdt`, `softdog`, `ramoops` | `/etc/loam/trust/{pubkey.ed25519, expect.json, boot-identity.json}` |
| **Independent Rescue Initrd (`/loam/rescue/initrd`)** | `loam-init`, `loam-boot`, `bash`, coreutils, `zpool`, `zfs`, `zvol_id`, `mdadm`, `mkfs.ext4`, `e2fsck`, `fsck.vfat`, `sgdisk`, `grub-install`, `mount`, `umount` | Same root modules as Production Initrd (plus `9p`, `9pnet_virtio` only when suite capability enabled) | `/usr/lib/grub/i386-pc/`, `/usr/lib/grub/x86_64-efi/`, `/usr/share/grub/`, `/usr/share/zfs/compatibility.d/`, `/etc/loam/trust/{pubkey.ed25519, expect.json, boot-identity.json}`, `/usr/share/loam/zfs-features.json` |

---

## 6. Authoritative State, Hardened GRUB, Settlement & M2 Contract Migration (`loam-boot`)

### 6.1 Unified `authorized.json` (`format = 2`), Rotation & Conservative Epoch Ratchet

Replaces M2's `format = 1` workspace-wide (zero dual-format shims) and deletes separate `last-trial.json`:

```json
{
  "format": 2,
  "revision": 7,
  "host": "m1-lab",
  "target": "x86_64-linux-gnu",
  "min_policy_epoch": 1,
  "min_rescue_epoch": 1,
  "active_boot_id": "sha256:...",
  "previous_boot_id": "sha256:...",
  "pinned_boot_id": null,
  "deployments": {
    "sha256:...": {
      "current_confirmed": "<seed_sha256>",
      "previous_confirmed": null,
      "pinned_fallback": null,
      "confirmed_tx": null
    }
  },
  "staged_boots": {
    "sha256:<cand_boot_id>": {
      "seed_sha256": "<cand_seed_sha256>",
      "kernel_sha256": "...",
      "initrd_sha256": "...",
      "microcode_sha256": null,
      "staged_at_revision": 7
    }
  },
  "retired_seeds": [],
  "trial": {
    "trial_id": "<uuid>",
    "boot_id": "sha256:<cand_boot_id>",
    "seed_sha256": "<cand_seed_sha256>",
    "armed_from_boot_id": "sha256:<active_boot_id>",
    "phase": "armed",
    "kernel_boot_id": null
  }
}
```

- **Structural invariants (`AuthorizedDeployments::validate()`):** `active_boot_id`, `previous_boot_id` (if `Some`), and `pinned_boot_id` (if `Some`) MUST exist in `deployments`; `staged_boots.keys()` and `trial.boot_id` (when `Arming | Armed | Consumed`) MUST be **disjoint** from `deployments.keys()`; `phase` is `"arming"` (non-consumable preparation while writing ESPs) | `"armed"` (consumable once after all required ESP updates succeed) | `"consumed"` | `{ "failed": { "reason": "..." } }`.
- **Promotion rotation, eviction, retirement & conservative ratchet (`commit_trial_promotion`):**
  1. `old_prev = previous_boot_id.replace(old_active_boot_id)`; `active_boot_id = cand_boot_id`; insert `deployments[cand_boot_id]` (`current_confirmed = cand_seed_sha256`); remove `cand_boot_id` from `staged_boots`; set `trial = None`.
  2. If `old_prev` is no longer referenced by `active_boot_id`, `previous_boot_id`, or `pinned_boot_id`, evict `deployments.remove(&old_prev)`: every evicted Seed not present in `all_authorized_seed_digests()` is inserted into `retired_seeds`.
  3. **Conservative `min_policy_epoch` ratchet (matching M2 `boot_auth.rs:408`):** compute `floor = min(seed_epochs[d] for d in all_authorized_seed_digests())`; advance `min_policy_epoch = floor` ONLY when `floor > min_policy_epoch` (never stranding an epoch-1 retained fallback when promoting an epoch-2 candidate!).
- **Deterministic `grub.cfg` renderer inputs & ESP payload convergence:** `grub.cfg` is a pure deterministic function of **(1) `authorized.json` (`format = 2`)**, **(2) authenticated `boot-identity.json`** (`host`, `pool_name`, `store_backend`), **(3) resolved signed Seed metadata** for every active/fallback/staged `boot_id` (specifically optional `products.base.microcode_sha256`), and **(4) signed `rescue-manifest.json`** (including optional rescue `microcode_sha256`). Every referenced kernel/initrd/microcode/rescue payload is durably persisted under `/persist/var/lib/loam/boot-payloads/` BEFORE referencing it in `authorized.json` — making `repair-esp` (tested with optional microcode both present and absent!), interrupted `stage`/`settle` recovery, and returning degraded-disk reconciliation 100% replayable and idempotent!

### 6.2 Hardened Hybrid `grub.cfg` & Atomic 1024-Byte `grubenv`

Rendered exclusively by `loam_core::grub_cfg` onto every ESP (`/boot/grub/grub.cfg`, `/boot-fallback/grub/grub.cfg`):

```grub
# Generated deterministically by loam-boot (format=2)
serial --unit=0 --speed=115200
terminal_input console serial
terminal_output console serial

set default="loam-boot-<active_boot_id_hex>"
set timeout=3
set next_entry=""

if [ -s "$prefix/grubenv" ]; then
  load_env --file "$prefix/grubenv" next_entry
fi

if [ -n "${next_entry}" ]; then
  set loam_candidate="${next_entry}"
  set next_entry=""
  if save_env --file "$prefix/grubenv" next_entry; then
    if [ "${loam_candidate}" = "loam-boot-<valid_entry_1>" ] || [ "${loam_candidate}" = "loam-boot-<valid_entry_2>" ]; then
      set default="${loam_candidate}"
    fi
  fi
fi

menuentry "Loam <host> (<boot_id_short>)" --id "loam-boot-<boot_id_hex>" {
  linux /loam/boots/<boot_id_hex>/vmlinuz loam.boot=sha256:<boot_id_hex> loam.zfs_pool=<pool> loam.store=<backend> panic=10 console=tty0 console=ttyS0,115200n8 consoleblank=0
  initrd /loam/boots/<boot_id_hex>/initrd
}
# When signed seed.products.base.microcode_sha256 is Some(...):
#   initrd /loam/boots/<boot_id_hex>/microcode.img /loam/boots/<boot_id_hex>/initrd
# ... menuentries for previous_boot_id, pinned_boot_id, staged_boots, and loam-rescue ...
```

- **Three GRUB safety guarantees:** (1) `load_env --file "$prefix/grubenv" next_entry` whitelists ONLY `next_entry`; (2) `set default="${loam_candidate}"` executes ONLY inside `if save_env ...; then`, failing safe to confirmed default on torn/read-only/failing GRUB block writes; (3) `loam_candidate` is checked against the explicit statically generated entry whitelist.
- **`loam_core::grubenv`:** Strict 1024-byte `# GRUB Environment Block\n` parser/writer using `write_atomic_durable_under` + `BoundedFlock`. Rejects non-1024-byte or truncated blocks as `E_GRUBENV_CORRUPT`.

### 6.3 M2 -> M3 Contract Migration (`manifests.rs`, `dir_scan.rs`, `verify_systemd.rs`, `loam-switch`)

- **`RESERVED_RECOVERY_PREFIXES`:** add `"loam-trial-watchdog"` alongside `"loam-revert"`, `"loam-switch-activate"`, `"loam-boot-settle"`, `"loam-boot-verify"`.
- **`STATIC_TRUSTED_BASE_UNITS` (6 units in `/usr/lib/systemd/system/`):** `loam-revert@.service`, `loam-revert-escalate@.service`, `loam-boot-verify.service`, **`loam-boot-settle.service`**, **`loam-trial-watchdog.timer`**, **`loam-boot-settle-timeout.service`**.
- **`FORBIDDEN_BARE_RESERVED_UNITS`:** remove `"loam-boot-settle.service"`, add `"loam-trial-watchdog.service"`.
- **Explicit installed enablement symlinks in `/usr/lib/systemd/system/` (audited in `vendor-units.lock.toml` AND verified in Stage B!):**
  1. `multi-user.target.requires/loam-boot-verify.service -> ../loam-boot-verify.service` (preserved from M2).
  2. `sysinit.target.wants/loam-trial-watchdog.timer -> ../loam-trial-watchdog.timer` (`DefaultDependencies=no`, `ConditionPathExists=/run/loam/trust/pending-trial`, `Before=sysinit.target`, `OnBootSec=180s`, `AccuracySec=1s`, `Unit=loam-boot-settle-timeout.service`).
  3. `multi-user.target.wants/loam-boot-settle.service -> ../loam-boot-settle.service` (`Requires=loam-boot-verify.service`, `After=loam-boot-verify.service network-online.target` + declared critical health units such as `m1-probe.service`, `Type=oneshot`, `RemainAfterExit=yes`, `TimeoutStartSec=60s`, `ManagedOOMPreference=omit`, `ExecStart=/usr/bin/loam-boot settle`).
- **Timeout escalation unit (`loam-boot-settle-timeout.service`):** `DefaultDependencies=no`, `JobTimeoutSec=10s`, `JobTimeoutAction=reboot-force`, `FailureAction=reboot-force`, `Type=oneshot`, `TimeoutStartSec=15s`, `ManagedOOMPreference=omit`, `OOMScoreAdjust=-1000`, `ExecStart=/usr/bin/loam-boot internal-trial-timeout`.
- **Stage B & Override Scanner (`verify_systemd.rs`, `dir_scan.rs`):**
  - Verify exact provenance (`FragmentPath`, `ExecStart`, timeouts, `ManagedOOMPreference=omit`, dependencies, and installed enablement edges) of all 6 static trusted base units; preserve negative tests for unauthorized substitutions/drop-ins.
  - Keep `/etc/systemd/system.conf.d` strictly EMPTY; validate `/run/systemd/system.conf.d/` contains ONLY root-owned `10-loam-watchdog.conf` matching `boot-context.json`'s exact SHA-256 (empty when watchdog is absent).
  - Allow `/run/systemd/system/loam-trial-watchdog.timer.d/10-deadline.conf` ONLY on `PendingTrial` boots when matching `boot-context.json`'s exact SHA-256; the file MUST reset the default timer (`[Timer]\nOnBootSec=\nOnBootSec=<ceil_secs>s`) so deadlines both shorter (`30s`) and longer (`240s`) than `180s` fire accurately!
- **Live Admission After Trial Promotion (`loam-switch/src/stage.rs`):**
  - Require `authorized.active_boot_id == boot_ctx.boot_id` AND `authorized.trial.is_none()`.
  - Accept EITHER `boot_selection == Confirmed` OR (`boot_selection == PendingTrial` AND verified root-owned `/run/loam/boot-settled.json` matching `(live_kboot, boot_id, booted_seed_sha256, consumed_trial_id)`).

### 6.4 Dual-ESP Divergence, Bidirectional `I7`, `stage`, `trial` & Serialized Settlement

- **Dual-ESP Divergence Audit (`loam-boot trial` pre-check & `status`):**
  - When both ESPs are mounted: verify canonical shared payloads (`/grub/grub.cfg`, `/grub/grubenv` with empty `next_entry`, every referenced `/loam/boots/<boot_id>/{vmlinuz,initrd[,microcode.img]}` matched against signed Seed SHA-256s, and `/loam/rescue/{vmlinuz,initrd[,microcode.img],rescue-manifest.json}` verified against `pubkey.ed25519` + `min_rescue_epoch`) are valid and identical across both ESPs. Any single corruption fails closed with `E_ESP_DIVERGENCE` without mutating `authorized.json` or either ESP.
  - When one ESP is unmounted (degraded mirror): `status` flags `esp_degraded: true`; `trial` refuses unless `--allow-degraded-esp`; `settle` promotes on the surviving ESP cleanly.
- **Bidirectional `I7` Admission (`loam_core::state_contract`):**
  - Both `loam-boot stage` and `loam-boot trial` evaluate `check_boot_state_contracts` on `booted = candidate` against current retained slots **AND** evaluate `booted = F` for EVERY automatic fallback `F` in `R_post = { candidate } ∪ { retained fallbacks }` under worst-case post-candidate writes (`candidate.may_write`). Rejects asymmetric transitions as `E_MIGRATION_REQUIRED`.
- **`loam-boot stage --bundle <dir>` (slow ESP/store I/O strictly outside transaction locks; `repo.sync()` BEFORE authorization commit!):**
  1. Acquires `store.lock -> esp.lock`: authenticates `seed.json` (`I11`, `I12`, rejects `cand_boot_id == active_boot_id` with `E_USE_LIVE_SWITCH` and any `cand_boot_id ∈ authorized.deployments` with `E_BOOT_ID_ALREADY_RETAINED`, checks `policy_epoch >= min_policy_epoch` and `!retired_seeds`), verifies bundle `vmlinuz`/`initrd`/`microcode` SHA-256s, imports & fs-verity-verifies `base`/`apps`/`config` into `/run/loam/store-rw/repo` (verifying `open_digest` + `objects_for_image` + `open_object`), executes mandatory **`repo.sync()`** (`syncfs`, ensuring every ext4 object & image link is durable before ZFS authorization references them!), writes temporary `/run/loam/gc-roots/stage-<id>.json`, runs `I9` & bidirectional `I7`, and atomically persists `/persist/var/lib/loam/seeds/<sha256>.json` (`0444`) AND `/persist/var/lib/loam/boot-payloads/boots/<cand_boot_id_hex>/{vmlinuz,initrd[,microcode.img]}` (`0444`) BEFORE touching `authorized.json`!
  2. Briefly acquires `/run/loam/tx/switch.lock -> authorized.lock`: rejects with `E_LIVE_SWITCH_ACTIVE` if any live switch transaction is non-terminal (`Preparing`/`Arming`/`Armed`/`Published`/`Reconciling`/`PendingConfirmation`/`Fencing`/`Reverting`/`Retiring`/`RebootEscalation`), rejects if `trial.is_some()` or collision/epoch/retirement drifted, commits `staged_boots[cand_boot_id]` in `authorized.json`, removes `stage-<id>.json`, captures `rev`, and IMMEDIATELY releases `authorized.lock -> switch.lock`!
  3. While still holding `esp.lock` (outside transaction locks): copies verified payloads from `/persist/var/lib/loam/boot-payloads/` to `/loam/boots/<cand_boot_id_hex>/` and atomically writes canonical `grub.cfg` on all mounted ESPs, releasing `esp.lock -> store.lock`.
- **`loam-boot trial <boot_id> [--seed <seed_sha256>] [--force] [--retry-failed] [--no-reboot]` (two-phase `Arming -> Armed`; strict `store.lock -> esp.lock` order!):**
  1. Acquires **`store.lock -> esp.lock`** (strictly respecting the §7.2 global lock order with zero lock inversion against `stage` or `gc`!): snapshots `authorized.json` (`rev0`), runs full dual-ESP divergence & payload SHA-256 verification, `BootBlocker` check (`/etc/loam/boot.json`), `boot-failed.json` check, and (via bounded `store.lock`-guarded repository access) bidirectional `I7` and `I9` checks outside transaction locks.
  2. **Phase 1 (Non-consumable `Arming` commit):** Briefly acquires `/run/loam/tx/switch.lock -> authorized.lock`: rejects with `E_LIVE_SWITCH_ACTIVE` if any live switch is active, rejects if `authorized.revision != rev0` (`E_CONCURRENT_REVISION_CHANGE`) or `trial.is_some()`, revalidates `staged_boots[boot_id]` (matching `--seed` if provided, disjoint from `deployments`), re-verifies persisted signed Seed + epoch + retirement, commits **`trial = Some(TrialRecord { phase: Arming, ... })`** in `authorized.json` (`rev1`), and IMMEDIATELY releases `authorized.lock -> switch.lock`.
  3. **Phase 2 (All required ESP updates under `esp.lock`):** Atomically writes `next_entry=loam-boot-<boot_id_hex>` to **ALL** required mounted ESPs (both Disk A and Disk B, or surviving ESP only with `--allow-degraded-esp`) via `write_grubenv_atomic`. If a crash occurs after Disk A alone, `trial.phase` is still non-consumable `Arming`, so Disk A CANNOT consume the trial!
  4. **Phase 3 (Consumable `Armed` promotion):** ONLY AFTER all required ESP updates succeed, briefly re-acquires `/run/loam/tx/switch.lock -> authorized.lock`, verifies no active live switch and `trial.trial_id == tid && trial.phase == Arming && authorized.revision == rev1`, atomically promotes **`trial.phase: Arming -> Armed`** (`rev2`), and releases `authorized.lock -> switch.lock -> esp.lock -> store.lock`!
- **Serialized Settlement, Timeout Arbitration & All-Selection Reconciliation (`loam-boot settle` & `internal-trial-timeout`):**
  - **`PendingTrial` (`loam-boot settle`):**
    1. Runs all checks outside `authorized.lock`: `boot-verify-result.json { ok: true }` for `(live_kboot, boot_id, booted_seed_sha256)`, verified 3-product mounts, `/etc/hostid`, **active identity-pinned hardware watchdog proof** (resolved `/sys/class/watchdog/watchdogN/{identity,state,nowayout,dev}` matching `boot_ctx.watchdog` `(identity, major, minor)`, `state == "active"`, `nowayout == "1"`, `/proc/1/fd/*` holding the exact resolved `<dev_path>` character device `(major, minor)`, `RuntimeWatchdogUSec == runtime_timeout_secs * 1e6`), `rpool` health + `I9`, **offline network reachability probe** (non-loopback guest NIC + routing + bounded connect/response against declared offline peer in `boot.json`), and critical health checks (`m1-probe`).
    2. Acquires `esp.lock -> switch.lock -> authorized.lock` (clamped to remaining time before `trial_deadline_mono_ns`), verifies `trial == Some(Consumed)` matching `(trial_id, live_kboot, boot_id, seed_sha256)`, rechecks **`CLOCK_MONOTONIC < trial_deadline_mono_ns` immediately before rename**, and runs `commit_trial_promotion` (single atomic `authorized.json` rename with conservative epoch ratchet!), releases `authorized.lock -> switch.lock`.
    3. **ONLY AFTER durable commit succeeds:** atomically writes `/run/loam/boot-settled.json`, updates `grub.cfg` `default` & clears `next_entry` on all mounted ESPs under `esp.lock`, releases `esp.lock`, and stops `loam-trial-watchdog.timer`.
    4. If verification fails BEFORE deadline: under `authorized.lock` transitions `trial.phase = Failed { reason }`, logs idempotently to `boot-failed.json`, clears ESP `next_entry`, and reboots into previous confirmed default.
  - **`internal-trial-timeout` (`TimeoutStartSec=15s`, `FailureAction=reboot-force`):**
    1. Exits 0 immediately if `boot_selection != PendingTrial` or `kernel_boot_id != live_kboot`.
    2. Acquires `authorized.lock` (bounded `5s`; on lock/persist failure exits non-zero -> `FailureAction=reboot-force` + direct `reboot(RB_AUTOBOOT)` fallback).
    3. If `trial == None && active_boot_id == boot_ctx.boot_id` (settler already committed): exits 0 cleanly!
    4. Otherwise verifies `trial` matches `(trial_id, live_kboot)` in `Consumed`, atomically marks `trial.phase = Failed { reason: "trial_settle_timeout" }` (fencing any late settler), performs bounded best-effort `boot-failed.json` + ESP `next_entry` cleanup, and triggers immediate reboot (`systemctl --no-block reboot --force` with direct `reboot(RB_AUTOBOOT)` fallback).
  - **`Confirmed`, `FallbackPrevious` & `FallbackPinned` Reconciliation (`loam-boot settle`):**
    1. Whenever `authorized.trial == Some(t)` (already transitioned to `Failed` by `loam-init` before `switch_root` on non-trial boots, plus defensive Phase 1 handling if `Arming | Armed | Consumed` is ever observed in userspace):
       - **Phase 1 (Defensive durable invalidation under `switch.lock -> authorized.lock`):** If `t.phase` is still `Arming`, `Armed`, or `Consumed`, atomically commit `t.phase = Failed { reason }` in `authorized.json` and release `authorized.lock -> switch.lock`.
       - **Phase 2 (Idempotent replayable cleanup under `esp.lock`):** Read `/var/lib/systemd/pstore/`, idempotently append `{ trial_id, boot_id, seed_sha256, kernel_boot_id, reason, pstore_summary }` to `/persist/var/lib/loam/boot-failed.json` (deduplicated by `trial_id`), and clear `next_entry` on all mounted ESPs.
       - **Phase 3 (Final record removal under `switch.lock -> authorized.lock`):** Only after Phase 2 succeeds, verify `trial.trial_id == t.trial_id && matches!(trial.phase, Failed { .. })` and atomically set `trial = None` in `authorized.json`!
    2. Audits mounted ESPs against `authorized.json` + `/persist/var/lib/loam/boot-payloads/`: flags `esp_divergent: true` in `loam-boot status` (blocking new trials until `loam-boot repair-esp` converges all mounted ESPs — including returning offline disks or interrupted promotions!). On `FallbackPrevious`/`FallbackPinned`, NEVER silently demotes `active_boot_id`; reports `booted_non_active_fallback: true` so the operator explicitly runs `loam-boot repair-esp` (completing an interrupted promotion) or an explicit rollback!

---

## 7. Empirical ZVOL vs. `mdraid1` Stress Gate (`M3-E3`), Lock Order & Store GC

### 7.1 Mandatory ZVOL + `ext4 -O verity` Memory-Pressure Stress Gate (`CANON.md` §5)

All profiles set `kernel.hung_task_timeout_secs=30`, active `systemd-oomd`, active `i6300esb` hardware watchdog (`30s`), and an external host-side wall-clock timeout:
- **`M3-E3a` (Continuous KVM Torture — 2 GiB RAM, 256 MiB ARC cap, 180s run, 300s host bound):** Fast regression gate run on every `--tier m3`.
- **`M3-E3b` (Production ARC Cap Qualification — 12 GiB RAM, 8 GiB ARC cap = `8589934592`, 180s run, 480s host bound):** Matches `CANON.md` §5's exact 8 GiB ARC cap (run inside `heavy --` on `remi`) to empirically settle the default `StoreBackend`.
- **`M3-E3c` (Cross-Backend Functional Qualification — 30s run):** Runs unconditionally on the **non-winning** backend (e.g., `mdraid1` when `zvol` wins) proving concurrent `/run/loam/store-rw` ingest + `FS_IOC_ENABLE_VERITY` + `loam-boot gc` + cold `composefs` reads AND degraded 1-disk read-write operation on both backends.

**Four concurrent workloads in `E3a`/`E3b` (stalled/unfinished ops count as failures):**
1. **Workload A (ZFS ARC & TXG saturation):** Parallel writers syncing `>= 1,024 MiB` (`E3a`) / `>= 10 GiB` (`E3b`) of compressible & incompressible files on `rpool/local/scratch`; assert `/proc/spl/kstat/zfs/arcstats` `size >= 80%` of `zfs_arc_max`.
2. **Workload B (Real `seed-store` rw ingest + `fs-verity` + GC + concurrent cold reads):** Exercises `/run/loam/store-rw/repo` writing 8 MiB blobs -> `FS_IOC_ENABLE_VERITY` -> `fsync`, recycling on a 128 MiB sliding window (distinguishing `ENOSPC` via `statvfs` from writeback errors), plus periodic `loam-boot gc`, concurrently with `>= 40` cold read-only `composefs` verification passes across `/usr` and `/opt/loam/*`. Require `>= 40` completed cycles AND `unfinished_ops == 0`.
3. **Workload C (`systemd-oomd` confined memory hog):** Runs a **named transient descendant service** `loam-e3-oom-hog.service` inside a monitored slice `loam-e3-oom.slice` (`MemoryHigh=`, `ManagedOOMMemoryPressure=kill`, `ManagedOOMMemoryPressureLimit=50%`). Assert: (a) observed memory PSI (`memory.pressure` `some avg10 > 0`) on `loam-e3-oom.slice`; (b) structured `systemd-oomd` journald event explicitly attributing kill to `loam-e3-oom-hog.service`'s cgroup; (c) `systemctl show -p Result loam-e3-oom-hog.service` reports **`Result=oom-kill`**; (d) unrelated services (`m1-probe.service`, `systemd-journald.service`) stay `active (running)`!
4. **Workload D (Liveness & latency observer):** Continuous `m1-probe` Unix-socket checks (`>= 150` completed, `0` failed) + `fsync`/verity latency sampler.

**Quantitative Gate:** `0` kernel hung-task warnings, `0` soft/hard lockups, `0` ext4/journal/verity/ZFS I/O errors, `0` watchdog resets, `0` unfinished ops, `0` `m1-probe` failures, `p95 < 5,000 ms`, `max < 15,000 ms`.
- **Decision rule:** If `zvol` passes BOTH `E3a` and `E3b`, retain `zvol` as default, record measured telemetry, and run `E3c` on `mdraid1`. If `zvol` trips any threshold, record telemetry and run `E3a`+`E3b` on `mdraid1`; if `mdraid1` passes, switch the default backend to `mdraid1` and qualify the ENTIRE `M3-E1`–`M3-E8` suite on `mdraid1`. **If both backends fail, `M3-E3` fails hard.**

### 7.2 Global Lock Order & Verified Store GC (`loam-boot gc`, `CANON.md` §7)

**Strict 5-level total lock order across `loam-switch` and `loam-boot` (NEVER invert!):**
1. `store.lock` (`/run/loam/store.lock`) — all runtime `composefs` `Repository` opens, store ingest, GC pin publication, and GC sweep.
2. `stage.lock` (`/run/loam/stage.lock`) — `/run/loam/mounts.json` and `/run/loam/generations/`.
3. `esp.lock` (`/run/loam/esp.lock`) — dual-ESP audits, payload copies, `grub.cfg`/`grubenv` writes, and `repair-esp` (keeps slow FAT32 I/O outside transaction locks!).
4. `switch.lock` (`/run/loam/tx/switch.lock`, shared M2 path!) — live switch transactions & active-tx exclusion against `authorized.json` mutations.
5. `authorized.lock` (`/persist/var/lib/loam/deployments/authorized.lock`) — `authorized.json` & `disk-layout.json` atomic commits.

- **Enforced exclusion for runtime `Repository` openers & race-free pin publication:**
  - Every Loam runtime opener (`loam-switch`, `loam-boot stage`, **`loam-boot trial`**, `loam-boot gc`) acquires `store.lock` (bounded `BoundedFlock`) around opening and closing its `Repository` handle with bounded open timeouts (closing the handle promptly after `mount_digest`/`open_digest`; mounted filesystems hold kernel-managed `LOCK_SH` on image files, never blocking `Repository::gc`'s directory lock).
  - Before staging/switching a candidate, acquire `store.lock`, verify all 3 candidate EROFS digests exist (`open_digest`), write a self-contained pin `/run/loam/gc-roots/<id>.json` (`{ schema: 1, id, seed_sha256, erofs_digests: [base, apps, config] }`), and release `store.lock`. Remove the pin ONLY after ownership transfers durably into `authorized.json` (or cleanup completes).
- **`loam-boot gc` execution:**
  1. Acquires `store.lock -> stage.lock -> switch.lock -> authorized.lock`, snapshots ALL pin roots atomically (via `AuthorizedDeployments::all_authorized_seed_digests()`, `/run/loam/gc-roots/*.json`, and `/run/loam/mounts.json` verified via `STATX_MNT_ID_UNIQUE`), then releases `authorized.lock`, `switch.lock`, and `stage.lock` (holding ONLY `store.lock` during the repository phase so live switch confirm/revert never stalls!).
  2. **Complete supervised repository phase (`120s` hard timeout):** Execute the ENTIRE repository operation — **`Repository::open_path`, `require_verity` + `IntegrityPolicy::Explicit(VerityState::Enabled)`, full pin-root verification (`open_digest` + `objects_for_image` + `open_object`/fs-verity check for every pinned image and referenced backing object), `Repository::gc(&additional_roots)`, `repo.sync()`, and close** — inside a single bounded supervised helper! If ANY pin file is malformed, ANY Seed/image/backing object fails verification, OR an external rogue process holds either a blocking `LOCK_SH` (blocking `gc`) or `LOCK_EX` (blocking `open_path`) on the repo directory -> **ABORT with bounded timeout and ZERO deletions!**
  3. After verified sweep succeeds, prunes unreferenced `/persist/var/lib/loam/boot-payloads/boots/<hex>/` directories only when their `boot_id` is absent from `authorized.json`.

---

## 8. Executable M3 Exit Criteria (`M3-E1`–`M3-E8`)

All eight criteria execute offline inside KVM guests via `heavy -- loam test fixtures/m1-host.toml --tier m3 --disk-config fixtures/m3-disk.toml --lock fixtures/seed.lock --json` using QEMU `10.2.4` (SeaBIOS + `edk2-x86_64-code.fd`/`edk2-i386-vars.fd`, `-device i6300esb -watchdog-action reset`, QMP event monitor, offline restricted QEMU peer for network reachability, zero `-kernel`/`-initrd` on installed-disk boots):

| # | Criterion | Exact Verification & Assertions |
|---|---|---|
| **M3-E1** | **Two-disk `disk.toml` install, OpenZFS `2.4.5` `I1` determinism, hybrid BIOS + UEFI cold boot, `@blank` rollback & foreign-pool/snapshot negatives.** | (a) Two genuinely independent clean OpenZFS `2.4.5` `base` builds produce identical `base.erofs_verity_digest` (`I1`), pass complete vendor audit (`I3`), pass cache-invalidation negatives (`[zfs]`, `loam-boot`, trusted units), and pass build-time closure negatives (missing ELF library, missing kernel module dep, AND missing GRUB platform dir / OpenZFS compatibility profile). (b) `loam install` builds 2-disk mirror (`disk-a.raw`, `disk-b.raw`) and emits `boot-identity.json`. (c) Boot installed disks via **SeaBIOS** AND **OVMF UEFI** -> verify `ONLINE` 2-disk `rpool`, `zfs_arc_max` applied at load, canonical shared ESP payloads byte-identical while disk-local FAT labels/UUIDs/BIOS install validate independently, resolved identity-pinned watchdog device active + owned by PID 1 (with unit/negative coverage for reversed enumeration `Software Watchdog` + `i6300ESB timer` and driver-name-only `identity = "i6300esb"` rejection), `loam-boot-verify` & `loam-boot-settle` green, `m1-probe` active. (d) Plant `/should-vanish` on `/` and persistent probes; reboot -> `/should-vanish` gone, persistent probes + confined root-owned `machine-id`/`hostid`/`ssh_host_ed25519_key` preserved. (e) Negatives: foreign same-name `rpool` (different `pool_guid`) AND substituted/extra snapshot on `rpool/local/root` fail closed before rollback. |
| **M3-E2** | **GRUB trial-boot promotion (BIOS + UEFI), epoch ratchet, promoted live switch, panic/early-stall/network-fail/watchdog fallback, `BootBlocker` & dual-ESP failover (`I6`).** | (a) `loam-boot trial` refuses active `BootBlocker` (`E_BOOT_BLOCKED`), same-`boot_id` (`E_USE_LIVE_SWITCH`), retained-fallback `boot_id` collision (`E_BOOT_ID_ALREADY_RETAINED`), active live switch (`Arming`/`Reconciling`/`PendingConfirmation` -> `E_LIVE_SWITCH_ACTIVE`), and asymmetric `I7` new-contract addition (`E_MIGRATION_REQUIRED`). (b) Valid BIOS + UEFI trial promotes (epoch 1 -> 2, verifying conservative `min_policy_epoch` retains epoch-1 fallback, fallback boots cleanly, subsequent epoch-2 promotion evicts epoch-1 and ratchets floor to 2 + rejects replay!) -> live `loam switch` succeeds on promoted session (refused pre-settle and on booted fallback session!). (c) Pre-`loam-init` panic (`rdinit=/nonexistent`) -> QMP `RESET` -> confirmed boot invalidates `Armed -> Failed` first, records `boot-failed.json` once, clears both ESPs, clears `trial`, unblocks live switch, rejects replay without `--retry-failed`. (d) Stalls before `sysinit.target`, `basic.target`, AND `multi-user.target` -> independent `loam-trial-watchdog.timer` (tested with deadlines both `< 180s` [`30s`] and `> 180s` [`240s`]) -> QMP `RESET` into previous confirmed; unreachable offline network peer -> settlement fails and reboots into previous confirmed. (e) Real `-device i6300esb` hangs on BOTH sides of watchdog handoff (initrd hang + post-`switch_root` PID 1 hang) -> QMP `WATCHDOG` + `RESET` into previous confirmed. (f) Dual-ESP failover single-use proof: consume `trial` on Disk A, detach Disk A before Disk B's `next_entry` clears -> Disk B clears `next_entry`, `loam-init` rejects consumed trial, reboots cleanly into confirmed default on Disk B. |
| **M3-E3** | **Mandatory ZVOL + `ext4 -O verity` memory-pressure stress gate (`E3a` + `E3b` 8 GiB ARC cap + `E3c` cross-backend fixture) & `mdraid1` decision (`CANON.md` §5).** | Execute §7.1 `E3a` (2 GiB / 256 MiB ARC) and `E3b` (12 GiB / 8 GiB ARC cap) with `hung_task_timeout_secs=30`, `systemd-oomd`, `i6300esb`, real concurrent `/run/loam/store-rw` ingest+verity+GC+cold reads, verified ARC saturation, verified `systemd-oomd` kill of `loam-e3-oom-hog.service` (`Result=oom-kill`) with unrelated services surviving, zero unfinished ops, `p95 < 5s`, `max < 15s`. Execute `E3c` functional concurrency + degraded-write qualification on the other backend. Qualify winning backend across `M3-E1`–`M3-E8`; fail hard if both fail. |
| **M3-E4** | **Isolated dual-ESP divergence, failed/torn GRUB `save_env`, `repair-esp`, & full power-loss matrix.** | Isolated single-fault sub-cases: (`E4a`) mutated `grub.cfg`, (`E4b`) 0-byte `grubenv`, (`E4c`) corrupted staged kernel/initrd, (`E4d`) tampered `rescue-manifest.json` -> each independently rejected (`E_ESP_DIVERGENCE`) with zero state mutation. (`E4e`) Failed/torn GRUB `save_env` under SeaBIOS AND OVMF -> GRUB stays on confirmed default without boot-looping. (`E4f`) `repair-esp` converges both ESPs from `/persist/var/lib/loam/boot-payloads/` (reproducing byte-identical `grub.cfg` both WITH optional microcode present and WITHOUT microcode!); crash/power-loss injection across `write_grubenv_atomic`, `stage` (immediately after `authorized.json` commit -> verify every staged EROFS image & backing object passes fs-verity after recovery, proving `repo.sync()`!), `trial` two-phase arming (booting BOTH Disk A and Disk B after `Arming` + 0 ESPs, `Arming` + Disk A only, `Arming` + both ESPs pre-`Armed`, and `Armed` + both ESPs, PLUS a second crash on confirmed boot BEFORE userspace `loam-boot settle` runs!), `loam-init` consumption, `settle` (before/after commit & between ESPs, including stale-ESP `FallbackPrevious` recovery), confirmed reconciliation (between Phase 1->2 and Phase 2->3), and `repair-esp` -> every recovery converges cleanly. |
| **M3-E5** | **OpenZFS pool-feature safety (`I9`) across candidate, fallback & rescue AFTER candidate writes + negatives.** | Verify `rpool` features & `compatibility` strictly match `boot-identity.json`'s `openzfs-2.2-linux`. Boot Candidate, write data exercising enabled features (`zstd`, `dnodesize=auto`, `posixacl`, `xattr=sa`, snapshots, ZVOL write, `sync`) -> boot Fallback -> clean RW `rpool` import + read payload -> boot Independent Rescue -> clean RW `rpool` import + read payload. Negatives: `unsupported@<guid>=inactive`, pool profile drift (`compatibility=off` / out-of-profile feature), feature missing from retained verified `base`, feature missing from signed `rescue-manifest.json`, and tampered `rescue-manifest.json` all fail closed. |
| **M3-E6** | **Degraded-mirror failover (BIOS + UEFI), degraded store write & full-topology `disk-replace` resilver.** | (a) Detach Disk A -> boot Disk B alone under SeaBIOS AND OVMF -> degraded `rpool` (and degraded `mdraid1` if active) boots cleanly into healthy `systemd` + `m1-probe`. (b) While degraded on Disk B alone (on the winning backend!), perform a **verified degraded store write** (ingest test object/image into `/run/loam/store-rw/repo` + `FS_IOC_ENABLE_VERITY` + `repo.sync()` + cold readback via `/run/loam/store/repo`). (c) Attach blank Disk A' -> run `loam-boot disk-replace` (validating topology, rebuilding BOTH ZFS mirror AND `mdraid1` if active to `ONLINE`/`[UU]`, atomically updating `disk-layout.json`, installing BIOS+UEFI GRUB & syncing ESPs; also test interrupted replacement replay) -> detach Disk B -> boot Disk A' **alone** under **both SeaBIOS AND OVMF UEFI** and verify cold `fs-verity` readback of the degraded-written object succeeds from Disk A' alone! |
| **M3-E7** | **Independent out-of-band rescue & full-closure corrupted `seed-store` recovery (`I2`).** | Wipe/corrupt `seed-store` across fixtures containing retained deployments (`active_boot_id` + `previous_boot_id`), a staged candidate (`staged_boots`), AND a consumed trial (`trial`) -> verify normal `loam.boot=` fails closed (`I2`). Boot `loam-rescue` (zero `seed-store` dependency) -> verify negatives BEFORE formatting (incomplete bundle missing retained/staged Seed, wrong-host Seed, retired Seed, tampered object -> zero writes to store!) -> run `loam-boot rescue-rebuild-store` (both full-closure restore and `--reconcile-abandoned-trial`) -> reboots cleanly back into healthy verified production `systemd` boot with GC green! |
| **M3-E8** | **Verified store GC pin roots (`CANON.md` §7), concurrency/contention & M1+M2 zero-regression sign-off.** | Confirm Seed chain, pin fallback, arm `/run/loam/gc-roots/`, mount a namespace-only image in a private mount namespace, inject orphan image sharing a backing object with a pinned image + unreferenced objects -> verify unresolved-pin abort, missing-backing-object abort, external **shared** (`LOCK_SH`) repo-lock contention timeout, AND external **exclusive** (`LOCK_EX`) repo-lock contention timeout ALL delete `0` objects -> run `loam-boot gc` concurrently with live `loam-switch` (`Arming`/`Reconciling`/`PendingConfirmation`), `loam-boot stage`, and `loam-boot trial` -> assert orphan image & unreferenced objects reclaimed while ALL pinned roots, shared backing object, and namespace-only mount stay intact and pass cold fs-verity reads. Full M1 (`E1`–`E8`) and M2 (`M2-E1`–`M2-E8`) suites remain 100% green. |

---

## 9. Stepwise PR Execution Plan

Each step lands as one focused, ready-for-review PR on `main`, reviewed adversarially (up to 3 rounds), passing full local checks + KVM suites + CI (`10/10`) before squash-merge:

| PR | Scope | Verification |
|---|---|---|
| **M3 Step 1 (PR #11)** | `docs/M3_SPEC.md` (this specification) | Adversarial spec review + CI house checks |
| **M3 Step 2** | `loam-core` (`authorized.json` `format = 2` + shared root enumerator & conservative ratchet, `disk.rs`, `grubenv.rs`, `grub_cfg.rs`, `zfs_compat.rs`, `boot_trial.rs`, bidirectional `I7`, `RescueManifest`), `seed.lock` `[zfs]` (`2.4.5` PGP-verified) + M3 Arch closure, `loam-agent` deterministic OpenZFS `2.4.5` build + source-derived `/usr/share/loam/zfs-features.json` + complete vendor surface audit before finalization (`I3`) + `[zfs]` `base` fingerprint & cache-invalidation negative (`I1`) | Unit tests (including epoch 1->2 ratchet & eviction) + OpenZFS `2.4.5` KVM build & `modinfo` + two independent clean builds (`I1`) + M1/M2 regression |
| **M3 Step 3** | Minimal `crates/loam-boot` (`status`, baseline `settle`/`internal-trial-timeout`/`repair-esp`) + M2->M3 contract migration (6 `STATIC_TRUSTED_BASE_UNITS`, installed `.wants`/`.requires` symlinks, `loam-trial-watchdog`, `dir_scan.rs`, Stage B, shared `/run/loam/tx/switch.lock` + `store.lock` pin protocol + promoted-trial admission) + `loam-boot`/trusted-unit `base` fingerprint & cache-invalidation negatives + `loam-agent` `InstallTwoDisk` (`zvol` + `mdraid1`, emitting `boot-identity.json`, durable `/persist/var/lib/loam/boot-payloads/`, non-circular detached signing, build-time per-image `ldd` closure verification) + `loam install` & `loam build --boot-identity` + `loam-init` production ZFS boot (bounded udev-free discovery, watchdog handoff, GUID-pinned `rpool`/`@blank`, auth-before-mounts, `store-rw`/`store`, single-write trial consumption, production reboot) + QEMU SeaBIOS/OVMF/`i6300esb`/QMP launcher | Unit tests + KVM two-disk install + SeaBIOS & OVMF cold boot + `@blank` wipe-on-boot + standalone rescue smoke + M1/M2 regression |
| **M3 Step 4** | Complete `crates/loam-boot` lifecycle operations (`stage`, `trial`, serialized `settle` + `internal-trial-timeout` + network reachability + `pstore` + all-selection reconciliation, `repair-esp`, bounded `gc` delegating to `composefs 0.10.1` `Repository::gc`, `disk-replace` for ZFS+`mdraid1`, `rescue-rebuild-store` full closure) + **`M3-E3` stress gate (`E3a` + `E3b` 8 GiB ARC cap + `E3c` cross-backend fixture)** empirically settling the default `StoreBackend` | Unit tests + live KVM trial promotion/fallback + ESP divergence/repair + `M3-E3a`/`E3b`/`E3c` empirical backend qualification |
| **M3 Step 5** | Complete `loam test --tier m3` offline KVM suite executing all `M3-E1`–`M3-E8` criteria (isolated corruptions, full power-loss matrix, degraded-mirror BIOS+UEFI failover & replacement resilver on qualified backend, post-write `I9` + profile-drift/`unsupported@*` negatives, full-closure & abandoned-trial rescue recovery + negatives, live-switch/stage/GC concurrency & repo-lock contention, and M1+M2+M3 zero-regression sign-off) | Full `M3-E1`–`M3-E8` + `M2-E1`–`M2-E8` + `E1`–`E8` green + CI green |
