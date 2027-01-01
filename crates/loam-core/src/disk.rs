//! Single owner of declarative `disk.toml` (`schema = 1`), immutable
//! non-destructive `BootIdentity`, mutable operational `DiskLayout`, and
//! `StoreBackend` (`zvol` vs `mdraid1`) validation (`M3_SPEC.md` §4).

use std::collections::BTreeSet;

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};

use crate::durable::validate_uuid;

pub const DISK_CONFIG_SCHEMA: u32 = 1;
pub const BOOT_IDENTITY_SCHEMA: u32 = 1;
pub const DISK_LAYOUT_SCHEMA: u32 = 1;

pub const MIN_STORE_SIZE_MIB: u64 = 2048;
pub const MIN_ARC_MAX_BYTES: u64 = 64 * 1024 * 1024;
pub const ALLOWED_WATCHDOG_DRIVERS: &[&str] = &["iTCO_wdt", "i6300esb", "softdog"];
const ALLOWED_VOLBLOCKSIZES: &[&str] = &["4K", "8K", "16K", "32K", "64K", "128K"];

const RESERVED_DATASET_NAMES: &[&str] = &[
    "local",
    "local/root",
    "local/seed-store",
    "safe",
    "safe/persist",
    "safe/home",
    "safe/data",
    "reserved",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum StoreBackend {
    Zvol,
    Mdraid1,
}

impl StoreBackend {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Zvol => "zvol",
            Self::Mdraid1 => "mdraid1",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DiskRole {
    Primary,
    Fallback,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DiskMember {
    pub role: DiskRole,
    pub serial: String,
    pub esp_mount: String,
    pub esp_label: String,
    pub bios_boot_mib: u32,
    pub esp_mib: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PoolSpec {
    pub name: String,
    pub mode: String,
    pub ashift: u8,
    pub autotrim: bool,
    pub compatibility: String,
    pub arc_max_bytes: u64,
    pub compression: String,
    pub acltype: String,
    pub xattr: String,
    pub dnodesize: String,
    pub atime: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct StoreSpec {
    pub backend: StoreBackend,
    pub size_mib: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub volblocksize: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WatchdogSpec {
    pub driver: String,
    pub identity: String,
    pub initrd_timeout_secs: u32,
    pub runtime_timeout_secs: u32,
    pub trial_settle_secs: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ExtraDatasetSpec {
    pub name: String,
    pub mountpoint: String,
    pub auto_snapshot: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DatasetsSpec {
    pub reserved_bytes: u64,
    pub min_pool_bytes_for_reserve: u64,
    #[serde(default)]
    pub extra: Vec<ExtraDatasetSpec>,
}

/// Declarative installer-only two-disk topology (`disk.toml`, `M3_SPEC.md` §4.1).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DiskConfig {
    pub schema: u32,
    pub host: String,
    pub target: String,
    pub host_id: String,
    #[serde(rename = "disk")]
    pub disks: Vec<DiskMember>,
    pub pool: PoolSpec,
    pub store: StoreSpec,
    pub watchdog: WatchdogSpec,
    pub datasets: DatasetsSpec,
}

/// Non-destructive immutable host boot identity emitted by `loam install` and
/// embedded in production and rescue initrds (`M3_SPEC.md` §4.4).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct BootIdentity {
    pub schema: u32,
    pub host: String,
    pub target: String,
    pub host_id: String,
    pub pool_name: String,
    pub pool_guid: String,
    pub pool_compatibility: String,
    pub pinned_profile_feature_guids: BTreeSet<String>,
    pub root_dataset_guid: String,
    pub blank_snapshot_guid: String,
    pub store_backend: StoreBackend,
    pub store_fs_uuid: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mdraid_uuid: Option<String>,
    pub initial_member_serials: Vec<String>,
    pub esp_part_num: u32,
    pub zfs_part_num: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raid_part_num: Option<u32>,
    pub watchdog: WatchdogSpec,
    pub arc_max_bytes: u64,
    #[serde(default)]
    pub extra_datasets: Vec<ExtraDatasetSpec>,
}

/// Mutable operational disk/ESP identity persisted at
/// `/persist/var/lib/loam/disk-layout.json` and updated atomically by
/// `loam-boot disk-replace` (`M3_SPEC.md` §4.4).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DiskLayoutMember {
    pub role: DiskRole,
    pub serial: String,
    pub esp_mount: String,
    pub esp_label: String,
    pub esp_fat_uuid: String,
    pub esp_part_num: u32,
    pub zfs_part_num: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raid_part_num: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DiskLayout {
    pub schema: u32,
    pub host: String,
    pub target: String,
    pub pool_name: String,
    pub store_backend: StoreBackend,
    pub members: Vec<DiskLayoutMember>,
}

impl DiskConfig {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.schema == DISK_CONFIG_SCHEMA,
            "unsupported disk.toml schema {} (expected {DISK_CONFIG_SCHEMA})",
            self.schema
        );
        validate_token(&self.host, "host")?;
        ensure!(
            self.target == "x86_64-linux-gnu",
            "unsupported disk.toml target '{}' (expected 'x86_64-linux-gnu')",
            self.target
        );
        validate_host_id(&self.host_id)?;
        validate_disks(&self.disks)?;
        validate_pool(&self.pool)?;
        validate_store(&self.store)?;
        validate_watchdog(&self.watchdog)?;
        validate_datasets(&self.datasets)?;
        Ok(())
    }

    /// Enforces exact host/target binding against the compiled host manifest (`S23`).
    pub fn validate_against_host(&self, host_name: &str, host_target: &str) -> Result<()> {
        self.validate()?;
        ensure!(
            self.host == host_name,
            "disk.toml host '{}' != compiled host '{}'",
            self.host,
            host_name
        );
        ensure!(
            self.target == host_target,
            "disk.toml target '{}' != compiled target '{}'",
            self.target,
            host_target
        );
        Ok(())
    }
}

impl BootIdentity {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.schema == BOOT_IDENTITY_SCHEMA,
            "unsupported boot-identity schema {} (expected {BOOT_IDENTITY_SCHEMA})",
            self.schema
        );
        validate_token(&self.host, "boot_identity.host")?;
        ensure!(
            self.target == "x86_64-linux-gnu",
            "unsupported boot_identity.target '{}'",
            self.target
        );
        validate_host_id(&self.host_id)?;
        validate_pool_name(&self.pool_name)?;
        validate_zfs_guid(&self.pool_guid, "pool_guid")?;
        validate_compat_profile(&self.pool_compatibility)?;
        ensure!(
            !self.pinned_profile_feature_guids.is_empty(),
            "boot_identity.pinned_profile_feature_guids must not be empty"
        );
        for guid in &self.pinned_profile_feature_guids {
            validate_feature_guid(guid)?;
        }
        validate_zfs_guid(&self.root_dataset_guid, "root_dataset_guid")?;
        validate_zfs_guid(&self.blank_snapshot_guid, "blank_snapshot_guid")?;
        validate_uuid(&self.store_fs_uuid).context("invalid boot_identity.store_fs_uuid")?;
        match self.store_backend {
            StoreBackend::Zvol => {
                ensure!(
                    self.mdraid_uuid.is_none(),
                    "boot_identity.mdraid_uuid must be absent when store_backend=zvol"
                );
                ensure!(
                    self.raid_part_num.is_none(),
                    "boot_identity.raid_part_num must be absent when store_backend=zvol"
                );
                ensure!(
                    self.esp_part_num == 2 && self.zfs_part_num == 3,
                    "zvol layout requires esp_part_num=2 and zfs_part_num=3"
                );
            }
            StoreBackend::Mdraid1 => {
                let md_uuid = self
                    .mdraid_uuid
                    .as_deref()
                    .context("boot_identity.mdraid_uuid required when store_backend=mdraid1")?;
                validate_mdraid_uuid(md_uuid)?;
                ensure!(
                    self.esp_part_num == 2
                        && self.raid_part_num == Some(3)
                        && self.zfs_part_num == 4,
                    "mdraid1 layout requires esp_part_num=2, raid_part_num=3, and zfs_part_num=4"
                );
            }
        }
        ensure!(
            self.initial_member_serials.len() == 2,
            "boot_identity.initial_member_serials must contain exactly 2 entries"
        );
        let mut serials = BTreeSet::new();
        for s in &self.initial_member_serials {
            validate_serial(s)?;
            ensure!(
                serials.insert(s.as_str()),
                "duplicate serial '{s}' in boot_identity.initial_member_serials"
            );
        }
        validate_watchdog(&self.watchdog)?;
        ensure!(
            self.arc_max_bytes >= MIN_ARC_MAX_BYTES,
            "boot_identity.arc_max_bytes {} < minimum {MIN_ARC_MAX_BYTES}",
            self.arc_max_bytes
        );
        validate_extra_datasets(&self.extra_datasets)?;
        Ok(())
    }
}

impl DiskLayout {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.schema == DISK_LAYOUT_SCHEMA,
            "unsupported disk-layout schema {} (expected {DISK_LAYOUT_SCHEMA})",
            self.schema
        );
        validate_token(&self.host, "disk_layout.host")?;
        ensure!(
            self.target == "x86_64-linux-gnu",
            "unsupported disk_layout.target '{}'",
            self.target
        );
        validate_pool_name(&self.pool_name)?;
        ensure!(
            self.members.len() == 2,
            "disk-layout must declare exactly 2 members, got {}",
            self.members.len()
        );
        let mut roles = BTreeSet::new();
        let mut serials = BTreeSet::new();
        let mut mounts = BTreeSet::new();
        let mut labels = BTreeSet::new();
        let mut uuids = BTreeSet::new();
        for m in &self.members {
            ensure!(
                roles.insert(m.role),
                "duplicate disk role {:?} in disk-layout",
                m.role
            );
            validate_serial(&m.serial)?;
            ensure!(
                serials.insert(m.serial.as_str()),
                "duplicate serial '{}' in disk-layout",
                m.serial
            );
            validate_esp_mount(&m.esp_mount)?;
            ensure!(
                mounts.insert(m.esp_mount.as_str()),
                "duplicate esp_mount '{}' in disk-layout",
                m.esp_mount
            );
            validate_esp_label(&m.esp_label)?;
            ensure!(
                labels.insert(m.esp_label.as_str()),
                "duplicate esp_label '{}' in disk-layout",
                m.esp_label
            );
            validate_fat_uuid(&m.esp_fat_uuid)?;
            ensure!(
                uuids.insert(m.esp_fat_uuid.as_str()),
                "duplicate esp_fat_uuid '{}' in disk-layout",
                m.esp_fat_uuid
            );
            match self.store_backend {
                StoreBackend::Zvol => ensure!(
                    m.esp_part_num == 2 && m.zfs_part_num == 3 && m.raid_part_num.is_none(),
                    "disk-layout member '{}' partition numbers invalid for zvol",
                    m.serial
                ),
                StoreBackend::Mdraid1 => ensure!(
                    m.esp_part_num == 2 && m.raid_part_num == Some(3) && m.zfs_part_num == 4,
                    "disk-layout member '{}' partition numbers invalid for mdraid1",
                    m.serial
                ),
            }
        }
        ensure!(
            roles.contains(&DiskRole::Primary) && roles.contains(&DiskRole::Fallback),
            "disk-layout must contain both primary and fallback roles"
        );
        Ok(())
    }
}

/// Converts an 8-hex-char ZFS `host_id` into the exact 4-byte little-endian
/// `/etc/hostid` binary representation expected by OpenZFS on x86_64.
pub fn host_id_to_le_bytes(host_id: &str) -> Result<[u8; 4]> {
    validate_host_id(host_id)?;
    let val = u32::from_str_radix(host_id, 16)
        .with_context(|| format!("parsing host_id '{host_id}' as hex u32"))?;
    Ok(val.to_le_bytes())
}

pub fn validate_host_id(host_id: &str) -> Result<()> {
    ensure!(
        host_id.len() == 8
            && host_id
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
        "host_id must be 8 lowercase hex characters, got '{host_id}'"
    );
    ensure!(host_id != "00000000", "host_id must not be all zeros");
    Ok(())
}

pub fn validate_zfs_guid(guid: &str, field: &str) -> Result<()> {
    ensure!(
        !guid.is_empty() && guid.bytes().all(|b| b.is_ascii_digit()),
        "{field} must be a non-empty unsigned 64-bit decimal string, got '{guid}'"
    );
    let parsed: u64 = guid
        .parse()
        .with_context(|| format!("parsing {field} '{guid}' as u64"))?;
    ensure!(parsed > 0, "{field} must be non-zero");
    Ok(())
}

pub fn validate_fat_uuid(uuid: &str) -> Result<()> {
    let bytes = uuid.as_bytes();
    ensure!(
        bytes.len() == 9
            && bytes[4] == b'-'
            && bytes[..4]
                .iter()
                .chain(&bytes[5..])
                .all(|b| b.is_ascii_digit() || (b'A'..=b'F').contains(b)),
        "FAT volume UUID must match XXXX-XXXX uppercase hex, got '{uuid}'"
    );
    Ok(())
}

pub fn validate_mdraid_uuid(uuid: &str) -> Result<()> {
    let parts: Vec<&str> = uuid.split(':').collect();
    ensure!(
        parts.len() == 4
            && parts.iter().all(|p| {
                p.len() == 8
                    && p.bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            }),
        "mdraid_uuid must match 8:8:8:8 lowercase hex format, got '{uuid}'"
    );
    Ok(())
}

pub fn validate_feature_guid(guid: &str) -> Result<()> {
    let Some((domain, name)) = guid.split_once(':') else {
        bail!("OpenZFS feature GUID '{guid}' must contain '<domain>:<feature>'");
    };
    ensure!(
        !domain.is_empty()
            && !name.is_empty()
            && domain
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_')),
        "invalid OpenZFS feature GUID '{guid}'"
    );
    Ok(())
}

fn validate_disks(disks: &[DiskMember]) -> Result<()> {
    ensure!(
        disks.len() == 2,
        "disk.toml must declare exactly 2 [[disk]] entries, got {}",
        disks.len()
    );
    let mut roles = BTreeSet::new();
    let mut serials = BTreeSet::new();
    let mut mounts = BTreeSet::new();
    let mut labels = BTreeSet::new();
    for d in disks {
        ensure!(roles.insert(d.role), "duplicate [[disk]] role {:?}", d.role);
        validate_serial(&d.serial)?;
        ensure!(
            serials.insert(d.serial.as_str()),
            "duplicate [[disk]] serial '{}'",
            d.serial
        );
        validate_esp_mount(&d.esp_mount)?;
        ensure!(
            mounts.insert(d.esp_mount.as_str()),
            "duplicate [[disk]] esp_mount '{}'",
            d.esp_mount
        );
        validate_esp_label(&d.esp_label)?;
        ensure!(
            labels.insert(d.esp_label.as_str()),
            "duplicate [[disk]] esp_label '{}'",
            d.esp_label
        );
        ensure!(
            d.bios_boot_mib >= 1,
            "disk '{}' bios_boot_mib must be >= 1",
            d.serial
        );
        ensure!(
            d.esp_mib >= 256,
            "disk '{}' esp_mib must be >= 256 (got {})",
            d.serial,
            d.esp_mib
        );
    }
    ensure!(
        roles.contains(&DiskRole::Primary) && roles.contains(&DiskRole::Fallback),
        "disk.toml must declare one primary and one fallback disk"
    );
    Ok(())
}

fn validate_pool(pool: &PoolSpec) -> Result<()> {
    validate_pool_name(&pool.name)?;
    ensure!(
        pool.mode == "mirror",
        "pool.mode must be 'mirror', got '{}'",
        pool.mode
    );
    ensure!(
        (9..=16).contains(&pool.ashift),
        "pool.ashift must be in 9..=16, got {}",
        pool.ashift
    );
    validate_compat_profile(&pool.compatibility)?;
    ensure!(
        pool.arc_max_bytes >= MIN_ARC_MAX_BYTES,
        "pool.arc_max_bytes {} < minimum {MIN_ARC_MAX_BYTES}",
        pool.arc_max_bytes
    );
    ensure!(
        matches!(pool.compression.as_str(), "zstd" | "lz4" | "on" | "off"),
        "unsupported pool.compression '{}'",
        pool.compression
    );
    ensure!(
        pool.acltype == "posixacl",
        "pool.acltype must be 'posixacl', got '{}'",
        pool.acltype
    );
    ensure!(
        pool.xattr == "sa",
        "pool.xattr must be 'sa', got '{}'",
        pool.xattr
    );
    ensure!(
        matches!(pool.dnodesize.as_str(), "auto" | "legacy"),
        "unsupported pool.dnodesize '{}'",
        pool.dnodesize
    );
    ensure!(
        matches!(pool.atime.as_str(), "off" | "on"),
        "unsupported pool.atime '{}'",
        pool.atime
    );
    Ok(())
}

fn validate_store(store: &StoreSpec) -> Result<()> {
    ensure!(
        store.size_mib >= MIN_STORE_SIZE_MIB,
        "store.size_mib {} < minimum {MIN_STORE_SIZE_MIB} MiB (M3_SPEC §4.2)",
        store.size_mib
    );
    match store.backend {
        StoreBackend::Zvol => {
            let vbs = store
                .volblocksize
                .as_deref()
                .context("store.volblocksize is required when store.backend = \"zvol\"")?;
            ensure!(
                ALLOWED_VOLBLOCKSIZES.contains(&vbs),
                "unsupported store.volblocksize '{vbs}' (allowed: {ALLOWED_VOLBLOCKSIZES:?})"
            );
        }
        StoreBackend::Mdraid1 => {
            if let Some(vbs) = &store.volblocksize {
                ensure!(
                    ALLOWED_VOLBLOCKSIZES.contains(&vbs.as_str()),
                    "unsupported store.volblocksize '{vbs}'"
                );
            }
        }
    }
    Ok(())
}

pub fn validate_watchdog(w: &WatchdogSpec) -> Result<()> {
    ensure!(
        ALLOWED_WATCHDOG_DRIVERS.contains(&w.driver.as_str()),
        "unsupported watchdog.driver '{}' (allowed: {ALLOWED_WATCHDOG_DRIVERS:?})",
        w.driver
    );
    let trimmed_id = w.identity.trim();
    ensure!(
        !trimmed_id.is_empty()
            && trimmed_id == w.identity
            && w.identity.len() <= 64
            && w.identity
                .bytes()
                .all(|b| (0x20..=0x7e).contains(&b) && b != b'/'),
        "invalid watchdog.identity '{}' (must be 1..=64 trimmed printable ASCII chars without '/')",
        w.identity
    );
    ensure!(
        w.identity != w.driver && !ALLOWED_WATCHDOG_DRIVERS.contains(&w.identity.as_str()),
        "watchdog.identity '{}' must be the exact /sys/class/watchdog/watchdog*/identity string, not a kernel driver name",
        w.identity
    );
    ensure!(
        (15..=300).contains(&w.initrd_timeout_secs),
        "watchdog.initrd_timeout_secs {} outside 15..=300",
        w.initrd_timeout_secs
    );
    ensure!(
        (10..=120).contains(&w.runtime_timeout_secs),
        "watchdog.runtime_timeout_secs {} outside 10..=120",
        w.runtime_timeout_secs
    );
    ensure!(
        (15..=600).contains(&w.trial_settle_secs),
        "watchdog.trial_settle_secs {} outside 15..=600",
        w.trial_settle_secs
    );
    Ok(())
}

fn validate_datasets(ds: &DatasetsSpec) -> Result<()> {
    ensure!(
        ds.min_pool_bytes_for_reserve >= ds.reserved_bytes,
        "datasets.min_pool_bytes_for_reserve ({}) must be >= reserved_bytes ({})",
        ds.min_pool_bytes_for_reserve,
        ds.reserved_bytes
    );
    validate_extra_datasets(&ds.extra)
}

fn validate_extra_datasets(extra: &[ExtraDatasetSpec]) -> Result<()> {
    let mut names = BTreeSet::new();
    let mut mounts = BTreeSet::new();
    for ds in extra {
        validate_extra_dataset_name(&ds.name)?;
        ensure!(
            names.insert(ds.name.as_str()),
            "duplicate extra dataset name '{}'",
            ds.name
        );
        validate_extra_mountpoint(&ds.mountpoint)?;
        ensure!(
            mounts.insert(ds.mountpoint.as_str()),
            "duplicate extra dataset mountpoint '{}'",
            ds.mountpoint
        );
    }
    Ok(())
}

fn validate_extra_dataset_name(name: &str) -> Result<()> {
    ensure!(
        !name.is_empty() && !name.starts_with('/') && !name.ends_with('/'),
        "invalid dataset name '{name}'"
    );
    ensure!(
        !RESERVED_DATASET_NAMES.contains(&name),
        "extra dataset '{name}' collides with reserved core dataset"
    );
    ensure!(
        name.starts_with("local/") || name.starts_with("safe/"),
        "extra dataset '{name}' must live under 'local/' or 'safe/'"
    );
    for seg in name.split('/') {
        ensure!(
            !seg.is_empty()
                && seg != "."
                && seg != ".."
                && seg
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.')),
            "unsafe segment '{seg}' in dataset name '{name}'"
        );
    }
    Ok(())
}

/// Strictly confines `datasets.extra[].mountpoint` to approved direct subtrees
/// under `/data/<child>`, `/var/lib/<child>`, or `/var/cache/<child>` (`S23`).
pub fn validate_extra_mountpoint(mp: &str) -> Result<()> {
    ensure!(
        mp.starts_with('/') && !mp.ends_with('/') && !mp.contains("//"),
        "extra dataset mountpoint '{mp}' must be a normalized absolute path"
    );
    ensure!(
        mp.bytes()
            .all(|b| b.is_ascii_graphic() && !b.is_ascii_whitespace()),
        "extra dataset mountpoint '{mp}' contains invalid characters"
    );
    let rest = mp
        .strip_prefix("/data/")
        .or_else(|| mp.strip_prefix("/var/lib/"))
        .or_else(|| mp.strip_prefix("/var/cache/"))
        .with_context(|| {
            format!(
                "extra dataset mountpoint '{mp}' outside approved subtrees (/data/<child>, /var/lib/<child>, /var/cache/<child>)"
            )
        })?;
    ensure!(
        !rest.is_empty(),
        "extra dataset mountpoint '{mp}' must name a child directory"
    );
    for seg in rest.split('/') {
        ensure!(
            !seg.is_empty()
                && seg != "."
                && seg != ".."
                && seg
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.')),
            "unsafe path segment '{seg}' in extra dataset mountpoint '{mp}'"
        );
    }
    Ok(())
}

pub fn validate_pool_name(name: &str) -> Result<()> {
    ensure!(
        !name.is_empty() && name.len() <= 64,
        "pool.name length must be 1..=64, got '{name}'"
    );
    let first = name.as_bytes()[0];
    ensure!(
        first.is_ascii_alphabetic(),
        "pool.name '{name}' must start with an ASCII letter"
    );
    ensure!(
        name.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.')),
        "pool.name '{name}' contains invalid characters"
    );
    // Mirror OpenZFS 2.4.5 `zpool_name_valid()` (`libzfs_pool.c`) reserved names/prefixes.
    ensure!(
        !name.starts_with("mirror")
            && !name.starts_with("raidz")
            && !name.starts_with("draid")
            && !name.starts_with("spare")
            && name != "log",
        "pool.name '{name}' uses a name or prefix reserved by OpenZFS"
    );
    Ok(())
}

fn validate_compat_profile(profile: &str) -> Result<()> {
    ensure!(
        !profile.is_empty()
            && profile.len() <= 64
            && profile != "off"
            && profile != "legacy"
            && profile
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.')),
        "invalid pool.compatibility profile '{profile}'"
    );
    Ok(())
}

fn validate_serial(serial: &str) -> Result<()> {
    ensure!(
        !serial.is_empty()
            && serial.len() <= 64
            && serial
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.')),
        "invalid disk serial '{serial}'"
    );
    Ok(())
}

fn validate_esp_mount(mp: &str) -> Result<()> {
    ensure!(
        mp == "/boot" || mp == "/boot-fallback",
        "esp_mount must be '/boot' or '/boot-fallback', got '{mp}'"
    );
    Ok(())
}

fn validate_esp_label(label: &str) -> Result<()> {
    ensure!(
        !label.is_empty()
            && label.len() <= 11
            && label
                .bytes()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_')),
        "FAT32 esp_label must be 1..=11 uppercase ASCII/digit/-/_ chars, got '{label}'"
    );
    Ok(())
}

fn validate_token(val: &str, field: &str) -> Result<()> {
    ensure!(
        !val.is_empty()
            && val.len() <= 64
            && val
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.')),
        "invalid {field} '{val}'"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_disk_config() -> DiskConfig {
        DiskConfig {
            schema: 1,
            host: "m1-lab".into(),
            target: "x86_64-linux-gnu".into(),
            host_id: "654b177f".into(),
            disks: vec![
                DiskMember {
                    role: DiskRole::Primary,
                    serial: "loam-disk-a".into(),
                    esp_mount: "/boot".into(),
                    esp_label: "LOAM-ESP-A".into(),
                    bios_boot_mib: 1,
                    esp_mib: 512,
                },
                DiskMember {
                    role: DiskRole::Fallback,
                    serial: "loam-disk-b".into(),
                    esp_mount: "/boot-fallback".into(),
                    esp_label: "LOAM-ESP-B".into(),
                    bios_boot_mib: 1,
                    esp_mib: 512,
                },
            ],
            pool: PoolSpec {
                name: "rpool".into(),
                mode: "mirror".into(),
                ashift: 12,
                autotrim: true,
                compatibility: "openzfs-2.2-linux".into(),
                arc_max_bytes: 256 * 1024 * 1024,
                compression: "zstd".into(),
                acltype: "posixacl".into(),
                xattr: "sa".into(),
                dnodesize: "auto".into(),
                atime: "off".into(),
            },
            store: StoreSpec {
                backend: StoreBackend::Zvol,
                size_mib: 4096,
                volblocksize: Some("16K".into()),
            },
            watchdog: WatchdogSpec {
                driver: "i6300esb".into(),
                identity: "i6300ESB timer".into(),
                initrd_timeout_secs: 60,
                runtime_timeout_secs: 30,
                trial_settle_secs: 180,
            },
            datasets: DatasetsSpec {
                reserved_bytes: 20 * 1024 * 1024 * 1024,
                min_pool_bytes_for_reserve: 200 * 1024 * 1024 * 1024,
                extra: vec![
                    ExtraDatasetSpec {
                        name: "local/scratch".into(),
                        mountpoint: "/data/scratch".into(),
                        auto_snapshot: false,
                    },
                    ExtraDatasetSpec {
                        name: "local/cache".into(),
                        mountpoint: "/data/cache".into(),
                        auto_snapshot: false,
                    },
                ],
            },
        }
    }

    #[test]
    fn valid_disk_config_and_host_id_le_bytes() {
        let cfg = valid_disk_config();
        cfg.validate_against_host("m1-lab", "x86_64-linux-gnu")
            .unwrap();
        assert_eq!(
            host_id_to_le_bytes("654b177f").unwrap(),
            [0x7f, 0x17, 0x4b, 0x65]
        );
        assert!(
            cfg.validate_against_host("other-host", "x86_64-linux-gnu")
                .is_err()
        );
    }

    #[test]
    fn rejects_forbidden_extra_mountpoints_and_small_store() {
        for bad_mp in [
            "/persist/var/lib/loam",
            "/dev/shm",
            "/proc/foo",
            "/sys/fs",
            "/etc/loam",
            "/usr/local",
            "/boot/sub",
            "/home/dev",
            "/data",
            "/data/",
            "/data/../persist",
            "/data//scratch",
        ] {
            let mut cfg = valid_disk_config();
            cfg.datasets.extra[0].mountpoint = bad_mp.into();
            assert!(
                cfg.validate().is_err(),
                "expected extra mountpoint '{bad_mp}' to be rejected"
            );
        }

        let mut small = valid_disk_config();
        small.store.size_mib = 1536;
        assert!(small.validate().is_err());

        let mut zero_id = valid_disk_config();
        zero_id.host_id = "00000000".into();
        assert!(zero_id.validate().is_err());

        let mut off_compat = valid_disk_config();
        off_compat.pool.compatibility = "off".into();
        assert!(off_compat.validate().is_err());

        for reserved in [
            "mirror", "mirror0", "raidz", "raidz1", "draid", "draid2", "spare", "spare0", "log",
        ] {
            let mut bad_pool = valid_disk_config();
            bad_pool.pool.name = reserved.into();
            assert!(
                bad_pool.validate().is_err(),
                "expected reserved OpenZFS pool name '{reserved}' to be rejected"
            );
        }
        let mut bad_wdt = valid_disk_config();
        bad_wdt.watchdog.identity = "i6300esb".into();
        assert!(
            bad_wdt.validate().is_err(),
            "driver-name-only watchdog.identity must be rejected"
        );
        bad_wdt.watchdog.identity = "softdog".into();
        assert!(bad_wdt.validate().is_err());
        bad_wdt.watchdog.identity = "bad\nidentity".into();
        assert!(bad_wdt.validate().is_err());
        bad_wdt.watchdog.identity = " ".into();
        assert!(bad_wdt.validate().is_err());

        assert!(validate_pool_name("logs").is_ok());
        assert!(validate_pool_name("rpool").is_ok());
    }

    #[test]
    fn boot_identity_and_disk_layout_validation() {
        let id = BootIdentity {
            schema: 1,
            host: "m1-lab".into(),
            target: "x86_64-linux-gnu".into(),
            host_id: "654b177f".into(),
            pool_name: "rpool".into(),
            pool_guid: "1234567890123456789".into(),
            pool_compatibility: "openzfs-2.2-linux".into(),
            pinned_profile_feature_guids: BTreeSet::from(["org.freebsd:zstd_compress".into()]),
            root_dataset_guid: "2234567890123456789".into(),
            blank_snapshot_guid: "3234567890123456789".into(),
            store_backend: StoreBackend::Zvol,
            store_fs_uuid: "11111111-2222-3333-4444-555555555555".into(),
            mdraid_uuid: None,
            initial_member_serials: vec!["loam-disk-a".into(), "loam-disk-b".into()],
            esp_part_num: 2,
            zfs_part_num: 3,
            raid_part_num: None,
            watchdog: WatchdogSpec {
                driver: "i6300esb".into(),
                identity: "i6300ESB timer".into(),
                initrd_timeout_secs: 60,
                runtime_timeout_secs: 30,
                trial_settle_secs: 30,
            },
            arc_max_bytes: 256 * 1024 * 1024,
            extra_datasets: vec![],
        };
        id.validate().unwrap();

        let layout = DiskLayout {
            schema: 1,
            host: "m1-lab".into(),
            target: "x86_64-linux-gnu".into(),
            pool_name: "rpool".into(),
            store_backend: StoreBackend::Mdraid1,
            members: vec![
                DiskLayoutMember {
                    role: DiskRole::Primary,
                    serial: "loam-disk-a".into(),
                    esp_mount: "/boot".into(),
                    esp_label: "LOAM-ESP-A".into(),
                    esp_fat_uuid: "1A2B-3C4D".into(),
                    esp_part_num: 2,
                    zfs_part_num: 4,
                    raid_part_num: Some(3),
                },
                DiskLayoutMember {
                    role: DiskRole::Fallback,
                    serial: "loam-disk-b".into(),
                    esp_mount: "/boot-fallback".into(),
                    esp_label: "LOAM-ESP-B".into(),
                    esp_fat_uuid: "5E6F-7A8B".into(),
                    esp_part_num: 2,
                    zfs_part_num: 4,
                    raid_part_num: Some(3),
                },
            ],
        };
        layout.validate().unwrap();
    }
}
