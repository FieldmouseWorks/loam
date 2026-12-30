use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::io::Read;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail, ensure};
use composefs::erofs::writer::{ValidatedFileSystem, mkfs_erofs};
use composefs::fsverity::Sha256HashValue;
use composefs::tree::{FileSystem, Inode, LeafContent, RegularFile, Stat};
use loam_core::seed::TrustExpectation;
use tar::{Archive, EntryType};

use crate::lock::{VerifiedCache, sha256_bytes};
use crate::scratch::{ensure_confined_dir, open_readonly_scratch_file, write_new_scratch_file};

const FHS_INTERP: &str = "/lib64/ld-linux-x86-64.so.2";
const KERNEL_REL: &str = "6.18.71-2-lts";

const REQUIRED_BUILTINS: &[&str] = &[
    "kernel/fs/ext4/ext4.ko",
    "kernel/drivers/block/virtio_blk.ko",
    "kernel/drivers/virtio/virtio_pci.ko",
    "kernel/drivers/char/virtio_console.ko",
];

#[derive(Debug, Clone)]
pub struct PackedBootAssets {
    pub vmlinuz_path: PathBuf,
    pub vmlinuz_sha256: String,
    pub setup_initrd_path: PathBuf,
    pub setup_initrd_sha256: String,
    pub verify_initrd_path: PathBuf,
    pub verify_initrd_sha256: String,
}

#[derive(Debug, Clone)]
pub struct PackedSingleInitrd {
    pub vmlinuz_path: PathBuf,
    pub vmlinuz_sha256: String,
    pub initrd_path: PathBuf,
    pub initrd_sha256: String,
}

#[derive(Debug, Clone)]
enum CpioEntry {
    Dir { mode: u32 },
    File { mode: u32, data: Vec<u8> },
    Symlink { target: String },
}

#[derive(Debug, Default)]
pub struct CpioBuilder {
    entries: BTreeMap<String, CpioEntry>,
}

impl CpioBuilder {
    pub fn add_dir(&mut self, path: &str, mode: u32) -> Result<()> {
        let norm = normalize_cpio_path(path)?;
        self.ensure_parents(&norm);
        self.entries.insert(
            norm,
            CpioEntry::Dir {
                mode: mode & 0o7777,
            },
        );
        Ok(())
    }

    pub fn add_file(&mut self, path: &str, mode: u32, data: Vec<u8>) -> Result<()> {
        let norm = normalize_cpio_path(path)?;
        self.ensure_parents(&norm);
        self.entries.insert(
            norm,
            CpioEntry::File {
                mode: mode & 0o7777,
                data,
            },
        );
        Ok(())
    }

    pub fn add_symlink(&mut self, path: &str, target: &str) -> Result<()> {
        let norm = normalize_cpio_path(path)?;
        ensure!(!target.is_empty(), "empty symlink target for {norm}");
        self.ensure_parents(&norm);
        self.entries.insert(
            norm,
            CpioEntry::Symlink {
                target: target.to_string(),
            },
        );
        Ok(())
    }

    fn ensure_parents(&mut self, norm_path: &str) {
        let mut cursor = norm_path;
        while let Some((parent, _)) = cursor.rsplit_once('/') {
            self.entries
                .entry(parent.to_string())
                .or_insert(CpioEntry::Dir { mode: 0o755 });
            cursor = parent;
        }
    }

    pub fn build(&self) -> Vec<u8> {
        let mut out = Vec::new();
        for (ino, (name, entry)) in (1_u32..).zip(self.entries.iter()) {
            match entry {
                CpioEntry::Dir { mode } => {
                    write_cpio_record(&mut out, ino, 0o040000 | mode, 2, name, &[]);
                }
                CpioEntry::File { mode, data } => {
                    write_cpio_record(&mut out, ino, 0o100000 | mode, 1, name, data);
                }
                CpioEntry::Symlink { target } => {
                    write_cpio_record(&mut out, ino, 0o120777, 1, name, target.as_bytes());
                }
            }
        }
        write_cpio_record(&mut out, 0, 0, 1, "TRAILER!!!", &[]);
        out
    }
}

fn normalize_cpio_path(path: &str) -> Result<String> {
    let trimmed = path.trim_start_matches("./").trim_start_matches('/');
    ensure!(
        !trimmed.is_empty() && !trimmed.contains('\0'),
        "invalid cpio path '{path}'"
    );
    for seg in trimmed.split('/') {
        ensure!(
            !seg.is_empty() && seg != "." && seg != "..",
            "unsafe cpio path '{path}'"
        );
    }
    Ok(trimmed.to_string())
}

fn write_cpio_record(out: &mut Vec<u8>, ino: u32, mode: u32, nlink: u32, name: &str, data: &[u8]) {
    let namesize = name.len() + 1;
    let header = format!(
        "070701{ino:08x}{mode:08x}0000000000000000{nlink:08x}00000000{:08x}00000000000000000000000000000000{namesize:08x}00000000",
        data.len()
    );
    debug_assert_eq!(header.len(), 110);
    out.extend_from_slice(header.as_bytes());
    out.extend_from_slice(name.as_bytes());
    out.push(0);
    pad4(out);
    out.extend_from_slice(data);
    pad4(out);
}

fn pad4(buf: &mut Vec<u8>) {
    while !buf.len().is_multiple_of(4) {
        buf.push(0);
    }
}

/// Verifies an ELF64 guest binary uses the FHS loader and leaves library
/// resolution to the guest. Host toolchains can add search paths even when
/// the interpreter was set explicitly.
pub fn verify_fhs_elf(bytes: &[u8]) -> Result<()> {
    const PT_DYNAMIC: u32 = 2;
    const PT_INTERP: u32 = 3;

    ensure!(bytes.len() >= 64, "binary too short to be ELF64");
    ensure!(&bytes[0..4] == b"\x7fELF", "not an ELF binary");
    ensure!(
        bytes[4] == 2 && bytes[5] == 1,
        "expected 64-bit little-endian ELF"
    );

    let e_phoff = usize::try_from(read_u64_le(bytes, 32)?)?;
    let e_phentsize = usize::from(read_u16_le(bytes, 54)?);
    let e_phnum = usize::from(read_u16_le(bytes, 56)?);
    ensure!(e_phentsize >= 56, "invalid ELF program header size");
    let headers = bytes
        .get(e_phoff..)
        .and_then(|tail| tail.get(..e_phnum.checked_mul(e_phentsize)?))
        .context("ELF program headers out of file bounds")?;

    let mut found_interp = false;
    for header in headers.chunks_exact(e_phentsize) {
        let kind = read_u32_le(header, 0)?;
        if !matches!(kind, PT_INTERP | PT_DYNAMIC) {
            continue;
        }
        let offset = usize::try_from(read_u64_le(header, 8)?)?;
        let size = usize::try_from(read_u64_le(header, 32)?)?;
        let segment = bytes
            .get(offset..)
            .and_then(|tail| tail.get(..size))
            .context("ELF segment out of file bounds")?;
        if kind == PT_DYNAMIC {
            verify_guest_dynamic(segment)?;
        } else {
            ensure!(!found_interp, "duplicate PT_INTERP");
            let path = segment
                .strip_suffix(&[0])
                .context("unterminated PT_INTERP")?;
            let interp = std::str::from_utf8(path).context("non-UTF8 PT_INTERP")?;
            ensure!(
                interp == FHS_INTERP,
                "ELF PT_INTERP must be '{FHS_INTERP}', got '{interp}'"
            );
            found_interp = true;
        }
    }
    ensure!(
        found_interp,
        "missing PT_INTERP header in dynamically linked binary"
    );
    Ok(())
}

fn verify_guest_dynamic(segment: &[u8]) -> Result<()> {
    const DT_NULL: u64 = 0;
    const DT_RPATH: u64 = 15;
    const DT_RUNPATH: u64 = 29;
    // Each Elf64_Dyn is an eight-byte tag followed by an eight-byte value.
    let (entries, remainder) = segment.as_chunks::<16>();
    ensure!(remainder.is_empty(), "truncated PT_DYNAMIC entry");
    for entry in entries {
        match read_u64_le(entry, 0)? {
            DT_NULL => return Ok(()),
            DT_RPATH | DT_RUNPATH => bail!(
                "guest ELF contains RPATH or RUNPATH, set LOAM_GUEST_LINKER to a compiler driver without host library paths"
            ),
            _ => {}
        }
    }
    bail!("PT_DYNAMIC has no DT_NULL terminator")
}

fn read_u16_le(bytes: &[u8], off: usize) -> Result<u16> {
    let arr: [u8; 2] = bytes
        .get(off..off + 2)
        .context("ELF read out of bounds")?
        .try_into()
        .expect("slice len 2");
    Ok(u16::from_le_bytes(arr))
}

fn read_u32_le(bytes: &[u8], off: usize) -> Result<u32> {
    let arr: [u8; 4] = bytes
        .get(off..off + 4)
        .context("ELF read out of bounds")?
        .try_into()
        .expect("slice len 4");
    Ok(u32::from_le_bytes(arr))
}

fn read_u64_le(bytes: &[u8], off: usize) -> Result<u64> {
    let arr: [u8; 8] = bytes
        .get(off..off + 8)
        .context("ELF read out of bounds")?
        .try_into()
        .expect("slice len 8");
    Ok(u64::from_le_bytes(arr))
}

pub fn pack_spike0_assets(
    cache: &VerifiedCache,
    loam_init_bin: &Path,
    out_dir: &Path,
) -> Result<PackedBootAssets> {
    let out_dir = ensure_confined_dir(out_dir)?;

    let mut init_bytes = Vec::new();
    open_readonly_scratch_file(loam_init_bin)?
        .read_to_end(&mut init_bytes)
        .with_context(|| format!("reading loam-init binary {}", loam_init_bin.display()))?;
    verify_fhs_elf(&init_bytes).context("verifying loam-init ELF linkage")?;

    let kernel_pkg = cache
        .packages
        .get("linux-lts")
        .context("linux-lts missing from verified cache")?;
    let kernel_files = extract_exact_files(
        kernel_pkg,
        &[
            &format!("usr/lib/modules/{KERNEL_REL}/vmlinuz"),
            &format!("usr/lib/modules/{KERNEL_REL}/modules.builtin"),
            &format!("usr/lib/modules/{KERNEL_REL}/kernel/fs/netfs/netfs.ko.zst"),
            &format!("usr/lib/modules/{KERNEL_REL}/kernel/fs/erofs/erofs.ko.zst"),
            &format!("usr/lib/modules/{KERNEL_REL}/kernel/fs/overlayfs/overlay.ko.zst"),
        ],
    )?;

    let vmlinuz = match kernel_files
        .get(&format!("usr/lib/modules/{KERNEL_REL}/vmlinuz"))
        .context("vmlinuz missing")?
    {
        CpioEntry::File { data, .. } => data.clone(),
        _ => bail!("vmlinuz is not a regular file"),
    };
    let builtins_bytes = match kernel_files
        .get(&format!("usr/lib/modules/{KERNEL_REL}/modules.builtin"))
        .context("modules.builtin missing")?
    {
        CpioEntry::File { data, .. } => data,
        _ => bail!("modules.builtin is not a regular file"),
    };
    verify_kernel_builtins(builtins_bytes)?;

    let vmlinuz_sha256 = sha256_bytes(&vmlinuz);
    let vmlinuz_path = write_new_scratch_file(&out_dir.join("vmlinuz"), &vmlinuz)?;

    let base_libs = collect_base_libs(cache)?;
    let verify_cpio = build_initrd_cpio(&init_bytes, &kernel_files, &base_libs, None)?;
    let verify_initrd_sha256 = sha256_bytes(&verify_cpio);
    let verify_initrd_path =
        write_new_scratch_file(&out_dir.join("initrd-verify.cpio"), &verify_cpio)?;

    let e2fs_files = collect_e2fs_tools(cache)?;
    let setup_cpio = build_initrd_cpio(&init_bytes, &kernel_files, &base_libs, Some(&e2fs_files))?;
    let setup_initrd_sha256 = sha256_bytes(&setup_cpio);
    let setup_initrd_path =
        write_new_scratch_file(&out_dir.join("initrd-setup.cpio"), &setup_cpio)?;

    Ok(PackedBootAssets {
        vmlinuz_path,
        vmlinuz_sha256,
        setup_initrd_path,
        setup_initrd_sha256,
        verify_initrd_path,
        verify_initrd_sha256,
    })
}

/// Packs `vmlinuz` and `initrd-builder.cpio` (containing `loam-init`,
/// `loam-agent`, and storage + 9p kernel modules) for the disposable Arch
/// builder KVM guest.
pub fn pack_builder_assets(
    cache: &VerifiedCache,
    loam_init_bin: &Path,
    loam_agent_bin: &Path,
    out_dir: &Path,
) -> Result<PackedSingleInitrd> {
    let out_dir = ensure_confined_dir(out_dir)?;
    let init_bytes = read_and_verify_fhs_bin(loam_init_bin, "loam-init")?;
    let agent_bytes = read_and_verify_fhs_bin(loam_agent_bin, "loam-agent")?;

    let (vmlinuz, kernel_files) = extract_kernel_with_9p(cache)?;
    let vmlinuz_sha256 = sha256_bytes(&vmlinuz);
    let vmlinuz_path = write_new_scratch_file(&out_dir.join("vmlinuz"), &vmlinuz)?;

    let base_libs = collect_base_libs(cache)?;
    let mut extra = BTreeMap::new();
    extra.insert(
        "usr/bin/loam-agent".to_string(),
        CpioEntry::File {
            mode: 0o755,
            data: agent_bytes,
        },
    );
    let cpio =
        build_initrd_cpio_with_modules(&init_bytes, &kernel_files, &base_libs, Some(&extra), true)?;
    let initrd_sha256 = sha256_bytes(&cpio);
    let initrd_path = write_new_scratch_file(&out_dir.join("initrd-builder.cpio"), &cpio)?;
    Ok(PackedSingleInitrd {
        vmlinuz_path,
        vmlinuz_sha256,
        initrd_path,
        initrd_sha256,
    })
}

/// Packs `vmlinuz` and the fixed Tier 3 verifier `initrd-tier3.cpio` embedding
/// ONLY the Ed25519 public key, independent `TrustExpectation`, and the exact
/// kernel module dependency closure derived from finalized `modules.dep`
/// (zero private keys, zero `e2fsprogs`, zero `loam-agent`, zero config bytes).
#[allow(clippy::too_many_arguments)]
pub fn pack_tier3_assets(
    cache: &VerifiedCache,
    loam_init_bin: &Path,
    pubkey: &[u8; 32],
    expectation: &TrustExpectation,
    resolved_modules: &[String],
    e1_probe_harness: Option<(&[u8], &str)>,
    allow_m2_fault_probes: bool,
    out_dir: &Path,
) -> Result<PackedSingleInitrd> {
    ensure!(
        !resolved_modules.is_empty(),
        "resolved_modules from finalized modules.dep must not be empty"
    );
    let out_dir = ensure_confined_dir(out_dir)?;
    let init_bytes = read_and_verify_fhs_bin(loam_init_bin, "loam-init")?;
    let (vmlinuz, kernel_files) = extract_kernel_modules(cache, resolved_modules)?;
    let vmlinuz_sha256 = sha256_bytes(&vmlinuz);
    let vmlinuz_path = write_new_scratch_file(&out_dir.join("vmlinuz"), &vmlinuz)?;

    let base_libs = collect_base_libs(cache)?;
    let expect_json = serde_json::to_vec(expectation).context("serializing TrustExpectation")?;
    let load_order_txt = format!("{}\n", resolved_modules.join("\n"));

    let mut cpio = CpioBuilder::default();
    for dir in [
        "dev", "proc", "sys", "run", "mnt", "usr", "usr/bin", "usr/lib",
    ] {
        cpio.add_dir(dir, 0o755)?;
    }
    cpio.add_symlink("bin", "usr/bin")?;
    cpio.add_symlink("sbin", "usr/bin")?;
    cpio.add_symlink("lib", "usr/lib")?;
    cpio.add_symlink("lib64", "usr/lib")?;
    cpio.add_file("init", 0o755, init_bytes)?;

    let builtin_key = format!("usr/lib/modules/{KERNEL_REL}/modules.builtin");
    add_entry(
        &mut cpio,
        "usr/lib/modules/modules.builtin",
        kernel_files
            .get(&builtin_key)
            .context("missing modules.builtin")?,
    )?;
    cpio.add_file(
        "usr/lib/modules/load-order.txt",
        0o444,
        load_order_txt.into_bytes(),
    )?;
    for rel in resolved_modules {
        let pkg_key = format!("usr/lib/modules/{KERNEL_REL}/{rel}");
        let fname = rel.rsplit('/').next().unwrap_or(rel);
        let entry = kernel_files
            .get(&pkg_key)
            .with_context(|| format!("missing resolved kernel module {pkg_key}"))?;
        add_entry(&mut cpio, &format!("usr/lib/modules/{fname}"), entry)?;
    }
    for (path, entry) in &base_libs {
        add_entry(&mut cpio, path, entry)?;
    }
    cpio.add_file("etc/loam/trust/pubkey.ed25519", 0o444, pubkey.to_vec())?;
    cpio.add_file("etc/loam/trust/expect.json", 0o444, expect_json)?;
    if let Some((probe_script, toolchain)) = e1_probe_harness {
        cpio.add_file("etc/loam/e1/tier3-probe.sh", 0o755, probe_script.to_vec())?;
        cpio.add_file(
            "etc/loam/e1/e1-toolchain.txt",
            0o444,
            toolchain.as_bytes().to_vec(),
        )?;
    }
    if allow_m2_fault_probes {
        cpio.add_file(
            "etc/loam/m2/fault-suite-enabled",
            0o444,
            b"m2-fault-suite-enabled\n".to_vec(),
        )?;
    }

    let bytes = cpio.build();
    let initrd_sha256 = sha256_bytes(&bytes);
    let initrd_path = write_new_scratch_file(&out_dir.join("initrd-tier3.cpio"), &bytes)?;
    Ok(PackedSingleInitrd {
        vmlinuz_path,
        vmlinuz_sha256,
        initrd_path,
        initrd_sha256,
    })
}

/// Builds a pure-Rust deterministic read-only EROFS disk image for `/dev/vdb`
/// carrying `seed.json` and optional `auth-policy.json` (zero host `mkfs` tools).
pub fn build_manifest_erofs_disk(
    seed_json: &[u8],
    auth_policy_json: Option<&[u8]>,
) -> Result<Vec<u8>> {
    let dir_stat = Stat {
        st_mode: 0o755,
        st_uid: 0,
        st_gid: 0,
        st_mtim_sec: 0,
        st_mtim_nsec: 0,
        xattrs: BTreeMap::new(),
    };
    let file_stat = Stat {
        st_mode: 0o444,
        st_uid: 0,
        st_gid: 0,
        st_mtim_sec: 0,
        st_mtim_nsec: 0,
        xattrs: BTreeMap::new(),
    };
    let mut fs = FileSystem::<Sha256HashValue>::new(dir_stat);
    let seed_leaf = fs.push_leaf(
        file_stat.clone(),
        LeafContent::Regular(RegularFile::Inline(seed_json.to_vec().into_boxed_slice())),
    );
    fs.root
        .insert(OsStr::new("seed.json"), Inode::leaf(seed_leaf));

    if let Some(policy) = auth_policy_json {
        let policy_leaf = fs.push_leaf(
            file_stat,
            LeafContent::Regular(RegularFile::Inline(policy.to_vec().into_boxed_slice())),
        );
        fs.root
            .insert(OsStr::new("auth-policy.json"), Inode::leaf(policy_leaf));
    }

    let validated = ValidatedFileSystem::new(fs).context("validating manifest EROFS tree")?;
    let mut erofs = mkfs_erofs(&validated).into_vec();
    while !erofs.len().is_multiple_of(4096) {
        erofs.push(0);
    }
    Ok(erofs)
}

fn read_and_verify_fhs_bin(path: &Path, label: &str) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    open_readonly_scratch_file(path)?
        .read_to_end(&mut bytes)
        .with_context(|| format!("reading {label} binary {}", path.display()))?;
    verify_fhs_elf(&bytes).with_context(|| format!("verifying {label} ELF linkage"))?;
    Ok(bytes)
}

fn extract_kernel_with_9p(cache: &VerifiedCache) -> Result<(Vec<u8>, BTreeMap<String, CpioEntry>)> {
    let default_mods: Vec<String> = [
        "kernel/fs/netfs/netfs.ko.zst",
        "kernel/fs/erofs/erofs.ko.zst",
        "kernel/fs/overlayfs/overlay.ko.zst",
        "kernel/net/9p/9pnet.ko.zst",
        "kernel/net/9p/9pnet_virtio.ko.zst",
        "kernel/fs/9p/9p.ko.zst",
    ]
    .into_iter()
    .map(String::from)
    .collect();
    extract_kernel_modules(cache, &default_mods)
}

fn extract_kernel_modules(
    cache: &VerifiedCache,
    module_rel_paths: &[String],
) -> Result<(Vec<u8>, BTreeMap<String, CpioEntry>)> {
    let kernel_pkg = cache
        .packages
        .get("linux-lts")
        .context("linux-lts missing from verified cache")?;
    let mut wanted: Vec<String> = vec![
        format!("usr/lib/modules/{KERNEL_REL}/vmlinuz"),
        format!("usr/lib/modules/{KERNEL_REL}/modules.builtin"),
    ];
    for rel in module_rel_paths {
        ensure!(
            !rel.starts_with('/') && !rel.contains(".."),
            "unsafe kernel module path '{rel}'"
        );
        wanted.push(format!("usr/lib/modules/{KERNEL_REL}/{rel}"));
    }
    let wanted_refs: Vec<&str> = wanted.iter().map(String::as_str).collect();
    let kernel_files = extract_exact_files(kernel_pkg, &wanted_refs)?;
    let vmlinuz = match kernel_files
        .get(&format!("usr/lib/modules/{KERNEL_REL}/vmlinuz"))
        .context("vmlinuz missing")?
    {
        CpioEntry::File { data, .. } => data.clone(),
        _ => bail!("vmlinuz is not a regular file"),
    };
    let builtins_bytes = match kernel_files
        .get(&format!("usr/lib/modules/{KERNEL_REL}/modules.builtin"))
        .context("modules.builtin missing")?
    {
        CpioEntry::File { data, .. } => data,
        _ => bail!("modules.builtin is not a regular file"),
    };
    verify_kernel_builtins(builtins_bytes)?;
    Ok((vmlinuz, kernel_files))
}

fn verify_kernel_builtins(builtins: &[u8]) -> Result<()> {
    let text = std::str::from_utf8(builtins).context("modules.builtin is not UTF-8")?;
    let lines: BTreeSet<&str> = text.lines().map(str::trim).collect();
    for req in REQUIRED_BUILTINS {
        ensure!(
            lines.contains(req),
            "expected built-in kernel module '{req}' not found in modules.builtin"
        );
    }
    Ok(())
}

fn collect_base_libs(cache: &VerifiedCache) -> Result<BTreeMap<String, CpioEntry>> {
    let glibc_pkg = cache
        .packages
        .get("glibc")
        .context("glibc missing from verified cache")?;
    let libgcc_pkg = cache
        .packages
        .get("libgcc")
        .context("libgcc missing from verified cache")?;

    let mut out = extract_exact_files(
        glibc_pkg,
        &["usr/lib/ld-linux-x86-64.so.2", "usr/lib/libc.so.6"],
    )?;
    out.extend(extract_exact_files(libgcc_pkg, &["usr/lib/libgcc_s.so.1"])?);
    Ok(out)
}

fn collect_e2fs_tools(cache: &VerifiedCache) -> Result<BTreeMap<String, CpioEntry>> {
    let e2fs_pkg = cache
        .packages
        .get("e2fsprogs")
        .context("e2fsprogs missing from verified cache")?;
    let util_pkg = cache
        .packages
        .get("util-linux-libs")
        .context("util-linux-libs missing from verified cache")?;

    let mut out = extract_matching_files(e2fs_pkg, |p| {
        matches!(p, "usr/bin/mke2fs" | "usr/bin/debugfs")
            || p.starts_with("usr/lib/libext2fs.so.2")
            || p.starts_with("usr/lib/libe2p.so.2")
            || p.starts_with("usr/lib/libcom_err.so.2")
            || p.starts_with("usr/lib/libss.so.2")
    })?;
    ensure!(
        out.contains_key("usr/bin/mke2fs") && out.contains_key("usr/bin/debugfs"),
        "e2fsprogs missing mke2fs or debugfs"
    );

    let util_files = extract_matching_files(util_pkg, |p| {
        p.starts_with("usr/lib/libblkid.so.1") || p.starts_with("usr/lib/libuuid.so.1")
    })?;
    ensure!(
        util_files.contains_key("usr/lib/libblkid.so.1")
            && util_files.contains_key("usr/lib/libuuid.so.1"),
        "util-linux-libs missing libblkid.so.1 or libuuid.so.1"
    );
    out.extend(util_files);
    Ok(out)
}

fn build_initrd_cpio(
    init_bytes: &[u8],
    kernel_files: &BTreeMap<String, CpioEntry>,
    base_libs: &BTreeMap<String, CpioEntry>,
    extra: Option<&BTreeMap<String, CpioEntry>>,
) -> Result<Vec<u8>> {
    build_initrd_cpio_with_modules(init_bytes, kernel_files, base_libs, extra, false)
}

fn build_initrd_cpio_with_modules(
    init_bytes: &[u8],
    kernel_files: &BTreeMap<String, CpioEntry>,
    base_libs: &BTreeMap<String, CpioEntry>,
    extra: Option<&BTreeMap<String, CpioEntry>>,
    include_9p: bool,
) -> Result<Vec<u8>> {
    let mut cpio = CpioBuilder::default();
    for dir in [
        "dev", "proc", "sys", "run", "mnt", "usr", "usr/bin", "usr/lib",
    ] {
        cpio.add_dir(dir, 0o755)?;
    }
    cpio.add_symlink("bin", "usr/bin")?;
    cpio.add_symlink("sbin", "usr/bin")?;
    cpio.add_symlink("lib", "usr/lib")?;
    cpio.add_symlink("lib64", "usr/lib")?;
    cpio.add_file("init", 0o755, init_bytes.to_vec())?;

    let mut module_map = vec![
        (
            format!("usr/lib/modules/{KERNEL_REL}/modules.builtin"),
            "usr/lib/modules/modules.builtin",
        ),
        (
            format!("usr/lib/modules/{KERNEL_REL}/kernel/fs/netfs/netfs.ko.zst"),
            "usr/lib/modules/netfs.ko.zst",
        ),
        (
            format!("usr/lib/modules/{KERNEL_REL}/kernel/fs/erofs/erofs.ko.zst"),
            "usr/lib/modules/erofs.ko.zst",
        ),
        (
            format!("usr/lib/modules/{KERNEL_REL}/kernel/fs/overlayfs/overlay.ko.zst"),
            "usr/lib/modules/overlay.ko.zst",
        ),
    ];
    if include_9p {
        module_map.extend([
            (
                format!("usr/lib/modules/{KERNEL_REL}/kernel/net/9p/9pnet.ko.zst"),
                "usr/lib/modules/9pnet.ko.zst",
            ),
            (
                format!("usr/lib/modules/{KERNEL_REL}/kernel/net/9p/9pnet_virtio.ko.zst"),
                "usr/lib/modules/9pnet_virtio.ko.zst",
            ),
            (
                format!("usr/lib/modules/{KERNEL_REL}/kernel/fs/9p/9p.ko.zst"),
                "usr/lib/modules/9p.ko.zst",
            ),
        ]);
    }
    for (src, dst) in module_map {
        let entry = kernel_files
            .get(&src)
            .with_context(|| format!("missing extracted kernel file {src}"))?;
        add_entry(&mut cpio, dst, entry)?;
    }

    for (path, entry) in base_libs {
        add_entry(&mut cpio, path, entry)?;
    }
    if let Some(extra_files) = extra {
        for (path, entry) in extra_files {
            add_entry(&mut cpio, path, entry)?;
        }
    }

    Ok(cpio.build())
}

fn add_entry(cpio: &mut CpioBuilder, path: &str, entry: &CpioEntry) -> Result<()> {
    match entry {
        CpioEntry::Dir { mode } => cpio.add_dir(path, *mode),
        CpioEntry::File { mode, data } => cpio.add_file(path, *mode, data.clone()),
        CpioEntry::Symlink { target } => cpio.add_symlink(path, target),
    }
}

fn extract_exact_files(pkg_path: &Path, wanted: &[&str]) -> Result<BTreeMap<String, CpioEntry>> {
    let want_set: BTreeSet<&str> = wanted.iter().copied().collect();
    let found = extract_matching_files(pkg_path, |p| want_set.contains(p))?;
    for req in wanted {
        ensure!(
            found.contains_key(*req),
            "required entry '{req}' not found in {}",
            pkg_path.display()
        );
    }
    Ok(found)
}

fn extract_matching_files(
    pkg_path: &Path,
    predicate: impl Fn(&str) -> bool,
) -> Result<BTreeMap<String, CpioEntry>> {
    let file = open_readonly_scratch_file(pkg_path)?;
    let decoder = zstd::stream::read::Decoder::new(file)
        .with_context(|| format!("initializing zstd decoder for {}", pkg_path.display()))?;
    let mut archive = Archive::new(decoder);
    let mut out = BTreeMap::new();

    for entry in archive
        .entries()
        .with_context(|| format!("reading tar entries from {}", pkg_path.display()))?
    {
        let mut entry = entry.context("reading tar entry")?;
        let raw_path = entry
            .path()
            .context("reading entry path")?
            .to_string_lossy()
            .into_owned();
        let norm = raw_path.trim_start_matches("./").trim_start_matches('/');
        if !predicate(norm) {
            continue;
        }
        let kind = entry.header().entry_type();
        let mode = entry.header().mode().context("reading entry mode")? & 0o7777;
        match kind {
            EntryType::Regular => {
                let mut data = Vec::new();
                entry
                    .read_to_end(&mut data)
                    .with_context(|| format!("reading data for {norm}"))?;
                out.insert(norm.to_string(), CpioEntry::File { mode, data });
            }
            EntryType::Symlink => {
                let target = entry
                    .link_name()
                    .context("reading symlink target")?
                    .context("symlink without target")?
                    .to_string_lossy()
                    .into_owned();
                out.insert(norm.to_string(), CpioEntry::Symlink { target });
            }
            other => bail!("unsupported tar entry type {other:?} for {norm}"),
        }
    }

    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn synthetic_elf64_with_interp(interp: &[u8]) -> Vec<u8> {
        let mut buf = vec![0u8; 320];
        buf[0..4].copy_from_slice(b"\x7fELF");
        buf[4] = 2; // 64-bit
        buf[5] = 1; // little-endian
        buf[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
        buf[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
        buf[56..58].copy_from_slice(&1u16.to_le_bytes()); // e_phnum

        // Program header 0: PT_INTERP (type = 3)
        let ph = 64;
        buf[ph..ph + 4].copy_from_slice(&3u32.to_le_bytes());
        let interp_off = 64 + 2 * 56; // Leave room for a PT_DYNAMIC header.
        buf[ph + 8..ph + 16].copy_from_slice(&(interp_off as u64).to_le_bytes());
        buf[ph + 32..ph + 40].copy_from_slice(&((interp.len() + 1) as u64).to_le_bytes());
        buf[interp_off..interp_off + interp.len()].copy_from_slice(interp);
        buf[interp_off + interp.len()] = 0;
        buf
    }

    fn elf_with_dynamic_tags(tags: &[u64]) -> Vec<u8> {
        let mut elf = synthetic_elf64_with_interp(FHS_INTERP.as_bytes());
        elf[56..58].copy_from_slice(&2u16.to_le_bytes()); // e_phnum
        let offset = elf.len() as u64;
        let header = &mut elf[120..176];
        header[0..4].copy_from_slice(&2u32.to_le_bytes()); // PT_DYNAMIC
        header[8..16].copy_from_slice(&offset.to_le_bytes());
        header[32..40].copy_from_slice(&((tags.len() * 16) as u64).to_le_bytes());
        for tag in tags {
            elf.extend_from_slice(&tag.to_le_bytes());
            elf.extend_from_slice(&0u64.to_le_bytes());
        }
        elf
    }

    #[test]
    fn guest_binaries_cannot_depend_on_host_library_search_paths() {
        for tag in [15, 29] {
            // DT_RPATH and DT_RUNPATH after DT_NEEDED
            let elf = elf_with_dynamic_tags(&[1, tag, 0]);
            let err = verify_fhs_elf(&elf).expect_err("embedded search path");
            assert!(err.to_string().contains("RPATH"), "{err}");
        }
        // Entries after DT_NULL do not affect the loader.
        verify_fhs_elf(&elf_with_dynamic_tags(&[1, 0, 29])).unwrap();
    }

    #[test]
    fn guest_linkage_rejects_malformed_headers_and_dynamic_entries() {
        let mut elf = elf_with_dynamic_tags(&[1]);
        assert!(
            verify_fhs_elf(&elf)
                .unwrap_err()
                .to_string()
                .contains("DT_NULL")
        );
        elf[152..160].copy_from_slice(&15u64.to_le_bytes());
        assert!(
            verify_fhs_elf(&elf)
                .unwrap_err()
                .to_string()
                .contains("truncated")
        );
        elf[128..136].copy_from_slice(&u64::MAX.to_le_bytes());
        assert!(verify_fhs_elf(&elf).is_err());
        elf[32..40].copy_from_slice(&u64::MAX.to_le_bytes());
        assert!(verify_fhs_elf(&elf).is_err());
    }

    #[test]
    fn verify_fhs_elf_accepts_fhs_and_rejects_nix_store() {
        let good = synthetic_elf64_with_interp(b"/lib64/ld-linux-x86-64.so.2");
        verify_fhs_elf(&good).expect("FHS interpreter should pass");

        let bad = synthetic_elf64_with_interp(
            b"/nix/store/pagq7gjgxqbi09g0091x2cxwq2kwxyx8-glibc-2.42/lib/ld-linux-x86-64.so.2",
        );
        let err = verify_fhs_elf(&bad).unwrap_err().to_string();
        assert!(err.contains("PT_INTERP"), "unexpected err: {err}");
    }

    #[test]
    fn cpio_builder_is_deterministic_and_aligned() {
        let mut a = CpioBuilder::default();
        a.add_file("usr/bin/hello", 0o755, b"hi!".to_vec()).unwrap();
        a.add_symlink("bin", "usr/bin").unwrap();

        let mut b = CpioBuilder::default();
        b.add_symlink("bin", "usr/bin").unwrap();
        b.add_file("usr/bin/hello", 0o755, b"hi!".to_vec()).unwrap();

        let out_a = a.build();
        let out_b = b.build();
        assert_eq!(out_a, out_b);
        assert_eq!(out_a.len() % 4, 0);
        assert!(out_a.starts_with(b"070701"));
        assert!(out_a.windows(10).any(|w| w == b"TRAILER!!!"));
    }

    #[test]
    fn manifest_erofs_disk_is_deterministic_aligned_and_has_erofs_magic() {
        let seed = br#"{"format":1,"host":"m1-lab"}"#;
        let policy = br#"{"format":1,"min_policy_epoch":2}"#;
        let img1 = build_manifest_erofs_disk(seed, Some(policy)).unwrap();
        let img2 = build_manifest_erofs_disk(seed, Some(policy)).unwrap();
        assert_eq!(img1, img2);
        assert!(img1.len() >= 4096 && img1.len().is_multiple_of(4096));
        // EROFS superblock magic 0xE0F5E1E2 (little-endian) at byte offset 1024.
        assert_eq!(&img1[1024..1028], &[0xe2, 0xe1, 0xf5, 0xe0]);
    }
}
