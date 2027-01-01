use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::os::fd::AsRawFd;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::Duration;

use anyhow::{Context, Result, ensure};
use composefs::INLINE_CONTENT_MAX_V0;
use loam_core::rpc::ProductExternalObjectAnchor;
use loam_core::seed::{
    AuthPolicy, UnsignedSeedManifest, generate_ed25519_keypair, sha256_hex, sign_seed,
    strip_digest_prefix,
};
use serde::Deserialize;

use crate::builder::{EXPECTED_KERNEL_RELEASE, run_qemu_and_parse_json};
use crate::initrd::{PackedSingleInitrd, build_manifest_erofs_disk};
use crate::lock::verify_file_sha256;
use crate::pinned_fd::{
    PinnedTempScratchFile, dup_inheritable, open_readonly_inode_fd,
    write_new_pinned_readonly_scratch_file,
};
use crate::scratch::open_readonly_scratch_file;
use crate::spike0::{EIO_ERRNO, corrupt_block_in_stream};
use crate::tier3::{BuildStep2Report, KEY_ID, Tier3CaseOutcome};
use crate::tier3_probe::{
    Tier3InitRejectionReport, evaluate_tier3_rejection, evaluate_tier3_storage_rejection,
};

const TIER3_TAMPER_TIMEOUT: Duration = Duration::from_secs(60);

#[derive(Debug, Deserialize)]
struct GuestTamperReport {
    ok: bool,
    case_name: String,
    kernel_release: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ProductSlot {
    Base,
    Apps,
    Config,
}

impl ProductSlot {
    pub(crate) const ALL: [Self; 3] = [Self::Base, Self::Apps, Self::Config];

    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::Base => "base",
            Self::Apps => "apps",
            Self::Config => "config",
        }
    }

    pub(crate) fn mount_phase(self) -> &'static str {
        match self {
            Self::Base => "mount_base",
            Self::Apps => "mount_apps",
            Self::Config => "mount_config",
        }
    }

    /// Exact `loam-init` cold-read phase isolating ONLY opening and reading
    /// the targeted external backing object for this product (S3).
    pub(crate) fn read_phase(self) -> &'static str {
        match self {
            Self::Base => "read_base_ld_cache",
            Self::Apps => "read_apps_exec",
            Self::Config => "read_config_accounts",
        }
    }

    fn substitute_source(self) -> Self {
        match self {
            Self::Base => Self::Apps,
            Self::Apps => Self::Config,
            Self::Config => Self::Apps,
        }
    }
}

struct ResolvedProductAnchors {
    image_hex: BTreeMap<&'static str, String>,
    objects: BTreeMap<&'static str, ProductExternalObjectAnchor>,
}

struct TamperContext<'a> {
    assets: &'a PackedSingleInitrd,
    golden_store_file: File,
    happy_manifest_file: File,
    run_dir: &'a Path,
    seed_sha256: &'a str,
    tmpdir: &'a Path,
}

/// Validates that `build-step2` emitted distinct, non-inlined external backing
/// object anchors (`> INLINE_CONTENT_MAX_V0`, `first_block > 0`, valid hex) for
/// all three products (`base`, `apps`, `config`).
pub(crate) fn validate_external_object_anchors(built: &BuildStep2Report) -> Result<()> {
    let mut seen_obj_digests = BTreeSet::new();
    for slot in ProductSlot::ALL {
        let name = slot.name();
        let anchor = built
            .external_objects
            .get(name)
            .with_context(|| format!("build-step2 missing external object anchor for '{name}'"))?;
        ensure!(
            !anchor.rel_path.is_empty()
                && !anchor.rel_path.starts_with('/')
                && !anchor.rel_path.contains(".."),
            "unsafe external anchor rel_path '{}' for '{name}'",
            anchor.rel_path
        );
        ensure!(
            anchor.file_size > INLINE_CONTENT_MAX_V0 as u64 && anchor.file_size >= 32,
            "external anchor '{}' ({} bytes) for '{name}' must exceed inline threshold ({INLINE_CONTENT_MAX_V0})",
            anchor.rel_path,
            anchor.file_size
        );
        ensure!(
            is_hex_len(&anchor.obj_verity_digest, 64),
            "invalid 64-hex obj_verity_digest for '{name}'"
        );
        ensure!(
            is_hex_len(&anchor.prefix_hex, 64),
            "invalid 32-byte prefix_hex for '{name}'"
        );
        ensure!(
            anchor.first_block > 0,
            "external anchor for '{name}' missing positive ext4 first_block"
        );
        ensure!(
            seen_obj_digests.insert(anchor.obj_verity_digest.clone()),
            "external anchor object digest for '{name}' collided with another product"
        );
    }
    Ok(())
}

struct ManifestNegativeInput {
    name: &'static str,
    seed_bytes: Vec<u8>,
    auth_policy: Option<Vec<u8>>,
    cmdline_seed: String,
    expected_kind: &'static str,
    expectation: &'static str,
}

fn build_e7_negative_inputs(
    unsigned: &UnsignedSeedManifest,
    signed_bytes: &[u8],
    seed_sha256: &str,
    trusted_sk: &[u8; 32],
) -> Result<Vec<ManifestNegativeInput>> {
    let (rogue_sk, _rogue_pk) = generate_ed25519_keypair()?;

    let mut case1_bytes = signed_bytes.to_vec();
    case1_bytes.push(b' ');

    let case2_bytes = String::from_utf8(signed_bytes.to_vec())?
        .replace("\"policy_epoch\":1", "\"policy_epoch\":2")
        .into_bytes();
    let case2_sha = sha256_hex(&case2_bytes);

    let (_, case3a_bytes, case3a_sha) = sign_seed(unsigned.clone(), &rogue_sk, "rogue-key")?;

    let mut wrong_host = unsigned.clone();
    wrong_host.host = "other-host".into();
    let (_, case3b_bytes, case3b_sha) = sign_seed(wrong_host, trusted_sk, KEY_ID)?;

    let mut wrong_target = unsigned.clone();
    wrong_target.target = "aarch64-linux-gnu".into();
    let (_, case3c_bytes, case3c_sha) = sign_seed(wrong_target, trusted_sk, KEY_ID)?;

    let policy4a = serde_json::to_vec(&AuthPolicy {
        format: 1,
        min_policy_epoch: 2,
        authorized_seeds: None,
    })?;
    let policy4b = serde_json::to_vec(&AuthPolicy {
        format: 1,
        min_policy_epoch: 1,
        authorized_seeds: Some(vec!["0".repeat(64)]),
    })?;

    let mut bad_abi = unsigned.clone();
    bad_abi.products.apps.requires_base = format!("sha256:{}", "f".repeat(64));
    let (_, abi_bytes, abi_sha) = sign_seed(bad_abi, trusted_sk, KEY_ID)?;

    Ok(vec![
        ManifestNegativeInput {
            name: "e7-case1-digest-mismatch",
            seed_bytes: case1_bytes,
            auth_policy: None,
            cmdline_seed: seed_sha256.to_string(),
            expected_kind: "seed_digest_mismatch",
            expectation: "mutated seed.json with original loam.seed rejected before signature check",
        },
        ManifestNegativeInput {
            name: "e7-case2-invalid-signature",
            seed_bytes: case2_bytes,
            auth_policy: None,
            cmdline_seed: case2_sha,
            expected_kind: "invalid_signature",
            expectation: "mutated seed.json with matching loam.seed rejected by Ed25519 signature verification",
        },
        ManifestNegativeInput {
            name: "e7-case3a-untrusted-key",
            seed_bytes: case3a_bytes,
            auth_policy: None,
            cmdline_seed: case3a_sha,
            expected_kind: "invalid_signature",
            expectation: "validly signed seed.json from untrusted Ed25519 key rejected",
        },
        ManifestNegativeInput {
            name: "e7-case3b-binding-mismatch",
            seed_bytes: case3b_bytes,
            auth_policy: None,
            cmdline_seed: case3b_sha,
            expected_kind: "binding_mismatch",
            expectation: "validly signed seed.json for wrong host rejected against embedded initrd expectation",
        },
        ManifestNegativeInput {
            name: "e7-case3c-target-mismatch",
            seed_bytes: case3c_bytes,
            auth_policy: None,
            cmdline_seed: case3c_sha,
            expected_kind: "binding_mismatch",
            expectation: "validly signed seed.json for wrong target rejected against embedded initrd expectation",
        },
        ManifestNegativeInput {
            name: "e7-case4a-retired-epoch",
            seed_bytes: signed_bytes.to_vec(),
            auth_policy: Some(policy4a),
            cmdline_seed: seed_sha256.to_string(),
            expected_kind: "replay_rejected",
            expectation: "retired policy_epoch < min_policy_epoch rejected",
        },
        ManifestNegativeInput {
            name: "e7-case4b-unlisted-seed",
            seed_bytes: signed_bytes.to_vec(),
            auth_policy: Some(policy4b),
            cmdline_seed: seed_sha256.to_string(),
            expected_kind: "replay_rejected",
            expectation: "seed absent from authorized_seeds rollback allowlist rejected",
        },
        ManifestNegativeInput {
            name: "e7-abi-mismatch",
            seed_bytes: abi_bytes,
            auth_policy: None,
            cmdline_seed: abi_sha,
            expected_kind: "abi_mismatch",
            expectation: "apps.requires_base != base.abi_id rejected before mount",
        },
    ])
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn run_e7_manifest_rejection_cases(
    assets: &PackedSingleInitrd,
    store_disk: &Path,
    run_dir: &Path,
    unsigned: &UnsignedSeedManifest,
    signed_bytes: &[u8],
    seed_sha256: &str,
    trusted_sk: &[u8; 32],
    tmpdir: &Path,
) -> Result<Vec<Tier3CaseOutcome>> {
    let store_ro = open_readonly_scratch_file(store_disk)
        .context("opening pinned seed-store.ext4 for E7 manifest cases")?;
    let inputs = build_e7_negative_inputs(unsigned, signed_bytes, seed_sha256, trusted_sk)?;
    let mut out = Vec::with_capacity(inputs.len());
    for case in inputs {
        let erofs = build_manifest_erofs_disk(&case.seed_bytes, case.auth_policy.as_deref())?;
        let (_img_path, img_ro) = write_new_pinned_readonly_scratch_file(
            &run_dir.join(format!("manifest-{}.erofs", case.name)),
            &erofs,
        )?;
        let report = run_tier3_verifier_kvm_with_fds(
            assets,
            &store_ro,
            &img_ro,
            "tier3-boot",
            &case.cmdline_seed,
            tmpdir,
        )
        .with_context(|| format!("running Tier 3 negative case {}", case.name))?;

        let passed = evaluate_tier3_rejection(&report, "verify_seed", case.expected_kind);
        out.push(Tier3CaseOutcome {
            name: case.name.to_string(),
            passed,
            expectation: case.expectation.to_string(),
            detected_insecure: report.detected_insecure,
            failed_phase: report.failed_phase,
            error_kind: report.error_kind,
            errno: report.errno,
            error: report.error,
        });
    }
    Ok(out)
}

/// Runs the full 16-case 3-product (`base`, `apps`, `config`) `E7` storage,
/// backing-object, offline byte-corruption, and metadata-downgrade tamper suite
/// in Tier 3 KVM. Opens both `golden_store_disk` and `happy_manifest_disk` once
/// as pinned read-only descriptors and runs every case on an exclusively
/// created pinned sparse raw file passed to QEMU via `-add-fd` with zero
/// pathname reopens (S1).
pub(crate) fn run_e7_storage_tamper_cases(
    assets: &PackedSingleInitrd,
    golden_store_disk: &Path,
    happy_manifest_file: File,
    run_dir: &Path,
    built: &BuildStep2Report,
    seed_sha256: &str,
    tmpdir: &Path,
) -> Result<Vec<Tier3CaseOutcome>> {
    let anchors = resolve_anchors(built)?;
    let ctx = TamperContext {
        assets,
        golden_store_file: open_readonly_scratch_file(golden_store_disk)
            .context("opening pinned golden seed-store.ext4")?,
        happy_manifest_file,
        run_dir,
        seed_sha256,
        tmpdir,
    };

    let mut out = Vec::with_capacity(16);
    for slot in ProductSlot::ALL {
        out.extend(run_product_cases_5_to_8(&ctx, slot, &anchors)?);
    }
    out.extend(run_case9_metadata_downgrade_cases(&ctx, &anchors)?);
    Ok(out)
}

fn run_product_cases_5_to_8(
    ctx: &TamperContext<'_>,
    slot: ProductSlot,
    anchors: &ResolvedProductAnchors,
) -> Result<Vec<Tier3CaseOutcome>> {
    let other = slot.substitute_source();
    let img_a = &anchors.image_hex[slot.name()];
    let img_b = &anchors.image_hex[other.name()];
    let obj_a = &anchors.objects[slot.name()].obj_verity_digest;
    let obj_b = &anchors.objects[other.name()].obj_verity_digest;

    let specs = [
        StorageTamperCase {
            name: format!("e7-case5-sub-erofs-{}", slot.name()),
            tamper_op: "case5-sub-erofs",
            tamper_args: format!("loam.img_a={img_a} loam.img_b={img_b}"),
            verify_mode: "tier3-boot",
            expected_phase: slot.mount_phase(),
            expected_kind: "verity_digest_mismatch",
            expected_errno: None,
            expected_insecure: false,
            expectation: format!(
                "substituted verity-enabled EROFS image for {} rejected by mount_digest with DigestMismatch",
                slot.name()
            ),
        },
        StorageTamperCase {
            name: format!("e7-case6-swap-verity-obj-{}", slot.name()),
            tamper_op: "case6-swap-verity-obj",
            tamper_args: format!("loam.obj_a={obj_a} loam.obj_b={obj_b}"),
            verify_mode: "tier3-boot",
            expected_phase: slot.read_phase(),
            expected_kind: "io_eio",
            expected_errno: Some(EIO_ERRNO),
            expected_insecure: false,
            expectation: format!(
                "OverlayFS verity=require rejects swapped verity backing object in {} with EIO",
                slot.name()
            ),
        },
        StorageTamperCase {
            name: format!("e7-case7-swap-plain-obj-{}", slot.name()),
            tamper_op: "case7-swap-plain-obj",
            tamper_args: format!("loam.obj_a={obj_a}"),
            verify_mode: "tier3-boot",
            expected_phase: slot.read_phase(),
            expected_kind: "io_eio",
            expected_errno: Some(EIO_ERRNO),
            expected_insecure: false,
            expectation: format!(
                "OverlayFS verity=require rejects plain non-verity backing object in {} with EIO",
                slot.name()
            ),
        },
    ];

    let mut out = Vec::with_capacity(4);
    for spec in &specs {
        out.push(run_guest_tamper_case(ctx, spec)?);
    }
    out.push(run_offline_corrupt_product_case(
        ctx,
        slot,
        &anchors.objects[slot.name()],
    )?);
    Ok(out)
}

fn run_case9_metadata_downgrade_cases(
    ctx: &TamperContext<'_>,
    anchors: &ResolvedProductAnchors,
) -> Result<Vec<Tier3CaseOutcome>> {
    let mut out = Vec::with_capacity(4);
    out.push(run_guest_tamper_case(
        ctx,
        &StorageTamperCase {
            name: "e7-case9a-plain-meta".into(),
            tamper_op: "case9a-plain-meta",
            tamper_args: String::new(),
            verify_mode: "tier3-boot",
            expected_phase: "require_verity",
            expected_kind: "verity_required",
            expected_errno: None,
            expected_insecure: true,
            expectation: "plain non-verity meta.json rejected fast by repo.require_verity()".into(),
        },
    )?);
    for slot in ProductSlot::ALL {
        let img_a = &anchors.image_hex[slot.name()];
        out.push(run_guest_tamper_case(
            ctx,
            &StorageTamperCase {
                name: format!("e7-case9b-explicit-only-{}", slot.name()),
                tamper_op: "case9b-plain-meta-and-plain-image",
                tamper_args: format!("loam.img_a={img_a}"),
                verify_mode: "tier3-verify-explicit-only",
                expected_phase: slot.mount_phase(),
                expected_kind: "verity_missing",
                expected_errno: None,
                expected_insecure: true,
                expectation: format!(
                    "Explicit(VerityState::Enabled) rejects downgraded plain {} image with VerityMissing after proving meta.json downgraded",
                    slot.name()
                ),
            },
        )?);
    }
    Ok(out)
}

struct StorageTamperCase {
    name: String,
    tamper_op: &'static str,
    tamper_args: String,
    verify_mode: &'static str,
    expected_phase: &'static str,
    expected_kind: &'static str,
    expected_errno: Option<i32>,
    expected_insecure: bool,
    expectation: String,
}

fn run_guest_tamper_case(
    ctx: &TamperContext<'_>,
    spec: &StorageTamperCase,
) -> Result<Tier3CaseOutcome> {
    let mut pinned = PinnedTempScratchFile::create_sparse_copy_from_fd(
        &ctx.golden_store_file,
        ctx.run_dir,
        &spec.name,
    )
    .with_context(|| format!("creating pinned unnamed disposable store for {}", spec.name))?;

    let tamper_cmdline = if spec.tamper_args.is_empty() {
        format!("loam.mode=tier3-tamper loam.tamper={}", spec.tamper_op)
    } else {
        format!(
            "loam.mode=tier3-tamper loam.tamper={} {}",
            spec.tamper_op, spec.tamper_args
        )
    };
    let mutator_ro = pinned.open_readonly_pinned()?;
    let tamper_res = run_tamper_mutator_kvm(
        ctx.assets,
        pinned.file()?,
        &mutator_ro,
        &tamper_cmdline,
        ctx.tmpdir,
    )
    .with_context(|| format!("running tamper mutator guest for {}", spec.name))?;
    drop(mutator_ro);
    ensure!(
        tamper_res.ok
            && tamper_res.kernel_release == EXPECTED_KERNEL_RELEASE
            && tamper_res.case_name == spec.tamper_op,
        "tamper mutator failed for {}: {tamper_res:?}",
        spec.name
    );

    // Seal read-only: drops the RW descriptor (releasing QEMU's OFD write lock)
    // and opens a fresh independent O_RDONLY descriptor on the same inode.
    let store_ro = pinned.seal_readonly()?;
    let report = run_tier3_verifier_kvm_with_fds(
        ctx.assets,
        &store_ro,
        &ctx.happy_manifest_file,
        spec.verify_mode,
        ctx.seed_sha256,
        ctx.tmpdir,
    )
    .with_context(|| format!("running Tier 3 verifier guest for {}", spec.name))?;

    let passed = evaluate_tier3_storage_rejection(
        &report,
        spec.verify_mode,
        spec.expected_phase,
        spec.expected_kind,
        spec.expected_errno,
        spec.expected_insecure,
    );
    Ok(Tier3CaseOutcome {
        name: spec.name.clone(),
        passed,
        expectation: spec.expectation.clone(),
        detected_insecure: report.detected_insecure,
        failed_phase: report.failed_phase,
        error_kind: report.error_kind,
        errno: report.errno,
        error: report.error,
    })
}

fn run_offline_corrupt_product_case(
    ctx: &TamperContext<'_>,
    slot: ProductSlot,
    anchor: &ProductExternalObjectAnchor,
) -> Result<Tier3CaseOutcome> {
    let case_name = format!("e7-case8-offline-corrupt-{}", slot.name());
    let mut pinned = PinnedTempScratchFile::create_sparse_copy_from_fd(
        &ctx.golden_store_file,
        ctx.run_dir,
        &case_name,
    )
    .with_context(|| format!("creating pinned unnamed disposable store for {case_name}"))?;

    let prefix_bytes = hex::decode(&anchor.prefix_hex)
        .with_context(|| format!("decoding 32-byte prefix_hex for {case_name}"))?;
    corrupt_block_in_stream(pinned.file_mut()?, anchor.first_block, &prefix_bytes)
        .with_context(|| format!("corrupting offline backing block for {case_name}"))?;
    pinned.file_mut()?.sync_all()?;

    let store_ro = pinned.seal_readonly()?;
    let report = run_tier3_verifier_kvm_with_fds(
        ctx.assets,
        &store_ro,
        &ctx.happy_manifest_file,
        "tier3-boot",
        ctx.seed_sha256,
        ctx.tmpdir,
    )
    .with_context(|| format!("running Tier 3 verifier guest for {case_name}"))?;

    let passed = evaluate_tier3_storage_rejection(
        &report,
        "tier3-boot",
        slot.read_phase(),
        "io_eio",
        Some(EIO_ERRNO),
        false,
    );
    Ok(Tier3CaseOutcome {
        name: case_name,
        passed,
        expectation: format!(
            "offline raw byte flip in {} external backing object ({}) causes cold read EIO",
            slot.name(),
            anchor.rel_path
        ),
        detected_insecure: report.detected_insecure,
        failed_phase: report.failed_phase,
        error_kind: report.error_kind,
        errno: report.errno,
        error: report.error,
    })
}

fn run_tamper_mutator_kvm(
    assets: &PackedSingleInitrd,
    store_rw: &File,
    store_ro: &File,
    append_args: &str,
    tmpdir: &Path,
) -> Result<GuestTamperReport> {
    verify_file_sha256(&assets.vmlinuz_path, &assets.vmlinuz_sha256)
        .context("verifying Tier 3 vmlinuz sha256 before tamper mutator launch")?;
    verify_file_sha256(&assets.initrd_path, &assets.initrd_sha256)
        .context("verifying Tier 3 initrd sha256 before tamper mutator launch")?;
    // QEMU probes writable /dev/fdset drives with O_RDONLY before opening O_RDWR,
    // so pass both pinned descriptors for the same inode in fdset 1.
    let inh_rw = dup_inheritable(store_rw)?;
    let inh_ro = dup_inheritable(store_ro)?;

    let append = format!("console=ttyS0 panic=-1 quiet {append_args}");
    let mut cmd = Command::new("qemu-system-x86_64");
    cmd.env("TMPDIR", tmpdir)
        .args([
            "-machine",
            "q35,accel=kvm",
            "-cpu",
            "host",
            "-m",
            "512M",
            "-smp",
            "2",
            "-nographic",
            "-no-reboot",
            "-nodefaults",
            "-nic",
            "none",
            "-serial",
            "stdio",
            "-kernel",
        ])
        .arg(&assets.vmlinuz_path)
        .arg("-initrd")
        .arg(&assets.initrd_path)
        .arg("-append")
        .arg(&append)
        .arg("-add-fd")
        .arg(format!("set=1,fd={}", inh_rw.as_raw_fd()))
        .arg("-add-fd")
        .arg(format!("set=1,fd={}", inh_ro.as_raw_fd()))
        .arg("-drive")
        .arg("file=/dev/fdset/1,format=raw,if=virtio")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let res = run_qemu_and_parse_json(cmd, TIER3_TAMPER_TIMEOUT);
    drop(inh_rw);
    drop(inh_ro);
    res
}

fn run_tier3_verifier_kvm_with_fds(
    assets: &PackedSingleInitrd,
    store_ro: &File,
    manifest_ro: &File,
    mode: &str,
    seed_sha256: &str,
    tmpdir: &Path,
) -> Result<Tier3InitRejectionReport> {
    verify_file_sha256(&assets.vmlinuz_path, &assets.vmlinuz_sha256)
        .context("verifying Tier 3 vmlinuz sha256 before verifier launch")?;
    verify_file_sha256(&assets.initrd_path, &assets.initrd_sha256)
        .context("verifying Tier 3 initrd sha256 before verifier launch")?;
    let fresh_store = open_readonly_inode_fd(store_ro)?;
    let fresh_manifest = open_readonly_inode_fd(manifest_ro)?;
    let inh_store = dup_inheritable(&fresh_store)?;
    let inh_manifest = dup_inheritable(&fresh_manifest)?;

    let append = format!(
        "console=ttyS0 panic=-1 quiet systemd.show_status=false loam.mode={mode} loam.seed={seed_sha256}"
    );
    let mut cmd = Command::new("qemu-system-x86_64");
    cmd.env("TMPDIR", tmpdir)
        .args([
            "-machine",
            "q35,accel=kvm",
            "-cpu",
            "host",
            "-m",
            "512M",
            "-smp",
            "2",
            "-nographic",
            "-no-reboot",
            "-nodefaults",
            "-nic",
            "none",
            "-serial",
            "stdio",
            "-kernel",
        ])
        .arg(&assets.vmlinuz_path)
        .arg("-initrd")
        .arg(&assets.initrd_path)
        .arg("-append")
        .arg(&append)
        .arg("-add-fd")
        .arg(format!("set=1,fd={}", inh_store.as_raw_fd()))
        .arg("-drive")
        .arg("file=/dev/fdset/1,format=raw,if=virtio,readonly=on")
        .arg("-add-fd")
        .arg(format!("set=2,fd={}", inh_manifest.as_raw_fd()))
        .arg("-drive")
        .arg("file=/dev/fdset/2,format=raw,if=virtio,readonly=on")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let res = run_qemu_and_parse_json(cmd, TIER3_TAMPER_TIMEOUT);
    drop(inh_store);
    drop(inh_manifest);
    res
}

fn resolve_anchors(built: &BuildStep2Report) -> Result<ResolvedProductAnchors> {
    validate_external_object_anchors(built)?;
    let mut image_hex = BTreeMap::new();
    image_hex.insert(
        "base",
        strip_digest_prefix(&built.base_erofs_verity_digest, "fsverity-sha256:")?.to_string(),
    );
    image_hex.insert(
        "apps",
        strip_digest_prefix(&built.apps_erofs_verity_digest, "fsverity-sha256:")?.to_string(),
    );
    image_hex.insert(
        "config",
        strip_digest_prefix(&built.config_erofs_verity_digest, "fsverity-sha256:")?.to_string(),
    );
    let unique_imgs: BTreeSet<&str> = image_hex.values().map(String::as_str).collect();
    ensure!(
        unique_imgs.len() == 3,
        "expected 3 distinct product EROFS digests for Case 5 substitution"
    );

    let mut objects = BTreeMap::new();
    for slot in ProductSlot::ALL {
        objects.insert(slot.name(), built.external_objects[slot.name()].clone());
    }
    Ok(ResolvedProductAnchors { image_hex, objects })
}

fn is_hex_len(s: &str, expected_len: usize) -> bool {
    s.len() == expected_len
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tier3::BuilderFinalizeSummary;

    fn sample_anchor(rel: &str, hex_char: char, block: u64) -> ProductExternalObjectAnchor {
        ProductExternalObjectAnchor {
            rel_path: rel.into(),
            obj_verity_digest: hex_char.to_string().repeat(64),
            file_size: 4096,
            prefix_hex: "ab".repeat(32),
            first_block: block,
        }
    }

    fn sample_report() -> BuildStep2Report {
        let mut external_objects = BTreeMap::new();
        external_objects.insert(
            "base".into(),
            sample_anchor("share/loam/vendor-etc/ld.so.cache", 'a', 100),
        );
        external_objects.insert(
            "apps".into(),
            sample_anchor("m1-probe/bin/m1-probe-svc", 'b', 200),
        );
        external_objects.insert("config".into(), sample_anchor("accounts.json", 'c', 300));
        BuildStep2Report {
            ok: true,
            base_erofs_verity_digest: format!("fsverity-sha256:{}", "1".repeat(64)),
            base_abi_id: format!("sha256:{}", "2".repeat(64)),
            apps_erofs_verity_digest: format!("fsverity-sha256:{}", "3".repeat(64)),
            config_erofs_verity_digest: format!("fsverity-sha256:{}", "4".repeat(64)),
            m1_probe_elf_interp: "/lib64/ld-linux-x86-64.so.2".into(),
            m1_probe_needed: vec!["libc.so.6".into()],
            m1_probe_verneed_count: 1,
            finalize: BuilderFinalizeSummary {
                modules_dep_lines: 10,
                tier3_modules: vec!["erofs.ko.zst".into()],
                openzfs_version: "2.4.5".into(),
                zfs_features_count: 40,
                vendor_units_files: 1,
                vendor_units_symlinks: 1,
                vendor_units_edges: 1,
                vendor_generators_files: 16,
                vendor_system_conf_files: 0,
                vendor_system_preset_files: 0,
                ld_so_cache_bytes: 1000,
                ld_so_cache_entries: 10,
                ca_bundle_bytes: 1000,
                vendor_passwd_entries: 5,
                vendor_group_entries: 5,
                pam_files: 27,
                pam_tree_sha256: format!("sha256:{}", "e".repeat(64)),
            },
            external_objects,
        }
    }

    #[test]
    fn anchor_validation_rejects_inline_size_missing_block_or_collision() {
        let good = sample_report();
        validate_external_object_anchors(&good).expect("valid 3-product anchors");

        let mut too_small = good.clone();
        too_small
            .external_objects
            .get_mut("config")
            .unwrap()
            .file_size = INLINE_CONTENT_MAX_V0 as u64;
        assert!(validate_external_object_anchors(&too_small).is_err());

        let mut zero_block = good.clone();
        zero_block
            .external_objects
            .get_mut("apps")
            .unwrap()
            .first_block = 0;
        assert!(validate_external_object_anchors(&zero_block).is_err());

        let mut collided = good;
        let base_hex = collided.external_objects["base"].obj_verity_digest.clone();
        collided
            .external_objects
            .get_mut("config")
            .unwrap()
            .obj_verity_digest = base_hex;
        assert!(validate_external_object_anchors(&collided).is_err());
    }

    #[test]
    fn every_product_substitutes_from_a_distinct_product() {
        for slot in ProductSlot::ALL {
            assert_ne!(slot, slot.substitute_source());
        }
    }
}
