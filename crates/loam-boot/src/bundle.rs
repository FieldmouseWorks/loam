//! Offline candidate and rescue bundle verification and verified `composefs`
//! ingestion (`M3_SPEC.md` §5.2, §6.4).
//!
//! Canonical bundle layout (`<bundle>`):
//! - `seed.json` and/or `seeds/<seed_sha256>.json`
//! - `vmlinuz`, `initrd`, optional `microcode.img` (required for `stage`)
//! - `store/images/<erofs_verity_hex>` (regular file OR confined relative
//!   symlink `../objects/<2>/<62>`)
//! - `store/objects/<2>/<62>` (regular files)
//!
//! Every bundle image and backing object is verified via pure-Rust streaming
//! `FsVerityHasher::<Sha256HashValue>` BEFORE any destructive target write.

use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::{self, Read};
use std::os::fd::AsFd;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail, ensure};
use composefs::erofs::reader::collect_objects;
use composefs::fsverity::{FsVerityHashValue, FsVerityHasher, Sha256HashValue};
use composefs::repository::Repository;
use loam_core::boot_auth::validate_raw_sha256;
use loam_core::boot_trial::BUNDLE_STORE_REL_DIR;
use loam_core::seed::strip_digest_prefix;
use rustix::fs::{CWD, FileType, Mode, OFlags, fstat, openat, readlinkat};

/// Upper bound (256 MiB) for an individual EROFS metadata image in a bundle.
const MAX_EROFS_IMAGE_BYTES: u64 = 256 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct VerifiedBundleImage {
    pub digest_hex: String,
    pub digest: Sha256HashValue,
    pub image_bytes: Vec<u8>,
    pub referenced_objects: Vec<Sha256HashValue>,
}

/// Computes the pure-Rust `fs-verity` SHA-256 digest of a file incrementally
/// in constant memory (`64 KiB` chunks) and asserts exact equality with `expected`.
pub fn verify_file_fsverity_streaming(
    file: &mut File,
    expected: &Sha256HashValue,
    label: &str,
) -> Result<u64> {
    let mut hasher = FsVerityHasher::<Sha256HashValue>::new();
    let total = io::copy(file, &mut hasher)
        .with_context(|| format!("streaming fs-verity hash for {label}"))?;
    let actual = hasher.digest();
    ensure!(
        actual == *expected,
        "fs-verity digest mismatch for {label}: got {}, expected {}",
        actual.to_hex(),
        expected.to_hex()
    );
    Ok(total)
}

/// Opens a regular file strictly beneath `store_dir/objects/<2>/<62>` without
/// following symlinks (`O_NOFOLLOW`), returning the open `File`.
pub fn open_confined_bundle_object(store_dir: &Path, obj_hex: &str) -> Result<File> {
    validate_raw_sha256(obj_hex, "bundle object digest")?;
    let objects_dir = openat(
        CWD,
        store_dir.join("objects"),
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .with_context(|| format!("opening {}/objects", store_dir.display()))?;
    let prefix_fd = openat(
        objects_dir.as_fd(),
        &obj_hex[..2],
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .with_context(|| format!("opening {}/objects/{}", store_dir.display(), &obj_hex[..2]))?;
    let file_fd = openat(
        prefix_fd.as_fd(),
        &obj_hex[2..],
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .with_context(|| {
        format!(
            "opening bundle backing object {}/objects/{}/{}",
            store_dir.display(),
            &obj_hex[..2],
            &obj_hex[2..]
        )
    })?;
    let st = fstat(file_fd.as_fd())?;
    ensure!(
        FileType::from_raw_mode(st.st_mode) == FileType::RegularFile,
        "bundle backing object {obj_hex} is not a regular file"
    );
    Ok(File::from(file_fd))
}

/// Opens an EROFS image at `store_dir/images/<digest_hex>`, supporting either:
/// 1. A regular file directly at `images/<digest_hex>`, OR
/// 2. A confined relative symlink strictly targeting `../objects/<2>/<62>`
///    where `<2><62> == <digest_hex>` (matching a standard `composefs` repo).
pub fn open_confined_bundle_image(store_dir: &Path, digest_hex: &str) -> Result<File> {
    validate_raw_sha256(digest_hex, "bundle image digest")?;
    let images_dir = openat(
        CWD,
        store_dir.join("images"),
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .with_context(|| format!("opening {}/images", store_dir.display()))?;

    match openat(
        images_dir.as_fd(),
        digest_hex,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => {
            let st = fstat(fd.as_fd())?;
            ensure!(
                FileType::from_raw_mode(st.st_mode) == FileType::RegularFile,
                "bundle image {digest_hex} is not a regular file"
            );
            Ok(File::from(fd))
        }
        Err(rustix::io::Errno::LOOP) => {
            // Symlink at images/<digest_hex>: allow ONLY exact `../objects/<2>/<62>`.
            let target = readlinkat(images_dir.as_fd(), digest_hex, Vec::new())
                .with_context(|| format!("reading symlink images/{digest_hex}"))?;
            let expected_target = format!("../objects/{}/{}", &digest_hex[..2], &digest_hex[2..]);
            ensure!(
                target.to_string_lossy() == expected_target,
                "bundle image symlink images/{digest_hex} target {:?} != expected {:?}",
                target.to_string_lossy(),
                expected_target
            );
            open_confined_bundle_object(store_dir, digest_hex)
        }
        Err(e) => Err(anyhow::Error::new(e)).with_context(|| {
            format!(
                "opening bundle image {}/images/{digest_hex}",
                store_dir.display()
            )
        }),
    }
}

/// Returns `true` if `<bundle>/store/images/<hex>` exists (either regular file
/// or symlink).
pub fn bundle_has_image(bundle_dir: &Path, verity_digest: &str) -> Result<bool> {
    let hex = strip_digest_prefix(verity_digest, "fsverity-sha256:")?;
    let p = bundle_dir
        .join(BUNDLE_STORE_REL_DIR)
        .join("images")
        .join(hex);
    Ok(fs::symlink_metadata(&p).is_ok())
}

/// Verifies an EROFS image AND every referenced external backing object inside
/// `store_dir` using pure-Rust streaming `FsVerityHasher` (zero target writes).
pub fn verify_bundle_image_closure(
    store_dir: &Path,
    verity_digest: &str,
) -> Result<VerifiedBundleImage> {
    let hex = strip_digest_prefix(verity_digest, "fsverity-sha256:")?;
    let expected = Sha256HashValue::from_hex(hex)
        .map_err(|e| anyhow::anyhow!("invalid verity digest '{hex}': {e}"))?;

    let mut img_file = open_confined_bundle_image(store_dir, hex)?;
    let img_len = img_file.metadata()?.len();
    ensure!(
        img_len > 0 && img_len <= MAX_EROFS_IMAGE_BYTES,
        "bundle image {hex} size {img_len} out of bounds (1..={MAX_EROFS_IMAGE_BYTES})"
    );
    let mut image_bytes = Vec::with_capacity(img_len as usize);
    img_file.read_to_end(&mut image_bytes)?;

    let computed_img = FsVerityHasher::<Sha256HashValue>::hash(&image_bytes);
    ensure!(
        computed_img == expected,
        "bundle EROFS image {hex} fs-verity mismatch: got {}",
        computed_img.to_hex()
    );

    let objects_set = collect_objects::<Sha256HashValue>(&image_bytes)
        .with_context(|| format!("parsing EROFS external objects for image {hex}"))?;
    let mut referenced_objects: Vec<Sha256HashValue> = objects_set.into_iter().collect();
    referenced_objects.sort_by_key(FsVerityHashValue::to_hex);

    for obj_id in &referenced_objects {
        let obj_hex = obj_id.to_hex();
        let mut obj_file = open_confined_bundle_object(store_dir, &obj_hex)?;
        verify_file_fsverity_streaming(&mut obj_file, obj_id, &format!("bundle object {obj_hex}"))?;
    }

    Ok(VerifiedBundleImage {
        digest_hex: hex.to_string(),
        digest: expected,
        image_bytes,
        referenced_objects,
    })
}

/// Ingests an already pure-Rust-verified bundle image and its backing objects
/// into `target_repo` (enforcing `require_verity()` + kernel fs-verity readback
/// via `open_digest` + `objects_for_image` + `open_object`).
pub fn ingest_verified_bundle_image(
    store_dir: &Path,
    target_repo: &Repository<Sha256HashValue>,
    verified: &VerifiedBundleImage,
) -> Result<usize> {
    target_repo.require_verity()?;
    ingest_verified_bundle_image_inner(store_dir, target_repo, verified)
}

fn ingest_verified_bundle_image_inner(
    store_dir: &Path,
    target_repo: &Repository<Sha256HashValue>,
    verified: &VerifiedBundleImage,
) -> Result<usize> {
    let mut ingested_objects = 0usize;
    for obj_id in &verified.referenced_objects {
        // Skip objects already present and passing kernel fs-verity verification.
        if target_repo.open_object(obj_id).is_ok() {
            continue;
        }
        let obj_hex = obj_id.to_hex();
        let mut obj_file = open_confined_bundle_object(store_dir, &obj_hex)?;
        let obj_len = obj_file.metadata()?.len();
        let written = target_repo
            .ensure_object_from_reader(&mut obj_file, obj_len)
            .with_context(|| format!("ingesting backing object {obj_hex} into target store"))?;
        ensure!(
            written == *obj_id,
            "ingested backing object digest mismatch: {} != {obj_hex}",
            written.to_hex()
        );
        ingested_objects += 1;
    }

    let written_img = target_repo
        .write_image(None, &verified.image_bytes)
        .with_context(|| {
            format!(
                "writing EROFS image {} into target store",
                verified.digest_hex
            )
        })?;
    ensure!(
        written_img == verified.digest,
        "written EROFS image digest mismatch: {} != {}",
        written_img.to_hex(),
        verified.digest_hex
    );

    // Full kernel fs-verity readback verification on target repo.
    let (_img_fd, _) = target_repo
        .open_digest(&verified.digest)
        .with_context(|| format!("readback open_digest failed for {}", verified.digest_hex))?;
    let target_objs = target_repo
        .objects_for_image(&verified.digest_hex)
        .with_context(|| {
            format!(
                "readback objects_for_image failed for {}",
                verified.digest_hex
            )
        })?;
    let expected_objs: BTreeSet<String> = verified
        .referenced_objects
        .iter()
        .map(FsVerityHashValue::to_hex)
        .collect();
    let actual_objs: BTreeSet<String> = target_objs.iter().map(FsVerityHashValue::to_hex).collect();
    ensure!(
        actual_objs == expected_objs,
        "target readback objects mismatch for image {}",
        verified.digest_hex
    );
    for obj_id in &target_objs {
        let _ = target_repo
            .open_object(obj_id)
            .with_context(|| format!("readback open_object failed for {}", obj_id.to_hex()))?;
    }
    Ok(ingested_objects)
}

/// Verifies an image ALREADY present in `repo` passes `open_digest` +
/// `objects_for_image` + `open_object` for every referenced backing object.
pub fn verify_existing_repo_image_closure(
    repo: &Repository<Sha256HashValue>,
    verity_digest: &str,
) -> Result<usize> {
    repo.require_verity()?;
    verify_existing_repo_image_closure_inner(repo, verity_digest)
}

pub(crate) fn verify_existing_repo_image_closure_inner(
    repo: &Repository<Sha256HashValue>,
    verity_digest: &str,
) -> Result<usize> {
    let hex = strip_digest_prefix(verity_digest, "fsverity-sha256:")?;
    let digest = Sha256HashValue::from_hex(hex)
        .map_err(|e| anyhow::anyhow!("invalid verity digest '{hex}': {e}"))?;
    let (_img_fd, _) = repo
        .open_digest(&digest)
        .with_context(|| format!("verifying image {hex} via open_digest"))?;
    let objs = repo
        .objects_for_image(hex)
        .with_context(|| format!("collecting objects for image {hex}"))?;
    for obj_id in &objs {
        let _ = repo.open_object(obj_id).with_context(|| {
            format!(
                "verifying backing object {} for image {hex}",
                obj_id.to_hex()
            )
        })?;
    }
    Ok(objs.len())
}

/// Locates a Seed JSON file inside `<bundle>` by exact `seed_sha256`
/// (checking `<bundle>/seeds/<seed_sha256>.json` first, then `<bundle>/seed.json`).
pub fn read_bundle_seed_bytes(bundle_dir: &Path, expected_seed_sha256: &str) -> Result<Vec<u8>> {
    validate_raw_sha256(expected_seed_sha256, "bundle seed_sha256")?;
    let candidates = [
        bundle_dir
            .join("seeds")
            .join(format!("{expected_seed_sha256}.json")),
        bundle_dir.join("seed.json"),
    ];
    for p in candidates {
        if let Ok(bytes) = fs::read(&p)
            && loam_core::seed::sha256_hex(&bytes) == expected_seed_sha256
        {
            return Ok(bytes);
        }
    }
    bail!(
        "bundle '{}' missing signed seed {expected_seed_sha256}.json",
        bundle_dir.display()
    )
}

/// Returns the path to `<bundle>/store`, ensuring it is a directory.
pub fn bundle_store_dir(bundle_dir: &Path) -> Result<PathBuf> {
    let store = bundle_dir.join(BUNDLE_STORE_REL_DIR);
    ensure!(
        store.is_dir(),
        "bundle '{}' missing '{}' directory",
        bundle_dir.display(),
        BUNDLE_STORE_REL_DIR
    );
    Ok(store)
}

#[cfg(test)]
mod tests {
    use super::*;
    use composefs::erofs::writer::{ValidatedFileSystem, mkfs_erofs};
    use composefs::fsverity::{Algorithm, compute_verity};
    use composefs::repository::RepositoryConfig;
    use composefs::tree::{FileSystem, Inode, LeafContent, RegularFile, Stat};
    use std::collections::BTreeMap;
    use std::ffi::OsStr;
    use std::os::unix::fs::symlink;

    fn test_dir(tag: &str) -> PathBuf {
        let base = if Path::new("/data/scratch/loam-m1").is_dir() {
            PathBuf::from("/data/scratch/loam-m1/tmp")
        } else {
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target/loam-boot-test-tmp")
        };
        fs::create_dir_all(&base).unwrap();
        let dir = base.join(format!("bundle-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn make_erofs_with_external_object(payload: &[u8]) -> (Vec<u8>, String, Vec<u8>, String) {
        let dir_stat = Stat {
            st_mode: 0o755,
            st_uid: 0,
            st_gid: 0,
            st_mtim_sec: 0,
            st_mtim_nsec: 0,
            xattrs: BTreeMap::new(),
        };
        let mut tfs = FileSystem::<Sha256HashValue>::new(dir_stat);
        let obj_digest = compute_verity::<Sha256HashValue>(payload);
        let obj_hex = obj_digest.to_hex();
        let leaf = tfs.push_leaf(
            Stat {
                st_mode: 0o644,
                st_uid: 0,
                st_gid: 0,
                st_mtim_sec: 0,
                st_mtim_nsec: 0,
                xattrs: BTreeMap::new(),
            },
            LeafContent::Regular(RegularFile::External(obj_digest, payload.len() as u64)),
        );
        tfs.root.insert(OsStr::new("big.bin"), Inode::leaf(leaf));
        let validated = ValidatedFileSystem::new(tfs).unwrap();
        let erofs = mkfs_erofs(&validated).into_vec();
        let erofs_hex = compute_verity::<Sha256HashValue>(&erofs).to_hex();
        (erofs, erofs_hex, payload.to_vec(), obj_hex)
    }

    #[test]
    fn bundle_closure_verification_and_tamper_negatives() {
        let root = test_dir("verify");
        let store = root.join("store");
        let payload = vec![0x5Au8; 8192];
        let (erofs, erofs_hex, obj_bytes, obj_hex) = make_erofs_with_external_object(&payload);

        fs::create_dir_all(store.join("images")).unwrap();
        fs::create_dir_all(store.join("objects").join(&obj_hex[..2])).unwrap();
        fs::write(store.join("images").join(&erofs_hex), &erofs).unwrap();
        fs::write(
            store
                .join("objects")
                .join(&obj_hex[..2])
                .join(&obj_hex[2..]),
            &obj_bytes,
        )
        .unwrap();

        let digest_prefixed = format!("fsverity-sha256:{erofs_hex}");
        let verified = verify_bundle_image_closure(&store, &digest_prefixed).unwrap();
        assert_eq!(verified.referenced_objects.len(), 1);

        // Ingest into an insecure temp composefs repo (host scratch is ZFS).
        let repo_dir = root.join("repo");
        fs::create_dir_all(&repo_dir).unwrap();
        let (repo, _) = Repository::<Sha256HashValue>::init_path(
            CWD,
            &repo_dir,
            RepositoryConfig::new(Algorithm::for_hash::<Sha256HashValue>()).set_insecure(),
        )
        .unwrap();
        let count = ingest_verified_bundle_image_inner(&store, &repo, &verified).unwrap();
        assert_eq!(count, 1);
        assert_eq!(
            verify_existing_repo_image_closure_inner(&repo, &digest_prefixed).unwrap(),
            1
        );

        // Tamper backing object -> pure-Rust fs-verity verification MUST reject!
        let mut bad_obj = obj_bytes.clone();
        bad_obj[100] ^= 0xFF;
        fs::write(
            store
                .join("objects")
                .join(&obj_hex[..2])
                .join(&obj_hex[2..]),
            &bad_obj,
        )
        .unwrap();
        let err = verify_bundle_image_closure(&store, &digest_prefixed).unwrap_err();
        assert!(format!("{err:#}").contains("fs-verity digest mismatch"));

        // Restore object and replace image with escaping symlink -> MUST reject!
        fs::write(
            store
                .join("objects")
                .join(&obj_hex[..2])
                .join(&obj_hex[2..]),
            &obj_bytes,
        )
        .unwrap();
        fs::remove_file(store.join("images").join(&erofs_hex)).unwrap();
        symlink("/etc/passwd", store.join("images").join(&erofs_hex)).unwrap();
        let err2 = verify_bundle_image_closure(&store, &digest_prefixed).unwrap_err();
        assert!(format!("{err2:#}").contains("target"));

        // Confined composefs-style relative symlink `../objects/<2>/<62>` MUST pass!
        fs::remove_file(store.join("images").join(&erofs_hex)).unwrap();
        fs::create_dir_all(store.join("objects").join(&erofs_hex[..2])).unwrap();
        fs::write(
            store
                .join("objects")
                .join(&erofs_hex[..2])
                .join(&erofs_hex[2..]),
            &erofs,
        )
        .unwrap();
        symlink(
            format!("../objects/{}/{}", &erofs_hex[..2], &erofs_hex[2..]),
            store.join("images").join(&erofs_hex),
        )
        .unwrap();
        verify_bundle_image_closure(&store, &digest_prefixed).unwrap();

        let _ = fs::remove_dir_all(&root);
    }
}
