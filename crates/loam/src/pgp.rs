use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail, ensure};
use sequoia_openpgp::cert::amalgamation::ValidAmalgamation;
use sequoia_openpgp::cert::{Cert, CertParser, ValidCert};
use sequoia_openpgp::parse::Parse;
use sequoia_openpgp::parse::stream::{
    DetachedVerifierBuilder, GoodChecksum, MessageLayer, MessageStructure, VerificationError,
    VerificationHelper,
};
use sequoia_openpgp::policy::{HashAlgoSecurity, Policy, StandardPolicy};
use sequoia_openpgp::types::{HashAlgorithm, RevocationStatus};
use sequoia_openpgp::{Fingerprint, KeyHandle};
use tar::Archive;

use crate::scratch::open_readonly_scratch_file;

const MIN_MASTER_CERTIFICATIONS: usize = 3;
const KEYRING_GPG_PATH: &str = "usr/share/pacman/keyrings/archlinux.gpg";
const KEYRING_REVOKED_PATH: &str = "usr/share/pacman/keyrings/archlinux-revoked";

#[derive(Debug, Clone)]
pub struct ArchKeyring {
    eval_time: SystemTime,
    trusted_signers: BTreeMap<Fingerprint, Cert>,
}

impl ArchKeyring {
    pub fn from_keyring_pkg(
        pkg_path: &Path,
        pinned_master_fprs: &[String],
        snapshot_date: &str,
    ) -> Result<Self> {
        Self::from_keyring_pkg_with_historical(pkg_path, &[], pinned_master_fprs, snapshot_date)
    }

    pub fn from_keyring_pkg_with_historical(
        pkg_path: &Path,
        historical_pkg_paths: &[&Path],
        pinned_master_fprs: &[String],
        snapshot_date: &str,
    ) -> Result<Self> {
        let eval_time = parse_snapshot_end_of_day(snapshot_date)?;
        let (gpg_bytes, revoked_bytes) = extract_keyring_files(pkg_path)?;
        let mut historical_gpgs = Vec::with_capacity(historical_pkg_paths.len());
        for hist_path in historical_pkg_paths {
            let (hist_gpg, _) = extract_keyring_files(hist_path)?;
            historical_gpgs.push(hist_gpg);
        }
        let hist_slices: Vec<&[u8]> = historical_gpgs.iter().map(Vec::as_slice).collect();
        Self::from_keyring_bytes_with_historical(
            &gpg_bytes,
            &hist_slices,
            &revoked_bytes,
            pinned_master_fprs,
            eval_time,
        )
    }

    pub fn from_keyring_bytes(
        gpg_bytes: &[u8],
        revoked_bytes: &[u8],
        pinned_master_fprs: &[String],
        eval_time: SystemTime,
    ) -> Result<Self> {
        Self::from_keyring_bytes_with_historical(
            gpg_bytes,
            &[],
            revoked_bytes,
            pinned_master_fprs,
            eval_time,
        )
    }

    pub fn from_keyring_bytes_with_historical(
        gpg_bytes: &[u8],
        historical_gpgs: &[&[u8]],
        revoked_bytes: &[u8],
        pinned_master_fprs: &[String],
        eval_time: SystemTime,
    ) -> Result<Self> {
        ensure!(
            pinned_master_fprs.len() >= MIN_MASTER_CERTIFICATIONS,
            "need at least {MIN_MASTER_CERTIFICATIONS} pinned master keys, got {}",
            pinned_master_fprs.len()
        );

        let policy = StandardPolicy::at(eval_time);
        let revoked_fprs = parse_revoked_list(revoked_bytes)?;

        // 1. Parse ONLY the current snapshot keyring to establish master keys
        //    and current signer eligibility (never letting historical keyrings
        //    grant certifications, introduce new keys, or undo revocations).
        let mut all_certs: BTreeMap<Fingerprint, Cert> = BTreeMap::new();
        for cert_res in CertParser::from_bytes(gpg_bytes).context("parsing archlinux.gpg")? {
            let cert = cert_res.context("parsing certificate in archlinux.gpg")?;
            let fpr = cert.fingerprint();
            if let Some(existing) = all_certs.remove(&fpr) {
                let merged = existing
                    .merge_public(cert)
                    .with_context(|| format!("merging duplicate cert {fpr}"))?;
                all_certs.insert(fpr, merged);
            } else {
                all_certs.insert(fpr, cert);
            }
        }

        let mut master_certs: BTreeMap<Fingerprint, Cert> = BTreeMap::new();
        for fpr_hex in pinned_master_fprs {
            let fpr: Fingerprint = fpr_hex
                .parse()
                .with_context(|| format!("invalid pinned master key fingerprint '{fpr_hex}'"))?;
            ensure!(
                !master_certs.contains_key(&fpr),
                "duplicate pinned master key fingerprint {fpr}"
            );
            ensure!(
                !revoked_fprs.contains(&fpr),
                "pinned master key {fpr} is listed in archlinux-revoked"
            );
            let cert = all_certs
                .get(&fpr)
                .with_context(|| format!("pinned master key {fpr} missing from archlinux.gpg"))?;
            let valid = cert
                .with_policy(&policy, eval_time)
                .with_context(|| format!("pinned master key {fpr} invalid at snapshot time"))?;
            ensure!(
                matches!(
                    valid.revocation_status(),
                    RevocationStatus::NotAsFarAsWeKnow
                ),
                "pinned master key {fpr} is revoked"
            );
            master_certs.insert(fpr, cert.clone());
        }
        ensure!(
            master_certs.len() >= MIN_MASTER_CERTIFICATIONS,
            "need at least {MIN_MASTER_CERTIFICATIONS} distinct pinned master keys, got {}",
            master_certs.len()
        );

        let mut trusted_signers = BTreeMap::new();
        for (fpr, cert) in &all_certs {
            if revoked_fprs.contains(fpr) {
                continue;
            }
            let Ok(valid) = cert.with_policy(&policy, eval_time) else {
                continue;
            };
            if !matches!(
                valid.revocation_status(),
                RevocationStatus::NotAsFarAsWeKnow
            ) {
                continue;
            }
            if is_master_certified(&valid, &master_certs, &policy, eval_time) {
                trusted_signers.insert(fpr.clone(), cert.clone());
            }
        }

        ensure!(
            !trusted_signers.is_empty(),
            "zero master-certified packager keys found in keyring"
        );

        // 2. For already-eligible current signers ONLY, restore authentic
        //    historical self-binding signatures for keys/UIDs ALREADY present
        //    on the current cert (never importing third-party certifications,
        //    new subkeys, or new User IDs).
        if !historical_gpgs.is_empty() {
            merge_historical_self_bindings(
                &mut trusted_signers,
                historical_gpgs,
                &policy,
                eval_time,
            )?;
        }

        Ok(Self {
            eval_time,
            trusted_signers,
        })
    }

    pub fn verify_detached_file(&self, data_path: &Path, sig_path: &Path) -> Result<Fingerprint> {
        let mut sig_bytes = Vec::new();
        open_readonly_scratch_file(sig_path)?
            .read_to_end(&mut sig_bytes)
            .with_context(|| format!("reading detached signature {}", sig_path.display()))?;
        let mut data_file = open_readonly_scratch_file(data_path)?;
        self.verify_detached_reader(&mut data_file, &sig_bytes)
            .with_context(|| {
                format!(
                    "PGP verification failed for {} against {}",
                    data_path.display(),
                    sig_path.display()
                )
            })
    }

    pub fn verify_detached_reader<R: Read + Send + Sync>(
        &self,
        data: R,
        sig_bytes: &[u8],
    ) -> Result<Fingerprint> {
        let policy = StandardPolicy::at(self.eval_time);
        let helper = KeyringHelper {
            trusted_signers: &self.trusted_signers,
            required_signing_key: None,
            require_strong_data_hash: false,
            verified_signer: None,
            verified_signing_key: None,
        };
        let mut verifier = DetachedVerifierBuilder::from_bytes(sig_bytes)
            .context("parsing detached OpenPGP signature")?
            .with_policy(&policy, self.eval_time, helper)
            .context("initializing detached OpenPGP verifier")?;
        verifier
            .verify_reader(data)
            .context("verifying detached OpenPGP signature over package payload")?;
        verifier
            .into_helper()
            .verified_signer
            .context("no valid trusted signature found")
    }
}

/// Verifies a detached OpenPGP signature file against an independently pinned
/// ASCII-armored certificate, ensuring the certificate (or its active signing
/// subkey) matches `expected_key_fpr` and is valid and unrevoked at `eval_time`.
pub fn verify_detached_against_cert_armored(
    cert_armored: &[u8],
    expected_key_fpr: &str,
    data_path: &Path,
    sig_path: &Path,
    eval_time: SystemTime,
) -> Result<Fingerprint> {
    let mut sig_bytes = Vec::new();
    open_readonly_scratch_file(sig_path)?
        .read_to_end(&mut sig_bytes)
        .with_context(|| format!("reading detached signature {}", sig_path.display()))?;
    let mut data_file = open_readonly_scratch_file(data_path)?;
    verify_detached_reader_against_cert(
        cert_armored,
        expected_key_fpr,
        &mut data_file,
        &sig_bytes,
        eval_time,
    )
    .with_context(|| {
        format!(
            "OpenPGP verification failed for {} against {}",
            data_path.display(),
            sig_path.display()
        )
    })
}

pub fn verify_detached_reader_against_cert<R: Read + Send + Sync>(
    cert_bytes: &[u8],
    expected_key_fpr: &str,
    data: R,
    sig_bytes: &[u8],
    eval_time: SystemTime,
) -> Result<Fingerprint> {
    let expected_fpr: Fingerprint = expected_key_fpr
        .parse()
        .with_context(|| format!("invalid expected key fingerprint '{expected_key_fpr}'"))?;
    let cert = Cert::from_bytes(cert_bytes).context("parsing pinned OpenPGP certificate")?;
    let policy = StandardPolicy::at(eval_time);
    let valid = cert
        .with_policy(&policy, eval_time)
        .context("pinned OpenPGP certificate is invalid at eval_time")?;
    ensure!(
        matches!(
            valid.revocation_status(),
            RevocationStatus::NotAsFarAsWeKnow
        ),
        "pinned OpenPGP certificate {} is revoked",
        cert.fingerprint()
    );
    let required_signing_key = if cert.fingerprint() == expected_fpr {
        None
    } else {
        ensure!(
            valid
                .keys()
                .alive()
                .revoked(false)
                .for_signing()
                .any(|k| k.key().fingerprint() == expected_fpr),
            "pinned OpenPGP certificate {} has no valid signing key matching expected fingerprint {expected_fpr}",
            cert.fingerprint()
        );
        Some(expected_fpr.clone())
    };

    let mut trusted_signers = BTreeMap::new();
    trusted_signers.insert(cert.fingerprint(), cert);
    let helper = KeyringHelper {
        trusted_signers: &trusted_signers,
        required_signing_key,
        require_strong_data_hash: false,
        verified_signer: None,
        verified_signing_key: None,
    };
    let mut verifier = DetachedVerifierBuilder::from_bytes(sig_bytes)
        .context("parsing detached OpenPGP signature")?
        .with_policy(&policy, eval_time, helper)
        .context("initializing detached OpenPGP verifier")?;
    verifier
        .verify_reader(data)
        .context("verifying detached signature against pinned cert")?;
    let helper = verifier.into_helper();
    helper
        .verified_signing_key
        .or(helper.verified_signer)
        .context("no valid signature matched pinned cert")
}

/// Verifies a detached OpenPGP data signature made directly by an explicitly
/// fingerprint-pinned primary key (such as OpenZFS's 2017 release signing key)
/// whose legacy UID self-certification used SHA-1, while strictly enforcing:
/// - exact primary-key fingerprint pin (subkeys are NOT accepted),
/// - unrevoked and alive primary key at `eval_time`,
/// - strict collision resistance on the detached data signature (rejecting
///   SHA-1/MD5 data signatures and requiring SHA-256/384/512).
pub fn verify_detached_against_pinned_primary_cert(
    cert_armored: &[u8],
    expected_primary_fpr: &str,
    data_path: &Path,
    sig_path: &Path,
    eval_time: SystemTime,
) -> Result<Fingerprint> {
    let mut sig_bytes = Vec::new();
    open_readonly_scratch_file(sig_path)?
        .read_to_end(&mut sig_bytes)
        .with_context(|| format!("reading detached signature {}", sig_path.display()))?;
    let mut data_file = open_readonly_scratch_file(data_path)?;
    verify_detached_reader_against_pinned_primary_cert(
        cert_armored,
        expected_primary_fpr,
        &mut data_file,
        &sig_bytes,
        eval_time,
    )
    .with_context(|| {
        format!(
            "OpenPGP verification failed for {} against {}",
            data_path.display(),
            sig_path.display()
        )
    })
}

pub fn verify_detached_reader_against_pinned_primary_cert<R: Read + Send + Sync>(
    cert_bytes: &[u8],
    expected_primary_fpr: &str,
    data: R,
    sig_bytes: &[u8],
    eval_time: SystemTime,
) -> Result<Fingerprint> {
    let expected_fpr: Fingerprint = expected_primary_fpr.parse().with_context(|| {
        format!("invalid expected primary fingerprint '{expected_primary_fpr}'")
    })?;
    let cert = Cert::from_bytes(cert_bytes).context("parsing pinned OpenPGP primary cert")?;
    ensure!(
        cert.fingerprint() == expected_fpr,
        "pinned OpenPGP primary cert fingerprint {} != expected {expected_fpr}",
        cert.fingerprint()
    );

    // Accept legacy pre-cutoff SHA-1 ONLY for SecondPreImageResistance (the
    // pinned primary key's own self-certification). CollisionResistance stays
    // strictly enforced AND KeyringHelper independently requires SHA-256/384/512
    // on the detached data signature itself.
    let mut policy = StandardPolicy::at(eval_time);
    policy.accept_hash_property(
        HashAlgorithm::SHA1,
        HashAlgoSecurity::SecondPreImageResistance,
    );
    let valid = cert
        .with_policy(&policy, eval_time)
        .context("pinned OpenPGP primary cert is invalid at eval_time")?;
    ensure!(
        matches!(
            valid.revocation_status(),
            RevocationStatus::NotAsFarAsWeKnow
        ),
        "pinned OpenPGP primary cert {} is revoked",
        cert.fingerprint()
    );
    valid
        .alive()
        .context("pinned OpenPGP primary cert is expired or not yet live at eval_time")?;
    ensure!(
        valid.primary_key().for_signing(),
        "pinned OpenPGP primary cert {} lacks signing capability",
        cert.fingerprint()
    );

    let mut trusted_signers = BTreeMap::new();
    trusted_signers.insert(cert.fingerprint(), cert);
    let helper = KeyringHelper {
        trusted_signers: &trusted_signers,
        required_signing_key: Some(expected_fpr),
        require_strong_data_hash: true,
        verified_signer: None,
        verified_signing_key: None,
    };
    let mut verifier = DetachedVerifierBuilder::from_bytes(sig_bytes)
        .context("parsing detached OpenPGP signature")?
        .with_policy(&policy, eval_time, helper)
        .context("initializing detached OpenPGP verifier")?;
    verifier
        .verify_reader(data)
        .context("verifying detached signature against pinned primary cert")?;
    verifier
        .into_helper()
        .verified_signing_key
        .context("no valid primary-key signature matched pinned cert")
}

fn merge_historical_self_bindings(
    trusted_signers: &mut BTreeMap<Fingerprint, Cert>,
    historical_gpgs: &[&[u8]],
    policy: &StandardPolicy<'_>,
    eval_time: SystemTime,
) -> Result<()> {
    use sequoia_openpgp::Packet;

    let mut historical_by_fpr: BTreeMap<Fingerprint, Vec<Cert>> = BTreeMap::new();
    for hist_gpg in historical_gpgs {
        for cert_res in
            CertParser::from_bytes(hist_gpg).context("parsing historical archlinux.gpg")?
        {
            let cert = cert_res.context("parsing cert in historical archlinux.gpg")?;
            let fpr = cert.fingerprint();
            if trusted_signers.contains_key(&fpr) {
                historical_by_fpr.entry(fpr).or_default().push(cert);
            }
        }
    }

    for (fpr, hist_certs) in historical_by_fpr {
        let Some(current) = trusted_signers.remove(&fpr) else {
            continue;
        };
        let existing_subkeys: BTreeSet<Fingerprint> = current
            .keys()
            .subkeys()
            .map(|k| k.key().fingerprint())
            .collect();
        let existing_uids: BTreeSet<Vec<u8>> = current
            .userids()
            .map(|u| u.userid().value().to_vec())
            .collect();

        let mut merged = current;
        for hist in hist_certs {
            let mut filtered_packets: Vec<Packet> =
                vec![Packet::from(hist.primary_key().key().clone())];
            for sig in hist.primary_key().self_signatures() {
                filtered_packets.push(Packet::from(sig.clone()));
            }
            for sig in hist.primary_key().self_revocations() {
                filtered_packets.push(Packet::from(sig.clone()));
            }
            for ua in hist.userids() {
                if !existing_uids.contains(ua.userid().value()) {
                    continue;
                }
                filtered_packets.push(Packet::from(ua.userid().clone()));
                for sig in ua.self_signatures() {
                    filtered_packets.push(Packet::from(sig.clone()));
                }
                for sig in ua.self_revocations() {
                    filtered_packets.push(Packet::from(sig.clone()));
                }
            }
            for ka in hist.keys().subkeys() {
                if !existing_subkeys.contains(&ka.key().fingerprint()) {
                    continue;
                }
                filtered_packets.push(Packet::from(ka.key().clone()));
                for sig in ka.self_signatures() {
                    filtered_packets.push(Packet::from(sig.clone()));
                }
                for sig in ka.self_revocations() {
                    filtered_packets.push(Packet::from(sig.clone()));
                }
            }
            let stripped = Cert::from_packets(filtered_packets.into_iter())
                .with_context(|| format!("building stripped historical binding cert {fpr}"))?;
            merged = merged
                .merge_public(stripped)
                .with_context(|| format!("merging historical self-bindings for {fpr}"))?;
        }

        if let Ok(valid) = merged.with_policy(policy, eval_time)
            && matches!(
                valid.revocation_status(),
                RevocationStatus::NotAsFarAsWeKnow
            )
        {
            trusted_signers.insert(fpr, merged);
        }
    }
    Ok(())
}

fn is_master_certified(
    valid_cert: &ValidCert<'_>,
    masters: &BTreeMap<Fingerprint, Cert>,
    policy: &StandardPolicy<'_>,
    eval_time: SystemTime,
) -> bool {
    for ua in valid_cert.userids() {
        // Reject User IDs revoked by the certificate holder (or designated
        // revoker). Third-party certification revocations yield `CouldBe` and
        // are evaluated per-issuer in `master_has_active_certification`.
        if matches!(ua.revocation_status(), RevocationStatus::Revoked(_)) {
            continue;
        }
        let active_masters = masters
            .values()
            .filter(|master_cert| {
                master_has_active_certification(valid_cert, &ua, master_cert, policy, eval_time)
            })
            .count();
        if active_masters >= MIN_MASTER_CERTIFICATIONS {
            return true;
        }
    }
    false
}

fn master_has_active_certification(
    valid_cert: &ValidCert<'_>,
    ua: &sequoia_openpgp::cert::amalgamation::ValidComponentAmalgamation<
        '_,
        sequoia_openpgp::packet::UserID,
    >,
    master_cert: &Cert,
    policy: &StandardPolicy<'_>,
    eval_time: SystemTime,
) -> bool {
    let mut latest_cert: Option<SystemTime> = None;
    for sig in ua.certifications() {
        let Some(sig_time) = sig.signature_creation_time() else {
            continue;
        };
        if sig_time > eval_time
            || policy
                .signature(sig, HashAlgoSecurity::CollisionResistance)
                .is_err()
            || sig.signature_alive(eval_time, Duration::ZERO).is_err()
        {
            continue;
        }
        if verify_master_userid_sig(master_cert, policy, sig_time, |key| {
            sig.verify_userid_binding(key, valid_cert.primary_key().key(), ua.userid())
                .is_ok()
        }) && latest_cert.is_none_or(|prev| sig_time > prev)
        {
            latest_cert = Some(sig_time);
        }
    }

    let Some(cert_time) = latest_cert else {
        return false;
    };

    for rev in ua.bundle().other_revocations() {
        let Some(rev_time) = rev.signature_creation_time() else {
            continue;
        };
        if rev_time > eval_time
            || rev_time < cert_time
            || policy
                .signature(rev, HashAlgoSecurity::CollisionResistance)
                .is_err()
        {
            continue;
        }
        if verify_master_userid_sig(master_cert, policy, rev_time, |key| {
            rev.verify_userid_revocation(key, valid_cert.primary_key().key(), ua.userid())
                .is_ok()
        }) {
            return false;
        }
    }

    true
}

fn verify_master_userid_sig(
    master_cert: &Cert,
    policy: &StandardPolicy<'_>,
    at_time: SystemTime,
    check: impl Fn(
        &sequoia_openpgp::packet::Key<
            sequoia_openpgp::packet::key::PublicParts,
            sequoia_openpgp::packet::key::UnspecifiedRole,
        >,
    ) -> bool,
) -> bool {
    let Ok(valid_master) = master_cert.with_policy(policy, at_time) else {
        return false;
    };
    if !matches!(
        valid_master.revocation_status(),
        RevocationStatus::NotAsFarAsWeKnow
    ) {
        return false;
    }
    valid_master
        .keys()
        .alive()
        .revoked(false)
        .for_certification()
        .any(|k| check(k.key()))
}

struct KeyringHelper<'a> {
    trusted_signers: &'a BTreeMap<Fingerprint, Cert>,
    required_signing_key: Option<Fingerprint>,
    require_strong_data_hash: bool,
    verified_signer: Option<Fingerprint>,
    verified_signing_key: Option<Fingerprint>,
}

impl VerificationHelper for KeyringHelper<'_> {
    fn get_certs(&mut self, ids: &[KeyHandle]) -> sequoia_openpgp::Result<Vec<Cert>> {
        let mut matched = Vec::new();
        for cert in self.trusted_signers.values() {
            let hit = ids
                .iter()
                .any(|id| cert.keys().any(|k| k.key().key_handle().aliases(id)));
            if hit {
                matched.push(cert.clone());
            }
        }
        Ok(matched)
    }

    fn check(&mut self, structure: MessageStructure) -> sequoia_openpgp::Result<()> {
        let mut last_err: Option<String> = None;
        for layer in structure.into_iter() {
            if let MessageLayer::SignatureGroup { results } = layer {
                for result in results {
                    match result {
                        Ok(GoodChecksum { sig, ka, .. }) => {
                            let cert_fpr = ka.cert().fingerprint();
                            let key_fpr = ka.key().fingerprint();
                            if !self.trusted_signers.contains_key(&cert_fpr) {
                                continue;
                            }
                            if let Some(req) = &self.required_signing_key
                                && &key_fpr != req
                            {
                                last_err = Some(format!(
                                    "signature made by key {key_fpr}, expected pinned signing key {req}"
                                ));
                                continue;
                            }
                            if self.require_strong_data_hash
                                && !matches!(
                                    sig.hash_algo(),
                                    HashAlgorithm::SHA256
                                        | HashAlgorithm::SHA384
                                        | HashAlgorithm::SHA512
                                )
                            {
                                last_err = Some(format!(
                                    "data signature used weak hash algorithm {}",
                                    sig.hash_algo()
                                ));
                                continue;
                            }
                            self.verified_signer = Some(cert_fpr);
                            self.verified_signing_key = Some(key_fpr);
                            return Ok(());
                        }
                        Err(err) => {
                            last_err = Some(format_verification_error(&err));
                        }
                    }
                }
            }
        }
        match last_err {
            Some(msg) => Err(anyhow::anyhow!("signature rejected: {msg}")),
            None => Err(anyhow::anyhow!("no signature packets verified")),
        }
    }
}

fn format_verification_error(err: &VerificationError<'_>) -> String {
    format!("{err}")
}

fn extract_keyring_files(pkg_path: &Path) -> Result<(Vec<u8>, Vec<u8>)> {
    let file = open_readonly_scratch_file(pkg_path)?;
    let decoder = zstd::stream::read::Decoder::new(file)
        .with_context(|| format!("zstd decode {}", pkg_path.display()))?;
    let mut archive = Archive::new(decoder);

    let mut gpg_bytes = None;
    let mut revoked_bytes = None;
    for entry in archive.entries().context("reading keyring archive")? {
        let mut entry = entry.context("reading keyring tar entry")?;
        let raw_path = entry
            .path()
            .context("reading keyring entry path")?
            .to_string_lossy()
            .into_owned();
        let norm = raw_path.trim_start_matches("./").trim_start_matches('/');
        if norm == KEYRING_GPG_PATH {
            let mut buf = Vec::new();
            entry.read_to_end(&mut buf)?;
            gpg_bytes = Some(buf);
        } else if norm == KEYRING_REVOKED_PATH {
            let mut buf = Vec::new();
            entry.read_to_end(&mut buf)?;
            revoked_bytes = Some(buf);
        }
    }
    let gpg = gpg_bytes.with_context(|| format!("{KEYRING_GPG_PATH} missing from keyring pkg"))?;
    let rev = revoked_bytes
        .with_context(|| format!("{KEYRING_REVOKED_PATH} missing from keyring pkg"))?;
    Ok((gpg, rev))
}

fn parse_revoked_list(bytes: &[u8]) -> Result<BTreeSet<Fingerprint>> {
    let text = std::str::from_utf8(bytes).context("archlinux-revoked is not valid UTF-8")?;
    let mut out = BTreeSet::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let fpr: Fingerprint = trimmed
            .parse()
            .with_context(|| format!("invalid revoked fingerprint '{trimmed}'"))?;
        out.insert(fpr);
    }
    Ok(out)
}

pub fn parse_snapshot_end_of_day(date: &str) -> Result<SystemTime> {
    let mut parts = date.split('-');
    let year: i64 = parts
        .next()
        .context("missing year in snapshot_date")?
        .parse()
        .context("invalid year in snapshot_date")?;
    let month: u32 = parts
        .next()
        .context("missing month in snapshot_date")?
        .parse()
        .context("invalid month in snapshot_date")?;
    let day: u32 = parts
        .next()
        .context("missing day in snapshot_date")?
        .parse()
        .context("invalid day in snapshot_date")?;
    ensure!(parts.next().is_none(), "invalid snapshot_date '{date}'");
    ensure!(
        (1970..=2100).contains(&year) && (1..=12).contains(&month),
        "out-of-range snapshot_date '{date}'"
    );
    let max_day = days_in_month(year, month);
    ensure!(
        (1..=max_day).contains(&day),
        "impossible calendar date '{date}' (month {month} of {year} has {max_day} days)"
    );
    let days = days_from_civil(year, month, day);
    if days < 0 {
        bail!("snapshot_date '{date}' predates unix epoch");
    }
    let secs = (days as u64) * 86_400 + 86_399;
    Ok(UNIX_EPOCH + Duration::from_secs(secs))
}

fn days_in_month(year: i64, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if (year % 4 == 0 && year % 100 != 0) || year % 400 == 0 {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

/// Howard Hinnant's civil-from-days inverse (exact Gregorian calendar days since 1970-01-01).
fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = year - i64::from(month <= 2);
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m = u64::from(month);
    let d = u64::from(day);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + (doe as i64) - 719_468
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    use sequoia_openpgp::cert::CertBuilder;
    use sequoia_openpgp::packet::signature::SignatureBuilder;
    use sequoia_openpgp::serialize::Serialize;
    use sequoia_openpgp::serialize::stream::{Message, Signer};
    use sequoia_openpgp::types::SignatureType;

    fn make_cert(uid: &str, t: SystemTime) -> Cert {
        CertBuilder::new()
            .set_creation_time(t)
            .add_userid(uid)
            .add_signing_subkey()
            .generate()
            .expect("generate test cert")
            .0
    }

    fn certify_by_masters(packager: Cert, masters: &[Cert], t: SystemTime) -> Cert {
        let policy = StandardPolicy::at(t);
        let ua = packager.userids().next().expect("uid");
        let mut packets = Vec::new();
        for master in masters {
            let mut signer = master
                .keys()
                .with_policy(&policy, t)
                .secret()
                .for_certification()
                .next()
                .expect("master key")
                .key()
                .clone()
                .into_keypair()
                .expect("keypair");
            let sig = SignatureBuilder::new(SignatureType::GenericCertification)
                .set_signature_creation_time(t)
                .expect("sig time")
                .sign_userid_binding(&mut signer, packager.primary_key().key(), ua.userid())
                .expect("certify uid");
            packets.push(sequoia_openpgp::Packet::from(sig));
        }
        packager.insert_packets(packets).expect("insert certs").0
    }

    fn revoke_userid_certification(packager: Cert, issuer: &Cert, t: SystemTime) -> Cert {
        let policy = StandardPolicy::at(t);
        let ua = packager.userids().next().expect("uid");
        let mut signer = issuer
            .keys()
            .with_policy(&policy, t)
            .secret()
            .for_certification()
            .next()
            .expect("issuer key")
            .key()
            .clone()
            .into_keypair()
            .expect("keypair");
        let rev = SignatureBuilder::new(SignatureType::CertificationRevocation)
            .set_signature_creation_time(t)
            .expect("rev time")
            .sign_userid_binding(&mut signer, packager.primary_key().key(), ua.userid())
            .expect("revoke uid cert");
        packager.insert_packets(rev).expect("insert rev").0
    }

    fn detached_sign(cert: &Cert, payload: &[u8], t: SystemTime) -> Vec<u8> {
        let policy = StandardPolicy::at(t);
        let keypair = cert
            .keys()
            .with_policy(&policy, t)
            .secret()
            .for_signing()
            .next()
            .expect("signing key")
            .key()
            .clone()
            .into_keypair()
            .expect("keypair");
        let mut sig_out = Vec::new();
        let message = Message::new(&mut sig_out);
        let mut signer = Signer::new(message, keypair)
            .expect("signer")
            .creation_time(t)
            .detached()
            .build()
            .expect("build detached signer");
        std::io::Write::write_all(&mut signer, payload).expect("write payload");
        signer.finalize().expect("finalize sig");
        sig_out
    }

    fn export_keyring(certs: &[&Cert]) -> Vec<u8> {
        let mut out = Vec::new();
        for c in certs {
            c.serialize(&mut out).expect("serialize cert");
        }
        out
    }

    #[test]
    fn verifies_master_certified_packager_and_rejects_mismatch_uncertified_or_revoked() {
        let t_create = parse_snapshot_end_of_day("2026-12-27").unwrap();
        let t_eval = parse_snapshot_end_of_day("2026-12-28").unwrap();
        let m1 = make_cert("Master 1 <m1@arch.test>", t_create);
        let m2 = make_cert("Master 2 <m2@arch.test>", t_create);
        let m3 = make_cert("Master 3 <m3@arch.test>", t_create);
        let masters = [m1.clone(), m2.clone(), m3.clone()];
        let master_fprs: Vec<String> = masters.iter().map(|m| m.fingerprint().to_hex()).collect();

        let good_pkg_signer = certify_by_masters(
            make_cert("Packager Good <good@arch.test>", t_create),
            &masters,
            t_create,
        );
        let under_certified = certify_by_masters(
            make_cert("Packager Weak <weak@arch.test>", t_create),
            &masters[..2],
            t_create,
        );

        let gpg = export_keyring(&[&m1, &m2, &m3, &good_pkg_signer, &under_certified]);
        let keyring = ArchKeyring::from_keyring_bytes(&gpg, b"", &master_fprs, t_eval).unwrap();

        let pkg_a = b"package-a-bytes";
        let pkg_b = b"package-b-bytes";
        let sig_a = detached_sign(&good_pkg_signer, pkg_a, t_eval);

        let signer_fpr = keyring
            .verify_detached_reader(Cursor::new(pkg_a), &sig_a)
            .unwrap();
        assert_eq!(signer_fpr, good_pkg_signer.fingerprint());

        assert!(
            keyring
                .verify_detached_reader(Cursor::new(pkg_b), &sig_a)
                .is_err()
        );

        let sig_weak = detached_sign(&under_certified, pkg_a, t_eval);
        assert!(
            keyring
                .verify_detached_reader(Cursor::new(pkg_a), &sig_weak)
                .is_err()
        );

        let revoked_list = format!("{}\n", good_pkg_signer.fingerprint().to_hex());
        assert!(
            ArchKeyring::from_keyring_bytes(&gpg, revoked_list.as_bytes(), &master_fprs, t_eval)
                .is_err()
        );

        // Withdraw one of the three master certifications before eval_time -> rejected.
        let t_withdraw = t_create + Duration::from_secs(60);
        let withdrawn_signer =
            revoke_userid_certification(good_pkg_signer.clone(), &m3, t_withdraw);
        let gpg_withdrawn = export_keyring(&[&m1, &m2, &m3, &withdrawn_signer]);
        assert!(
            ArchKeyring::from_keyring_bytes(&gpg_withdrawn, b"", &master_fprs, t_eval).is_err(),
            "withdrawing one of three master endorsements must disqualify signer"
        );

        // Self-revoking the User ID itself -> rejected.
        let uid_revoked =
            revoke_userid_certification(good_pkg_signer.clone(), &good_pkg_signer, t_withdraw);
        let gpg_uid_revoked = export_keyring(&[&m1, &m2, &m3, &uid_revoked]);
        assert!(
            ArchKeyring::from_keyring_bytes(&gpg_uid_revoked, b"", &master_fprs, t_eval).is_err(),
            "revoking the User ID must disqualify signer"
        );

        // Positive case: 4 masters endorse packager, 1 master withdraws ->
        // Sequoia reports `CouldBe` on the UID, but 3 active master
        // endorsements remain so the signer MUST still pass.
        let m4 = make_cert("Master 4 <m4@arch.test>", t_create);
        let four_masters = [m1.clone(), m2.clone(), m3.clone(), m4.clone()];
        let four_fprs: Vec<String> = four_masters
            .iter()
            .map(|m| m.fingerprint().to_hex())
            .collect();
        let four_signed = certify_by_masters(
            make_cert("Packager Four <four@arch.test>", t_create),
            &four_masters,
            t_create,
        );
        let three_remaining = revoke_userid_certification(four_signed, &m4, t_withdraw);
        let gpg_four = export_keyring(&[&m1, &m2, &m3, &m4, &three_remaining]);
        let keyring_four =
            ArchKeyring::from_keyring_bytes(&gpg_four, b"", &four_fprs, t_eval).unwrap();
        let sig_four = detached_sign(&three_remaining, pkg_a, t_eval);
        assert_eq!(
            keyring_four
                .verify_detached_reader(Cursor::new(pkg_a), &sig_four)
                .unwrap(),
            three_remaining.fingerprint()
        );

        // Withdrawing a second endorsement drops below 3 -> rejected.
        let two_remaining = revoke_userid_certification(three_remaining, &m3, t_withdraw);
        let gpg_two = export_keyring(&[&m1, &m2, &m3, &m4, &two_remaining]);
        assert!(
            ArchKeyring::from_keyring_bytes(&gpg_two, b"", &four_fprs, t_eval).is_err(),
            "dropping from 4 to 2 active master endorsements must fail"
        );

        // Case-variant duplicate master fingerprints must not satisfy the
        // 3-master threshold.
        let single_master_fpr = m1.fingerprint().to_hex();
        let dup_case_fprs = vec![
            single_master_fpr.to_uppercase(),
            single_master_fpr.to_lowercase(),
            format!(
                "{}{}",
                single_master_fpr[..4].to_lowercase(),
                single_master_fpr[4..].to_uppercase()
            ),
        ];
        assert!(
            ArchKeyring::from_keyring_bytes(&gpg, b"", &dup_case_fprs, t_eval).is_err(),
            "case-variant duplicate master fingerprints must be rejected"
        );
    }

    #[test]
    fn rejects_impossible_calendar_dates() {
        assert!(parse_snapshot_end_of_day("2026-02-31").is_err());
        assert!(parse_snapshot_end_of_day("2026-02-29").is_err());
        assert!(parse_snapshot_end_of_day("2026-04-31").is_err());
        assert!(parse_snapshot_end_of_day("2024-02-29").is_ok());
        assert!(parse_snapshot_end_of_day("2026-12-28").is_ok());
    }

    #[test]
    fn verifies_detached_signature_against_pinned_cert_and_rejects_wrong_fpr_or_tamper() {
        let t_create = parse_snapshot_end_of_day("2026-12-10").unwrap();
        let t_eval = parse_snapshot_end_of_day("2026-12-28").unwrap();
        let cert = make_cert("Release Builder <builder@arch.test>", t_create);
        let other = make_cert("Other <other@arch.test>", t_create);
        let payload = b"qcow2-builder-image-bytes";
        let sig = detached_sign(&cert, payload, t_eval);
        let cert_bytes = export_keyring(&[&cert]);

        let primary_fpr = cert.fingerprint().to_hex();
        let subkey_fpr = cert
            .keys()
            .with_policy(&StandardPolicy::at(t_eval), t_eval)
            .for_signing()
            .next()
            .expect("signing subkey")
            .key()
            .fingerprint()
            .to_hex();

        verify_detached_reader_against_cert(
            &cert_bytes,
            &primary_fpr,
            Cursor::new(payload),
            &sig,
            t_eval,
        )
        .expect("primary fpr match");
        verify_detached_reader_against_cert(
            &cert_bytes,
            &subkey_fpr,
            Cursor::new(payload),
            &sig,
            t_eval,
        )
        .expect("signing subkey fpr match");

        // Wrong expected fingerprint must fail.
        assert!(
            verify_detached_reader_against_cert(
                &cert_bytes,
                &other.fingerprint().to_hex(),
                Cursor::new(payload),
                &sig,
                t_eval,
            )
            .is_err()
        );
        // Tampered payload must fail.
        assert!(
            verify_detached_reader_against_cert(
                &cert_bytes,
                &primary_fpr,
                Cursor::new(b"tampered-image"),
                &sig,
                t_eval,
            )
            .is_err()
        );
    }

    #[test]
    fn pinned_subkey_rejects_signature_from_sibling_subkey_on_same_cert() {
        let t_create = parse_snapshot_end_of_day("2026-12-10").unwrap();
        let t_eval = parse_snapshot_end_of_day("2026-12-28").unwrap();
        let payload = b"qcow2-builder-image-bytes";
        let dual_cert = CertBuilder::new()
            .set_creation_time(t_create)
            .add_userid("Dual Subkey Builder <dual@arch.test>")
            .add_signing_subkey()
            .add_signing_subkey()
            .generate()
            .expect("generate dual-subkey cert")
            .0;
        let policy = StandardPolicy::at(t_eval);
        let subkeys: Vec<_> = dual_cert
            .keys()
            .subkeys()
            .with_policy(&policy, t_eval)
            .secret()
            .for_signing()
            .collect();
        assert_eq!(subkeys.len(), 2);
        let fpr_a = subkeys[0].key().fingerprint().to_hex();
        let sign_with = |idx: usize| -> Vec<u8> {
            let mut out = Vec::new();
            let kp = subkeys[idx].key().clone().into_keypair().expect("kp");
            let mut s = Signer::new(Message::new(&mut out), kp)
                .unwrap()
                .creation_time(t_eval)
                .detached()
                .build()
                .unwrap();
            std::io::Write::write_all(&mut s, payload).unwrap();
            s.finalize().unwrap();
            out
        };
        let dual_bytes = export_keyring(&[&dual_cert]);
        verify_detached_reader_against_cert(
            &dual_bytes,
            &fpr_a,
            Cursor::new(payload),
            &sign_with(0),
            t_eval,
        )
        .expect("pinned subkey A must accept sig from subkey A");
        assert!(
            verify_detached_reader_against_cert(
                &dual_bytes,
                &fpr_a,
                Cursor::new(payload),
                &sign_with(1),
                t_eval,
            )
            .is_err(),
            "pinned subkey A must reject sig made by sibling subkey B"
        );
    }

    fn replace_subkey_binding_at(packager: &Cert, old_t: SystemTime, new_t: SystemTime) -> Cert {
        use sequoia_openpgp::packet::Packet;

        let p_old = StandardPolicy::at(old_t);
        let mut primary_signer = packager
            .primary_key()
            .key()
            .clone()
            .parts_into_secret()
            .expect("primary secret")
            .into_keypair()
            .expect("primary keypair");
        let subkey = packager
            .keys()
            .subkeys()
            .with_policy(&p_old, old_t)
            .for_signing()
            .next()
            .expect("signing subkey")
            .key()
            .clone();
        let mut sub_signer = subkey
            .clone()
            .parts_into_secret()
            .expect("subkey secret")
            .into_keypair()
            .expect("subkey keypair");
        let backsig = SignatureBuilder::new(SignatureType::PrimaryKeyBinding)
            .set_signature_creation_time(new_t)
            .unwrap()
            .sign_primary_key_binding(&mut sub_signer, packager.primary_key().key(), &subkey)
            .unwrap();
        let refreshed_binding = SignatureBuilder::new(SignatureType::SubkeyBinding)
            .set_signature_creation_time(new_t)
            .unwrap()
            .set_key_flags(sequoia_openpgp::types::KeyFlags::empty().set_signing())
            .unwrap()
            .set_embedded_signature(backsig)
            .unwrap()
            .sign_subkey_binding(&mut primary_signer, packager.primary_key().key(), &subkey)
            .unwrap();
        let cleaned_packets: Vec<Packet> = packager
            .clone()
            .into_packets()
            .filter(|pkt| {
                !matches!(
                    pkt,
                    Packet::Signature(s)
                        if s.typ() == SignatureType::SubkeyBinding
                            && s.signature_creation_time() == Some(old_t)
                )
            })
            .chain(std::iter::once(Packet::from(refreshed_binding)))
            .collect();
        Cert::from_packets(cleaned_packets.into_iter()).expect("cleaned cert")
    }

    #[test]
    fn cleaned_keyring_rejects_without_historical_binding_and_verifies_when_merged() {
        let t0 = parse_snapshot_end_of_day("2025-01-01").unwrap();
        let t1 = parse_snapshot_end_of_day("2026-02-15").unwrap();
        let t2 = parse_snapshot_end_of_day("2026-06-01").unwrap();
        let t_eval = parse_snapshot_end_of_day("2026-12-28").unwrap();

        let m1 = make_cert("Master 1 <m1@arch.test>", t0);
        let m2 = make_cert("Master 2 <m2@arch.test>", t0);
        let m3 = make_cert("Master 3 <m3@arch.test>", t0);
        let masters = [m1.clone(), m2.clone(), m3.clone()];
        let master_fprs: Vec<String> = masters.iter().map(|m| m.fingerprint().to_hex()).collect();

        let packager = certify_by_masters(
            make_cert("Packager Clean <clean@arch.test>", t0),
            &masters,
            t0,
        );
        let payload = b"arch-pkg-signed-before-binding-refresh";
        let sig_at_t1 = detached_sign(&packager, payload, t1);
        let cleaned = replace_subkey_binding_at(&packager, t0, t2);

        let gpg_cleaned = export_keyring(&[&m1, &m2, &m3, &cleaned]);
        let gpg_historical = export_keyring(&[&packager]);

        // Without historical binding material, strict Sequoia verification MUST reject.
        let strict_only =
            ArchKeyring::from_keyring_bytes(&gpg_cleaned, b"", &master_fprs, t_eval).unwrap();
        assert!(
            strict_only
                .verify_detached_reader(Cursor::new(payload), &sig_at_t1)
                .is_err(),
            "missing historical subkey binding must not silently pass"
        );

        // Merging authentic historical binding material restores strict verification at sig_time.
        let merged = ArchKeyring::from_keyring_bytes_with_historical(
            &gpg_cleaned,
            &[gpg_historical.as_slice()],
            b"",
            &master_fprs,
            t_eval,
        )
        .unwrap();
        let signer_fpr = merged
            .verify_detached_reader(Cursor::new(payload), &sig_at_t1)
            .expect("merged historical binding must verify strictly at sig_time");
        assert_eq!(signer_fpr, cleaned.fingerprint());

        assert!(
            merged
                .verify_detached_reader(Cursor::new(b"tampered-payload"), &sig_at_t1)
                .is_err(),
            "tampered payload must still fail"
        );
    }

    #[test]
    fn historical_keyring_cannot_grant_master_certification_eligibility_or_dropped_subkey() {
        use sequoia_openpgp::packet::Packet;

        let t0 = parse_snapshot_end_of_day("2025-01-01").unwrap();
        let t1 = parse_snapshot_end_of_day("2026-02-15").unwrap();
        let t_eval = parse_snapshot_end_of_day("2026-12-28").unwrap();

        let m1 = make_cert("Master 1 <m1@arch.test>", t0);
        let m2 = make_cert("Master 2 <m2@arch.test>", t0);
        let m3 = make_cert("Master 3 <m3@arch.test>", t0);
        let masters = [m1.clone(), m2.clone(), m3.clone()];
        let master_fprs: Vec<String> = masters.iter().map(|m| m.fingerprint().to_hex()).collect();

        let active_packager = certify_by_masters(
            make_cert("Active Packager <active@arch.test>", t0),
            &masters,
            t0,
        );

        let base_under = make_cert("Dropped Certs <dropped@arch.test>", t0);
        let current_only_two = certify_by_masters(base_under.clone(), &masters[..2], t0);
        let historical_all_three = certify_by_masters(base_under, &masters, t0);
        let payload = b"pkg-signed-by-historically-certified-only";
        let sig_dropped = detached_sign(&historical_all_three, payload, t1);

        let gpg_current = export_keyring(&[&m1, &m2, &m3, &active_packager, &current_only_two]);
        let gpg_hist = export_keyring(&[&historical_all_three]);
        let merged = ArchKeyring::from_keyring_bytes_with_historical(
            &gpg_current,
            &[gpg_hist.as_slice()],
            b"",
            &master_fprs,
            t_eval,
        )
        .unwrap();
        assert!(
            merged
                .verify_detached_reader(Cursor::new(payload), &sig_dropped)
                .is_err(),
            "historical third-party certifications must NOT grant current signer eligibility"
        );

        let dual_hist = certify_by_masters(
            CertBuilder::new()
                .set_creation_time(t0)
                .add_userid("Dropped Subkey <sub@arch.test>")
                .add_signing_subkey()
                .add_signing_subkey()
                .generate()
                .unwrap()
                .0,
            &masters,
            t0,
        );
        let p_t0 = StandardPolicy::at(t0);
        let subkeys: Vec<_> = dual_hist
            .keys()
            .subkeys()
            .with_policy(&p_t0, t0)
            .secret()
            .for_signing()
            .collect();
        let dropped_sub_fpr = subkeys[1].key().fingerprint();
        let mut sig_from_dropped_sub = Vec::new();
        let kp_b = subkeys[1].key().clone().into_keypair().unwrap();
        let mut s = Signer::new(Message::new(&mut sig_from_dropped_sub), kp_b)
            .unwrap()
            .creation_time(t1)
            .detached()
            .build()
            .unwrap();
        std::io::Write::write_all(&mut s, payload).unwrap();
        s.finalize().unwrap();

        let current_without_sub_b =
            Cert::from_packets(dual_hist.clone().into_packets().filter(|pkt| match pkt {
                Packet::PublicSubkey(k) => k.fingerprint() != dropped_sub_fpr,
                Packet::SecretSubkey(k) => k.fingerprint() != dropped_sub_fpr,
                _ => true,
            }))
            .unwrap();
        let gpg_cur_sub = export_keyring(&[&m1, &m2, &m3, &current_without_sub_b]);
        let gpg_hist_sub = export_keyring(&[&dual_hist]);
        let merged_sub = ArchKeyring::from_keyring_bytes_with_historical(
            &gpg_cur_sub,
            &[gpg_hist_sub.as_slice()],
            b"",
            &master_fprs,
            t_eval,
        )
        .unwrap();
        assert!(
            merged_sub
                .verify_detached_reader(Cursor::new(payload), &sig_from_dropped_sub)
                .is_err(),
            "subkey absent from current snapshot must not be re-imported from historical keyring"
        );
    }

    fn detached_sign_with_keypair(
        kp: sequoia_openpgp::crypto::KeyPair,
        hash: HashAlgorithm,
        payload: &[u8],
        at: SystemTime,
    ) -> Vec<u8> {
        let mut sig = Vec::new();
        let mut s = Signer::new(Message::new(&mut sig), kp)
            .unwrap()
            .hash_algo(hash)
            .unwrap()
            .creation_time(at)
            .detached()
            .build()
            .unwrap();
        std::io::Write::write_all(&mut s, payload).unwrap();
        s.finalize().unwrap();
        sig
    }

    #[test]
    fn pinned_primary_cert_verifies_strong_sig_and_rejects_sha1_subkey_or_tamper() {
        let t_create = parse_snapshot_end_of_day("2025-01-01").unwrap();
        let t_eval = parse_snapshot_end_of_day("2026-12-28").unwrap();
        let (cert, _) = CertBuilder::new()
            .set_creation_time(t_create)
            .add_userid("OpenZFS Test Primary <zfs@test>")
            .set_primary_key_flags(
                sequoia_openpgp::types::KeyFlags::empty()
                    .set_certification()
                    .set_signing(),
            )
            .add_signing_subkey()
            .generate()
            .unwrap();
        let primary_fpr = cert.fingerprint().to_hex();
        let pub_bytes = export_keyring(&[&cert]);
        let payload = b"openzfs-2.4.5-test-tarball";
        let make_primary_kp = || {
            cert.primary_key()
                .key()
                .clone()
                .parts_into_secret()
                .unwrap()
                .into_keypair()
                .unwrap()
        };

        let sig_sha512 =
            detached_sign_with_keypair(make_primary_kp(), HashAlgorithm::SHA512, payload, t_create);
        let verified = verify_detached_reader_against_pinned_primary_cert(
            &pub_bytes,
            &primary_fpr,
            Cursor::new(payload),
            &sig_sha512,
            t_eval,
        )
        .expect("primary SHA-512 signature must verify");
        assert_eq!(verified, cert.fingerprint());

        assert!(
            verify_detached_reader_against_pinned_primary_cert(
                &pub_bytes,
                &primary_fpr,
                Cursor::new(b"tampered"),
                &sig_sha512,
                t_eval,
            )
            .is_err()
        );

        let sig_sha1 =
            detached_sign_with_keypair(make_primary_kp(), HashAlgorithm::SHA1, payload, t_create);
        assert!(
            verify_detached_reader_against_pinned_primary_cert(
                &pub_bytes,
                &primary_fpr,
                Cursor::new(payload),
                &sig_sha1,
                t_eval,
            )
            .is_err(),
            "SHA-1 detached data signature must be rejected"
        );

        let p = StandardPolicy::at(t_create);
        let sub_kp = cert
            .keys()
            .subkeys()
            .with_policy(&p, t_create)
            .secret()
            .for_signing()
            .next()
            .unwrap()
            .key()
            .clone()
            .into_keypair()
            .unwrap();
        let sig_sub = detached_sign_with_keypair(sub_kp, HashAlgorithm::SHA512, payload, t_create);
        assert!(
            verify_detached_reader_against_pinned_primary_cert(
                &pub_bytes,
                &primary_fpr,
                Cursor::new(payload),
                &sig_sub,
                t_eval,
            )
            .is_err(),
            "subkey signature must be rejected when primary key is pinned"
        );
    }
}
