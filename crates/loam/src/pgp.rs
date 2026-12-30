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
use sequoia_openpgp::types::RevocationStatus;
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
        let eval_time = parse_snapshot_end_of_day(snapshot_date)?;
        let (gpg_bytes, revoked_bytes) = extract_keyring_files(pkg_path)?;
        Self::from_keyring_bytes(&gpg_bytes, &revoked_bytes, pinned_master_fprs, eval_time)
    }

    pub fn from_keyring_bytes(
        gpg_bytes: &[u8],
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
            verified_signer: None,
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
    verified_signer: Option<Fingerprint>,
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
                        Ok(GoodChecksum { ka, .. }) => {
                            let fpr = ka.cert().fingerprint();
                            if self.trusted_signers.contains_key(&fpr) {
                                self.verified_signer = Some(fpr);
                                return Ok(());
                            }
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
}
