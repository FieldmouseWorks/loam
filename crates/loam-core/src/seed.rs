use std::collections::BTreeMap;

use anyhow::{Context, Result, ensure};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::app_ref::AppEntry;
use crate::jcs::{reject_duplicate_json_keys, to_jcs_bytes};

pub const SEED_FORMAT: u32 = 1;
pub const MANIFEST_SIGNING_DOMAIN: &[u8] = b"loam/manifest/v1\0";
pub const EROFS_IMAGE_FORMAT: &str = "composefs-erofs-v1";
pub const SIGNATURE_ALG_ED25519: &str = "ed25519";

/// Signs `domain || payload` with raw 32-byte Ed25519 secret key bytes and
/// returns the standard base64-encoded 64-byte signature.
pub fn sign_domain_payload(domain: &[u8], payload: &[u8], secret_key_bytes: &[u8; 32]) -> String {
    let mut msg = Vec::with_capacity(domain.len() + payload.len());
    msg.extend_from_slice(domain);
    msg.extend_from_slice(payload);
    let signing_key = SigningKey::from_bytes(secret_key_bytes);
    BASE64.encode(signing_key.sign(&msg).to_bytes())
}

/// Verifies a base64 Ed25519 signature over `domain || payload` against raw
/// 32-byte public key bytes.
pub fn verify_domain_payload(
    domain: &[u8],
    payload: &[u8],
    signature_b64: &str,
    public_key_bytes: &[u8; 32],
) -> Result<()> {
    let sig_raw = BASE64
        .decode(signature_b64)
        .context("decoding base64 Ed25519 signature")?;
    let sig_arr: [u8; 64] = sig_raw
        .try_into()
        .map_err(|_| anyhow::anyhow!("Ed25519 signature must be 64 bytes"))?;
    let signature = Signature::from_bytes(&sig_arr);
    let verifying_key =
        VerifyingKey::from_bytes(public_key_bytes).context("invalid Ed25519 public key")?;
    let mut msg = Vec::with_capacity(domain.len() + payload.len());
    msg.extend_from_slice(domain);
    msg.extend_from_slice(payload);
    verifying_key
        .verify_strict(&msg, &signature)
        .context("Ed25519 signature verification failed")?;
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct UnsignedSeedManifest {
    pub format: u32,
    pub target: String,
    pub host: String,
    pub policy_epoch: u64,
    pub products: SeedProducts,
    pub evidence: SeedEvidence,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SeedManifest {
    pub format: u32,
    pub target: String,
    pub host: String,
    pub policy_epoch: u64,
    pub products: SeedProducts,
    pub evidence: SeedEvidence,
    pub signature: SeedSignature,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SeedProducts {
    pub base: BaseProduct,
    pub apps: AppsProduct,
    pub config: ConfigProduct,
    pub state: StateProduct,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct BaseProduct {
    pub erofs_verity_digest: String,
    pub image_format: String,
    pub kernel_sha256: String,
    pub initrd_sha256: String,
    pub abi_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub microcode_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cmdline_policy: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AppsProduct {
    pub erofs_verity_digest: String,
    pub image_format: String,
    pub requires_base: String,
    pub entries: BTreeMap<String, AppEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ConfigProduct {
    pub erofs_verity_digest: String,
    pub image_format: String,
    pub boot_critical_digest: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct StateProduct {
    pub digest: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SeedEvidence {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host_git_rev: Option<String>,
    pub lock_sha256: String,
    pub built_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SeedSignature {
    pub alg: String,
    pub key_id: String,
    pub sig: String,
}

/// Optional replay-protection policy delivered alongside `seed.json` on
/// read-only `/dev/vdb` (M1) or `/persist/.../authorized.json` (M2+).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AuthPolicy {
    pub format: u32,
    pub min_policy_epoch: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authorized_seeds: Option<Vec<String>>,
}

/// Independent host/target expectations embedded inside the fixed verifier initrd.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TrustExpectation {
    pub host: String,
    pub target: String,
}

#[derive(Debug, Error)]
pub enum SeedVerifyError {
    #[error("seed.json sha256 mismatch: expected {expected}, got {actual}")]
    DigestMismatch { expected: String, actual: String },
    #[error("duplicate JSON key or invalid syntax: {0}")]
    DuplicateKey(String),
    #[error("seed.json is not canonical RFC 8785 JCS")]
    NonCanonical,
    #[error("invalid seed manifest: {0}")]
    Decode(String),
    #[error("ed25519 signature verification failed: {0}")]
    InvalidSignature(String),
    #[error("seed binding mismatch: {0}")]
    BindingMismatch(String),
    #[error("retired seed replay rejected: {0}")]
    ReplayRejected(String),
    #[error("apps/base ABI mismatch: apps.requires_base={requires_base} != base.abi_id={base_abi}")]
    AbiMismatch {
        requires_base: String,
        base_abi: String,
    },
    #[error("invalid app entry: {0}")]
    InvalidAppEntry(String),
}

impl SeedVerifyError {
    pub fn kind(&self) -> &'static str {
        match self {
            Self::DigestMismatch { .. } => "seed_digest_mismatch",
            Self::DuplicateKey(_) => "seed_duplicate_key",
            Self::NonCanonical => "seed_non_canonical",
            Self::Decode(_) => "seed_decode_error",
            Self::InvalidSignature(_) => "invalid_signature",
            Self::BindingMismatch(_) => "binding_mismatch",
            Self::ReplayRejected(_) => "replay_rejected",
            Self::AbiMismatch { .. } => "abi_mismatch",
            Self::InvalidAppEntry(_) => "invalid_app_entry",
        }
    }
}

impl SeedManifest {
    pub fn unsigned(&self) -> UnsignedSeedManifest {
        UnsignedSeedManifest {
            format: self.format,
            target: self.target.clone(),
            host: self.host.clone(),
            policy_epoch: self.policy_epoch,
            products: self.products.clone(),
            evidence: self.evidence.clone(),
        }
    }

    /// Returns true when this manifest has identical deployment-relevant fields
    /// (`format`, `target`, `host`, and all `products`) to the supplied candidate
    /// fields, ignoring `evidence`, `signature`, and `policy_epoch`
    /// (`CANON.md` §6, `M2_SPEC.md` §6.2, `R2-19`).
    pub fn matches_deployment_relevant(
        &self,
        format: u32,
        target: &str,
        host: &str,
        products: &SeedProducts,
    ) -> bool {
        self.format == format
            && self.target == target
            && self.host == host
            && &self.products == products
    }

    /// Returns true when two verified manifests have identical deployment-relevant
    /// fields (`format`, `target`, `host`, and all `products`), ignoring `evidence`,
    /// `signature`, and `policy_epoch` (`CANON.md` §6, `M2_SPEC.md` §6.2, `R2-19`).
    pub fn deployment_relevant_eq(&self, other: &Self) -> bool {
        self.matches_deployment_relevant(other.format, &other.target, &other.host, &other.products)
    }
}

pub fn generate_ed25519_keypair() -> Result<([u8; 32], [u8; 32])> {
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed).map_err(|e| anyhow::anyhow!("CSPRNG failed: {e}"))?;
    let pk = public_key_from_secret(&seed);
    Ok((seed, pk))
}

pub fn public_key_from_secret(secret_key: &[u8; 32]) -> [u8; 32] {
    SigningKey::from_bytes(secret_key)
        .verifying_key()
        .to_bytes()
}

pub fn sign_seed(
    unsigned: UnsignedSeedManifest,
    secret_key: &[u8; 32],
    key_id: &str,
) -> Result<(SeedManifest, Vec<u8>, String)> {
    validate_unsigned_structure(&unsigned)?;
    for (name, entry) in &unsigned.products.apps.entries {
        entry.validate(name)?;
    }
    ensure!(!key_id.is_empty(), "key_id must not be empty");

    let signing_input = signing_payload(&unsigned)?;
    let sk = SigningKey::from_bytes(secret_key);
    let sig = sk.sign(&signing_input);
    let sig_b64 = BASE64.encode(sig.to_bytes());

    let signed = SeedManifest {
        format: unsigned.format,
        target: unsigned.target,
        host: unsigned.host,
        policy_epoch: unsigned.policy_epoch,
        products: unsigned.products,
        evidence: unsigned.evidence,
        signature: SeedSignature {
            alg: SIGNATURE_ALG_ED25519.to_string(),
            key_id: key_id.to_string(),
            sig: sig_b64,
        },
    };
    let canonical_signed = to_jcs_bytes(&signed)?;
    let seed_sha256 = sha256_hex(&canonical_signed);
    Ok((signed, canonical_signed, seed_sha256))
}

pub fn verify_seed(
    signed_bytes: &[u8],
    expected_seed_sha256: &str,
    trusted_pubkey: &[u8; 32],
    expectation: &TrustExpectation,
    auth_policy: Option<&AuthPolicy>,
) -> std::result::Result<SeedManifest, SeedVerifyError> {
    // 1. Check sha256(seed.json) == loam.seed BEFORE parsing or signature verify (E7 Case 1).
    let actual_sha = sha256_hex(signed_bytes);
    if actual_sha != expected_seed_sha256 {
        return Err(SeedVerifyError::DigestMismatch {
            expected: expected_seed_sha256.to_string(),
            actual: actual_sha,
        });
    }

    // 2. Reject duplicate JSON keys at any nesting depth.
    reject_duplicate_json_keys(signed_bytes)
        .map_err(|e| SeedVerifyError::DuplicateKey(e.to_string()))?;

    // 3. Strictly deserialize (deny_unknown_fields), require canonical RFC 8785
    //    serialization of the complete signed manifest, and validate structure.
    let manifest: SeedManifest =
        serde_json::from_slice(signed_bytes).map_err(|e| SeedVerifyError::Decode(e.to_string()))?;
    let canonical_full = to_jcs_bytes(&manifest)
        .map_err(|e| SeedVerifyError::Decode(format!("canonicalizing signed manifest: {e}")))?;
    if canonical_full.as_slice() != signed_bytes {
        return Err(SeedVerifyError::NonCanonical);
    }
    validate_unsigned_structure(&manifest.unsigned())
        .map_err(|e| SeedVerifyError::Decode(e.to_string()))?;
    if manifest.signature.alg != SIGNATURE_ALG_ED25519 {
        return Err(SeedVerifyError::Decode(format!(
            "unsupported signature alg '{}'",
            manifest.signature.alg
        )));
    }

    // 4. Verify RFC 8785 domain-separated Ed25519 signature against embedded pubkey (E7 Cases 2 & 3a).
    let vk = VerifyingKey::from_bytes(trusted_pubkey)
        .map_err(|e| SeedVerifyError::InvalidSignature(format!("bad trusted pubkey: {e}")))?;
    if vk.is_weak() {
        return Err(SeedVerifyError::InvalidSignature(
            "trusted public key is weak/small-order".into(),
        ));
    }
    let sig_bytes = BASE64
        .decode(&manifest.signature.sig)
        .map_err(|e| SeedVerifyError::InvalidSignature(format!("invalid base64 sig: {e}")))?;
    let sig_arr: [u8; 64] = sig_bytes.try_into().map_err(|_| {
        SeedVerifyError::InvalidSignature("ed25519 signature must be 64 bytes".into())
    })?;
    let sig = Signature::from_bytes(&sig_arr);
    let payload = signing_payload(&manifest.unsigned())
        .map_err(|e| SeedVerifyError::Decode(format!("canonicalizing manifest: {e}")))?;
    vk.verify_strict(&payload, &sig)
        .map_err(|e| SeedVerifyError::InvalidSignature(e.to_string()))?;

    // 5. Verify independent host and target bindings (E7 Case 3b).
    if manifest.host != expectation.host || manifest.target != expectation.target {
        return Err(SeedVerifyError::BindingMismatch(format!(
            "expected host='{}' target='{}', got host='{}' target='{}'",
            expectation.host, expectation.target, manifest.host, manifest.target
        )));
    }

    // 6. Verify optional replay/rollback authorization policy (E7 Case 4).
    if let Some(policy) = auth_policy {
        if policy.format != 1 {
            return Err(SeedVerifyError::Decode(format!(
                "unsupported auth-policy format {}",
                policy.format
            )));
        }
        if manifest.policy_epoch < policy.min_policy_epoch {
            return Err(SeedVerifyError::ReplayRejected(format!(
                "policy_epoch {} < min_policy_epoch {}",
                manifest.policy_epoch, policy.min_policy_epoch
            )));
        }
        if let Some(allowed) = &policy.authorized_seeds
            && !allowed.iter().any(|s| s == expected_seed_sha256)
        {
            return Err(SeedVerifyError::ReplayRejected(format!(
                "seed {expected_seed_sha256} is not in authorized_seeds"
            )));
        }
    }

    // 7. Verify apps/base ABI compatibility (I12).
    if manifest.products.apps.requires_base != manifest.products.base.abi_id {
        return Err(SeedVerifyError::AbiMismatch {
            requires_base: manifest.products.apps.requires_base,
            base_abi: manifest.products.base.abi_id,
        });
    }

    // 8. Validate all app entries stay confined (I12).
    for (name, entry) in &manifest.products.apps.entries {
        entry
            .validate(name)
            .map_err(|e| SeedVerifyError::InvalidAppEntry(e.to_string()))?;
    }

    Ok(manifest)
}

pub fn strip_digest_prefix<'a>(prefixed: &'a str, expected_prefix: &str) -> Result<&'a str> {
    let hex_part = prefixed
        .strip_prefix(expected_prefix)
        .with_context(|| format!("expected prefix '{expected_prefix}' in '{prefixed}'"))?;
    ensure!(
        hex_part.len() == 64
            && hex_part
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
        "expected 64 lowercase hex chars after '{expected_prefix}', got '{prefixed}'"
    );
    Ok(hex_part)
}

pub fn sha256_hex(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    hex::encode(h.finalize())
}

fn signing_payload(unsigned: &UnsignedSeedManifest) -> Result<Vec<u8>> {
    let jcs = to_jcs_bytes(unsigned)?;
    let mut payload = Vec::with_capacity(MANIFEST_SIGNING_DOMAIN.len() + jcs.len());
    payload.extend_from_slice(MANIFEST_SIGNING_DOMAIN);
    payload.extend_from_slice(&jcs);
    Ok(payload)
}

fn validate_unsigned_structure(u: &UnsignedSeedManifest) -> Result<()> {
    ensure!(u.format == 1, "unsupported seed format {}", u.format);
    ensure!(!u.host.is_empty(), "seed host must not be empty");
    ensure!(!u.target.is_empty(), "seed target must not be empty");
    ensure!(
        u.products.base.image_format == EROFS_IMAGE_FORMAT
            && u.products.apps.image_format == EROFS_IMAGE_FORMAT
            && u.products.config.image_format == EROFS_IMAGE_FORMAT,
        "unexpected composefs image_format"
    );
    strip_digest_prefix(&u.products.base.erofs_verity_digest, "fsverity-sha256:")?;
    strip_digest_prefix(&u.products.base.kernel_sha256, "sha256:")?;
    strip_digest_prefix(&u.products.base.initrd_sha256, "sha256:")?;
    strip_digest_prefix(&u.products.base.abi_id, "sha256:")?;
    if let Some(ucode) = &u.products.base.microcode_sha256 {
        strip_digest_prefix(ucode, "sha256:")?;
    }
    if let Some(policy) = &u.products.base.cmdline_policy {
        ensure!(
            !policy.is_empty()
                && policy.len() <= 128
                && policy
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.')),
            "invalid base.cmdline_policy '{policy}'"
        );
    }
    strip_digest_prefix(&u.products.apps.erofs_verity_digest, "fsverity-sha256:")?;
    strip_digest_prefix(&u.products.apps.requires_base, "sha256:")?;
    strip_digest_prefix(&u.products.config.erofs_verity_digest, "fsverity-sha256:")?;
    strip_digest_prefix(&u.products.config.boot_critical_digest, "sha256:")?;
    strip_digest_prefix(&u.products.state.digest, "sha256:")?;
    strip_digest_prefix(&u.evidence.lock_sha256, "sha256:")?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_unsigned() -> UnsignedSeedManifest {
        let mut entries = BTreeMap::new();
        entries.insert(
            "m1-probe".to_string(),
            AppEntry {
                rel_root: "m1-probe".into(),
                binary: "m1-probe/bin/m1-probe-svc".into(),
            },
        );
        let h = "a".repeat(64);
        UnsignedSeedManifest {
            format: 1,
            target: "x86_64-linux-gnu".into(),
            host: "m1-lab".into(),
            policy_epoch: 5,
            products: SeedProducts {
                base: BaseProduct {
                    erofs_verity_digest: format!("fsverity-sha256:{h}"),
                    image_format: EROFS_IMAGE_FORMAT.into(),
                    kernel_sha256: format!("sha256:{h}"),
                    initrd_sha256: format!("sha256:{h}"),
                    abi_id: format!("sha256:{h}"),
                    microcode_sha256: None,
                    cmdline_policy: None,
                },
                apps: AppsProduct {
                    erofs_verity_digest: format!("fsverity-sha256:{h}"),
                    image_format: EROFS_IMAGE_FORMAT.into(),
                    requires_base: format!("sha256:{h}"),
                    entries,
                },
                config: ConfigProduct {
                    erofs_verity_digest: format!("fsverity-sha256:{h}"),
                    image_format: EROFS_IMAGE_FORMAT.into(),
                    boot_critical_digest: format!("sha256:{h}"),
                },
                state: StateProduct {
                    digest: format!("sha256:{h}"),
                },
            },
            evidence: SeedEvidence {
                host_git_rev: Some("deadbeef".into()),
                lock_sha256: format!("sha256:{h}"),
                built_at: "2026-12-29T00:00:00Z".into(),
            },
        }
    }

    #[test]
    fn sign_and_verify_covers_e7_cases_1_through_4_and_abi() {
        let (sk, pk) = generate_ed25519_keypair().unwrap();
        let (other_sk, _other_pk) = generate_ed25519_keypair().unwrap();
        let expect = TrustExpectation {
            host: "m1-lab".into(),
            target: "x86_64-linux-gnu".into(),
        };

        let (_, signed_bytes, seed_sha) = sign_seed(sample_unsigned(), &sk, "k1").unwrap();
        let verified = verify_seed(&signed_bytes, &seed_sha, &pk, &expect, None).unwrap();
        assert_eq!(verified.host, "m1-lab");

        // E7 Case 1: mutate seed.json keeping original loam.seed -> DigestMismatch BEFORE sig check.
        let mut mutated = signed_bytes.clone();
        mutated[0] = b' ';
        let err = verify_seed(&mutated, &seed_sha, &pk, &expect, None).unwrap_err();
        assert_eq!(err.kind(), "seed_digest_mismatch");

        // E7 Case 2: mutate seed.json AND pass mutated digest -> InvalidSignature.
        let mutated_text = String::from_utf8(signed_bytes.clone())
            .unwrap()
            .replace("\"policy_epoch\":5", "\"policy_epoch\":6");
        let mutated_bytes = mutated_text.as_bytes();
        let mutated_sha = sha256_hex(mutated_bytes);
        let err = verify_seed(mutated_bytes, &mutated_sha, &pk, &expect, None).unwrap_err();
        assert_eq!(err.kind(), "invalid_signature");

        // E7 Case 3a: valid signature from untrusted key -> InvalidSignature.
        let (_, untrusted_bytes, untrusted_sha) =
            sign_seed(sample_unsigned(), &other_sk, "rogue").unwrap();
        let err = verify_seed(&untrusted_bytes, &untrusted_sha, &pk, &expect, None).unwrap_err();
        assert_eq!(err.kind(), "invalid_signature");

        // E7 Case 3b: valid signature from trusted key with wrong host -> BindingMismatch.
        let mut wrong_host = sample_unsigned();
        wrong_host.host = "other-host".into();
        let (_, wh_bytes, wh_sha) = sign_seed(wrong_host, &sk, "k1").unwrap();
        let err = verify_seed(&wh_bytes, &wh_sha, &pk, &expect, None).unwrap_err();
        assert_eq!(err.kind(), "binding_mismatch");

        // E7 Case 4a: retired policy_epoch < min_policy_epoch -> ReplayRejected.
        let high_epoch_policy = AuthPolicy {
            format: 1,
            min_policy_epoch: 6,
            authorized_seeds: None,
        };
        let err = verify_seed(
            &signed_bytes,
            &seed_sha,
            &pk,
            &expect,
            Some(&high_epoch_policy),
        )
        .unwrap_err();
        assert_eq!(err.kind(), "replay_rejected");

        // E7 Case 4b: seed missing from authorized_seeds -> ReplayRejected.
        let allowlist_policy = AuthPolicy {
            format: 1,
            min_policy_epoch: 1,
            authorized_seeds: Some(vec!["0".repeat(64)]),
        };
        let err = verify_seed(
            &signed_bytes,
            &seed_sha,
            &pk,
            &expect,
            Some(&allowlist_policy),
        )
        .unwrap_err();
        assert_eq!(err.kind(), "replay_rejected");

        // I12: ABI mismatch rejected.
        let mut bad_abi = sample_unsigned();
        bad_abi.products.apps.requires_base = format!("sha256:{}", "b".repeat(64));
        let (_, abi_bytes, abi_sha) = sign_seed(bad_abi, &sk, "k1").unwrap();
        let err = verify_seed(&abi_bytes, &abi_sha, &pk, &expect, None).unwrap_err();
        assert_eq!(err.kind(), "abi_mismatch");

        // Non-canonical whitespace in signed JSON must be rejected even with matching sha256.
        let mut pretty = signed_bytes.clone();
        pretty.push(b'\n');
        let pretty_sha = sha256_hex(&pretty);
        let err = verify_seed(&pretty, &pretty_sha, &pk, &expect, None).unwrap_err();
        assert_eq!(err.kind(), "seed_non_canonical");

        // Invalid app entry (traversal) produces reachable InvalidAppEntry error.
        let mut bad_app = sample_unsigned();
        bad_app.products.apps.entries.insert(
            "m1-probe".into(),
            AppEntry {
                rel_root: "m1-probe".into(),
                binary: "m1-probe/../../etc/shadow".into(),
            },
        );
        let payload = signing_payload(&bad_app).unwrap();
        let sig_b64 = BASE64.encode(SigningKey::from_bytes(&sk).sign(&payload).to_bytes());
        let signed_bad_app = SeedManifest {
            format: bad_app.format,
            target: bad_app.target,
            host: bad_app.host,
            policy_epoch: bad_app.policy_epoch,
            products: bad_app.products,
            evidence: bad_app.evidence,
            signature: SeedSignature {
                alg: SIGNATURE_ALG_ED25519.into(),
                key_id: "k1".into(),
                sig: sig_b64,
            },
        };
        let bad_app_bytes = to_jcs_bytes(&signed_bad_app).unwrap();
        let bad_app_sha = sha256_hex(&bad_app_bytes);
        let err = verify_seed(&bad_app_bytes, &bad_app_sha, &pk, &expect, None).unwrap_err();
        assert_eq!(err.kind(), "invalid_app_entry");
    }
}
