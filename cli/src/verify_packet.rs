//! Offline verification of finalized `seraph.audit-packet/v1` audit packets
//! against independently supplied key-registry and finalized-checkpoint trust
//! inputs using maintained `RustCrypto` (`p256`, `ed25519-dalek`) and `serde_json`.

use std::fs::File;
use std::io::Read as _;
use std::path::Path;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use ed25519_dalek::{Signature as Ed25519Signature, VerifyingKey as Ed25519VerifyingKey};
use p256::ecdsa::{DerSignature, VerifyingKey as P256VerifyingKey, signature::Verifier as _};
use p256::pkcs8::DecodePublicKey as _;
use serde::{Deserialize, Deserializer};
use serde_json::Value;

use crate::{jcs, merkle, sha256};

const EVIDENCE_DOMAIN: &[u8] = b"seraph:v1:evidence\0";
const MAX_INPUT_BYTES: u64 = 4 * 1024 * 1024;
/// Maximum IEEE-754 binary64 safe integer (`2^53 - 1`), matching TypeScript's
/// `Number.MAX_SAFE_INTEGER` for lossless JSON checkpoint interoperability.
const MAX_SAFE_JSON_INT: u64 = 9_007_199_254_740_991;

/// Rejects explicit JSON `null` on optional string fields so omitted fields
/// deserialize as `None` while `"field": null` fails closed (matching TS).
fn deserialize_non_null_opt_string<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: Deserializer<'de>,
{
    String::deserialize(deserializer).map(Some)
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct KeyRegistryEntry {
    pub key_id: String,
    pub key_version: String,
    pub algorithm: String,
    pub public_key_pem: String,
    pub valid_from: String,
    #[serde(default, deserialize_with = "deserialize_non_null_opt_string")]
    pub revoked_at: Option<String>,
    #[serde(default, deserialize_with = "deserialize_non_null_opt_string")]
    pub revocation_reason: Option<String>,
    #[serde(default, deserialize_with = "deserialize_non_null_opt_string")]
    pub compromise_effective_at: Option<String>,
    #[serde(default, deserialize_with = "deserialize_non_null_opt_string")]
    pub protection_level: Option<String>,
}

#[derive(Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TrustedCheckpoint {
    pub network_id: String,
    pub trust_profile: String,
    pub contract_address: String,
    pub batch_sequence: u64,
    pub merkle_root: String,
    pub anchored_at: String,
    pub finalized_at: String,
    pub block_height: u64,
    pub tx_id: String,
    pub verifier_key_hash: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct MerkleProofStepJson {
    position: String,
    hash: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct MerkleInclusionProofJson {
    schema_version: String,
    leaf_hash: String,
    leaf_index: u64,
    tree_size: u64,
    root: String,
    steps: Vec<MerkleProofStepJson>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AuditPacket {
    pub schema_version: String,
    pub batch_id: String,
    pub batch_status: String,
    pub attestation_id: String,
    pub claims: Value,
    pub signature_algorithm: String,
    pub signature_encoding: String,
    pub signature_base64: String,
    merkle_proof: MerkleInclusionProofJson,
    pub anchor: TrustedCheckpoint,
}

pub struct VerificationOutcome {
    pub ok: bool,
    pub reasons: Vec<String>,
}

fn is_leap_year(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
}

fn days_in_month(year: i64, month: u32) -> Option<u32> {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => Some(31),
        4 | 6 | 9 | 11 => Some(30),
        2 => Some(if is_leap_year(year) { 29 } else { 28 }),
        _ => None,
    }
}

fn parse_fixed_ascii_u32(raw: &str, expected_len: usize) -> Option<u32> {
    if raw.len() != expected_len || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    raw.parse::<u32>().ok()
}

/// Parses strict `YYYY-MM-DDTHH:MM:SS(.fff)?Z` into Unix milliseconds.
pub fn parse_strict_iso_utc_ms(raw: &str) -> Option<i64> {
    let body = raw.strip_suffix('Z')?;
    let (date_part, time_full) = body.split_once('T')?;
    if date_part.len() != 10 {
        return None;
    }
    let mut date_iter = date_part.split('-');
    let year = i64::from(parse_fixed_ascii_u32(date_iter.next()?, 4)?);
    let month = parse_fixed_ascii_u32(date_iter.next()?, 2)?;
    let day = parse_fixed_ascii_u32(date_iter.next()?, 2)?;
    if date_iter.next().is_some() {
        return None;
    }
    let max_day = days_in_month(year, month)?;
    if day == 0 || day > max_day {
        return None;
    }

    let (hms, frac_ms) = match time_full.split_once('.') {
        Some((hms_part, frac)) => {
            if frac.is_empty() || !frac.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            let padded = format!("{frac:0<3}");
            let ms = i64::from(parse_fixed_ascii_u32(&padded[..3], 3)?);
            (hms_part, ms)
        }
        None => (time_full, 0),
    };
    if hms.len() != 8 {
        return None;
    }
    let mut hms_iter = hms.split(':');
    let hour = i64::from(parse_fixed_ascii_u32(hms_iter.next()?, 2)?);
    let minute = i64::from(parse_fixed_ascii_u32(hms_iter.next()?, 2)?);
    let second = i64::from(parse_fixed_ascii_u32(hms_iter.next()?, 2)?);
    if hms_iter.next().is_some() || hour > 23 || minute > 59 || second > 59 {
        return None;
    }

    // Howard Hinnant civil-from-days inverse (exact proleptic Gregorian days since 1970-01-01).
    let adj_year = year - i64::from(month <= 2);
    let era = if adj_year >= 0 {
        adj_year / 400
    } else {
        (adj_year - 399) / 400
    };
    let yoe = adj_year - era * 400;
    let m_i64 = i64::from(month);
    let d_i64 = i64::from(day);
    let doy = (153 * (m_i64 + if m_i64 > 2 { -3 } else { 9 }) + 2) / 5 + d_i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days_since_epoch = era * 146_097 + doe - 719_468;
    let total_seconds = days_since_epoch * 86_400 + hour * 3_600 + minute * 60 + second;
    Some(total_seconds * 1_000 + frac_ms)
}

fn check_compromised_lifecycle(
    entry: &KeyRegistryEntry,
    anchor_ms: i64,
    reasons: &mut Vec<String>,
) {
    let comp_ms = if let Some(raw) = entry.compromise_effective_at.as_deref() {
        let Some(ms) = parse_strict_iso_utc_ms(raw) else {
            reasons.push("invalid compromiseEffectiveAt timestamp".to_string());
            return;
        };
        Some(ms)
    } else {
        None
    };
    let rev_ms = if let Some(raw) = entry.revoked_at.as_deref() {
        let Some(ms) = parse_strict_iso_utc_ms(raw) else {
            reasons.push("invalid revokedAt timestamp".to_string());
            return;
        };
        Some(ms)
    } else {
        None
    };
    let earliest_ms = match (comp_ms, rev_ms) {
        (Some(a), Some(b)) => a.min(b),
        (Some(a), None) | (None, Some(a)) => a,
        (None, None) => {
            reasons.push("invalid compromiseEffectiveAt/revokedAt timestamp".to_string());
            return;
        }
    };
    if anchor_ms >= earliest_ms {
        reasons.push("signing key was compromised at or before anchor timestamp".to_string());
    }
}

fn check_key_lifecycle(entry: &KeyRegistryEntry, anchor_ms: i64, reasons: &mut Vec<String>) {
    match parse_strict_iso_utc_ms(&entry.valid_from) {
        Some(valid_from_ms) if anchor_ms >= valid_from_ms => {}
        _ => reasons.push("signing key was not yet valid at anchor timestamp".to_string()),
    }
    let has_revocation = entry.revoked_at.is_some()
        || entry.revocation_reason.is_some()
        || entry.compromise_effective_at.is_some();
    if !has_revocation {
        return;
    }
    match entry.revocation_reason.as_deref() {
        Some("compromised") => check_compromised_lifecycle(entry, anchor_ms, reasons),
        Some("superseded") => {
            if entry.compromise_effective_at.is_some() {
                reasons.push(
                    "superseded key record must not specify compromiseEffectiveAt".to_string(),
                );
                return;
            }
            match entry
                .revoked_at
                .as_deref()
                .and_then(parse_strict_iso_utc_ms)
            {
                Some(rev_ms) if anchor_ms >= rev_ms => {
                    reasons.push("signing key was already superseded at anchor time".to_string());
                }
                Some(_) => {}
                None => reasons.push("invalid revokedAt timestamp for superseded key".to_string()),
            }
        }
        _ => reasons
            .push("key revocation record missing explicit valid revocationReason".to_string()),
    }
}

fn verify_signature_bytes(
    entry: &KeyRegistryEntry,
    packet: &AuditPacket,
    signing_payload: &[u8],
) -> bool {
    let expected_encoding = if entry.algorithm == "ES256" {
        "asn1-der"
    } else if entry.algorithm == "Ed25519" {
        "raw-64"
    } else {
        return false;
    };
    if packet.signature_algorithm != entry.algorithm
        || packet.signature_encoding != expected_encoding
    {
        return false;
    }
    let Ok(sig_bytes) = BASE64_STD.decode(packet.signature_base64.as_bytes()) else {
        return false;
    };
    if BASE64_STD.encode(&sig_bytes) != packet.signature_base64 {
        return false;
    }

    if entry.algorithm == "ES256" {
        let Ok(verifying_key) = P256VerifyingKey::from_public_key_pem(&entry.public_key_pem) else {
            return false;
        };
        let Ok(signature) = DerSignature::from_bytes(&sig_bytes) else {
            return false;
        };
        verifying_key.verify(signing_payload, &signature).is_ok()
    } else {
        let Ok(verifying_key) = Ed25519VerifyingKey::from_public_key_pem(&entry.public_key_pem)
        else {
            return false;
        };
        let Ok(raw_sig): Result<[u8; 64], _> = sig_bytes.try_into() else {
            return false;
        };
        let signature = Ed25519Signature::from_bytes(&raw_sig);
        verifying_key
            .verify_strict(signing_payload, &signature)
            .is_ok()
    }
}

fn validate_trusted_checkpoint(
    trusted: &TrustedCheckpoint,
    allow_local_dev_trust: bool,
    reasons: &mut Vec<String>,
) -> Option<i64> {
    let normalized_network_id = trusted.network_id.trim().to_ascii_lowercase();
    match trusted.trust_profile.as_str() {
        "finalized-network" => {}
        "local-undeployed-dev" => {
            if !allow_local_dev_trust {
                reasons.push(
                    "local-undeployed-dev trust profile requires explicit --allow-local-dev-trust"
                        .to_string(),
                );
            }
        }
        "testnet-dev" => {
            if !allow_local_dev_trust {
                reasons.push(
                    "testnet-dev trust profile requires explicit --allow-local-dev-trust"
                        .to_string(),
                );
            }
            if normalized_network_id == "mainnet" {
                reasons.push("testnet-dev trust profile is forbidden on mainnet".to_string());
            } else if normalized_network_id == "undeployed" {
                reasons.push(
                    "testnet-dev trust profile cannot be used for undeployed; use local-undeployed-dev"
                        .to_string(),
                );
            }
        }
        other => reasons.push(format!(
            "unsupported trustedCheckpoint.trustProfile: {other}"
        )),
    }
    if trusted.network_id.trim().is_empty() {
        reasons.push("trustedCheckpoint.networkId must be non-empty".to_string());
    }
    if trusted.contract_address.trim().is_empty() {
        reasons.push("trustedCheckpoint.contractAddress must be non-empty".to_string());
    }
    if trusted.tx_id.trim().is_empty() {
        reasons.push("trustedCheckpoint.txId must be non-empty".to_string());
    }
    if trusted.batch_sequence < 1 || trusted.batch_sequence > MAX_SAFE_JSON_INT {
        reasons
            .push("trustedCheckpoint.batchSequence must be in [1, 9007199254740991]".to_string());
    }
    if trusted.block_height > MAX_SAFE_JSON_INT {
        reasons.push("trustedCheckpoint.blockHeight must be in [0, 9007199254740991]".to_string());
    }
    if sha256::from_hex(&trusted.merkle_root).is_err() {
        reasons.push("trustedCheckpoint.merkleRoot must be 64 lowercase hex chars".to_string());
    }
    if sha256::from_hex(&trusted.verifier_key_hash).is_err() {
        reasons
            .push("trustedCheckpoint.verifierKeyHash must be 64 lowercase hex chars".to_string());
    }
    let anchored_ms = parse_strict_iso_utc_ms(&trusted.anchored_at);
    if anchored_ms.is_none() {
        reasons.push("invalid trustedCheckpoint.anchoredAt UTC ISO-8601 timestamp".to_string());
    }
    let finalized_ms = parse_strict_iso_utc_ms(&trusted.finalized_at);
    if finalized_ms.is_none() {
        reasons.push("invalid trustedCheckpoint.finalizedAt UTC ISO-8601 timestamp".to_string());
    }
    if let (Some(anc), Some(fin)) = (anchored_ms, finalized_ms)
        && anc > fin
    {
        reasons.push("trustedCheckpoint.anchoredAt cannot exceed finalizedAt".to_string());
    }
    finalized_ms
}

fn validate_claims_fields(claims_obj: &serde_json::Map<String, Value>, reasons: &mut Vec<String>) {
    for field in [
        "tenantCommitment",
        "policyCommitment",
        "modelCommitment",
        "redactionCommitment",
        "evidenceDigest",
    ] {
        let valid = claims_obj
            .get(field)
            .and_then(Value::as_str)
            .is_some_and(|raw| sha256::from_hex(raw).is_ok());
        if !valid {
            reasons.push(format!(
                "claims.{field} must be 64 lowercase hex characters"
            ));
        }
    }
    for field in [
        "runId",
        "signerId",
        "keyId",
        "keyVersion",
        "authorizationRef",
    ] {
        let valid = claims_obj
            .get(field)
            .and_then(Value::as_str)
            .is_some_and(|raw| !raw.trim().is_empty());
        if !valid {
            reasons.push(format!("claims.{field} must be a non-empty string"));
        }
    }
    if let Some(approval) = claims_obj.get("humanApprovalRef")
        && approval.as_str().is_none_or(|raw| raw.trim().is_empty())
    {
        reasons.push("claims.humanApprovalRef must be a non-empty string".to_string());
    }
    let issued_at_ok = claims_obj
        .get("issuedAt")
        .and_then(Value::as_str)
        .and_then(parse_strict_iso_utc_ms)
        .is_some();
    if !issued_at_ok {
        reasons.push("invalid claims.issuedAt UTC ISO-8601 timestamp".to_string());
    }
}

fn check_checkpoint_binding(
    packet_anchor: &TrustedCheckpoint,
    trusted: &TrustedCheckpoint,
    reasons: &mut Vec<String>,
) {
    if packet_anchor.network_id != trusted.network_id {
        reasons.push("anchor.networkId does not match trusted checkpoint".to_string());
    }
    if packet_anchor.trust_profile != trusted.trust_profile {
        reasons.push("anchor.trustProfile does not match trusted checkpoint".to_string());
    }
    if packet_anchor.contract_address != trusted.contract_address {
        reasons.push("anchor.contractAddress does not match trusted checkpoint".to_string());
    }
    if packet_anchor.batch_sequence != trusted.batch_sequence {
        reasons.push("anchor.batchSequence does not match trusted checkpoint".to_string());
    }
    if packet_anchor.merkle_root != trusted.merkle_root {
        reasons.push("anchor.merkleRoot does not match trusted checkpoint".to_string());
    }
    if packet_anchor.anchored_at != trusted.anchored_at {
        reasons.push("anchor.anchoredAt does not match trusted checkpoint".to_string());
    }
    if packet_anchor.finalized_at != trusted.finalized_at {
        reasons.push("anchor.finalizedAt does not match trusted checkpoint".to_string());
    }
    if packet_anchor.block_height != trusted.block_height {
        reasons.push("anchor.blockHeight does not match trusted checkpoint".to_string());
    }
    if packet_anchor.tx_id != trusted.tx_id {
        reasons.push("anchor.txId does not match trusted checkpoint".to_string());
    }
    if packet_anchor.verifier_key_hash != trusted.verifier_key_hash {
        reasons.push("anchor.verifierKeyHash does not match trusted checkpoint".to_string());
    }
}

fn verify_merkle_proof_against_trusted(
    packet: &AuditPacket,
    canonical_claims: &str,
    trusted_root_hex: &str,
    reasons: &mut Vec<String>,
) {
    if packet.merkle_proof.schema_version != "seraph.merkle-proof/v1" {
        reasons.push("unsupported merkleProof schemaVersion".to_string());
        return;
    }
    let expected_leaf = merkle::hash_leaf(canonical_claims.as_bytes());
    let expected_leaf_hex = sha256::to_hex(&expected_leaf);
    if packet.merkle_proof.leaf_hash != expected_leaf_hex {
        reasons.push("merkleProof.leafHash does not match canonical claims".to_string());
    }
    if packet.merkle_proof.root != trusted_root_hex {
        reasons.push("merkleProof.root does not match trusted checkpoint root".to_string());
    }
    let Ok(trusted_root) = sha256::from_hex(trusted_root_hex) else {
        reasons.push("trustedCheckpoint.merkleRoot is not 64 lowercase hex chars".to_string());
        return;
    };
    let mut parsed_steps = Vec::with_capacity(packet.merkle_proof.steps.len());
    for step in &packet.merkle_proof.steps {
        let side = match step.position.as_str() {
            "left" => merkle::Side::Left,
            "right" => merkle::Side::Right,
            _ => {
                reasons.push("invalid merkle proof step position".to_string());
                return;
            }
        };
        let Ok(hash) = sha256::from_hex(&step.hash) else {
            reasons.push("invalid merkle proof step hash".to_string());
            return;
        };
        parsed_steps.push(merkle::ProofStep { side, hash });
    }
    if packet.merkle_proof.tree_size == 0
        || packet.merkle_proof.tree_size > MAX_SAFE_JSON_INT
        || packet.merkle_proof.leaf_index > MAX_SAFE_JSON_INT
    {
        reasons.push("merkleProof index/size must be safe JSON integers".to_string());
        return;
    }
    if !merkle::verify_inclusion(
        expected_leaf,
        trusted_root,
        packet.merkle_proof.leaf_index,
        packet.merkle_proof.tree_size,
        &parsed_steps,
    ) {
        reasons.push("merkle inclusion proof failed verification".to_string());
    }
}

pub fn verify_audit_packet(
    packet: &AuditPacket,
    key_registry: &[KeyRegistryEntry],
    trusted: &TrustedCheckpoint,
    allow_local_dev_trust: bool,
) -> VerificationOutcome {
    let mut reasons = Vec::new();
    if packet.schema_version != "seraph.audit-packet/v1" {
        reasons.push("unsupported audit packet schemaVersion".to_string());
    }
    if packet.batch_status != "finalized" {
        reasons.push("audit packet batchStatus must be finalized".to_string());
    }
    if packet.batch_id.trim().is_empty() || packet.attestation_id.trim().is_empty() {
        reasons.push("audit packet batchId and attestationId must be non-empty".to_string());
    }

    let finalized_ms = validate_trusted_checkpoint(trusted, allow_local_dev_trust, &mut reasons);
    check_checkpoint_binding(&packet.anchor, trusted, &mut reasons);

    let Some(claims_obj) = packet.claims.as_object() else {
        reasons.push("claims must be a JSON object".to_string());
        return VerificationOutcome { ok: false, reasons };
    };
    validate_claims_fields(claims_obj, &mut reasons);

    let canonical_claims = match jcs::canonicalize(&packet.claims) {
        Ok(val) => val,
        Err(err) => {
            reasons.push(format!("claims canonicalization failed: {err}"));
            return VerificationOutcome { ok: false, reasons };
        }
    };

    let key_id = claims_obj.get("keyId").and_then(Value::as_str);
    let key_version = claims_obj.get("keyVersion").and_then(Value::as_str);
    let matches: Vec<&KeyRegistryEntry> = match (key_id, key_version) {
        (Some(kid), Some(kver)) if !kid.trim().is_empty() && !kver.trim().is_empty() => {
            key_registry
                .iter()
                .filter(|entry| entry.key_id == kid && entry.key_version == kver)
                .collect()
        }
        _ => Vec::new(),
    };

    if matches.is_empty() {
        reasons.push("matching keyId/keyVersion not found in trusted key registry".to_string());
    } else if matches.len() > 1 {
        reasons.push("duplicate keyId/keyVersion entries in trusted key registry".to_string());
    } else {
        let entry = matches[0];
        let is_non_prod_dev_profile = trusted.trust_profile == "local-undeployed-dev"
            || trusted.trust_profile == "testnet-dev";
        if entry.protection_level.as_deref() == Some("LOCAL_DEV_SOFTWARE")
            && (!allow_local_dev_trust || !is_non_prod_dev_profile)
        {
            reasons.push(
                "LOCAL_DEV_SOFTWARE signing key requires local-undeployed-dev or testnet-dev trustProfile and explicit --allow-local-dev-trust"
                    .to_string(),
            );
        }
        if entry.algorithm != packet.signature_algorithm {
            reasons.push("signatureAlgorithm does not match key registry algorithm".to_string());
        }
        if let Some(ms) = finalized_ms {
            check_key_lifecycle(entry, ms, &mut reasons);
        }
        let mut signing_payload =
            Vec::with_capacity(EVIDENCE_DOMAIN.len() + canonical_claims.len());
        signing_payload.extend_from_slice(EVIDENCE_DOMAIN);
        signing_payload.extend_from_slice(canonical_claims.as_bytes());
        if !verify_signature_bytes(entry, packet, &signing_payload) {
            reasons.push("cryptographic signature verification failed".to_string());
        }
    }

    verify_merkle_proof_against_trusted(
        packet,
        &canonical_claims,
        &trusted.merkle_root,
        &mut reasons,
    );
    VerificationOutcome {
        ok: reasons.is_empty(),
        reasons,
    }
}

fn read_bounded_utf8(path: &Path, label: &str) -> Result<String, String> {
    let file = File::open(path).map_err(|err| format!("failed to read {label} file: {err}"))?;
    let mut buf = Vec::new();
    file.take(MAX_INPUT_BYTES + 1)
        .read_to_end(&mut buf)
        .map_err(|err| format!("failed to read {label} file: {err}"))?;
    if buf.len() as u64 > MAX_INPUT_BYTES {
        return Err(format!(
            "{label} file exceeds maximum allowed size ({MAX_INPUT_BYTES} bytes)"
        ));
    }
    String::from_utf8(buf).map_err(|err| format!("{label} file is not valid UTF-8: {err}"))
}

fn parse_key_registry_json(raw: &str) -> Result<Vec<KeyRegistryEntry>, String> {
    let value: Value =
        serde_json::from_str(raw).map_err(|err| format!("invalid key registry JSON: {err}"))?;
    match value {
        Value::Array(_) => serde_json::from_value(value)
            .map_err(|err| format!("invalid key registry array: {err}")),
        Value::Object(mut map) => {
            let Some(signers) = map.remove("signers") else {
                return Err("key registry object must contain a \"signers\" array".to_string());
            };
            if !map.is_empty() {
                return Err(
                    "key registry wrapper object contains unexpected top-level fields".to_string(),
                );
            }
            serde_json::from_value(signers)
                .map_err(|err| format!("invalid key registry \"signers\" array: {err}"))
        }
        _ => Err("key registry JSON must be an array or {\"signers\": [...]} object".to_string()),
    }
}

fn parse_checkpoint_json(raw: &str) -> Result<TrustedCheckpoint, String> {
    let value: Value =
        serde_json::from_str(raw).map_err(|err| format!("invalid checkpoint JSON: {err}"))?;
    match value {
        Value::Object(mut map) if map.contains_key("anchor") => {
            let anchor = map
                .remove("anchor")
                .ok_or_else(|| "missing anchor field".to_string())?;
            serde_json::from_value(anchor)
                .map_err(|err| format!("invalid wrapped checkpoint \"anchor\": {err}"))
        }
        Value::Object(_) => {
            serde_json::from_value(value).map_err(|err| format!("invalid checkpoint JSON: {err}"))
        }
        _ => Err(
            "checkpoint JSON must be a checkpoint object or batch response containing \"anchor\""
                .to_string(),
        ),
    }
}

pub fn load_and_verify_files(
    packet_path: &Path,
    registry_path: &Path,
    checkpoint_path: &Path,
    allow_local_dev_trust: bool,
) -> Result<VerificationOutcome, String> {
    let packet_raw = read_bounded_utf8(packet_path, "packet")?;
    let registry_raw = read_bounded_utf8(registry_path, "key registry")?;
    let checkpoint_raw = read_bounded_utf8(checkpoint_path, "checkpoint")?;

    let packet: AuditPacket =
        serde_json::from_str(&packet_raw).map_err(|err| format!("invalid packet JSON: {err}"))?;
    let keys = parse_key_registry_json(&registry_raw)?;
    let checkpoint = parse_checkpoint_json(&checkpoint_raw)?;

    Ok(verify_audit_packet(
        &packet,
        &keys,
        &checkpoint,
        allow_local_dev_trust,
    ))
}
