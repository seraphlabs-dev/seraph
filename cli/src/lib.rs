mod jcs;
mod merkle;
mod sha256;
mod verify_packet;

use std::env;
use std::path::PathBuf;
use std::process::ExitCode;

enum CliOutcome {
    Success(String),
    VerifyFailed(String),
    UsageError(String),
}

fn usage_text() -> String {
    format!(
        "seraph {}\nUsage:\n  seraph --help | -h\n  seraph --version | -V\n  seraph verify --packet <file> --key-registry <file> --checkpoint <file> [--allow-local-dev-trust]\n  seraph hash-leaf <canonical-json>\n  seraph verify-merkle <leaf-hex> <expected-root-hex> <leaf-index> <tree-size> [left|right:<hash>]...",
        env!("CARGO_PKG_VERSION")
    )
}

fn run(args: &[String]) -> CliOutcome {
    match args.first().map(String::as_str) {
        Some("--help" | "-h") if args.len() == 1 => CliOutcome::Success(usage_text()),
        Some("--version" | "-V") if args.len() == 1 => {
            CliOutcome::Success(format!("seraph {}", env!("CARGO_PKG_VERSION")))
        }
        Some("verify") => run_verify_packet(&args[1..]),
        Some("hash-leaf") if args.len() == 2 => {
            CliOutcome::Success(sha256::to_hex(&merkle::hash_leaf(args[1].as_bytes())))
        }
        Some("verify-merkle") => run_verify_merkle(&args[1..]),
        _ => CliOutcome::UsageError("invalid command or arguments".to_string()),
    }
}

fn parse_path_flag(
    flag: &str,
    slot: &mut Option<PathBuf>,
    next_val: Option<&String>,
) -> Result<(), String> {
    if slot.is_some() {
        return Err(format!("duplicate {flag} option"));
    }
    let Some(val) = next_val else {
        return Err(format!("{flag} requires a file path"));
    };
    if val.trim().is_empty() || val.starts_with("--") {
        return Err(format!("{flag} requires a valid file path (got \"{val}\")"));
    }
    *slot = Some(PathBuf::from(val));
    Ok(())
}

fn run_verify_packet(args: &[String]) -> CliOutcome {
    let mut packet_path: Option<PathBuf> = None;
    let mut registry_path: Option<PathBuf> = None;
    let mut checkpoint_path: Option<PathBuf> = None;
    let mut allow_local_dev_trust = false;

    let mut idx = 0;
    while idx < args.len() {
        match args[idx].as_str() {
            "--packet" => {
                if let Err(err) = parse_path_flag("--packet", &mut packet_path, args.get(idx + 1)) {
                    return CliOutcome::UsageError(err);
                }
                idx += 2;
            }
            "--key-registry" => {
                if let Err(err) =
                    parse_path_flag("--key-registry", &mut registry_path, args.get(idx + 1))
                {
                    return CliOutcome::UsageError(err);
                }
                idx += 2;
            }
            "--checkpoint" => {
                if let Err(err) =
                    parse_path_flag("--checkpoint", &mut checkpoint_path, args.get(idx + 1))
                {
                    return CliOutcome::UsageError(err);
                }
                idx += 2;
            }
            "--allow-local-dev-trust" => {
                if allow_local_dev_trust {
                    return CliOutcome::UsageError(
                        "duplicate --allow-local-dev-trust option".to_string(),
                    );
                }
                allow_local_dev_trust = true;
                idx += 1;
            }
            other => {
                return CliOutcome::UsageError(format!("unknown verify option: {other}"));
            }
        }
    }

    let (Some(pkt), Some(reg), Some(cp)) = (packet_path, registry_path, checkpoint_path) else {
        return CliOutcome::UsageError(
            "verify requires --packet, --key-registry, and --checkpoint".to_string(),
        );
    };

    match verify_packet::load_and_verify_files(&pkt, &reg, &cp, allow_local_dev_trust) {
        Ok(outcome) if outcome.ok => CliOutcome::Success("VERIFIED".to_string()),
        Ok(outcome) => {
            CliOutcome::VerifyFailed(format!("FAILED:\n- {}", outcome.reasons.join("\n- ")))
        }
        Err(err) => CliOutcome::VerifyFailed(format!("FAILED: {err}")),
    }
}

fn run_verify_merkle(args: &[String]) -> CliOutcome {
    if args.len() < 4 {
        return CliOutcome::UsageError(
            "verify-merkle requires <leaf-hex> <expected-root-hex> <leaf-index> <tree-size>"
                .to_string(),
        );
    }
    let leaf = match sha256::from_hex(&args[0]) {
        Ok(val) => val,
        Err(err) => return CliOutcome::UsageError(err),
    };
    let root = match sha256::from_hex(&args[1]) {
        Ok(val) => val,
        Err(err) => return CliOutcome::UsageError(err),
    };
    let Ok(leaf_index) = args[2].parse::<u64>() else {
        return CliOutcome::UsageError("invalid <leaf-index>".to_string());
    };
    let Ok(tree_size) = args[3].parse::<u64>() else {
        return CliOutcome::UsageError("invalid <tree-size>".to_string());
    };
    let steps = match args[4..]
        .iter()
        .map(|raw| merkle::parse_step(raw))
        .collect::<Result<Vec<_>, _>>()
    {
        Ok(val) => val,
        Err(err) => return CliOutcome::UsageError(err),
    };
    if merkle::verify_inclusion(leaf, root, leaf_index, tree_size, &steps) {
        CliOutcome::Success("VERIFIED".to_string())
    } else {
        CliOutcome::VerifyFailed(
            "FAILED: Merkle inclusion proof does not match expected root/index/size".to_string(),
        )
    }
}

pub fn run_cli() -> ExitCode {
    let mut args = Vec::new();
    for raw in env::args_os().skip(1) {
        let Ok(text) = raw.into_string() else {
            eprintln!("error: non-UTF-8 CLI argument is not supported");
            return ExitCode::FAILURE;
        };
        args.push(text);
    }
    match run(&args) {
        CliOutcome::Success(msg) => {
            println!("{msg}");
            ExitCode::SUCCESS
        }
        CliOutcome::VerifyFailed(msg) => {
            eprintln!("{msg}");
            ExitCode::FAILURE
        }
        CliOutcome::UsageError(err) => {
            eprintln!("error: {err}");
            eprintln!("{}", usage_text());
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD as BASE64_STD;
    use p256::ecdsa::{DerSignature, SigningKey, signature::Signer as _};
    use p256::pkcs8::EncodePublicKey as _;
    use serde_json::json;

    use super::{CliOutcome, jcs, merkle, run, sha256, verify_packet};

    fn build_signed_p256_fixture() -> (
        verify_packet::AuditPacket,
        Vec<verify_packet::KeyRegistryEntry>,
        verify_packet::TrustedCheckpoint,
    ) {
        let secret_bytes = [7u8; 32];
        let signing_key = SigningKey::from_bytes((&secret_bytes).into()).expect("valid P-256 key");
        let public_key_pem = signing_key
            .verifying_key()
            .to_public_key_pem(p256::pkcs8::LineEnding::LF)
            .expect("SPKI PEM");

        let claims = json!({
            "tenantCommitment": "aa".repeat(32),
            "runId": "run-rust-001",
            "policyCommitment": "bb".repeat(32),
            "modelCommitment": "cc".repeat(32),
            "redactionCommitment": "dd".repeat(32),
            "evidenceDigest": "ee".repeat(32),
            "signerId": "rust-test-signer",
            "keyId": "p256-key-1",
            "keyVersion": "v1",
            "authorizationRef": "auth-rust-001",
            "issuedAt": "2026-12-02T19:00:00Z"
        });
        let canonical = jcs::canonicalize(&claims).expect("canonical claims");
        let mut signing_payload = b"seraph:v1:evidence\0".to_vec();
        signing_payload.extend_from_slice(canonical.as_bytes());
        let sig: DerSignature = signing_key.sign(&signing_payload);
        let sig_b64 = BASE64_STD.encode(sig.as_bytes());
        let leaf_hex = sha256::to_hex(&merkle::hash_leaf(canonical.as_bytes()));
        let vk_hash = "ff".repeat(32);

        let checkpoint_json = json!({
            "networkId": "undeployed",
            "trustProfile": "local-undeployed-dev",
            "contractAddress": "12".repeat(32),
            "batchSequence": 1,
            "merkleRoot": leaf_hex,
            "anchoredAt": "2026-12-02T19:05:00Z",
            "finalizedAt": "2026-12-02T19:05:18Z",
            "blockHeight": 15,
            "txId": "34".repeat(32),
            "verifierKeyHash": vk_hash
        });
        let packet_json = json!({
            "schemaVersion": "seraph.audit-packet/v1",
            "batchId": "batch_rust_1",
            "batchStatus": "finalized",
            "attestationId": "att_rust_1",
            "claims": claims,
            "signatureAlgorithm": "ES256",
            "signatureEncoding": "asn1-der",
            "signatureBase64": sig_b64,
            "merkleProof": {
                "schemaVersion": "seraph.merkle-proof/v1",
                "leafHash": leaf_hex,
                "leafIndex": 0,
                "treeSize": 1,
                "root": leaf_hex,
                "steps": []
            },
            "anchor": checkpoint_json
        });
        let registry_json = json!([
            {
                "keyId": "p256-key-1",
                "keyVersion": "v1",
                "algorithm": "ES256",
                "publicKeyPem": public_key_pem,
                "validFrom": "2026-01-01T00:00:00Z"
            }
        ]);
        (
            serde_json::from_value(packet_json).expect("parse packet"),
            serde_json::from_value(registry_json).expect("parse registry"),
            serde_json::from_value(checkpoint_json).expect("parse checkpoint"),
        )
    }

    #[test]
    fn verifies_valid_merkle_proof_and_rejects_spoofed_index_size_and_side() {
        let leaf0 = merkle::hash_leaf(br#"{"run":"r0"}"#);
        let leaf1 = merkle::hash_leaf(br#"{"run":"r1"}"#);
        let root = merkle::hash_node(&leaf0, &leaf1);

        assert_eq!(
            sha256::to_hex(&leaf0),
            "709055bd17769d8d20bf2f78c037e413cf67ee00c58724d58a210073354ddd8d"
        );
        assert_eq!(
            sha256::to_hex(&leaf1),
            "ff182e44d54c8da28656cd39d0d0bb3651efd23eddda69525de6c878cfdd539c"
        );
        assert_eq!(
            sha256::to_hex(&root),
            "a9ed0e740b5c960e1889c7172871ce5f8e898586b4ee02338379344e38612f81"
        );

        let ok = run(&[
            "verify-merkle".to_string(),
            sha256::to_hex(&leaf0),
            sha256::to_hex(&root),
            "0".to_string(),
            "2".to_string(),
            format!("right:{}", sha256::to_hex(&leaf1)),
        ]);
        assert!(matches!(ok, CliOutcome::Success(ref m) if m == "VERIFIED"));

        let zero_step_spoof = run(&[
            "verify-merkle".to_string(),
            sha256::to_hex(&leaf0),
            sha256::to_hex(&leaf0),
            "0".to_string(),
            "2".to_string(),
        ]);
        assert!(matches!(zero_step_spoof, CliOutcome::VerifyFailed(_)));

        let bad_side = run(&[
            "verify-merkle".to_string(),
            sha256::to_hex(&leaf0),
            sha256::to_hex(&root),
            "0".to_string(),
            "2".to_string(),
            format!("left:{}", sha256::to_hex(&leaf1)),
        ]);
        assert!(matches!(bad_side, CliOutcome::VerifyFailed(_)));

        assert!(matches!(
            run(&["--help".to_string()]),
            CliOutcome::Success(_)
        ));
        assert!(matches!(
            run(&["--version".to_string(), "extra".to_string()]),
            CliOutcome::UsageError(_)
        ));
    }

    #[test]
    fn verifies_p256_audit_packet_and_enforces_independent_trust_controls() {
        let (packet, registry, checkpoint) = build_signed_p256_fixture();

        assert!(!verify_packet::verify_audit_packet(&packet, &registry, &checkpoint, false).ok);
        let ok = verify_packet::verify_audit_packet(&packet, &registry, &checkpoint, true);
        assert!(ok.ok, "unexpected reasons: {:?}", ok.reasons);

        let mut wrong_cp = verify_packet::TrustedCheckpoint {
            network_id: "preprod".to_string(),
            trust_profile: checkpoint.trust_profile.clone(),
            contract_address: checkpoint.contract_address.clone(),
            batch_sequence: checkpoint.batch_sequence,
            merkle_root: checkpoint.merkle_root.clone(),
            anchored_at: checkpoint.anchored_at.clone(),
            finalized_at: checkpoint.finalized_at.clone(),
            block_height: checkpoint.block_height,
            tx_id: checkpoint.tx_id.clone(),
            verifier_key_hash: checkpoint.verifier_key_hash.clone(),
        };
        assert!(!verify_packet::verify_audit_packet(&packet, &registry, &wrong_cp, true).ok);
        wrong_cp.network_id = "undeployed".to_string();
        wrong_cp.verifier_key_hash = "00".repeat(32);
        assert!(!verify_packet::verify_audit_packet(&packet, &registry, &wrong_cp, true).ok);

        let compromised_registry = vec![verify_packet::KeyRegistryEntry {
            key_id: registry[0].key_id.clone(),
            key_version: registry[0].key_version.clone(),
            algorithm: registry[0].algorithm.clone(),
            public_key_pem: registry[0].public_key_pem.clone(),
            valid_from: registry[0].valid_from.clone(),
            revoked_at: Some("2026-12-02T19:06:00Z".to_string()),
            revocation_reason: Some("compromised".to_string()),
            compromise_effective_at: Some("2026-12-02T19:00:00Z".to_string()),
            protection_level: None,
        }];
        assert!(
            !verify_packet::verify_audit_packet(&packet, &compromised_registry, &checkpoint, true)
                .ok
        );
    }

    #[test]
    fn enforces_jcs_rfc8785_numbers_strict_iso_and_hardened_trust_controls() {
        // RFC 8785 §3.2.2.3 ES6 Number::toString parity vectors + UTF-16 key ordering.
        let jcs_val: serde_json::Value = serde_json::from_str(
            r#"{"z":1.0,"negZero":-0.0,"e20":1e20,"e21":1e21,"em6":1e-6,"em7":1e-7,"big":9007199254740993}"#,
        )
        .expect("parse jcs fixture");
        assert_eq!(
            jcs::canonicalize(&jcs_val).expect("canonicalize"),
            r#"{"big":9007199254740992,"e20":100000000000000000000,"e21":1e+21,"em6":0.000001,"em7":1e-7,"negZero":0,"z":1}"#
        );
        // UTF-16 code unit ordering: U+10000 (surrogate 0xD800) sorts BEFORE U+E000.
        let utf16_val = json!({ "\u{E000}": 1, "\u{10000}": 2 });
        assert_eq!(
            jcs::canonicalize(&utf16_val).expect("utf16 sort"),
            "{\"\u{10000}\":2,\"\u{E000}\":1}"
        );

        // Strict ISO-8601 UTC rejects negative/signed/bad-width fields.
        assert!(verify_packet::parse_strict_iso_utc_ms("2026-12-02T19:05:18Z").is_some());
        assert!(verify_packet::parse_strict_iso_utc_ms("2026-12-02T-1:-2:-3Z").is_none());
        assert!(verify_packet::parse_strict_iso_utc_ms("2026-+1-+1T00:00:00Z").is_none());
        assert!(verify_packet::parse_strict_iso_utc_ms("2026-1-001T1:2:0003Z").is_none());

        // Unknown trustProfile fails closed (P0); LOCAL_DEV_SOFTWARE fails under finalized-network (P1);
        // anchoredAt > finalizedAt fails (P1); revokedAt < compromiseEffectiveAt fails (P1).
        let (mut packet, mut registry, mut checkpoint) = build_signed_p256_fixture();
        packet.anchor.trust_profile = "unknown-profile".to_string();
        checkpoint.trust_profile = "unknown-profile".to_string();
        assert!(!verify_packet::verify_audit_packet(&packet, &registry, &checkpoint, true).ok);

        packet.anchor.trust_profile = "finalized-network".to_string();
        checkpoint.trust_profile = "finalized-network".to_string();
        registry[0].protection_level = Some("LOCAL_DEV_SOFTWARE".to_string());
        assert!(!verify_packet::verify_audit_packet(&packet, &registry, &checkpoint, true).ok);

        registry[0].protection_level = Some("AWS_KMS".to_string());
        assert!(verify_packet::verify_audit_packet(&packet, &registry, &checkpoint, false).ok);

        packet.anchor.anchored_at = "2026-12-02T19:10:00Z".to_string();
        checkpoint.anchored_at = "2026-12-02T19:10:00Z".to_string();
        assert!(!verify_packet::verify_audit_packet(&packet, &registry, &checkpoint, false).ok);

        packet.anchor.anchored_at = "2026-12-02T19:05:00Z".to_string();
        checkpoint.anchored_at = "2026-12-02T19:05:00Z".to_string();
        registry[0].revocation_reason = Some("compromised".to_string());
        registry[0].revoked_at = Some("2026-12-02T19:00:00Z".to_string());
        registry[0].compromise_effective_at = Some("2026-12-02T19:30:00Z".to_string());
        assert!(!verify_packet::verify_audit_packet(&packet, &registry, &checkpoint, false).ok);
    }

    fn build_ed25519_fixture_json() -> (serde_json::Value, serde_json::Value, serde_json::Value) {
        use ed25519_dalek::{Signer as _, SigningKey as EdSigningKey};
        use p256::pkcs8::EncodePublicKey as _;

        let ed_sk = EdSigningKey::from_bytes(&[9u8; 32]);
        let ed_pem = ed_sk
            .verifying_key()
            .to_public_key_pem(p256::pkcs8::LineEnding::LF)
            .expect("Ed25519 SPKI PEM");
        let claims = json!({
            "tenantCommitment": "11".repeat(32),
            "runId": "run-ed-001",
            "policyCommitment": "22".repeat(32),
            "modelCommitment": "33".repeat(32),
            "redactionCommitment": "44".repeat(32),
            "evidenceDigest": "55".repeat(32),
            "signerId": "ed-signer",
            "keyId": "ed-key-1",
            "keyVersion": "v1",
            "authorizationRef": "auth-ed-1",
            "issuedAt": "2026-12-02T19:00:00Z"
        });
        let canonical = jcs::canonicalize(&claims).expect("canonical");
        let mut payload = b"seraph:v1:evidence\0".to_vec();
        payload.extend_from_slice(canonical.as_bytes());
        let sig = ed_sk.sign(&payload);
        let sig_b64 = BASE64_STD.encode(sig.to_bytes());
        let leaf_hex = sha256::to_hex(&merkle::hash_leaf(canonical.as_bytes()));
        let cp = json!({
            "networkId": "preprod",
            "trustProfile": "finalized-network",
            "contractAddress": "ab".repeat(32),
            "batchSequence": 1,
            "merkleRoot": leaf_hex,
            "anchoredAt": "2026-12-02T19:05:00Z",
            "finalizedAt": "2026-12-02T19:05:18Z",
            "blockHeight": 12,
            "txId": "cd".repeat(32),
            "verifierKeyHash": "ff".repeat(32)
        });
        let pkt = json!({
            "schemaVersion": "seraph.audit-packet/v1",
            "batchId": "batch_ed_1",
            "batchStatus": "finalized",
            "attestationId": "att_ed_1",
            "claims": claims,
            "signatureAlgorithm": "Ed25519",
            "signatureEncoding": "raw-64",
            "signatureBase64": sig_b64,
            "merkleProof": {
                "schemaVersion": "seraph.merkle-proof/v1",
                "leafHash": leaf_hex,
                "leafIndex": 0,
                "treeSize": 1,
                "root": leaf_hex,
                "steps": []
            },
            "anchor": cp
        });
        let wrapped_reg = json!({
            "signers": [{
                "keyId": "ed-key-1",
                "keyVersion": "v1",
                "algorithm": "Ed25519",
                "publicKeyPem": ed_pem,
                "validFrom": "2026-01-01T00:00:00Z"
            }]
        });
        (pkt, wrapped_reg, cp)
    }

    #[test]
    fn verifies_ed25519_packet_files_and_rejects_duplicate_cli_flags() {
        let (pkt, wrapped_reg, cp) = build_ed25519_fixture_json();
        let dir = std::env::temp_dir().join(format!("seraph-rust-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let pkt_path = dir.join("packet.json");
        let reg_path = dir.join("registry.json");
        let cp_path = dir.join("checkpoint.json");
        std::fs::write(&pkt_path, serde_json::to_string(&pkt).expect("ser pkt")).expect("write");
        std::fs::write(
            &reg_path,
            serde_json::to_string(&wrapped_reg).expect("ser reg"),
        )
        .expect("write");
        std::fs::write(
            &cp_path,
            serde_json::to_string(&json!({ "anchor": cp })).expect("ser cp"),
        )
        .expect("write");

        let ok = run(&[
            "verify".to_string(),
            "--packet".to_string(),
            pkt_path.display().to_string(),
            "--key-registry".to_string(),
            reg_path.display().to_string(),
            "--checkpoint".to_string(),
            cp_path.display().to_string(),
        ]);
        assert!(matches!(ok, CliOutcome::Success(ref m) if m == "VERIFIED"));

        let dup = run(&[
            "verify".to_string(),
            "--packet".to_string(),
            pkt_path.display().to_string(),
            "--packet".to_string(),
            pkt_path.display().to_string(),
            "--key-registry".to_string(),
            reg_path.display().to_string(),
            "--checkpoint".to_string(),
            cp_path.display().to_string(),
        ]);
        assert!(matches!(dup, CliOutcome::UsageError(_)));

        let missing_val = run(&[
            "verify".to_string(),
            "--packet".to_string(),
            "--allow-local-dev-trust".to_string(),
            "--key-registry".to_string(),
            reg_path.display().to_string(),
            "--checkpoint".to_string(),
            cp_path.display().to_string(),
        ]);
        assert!(matches!(missing_val, CliOutcome::UsageError(_)));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn enforces_rfc8785_appendix_b_raw_json_and_checkpoint_safe_int_bounds() {
        // RFC 8785 Appendix B finite boundary vectors parsed from raw JSON (float_roundtrip).
        let vectors: &[(&str, &str)] = &[
            ("0.0", "0"),
            ("-0.0", "0"),
            ("5e-324", "5e-324"),
            ("2.225073858507201e-308", "2.225073858507201e-308"),
            ("2.2250738585072014e-308", "2.2250738585072014e-308"),
            ("0.00000099999999999999995", "0.000001"),
            ("9.999999999999997e-7", "9.999999999999997e-7"),
            ("0.000001", "0.000001"),
            ("0.002", "0.002"),
            ("0.000000000000000000000000001", "1e-27"),
            ("1.0", "1"),
            ("4.50", "4.5"),
            ("333333333.33333329", "333333333.3333333"),
            ("9007199254740991", "9007199254740991"),
            ("9007199254740992", "9007199254740992"),
            ("999999999999999900000", "999999999999999900000"),
            ("9.999999999999996e+22", "9.999999999999996e+22"),
            ("9.999999999999997e+22", "9.999999999999997e+22"),
            ("1.0000000000000001e+23", "1.0000000000000001e+23"),
            ("1e+30", "1e+30"),
            ("1.7976931348623157e+308", "1.7976931348623157e+308"),
        ];
        for (raw_num, expected) in vectors {
            let parsed: serde_json::Value =
                serde_json::from_str(&format!("{{\"x\":{raw_num}}}")).expect("parse raw json");
            assert_eq!(
                jcs::canonicalize(&parsed).expect("jcs"),
                format!("{{\"x\":{expected}}}"),
                "mismatch for raw JSON vector {raw_num}"
            );
        }

        // Checkpoint safe-integer boundary parity with TypeScript (2^53 - 1 vs 2^53).
        let (mut packet, registry, mut checkpoint) = build_signed_p256_fixture();
        packet.anchor.block_height = 9_007_199_254_740_991;
        checkpoint.block_height = 9_007_199_254_740_991;
        packet.anchor.batch_sequence = 9_007_199_254_740_991;
        checkpoint.batch_sequence = 9_007_199_254_740_991;
        assert!(verify_packet::verify_audit_packet(&packet, &registry, &checkpoint, true).ok);

        packet.anchor.block_height = 9_007_199_254_740_992;
        checkpoint.block_height = 9_007_199_254_740_992;
        assert!(!verify_packet::verify_audit_packet(&packet, &registry, &checkpoint, true).ok);

        packet.anchor.block_height = 15;
        checkpoint.block_height = 15;
        packet.anchor.batch_sequence = 9_007_199_254_740_992;
        checkpoint.batch_sequence = 9_007_199_254_740_992;
        assert!(!verify_packet::verify_audit_packet(&packet, &registry, &checkpoint, true).ok);
    }

    #[test]
    fn enforces_testnet_dev_trust_profile_boundaries() {
        let (mut packet, mut registry, mut checkpoint) = build_signed_p256_fixture();
        registry[0].protection_level = Some("LOCAL_DEV_SOFTWARE".to_string());
        packet.anchor.network_id = "preview".to_string();
        checkpoint.network_id = "preview".to_string();
        packet.anchor.trust_profile = "testnet-dev".to_string();
        checkpoint.trust_profile = "testnet-dev".to_string();

        // Passes with explicit --allow-local-dev-trust on non-mainnet testnet.
        assert!(verify_packet::verify_audit_packet(&packet, &registry, &checkpoint, true).ok);

        // Rejected without --allow-local-dev-trust.
        let no_opt_in = verify_packet::verify_audit_packet(&packet, &registry, &checkpoint, false);
        assert!(!no_opt_in.ok);
        assert!(
            no_opt_in
                .reasons
                .iter()
                .any(|r| r.contains("testnet-dev trust profile requires explicit"))
        );

        // Strictly rejected on mainnet even with --allow-local-dev-trust.
        packet.anchor.network_id = "Mainnet".to_string();
        checkpoint.network_id = "Mainnet".to_string();
        let mainnet = verify_packet::verify_audit_packet(&packet, &registry, &checkpoint, true);
        assert!(!mainnet.ok);
        assert!(
            mainnet
                .reasons
                .iter()
                .any(|r| r.contains("forbidden on mainnet"))
        );

        // Rejected on undeployed (must use local-undeployed-dev).
        packet.anchor.network_id = "undeployed".to_string();
        checkpoint.network_id = "undeployed".to_string();
        let undep = verify_packet::verify_audit_packet(&packet, &registry, &checkpoint, true);
        assert!(!undep.ok);
        assert!(
            undep
                .reasons
                .iter()
                .any(|r| r.contains("cannot be used for undeployed"))
        );

        // finalized-network remains HSM-only (rejects LOCAL_DEV_SOFTWARE even with opt-in).
        packet.anchor.network_id = "preview".to_string();
        checkpoint.network_id = "preview".to_string();
        packet.anchor.trust_profile = "finalized-network".to_string();
        checkpoint.trust_profile = "finalized-network".to_string();
        let finalized = verify_packet::verify_audit_packet(&packet, &registry, &checkpoint, true);
        assert!(!finalized.ok);
        assert!(
            finalized
                .reasons
                .iter()
                .any(|r| r.contains("LOCAL_DEV_SOFTWARE signing key requires"))
        );
    }
}
