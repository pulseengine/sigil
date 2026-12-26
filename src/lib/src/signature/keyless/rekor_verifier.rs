//! Rekor Transparency Log Verification
//!
//! This module implements cryptographic verification of Rekor log entries:
//! 1. Signed Entry Timestamp (SET) verification
//! 2. Merkle tree inclusion proof verification
//!
//! # Security Model
//!
//! Rekor entries are verified using:
//! - **SET (Signed Entry Timestamp)**: ECDSA P-256 signature over entry metadata
//! - **Inclusion Proof**: RFC 6962 Merkle tree proof
//! - **Trust Anchors**: Rekor public keys from Sigstore TUF repository
//!
//! The SET proves that Rekor accepted and timestamped the entry.
//! The inclusion proof proves that the entry exists in the transparency log.

use crate::error::WSError;
use crate::signature::keyless::{merkle, RekorEntry};
use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
use p256::ecdsa::{signature::DigestVerifier, Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Trusted root configuration for Rekor transparency logs
#[derive(Debug, Serialize, Deserialize)]
struct TrustedRoot {
    tlogs: Vec<TransparencyLog>,
}

/// Transparency log configuration from TUF
#[derive(Debug, Serialize, Deserialize)]
struct TransparencyLog {
    #[serde(rename = "baseUrl")]
    base_url: String,
    #[serde(rename = "hashAlgorithm")]
    hash_algorithm: String,
    #[serde(rename = "publicKey")]
    public_key: PublicKeyInfo,
    #[serde(rename = "logId")]
    log_id: LogId,
}

#[derive(Debug, Serialize, Deserialize)]
struct PublicKeyInfo {
    #[serde(rename = "rawBytes")]
    raw_bytes: String, // Base64-encoded
    #[serde(rename = "keyDetails")]
    key_details: String,
    #[serde(rename = "validFor")]
    valid_for: ValidFor,
}

#[derive(Debug, Serialize, Deserialize)]
struct LogId {
    #[serde(rename = "keyId")]
    key_id: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct ValidFor {
    start: String,
}

/// Rekor inclusion proof structure (deserialized from JSON)
#[derive(Debug, Deserialize)]
pub struct InclusionProof {
    pub hashes: Vec<String>,
    #[serde(rename = "logIndex")]
    pub log_index: u64,
    #[serde(rename = "rootHash")]
    pub root_hash: String,
    #[serde(rename = "treeSize")]
    pub tree_size: u64,
    #[serde(default)]
    pub checkpoint: Option<String>,
}

/// Checkpoint (Signed Tree Head) - a cryptographically signed commitment to a tree state
///
/// Format:
/// ```text
/// <origin>
/// <tree_size>
/// <root_hash_base64>
/// [<other_content>]...
///
/// — <name> <fingerprint+signature_base64>
/// ```
#[derive(Debug)]
pub struct Checkpoint {
    pub note: CheckpointNote,
    pub signature: CheckpointSignature,
}

/// The unsigned portion of a checkpoint
#[derive(Debug)]
pub struct CheckpointNote {
    /// Origin identifier (e.g., "rekor.sigstore.dev - 1193050959916656506")
    pub origin: String,
    /// Tree size (number of entries)
    pub size: u64,
    /// Root hash (32 bytes)
    pub hash: [u8; 32],
    /// Optional additional content lines
    pub other_content: Vec<String>,
}

/// Checkpoint signature
#[derive(Debug)]
pub struct CheckpointSignature {
    /// Name/identity of signer
    pub name: String,
    /// First 4 bytes of SHA-256(PKIX public key)
    pub key_fingerprint: [u8; 4],
    /// Raw signature bytes (ECDSA P-256)
    pub raw: Vec<u8>,
}

impl Checkpoint {
    /// Parse a checkpoint from string format
    ///
    /// Expected format:
    /// ```text
    /// <origin>\n
    /// <size>\n
    /// <hash_base64>\n
    /// [<other_content>\n]...
    /// \n
    /// — <name> <fingerprint+signature_base64>\n
    /// ```
    pub fn decode(s: &str) -> Result<Self, WSError> {
        let s = s.trim_matches('"').trim_matches('\n');

        // Split into note and signature parts (separated by blank line)
        let parts: Vec<&str> = s.split("\n\n").collect();
        if parts.len() != 2 {
            return Err(WSError::RekorError(
                "Invalid checkpoint format: expected note and signature separated by blank line"
                    .to_string(),
            ));
        }

        let note = CheckpointNote::decode(parts[0])?;
        let signature = CheckpointSignature::decode(parts[1])?;

        Ok(Checkpoint { note, signature })
    }
}

impl CheckpointNote {
    /// Parse checkpoint note from string
    fn decode(s: &str) -> Result<Self, WSError> {
        let lines: Vec<&str> = s.split('\n').collect();
        if lines.len() < 3 {
            return Err(WSError::RekorError(
                "Invalid checkpoint note: expected at least 3 lines".to_string(),
            ));
        }

        let origin = lines[0].to_string();
        if origin.is_empty() {
            return Err(WSError::RekorError(
                "Invalid checkpoint: empty origin".to_string(),
            ));
        }

        let size: u64 = lines[1].parse().map_err(|_| {
            WSError::RekorError("Invalid checkpoint: size not a valid u64".to_string())
        })?;

        let hash_bytes = BASE64.decode(lines[2]).map_err(|e| {
            WSError::RekorError(format!("Invalid checkpoint: failed to decode hash: {}", e))
        })?;

        if hash_bytes.len() != 32 {
            return Err(WSError::RekorError(format!(
                "Invalid checkpoint: hash must be 32 bytes, got {}",
                hash_bytes.len()
            )));
        }

        let mut hash = [0u8; 32];
        hash.copy_from_slice(&hash_bytes);

        // Collect any additional content lines (excluding empty lines)
        let other_content: Vec<String> = lines[3..]
            .iter()
            .filter(|line| !line.is_empty())
            .map(|line| line.to_string())
            .collect();

        Ok(CheckpointNote {
            origin,
            size,
            hash,
            other_content,
        })
    }

    /// Marshal checkpoint note to string (for signature verification)
    ///
    /// This is the exact bytes that get signed.
    fn marshal(&self) -> String {
        let hash_b64 = BASE64.encode(self.hash);
        let mut result = format!("{}\n{}\n{}\n", self.origin, self.size, hash_b64);

        for line in &self.other_content {
            result.push_str(line);
            result.push('\n');
        }

        result
    }
}

impl CheckpointSignature {
    /// Parse checkpoint signature from string
    ///
    /// Expected format: `— <name> <fingerprint+signature_base64>`
    fn decode(s: &str) -> Result<Self, WSError> {
        let s = s.trim();

        // Split by whitespace
        let parts: Vec<&str> = s.split_whitespace().collect();
        if parts.len() != 3 {
            return Err(WSError::RekorError(format!(
                "Invalid checkpoint signature format: expected 3 parts, got {}",
                parts.len()
            )));
        }

        // Verify em dash marker
        if parts[0] != "—" {
            return Err(WSError::RekorError(
                "Invalid checkpoint signature: expected em dash (—)".to_string(),
            ));
        }

        let name = parts[1].to_string();

        // Decode base64 signature (fingerprint + raw signature)
        let sig_bytes = BASE64.decode(parts[2]).map_err(|e| {
            WSError::RekorError(format!("Failed to decode checkpoint signature: {}", e))
        })?;

        if sig_bytes.len() < 5 {
            return Err(WSError::RekorError(
                "Checkpoint signature too short (need at least 5 bytes)".to_string(),
            ));
        }

        // First 4 bytes are the key fingerprint
        let mut key_fingerprint = [0u8; 4];
        key_fingerprint.copy_from_slice(&sig_bytes[0..4]);

        // Remaining bytes are the raw signature
        let raw = sig_bytes[4..].to_vec();

        Ok(CheckpointSignature {
            name,
            key_fingerprint,
            raw,
        })
    }
}

/// The day `trust_root/trusted_root.json` was vendored from the Sigstore TUF
/// repository. Update it, and [`EMBEDDED_TRUST_ROOT_SHA256`], whenever the
/// file is re-vendored; a test pins the file to that hash.
pub const EMBEDDED_TRUST_ROOT_VENDORED: &str = "2026-11-18";

/// SHA-256 of the embedded `trusted_root.json`. It equals the
/// `trusted_root.json` target hash in Sigstore TUF `targets.json` version 14,
/// fetched and TUF-verified with `cosign initialize` (cosign v3.1.2).
pub const EMBEDDED_TRUST_ROOT_SHA256: &str =
    "6494e21ea73fa7ee769f85f57d5a3e6a08725eae1e38c755fc3517c9e6bc0b66";

/// A log the trusted root lists whose key this verifier cannot use, kept so
/// that a lookup for it can say so instead of "not found".
#[derive(Debug, Clone)]
struct UnsupportedLog {
    log_id: String,
    base_url: String,
    key_type: String,
}

/// Pool of Rekor public keys for verification
pub struct RekorKeyring {
    /// ECDSA P-256 verifying keys indexed by log ID
    keys: Vec<(String, VerifyingKey)>,
    /// Logs present in the trusted root with a key type other than ECDSA
    /// P-256 (Rekor v2 logs use Ed25519). Their entries cannot be verified.
    unsupported: Vec<UnsupportedLog>,
    /// Where the keys came from, named in lookup errors.
    source: String,
}

/// Decode a hex string that must be exactly 32 bytes.
fn decode_hash32(hex_str: &str, what: &str) -> Result<[u8; 32], WSError> {
    let bytes = hex::decode(hex_str)
        .map_err(|e| WSError::RekorError(format!("Failed to decode {}: {}", what, e)))?;
    bytes
        .try_into()
        .map_err(|b: Vec<u8>| WSError::RekorError(format!("Invalid {} length: {}", what, b.len())))
}

impl RekorKeyring {
    /// Extract tree ID from a Rekor UUID
    ///
    /// UUID format: <tree_id (16 hex chars)><leaf_hash (64 hex chars)>
    /// Total length: 80 characters
    ///
    /// Returns the tree ID as a decimal string for comparison with checkpoint origin
    fn extract_tree_id_from_uuid(uuid: &str) -> Result<String, WSError> {
        if uuid.len() != 80 {
            return Err(WSError::RekorError(format!(
                "Invalid UUID length: expected 80, got {}",
                uuid.len()
            )));
        }

        // First 16 characters are the tree ID (hex)
        let tree_id_hex = &uuid[0..16];

        // Convert hex to u64 (tree ID is 8 bytes)
        let tree_id = u64::from_str_radix(tree_id_hex, 16).map_err(|e| {
            WSError::RekorError(format!("Failed to parse tree ID from UUID: {}", e))
        })?;

        // Return as decimal string for comparison with checkpoint origin
        Ok(tree_id.to_string())
    }

    /// Validate checkpoint origin matches expected values
    ///
    /// Checks:
    /// 1. Origin format is "<hostname> - <tree_id>"
    /// 2. Hostname is "rekor.sigstore.dev" (expected Rekor production)
    /// 3. Tree ID matches the tree ID in the entry's UUID
    ///
    /// This prevents accepting checkpoints from wrong logs or shards.
    fn validate_checkpoint_origin(
        checkpoint: &Checkpoint,
        entry_uuid: &str,
    ) -> Result<(), WSError> {
        // Parse origin: should be "<hostname> - <tree_id>"
        let parts: Vec<&str> = checkpoint.note.origin.split(" - ").collect();
        if parts.len() != 2 {
            return Err(WSError::RekorError(format!(
                "Invalid checkpoint origin format: expected '<hostname> - <tree_id>', got '{}'",
                checkpoint.note.origin
            )));
        }

        let hostname = parts[0];
        let checkpoint_tree_id = parts[1];

        // SECURITY: Validate hostname matches expected production Rekor
        // This prevents accepting checkpoints from malicious or test logs
        if hostname != "rekor.sigstore.dev" {
            return Err(WSError::RekorError(format!(
                "Unexpected checkpoint origin hostname: expected 'rekor.sigstore.dev', got '{}'",
                hostname
            )));
        }

        // SECURITY: Validate tree ID matches the entry's UUID
        // This prevents cross-shard attacks where a checkpoint from one shard
        // is used to verify an entry from a different shard
        let entry_tree_id = Self::extract_tree_id_from_uuid(entry_uuid)?;
        if checkpoint_tree_id != entry_tree_id {
            return Err(WSError::RekorError(format!(
                "Checkpoint tree ID mismatch: checkpoint has '{}', but entry UUID has '{}'",
                checkpoint_tree_id, entry_tree_id
            )));
        }

        log::debug!(
            "Checkpoint origin validated: hostname={}, tree_id={}",
            hostname,
            checkpoint_tree_id
        );
        Ok(())
    }

    /// Compute the key fingerprint for a public key
    ///
    /// This is the first 4 bytes of SHA-256(PKIX-encoded public key).
    /// Used in checkpoint signatures to identify which key signed the checkpoint.
    fn compute_key_fingerprint(key: &VerifyingKey) -> Result<[u8; 4], WSError> {
        // Encode the public key in PKIX (SubjectPublicKeyInfo) format
        let pkix_bytes = key.to_sec1_point(false); // Uncompressed SEC1 encoding

        // For ECDSA P-256, we need to construct the PKIX wrapper
        // The PKIX format includes the algorithm identifier OID
        // SEC1 encoding: 0x04 || x || y (65 bytes for P-256)

        // PKIX format for ECDSA P-256:
        // SEQUENCE {
        //   SEQUENCE {
        //     OBJECT IDENTIFIER ecPublicKey (1.2.840.10045.2.1)
        //     OBJECT IDENTIFIER prime256v1 (1.2.840.10045.3.1.7)
        //   }
        //   BIT STRING (SEC1 point)
        // }

        // DER encoding of algorithm identifier for ECDSA P-256
        let algorithm_id = [
            0x30, 0x13, // SEQUENCE (19 bytes)
            0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, // OID ecPublicKey
            0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, // OID prime256v1
        ];

        let point_bytes = pkix_bytes.as_bytes();

        // Build the full PKIX structure
        let mut pkix_der = Vec::new();
        pkix_der.push(0x30); // SEQUENCE tag

        // Calculate total length
        let content_len = algorithm_id.len() + 2 + 1 + point_bytes.len(); // +2 for BIT STRING header, +1 for unused bits
        pkix_der.push(content_len as u8);

        // Add algorithm identifier
        pkix_der.extend_from_slice(&algorithm_id);

        // Add BIT STRING with the public key point
        pkix_der.push(0x03); // BIT STRING tag
        pkix_der.push((point_bytes.len() + 1) as u8); // Length (including unused bits byte)
        pkix_der.push(0x00); // No unused bits
        pkix_der.extend_from_slice(point_bytes);

        // Compute SHA-256 hash
        let mut hasher = Sha256::new();
        hasher.update(&pkix_der);
        let hash = hasher.finalize();

        // Return first 4 bytes as fingerprint
        let mut fingerprint = [0u8; 4];
        fingerprint.copy_from_slice(&hash[0..4]);
        Ok(fingerprint)
    }

    /// Load Rekor public keys from embedded trusted_root.json
    pub fn from_embedded_trust_root() -> Result<Self, WSError> {
        let trusted_root_json = include_str!("trust_root/trusted_root.json");
        let trusted_root: TrustedRoot = serde_json::from_str(trusted_root_json).map_err(|e| {
            WSError::RekorError(format!("Failed to parse trusted_root.json: {}", e))
        })?;

        Self::from_trusted_root(
            trusted_root,
            format!(
                "embedded trusted_root.json, vendored {} from the Sigstore TUF repository",
                EMBEDDED_TRUST_ROOT_VENDORED
            ),
        )
    }

    /// Load Rekor public keys from a Sigstore `trusted_root.json` the caller
    /// supplies, e.g. a current one fetched through TUF, when the embedded
    /// root (see [`EMBEDDED_TRUST_ROOT_VENDORED`]) predates a log the
    /// entries were written to (sigil#259).
    pub fn from_trusted_root_json(trusted_root_json: &str) -> Result<Self, WSError> {
        let trusted_root: TrustedRoot = serde_json::from_str(trusted_root_json).map_err(|e| {
            WSError::RekorError(format!("Failed to parse trusted_root.json: {}", e))
        })?;
        Self::from_trusted_root(
            trusted_root,
            "caller-supplied trusted_root.json".to_string(),
        )
    }

    /// Create keyring from TrustedRoot structure
    fn from_trusted_root(trusted_root: TrustedRoot, source: String) -> Result<Self, WSError> {
        let mut keys = Vec::new();
        let mut unsupported = Vec::new();

        for tlog in trusted_root.tlogs {
            // Only ECDSA P-256 (Rekor v1) keys can verify SETs and checkpoints
            // here. Record any other log so a lookup can name it.
            if !tlog.public_key.key_details.contains("ECDSA_P256") {
                let log_id = BASE64
                    .decode(&tlog.log_id.key_id)
                    .map(hex::encode)
                    .unwrap_or_else(|_| tlog.log_id.key_id.clone());
                log::warn!(
                    "Rekor log {} ({}) uses {}, which this verifier does not support",
                    tlog.base_url,
                    log_id,
                    tlog.public_key.key_details
                );
                unsupported.push(UnsupportedLog {
                    log_id,
                    base_url: tlog.base_url,
                    key_type: tlog.public_key.key_details,
                });
                continue;
            }

            // Decode the public key from base64
            let key_bytes = BASE64
                .decode(&tlog.public_key.raw_bytes)
                .map_err(|e| WSError::RekorError(format!("Failed to decode public key: {}", e)))?;

            // Parse as SPKI-encoded ECDSA P-256 key
            let verifying_key = VerifyingKey::from_sec1_bytes(&key_bytes)
                .or_else(|_| {
                    // Try parsing as DER/SPKI format
                    spki::SubjectPublicKeyInfoRef::try_from(key_bytes.as_slice())
                        .map_err(|e| WSError::RekorError(format!("Failed to parse SPKI: {}", e)))
                        .and_then(|spki| {
                            VerifyingKey::try_from(spki).map_err(|e| {
                                WSError::RekorError(format!("Failed to parse key: {}", e))
                            })
                        })
                })
                .map_err(|e| WSError::RekorError(format!("Failed to parse ECDSA key: {}", e)))?;

            // Convert log ID from base64 (in TUF) to hex (as used by Rekor API)
            let key_id_bytes = BASE64
                .decode(&tlog.log_id.key_id)
                .map_err(|e| WSError::RekorError(format!("Failed to decode log ID: {}", e)))?;
            let key_id = hex::encode(&key_id_bytes);

            log::debug!("Loaded Rekor public key for log ID: {}", key_id);
            keys.push((key_id, verifying_key));
        }

        if keys.is_empty() {
            return Err(WSError::RekorError(
                "No Rekor public keys found in trusted_root.json".to_string(),
            ));
        }

        Ok(Self {
            keys,
            unsupported,
            source,
        })
    }

    /// Build a keyring from air-gapped `TransparencyLog` entries provisioned
    /// in a `TrustBundle`.
    ///
    /// This mirrors `from_trusted_root` but sources Rekor public keys
    /// from the offline, provisioned bundle rather than the compiled-in
    /// `trusted_root.json`. Each log's PEM-encoded `public_key_pem` is decoded
    /// to SPKI DER and parsed as an ECDSA P-256 verifying key, indexed by the
    /// log's `log_id` (the same id [`Self::verify_set`] matches against the
    /// entry's `log_id`).
    ///
    /// A log whose SPKI is not an EC key (Rekor v2 logs use Ed25519) is
    /// recorded as unsupported rather than failing the whole keyring: a bundle
    /// built from the current Sigstore trusted root lists one, and before this
    /// the Rekor v1 key beside it became unusable too (sigil#259).
    pub fn from_pem_logs(logs: &[crate::airgapped::TransparencyLog]) -> Result<Self, WSError> {
        let mut keys = Vec::new();
        let mut unsupported = Vec::new();

        for log in logs {
            // Strip PEM armor and base64-decode to SPKI DER.
            let der = log
                .public_key_pem
                .lines()
                .filter(|line| !line.starts_with("-----"))
                .collect::<String>();
            let key_bytes = BASE64.decode(der.as_bytes()).map_err(|e| {
                WSError::RekorError(format!("Failed to decode Rekor public key PEM: {}", e))
            })?;

            if let Ok(spki) = spki::SubjectPublicKeyInfoRef::try_from(key_bytes.as_slice()) {
                let oid = spki.algorithm.oid;
                if oid != const_oid::db::rfc5753::ID_EC_PUBLIC_KEY {
                    let key_type = if oid == const_oid::db::rfc8410::ID_ED_25519 {
                        "Ed25519".to_string()
                    } else {
                        format!("SPKI algorithm {}", oid)
                    };
                    log::warn!(
                        "Rekor log {} ({}) uses {}, which this verifier does not support",
                        log.base_url,
                        log.log_id,
                        key_type
                    );
                    unsupported.push(UnsupportedLog {
                        log_id: log.log_id.clone(),
                        base_url: log.base_url.clone(),
                        key_type,
                    });
                    continue;
                }
            }

            // Parse as a raw SEC1 point or as SPKI DER (mirrors the parse at
            // `from_trusted_root`).
            let verifying_key = VerifyingKey::from_sec1_bytes(&key_bytes)
                .or_else(|_| {
                    spki::SubjectPublicKeyInfoRef::try_from(key_bytes.as_slice())
                        .map_err(|e| WSError::RekorError(format!("Failed to parse SPKI: {}", e)))
                        .and_then(|spki| {
                            VerifyingKey::try_from(spki).map_err(|e| {
                                WSError::RekorError(format!("Failed to parse key: {}", e))
                            })
                        })
                })
                .map_err(|e| WSError::RekorError(format!("Failed to parse ECDSA key: {}", e)))?;

            keys.push((log.log_id.clone(), verifying_key));
        }

        if keys.is_empty() {
            return Err(WSError::RekorError(
                "No Rekor public keys in trust bundle".to_string(),
            ));
        }

        Ok(Self {
            keys,
            unsupported,
            source: "air-gapped trust bundle".to_string(),
        })
    }

    /// The verifying key for `log_id`, or an error that says why there is
    /// none: the log is in the trusted root with an unsupported key type, or
    /// it is absent from the trusted root (which then names its source, so a
    /// stale embedded root reads as one rather than as a bad signature).
    fn key_for(&self, log_id: &str) -> Result<&VerifyingKey, WSError> {
        if let Some((_, key)) = self.keys.iter().find(|(key_id, _)| key_id == log_id) {
            return Ok(key);
        }
        if let Some(log) = self.unsupported.iter().find(|log| log.log_id == log_id) {
            return Err(WSError::RekorError(format!(
                "Rekor log {} ({}) is in the trusted root ({}) but uses {}; this verifier \
                 supports ECDSA P-256 (Rekor v1) logs only, so its entries cannot be verified \
                 yet (sigil#259)",
                log_id, log.base_url, self.source, log.key_type
            )));
        }
        Err(WSError::RekorError(format!(
            "No public key found for log ID: {}. The log is not in the trusted root ({}). \
             If it is a newer Sigstore log, that root is stale: supply a current one with \
             RekorKeyring::from_trusted_root_json or an air-gapped trust bundle",
            log_id, self.source
        )))
    }

    /// Verify a Signed Entry Timestamp (SET)
    ///
    /// # Arguments
    /// * `entry` - The Rekor log entry to verify
    ///
    /// # Returns
    /// `Ok(())` if the SET signature is valid, `Err(WSError)` otherwise
    ///
    /// # SET Signature Algorithm (RFC 8785)
    ///
    /// Per Rekor's OpenAPI spec, the SET is computed as:
    /// ```text
    /// 1. Remove the "verification" object from the JSON document
    /// 2. Canonicalize the remaining JSON using RFC 8785
    /// 3. Sign the canonicalized JSON: ECDSA_P256_Sign(SHA256(canonicalized_json))
    /// ```
    ///
    /// The entry JSON structure (before removing verification):
    /// ```json
    /// {
    ///   "body": "base64...",
    ///   "integratedTime": 1610452407,
    ///   "logID": "hex...",
    ///   "logIndex": 0
    /// }
    /// ```
    pub fn verify_set(&self, entry: &RekorEntry) -> Result<(), WSError> {
        if entry.signed_entry_timestamp.is_empty() {
            return Err(WSError::RekorError(
                "Missing signed entry timestamp".to_string(),
            ));
        }

        // Decode SET signature from base64
        let signature_bytes = BASE64
            .decode(&entry.signed_entry_timestamp)
            .map_err(|e| WSError::RekorError(format!("Failed to decode SET signature: {}", e)))?;

        // Parse as ECDSA signature (DER format)
        let signature = Signature::from_der(&signature_bytes).or_else(|_| {
            // Try as raw 64-byte signature (r || s)
            if signature_bytes.len() == 64 {
                let mut arr = [0u8; 64];
                arr.copy_from_slice(&signature_bytes);
                Signature::from_bytes(&arr.into())
                    .map_err(|e| WSError::RekorError(format!("Failed to parse signature: {}", e)))
            } else {
                Err(WSError::RekorError(format!(
                    "Invalid signature format: {} bytes",
                    signature_bytes.len()
                )))
            }
        })?;

        // Find the matching public key for this log
        let verifying_key = self.key_for(&entry.log_id)?;

        // Parse integrated_time from RFC3339 to Unix timestamp
        let integrated_time = crate::rfc3339::parse(&entry.integrated_time)
            .map_err(|e| WSError::RekorError(format!("Failed to parse integrated_time: {}", e)))?;
        let integrated_time_unix = crate::rfc3339::unix_secs(integrated_time);

        // Construct the JSON object that was signed (without "verification" field)
        // This matches Rekor's API response structure
        let entry_json = serde_json::json!({
            "body": entry.body,
            "integratedTime": integrated_time_unix,
            "logID": entry.log_id,
            "logIndex": entry.log_index
        });

        // Canonicalize using RFC 8785 (JCS)
        let canonical_json = serde_jcs::to_vec(&entry_json)
            .map_err(|e| WSError::RekorError(format!("Failed to canonicalize JSON: {}", e)))?;

        #[cfg(test)]
        println!(
            "🔍 Canonical JSON for SET: {}",
            String::from_utf8_lossy(&canonical_json)
        );

        // Verify ECDSA-P256-SHA256 over the canonical JSON. signature 3.0's
        // `verify_digest` takes a closure feeding a fresh SHA-256 — exactly the one
        // update the 0.16 pre-filled hasher received.
        verifying_key
            .verify_digest(
                |d: &mut Sha256| {
                    d.update(&canonical_json);
                    Ok(())
                },
                &signature,
            )
            .map_err(|e| {
                WSError::RekorError(format!("SET signature verification failed: {}", e))
            })?;

        log::debug!("SET signature verified successfully");
        Ok(())
    }

    /// Verify a checkpoint signature
    ///
    /// This verifies that the checkpoint was signed by a trusted Rekor log key.
    ///
    /// # Arguments
    /// * `checkpoint` - The parsed checkpoint to verify
    /// * `log_id` - The log ID to find the matching public key
    ///
    /// # Returns
    /// `Ok(())` if the checkpoint signature is valid, `Err(WSError)` otherwise
    pub fn verify_checkpoint(&self, checkpoint: &Checkpoint, log_id: &str) -> Result<(), WSError> {
        // Find the matching public key for this log
        let verifying_key = self.key_for(log_id)?;

        // SECURITY: Validate key fingerprint matches the public key
        // This ensures we're using the correct key and prevents key confusion attacks
        let computed_fingerprint = Self::compute_key_fingerprint(verifying_key)?;
        if checkpoint.signature.key_fingerprint != computed_fingerprint {
            // SECURITY (Issue #9): Don't expose full fingerprints in error messages
            // Only show first 2 bytes to aid debugging without leaking full key IDs
            return Err(WSError::RekorError(format!(
                "Checkpoint key fingerprint mismatch: expected {:02x}{:02x}..., got {:02x}{:02x}...",
                computed_fingerprint[0],
                computed_fingerprint[1],
                checkpoint.signature.key_fingerprint[0],
                checkpoint.signature.key_fingerprint[1]
            )));
        }

        // Marshal the checkpoint note to get the bytes that were signed
        let signed_bytes = checkpoint.note.marshal();

        // Parse the signature (ECDSA DER or raw format)
        let signature = Signature::from_der(&checkpoint.signature.raw).or_else(|_| {
            // Try as raw 64-byte signature (r || s)
            if checkpoint.signature.raw.len() == 64 {
                let mut arr = [0u8; 64];
                arr.copy_from_slice(&checkpoint.signature.raw);
                Signature::from_bytes(&arr.into()).map_err(|e| {
                    WSError::RekorError(format!("Failed to parse checkpoint signature: {}", e))
                })
            } else {
                Err(WSError::RekorError(format!(
                    "Invalid checkpoint signature format: {} bytes",
                    checkpoint.signature.raw.len()
                )))
            }
        })?;

        // Verify ECDSA-P256-SHA256 over the checkpoint's signed bytes — one update,
        // as before; signature 3.0 just moves it into the closure.
        verifying_key
            .verify_digest(
                |d: &mut Sha256| {
                    d.update(signed_bytes.as_bytes());
                    Ok(())
                },
                &signature,
            )
            .map_err(|e| {
                WSError::RekorError(format!("Checkpoint signature verification failed: {}", e))
            })?;

        log::debug!("Checkpoint signature verified successfully");
        Ok(())
    }

    /// Validate that a checkpoint is consistent with an inclusion proof
    ///
    /// This implements the consistency proof logic from sigstore-rs:
    /// - If checkpoint.size == proof.tree_size: verify hashes match
    /// - If checkpoint.size > proof.tree_size: accept (log has grown, entry is older than checkpoint)
    /// - If checkpoint.size < proof.tree_size: error (inconsistent state)
    ///
    /// When checkpoint.size > proof.tree_size, it means the log has grown since the inclusion proof
    /// was generated. This is normal in production - the checkpoint is signed at the current tree head,
    /// while the inclusion proof may reference an earlier tree state. The entry is still valid.
    ///
    /// # Arguments
    /// * `checkpoint` - The checkpoint containing the tree state
    /// * `proof_root_hash` - The root hash from the inclusion proof
    /// * `proof_tree_size` - The tree size from the inclusion proof
    ///
    /// # Returns
    /// `Ok(())` if checkpoint is valid for this proof, `Err(WSError)` otherwise
    ///
    /// Note: [`verify_inclusion_proof`](Self::verify_inclusion_proof) calls
    /// this only after requiring equal sizes. The larger-checkpoint case
    /// below accepts without a consistency proof and must not be relied on
    /// for soundness (sigil#137).
    pub fn is_valid_for_proof(
        checkpoint: &Checkpoint,
        proof_root_hash: &[u8; 32],
        proof_tree_size: u64,
    ) -> Result<(), WSError> {
        // Case 1: Checkpoint tree size equals proof tree size
        // This is the ideal case - verify root hashes match
        if checkpoint.note.size == proof_tree_size {
            // Verify root hashes match
            if checkpoint.note.hash != *proof_root_hash {
                // SECURITY (Issue #9): Don't expose full 32-byte hashes in error messages
                // Only show first 8 bytes (16 hex chars) to aid debugging without full disclosure
                let checkpoint_preview = hex::encode(&checkpoint.note.hash[..8]);
                let proof_preview = hex::encode(&proof_root_hash[..8]);
                return Err(WSError::RekorError(format!(
                    "Checkpoint root hash mismatch (showing first 8 bytes):\n  Checkpoint: {}...\n  Proof:      {}...",
                    checkpoint_preview, proof_preview
                )));
            }
            log::debug!("Checkpoint matches inclusion proof (same tree size)");
            return Ok(());
        }

        // Case 2: Checkpoint tree size is larger than proof tree size
        // This is common in production - the log has grown since the proof was generated
        // The checkpoint represents a newer tree state, which includes the entry
        if checkpoint.note.size > proof_tree_size {
            // SECURITY NOTE: Without a consistency proof between the two tree states,
            // we cannot cryptographically verify that the proof's tree is a prefix of
            // the checkpoint's tree. We accept this because:
            // 1. The checkpoint signature IS verified (proves Rekor signed this tree head)
            // 2. The Merkle inclusion proof IS verified (proves entry in proof's tree)
            // 3. An attacker would need Rekor's signing key to forge either
            //
            // However, a compromised log could present an inconsistent view. When
            // consistency proofs are available (Rekor API v2), they should be verified.
            log::warn!(
                "Checkpoint tree size ({}) > proof tree size ({}) — accepting without \
                 consistency proof. This is normal for production but reduces assurance.",
                checkpoint.note.size,
                proof_tree_size
            );
            return Ok(());
        }

        // Case 3: Checkpoint tree size is smaller than proof tree size
        // This should never happen - it means the proof references a future tree state
        Err(WSError::RekorError(format!(
            "Invalid: checkpoint tree size ({}) < proof tree size ({})",
            checkpoint.note.size, proof_tree_size
        )))
    }

    /// Verify a Merkle tree inclusion proof against a signed checkpoint
    ///
    /// The root the Merkle walk must reach is the root a trusted log key
    /// signed, never the `rootHash` of the proof JSON, which is unsigned:
    /// anyone can pick a root and compute matching proof hashes for it.
    ///
    /// Steps, each fail-closed:
    /// 1. The proof must carry a checkpoint (signed tree head).
    /// 2. The checkpoint origin must name rekor.sigstore.dev and the tree
    ///    ID in the entry UUID.
    /// 3. The checkpoint signature must verify under the entry's log key.
    /// 4. The checkpoint size must equal the proof's tree size. A proof for
    ///    a smaller tree would need a verified consistency proof to the
    ///    checkpoint's tree, which this verifier does not implement.
    /// 5. The proof's `rootHash` must equal the checkpoint root.
    /// 6. The RFC 6962 walk from SHA-256(0x00 || body) at the proof's leaf
    ///    index must reach the checkpoint root at the checkpoint size.
    ///
    /// Scope: Rekor v1 (ECDSA P-256) entries. Rekor v2 (Ed25519) logs are
    /// rejected earlier by the key lookup. This is not called from either
    /// keyless verify path yet (REQ-40, sigil#137).
    ///
    /// # Arguments
    /// * `entry` - The Rekor log entry containing the inclusion proof
    ///
    /// # Returns
    /// `Ok(())` if the inclusion proof is valid, `Err(WSError)` otherwise
    pub fn verify_inclusion_proof(&self, entry: &RekorEntry) -> Result<(), WSError> {
        if entry.inclusion_proof.is_empty() {
            return Err(WSError::RekorError("Missing inclusion proof".to_string()));
        }

        let proof: InclusionProof = serde_json::from_slice(&entry.inclusion_proof)
            .map_err(|e| WSError::RekorError(format!("Failed to parse inclusion proof: {}", e)))?;

        // Leaf hash per RFC 6962 over the base64-decoded body (Rekor v1
        // verify.go). For the committed fixture this equals the leaf hash
        // embedded in the entry UUID.
        let body_bytes = BASE64
            .decode(&entry.body)
            .map_err(|e| WSError::RekorError(format!("Failed to decode entry body: {}", e)))?;
        let leaf_hash = merkle::compute_leaf_hash(&body_bytes);

        let proof_hashes = proof
            .hashes
            .iter()
            .map(|h| decode_hash32(h, "proof hash"))
            .collect::<Result<Vec<[u8; 32]>, WSError>>()?;
        let proof_root = decode_hash32(&proof.root_hash, "root hash")?;

        // 1. A signed checkpoint is required.
        let checkpoint_str = proof.checkpoint.as_deref().ok_or_else(|| {
            WSError::RekorError(
                "Inclusion proof has no checkpoint: its root hash is unsigned, so the proof \
                 alone proves nothing (sigil#137)"
                    .to_string(),
            )
        })?;
        let checkpoint = Checkpoint::decode(checkpoint_str)?;

        // 2. and 3. The checkpoint belongs to this log and tree, and a
        // trusted key signed it.
        RekorKeyring::validate_checkpoint_origin(&checkpoint, &entry.uuid)?;
        self.verify_checkpoint(&checkpoint, &entry.log_id)?;

        // 4. Same tree size, or the signed root says nothing about the proof.
        if checkpoint.note.size != proof.tree_size {
            return Err(WSError::RekorError(format!(
                "Checkpoint tree size ({}) differs from the inclusion proof tree size ({}); \
                 without a verified consistency proof the proof's root is unsigned",
                checkpoint.note.size, proof.tree_size
            )));
        }

        // 5. The proof's own root must be the signed one.
        RekorKeyring::is_valid_for_proof(&checkpoint, &proof_root, proof.tree_size)?;

        // 6. Walk to the signed root at the signed size.
        merkle::verify_inclusion_proof(
            proof.log_index,
            checkpoint.note.size,
            &leaf_hash,
            &proof_hashes,
            &checkpoint.note.hash,
        )?;

        log::debug!("Merkle inclusion proof verified against the signed checkpoint");
        Ok(())
    }

    /// Verify both SET and inclusion proof for a Rekor entry
    ///
    /// This is the main entry point for full Rekor verification.
    pub fn verify_entry(&self, entry: &RekorEntry) -> Result<(), WSError> {
        // Step 1: Verify Signed Entry Timestamp (proves Rekor accepted the entry)
        self.verify_set(entry)?;

        // Step 2: Verify Merkle inclusion proof (proves entry is in the log)
        self.verify_inclusion_proof(entry)?;

        log::info!("Rekor entry fully verified (SET + inclusion proof)");
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // ------------------------------------------------------------------------
    // verify_checkpoint had NO test at all. Found by mutation during the
    // RustCrypto 0.14 migration: appending bytes to the digest its
    // `verify_digest` closure feeds left every test green, because its only
    // caller is production code. These three close that.
    //
    // The positive / content-tamper pair is the one that isolates the closure:
    // both carry a VALID key fingerprint and a well-formed signature, so the
    // only thing that can tell them apart is whether the bytes being verified
    // are the bytes that were signed.
    // ------------------------------------------------------------------------

    const CP_LOG_ID: &str = "test-log-id";

    /// A keyring holding one known key, a checkpoint note, and that note
    /// signed by the key exactly the way Rekor signs it: ECDSA-P256-SHA256
    /// over `note.marshal()`, DER-encoded.
    fn signed_checkpoint() -> (RekorKeyring, Checkpoint) {
        use p256::ecdsa::signature::DigestSigner;
        use p256::elliptic_curve::Generate;

        let sk = p256::ecdsa::SigningKey::try_generate().expect("system RNG");
        let vk = *sk.verifying_key();
        let keyring = RekorKeyring {
            keys: vec![(CP_LOG_ID.to_string(), vk)],
            unsupported: vec![],
            source: "test".to_string(),
        };

        let note = CheckpointNote {
            origin: "rekor.test - 1193050959916656506".to_string(),
            size: 42,
            hash: [7u8; 32],
            other_content: vec![],
        };
        let marshalled = note.marshal();
        let sig: p256::ecdsa::Signature =
            sk.sign_digest(|d: &mut Sha256| d.update(marshalled.as_bytes()));

        let checkpoint = Checkpoint {
            note,
            signature: CheckpointSignature {
                name: "rekor.test".to_string(),
                key_fingerprint: RekorKeyring::compute_key_fingerprint(&vk)
                    .expect("fingerprint"),
                raw: sig.to_der().as_bytes().to_vec(),
            },
        };
        (keyring, checkpoint)
    }

    /// Positive control: a checkpoint signed by the keyring's own key verifies.
    /// Without this, the rejections below could pass by rejecting everything.
    #[test]
    fn test_verify_checkpoint_accepts_genuinely_signed_note() {
        let (keyring, cp) = signed_checkpoint();
        keyring
            .verify_checkpoint(&cp, CP_LOG_ID)
            .expect("a checkpoint signed by the keyring's own key must verify");
    }

    /// The one that pins the `verify_digest` closure: change the signed CONTENT
    /// (the tree size — exactly what an attacker rolling back a log would
    /// alter) while keeping the valid fingerprint and the valid signature.
    #[test]
    fn test_verify_checkpoint_rejects_tampered_tree_size() {
        let (keyring, mut cp) = signed_checkpoint();
        cp.note.size += 1;
        assert!(
            keyring.verify_checkpoint(&cp, CP_LOG_ID).is_err(),
            "a checkpoint whose tree size changed after signing must be rejected"
        );
    }

    /// A different root hash under the same signature must also be rejected —
    /// the root is the whole point of a checkpoint.
    #[test]
    fn test_verify_checkpoint_rejects_tampered_root_hash() {
        let (keyring, mut cp) = signed_checkpoint();
        cp.note.hash[0] ^= 0xff;
        assert!(
            keyring.verify_checkpoint(&cp, CP_LOG_ID).is_err(),
            "a checkpoint whose root hash changed after signing must be rejected"
        );
    }

    const REKOR_V1_LOG_ID: &str =
        "c0d23d6ad406973f9559f3ba2d1ca01f84147d8ffc5b8445c224f98b9591801d";
    const REKOR_V2_LOG2025_1_ID: &str =
        "cf1199155bddd051268d1f16ac5c0c75c009f6fb5a63f4177f8e18d7051e3fa0";

    /// The embedded root is byte-for-byte the TUF-verified file named in
    /// EMBEDDED_TRUST_ROOT_SHA256; re-vendoring must update the constant.
    // rivet: verifies REQ-29
    #[test]
    fn test_embedded_trust_root_is_the_tuf_verified_file() {
        let bytes = include_bytes!("trust_root/trusted_root.json");
        assert_eq!(
            hex::encode(Sha256::digest(bytes)),
            EMBEDDED_TRUST_ROOT_SHA256
        );
    }

    /// The refreshed root carries the Rekor v1 key and lists the Rekor v2
    /// log (log2025-1, added 2025-09-23) as known but unsupported.
    // rivet: verifies REQ-29
    #[test]
    fn test_embedded_trust_root_has_v1_key_and_records_v2_log() {
        let keyring = RekorKeyring::from_embedded_trust_root().unwrap();
        assert!(keyring.keys.iter().any(|(id, _)| id == REKOR_V1_LOG_ID));
        let v2 = keyring
            .unsupported
            .iter()
            .find(|log| log.log_id == REKOR_V2_LOG2025_1_ID)
            .expect("log2025-1 must be listed in the embedded trusted root");
        assert_eq!(v2.base_url, "https://log2025-1.rekor.sigstore.dev");
        assert!(v2.key_type.contains("ED25519"), "{}", v2.key_type);
    }

    /// A Rekor v2 entry fails with an error that names the cause: the log is
    /// known, its key type is not supported. Not "no public key found".
    // rivet: verifies REQ-29
    #[test]
    fn test_rekor_v2_log_error_names_unsupported_key_type() {
        let keyring = RekorKeyring::from_embedded_trust_root().unwrap();
        let err = keyring
            .key_for(REKOR_V2_LOG2025_1_ID)
            .err()
            .unwrap()
            .to_string();
        assert!(err.contains("is in the trusted root"), "{err}");
        assert!(err.contains("PKIX_ED25519"), "{err}");
        assert!(!err.contains("No public key found"), "{err}");
    }

    /// A log absent from the embedded root fails with an error that names the
    /// root and the day it was vendored, so staleness is visible.
    // rivet: verifies REQ-29
    #[test]
    fn test_unknown_log_error_names_the_trusted_root_and_its_date() {
        let keyring = RekorKeyring::from_embedded_trust_root().unwrap();
        let err = keyring.key_for("00ff").err().unwrap().to_string();
        assert!(err.contains("not in the trusted root"), "{err}");
        assert!(err.contains(EMBEDDED_TRUST_ROOT_VENDORED), "{err}");
        assert!(err.contains("from_trusted_root_json"), "{err}");
    }

    /// An air-gapped bundle built from the current Sigstore trusted root (one
    /// ECDSA log, one Ed25519 log) must still yield the v1 key. Before, the
    /// Ed25519 PEM failed the whole keyring.
    // rivet: verifies REQ-29
    #[test]
    fn test_bundle_from_current_trusted_root_keeps_the_v1_key() {
        let root =
            crate::airgapped::parse_trusted_root(include_str!("trust_root/trusted_root.json"))
                .unwrap();
        let bundle = crate::airgapped::trusted_root_to_bundle(&root, 1, 30).unwrap();
        let keyring = RekorKeyring::from_pem_logs(&bundle.transparency_logs).unwrap();
        assert!(keyring.key_for(REKOR_V1_LOG_ID).is_ok());
        let err = keyring
            .key_for(REKOR_V2_LOG2025_1_ID)
            .err()
            .unwrap()
            .to_string();
        assert!(err.contains("Ed25519"), "{err}");
    }

    /// A caller can supply a current trusted root without the bundle machinery.
    // rivet: verifies REQ-29
    #[test]
    fn test_from_trusted_root_json_is_usable() {
        let keyring =
            RekorKeyring::from_trusted_root_json(include_str!("trust_root/trusted_root.json"))
                .unwrap();
        assert!(keyring.key_for(REKOR_V1_LOG_ID).is_ok());
        let err = keyring.key_for("00ff").err().unwrap().to_string();
        assert!(err.contains("caller-supplied"), "{err}");
    }

    #[test]
    fn test_load_rekor_keys() {
        let keyring = RekorKeyring::from_embedded_trust_root();
        assert!(
            keyring.is_ok(),
            "Failed to load Rekor keys: {:?}",
            keyring.err()
        );

        let keyring = keyring.unwrap();
        assert!(!keyring.keys.is_empty(), "No Rekor keys loaded");

        println!("Loaded {} Rekor public keys", keyring.keys.len());
        for (log_id, _) in &keyring.keys {
            println!("  - Log ID: {}", log_id);
        }
    }

    #[test]
    fn test_trusted_root_json_structure() {
        let trusted_root_json = include_str!("trust_root/trusted_root.json");
        let result: Result<TrustedRoot, _> = serde_json::from_str(trusted_root_json);

        assert!(
            result.is_ok(),
            "Failed to parse trusted_root.json: {:?}",
            result.err()
        );

        let trusted_root = result.unwrap();
        assert!(!trusted_root.tlogs.is_empty(), "No transparency logs found");

        for tlog in &trusted_root.tlogs {
            println!("Transparency Log:");
            println!("  Base URL: {}", tlog.base_url);
            println!("  Hash Algorithm: {}", tlog.hash_algorithm);
            println!("  Key Details: {}", tlog.public_key.key_details);
            println!("  Log ID: {}", tlog.log_id.key_id);
        }
    }

    /// **CRITICAL TEST**: Validate against REAL production Rekor data
    ///
    /// This test uses an actual Rekor entry from production (logIndex 0).
    /// It validates that our SET and inclusion proof verification works
    /// with real data from rekor.sigstore.dev.
    ///
    /// Entry UUID: b08416d417acdb0610d4a030d8f697f9d0a718024681a00fa0b9ba67072a38b5
    /// Fetched from: https://rekor.sigstore.dev/api/v1/log/entries/...
    ///
    /// NOTE: This test uses hardcoded Rekor data and may fail if the proof becomes stale.
    /// To update test data, run: ./scripts/update-rekor-test-data.sh
    #[test]
    // This proof carries no checkpoint, so verify_inclusion_proof rejects it
    // by design (sigil#137). Its SET also fails to verify (pre-existing).
    #[ignore]
    fn test_verify_real_production_rekor_entry() {
        use super::super::RekorEntry;

        // Real production entry from Rekor (logIndex 0, the very first entry!)
        let real_entry = RekorEntry {
            uuid: "362f8ecba72f4326b08416d417acdb0610d4a030d8f697f9d0a718024681a00fa0b9ba67072a38b5".to_string(),
            log_index: 0,
            body: "eyJhcGlWZXJzaW9uIjoiMC4wLjEiLCJzcGVjIjp7ImRhdGEiOnsiaGFzaCI6eyJhbGdvcml0aG0iOiJzaGEyNTYiLCJ2YWx1ZSI6IjQ1YzdiMTFmY2JmMDdkZWMxNjk0YWRlY2Q4YzViODU3NzBhMTJhNmM4ZGZkY2YyNTgwYTJkYjBjNDdjMzE3NzkifX0sInNpZ25hdHVyZSI6eyJjb250ZW50IjoiTFMwdExTMUNSVWRKVGlCUVIxQWdVMGxIVGtGVVZWSkZMUzB0TFMwS0NtbFJTRXRDUVVGQ1EwRkJNRVpwUlVWalowTlZXRWMzT0dGa2FqWm9SMVZLU25KbVFtOUtNRFJ3U0c5R1FXd3JPRFpTZDFkSVIzaHZZVmMxYTJNd1FuY0tZMjA1TUdJeU5YUlpWMnh6VEcxT2RtSlJRVXREVWtGdGREaEhaMjVVYVd0bGFtTklReTg1ZVhsSFJWQm9Na1FyVFc1T1VqaEpPSGN3YzJaWFEyaGpOZ3B3UjBGUmIxTTJjV3N2YzJaREx6bEhka1kwVDBNM1VrbDVOazkzVEhJdmJIaDVSVnBpVDFBeWJtZFphbWd2Y3pWTGFrdDRhRnA1UVhCM2QyY3hNMHh0Q21OaVlYcEhibGhqTTBVM05rbzFOVXh2VkdaM2IxSmhPV1oxY0VndlRUWklTVFUyVmtaTGQyNTFLMEZpVFU1WE1YTXJSRTAwTjNJM2FUVnVTVTQyU1ZnS09XdE5jRVJsTTBJNVdGUlZWVXhtWmk5NVRsVjJNRmgwV0ZVclZrRm1PRzVrUmpGM01URTNXVlpYZUdZNFZHNVZMMGhYZGxnM05GVlNVVkJPSzNONWRRcDVjVXN2VGs4eFNERkxhRUpXVkhwalNWbGtOVWcyYTBwMU16QXdhbWRyUkhsd2VYbHhVWEJrTDNCS1dWWjNabVZaT0daRFQyRmxRM0JtU1ZCcVMxRXZDalJsYmtOelFXVkNaMHR6UVhkbVNXSnZjamhYYVVVNE5rdHZRVTVaY1ZKUFlWYzNkWEZwVGl0V1VHRmtZbGRXWlU0MllrMXdVa2xrUlhFNEswNUxVVWNLYkdWd1UwTlNjV0pyVm1jMFZrdEhUMUJuUWpOb05WZGlXVGxWTVU4eFJsWkVibGg1ZERkclYyUkZVRVZhYWtKWUsxWTBSR0YzYzJoMlRtVTFURWw1Y1FwSU5XaEtNVkZPUVVaa01GVlRkSEZMVVhRNFJWVmFMMmRCZEZGcFdGTkhZbmhOTVVGRGIxbE1PVWhpYkV0WE5XSXJhMm92YjI1TFoyaGxhMFp2UTI5QkNtWm9UWGRTVW5GU05XY3ZWRk12VUdNeUwzcDBkMWxVU1hWb2NGRlJaazFZZW1sVWJUWTBaejBLUFRVdlYya0tMUzB0TFMxRlRrUWdVRWRRSUZOSlIwNUJWRlZTUlMwdExTMHQiLCJmb3JtYXQiOiJwZ3AiLCJwdWJsaWNLZXkiOnsiY29udGVudCI6IkxTMHRMUzFDUlVkSlRpQlFSMUFnVUZWQ1RFbERJRXRGV1NCQ1RFOURTeTB0TFMwdENncDRjMFJPUWtZclkwbE5NRUpFUVVOaE9FYzNVa1F5ZGpOdGFYZE5kSGhXWVZwcE0wcENWblZsVmtGeFNFdEROR1ZMYjAxVE5VaE5RMUp2SzBoYVZsSkJDamN3V0cxelZIQllNVm94WjFwUmRYVkRNRWRFV1RJMmFFSm9aV3BCY1ROb2VESnlkall2T0hFNU1FSjJWMGRJT1hSV1pVZHdUREZ6WVVsdE5USm5SVklLV0hsV1oyZDZOV3RCUXpCVE5uWk5iamRrY2pKbGRFSnJWMWRRSzA5cU1EVlRNREpaV2tKVVdXZDRjRTlpZVdWalZWTmpjVXRPVkdwemJGcFJRa2d5WkFwVFNIVnJNMjh5V2pkb1RUUTVWVEJzTjNwaVYzYzBiMGxVSzJ4QlVtTnpZV3BSVkhkWGFteHBZVkJFTDBoU2FsUXlibEpQYUVsb2FYUmxaQzkzWjNsNkNubGtTWEUxWlRaek1UaFdUR05VTnpWeFYyNXlXbGhPVUZkR2QyWXlOVkpZV1ROMWRHdFhLMGRYTlc1UlpVNDRNRkV5YTFKRloydDRSbk0xUVdRMVYxb0tka1UzZERndmFIZzFlbTF6YkZvMGRHWkdOSE5wTTFGYVpVbFJRbUZqV1dKM2VFMVFVMFJtT1c5R1IzaGtSMFpVT0RnNWQwcE1SMmRYYlhJeFZHdFFUUXBqVGpBMmQzaEJVa2QwZUU0d2VqWXhSa3BVYVdwTVYxSmlhbGN6ZFc1Sk9XaGpVV05WYkU0dlVTc3hObTkwU0hCbFMxWm5ORzlYTURCRGNuWlhUMFEyQ25GclRHTk5SRFE1ZVZWRU9HWlRSMElyVWtWdWFVSmhPRGxET1d0UlZUUlRTMlJuYzB4TUwxRXJTa3NyVTNrNVMyMUpSSEp0TVdFMFJHWlFNWEJ6Wm1VS1RHcGhjbnB6VmxwbVMxVklabmRqUVVWUlJVRkJZekJwVkVoV2NscFRRa2xoVnpWclkzbEJPR0pIYUhCaWJWSjZVVWhDZVdJelVuWmliVEZvWVZkM2RRcFpNamwwVUhOTVFrWkJVVlJCVVdkQlVHaFphRUpJU1VGc1JuaDFMMGR1V1N0dlVteERVMkV6ZDJGRFpFOUxValpDVVVwbWJrTkVUa0ZvYzBSQ1VXdEVDbmR0WTBGQ1VYTktRMEZqUTBKb1ZVdERVV2RNUVdkUlYwRm5UVUpCYURSQ1FXaGxRVUZCYjBwRlEyRXpkMkZEWkU5TFVqWmFNV3RNTHpGSlN6QjJaR1VLV2xnMWNqVlRaV0pPZUZSSlRsTkJRWFpaYTNKTFVubEtOV1kzYkU5Tk9XZE1SMGwxWXpKR2IwNVZibXBXVVZRd2NrbEhPVEF4T1dnME9IQkRlVGt4WmdwWWFrUkVVazFaT1dkNlJsZFhRMmRIYmxob01XaFhTVE5OTjBKS1JqWlpSVFoxTmtSWVIzTjJkVlZ3UjNKT1pWcEJSelpyYTJGNlFYVkJibTVXTUd0RENqQTRlbTlTY2tGYVEzWnNjR0ZhY25sa09HbDBZaXR5Vml0UlMzQTNRWGN5YkVGSlNERmxObVIzVFRSU1RFWnFkbVpyT0V4S1dIaHFTa0Z2VUcxM05td0tUSGN4T0dNM2IxYzJVa3hQT1ZGWVVUaGxUVFp5TW5aSVNIQnRNRlIxWkhaYWVXRm1UblZETXpKSFJHeE5XVFIxTUZZeFJHSTRUSE41YlZCelFXaDFRUW95U25vMEwwdFFjVFoxUzNkSmRHMVdTelJ3Ym1SbVJVUjFOa1F4Vkc5dlJGbFlhWEIwV1dGbVpIWlZNek53VlZGNGQwaHZabFJVWmtVMWVscDNNbEJsQ214SU0yNWFaSE5uU0ZoSFVIaEtURXhOY1U5d1Z6UkRMMk5OTmxwUlZtZFpVM1JXY2pCdWRsVTJOaXRSYWxGMmMydFZXbEl3Tm1Sa1JYcHVRbkJIU25NK2RIQnRhamxCWlM5SFVsazRSVTV1VGprdk1rZG1SWFZ5ZEhvelpFdE9WVnB2YWsxNU1UVXphbU5ITUZVeGVucG9NVEUxVjBvM2REaDNTRUoxTkZNMGNBb3daMFVyVWtGeGVYUkJZMGxhUkdReVRsTk9jbm80Vm5JNVJrVTVlQ3RtWVhRNVJWSnNZbTVrUVVKRk5XbFdPSE5MTUN0R1lXNVhkMmRqTjBGNlVWSm1DbTVEUkU1QlVYZEJkRUp2ZEdobVkxSjZjak40Y2pOUU9YQTNVVU5OZDB0MWFXOXVkazFEYlRoWFozZE9VelJEY0doeGJ6Vk9UM0l5YVUxcWEweFFNRW9LYjIxblNreFdXRFZPSzJKeWRqaDVORWc0Y2xsUWQwdENNVFp2TDJoQk9FbGlSMkp3V1hsdE0wWmplV3RVZDJOaVYySjBVRlJNUlhSa1ExVlFURmxVUkFwT1F6Vk1SMHB3WnpObE9EWlpabEYwUVU0MkwwMXVXbmxaVDIxc1JIZ3lWMGQwZEV4a2JYTkJVMGRXZFhnMlFWWktjVWwySzNnd05sVkxTa1Z0U3pOMENtcHNSVlpMZVdjeE1sSkZlbmxsTlVsVU5uRkZVMGR3VDNwdk1sbHNWMVZ4U1ZSM0wwRmhVRkV5V25oVllYaDJXVVp2VlU5amQyZGpaRzVJYTJkemFFa0tUMjQ1YUM5T1NGVnRVRE15VjFGMmNXdFJUWFZWWVZCSlRsSnpRemd6UzNaVVJFZHNlV1pUU0ZaR2VrMWhOR2hFVFdoRlkxaDZOR0ZqYVc1a05WZFVaUXA2ZVV4bldtaFBZamRqVG1WRGVEUjRZM0owVUVJMlZUZENVaTlHVmt4NlRFSnNRWHAxZW1wcFJXaFpkMHB2TTBGUFRYRkdiMUkxYlVGeGFHeDFkRTVQQ25OemVXOW1ZbkZVWjBkaVUweGthbUpZVUM5aFJYUm5lakpOVmpsdUwyOWpNVk5DT0VobFdrOHZNVGRLZVdkdWVuSjFTVXQ1S3k5c1QxZFBlblFyYWxZS1ZrWndWbmxvTVhWbE9HeEdOM2x0UzFJMGRITnNLMmxKVm1KeGJsQjJjRTFvVEU5SlFuRllSbTR5WjAxRGEwZHZTa3g1TjA5SWJ6SlhRVVZLUjJ4ME13cFRkM0JpY21wcU1VRkNSVUpCUVVoRGQxQjNSVWRCUlVsQlExbFhTVkZTZVVGS1VtTmlkbmh3TWxCeFJWcFJhMjEwT0VkbmJsUnBhMlZuVlVOWU5YZG5DbnBSU1dKRVFWVktRVGhLYmtGQlFVdERVa0Z0ZERoSFoyNVVhV3RsYVc1cFJFRkRSVUZtYTFweEx6UlNjREpoVGtFMFpHSnZTamRWUmxoRVQyRlNhMVlLT1UxTGIwVmFSbkZVVFU1dmRrUk1OWGhvVFd4bmJGQlFkUzlzSzJSb1ZHZDRaR1ZLT1VWV1NHOWxlblJpT0RrMlZTOXdUM1ZDVW5OdU9WWjBWelJaTHdwcVpXbFhOMFY1VGxoQlpDOVBjblp1Um1KNEt6ZHBXRXh4ZFhCYVNrcEdWR2t2YWpsU2FGWlpUbk50YkRkelpXSlVVR1ZDYmtkRVFUa3hjV0pETkhoSUNuQlJWa1JEZFdwNE5qbFdlRTgxUlRGTVUyOW9RMDByVHk4MWRreENiVGhwTVc4dmJtSkdiV0o1TjFaRGVVdGxVa1JtYUhSbU9XNURPRFJ4YzBVNVIzRUtWVGN2VEZOcGF6bGlabmhOVjJKd2NUaDVhMjUwYlZNellUQnplbU0wWWxaR2NHVjZRbkJ0VG1Jd1FWWmpRaXRVYlRsblYyMUZlbWhwVEhNMlJrdEJUZ3BKYm5GT2RWaDFRa3c1VUVOaFl6Y3JiVlVyWXpKdFFtZEhUMUpIWkRGa1drOHpVa000T1hwR00zaENRbGx1UTA5bE5XTkJUVVpzWXpGWVIzTnNiSE5KQ21SNlpISmtXSFppVGtKNkwybzNNWEIxVGpodlJsbHRMMWhpVm1OcFpVOHdWR1pSYVVSalZIUTRTMmxwVWpsVVFVUTVMMUExT1ROU1RXeE1UMGRUT0hBS2FIWktZbWxHYjFwbVdFaGpiSE5hUmtodE9FUlJVV0U1TkVsYWQxUkNPRzAwWjBKV01FMHlXRk4yWkVodk16QnNjM0ZxZEZwaFdtbFRjbEpvTkhKemFBcHVNVFJ3WWtGaFZHUmhTMFZRWTNaMGRXWmlWWFZYTUVscVdXUXlhM0JKVkM5MFp6MEtQV2hhV0ZVS0xTMHRMUzFGVGtRZ1VFZFFJRkJWUWt4SlF5QkxSVmtnUWt4UFEwc3RMUzB0TFE9PSJ9fX0sImtpbmQiOiJyZWtvcmQifQ==".to_string(),
            log_id: "c0d23d6ad406973f9559f3ba2d1ca01f84147d8ffc5b8445c224f98b9591801d".to_string(),
            inclusion_proof: serde_json::to_vec(&serde_json::json!({
                "hashes": [
                    "073970a07c978b7a9ff15b69fe15d87dfb58fd5756086e3d1fb671c2d0bd95c0",
                    "766ae2c918bbc083a6cce41f6ff3a3cf1a8153b86f594303ce16ded44c99647b"
                ],
                "logIndex": 0,
                "rootHash": "4d006aa46efcb607dd51d900b1213754c50cc9251c3405c6c2561d9d6a2f3239",
                "treeSize": 4163431
            })).unwrap(),
            // Real SET from production API (from verification.signedEntryTimestamp)
            signed_entry_timestamp: "MEYCIQDpQB2Ww4a+Rb0Vm95ZC/PqwNbCCC+ROWKr/vh4yLBXYQIhAIboLjkjAjVF6ucr3U5G3mIOUIZZoG6G1rahErvz+Pn8".to_string(),
            integrated_time: "2021-01-12T11:53:27Z".to_string(),
        };

        println!("\n🔐 Testing with REAL production Rekor entry (logIndex 0)");
        println!("UUID: {}", real_entry.uuid);
        println!("Log ID: {}", real_entry.log_id);
        println!("Integrated Time: {}", real_entry.integrated_time);

        // Load the keyring
        let keyring =
            RekorKeyring::from_embedded_trust_root().expect("Failed to load Rekor keyring");

        // **THE CRITICAL MOMENT**: Verify against real production data
        println!("\n⏳ Verifying SET signature...");
        let set_result = keyring.verify_set(&real_entry);

        match &set_result {
            Ok(()) => println!("✅ SET signature VERIFIED against real production data!"),
            Err(e) => {
                println!("❌ SET verification FAILED: {}", e);
                println!("\n📋 Debug Info:");
                println!("  This failure indicates our SET message format is WRONG.");
                println!("  We need to adjust how we construct the message in verify_set().");
            }
        }

        println!("\n⏳ Verifying Merkle inclusion proof...");
        let inclusion_result = keyring.verify_inclusion_proof(&real_entry);

        match &inclusion_result {
            Ok(()) => println!("✅ Inclusion proof VERIFIED against real production data!"),
            Err(e) => {
                println!("❌ Inclusion proof verification FAILED: {}", e);
                println!("\n📋 Debug Info:");
                println!("  This failure indicates our leaf hash or proof algorithm is WRONG.");
            }
        }

        // Both must pass for the test to succeed
        set_result.expect("SET verification must pass with real production data");
        inclusion_result.expect("Inclusion proof verification must pass with real production data");

        println!("\n🎉 SUCCESS! Our implementation works with REAL Rekor production data!");
    }

    /// Test with FRESH Rekor entry (fetched 2025-09-19)
    ///
    /// This test uses current production data from logIndex 539031017.
    /// Fetched fresh from rekor.sigstore.dev to ensure proof data is current.
    ///
    /// The data is self-contained (proof plus its signed checkpoint), so it
    /// does not go stale. It was ignored because the pre-fix Merkle walk
    /// computed c21c3876… instead of the signed root 4aa12003…; the cause
    /// was the walk order in merkle.rs, not log sharding (sigil#137).
    // rivet: verifies REQ-40
    #[test]
    fn test_verify_fresh_rekor_entry_with_current_proof() {
        use super::super::RekorEntry;

        // Fresh Rekor entry with checkpoint (logIndex 539031017, fetched 2025-11-02)
        let entry = RekorEntry {
            uuid: "108e9186e8c5677a9a5627d43b3185112de9090e7e1a6ffb917a7cb16cb36a0e87d12d8d25ffd2d8".to_string(),
            log_index: 539031017,
            body: "eyJhcGlWZXJzaW9uIjoiMC4wLjEiLCJraW5kIjoiZHNzZSIsInNwZWMiOnsiZW52ZWxvcGVIYXNoIjp7ImFsZ29yaXRobSI6InNoYTI1NiIsInZhbHVlIjoiYTJjNzdjMzUzZTU3ZGQ1ODBjOTI4MWZiYTllYWU1MDU2YmFhNWU2ZDJiNTRlN2I1YjhlODczNTM2Yjk4MDBiZCJ9LCJwYXlsb2FkSGFzaCI6eyJhbGdvcml0aG0iOiJzaGEyNTYiLCJ2YWx1ZSI6IjcxNmU1Y2Q1OTlmZjc5NzQwY2RhODBmNDRjMDVjNTYzYzUwMGI1ZWYxMzU0MTVjNTgxOTJkNmYxYzAxNzkwZjEifSwic2lnbmF0dXJlcyI6W3sic2lnbmF0dXJlIjoiTUVZQ0lRQ0pEbjdtalBwV3pTVGdxejA0K3doaWlvSS9CM2k3SXNFRFB4ckk3emVCV1FJaEFQaFVsWmZkek1sb1RnSGNGUGxDdjBnU3Q5ZnBIVDBPK3krZEpWMDhvdDVhIiwidmVyaWZpZXIiOiJMUzB0TFMxQ1JVZEpUaUJEUlZKVVNVWkpRMEZVUlMwdExTMHRDazFKU1VSRVJFTkRRWEJMWjBGM1NVSkJaMGxWUm05dVRrOXBaWEJoZGtwR2NsWXdiV2RhZGtoWmFHWkxka3RKZDBObldVbExiMXBKZW1vd1JVRjNUWGNLVG5wRlZrMUNUVWRCTVZWRlEyaE5UV015Ykc1ak0xSjJZMjFWZFZwSFZqSk5ValIzU0VGWlJGWlJVVVJGZUZaNllWZGtlbVJIT1hsYVV6RndZbTVTYkFwamJURnNXa2RzYUdSSFZYZElhR05PVFdwVmQwOVVSVFZOVkd0M1RXcEJlVmRvWTA1TmFsVjNUMVJGTlUxVWEzaE5ha0Y1VjJwQlFVMUdhM2RGZDFsSUNrdHZXa2w2YWpCRFFWRlpTVXR2V2tsNmFqQkVRVkZqUkZGblFVVTVlalZRZW1SdWFqVkNNSGc0THk4dlEybGtaakpHYmtoRFN6UlZVa2xMTmtRd2NYVUthVmhMUVVSV1pFMXZSelU1V21sa1NtdFdTblkzU1UwMlJHRlFiMUJHU201WFMwSlRhV2hYWTJkQlZVOTNhR1p2WVhGUFEwRmlSWGRuWjBkMFRVRTBSd3BCTVZWa1JIZEZRaTkzVVVWQmQwbElaMFJCVkVKblRsWklVMVZGUkVSQlMwSm5aM0pDWjBWR1FsRmpSRUY2UVdSQ1owNVdTRkUwUlVablVWVlhhMWx2Q2t4TUwzUjNSelpRY1ZKaU9WbFpNSFZTYjBOUE9YbHpkMGgzV1VSV1VqQnFRa0puZDBadlFWVXpPVkJ3ZWpGWmEwVmFZalZ4VG1wd1MwWlhhWGhwTkZrS1drUTRkMWxuV1VSV1VqQlNRVkZJTDBKR1ozZFdiMXBWWVVoU01HTklUVFpNZVRsd1l6Tk9NVnBZU1hWYVZ6VnRZak5LYWxwVE5XdGFXRmwyVGtkUmVBcE5lbEV3VDFSTk5GcEVVbXROYWsweldYcGthRmx0Um0xYVYxVTBUVzFaZWs0eVdUUk5hbWN5VFhwS2FsbHFUbXRPUXpsdFdXMU5lVnBxYTNoYVJGcHRDbHB0U1RKYVZFVXhUVU5uUjBOcGMwZEJVVkZDWnpjNGQwRlJSVVZIYldnd1pFaENlazlwT0haaFdFNTZaRmRXZVV4dFZuVmFiVGw1V1RKVmRWcEhWaklLVFVOdlIwTnBjMGRCVVZGQ1p6YzRkMEZSWjBWSVFYZGhZVWhTTUdOSVRUWk1lVGx3WXpOT01WcFlTWFZhVnpWdFlqTkthbHBUTld0YVdGbDNaMWx6UndwRGFYTkhRVkZSUWpGdWEwTkNRVWxGWmxGU04wRklhMEZrZDBSa1VGUkNjWGh6WTFKTmJVMWFTR2g1V2xwNlkwTnZhM0JsZFU0ME9ISm1LMGhwYmt0QkNreDViblZxWjBGQlFWcHNhbGQwYXpWQlFVRkZRWGRDU1UxRldVTkpVVVJ6Ymxsc2NVdEJjMng1SzBob09UWmpVWGhaUm1VMlZtOVdWbHBJYVZGNWJHY0tjMDk1VkVSUUswbDBRVWxvUVVwWmJXNXRVSFp3Tmxoa1lsb3JlV1pPTUVKMGVWRmpabU5EUjFSS09VRnJUVEJwZW5CblpuTjZTMVZOUVc5SFEwTnhSd3BUVFRRNVFrRk5SRUV5WjBGTlIxVkRUVkZEYm05RE5tWXpTSEJ1UkUxamFXOURUVXBNVmxSa2VFRlJXa0ZJWm14cFZWbGhOWE4yYUhoVlYyTlFjVTV2Q21wMGJEQmtWRVJ4ZVhwRE5VVXJObUZXZFZGRFRVTnFNbFl4UVVkWWVXaEtWVFpoT0VkQloybERVMUY0VWxWS1QzcE1NMk00ZUdWSldGcFlVSHB5UzFjS1EzRndaV1psUkZBcldUVnZVWGRXTWl0MGN6VnFRVDA5Q2kwdExTMHRSVTVFSUVORlVsUkpSa2xEUVZSRkxTMHRMUzBLIn1dfX0=".to_string(),
            log_id: "c0d23d6ad406973f9559f3ba2d1ca01f84147d8ffc5b8445c224f98b9591801d".to_string(),
            inclusion_proof: serde_json::to_vec(&serde_json::json!({
                "checkpoint": "rekor.sigstore.dev - 1193050959916656506\n539287087\nSqEgA/awGyWX5G6UkROunIvovqGy8AkwN6p5J9yOmTI=\n\n— rekor.sigstore.dev wNI9ajBFAiB7yTrgxhYBPoeAzrIZgAtot/FHaGVizXgg2WnEtaHszgIhAIs7wEP80CgUF38LT4f5VldywcllZyLoZBCPUbgcCd97\n",
                "hashes": ["cd3c5790a7b60232dc5950c58b08234237300b5165275e3d5605b85d7509bb59","15a8792ad0a83708132722ef306ca31a00d3d7664c3dbf2093ece633f1b75ab7","73302dd0d76ea21d53802369a5dffade552c197c99d204071caaedce6ff5ba82","a00ec12fc8e33e68358f7609247b69b1069f9bd7f13d9937fbd0d5daaf89b2c2","bf0d53549839b4740c86b1e4cdd46961c9bf3d44afc7c71b9a9b3253ad95b55d","d1dee5e0b76732345be80119421919ac3c905a9ccd3bc857619c65fdadee9f05","b17333ab0b2d3d6ae048fe9cb61c0deac1e20f486fa838248df617b5ceac95b5","a4f830001a79a49c2b9989665d91e02d81c0d206aa4a094b78eb674952c6fb5e","f832f7b7d9464b248c85b288e23924a79afc6bc4410da86287c7d033eae9d772","5304bbcf2c6946304d656177f319412cec4a6b4240b666b13c0265e4703c3a4e","af74d488cfd82384eb29de0d1af0d8ca0625ad6ecd7e396cd70b111abf6e6fff","62019d914aac2d0649b3ce5cc21e53c0a8943e278071a3a8fc7cde841e08b538","44ca7ab95f93e42d97a0e89a4a574d08e4d96ec1adb24999ac9b16f9b7d3b8ef","2dc6246868db514821162526da0a1e41bc453e9b94df6c94285f4974ad2e733e","e42ea2d488e90d0ebec95c4bf1b8ec08921aa9e55a8d750c114716b8c0a440a4","8267cbedb753933a3e286c88cf4fe35f85a875eada5f13ff44b42f26edb29ce2","6e2872966575e708696ad863157242ece244cc3e84d08bbacee01efdd5b8013b","9f9ff81f9a7b92e44af4e8ad2aabcb7501870d2db78324e3f9bacd1f207d282f","b4f2ffb8d62862fb81bb31b7be17058bce386bea055d233edfc350878542585d","59337b4b41e3daeb2e9546e43394d209ec27a82b8fed76f99d07792f5cdf3233","f03fa41a84ba4761836f221ae476b768254504d72d6f93d2babf91752355105b","acef6260ba3636377037499793b9c208f99416d05c09128c3a44dfb12d072666","75985ee987231b6b0355ee079bcdd7b328acb18ee3d7b1200a8ca9c05d0c733c","9febe26342cf714f05482ec299a3da18a6f96a38c8cd79931345de0f22e425f0","1938e12c16b6d4da3142f4d8e07301a26db8633bb80cc05dc9d90db6812c9f24","37d003dbbe2c4ca4721463df5c677afa0e920e1a3a0094c752c05f52ea2b2838","6da9de7e125f296b6906ff86682108945244d360f203a95c98c4c892c5c3163e","d667f2f782a9708b6ab211fdfa0c2a57a8dc72ea5c68ca55b05dbc35ec3ccc36","bd2ecee28cc72106495818a8bfe9a4a48dbb184f3302654212445c3f7343c8d1","b03dfef61d6e459901f9391e1f32fd2c77a1e599b36868ea3c3246d49c936eb4"],
                "logIndex": 417126755,
                "rootHash": "4aa12003f6b01b2597e46e949113ae9c8be8bea1b2f0093037aa7927dc8e9932",
                "treeSize": 539287087
            })).unwrap(),
            signed_entry_timestamp: "MEYCIQDL9T2/4iJM+QIE5w3+qM+cw4evLgV227d/p5yF9F5V+gIhALymd5B6+A7LBDGtzMFjSV9BU84k1aH1tjhMzZKQGTY4".to_string(),
            integrated_time: "2025-09-19T19:02:07Z".to_string(),
        };

        println!(
            "\n🔐 Testing with FRESH Rekor entry WITH CHECKPOINT (logIndex {}, fetched 2025-11-02)",
            entry.log_index
        );
        println!("UUID: {}", entry.uuid);
        println!("Integrated Time: {}", entry.integrated_time);

        let keyring =
            RekorKeyring::from_embedded_trust_root().expect("Failed to load Rekor keyring");

        println!("\n⏳ Verifying SET signature...");
        let set_result = keyring.verify_set(&entry);
        match &set_result {
            Ok(()) => println!("✅ SET verified!"),
            Err(e) => {
                println!("❌ SET failed: {}", e);
                panic!("SET verification must pass with fresh production data");
            }
        }

        println!("\n⏳ Verifying inclusion proof...");
        let inclusion_result = keyring.verify_inclusion_proof(&entry);
        match &inclusion_result {
            Ok(()) => println!("✅ Inclusion proof verified!"),
            Err(e) => {
                println!("❌ Inclusion proof failed: {}", e);
                panic!("Inclusion proof verification must pass with fresh production data");
            }
        }

        println!("\n🎉 SUCCESS! Both SET and inclusion proof verified with fresh production data!");
    }

    /// Test with ACTUAL FAILING entry from GitHub Actions (logIndex 702001471)
    ///
    /// This is the entry that's currently failing in CI with:
    /// "Computed root hash does not match expected root"
    #[test]
    // The hardcoded data is inconsistent: SHA-256(0x00 || body) is f8b8e6d6…
    // but the UUID's leaf hash is 0f907d46…, and the SET does not verify,
    // so the body is not this entry's body. Not evidence either way.
    #[ignore]
    fn test_verify_github_actions_failing_entry() {
        use super::super::RekorEntry;

        // This is the actual entry from the failing GitHub Actions test
        let entry = RekorEntry {
            uuid: "108e9186e8c5677a0f907d46857881860e5e9a6e2612af592d27bb9e23a0b9c1c55db78582c8cc3c".to_string(),
            log_index: 702001471,
            body: "eyJhcGlWZXJzaW9uIjoiMC4wLjEiLCJraW5kIjoiaGFzaGVkcmVrb3JkIiwic3BlYyI6eyJkYXRhIjp7Imhhc2giOnsiYWxnb3JpdGhtIjoic2hhMjU2IiwidmFsdWUiOiI5M2E0NGJiYjk2Yzc1MTIxOGU0YzAwZDQ3OWU0YzE0MzU4MTIyYTM4OWFjY2ExNjIwNWIxZTRkMGRjNWY5NDc2In19LCJzaWduYXR1cmUiOnsiY29udGVudCI6InNtMFZLVnZjU01MOGdlKzNpWjVtczNaYjZSaFBteEEzWDNkTVpCMGZnMkMzQWZXRGlybzFKN01EN0pNTXpzb2dySFc1NWlpV1FUcUFkZlI4WVEwVm9RPT0iLCJwdWJsaWNLZXkiOnsiY29udGVudCI6IkxTMHRMUzFDUlVkSlRpQkRSVkpVU1VaSlEwRlVSUzB0TFMwdENrMUpTVWR5ZWtORFFtcFhaMEYzU1VKQlowbFZTbVp1VkV0bk9FdHNRM1UwVVhaQ00xSkdORVJCYjBadGFESm5kME5uV1VsTGIxcEplbW93UlVGM1RYY0tUbnBGVmsxQ1RVZEJNVlZGUTJoTlRXTXliRzVqTTFKMlkyMVZkVnBIVmpKTlVqUjNTRUZaUkZaUlVVUkZlRlo2WVZka2VtUkhPWGxhVXpGd1ltNVNiQXBqYlRGc1drZHNhR1JIVlhkSWFHTk9UV3BWZUUxVVJURk5SR3N3VFdwRmQxZG9ZMDVOYWxWNFRWUkZNVTFFYXpGTmFrVjNWMnBCUVUxR2EzZEZkMWxJQ2t0dldrbDZhakJEUVZGWlNVdHZXa2w2YWpCRVFWRmpSRkZuUVVWSFpVeFRNR3R0TDFVclkyMWxRa1JSV0VZM1dFTlNXRmx3TUV3MFVDOWpjVWM1UjAwS01qVTFWM1l5THk5bGRGRjFWRGRKTUZOelNIcHZMelkwVTNWMWJHSkpWV2swVUZCRWJqSlJjWFJxTDJFek0wSnNOSEZQUTBKV1VYZG5aMVpSVFVFMFJ3cEJNVlZrUkhkRlFpOTNVVVZCZDBsSVowUkJWRUpuVGxaSVUxVkZSRVJCUzBKblozSkNaMFZHUWxGalJFRjZRV1JDWjA1V1NGRTBSVVpuVVZWd09YUndDa0UzU0ZoV1p6RjJTR0k1WkVJcldtRlFXa1k1VW5JNGQwaDNXVVJXVWpCcVFrSm5kMFp2UVZVek9WQndlakZaYTBWYVlqVnhUbXB3UzBaWGFYaHBORmtLV2tRNGQxaG5XVVJXVWpCU1FWRklMMEpHVVhkVmIxcFJZVWhTTUdOSVRUWk1lVGx1WVZoU2IyUlhTWFZaTWpsMFRETkNNV0pJVG14YVZ6VnVZVmMxYkFwTU0yUjZXWGs0ZFZveWJEQmhTRlpwVEROa2RtTnRkRzFpUnprelkzazVlV1JZVGpCTWJteDBZa1ZDZVZwWFducE1NMEl4WWtkM2RrMXFRWFppVjFaNUNsb3lWWGRQVVZsTFMzZFpRa0pCUjBSMmVrRkNRVkZSY21GSVVqQmpTRTAyVEhrNU1HSXlkR3hpYVRWb1dUTlNjR0l5TlhwTWJXUndaRWRvTVZsdVZub0tXbGhLYW1JeU5UQmFWelV3VEcxT2RtSlVRV0ZDWjI5eVFtZEZSVUZaVHk5TlFVVkRRa0Y0ZDJSWGVITllNMHBzWTFoV2JHTXpVWGRPWjFsTFMzZFpRZ3BDUVVkRWRucEJRa0YzVVc5YWJWRXdUbXBKTUZwSFJYaE5WRVYzVGtkR2FrNUVaM2xOUkU1cldYcFJlRTlIU1hoYVJFcHBXa1JCZDA1cVdUSk9WMUpyQ2xwcVFWRkNaMjl5UW1kRlJVRlpUeTlOUVVWRlFrRktSRk5VUVdSQ1oyOXlRbWRGUlVGWlR5OU5RVVZHUWtFNWQyUlhlSHBhVjFaMVdqSnNkVnBUT1RNS1l6Sk5kMGxCV1V0TGQxbENRa0ZIUkhaNlFVSkNaMUZUWTIxV2JXTjVPWGRrVjNoelRIcEpkMHd5TVd4amJXUnNUVVJ6UjBOcGMwZEJVVkZDWnpjNGR3cEJVV2RGVEZGM2NtRklVakJqU0UwMlRIazVNR0l5ZEd4aWFUVm9XVE5TY0dJeU5YcE1iV1J3WkVkb01WbHVWbnBhV0VwcVlqSTFNRnBYTlRCTWJVNTJDbUpVUW1kQ1oyOXlRbWRGUlVGWlR5OU5RVVZLUWtaSlRWVkhhREJrU0VKNlQyazRkbG95YkRCaFNGWnBURzFPZG1KVE9YZGtWM2g2V2xkV2RWb3liSFVLV2xNNU0yTXlUWFpNYldSd1pFZG9NVmxwT1ROaU0wcHlXbTE0ZG1RelRYWmpibFo2WkVNMU5XSlhlRUZqYlZadFkzazVkMlJYZUhOTWVrbDNUREl4YkFwamJXUnNUVVJuUjBOcGMwZEJVVkZDWnpjNGQwRlJiMFZMWjNkdldtMVJNRTVxU1RCYVIwVjRUVlJGZDA1SFJtcE9SR2Q1VFVST2ExbDZVWGhQUjBsNENscEVTbWxhUkVGM1RtcFpNazVYVW10YWFrRmtRbWR2Y2tKblJVVkJXVTh2VFVGRlRFSkJPRTFFVjJSd1pFZG9NVmxwTVc5aU0wNHdXbGRSZDAxbldVc0tTM2RaUWtKQlIwUjJla0ZDUkVGUmEwUkRTbTlrU0ZKM1kzcHZka3d5WkhCa1IyZ3hXV2sxYW1JeU1IWmpTRlp6WXpKV2JHSnRaSEJpYlZWMlpETk9hZ3BOUkdkSFEybHpSMEZSVVVKbk56aDNRVkV3UlV0bmQyOWFiVkV3VG1wSk1GcEhSWGhOVkVWM1RrZEdhazVFWjNsTlJFNXJXWHBSZUU5SFNYaGFSRXBwQ2xwRVFYZE9hbGt5VGxkU2ExcHFRV2xDWjI5eVFtZEZSVUZaVHk5TlFVVlBRa0pSVFVWdVNteGFiazEyWTBoV2MySkRPSGxOUXpsMFdsaEtibHBVUVdFS1FtZHZja0puUlVWQldVOHZUVUZGVUVKQmQwMURha1YzVDBSbmVVOVVUWGxPVkVsM1RHZFpTMHQzV1VKQ1FVZEVkbnBCUWtWQlVXZEVRalZ2WkVoU2R3cGplbTkyVERKa2NHUkhhREZaYVRWcVlqSXdkbU5JVm5Oak1sWnNZbTFrY0dKdFZYZEhVVmxMUzNkWlFrSkJSMFIyZWtGQ1JWRlJURVJCYTNsTlZFMTRDazFxVVhoUFJGVjNXVUZaUzB0M1dVSkNRVWRFZG5wQlFrVm5VbE5FUmtKdlpFaFNkMk42YjNaTU1tUndaRWRvTVZscE5XcGlNakIyWTBoV2MyTXlWbXdLWW0xa2NHSnRWWFprTTA1cVRIazFibUZZVW05a1YwbDJaREk1ZVdFeVduTmlNMlI2VEROS01XTXpVWFZsVnpGelVVaEtiRnB1VFhaalNGWnpZa000ZVFwTlF6bDBXbGhLYmxwVVFUUkNaMjl5UW1kRlJVRlpUeTlOUVVWVVFrTnZUVXRIV210T1JGbDVUa2RTYUUxVVJYaE5SRkpvV1hwUk5FMXFRWHBhUjAwd0NrMVVhR2xOVjFGNVdXMVJkMDFFV1RKT2FsWnJXa2RaZDBoQldVdExkMWxDUWtGSFJIWjZRVUpHUVZGUFJFRjRkMlJYZUhOWU0wcHNZMWhXYkdNelVYY0tWbWRaUzB0M1dVSkNRVWRFZG5wQlFrWlJVa2xFUlZwdlpFaFNkMk42YjNaTU1tUndaRWRvTVZscE5XcGlNakIyWTBoV2MyTXlWbXhpYldSd1ltMVZkZ3BrTTA1cVRESkdhbVJIYkhaaWJrMTJZMjVXZFdONU9IaFBWRTAwVG5wck1VOVVUWGhOZVRsb1pFaFNiR0pZUWpCamVUaDRUVUpaUjBOcGMwZEJVVkZDQ21jM09IZEJVbGxGUTBGM1IyTklWbWxpUjJ4cVRVbEhURUpuYjNKQ1owVkZRV1JhTlVGblVVTkNTREJGWlhkQ05VRklZMEV6VkRCM1lYTmlTRVZVU21vS1IxSTBZMjFYWXpOQmNVcExXSEpxWlZCTE15OW9OSEI1WjBNNGNEZHZORUZCUVVkaGFIVlVSWGhuUVVGQ1FVMUJVMFJDUjBGcFJVRnpabUZJUmtWQmVncFFhR1pPTlM4MVVURnVWSGRFYjB4S1MwSnhhRGhMWjBadlNIQjNTa1pGZGtWNVVVTkpVVU5qY2tsaWRrbENUM1ZRWjNRemRVSlBRVFZ2VjJVMVdETkRDbmxYVms1WU9USktPV001TTAxU1FuQlBla0ZMUW1kbmNXaHJhazlRVVZGRVFYZE9iMEZFUW14QmFrVkJaMVJZUVU1TWFGRTNibUZRYTB0dFdTdEVVMUVLZVRoRFdUTklVbXh5TDFaMGExSlhVVTEzUTNaTWJ6SlljemxLVjBsbWRrSnZUR1pZVml0eGMxUnBRV05CYWtKdFJITnlVMFF3V1ZsUFoyeG1URTB5TndwbmJuZFJkVlpWWkRkM01WWlhlRWRxTUd0NFdpOWxNVFpIWVc5SmJtMW9PRFZtVWxGNFZGWnJaSGRyT1dWc1p6MEtMUzB0TFMxRlRrUWdRMFZTVkVsR1NVTkJWRVV0TFMwdExRb3RMUzB0TFVKRlIwbE9JRU5GVWxSSlJrbERRVlJGTFMwdExTMEtUVWxKUTBkcVEwTkJZVWRuUVhkSlFrRm5TVlZCVEc1V2FWWm1ibFV3WW5KS1lYTnRVbXRJY200dlZXNW1ZVkYzUTJkWlNVdHZXa2w2YWpCRlFYZE5kd3BMYWtWV1RVSk5SMEV4VlVWRGFFMU5ZekpzYm1NelVuWmpiVlYxV2tkV01rMVNSWGRFZDFsRVZsRlJSRVYzYUhwaFYyUjZaRWM1ZVZwVVFXVkdkekI1Q2sxcVFUQk5WRTE1VFVSQk1rMVVWbUZHZHpCNlRWUkZkMDFFVlhoTmVsVXlUbFJvWVUxRVkzaEdWRUZVUW1kT1ZrSkJiMVJFU0U1d1dqTk9NR0l6U213S1RHMVNiR1JxUldWTlFuZEhRVEZWUlVGNFRWWmpNbXh1WXpOU2RtTnRWWFJoVnpVd1dsaEtkRnBYVW5CWldGSnNUVWhaZDBWQldVaExiMXBKZW1vd1F3cEJVVmxHU3pSRlJVRkRTVVJaWjBGRk9ISldVeTk1YzBnclRrOTJkVVJhZVZCSlduUnBiR2RWUmpsT2JHRnlXWEJCWkRsSVVERjJRa0pJTVZVMVExWTNDamRNVTFNM2N6QmFhVWcwYmtVM1NIWTNjSFJUTmt4MmRsSXZVMVJyTnprNFRGWm5UWHBNYkVvMFNHVkpaa1l6ZEVoVFlXVjRUR05aY0ZOQlUzSXhhMU1LTUU0dlVtZENTbm92T1dwWFEybFlibTh6YzNkbFZFRlBRbWRPVmtoUk9FSkJaamhGUWtGTlEwRlJXWGRGZDFsRVZsSXdiRUpCZDNkRFoxbEpTM2RaUWdwQ1VWVklRWGROZDBWbldVUldVakJVUVZGSUwwSkJaM2RDWjBWQ0wzZEpRa0ZFUVdSQ1owNVdTRkUwUlVablVWVXpPVkJ3ZWpGWmEwVmFZalZ4VG1wd0NrdEdWMmw0YVRSWldrUTRkMGgzV1VSV1VqQnFRa0puZDBadlFWVlhUVUZsV0RWR1JuQlhZWEJsYzNsUmIxcE5hVEJEY2taNFptOTNRMmRaU1V0dldra0tlbW93UlVGM1RVUmFkMEYzV2tGSmQxQkRjMUZMTkVSWmFWcFpSRkJKWVVScE5VaEdTMjVtZUZoNE5rRlRVMVp0UlZKbWMzbHVXVUpwV0RKWU5sTktVZ3B1V2xVNE5DODVSRnBrYmtaMmRuaHRRV3BDVDNRMlVYQkNiR00wU2k4d1JIaDJhMVJEY1hCamJIWjZhVXcyUWtORFVHNXFaR3hKUWpOUWRUTkNlSE5RQ20xNVoxVlpOMGxwTW5waVpFTmtiR2xwYjNjOUNpMHRMUzB0UlU1RUlFTkZVbFJKUmtsRFFWUkZMUzB0TFMwS0xTMHRMUzFDUlVkSlRpQkRSVkpVU1VaSlEwRlVSUzB0TFMwdENrMUpTVUk1ZWtORFFWaDVaMEYzU1VKQlowbFZRVXhhVGtGUVJtUjRTRkIzYW1WRWJHOUVkM2xaUTJoQlR5ODBkME5uV1VsTGIxcEplbW93UlVGM1RYY0tTMnBGVmsxQ1RVZEJNVlZGUTJoTlRXTXliRzVqTTFKMlkyMVZkVnBIVmpKTlVrVjNSSGRaUkZaUlVVUkZkMmg2WVZka2VtUkhPWGxhVkVGbFJuY3dlUXBOVkVWM1RVUmplRTE2VlRKT1ZHeGhSbmN3ZWsxVVJYZE5SRlY0VFhwVk1rNVVhR0ZOUTI5NFJsUkJWRUpuVGxaQ1FXOVVSRWhPY0ZvelRqQmlNMHBzQ2t4dFVteGtha1ZTVFVFNFIwRXhWVVZCZUUxSll6SnNibU16VW5aamJWVjNaR3BCVVVKblkzRm9hMnBQVUZGSlFrSm5WWEpuVVZGQlNXZE9hVUZCVkRjS1dHVkdWRFJ5WWpOUVVVZDNVelJKWVdwMFRHc3pMMDlzYm5CbllXNW5ZVUpqYkZsd2MxbENjalZwS3pSNWJrSXdOMk5sWWpOTVVEQlBTVTlhWkhobGVBcFlOamxqTldsV2RYbEtVbEVyU0hvd05YbHBLMVZHTTNWQ1YwRnNTSEJwVXpWemFEQXJTREpIU0VVM1UxaHlhekZGUXpWdE1WUnlNVGxNT1dkbk9USnFDbGw2UW1oTlFUUkhRVEZWWkVSM1JVSXZkMUZGUVhkSlFrSnFRVkJDWjA1V1NGSk5Ra0ZtT0VWQ1ZFRkVRVkZJTDAxQ01FZEJNVlZrUkdkUlYwSkNVbGtLZDBJMVptdFZWMnhhY1d3MmVrcERhR3Q1VEZGTGMxaEdLMnBCWmtKblRsWklVMDFGUjBSQlYyZENVbGwzUWpWbWExVlhiRnB4YkRaNlNrTm9hM2xNVVFwTGMxaEdLMnBCUzBKblozRm9hMnBQVUZGUlJFRjNUbkJCUkVKdFFXcEZRV294YmtobFdGcHdLekV6VGxkQ1RtRXJSVVJ6UkZBNFJ6RlhWMmN4ZEVOTkNsZFFMMWRJVUhGd1lWWnZNR3BvYzNkbFRrWmFaMU56TUdWRk4zZFpTVFJ4UVdwRlFUSlhRamx2ZERrNGMwbHJiMFl6ZGxwWlpHUXpMMVowVjBJMVlqa0tWRTVOWldFM1NYZ3ZjM1JLTlZSbVkweE1aVUZDVEVVMFFrNUtUM05STkhadVFraEtDaTB0TFMwdFJVNUVJRU5GVWxSSlJrbERRVlJGTFMwdExTMEsifX19fQ==".to_string(),
            log_id: "c0d23d6ad406973f9559f3ba2d1ca01f84147d8ffc5b8445c224f98b9591801d".to_string(),
            inclusion_proof: serde_json::to_vec(&serde_json::json!({
                "checkpoint": "rekor.sigstore.dev - 1193050959916656506\n580105391\nxxKAn3hOPRUnzUt2zyR5IqdjR4K2/M3ZnjFozykgtkE=\n\n— rekor.sigstore.dev wNI9ajBEAiA8N8iFmcaGu+fU22RDcfRaUv9Vp7yF+/NSOTH2RLXguAIgLlHTOwnpAkAnvn9fEFipT5aBiS9lof4D0ulP05fOL6Q=\n",
                "hashes": ["57f52d1312f77f083e70205e4e5c0ce548209c5dd16fc2e86538780e51c25878","dd6903679aa3a907e52f34ab1fcfb98fcd7493d3d9c54aa4df53fcd507fcb689","78f266c95b2f7176369fd9c4d7bca6cd9f9fabbb580e79f496f474c2524f1acb","25bd63bd85a402425b419a1d091ff6015420cc661d9751bf312474bae7d2dce2","1dda0f6d09c0012efca4af393e40474553029ae3b0418423ae24909cf521b8b9","eb1c807b68e72e7781659f38330d7eab95ee5192381034eb301c233bdce7335e","b452e188e7a5df0a1600b65933f262d4787fb46dfe71b5148cc6d6950adb8410","33202d97d051f2cf40b36af7e7348441ef1044a38980ee3ab8783443f82acbd9","77d401e26642ada07dc2e8a086f0794ee6db8c2e5b1b441efff857d67217aec0","5d7679e3e7c0f4dc9908659cf20797b275d7734b77f3b943c18bffd09b6970b6","3955192e884350df585a462c12e7602d5eaad1cf210a182a4492f6f1ec72c5e1","74c3d949b24785e81e77517e88c8c366e24a6fcd326261149e80d3c1c984f194","ac7712decadbdafb5c248cedbff9eb9ea15259d38fbe57cc655694912be13cf0","97a7aa7f00bf97be2abed71140fb42d4d17fe4dec0802f2d7fa5b6b6f6e2f6ae","50b40f38cf2e668f063a8e2d2705f79b115522a095894227896a7cbc8b6e6a14","31fd20d296481a708ce45dbdf44d3e9a2afd21e9910f477e05f3f621f41a93b8","3d2f488e4ef368eff88e5cf799996f1f1dede51c49c70c505ca8815079d61136","9e5450df8f5ab739cf4ef476d668f609222b9792f7cc6bcf06e8f2e237c72e5f","6f34c9b02eca3e40b97550f6b97442e60a62613d43498a31bd28463d7c232c12","7f68f59633118f03bca377fd9d2a754bcc6edba20b7a101f51fdf096dad908a5","4f80ea583e36840b4dfaf5fc8ca096aa80b899e13825e908f4bc5818270fcb53"],
                "logIndex": 580097209,
                "rootHash": "c712809f784e3d1527cd4b76cf247922a7634782b6fccdd99e3168cf2920b641",
                "treeSize": 580105391
            })).unwrap(),
            signed_entry_timestamp: "MEUCIC+y+Re027QNWO4Q1KdxATfbqX345ucIVol5jaiE1VraAiEA63PhkF/lh4mbbsbcb2wEJHf/hwMKd2IWZqiEgWz6zWg=".to_string(),
            integrated_time: "2025-11-15T09:42:11Z".to_string(),
        };

        println!(
            "\n🔐 Testing FAILING entry from GitHub Actions (logIndex {})",
            entry.log_index
        );
        println!("UUID: {}", entry.uuid);
        println!("Integrated Time: {}", entry.integrated_time);
        println!("Tree size: 580105391, Proof log index: 580097209");

        let keyring =
            RekorKeyring::from_embedded_trust_root().expect("Failed to load Rekor keyring");

        println!("\n⏳ Verifying SET signature...");
        let set_result = keyring.verify_set(&entry);
        match &set_result {
            Ok(()) => println!("✅ SET verified!"),
            Err(e) => {
                println!("❌ SET failed: {}", e);
                panic!("SET verification must pass");
            }
        }

        println!("\n⏳ Verifying inclusion proof...");
        let inclusion_result = keyring.verify_inclusion_proof(&entry);
        match &inclusion_result {
            Ok(()) => println!("✅ Inclusion proof verified!"),
            Err(e) => {
                println!("❌ Inclusion proof failed: {}", e);
                panic!("Inclusion proof verification must pass");
            }
        }

        println!("\n🎉 SUCCESS! GitHub Actions entry verified!");
    }

    // ------------------------------------------------------------------------
    // Inclusion proofs against a signed checkpoint (REQ-40, sigil#137).
    //
    // Two families. The real fixture (a Rekor v1 entry from rekor.sigstore.dev,
    // fetched 2025-11-01, checkpoint size == proof tree size) is the positive
    // control and the base for planted tampering. The synthetic tree, signed
    // by a test key, carries the forgeries the pre-fix verifier accepted: a
    // self-consistent proof with no checkpoint, or with a validly signed
    // checkpoint of a different tree size.
    // ------------------------------------------------------------------------

    const FIXTURE_JSON: &str =
        include_str!("rekor_verifier.rs.test_data/recent_entry_20251101_175321.json");

    fn fixture_entry() -> RekorEntry {
        let v: serde_json::Value = serde_json::from_str(FIXTURE_JSON).unwrap();
        RekorEntry {
            uuid: v["uuid"].as_str().unwrap().to_string(),
            log_index: v["logIndex"].as_u64().unwrap(),
            body: v["body"].as_str().unwrap().to_string(),
            log_id: v["logID"].as_str().unwrap().to_string(),
            inclusion_proof: serde_json::to_vec(&v["inclusionProof"]).unwrap(),
            signed_entry_timestamp: v["signedEntryTimestamp"].as_str().unwrap().to_string(),
            integrated_time: v["integratedTime"].as_str().unwrap().to_string(),
        }
    }

    fn with_proof(
        mut entry: RekorEntry,
        f: impl FnOnce(&mut serde_json::Map<String, serde_json::Value>),
    ) -> RekorEntry {
        let mut proof: serde_json::Value = serde_json::from_slice(&entry.inclusion_proof).unwrap();
        f(proof.as_object_mut().unwrap());
        entry.inclusion_proof = serde_json::to_vec(&proof).unwrap();
        entry
    }

    fn embedded() -> RekorKeyring {
        RekorKeyring::from_embedded_trust_root().unwrap()
    }

    fn inclusion_err(keyring: &RekorKeyring, entry: &RekorEntry) -> String {
        match keyring.verify_inclusion_proof(entry) {
            Ok(()) => panic!("expected the inclusion proof to be rejected, it was accepted"),
            Err(e) => e.to_string(),
        }
    }

    /// Checkpoint text in Rekor's signed-note format, signed by `sk` and
    /// labelled with the fingerprint of `fingerprint_of`.
    fn checkpoint_text(
        sk: &p256::ecdsa::SigningKey,
        fingerprint_of: &VerifyingKey,
        origin: &str,
        size: u64,
        root: [u8; 32],
    ) -> String {
        use p256::ecdsa::signature::DigestSigner;
        let note = CheckpointNote {
            origin: origin.to_string(),
            size,
            hash: root,
            other_content: vec![],
        };
        let marshalled = note.marshal();
        let sig: Signature = sk.sign_digest(|d: &mut Sha256| d.update(marshalled.as_bytes()));
        let mut sig_bytes = RekorKeyring::compute_key_fingerprint(fingerprint_of)
            .unwrap()
            .to_vec();
        sig_bytes.extend_from_slice(sig.to_der().as_bytes());
        format!(
            "{marshalled}\n— rekor.sigstore.dev {}\n",
            BASE64.encode(sig_bytes)
        )
    }

    /// Positive control: the real production entry verifies (SET and
    /// inclusion against its signed checkpoint). Before the merkle.rs fix
    /// the walk computed 7f5a0721… instead of the signed root e3b5321b….
    // rivet: verifies REQ-40
    #[test]
    fn test_fixture_inclusion_verifies_against_signed_checkpoint() {
        let keyring = embedded();
        let entry = fixture_entry();
        keyring.verify_set(&entry).expect("fixture SET");
        keyring
            .verify_inclusion_proof(&entry)
            .expect("the real fixture entry must verify against its signed checkpoint");
    }

    // rivet: verifies REQ-40
    #[test]
    fn test_fixture_rejects_tampered_proof_hash() {
        let entry = with_proof(fixture_entry(), |p| {
            let h = p["hashes"][3].as_str().unwrap();
            let first = if h.starts_with('0') { "1" } else { "0" };
            let flipped = format!("{first}{}", &h[1..]);
            p["hashes"][3] = serde_json::Value::String(flipped);
        });
        let err = inclusion_err(&embedded(), &entry);
        assert!(err.contains("Computed root hash does not match"), "{err}");
    }

    /// The checkpoint origin must be "rekor.sigstore.dev - <tree id>" with the
    /// tree id of the entry's own UUID. Each rejection changes one thing.
    #[test]
    fn test_checkpoint_origin_must_name_this_log_and_tree() {
        const TREE: u64 = 1193050959916656506;
        let uuid = format!("{TREE:016x}{}", "00".repeat(32));
        let check = |origin: &str| {
            let (_, mut cp) = signed_checkpoint();
            cp.note.origin = origin.to_string();
            RekorKeyring::validate_checkpoint_origin(&cp, &uuid)
        };

        check(&format!("rekor.sigstore.dev - {TREE}")).expect("genuine origin");
        for (origin, cause) in [
            (format!("rekor.example.com - {TREE}"), "origin hostname"),
            ("rekor.sigstore.dev - 1".to_string(), "tree ID mismatch"),
            ("rekor.sigstore.dev".to_string(), "origin format"),
            (format!("rekor.sigstore.dev - {TREE} - x"), "origin format"),
        ] {
            let err = check(&origin).expect_err(&origin).to_string();
            assert!(err.contains(cause), "{origin}: {err}");
        }
    }

    /// The same check through the public path: the genuine entry, filed under
    /// another tree's UUID, is rejected although proof and signature are intact.
    #[test]
    fn test_fixture_rejects_entry_from_another_tree() {
        let mut entry = fixture_entry();
        entry.uuid = format!("{}{}", "0".repeat(16), &entry.uuid[16..]);
        let err = inclusion_err(&embedded(), &entry);
        assert!(err.contains("tree ID mismatch"), "{err}");
    }

    // rivet: verifies REQ-40
    #[test]
    fn test_fixture_rejects_missing_proof() {
        let mut entry = fixture_entry();
        entry.inclusion_proof.clear();
        let err = inclusion_err(&embedded(), &entry);
        assert!(err.contains("Missing inclusion proof"), "{err}");
    }

    // rivet: verifies REQ-40
    #[test]
    fn test_fixture_rejects_missing_checkpoint() {
        let entry = with_proof(fixture_entry(), |p| {
            p.remove("checkpoint");
        });
        let err = inclusion_err(&embedded(), &entry);
        assert!(err.contains("no checkpoint"), "{err}");
    }

    /// The checkpoint content is unchanged and carries the real v1 key's
    /// fingerprint, so only the signature check can reject it.
    // rivet: verifies REQ-40
    #[test]
    fn test_fixture_rejects_checkpoint_signed_by_wrong_key() {
        use p256::elliptic_curve::Generate;
        let keyring = embedded();
        let real_key = *keyring.key_for(REKOR_V1_LOG_ID).unwrap();
        let wrong = p256::ecdsa::SigningKey::try_generate().expect("system RNG");
        let entry = with_proof(fixture_entry(), |p| {
            let cp = Checkpoint::decode(p["checkpoint"].as_str().unwrap()).unwrap();
            let note = &cp.note;
            let text = checkpoint_text(&wrong, &real_key, &note.origin, note.size, note.hash);
            p["checkpoint"] = serde_json::Value::String(text);
        });
        let err = inclusion_err(&keyring, &entry);
        assert!(
            err.contains("Checkpoint signature verification failed"),
            "{err}"
        );
    }

    // rivet: verifies REQ-40
    #[test]
    fn test_fixture_rejects_checkpoint_size_not_proof_size() {
        let entry = with_proof(fixture_entry(), |p| {
            let size = p["treeSize"].as_u64().unwrap();
            p["treeSize"] = serde_json::json!(size + 1);
        });
        let err = inclusion_err(&embedded(), &entry);
        assert!(
            err.contains("differs from the inclusion proof tree size"),
            "{err}"
        );
    }

    // rivet: verifies REQ-40
    #[test]
    fn test_fixture_rejects_proof_root_not_checkpoint_root() {
        let entry = with_proof(fixture_entry(), |p| {
            p["rootHash"] = serde_json::Value::String("11".repeat(32));
        });
        let err = inclusion_err(&embedded(), &entry);
        assert!(err.contains("root hash mismatch"), "{err}");
    }

    // rivet: verifies REQ-40
    #[test]
    fn test_fixture_rejects_changed_body() {
        let mut entry = fixture_entry();
        let mut body = BASE64.decode(&entry.body).unwrap();
        let last = body.len() - 2;
        body[last] ^= 0x01;
        entry.body = BASE64.encode(body);
        let err = inclusion_err(&embedded(), &entry);
        assert!(err.contains("Computed root hash does not match"), "{err}");
    }

    const SYN_LOG_ID: &str = "synthetic-test-log";
    const SYN_TREE_ID: u64 = 1193050959916656506;
    const SYN_INDEX: usize = 5;

    struct SyntheticLog {
        keyring: RekorKeyring,
        sk: p256::ecdsa::SigningKey,
        vk: VerifyingKey,
    }

    impl SyntheticLog {
        fn new() -> Self {
            use p256::elliptic_curve::Generate;
            let sk = p256::ecdsa::SigningKey::try_generate().expect("system RNG");
            let vk = *sk.verifying_key();
            let keyring = RekorKeyring {
                keys: vec![(SYN_LOG_ID.to_string(), vk)],
                unsupported: vec![],
                source: "test".to_string(),
            };
            Self { keyring, sk, vk }
        }

        fn checkpoint(&self, size: u64, root: [u8; 32]) -> String {
            let origin = format!("rekor.sigstore.dev - {SYN_TREE_ID}");
            checkpoint_text(&self.sk, &self.vk, &origin, size, root)
        }
    }

    /// Leaf hashes of an n-leaf tree whose leaf SYN_INDEX is `body`.
    fn synthetic_leaves(n: usize, body: &[u8], salt: &str) -> Vec<[u8; 32]> {
        (0..n)
            .map(|i| {
                if i == SYN_INDEX {
                    merkle::compute_leaf_hash(body)
                } else {
                    merkle::compute_leaf_hash(format!("{salt}-{i}").as_bytes())
                }
            })
            .collect()
    }

    fn synthetic_entry(body: &[u8], proof: serde_json::Value) -> RekorEntry {
        let leaf = merkle::compute_leaf_hash(body);
        RekorEntry {
            uuid: format!("{SYN_TREE_ID:016x}{}", hex::encode(leaf)),
            log_index: SYN_INDEX as u64,
            body: BASE64.encode(body),
            log_id: SYN_LOG_ID.to_string(),
            inclusion_proof: serde_json::to_vec(&proof).unwrap(),
            signed_entry_timestamp: String::new(),
            integrated_time: String::new(),
        }
    }

    fn synthetic_proof(leaves: &[[u8; 32]], checkpoint: Option<String>) -> serde_json::Value {
        let root = merkle::reference::mth(leaves);
        let hashes: Vec<String> = merkle::reference::path(SYN_INDEX, leaves)
            .iter()
            .map(hex::encode)
            .collect();
        let mut proof = serde_json::json!({
            "hashes": hashes,
            "logIndex": SYN_INDEX,
            "rootHash": hex::encode(root),
            "treeSize": leaves.len(),
        });
        if let Some(cp) = checkpoint {
            proof["checkpoint"] = serde_json::Value::String(cp);
        }
        proof
    }

    /// Positive control for the synthetic family: the genuine 8-leaf tree
    /// with its signed checkpoint verifies, so the rejections below are not
    /// the synthetic setup rejecting everything.
    // rivet: verifies REQ-40
    #[test]
    fn test_synthetic_genuine_proof_verifies() {
        let log = SyntheticLog::new();
        let body = b"genuine entry";
        let leaves = synthetic_leaves(8, body, "log");
        let cp = log.checkpoint(8, merkle::reference::mth(&leaves));
        let entry = synthetic_entry(body, synthetic_proof(&leaves, Some(cp)));
        log.keyring
            .verify_inclusion_proof(&entry)
            .expect("genuine proof");
    }

    /// Forgery: an entry the log never saw, with a self-consistent proof to
    /// a root the attacker computed, and no checkpoint. Accepted before.
    // rivet: verifies REQ-40
    #[test]
    fn test_synthetic_forged_proof_without_checkpoint_is_rejected() {
        let log = SyntheticLog::new();
        let body = b"forged entry";
        let forged = synthetic_leaves(8, body, "attacker");
        let entry = synthetic_entry(body, synthetic_proof(&forged, None));
        let err = inclusion_err(&log.keyring, &entry);
        assert!(err.contains("no checkpoint"), "{err}");
    }

    /// Forgery: a self-consistent proof to an attacker root at size 8,
    /// shipped with a genuinely signed checkpoint of the real log at size 9.
    /// The pre-fix verifier skipped the root comparison when sizes differed.
    // rivet: verifies REQ-40
    #[test]
    fn test_synthetic_forged_proof_with_other_size_checkpoint_is_rejected() {
        let log = SyntheticLog::new();
        let real = synthetic_leaves(9, b"genuine entry", "log");
        let cp = log.checkpoint(9, merkle::reference::mth(&real));
        let body = b"forged entry";
        let forged = synthetic_leaves(8, body, "attacker");
        let entry = synthetic_entry(body, synthetic_proof(&forged, Some(cp)));
        let err = inclusion_err(&log.keyring, &entry);
        assert!(
            err.contains("differs from the inclusion proof tree size"),
            "{err}"
        );
    }

    /// Forgery at equal size: the proof's own root is the attacker's, the
    /// signed checkpoint is the real log's.
    // rivet: verifies REQ-40
    #[test]
    fn test_synthetic_forged_root_with_same_size_checkpoint_is_rejected() {
        let log = SyntheticLog::new();
        let real = synthetic_leaves(8, b"genuine entry", "log");
        let cp = log.checkpoint(8, merkle::reference::mth(&real));
        let body = b"forged entry";
        let forged = synthetic_leaves(8, body, "attacker");
        let entry = synthetic_entry(body, synthetic_proof(&forged, Some(cp)));
        let err = inclusion_err(&log.keyring, &entry);
        assert!(err.contains("root hash mismatch"), "{err}");
    }
}
