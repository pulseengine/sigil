//! Approval grants for wsc: signed, scoped, expiring capabilities that an
//! enforcer verifies offline before it allows an action.
//!
//! Four DSSE payload types, each signed by exactly one Ed25519 key:
//!
//! | payload type | signed by |
//! |---|---|
//! | [`payload_types::KEYLIST`] | the owner root key the caller pins |
//! | [`payload_types::GRANT`] | a `grant-signer` key from the key list |
//! | [`payload_types::REVOCATIONS`] | a `grant-signer` key from the key list |
//! | [`payload_types::GRANT_EVENT`] | an `enforcer-report` key from the key list |
//!
//! The DSSE `keyid` of the one signature is the signing key's kid: the
//! lowercase hex of the first 8 bytes of SHA-256 over the raw 32-byte
//! public key ([`kid`]).
//!
//! Every verify function takes the current time from the caller and reads no
//! clock. Each returns the parsed document or an error and decides nothing
//! else: use counting (by `jti`), scope matching and issuer policy stay with
//! the enforcer. Nothing here depends on a particular issuer: any signer
//! whose key is in a key list signed by the pinned root verifies (DD-14).
//!
//! The crate is `no_std` + `alloc` and depends only on wsc-dsse, serde,
//! serde_json, sha2 and ed25519-compact (REQ-47).

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;
use serde::{Deserialize, Deserializer};
use sha2::{Digest, Sha256};
use wsc_dsse::{DsseEnvelope, Ed25519DsseVerifier};

/// DSSE payload types this crate signs over.
pub mod payload_types {
    /// Root-signed list of grant-signer and enforcer-report keys.
    pub const KEYLIST: &str = "application/vnd.pulseengine.keylist.v1+json";
    /// A single approval grant.
    pub const GRANT: &str = "application/vnd.pulseengine.grant.v1+json";
    /// A revocation list of grant `jti`s.
    pub const REVOCATIONS: &str = "application/vnd.pulseengine.revocations.v1+json";
    /// An enforcer's report of what happened to a grant.
    pub const GRANT_EVENT: &str = "application/vnd.pulseengine.grant-event.v1+json";
}

/// Largest accepted decoded grant or grant-event payload, in bytes.
pub const MAX_PAYLOAD_BYTES: usize = 4096;
/// Largest accepted decoded key-list or revocation-list payload, in bytes.
/// Lists grow with the number of keys or revoked grants; 64 KiB holds about
/// 900 revocation entries.
pub const MAX_LIST_PAYLOAD_BYTES: usize = 65_536;
/// Bytes an envelope may carry beyond its base64 payload: payloadType, one
/// keyid and one base64 signature, and JSON punctuation.
const ENVELOPE_OVERHEAD_BYTES: usize = 1024;

/// The decoded-payload limit for a payload type.
fn payload_limit(payload_type: &str) -> usize {
    match payload_type {
        payload_types::KEYLIST | payload_types::REVOCATIONS => MAX_LIST_PAYLOAD_BYTES,
        _ => MAX_PAYLOAD_BYTES,
    }
}

/// Length of the standard padded base64 encoding of `n` bytes.
const fn base64_len(n: usize) -> usize {
    n.div_ceil(3) * 4
}
/// Clock skew allowed on either side of a grant's `nbf..exp` window, in seconds.
pub const CLOCK_SKEW_SECS: u64 = 60;
/// Longest `exp - nbf` for a `timed` grant, in seconds (8 h).
pub const MAX_TIMED_SECS: u64 = 28_800;
/// Longest `exp - nbf` for a `session` grant, in seconds (24 h).
pub const MAX_SESSION_SECS: u64 = 86_400;

/// Why a document was rejected.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum GrantError {
    /// The envelope is not valid DSSE JSON.
    Envelope,
    /// The envelope's payloadType is not the one this function verifies.
    PayloadType,
    /// The envelope does not carry exactly one signature.
    SignatureCount,
    /// The signature has no keyid, or the keyid is not in the key list.
    UnknownKid,
    /// The key list was not signed under the pinned root's kid.
    RootNotPinned,
    /// The key exists but its purpose does not allow this payload type.
    WrongPurpose,
    /// The key's `not_before..not_after` window does not cover `now`.
    KeyNotValid,
    /// The signature does not verify, or the key is malformed.
    BadSignature,
    /// The envelope or its payload is larger than the limit for its type
    /// ([`MAX_PAYLOAD_BYTES`] or [`MAX_LIST_PAYLOAD_BYTES`]).
    PayloadTooLarge,
    /// The payload is not valid JSON for its schema: unknown, duplicate,
    /// missing or wrongly typed fields.
    Schema,
    /// A field parsed but breaks a v1 rule; the string names the rule.
    Invalid(&'static str),
    /// The document's `kid` field differs from the signature's keyid.
    KidMismatch,
    /// The key list's version is below the caller's `min_version`.
    Rollback,
    /// The key list's `expires` is in the past.
    KeyListExpired,
    /// `now` is before the grant's `nbf` minus the allowed skew.
    NotYetValid,
    /// `now` is after the grant's `exp` plus the allowed skew.
    Expired,
    /// The grant's audience is not the caller's.
    Audience,
    /// The kiln instance digest is missing or differs from the caller's.
    InstanceDigest,
    /// The revocation list's `iat` is older than `max_age`, or in the future.
    Stale,
    /// The revocation list's `seq` is below the caller's `min_seq`.
    SeqRollback,
    /// A key's `alg` is not one this version accepts (v1: `ed25519`).
    UnsupportedAlg,
    /// The grant's `sub.agent`, `sub.session` or `sub.host` is not the
    /// presenting session the enforcer authenticated.
    Subject,
    /// A grant event names an enforcer or host other than the one its
    /// enforcer-report key is bound to in the key list.
    EnforcerMismatch,
}

impl core::fmt::Display for GrantError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            GrantError::Invalid(rule) => write!(f, "invalid: {rule}"),
            other => write!(f, "{other:?}"),
        }
    }
}

impl core::error::Error for GrantError {}

const HEX: &[u8; 16] = b"0123456789abcdef";

fn to_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}

/// True if `s` is exactly `len` lowercase hex digits.
pub fn is_lower_hex(s: &str, len: usize) -> bool {
    s.len() == len
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn from_hex32(s: &str) -> Option<[u8; 32]> {
    if !is_lower_hex(s, 64) {
        return None;
    }
    let nib = |b: u8| {
        if b.is_ascii_digit() {
            b - b'0'
        } else {
            b - b'a' + 10
        }
    };
    let raw = s.as_bytes();
    let mut out = [0u8; 32];
    for (i, o) in out.iter_mut().enumerate() {
        *o = (nib(raw[2 * i]) << 4) | nib(raw[2 * i + 1]);
    }
    Some(out)
}

/// A `sha256:` digest followed by 64 lowercase hex digits.
fn is_sha256_digest(s: &str) -> bool {
    s.strip_prefix("sha256:")
        .is_some_and(|h| is_lower_hex(h, 64))
}

/// Is a key with this `not_before..=not_after` window valid at `now`?
pub fn key_valid_at(not_before: u64, not_after: u64, now: u64) -> bool {
    not_before <= now && now <= not_after
}

/// `nbf <= exp`, and `exp - nbf` within the cap for `kind`: none for
/// `once`, [`MAX_TIMED_SECS`] for `timed`, [`MAX_SESSION_SECS`] for `session`.
pub fn check_span(kind: Kind, nbf: u64, exp: u64) -> Result<(), GrantError> {
    if nbf > exp {
        return Err(GrantError::Invalid("nbf after exp"));
    }
    let span = exp - nbf;
    match kind {
        Kind::Timed if span > MAX_TIMED_SECS => {
            Err(GrantError::Invalid("timed grant longer than 8 h"))
        }
        Kind::Session if span > MAX_SESSION_SECS => {
            Err(GrantError::Invalid("session grant longer than 24 h"))
        }
        _ => Ok(()),
    }
}

/// A signature algorithm a key may use. v1 accepts only Ed25519; any other
/// `alg` value is [`GrantError::UnsupportedAlg`]. Keylist v2 is where a
/// post-quantum or hybrid algorithm (and a policy of one valid signature
/// per required algorithm) would be added; v1 keeps exactly one signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Alg {
    /// Ed25519 (RFC 8032), 32-byte public keys.
    Ed25519,
}

impl Alg {
    /// The wire name, as it appears in `alg`.
    pub const fn name(self) -> &'static str {
        match self {
            Alg::Ed25519 => "ed25519",
        }
    }

    /// Parse a wire name; anything but a v1 algorithm is rejected.
    pub fn parse(name: &str) -> Result<Self, GrantError> {
        match name {
            "ed25519" => Ok(Alg::Ed25519),
            _ => Err(GrantError::UnsupportedAlg),
        }
    }
}

/// A public key tagged with its algorithm, sized per algorithm.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum PublicKey {
    /// A raw 32-byte Ed25519 public key.
    Ed25519([u8; 32]),
}

impl PublicKey {
    /// The key's algorithm.
    pub const fn alg(&self) -> Alg {
        match self {
            PublicKey::Ed25519(_) => Alg::Ed25519,
        }
    }

    /// The raw key bytes.
    pub fn bytes(&self) -> &[u8] {
        match self {
            PublicKey::Ed25519(k) => k,
        }
    }

    /// Parse lowercase hex of the size `alg` requires.
    pub fn from_hex(alg: Alg, s: &str) -> Result<Self, GrantError> {
        match alg {
            Alg::Ed25519 => from_hex32(s)
                .map(PublicKey::Ed25519)
                .ok_or(GrantError::Invalid(
                    "ed25519 public_key must be 64 lowercase hex",
                )),
        }
    }
}

/// The kid of a public key: lowercase hex of the first 8 bytes of
/// SHA-256(alg || 0x00 || key), where alg is the wire name in UTF-8 and key
/// the raw key bytes. Keys of different algorithms never share a kid, and
/// the root pin's algorithm is bound through its kid.
///
/// Known answer: for the RFC 8032 test-1 Ed25519 public key
/// `d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a`
/// the kid is `40302329e41f3cc7`.
pub fn kid(public_key: &PublicKey) -> String {
    let mut h = Sha256::new();
    h.update(public_key.alg().name().as_bytes());
    h.update([0u8]);
    h.update(public_key.bytes());
    to_hex(&h.finalize()[..8])
}

/// The last second at which a grant with this `exp` can still verify, so the
/// earliest a revocation entry or a jti use counter for it may be dropped is
/// the second after. Issuers should add their own clock-drift margin.
pub const fn retain_until(exp: u64) -> u64 {
    exp.saturating_add(CLOCK_SKEW_SECS)
}

/// Is `now` within `[nbf - skew, exp + skew]`? Saturating, so no overflow.
pub fn within_window(nbf: u64, exp: u64, now: u64, skew: u64) -> Result<(), GrantError> {
    if now < nbf.saturating_sub(skew) {
        return Err(GrantError::NotYetValid);
    }
    if now > exp.saturating_add(skew) {
        return Err(GrantError::Expired);
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Strict serde helpers

/// Deserialize a required field whose value may be JSON `null`: without
/// `deserialize_with`, serde would also accept the field being absent.
fn required_nullable<'de, D: Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
    Option::<String>::deserialize(d)
}

/// Deserialize an optional field that, when present, must not be `null`.
fn present_not_null<'de, D: Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
    String::deserialize(d).map(Some)
}

fn parse<T: for<'de> Deserialize<'de>>(payload: &[u8]) -> Result<T, GrantError> {
    serde_json::from_slice(payload).map_err(|_| GrantError::Schema)
}

// ---------------------------------------------------------------------------
// Keys

/// What a listed key may sign.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Purpose {
    /// Grants and revocation lists.
    GrantSigner,
    /// Grant events (use reports) from an enforcer.
    EnforcerReport,
}

/// The owner root public key the caller pins. sigil never generates or
/// stores it; the enforcer ships it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RootKey {
    public_key: PublicKey,
    kid: String,
}

impl RootKey {
    /// Pin a root public key; its algorithm is part of the pin.
    pub fn new(public_key: PublicKey) -> Self {
        let kid = kid(&public_key);
        Self { public_key, kid }
    }

    /// The root's kid.
    pub fn kid(&self) -> &str {
        &self.kid
    }
}

/// A key from a verified key list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Key {
    /// kid, derived from `public_key`.
    pub kid: String,
    /// What the key may sign.
    pub purpose: Purpose,
    /// The public key and its algorithm.
    pub public_key: PublicKey,
    /// Unix seconds; the key is valid from here.
    pub not_before: u64,
    /// Unix seconds; the key is valid up to and including here.
    pub not_after: u64,
    /// The enforcer and host an enforcer-report key reports for: always
    /// `Some` for enforcer-report keys, always `None` for grant-signer keys.
    pub enforcer: Option<EnforcerBinding>,
}

/// The enforcer and host an enforcer-report key is bound to.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnforcerBinding {
    /// The enforcer.
    pub name: Enforcer,
    /// Its host.
    pub host: String,
}

/// A verified key list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyList {
    /// Monotonic version; persist the highest seen and pass it as `min_version`.
    pub version: u64,
    /// Unix seconds after which the list is no longer accepted.
    pub expires: u64,
    /// The listed keys, kids unique.
    pub keys: Vec<Key>,
}

impl KeyList {
    /// Look a key up by kid.
    pub fn get(&self, kid: &str) -> Option<&Key> {
        self.keys.iter().find(|k| k.kid == kid)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawKeyList {
    v: u32,
    version: u64,
    expires: u64,
    keys: Vec<RawKey>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawKey {
    kid: String,
    purpose: Purpose,
    alg: String,
    public_key: String,
    not_before: u64,
    not_after: u64,
    #[serde(default, deserialize_with = "present_binding")]
    enforcer: Option<EnforcerBinding>,
}

fn present_binding<'de, D: Deserializer<'de>>(d: D) -> Result<Option<EnforcerBinding>, D::Error> {
    EnforcerBinding::deserialize(d).map(Some)
}

/// One-signature DSSE envelope of the expected type, size-bounded before
/// anything is parsed or decoded. Returns the envelope and the signature's
/// keyid; the signature is not checked here.
fn open(envelope: &[u8], payload_type: &str) -> Result<(DsseEnvelope, String), GrantError> {
    let encoded_limit = base64_len(payload_limit(payload_type));
    if envelope.len() > encoded_limit + ENVELOPE_OVERHEAD_BYTES {
        return Err(GrantError::PayloadTooLarge);
    }
    let env: DsseEnvelope = serde_json::from_slice(envelope).map_err(|_| GrantError::Envelope)?;
    if env.payload_type != payload_type {
        return Err(GrantError::PayloadType);
    }
    if env.payload.len() > encoded_limit {
        return Err(GrantError::PayloadTooLarge);
    }
    if env.signatures.len() != 1 {
        return Err(GrantError::SignatureCount);
    }
    let keyid = env.signatures[0]
        .keyid
        .clone()
        .ok_or(GrantError::UnknownKid)?;
    Ok((env, keyid))
}

fn check_signature(env: &DsseEnvelope, public_key: &PublicKey) -> Result<Vec<u8>, GrantError> {
    let verifier = match public_key {
        PublicKey::Ed25519(k) => {
            Ed25519DsseVerifier::from_bytes(k).map_err(|_| GrantError::BadSignature)?
        }
    };
    let payload = env
        .verify(&verifier)
        .map_err(|_| GrantError::BadSignature)?;
    if payload.len() > payload_limit(&env.payload_type) {
        return Err(GrantError::PayloadTooLarge);
    }
    Ok(payload)
}

/// Verify a key list signed by the pinned `root` (REQ-44).
///
/// Rejects a version below `min_version` (anti-rollback: persist the highest
/// version accepted and pass it here), a list whose `expires` is before
/// `now`, a kid that does not match its key, a repeated kid, a key window
/// with `not_before > not_after`, and any list key equal to the root key.
pub fn verify_key_list(
    envelope: &[u8],
    root: &RootKey,
    min_version: u64,
    now: u64,
) -> Result<KeyList, GrantError> {
    let (env, keyid) = open(envelope, payload_types::KEYLIST)?;
    if keyid != root.kid {
        return Err(GrantError::RootNotPinned);
    }
    let payload = check_signature(&env, &root.public_key)?;
    let raw: RawKeyList = parse(&payload)?;
    if raw.v != 1 {
        return Err(GrantError::Invalid("v must be 1"));
    }
    if raw.version < min_version {
        return Err(GrantError::Rollback);
    }
    if now > raw.expires {
        return Err(GrantError::KeyListExpired);
    }
    let mut keys: Vec<Key> = Vec::with_capacity(raw.keys.len());
    for rk in raw.keys {
        let public_key = PublicKey::from_hex(Alg::parse(&rk.alg)?, &rk.public_key)?;
        if public_key == root.public_key {
            return Err(GrantError::Invalid("a listed key must not be the root key"));
        }
        if rk.kid != kid(&public_key) {
            return Err(GrantError::KidMismatch);
        }
        if keys.iter().any(|k| k.kid == rk.kid) {
            return Err(GrantError::Invalid("kid listed twice"));
        }
        if rk.not_before > rk.not_after {
            return Err(GrantError::Invalid("not_before after not_after"));
        }
        match (rk.purpose, &rk.enforcer) {
            (Purpose::EnforcerReport, Some(b)) => {
                non_empty(&b.host, "enforcer host must not be empty")?
            }
            (Purpose::EnforcerReport, None) => {
                return Err(GrantError::Invalid(
                    "an enforcer-report key must carry an enforcer binding",
                ));
            }
            (Purpose::GrantSigner, Some(_)) => {
                return Err(GrantError::Invalid(
                    "only enforcer-report keys carry an enforcer binding",
                ));
            }
            (Purpose::GrantSigner, None) => {}
        }
        keys.push(Key {
            kid: rk.kid,
            purpose: rk.purpose,
            public_key,
            not_before: rk.not_before,
            not_after: rk.not_after,
            enforcer: rk.enforcer,
        });
    }
    Ok(KeyList {
        version: raw.version,
        expires: raw.expires,
        keys,
    })
}

/// Open an envelope signed by a listed key of `purpose`, valid at `now`,
/// from a key list that has not expired at `now`.
fn open_listed(
    envelope: &[u8],
    payload_type: &str,
    keys: &KeyList,
    purpose: Purpose,
    now: u64,
) -> Result<(Vec<u8>, String), GrantError> {
    let (env, keyid) = open(envelope, payload_type)?;
    if now > keys.expires {
        return Err(GrantError::KeyListExpired);
    }
    let key = keys.get(&keyid).ok_or(GrantError::UnknownKid)?;
    if key.purpose != purpose {
        return Err(GrantError::WrongPurpose);
    }
    if !key_valid_at(key.not_before, key.not_after, now) {
        return Err(GrantError::KeyNotValid);
    }
    let payload = check_signature(&env, &key.public_key)?;
    Ok((payload, keyid))
}

// ---------------------------------------------------------------------------
// Grants

/// The enforcer a grant is addressed to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Enforcer {
    /// zwinger
    Zwinger,
    /// kapsel
    Kapsel,
    /// kiln; grants for kiln bind an instance digest.
    Kiln,
}

/// `aud`: which enforcer, on which host.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Audience {
    /// The enforcer.
    pub enforcer: Enforcer,
    /// The host it runs on.
    pub host: String,
}

/// `sub`: the agent session the grant is for.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Subject {
    /// Agent name.
    pub agent: String,
    /// Session id.
    pub session: String,
    /// Host.
    pub host: String,
    /// `sha256:<64 hex>`; present exactly when the audience is kiln.
    #[serde(default, deserialize_with = "present_not_null")]
    pub instance_digest: Option<String>,
}

/// `act` (RFC 8693): the agent acting.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Actor {
    /// Agent name.
    pub agent: String,
}

/// The one `authorization_details` entry (RFC 9396 shape). There is no
/// `path-write` in v1, and no glob, regex or list matching: the enforcer
/// matches each field exactly.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case", deny_unknown_fields)]
pub enum AuthorizationDetail {
    /// Run a plan identified by digest.
    ExecPlan {
        /// `sha256:<64 hex>`
        plan_digest: String,
        /// Human-readable text; never matched.
        display: String,
    },
    /// Run one tool with an exact argv.
    ExecArgv {
        /// Absolute path of the tool.
        tool: String,
        /// Exact argument vector.
        argv: Vec<String>,
        /// `null`, or an absolute prefix ending in `/`.
        #[serde(deserialize_with = "required_nullable")]
        path_arg: Option<String>,
    },
    /// Connect to one host and port.
    NetHost {
        /// Lowercase DNS name or IP literal.
        host: String,
        /// 1..=65535
        port: u16,
    },
    /// Use one named credential.
    Credential {
        /// Credential name.
        name: String,
    },
    /// Read below one absolute prefix.
    PathRead {
        /// Absolute prefix ending in `/`.
        prefix: String,
    },
}

/// Grant lifetime class.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    /// One use.
    Once,
    /// Up to [`MAX_TIMED_SECS`].
    Timed,
    /// Up to [`MAX_SESSION_SECS`].
    Session,
}

/// What the grant rests on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BasisType {
    /// An answer to a question.
    Answer,
    /// A standing allowance.
    Allowance,
}

/// `basis`
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Basis {
    /// Answer or allowance.
    #[serde(rename = "type")]
    pub basis_type: BasisType,
    /// Its id.
    pub id: String,
}

/// What the enforcer does when the grant lapses mid-use.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum OnLapse {
    /// Refuse further actions.
    Refuse,
    /// Close what the grant opened.
    Close,
    /// Trap the instance.
    Trap,
}

/// Verified grant claims (REQ-45).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GrantClaims {
    /// Always 1.
    pub v: u32,
    /// Issuer id; returned, never matched here.
    pub iss: String,
    /// Audience.
    pub aud: Audience,
    /// Subject.
    pub sub: Subject,
    /// Actor.
    pub act: Actor,
    /// Exactly one entry.
    pub authorization_details: Vec<AuthorizationDetail>,
    /// Lifetime class.
    pub kind: Kind,
    /// Basis.
    pub basis: Basis,
    /// Uses allowed; 1 for `once`. Counting is the enforcer's.
    pub use_limit: u32,
    /// Lapse behaviour.
    pub on_lapse: OnLapse,
    /// Issued at, unix seconds.
    pub iat: u64,
    /// Not before, unix seconds.
    pub nbf: u64,
    /// Expires, unix seconds.
    pub exp: u64,
    /// 32 lowercase hex; the enforcer's use counter key.
    pub jti: String,
    /// 16 lowercase hex; equals the signature's keyid.
    pub kid: String,
}

impl GrantClaims {
    /// The single authorization detail.
    pub fn detail(&self) -> &AuthorizationDetail {
        &self.authorization_details[0]
    }
}

/// What the calling enforcer is, and who is presenting the grant: grants
/// addressed to another enforcer or issued to another subject are rejected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Expect {
    /// This enforcer.
    pub enforcer: Enforcer,
    /// This host.
    pub host: String,
    /// The agent presenting the grant, as the enforcer authenticated it.
    pub agent: String,
    /// The session presenting the grant, as the enforcer authenticated it.
    pub session: String,
    /// The host the presenting session runs on, as the enforcer authenticated
    /// it. Not `host`: a zwinger on one host serves sessions from another.
    /// Session ids are named per host, so the host completes the subject.
    pub subject_host: String,
    /// For kiln: this instance's `sha256:<64 hex>` digest.
    pub instance_digest: Option<String>,
}

fn non_empty(s: &str, rule: &'static str) -> Result<(), GrantError> {
    if s.is_empty() {
        Err(GrantError::Invalid(rule))
    } else {
        Ok(())
    }
}

/// An absolute path in canonical form: starts with `/`, has no empty, `.`
/// or `..` component, and no NUL or other control character. A trailing `/`
/// is allowed. Symlinks are not resolved here; the enforcer must resolve
/// them before it matches a prefix.
pub fn is_canonical_abs_path(s: &str) -> bool {
    let Some(rest) = s.strip_prefix('/') else {
        return false;
    };
    if s.chars().any(|c| c.is_control()) {
        return false;
    }
    let body = rest.strip_suffix('/').unwrap_or(rest);
    body.is_empty()
        || body
            .split('/')
            .all(|c| !c.is_empty() && c != "." && c != "..")
}

fn is_abs_dir(s: &str) -> bool {
    s.ends_with('/') && is_canonical_abs_path(s)
}

fn check_detail(d: &AuthorizationDetail) -> Result<(), GrantError> {
    match d {
        AuthorizationDetail::ExecPlan { plan_digest, .. } => {
            if !is_sha256_digest(plan_digest) {
                return Err(GrantError::Invalid("plan_digest must be sha256:<64 hex>"));
            }
        }
        AuthorizationDetail::ExecArgv { tool, path_arg, .. } => {
            if tool.ends_with('/') || !is_canonical_abs_path(tool) {
                return Err(GrantError::Invalid(
                    "tool must be a canonical absolute file path",
                ));
            }
            if let Some(p) = path_arg
                && !is_abs_dir(p)
            {
                return Err(GrantError::Invalid(
                    "path_arg must be a canonical absolute prefix ending in /",
                ));
            }
        }
        AuthorizationDetail::NetHost { host, port } => {
            non_empty(host, "host must not be empty")?;
            if host.bytes().any(|b| b.is_ascii_uppercase()) {
                return Err(GrantError::Invalid("host must be lowercase"));
            }
            if *port == 0 {
                return Err(GrantError::Invalid("port must be 1..65535"));
            }
        }
        AuthorizationDetail::Credential { name } => {
            non_empty(name, "credential name must not be empty")?
        }
        AuthorizationDetail::PathRead { prefix } => {
            if !is_abs_dir(prefix) {
                return Err(GrantError::Invalid(
                    "prefix must be a canonical absolute path ending in /",
                ));
            }
        }
    }
    Ok(())
}

/// The v1 rules on parsed claims that do not depend on the caller.
fn check_claims(c: &GrantClaims) -> Result<(), GrantError> {
    if c.v != 1 {
        return Err(GrantError::Invalid("v must be 1"));
    }
    non_empty(&c.iss, "iss must not be empty")?;
    non_empty(&c.aud.host, "aud.host must not be empty")?;
    non_empty(&c.sub.agent, "sub.agent must not be empty")?;
    non_empty(&c.sub.session, "sub.session must not be empty")?;
    non_empty(&c.sub.host, "sub.host must not be empty")?;
    non_empty(&c.act.agent, "act.agent must not be empty")?;
    non_empty(&c.basis.id, "basis.id must not be empty")?;
    match (&c.sub.instance_digest, c.aud.enforcer) {
        (Some(d), Enforcer::Kiln) if is_sha256_digest(d) => {}
        (Some(_), Enforcer::Kiln) => {
            return Err(GrantError::Invalid(
                "instance_digest must be sha256:<64 hex>",
            ));
        }
        (None, Enforcer::Kiln) => return Err(GrantError::InstanceDigest),
        (Some(_), _) => return Err(GrantError::Invalid("instance_digest is for kiln only")),
        (None, _) => {}
    }
    if c.authorization_details.len() != 1 {
        return Err(GrantError::Invalid(
            "authorization_details must hold exactly one entry",
        ));
    }
    check_detail(&c.authorization_details[0])?;
    if c.use_limit < 1 {
        return Err(GrantError::Invalid("use_limit must be at least 1"));
    }
    if c.kind == Kind::Once && c.use_limit != 1 {
        return Err(GrantError::Invalid("a once grant has use_limit 1"));
    }
    check_span(c.kind, c.nbf, c.exp)?;
    if !is_lower_hex(&c.jti, 32) {
        return Err(GrantError::Invalid("jti must be 32 lowercase hex"));
    }
    if !is_lower_hex(&c.kid, 16) {
        return Err(GrantError::Invalid("kid must be 16 lowercase hex"));
    }
    Ok(())
}

/// Verify a grant addressed to `expect` (REQ-45).
///
/// Order: envelope and payloadType, exactly one signature, a grant-signer
/// key from `keys` valid at `now`, the signature, payload size, strict
/// parsing, the v1 rules, claims `kid` equal to the keyid, the time window
/// with [`CLOCK_SKEW_SECS`], the audience, the subject (`sub.agent`,
/// `sub.session` and `sub.host` against the presenting session in `expect`), and for kiln
/// the instance digest. Returns the claims; the jti use counter, revocation
/// lookup, scope matching and any policy on `act` are the caller's.
pub fn verify_grant(
    envelope: &[u8],
    keys: &KeyList,
    expect: &Expect,
    now: u64,
) -> Result<GrantClaims, GrantError> {
    let (payload, keyid) = open_listed(
        envelope,
        payload_types::GRANT,
        keys,
        Purpose::GrantSigner,
        now,
    )?;
    let claims: GrantClaims = parse(&payload)?;
    check_claims(&claims)?;
    if claims.kid != keyid {
        return Err(GrantError::KidMismatch);
    }
    within_window(claims.nbf, claims.exp, now, CLOCK_SKEW_SECS)?;
    if claims.aud.enforcer != expect.enforcer || claims.aud.host != expect.host {
        return Err(GrantError::Audience);
    }
    if claims.sub.agent != expect.agent
        || claims.sub.session != expect.session
        || claims.sub.host != expect.subject_host
    {
        return Err(GrantError::Subject);
    }
    if claims.aud.enforcer == Enforcer::Kiln {
        match (&claims.sub.instance_digest, &expect.instance_digest) {
            (Some(got), Some(want)) if got == want => {}
            _ => return Err(GrantError::InstanceDigest),
        }
    }
    Ok(claims)
}

// ---------------------------------------------------------------------------
// Revocations

/// One revoked grant.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Revoked {
    /// The grant's jti, 32 lowercase hex.
    pub jti: String,
    /// The grant's exp. Keep the entry until [`retain_until`] of it: a grant
    /// verifies until `exp + CLOCK_SKEW_SECS`.
    pub exp: u64,
}

/// A verified revocation list (REQ-46).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Revocations {
    /// Always 1.
    pub v: u32,
    /// Issuer id.
    pub iss: String,
    /// Signing kid.
    pub kid: String,
    /// Rising sequence; persist the highest seen and pass it as `min_seq`.
    pub seq: u64,
    /// Signed at, unix seconds.
    pub iat: u64,
    /// Revoked grants.
    pub revoked: Vec<Revoked>,
}

impl Revocations {
    /// Is the grant with this jti revoked? Exact match; every listed jti is
    /// 32 lowercase hex, so case cannot hide an entry.
    pub fn contains(&self, jti: &str) -> bool {
        self.revoked.iter().any(|r| r.jti == jti)
    }
}

/// Verify a revocation list signed by a grant-signer key (REQ-46).
///
/// Rejects an `iat` more than `max_age` seconds before `now` or more than
/// [`CLOCK_SKEW_SECS`] after it, and a `seq` below `min_seq`.
pub fn verify_revocations(
    envelope: &[u8],
    keys: &KeyList,
    now: u64,
    max_age: u64,
    min_seq: u64,
) -> Result<Revocations, GrantError> {
    let (payload, keyid) = open_listed(
        envelope,
        payload_types::REVOCATIONS,
        keys,
        Purpose::GrantSigner,
        now,
    )?;
    let r: Revocations = parse(&payload)?;
    if r.v != 1 {
        return Err(GrantError::Invalid("v must be 1"));
    }
    if r.kid != keyid {
        return Err(GrantError::KidMismatch);
    }
    if r.iat > now.saturating_add(CLOCK_SKEW_SECS) || now.saturating_sub(r.iat) > max_age {
        return Err(GrantError::Stale);
    }
    if r.seq < min_seq {
        return Err(GrantError::SeqRollback);
    }
    if r.revoked.iter().any(|e| !is_lower_hex(&e.jti, 32)) {
        return Err(GrantError::Invalid("revoked jti must be 32 lowercase hex"));
    }
    Ok(r)
}

// ---------------------------------------------------------------------------
// Grant events

/// The authorization detail type an event refers to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ScopeType {
    /// exec-plan
    ExecPlan,
    /// exec-argv
    ExecArgv,
    /// net-host
    NetHost,
    /// credential
    Credential,
    /// path-read
    PathRead,
}

/// What happened to the grant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Outcome {
    /// Used once.
    Used,
    /// Presented and refused.
    Refused,
    /// Lapsed during use.
    Lapsed,
    /// Presented after exp.
    Expired,
    /// Presented while revoked.
    Revoked,
    /// The session it was bound to ended.
    SessionEnded,
}

/// A verified grant event.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GrantEvent {
    /// Always 1.
    pub v: u32,
    /// The grant's jti.
    pub jti: String,
    /// Reporting enforcer.
    pub enforcer: Enforcer,
    /// Its host.
    pub host: String,
    /// kiln instance digest, if any.
    #[serde(default, deserialize_with = "present_not_null")]
    pub instance_digest: Option<String>,
    /// Detail type of the grant.
    pub kind_of_scope: ScopeType,
    /// What happened.
    pub outcome: Outcome,
    /// When, unix seconds.
    pub at: u64,
    /// Per-enforcer sequence.
    pub seq: u64,
    /// The kid of the enforcer-report key that signed the event. Not part of
    /// the payload: set from the verified signature, so the caller can bind
    /// the key to the `enforcer` and `host` it expects and track `seq` per key.
    #[serde(skip)]
    pub signer_kid: String,
}

/// Verify a grant event signed by an enforcer-report key valid at `now`.
///
/// The event's `enforcer` and `host` must equal the signing key's
/// [`EnforcerBinding`] ([`GrantError::EnforcerMismatch`] otherwise); every
/// enforcer-report key in a verified key list carries one.
pub fn verify_grant_event(
    envelope: &[u8],
    keys: &KeyList,
    now: u64,
) -> Result<GrantEvent, GrantError> {
    let (payload, keyid) = open_listed(
        envelope,
        payload_types::GRANT_EVENT,
        keys,
        Purpose::EnforcerReport,
        now,
    )?;
    let mut e: GrantEvent = parse(&payload)?;
    match keys.get(&keyid).and_then(|k| k.enforcer.as_ref()) {
        Some(b) if b.name == e.enforcer && b.host == e.host => {}
        _ => return Err(GrantError::EnforcerMismatch),
    }
    e.signer_kid = keyid;
    if e.v != 1 {
        return Err(GrantError::Invalid("v must be 1"));
    }
    if !is_lower_hex(&e.jti, 32) {
        return Err(GrantError::Invalid("jti must be 32 lowercase hex"));
    }
    non_empty(&e.host, "host must not be empty")?;
    if let Some(d) = &e.instance_digest
        && !is_sha256_digest(d)
    {
        return Err(GrantError::Invalid(
            "instance_digest must be sha256:<64 hex>",
        ));
    }
    Ok(e)
}

#[cfg(test)]
mod unit {
    use super::*;

    #[test]
    fn kid_is_16_lower_hex_of_sha256_prefix() {
        // The documented known answer: RFC 8032 test-1 public key.
        let pk = PublicKey::from_hex(
            Alg::Ed25519,
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
        )
        .unwrap();
        assert_eq!(kid(&pk), "40302329e41f3cc7");
    }

    #[test]
    fn hex_rejects_upper_and_wrong_length() {
        assert!(is_lower_hex("0123456789abcdef", 16));
        assert!(!is_lower_hex("0123456789ABCDEF", 16));
        assert!(!is_lower_hex("0123", 16));
    }

    #[test]
    fn window_saturates_at_the_edges() {
        assert_eq!(within_window(0, 0, 60, 60), Ok(()));
        assert_eq!(within_window(0, 0, 61, 60), Err(GrantError::Expired));
        assert_eq!(within_window(u64::MAX, u64::MAX, u64::MAX, 60), Ok(()));
        assert_eq!(
            within_window(100, 200, 39, 60),
            Err(GrantError::NotYetValid)
        );
    }
}

/// Kani proofs for the time and format predicates the verifier relies on
/// (REQ-48). Each states the property against u128 arithmetic or the
/// character set, so it does not restate the implementation.
#[cfg(kani)]
mod proofs {
    use super::*;

    /// within_window accepts exactly the `now` with
    /// `nbf - skew <= now <= exp + skew` over the integers, never panics,
    /// and names the side it rejects on.
    #[kani::proof]
    fn proof_window_exact() {
        let (nbf, exp, now, skew): (u64, u64, u64, u64) =
            (kani::any(), kani::any(), kani::any(), kani::any());
        let lo_ok = (now as u128) + (skew as u128) >= nbf as u128;
        let hi_ok = (now as u128) <= (exp as u128) + (skew as u128);
        match within_window(nbf, exp, now, skew) {
            Ok(()) => assert!(lo_ok && hi_ok),
            Err(GrantError::NotYetValid) => assert!(!lo_ok),
            Err(GrantError::Expired) => assert!(lo_ok && !hi_ok),
            Err(_) => unreachable!(),
        }
        if lo_ok && hi_ok {
            assert!(within_window(nbf, exp, now, skew).is_ok());
        }
    }

    /// A key is valid exactly inside its closed window.
    #[kani::proof]
    fn proof_key_window_exact() {
        let (nb, na, now): (u64, u64, u64) = (kani::any(), kani::any(), kani::any());
        assert_eq!(key_valid_at(nb, na, now), nb <= now && now <= na);
    }

    /// check_span accepts exactly nbf <= exp with the per-kind cap.
    #[kani::proof]
    fn proof_span_caps() {
        let (nbf, exp): (u64, u64) = (kani::any(), kani::any());
        let kind = match kani::any::<u8>() % 3 {
            0 => Kind::Once,
            1 => Kind::Timed,
            _ => Kind::Session,
        };
        let cap: u128 = match kind {
            Kind::Once => u128::MAX,
            Kind::Timed => MAX_TIMED_SECS as u128,
            Kind::Session => MAX_SESSION_SECS as u128,
        };
        let expected = nbf <= exp && (exp as u128) - (nbf as u128) <= cap;
        assert_eq!(check_span(kind, nbf, exp).is_ok(), expected);
    }

    /// is_lower_hex accepts a 2-byte string exactly when both bytes are in
    /// [0-9a-f]: no upper case, no other byte.
    #[kani::proof]
    #[kani::unwind(3)]
    fn proof_lower_hex_charset() {
        let bytes: [u8; 2] = kani::any();
        if let Ok(s) = core::str::from_utf8(&bytes) {
            let in_set = |b: u8| b.is_ascii_digit() || (b'a'..=b'f').contains(&b);
            assert_eq!(is_lower_hex(s, 2), in_set(bytes[0]) && in_set(bytes[1]));
        }
    }
}
