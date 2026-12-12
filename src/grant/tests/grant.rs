//! Positive cases and named negative controls for wsc-grant (REQ-44..48).
//! Each negative test starts from a document that verifies and changes one
//! thing, so a rejection is attributable to that change.

use ed25519_compact::{KeyPair, Seed};
use serde_json::{Value, json};
use wsc_dsse::{DsseEnvelope, Ed25519DsseSigner};
use wsc_grant::*;

const NOW: u64 = 1_800_000_000;
const JTI: &str = "0123456789abcdef0123456789abcdef";
const DIGEST: &str = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

fn keypair(seed: u8) -> KeyPair {
    KeyPair::from_seed(Seed::new([seed; 32]))
}

fn pk(kp: &KeyPair) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(kp.pk.as_ref());
    out
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Sign `payload` as `payload_type` with `kp`, keyid = `keyid` (or the kid).
fn sign_as(kp: &KeyPair, keyid: Option<String>, payload_type: &str, payload: &[u8]) -> Vec<u8> {
    let signer = Ed25519DsseSigner::new(kp.sk.clone(), keyid);
    let env = DsseEnvelope::sign(payload, payload_type, &signer).unwrap();
    env.to_json().unwrap().into_bytes()
}

fn sign(kp: &KeyPair, payload_type: &str, v: &Value) -> Vec<u8> {
    sign_as(
        kp,
        Some(kid(&PublicKey::Ed25519(pk(kp)))),
        payload_type,
        &serde_json::to_vec(v).unwrap(),
    )
}

struct Fx {
    root: KeyPair,
    signer: KeyPair,
    reporter: KeyPair,
}

impl Fx {
    fn new() -> Self {
        Fx {
            root: keypair(1),
            signer: keypair(2),
            reporter: keypair(3),
        }
    }
    fn root_key(&self) -> RootKey {
        RootKey::new(PublicKey::Ed25519(pk(&self.root)))
    }
    fn key_entry(kp: &KeyPair, purpose: &str) -> Value {
        let mut e = {
            json!({"kid": kid(&PublicKey::Ed25519(pk(kp))), "alg": "ed25519", "purpose": purpose, "public_key": hex(&pk(kp)),
               "not_before": NOW - 1000, "not_after": NOW + 100_000})
        };
        if purpose == "enforcer-report" {
            e["enforcer"] = json!({"name": "kapsel", "host": "h1"});
        }
        e
    }
    fn key_list_json(&self) -> Value {
        json!({"v": 1, "version": 5, "expires": NOW + 100_000, "keys": [
            Fx::key_entry(&self.signer, "grant-signer"),
            Fx::key_entry(&self.reporter, "enforcer-report"),
        ]})
    }
    fn keys(&self) -> KeyList {
        let env = sign(&self.root, payload_types::KEYLIST, &self.key_list_json());
        verify_key_list(&env, &self.root_key(), 5, NOW).unwrap()
    }
    fn grant_json(&self) -> Value {
        json!({
            "v": 1, "iss": "warte-1",
            "aud": {"enforcer": "zwinger", "host": "h1"},
            "sub": {"agent": "sigil", "session": "s1", "host": "h1"},
            "act": {"agent": "sigil"},
            "authorization_details": [{"type": "exec-argv", "tool": "/usr/bin/git",
                "argv": ["push", "origin", "main"], "path_arg": null}],
            "kind": "timed", "basis": {"type": "answer", "id": "q-1"},
            "use_limit": 3, "on_lapse": "refuse",
            "iat": NOW - 10, "nbf": NOW - 10, "exp": NOW + 3600,
            "jti": JTI, "kid": kid(&PublicKey::Ed25519(pk(&self.signer)))
        })
    }
    fn expect(&self) -> Expect {
        Expect {
            enforcer: Enforcer::Zwinger,
            host: "h1".into(),
            agent: "sigil".into(),
            session: "s1".into(),
            subject_host: "h1".into(),
            instance_digest: None,
        }
    }
    fn grant(&self, v: &Value) -> Result<GrantClaims, GrantError> {
        verify_grant(
            &sign(&self.signer, payload_types::GRANT, v),
            &self.keys(),
            &self.expect(),
            NOW,
        )
    }
    fn revocations_json(&self) -> Value {
        json!({"v": 1, "iss": "warte-1", "kid": kid(&PublicKey::Ed25519(pk(&self.signer))), "seq": 7, "iat": NOW - 5,
               "revoked": [{"jti": JTI, "exp": NOW + 3600}]})
    }
}

fn with(mut v: Value, path: &[&str], new: Value) -> Value {
    let mut cur = &mut v;
    for p in &path[..path.len() - 1] {
        cur = cur.get_mut(*p).unwrap();
    }
    cur.as_object_mut()
        .unwrap()
        .insert(path[path.len() - 1].into(), new);
    v
}

fn without(mut v: Value, field: &str) -> Value {
    v.as_object_mut().unwrap().remove(field);
    v
}

// --- positive -------------------------------------------------------------

// rivet: verifies REQ-44
#[test]
fn key_list_verifies_under_pinned_root() {
    let fx = Fx::new();
    let keys = fx.keys();
    assert_eq!(keys.version, 5);
    assert_eq!(keys.keys.len(), 2);
    assert_eq!(
        keys.get(&kid(&PublicKey::Ed25519(pk(&fx.signer))))
            .unwrap()
            .purpose,
        Purpose::GrantSigner
    );
}

// rivet: verifies REQ-45
#[test]
fn grant_verifies_and_returns_claims() {
    let fx = Fx::new();
    let c = fx.grant(&fx.grant_json()).unwrap();
    assert_eq!(c.jti, JTI);
    assert!(matches!(
        c.detail(),
        AuthorizationDetail::ExecArgv { path_arg: None, .. }
    ));
}

/// Standalone-first: a signer that is not warte, listed under the pinned root, verifies.
// rivet: verifies REQ-45
#[test]
fn any_listed_signer_verifies_without_warte() {
    let fx = Fx::new();
    let g = with(fx.grant_json(), &["iss"], json!("my-own-ci"));
    assert_eq!(fx.grant(&g).unwrap().iss, "my-own-ci");
}

// rivet: verifies REQ-45
#[test]
fn kiln_grant_binds_instance_digest() {
    let fx = Fx::new();
    let g = with(
        with(fx.grant_json(), &["aud", "enforcer"], json!("kiln")),
        &["sub", "instance_digest"],
        json!(DIGEST),
    );
    let env = sign(&fx.signer, payload_types::GRANT, &g);
    let ok = Expect {
        enforcer: Enforcer::Kiln,
        instance_digest: Some(DIGEST.into()),
        ..fx.expect()
    };
    assert!(verify_grant(&env, &fx.keys(), &ok, NOW).is_ok());
    let other = Expect {
        instance_digest: Some(DIGEST.replace('a', "b")),
        ..ok
    };
    assert_eq!(
        verify_grant(&env, &fx.keys(), &other, NOW),
        Err(GrantError::InstanceDigest)
    );
    let missing = with(fx.grant_json(), &["aud", "enforcer"], json!("kiln"));
    let env2 = sign(&fx.signer, payload_types::GRANT, &missing);
    let any = Expect {
        enforcer: Enforcer::Kiln,
        instance_digest: Some(DIGEST.into()),
        ..fx.expect()
    };
    assert_eq!(
        verify_grant(&env2, &fx.keys(), &any, NOW),
        Err(GrantError::InstanceDigest)
    );
}

// rivet: verifies REQ-46
#[test]
fn revocations_and_events_verify() {
    let fx = Fx::new();
    let r = verify_revocations(
        &sign(
            &fx.signer,
            payload_types::REVOCATIONS,
            &fx.revocations_json(),
        ),
        &fx.keys(),
        NOW,
        600,
        7,
    )
    .unwrap();
    assert!(r.contains(JTI));
    assert!(!r.contains(&JTI.to_uppercase()));
    let ev = json!({"v": 1, "jti": JTI, "enforcer": "kapsel", "host": "h1", "kind_of_scope": "net-host",
                    "outcome": "used", "at": NOW, "seq": 1});
    let e = verify_grant_event(
        &sign(&fx.reporter, payload_types::GRANT_EVENT, &ev),
        &fx.keys(),
        NOW,
    )
    .unwrap();
    assert_eq!(e.outcome, Outcome::Used);
}

// --- negative controls (REQ-48) -------------------------------------------

// rivet: verifies REQ-48
#[test]
fn neg_bad_signature() {
    let fx = Fx::new();
    let mut env: Value =
        serde_json::from_slice(&sign(&fx.signer, payload_types::GRANT, &fx.grant_json())).unwrap();
    // Re-encode a payload with one changed claim under the old signature.
    let forged = serde_json::to_vec(&with(fx.grant_json(), &["use_limit"], json!(4))).unwrap();
    use base64::Engine;
    env["payload"] = json!(base64::engine::general_purpose::STANDARD.encode(forged));
    let env = serde_json::to_vec(&env).unwrap();
    assert_eq!(
        verify_grant(&env, &fx.keys(), &fx.expect(), NOW),
        Err(GrantError::BadSignature)
    );
}

// rivet: verifies REQ-48
#[test]
fn neg_wrong_payload_type() {
    let fx = Fx::new();
    let env = sign(&fx.signer, payload_types::REVOCATIONS, &fx.grant_json());
    assert_eq!(
        verify_grant(&env, &fx.keys(), &fx.expect(), NOW),
        Err(GrantError::PayloadType)
    );
}

// rivet: verifies REQ-48
#[test]
fn neg_unknown_kid() {
    let fx = Fx::new();
    let stranger = keypair(9);
    let g = with(
        fx.grant_json(),
        &["kid"],
        json!(kid(&PublicKey::Ed25519(pk(&stranger)))),
    );
    let env = sign(&stranger, payload_types::GRANT, &g);
    assert_eq!(
        verify_grant(&env, &fx.keys(), &fx.expect(), NOW),
        Err(GrantError::UnknownKid)
    );
    let no_keyid = sign_as(
        &fx.signer,
        None,
        payload_types::GRANT,
        &serde_json::to_vec(&fx.grant_json()).unwrap(),
    );
    assert_eq!(
        verify_grant(&no_keyid, &fx.keys(), &fx.expect(), NOW),
        Err(GrantError::UnknownKid)
    );
}

// rivet: verifies REQ-48
#[test]
fn neg_key_list_older_than_seen() {
    let fx = Fx::new();
    let env = sign(&fx.root, payload_types::KEYLIST, &fx.key_list_json());
    assert_eq!(
        verify_key_list(&env, &fx.root_key(), 6, NOW),
        Err(GrantError::Rollback)
    );
    assert!(verify_key_list(&env, &fx.root_key(), 5, NOW).is_ok());
}

// rivet: verifies REQ-48
#[test]
fn neg_unknown_and_duplicate_fields() {
    let fx = Fx::new();
    let extra = with(fx.grant_json(), &["admin"], json!(true));
    assert_eq!(fx.grant(&extra), Err(GrantError::Schema));
    let nested = with(fx.grant_json(), &["aud", "role"], json!("x"));
    assert_eq!(fx.grant(&nested), Err(GrantError::Schema));
    // A duplicate key cannot be built with serde_json::Value: splice text.
    let text = serde_json::to_string(&fx.grant_json()).unwrap();
    let dup = text.replacen("\"use_limit\":3", "\"use_limit\":3,\"use_limit\":99", 1);
    assert_ne!(dup, text);
    let env = sign_as(
        &fx.signer,
        Some(kid(&PublicKey::Ed25519(pk(&fx.signer)))),
        payload_types::GRANT,
        dup.as_bytes(),
    );
    assert_eq!(
        verify_grant(&env, &fx.keys(), &fx.expect(), NOW),
        Err(GrantError::Schema)
    );
    assert_eq!(
        fx.grant(&without(fx.grant_json(), "jti")),
        Err(GrantError::Schema)
    );
    assert_eq!(
        fx.grant(&with(fx.grant_json(), &["use_limit"], json!("3"))),
        Err(GrantError::Schema)
    );
    let no_path_arg = json!([{"type": "exec-argv", "tool": "/usr/bin/git", "argv": []}]);
    assert_eq!(
        fx.grant(&with(
            fx.grant_json(),
            &["authorization_details"],
            no_path_arg
        )),
        Err(GrantError::Schema)
    );
}

// rivet: verifies REQ-48
#[test]
fn neg_expired_and_not_yet_valid() {
    let fx = Fx::new();
    let env = sign(&fx.signer, payload_types::GRANT, &fx.grant_json());
    let keys = fx.keys();
    assert!(verify_grant(&env, &keys, &fx.expect(), NOW + 3600 + 60).is_ok());
    assert_eq!(
        verify_grant(&env, &keys, &fx.expect(), NOW + 3600 + 61),
        Err(GrantError::Expired)
    );
    assert_eq!(
        verify_grant(&env, &keys, &fx.expect(), NOW - 10 - 61),
        Err(GrantError::NotYetValid)
    );
}

// rivet: verifies REQ-48
#[test]
fn neg_wrong_audience() {
    let fx = Fx::new();
    let env = sign(&fx.signer, payload_types::GRANT, &fx.grant_json());
    let other_host = Expect {
        host: "h2".into(),
        ..fx.expect()
    };
    assert_eq!(
        verify_grant(&env, &fx.keys(), &other_host, NOW),
        Err(GrantError::Audience)
    );
    let other_enforcer = Expect {
        enforcer: Enforcer::Kapsel,
        ..fx.expect()
    };
    assert_eq!(
        verify_grant(&env, &fx.keys(), &other_enforcer, NOW),
        Err(GrantError::Audience)
    );
}

/// A key revoked by dropping it from a newer key list no longer verifies grants.
// rivet: verifies REQ-48
#[test]
fn neg_revoked_key() {
    let fx = Fx::new();
    let grant = sign(&fx.signer, payload_types::GRANT, &fx.grant_json());
    let v6 = json!({"v": 1, "version": 6, "expires": NOW + 100_000,
                    "keys": [Fx::key_entry(&fx.reporter, "enforcer-report")]});
    let keys6 = verify_key_list(
        &sign(&fx.root, payload_types::KEYLIST, &v6),
        &fx.root_key(),
        5,
        NOW,
    )
    .unwrap();
    assert_eq!(
        verify_grant(&grant, &keys6, &fx.expect(), NOW),
        Err(GrantError::UnknownKid)
    );
}

// rivet: verifies REQ-48
#[test]
fn neg_unpinned_root_kid() {
    let fx = Fx::new();
    let other_root = keypair(8);
    let env = sign(&other_root, payload_types::KEYLIST, &fx.key_list_json());
    assert_eq!(
        verify_key_list(&env, &fx.root_key(), 0, NOW),
        Err(GrantError::RootNotPinned)
    );
    // Claiming the pinned root's kid does not help a different key.
    let spoof = sign_as(
        &other_root,
        Some(fx.root_key().kid().into()),
        payload_types::KEYLIST,
        &serde_json::to_vec(&fx.key_list_json()).unwrap(),
    );
    assert_eq!(
        verify_key_list(&spoof, &fx.root_key(), 0, NOW),
        Err(GrantError::BadSignature)
    );
}

// rivet: verifies REQ-48
#[test]
fn neg_wrong_purpose() {
    let fx = Fx::new();
    let g = with(
        fx.grant_json(),
        &["kid"],
        json!(kid(&PublicKey::Ed25519(pk(&fx.reporter)))),
    );
    let env = sign(&fx.reporter, payload_types::GRANT, &g);
    assert_eq!(
        verify_grant(&env, &fx.keys(), &fx.expect(), NOW),
        Err(GrantError::WrongPurpose)
    );
    let ev = json!({"v": 1, "jti": JTI, "enforcer": "kapsel", "host": "h1", "kind_of_scope": "net-host",
                    "outcome": "used", "at": NOW, "seq": 1});
    let env = sign(&fx.signer, payload_types::GRANT_EVENT, &ev);
    assert_eq!(
        verify_grant_event(&env, &fx.keys(), NOW),
        Err(GrantError::WrongPurpose)
    );
}

// --- further rule checks ---------------------------------------------------

// rivet: verifies REQ-44
#[test]
fn key_list_rules() {
    let fx = Fx::new();
    let root = fx.root_key();
    let signed = |v: &Value| sign(&fx.root, payload_types::KEYLIST, v);
    let as_root = json!({"v": 1, "version": 5, "expires": NOW + 1, "keys": [Fx::key_entry(&fx.root, "grant-signer")]});
    assert!(matches!(
        verify_key_list(&signed(&as_root), &root, 0, NOW),
        Err(GrantError::Invalid(_))
    ));
    let dup = json!({"v": 1, "version": 5, "expires": NOW + 1, "keys": [
        Fx::key_entry(&fx.signer, "grant-signer"), Fx::key_entry(&fx.signer, "enforcer-report")]});
    assert!(matches!(
        verify_key_list(&signed(&dup), &root, 0, NOW),
        Err(GrantError::Invalid(_))
    ));
    let mut bad_kid = Fx::key_entry(&fx.signer, "grant-signer");
    bad_kid["kid"] = json!("0000000000000000");
    let v = json!({"v": 1, "version": 5, "expires": NOW + 1, "keys": [bad_kid]});
    assert_eq!(
        verify_key_list(&signed(&v), &root, 0, NOW),
        Err(GrantError::KidMismatch)
    );
    let other_purpose = json!({"v": 1, "version": 5, "expires": NOW + 1, "keys": [Fx::key_entry(&fx.signer, "root")]});
    assert_eq!(
        verify_key_list(&signed(&other_purpose), &root, 0, NOW),
        Err(GrantError::Schema)
    );
    let expired = with(fx.key_list_json(), &["expires"], json!(NOW - 1));
    assert_eq!(
        verify_key_list(&signed(&expired), &root, 0, NOW),
        Err(GrantError::KeyListExpired)
    );
}

// rivet: verifies REQ-45
#[test]
fn grant_v1_rules() {
    let fx = Fx::new();
    let inv = |v: Value| matches!(fx.grant(&v), Err(GrantError::Invalid(_)));
    assert!(
        inv(with(fx.grant_json(), &["kind"], json!("once"))),
        "once needs use_limit 1"
    );
    assert!(
        inv(with(fx.grant_json(), &["exp"], json!(NOW - 10 + 28_801))),
        "timed cap"
    );
    assert!(inv(with(
        fx.grant_json(),
        &["jti"],
        json!(JTI.to_uppercase())
    )));
    assert!(
        inv(with(
            fx.grant_json(),
            &["sub", "instance_digest"],
            json!(DIGEST)
        )),
        "digest is kiln-only"
    );
    let two = json!([{"type": "credential", "name": "a"}, {"type": "credential", "name": "b"}]);
    assert!(inv(with(fx.grant_json(), &["authorization_details"], two)));
    let rel = json!([{"type": "path-read", "prefix": "etc/"}]);
    assert!(inv(with(fx.grant_json(), &["authorization_details"], rel)));
    let write = json!([{"type": "path-write", "prefix": "/tmp/"}]);
    assert_eq!(
        fx.grant(&with(fx.grant_json(), &["authorization_details"], write)),
        Err(GrantError::Schema)
    );
    let upper = json!([{"type": "net-host", "host": "Example.com", "port": 443}]);
    assert!(inv(with(
        fx.grant_json(),
        &["authorization_details"],
        upper
    )));
    let mismatch = with(
        fx.grant_json(),
        &["kid"],
        json!(kid(&PublicKey::Ed25519(pk(&fx.reporter)))),
    );
    assert_eq!(fx.grant(&mismatch), Err(GrantError::KidMismatch));
}

// rivet: verifies REQ-46
#[test]
fn revocation_rules() {
    let fx = Fx::new();
    let keys = fx.keys();
    let env = |v: &Value| sign(&fx.signer, payload_types::REVOCATIONS, v);
    let ok = env(&fx.revocations_json());
    // iat = NOW - 5: age 600 at NOW + 595 is accepted, 601 at NOW + 596 is not.
    assert_eq!(
        verify_revocations(&ok, &keys, NOW + 595, 600, 0).map(|r| r.seq),
        Ok(7)
    );
    assert_eq!(
        verify_revocations(&ok, &keys, NOW + 596, 600, 0),
        Err(GrantError::Stale)
    );
    // An iat more than the skew in the future is also stale.
    assert_eq!(
        verify_revocations(&ok, &keys, NOW - 5 - 61, 600, 0),
        Err(GrantError::Stale)
    );
    assert_eq!(
        verify_revocations(&ok, &keys, NOW, 600, 8),
        Err(GrantError::SeqRollback)
    );
    let upper = json!({"v": 1, "iss": "w", "kid": kid(&PublicKey::Ed25519(pk(&fx.signer))), "seq": 7, "iat": NOW,
                       "revoked": [{"jti": JTI.to_uppercase(), "exp": NOW}]});
    assert!(matches!(
        verify_revocations(&env(&upper), &keys, NOW, 600, 0),
        Err(GrantError::Invalid(_))
    ));
    let by_reporter = sign(
        &fx.reporter,
        payload_types::REVOCATIONS,
        &fx.revocations_json(),
    );
    assert_eq!(
        verify_revocations(&by_reporter, &keys, NOW, 600, 0),
        Err(GrantError::WrongPurpose)
    );
}

// rivet: verifies REQ-45
#[test]
fn oversize_and_multi_signature_rejected() {
    let fx = Fx::new();
    let big = with(fx.grant_json(), &["iss"], json!("x".repeat(5000)));
    assert_eq!(fx.grant(&big), Err(GrantError::PayloadTooLarge));
    let mut env: Value =
        serde_json::from_slice(&sign(&fx.signer, payload_types::GRANT, &fx.grant_json())).unwrap();
    let s = env["signatures"][0].clone();
    env["signatures"].as_array_mut().unwrap().push(s);
    let env = serde_json::to_vec(&env).unwrap();
    assert_eq!(
        verify_grant(&env, &fx.keys(), &fx.expect(), NOW),
        Err(GrantError::SignatureCount)
    );
}

/// A key list that has expired stops verifying grants, revocations and
/// events even when the signing key's own window is still open.
// rivet: verifies REQ-44
#[test]
fn neg_expired_key_list_held_by_caller() {
    let fx = Fx::new();
    let short = with(fx.key_list_json(), &["expires"], json!(NOW + 10));
    let keys = verify_key_list(
        &sign(&fx.root, payload_types::KEYLIST, &short),
        &fx.root_key(),
        5,
        NOW,
    )
    .unwrap();
    let later = NOW + 11; // inside the grant (exp NOW+3600) and both key windows
    let grant = sign(&fx.signer, payload_types::GRANT, &fx.grant_json());
    assert_eq!(
        verify_grant(&grant, &keys, &fx.expect(), later),
        Err(GrantError::KeyListExpired)
    );
    let rev = with(fx.revocations_json(), &["iat"], json!(later));
    let rev = sign(&fx.signer, payload_types::REVOCATIONS, &rev);
    assert_eq!(
        verify_revocations(&rev, &keys, later, 600, 0),
        Err(GrantError::KeyListExpired)
    );
    let ev = json!({"v": 1, "jti": JTI, "enforcer": "kapsel", "host": "h1", "kind_of_scope": "net-host",
                    "outcome": "used", "at": later, "seq": 1});
    let ev = sign(&fx.reporter, payload_types::GRANT_EVENT, &ev);
    assert_eq!(
        verify_grant_event(&ev, &keys, later),
        Err(GrantError::KeyListExpired)
    );
    assert!(verify_grant(&grant, &keys, &fx.expect(), NOW + 10).is_ok());
}

/// Revocation lists may be far larger than a grant.
// rivet: verifies REQ-46
#[test]
fn large_revocation_list_verifies() {
    let fx = Fx::new();
    let revoked: Vec<Value> = (0..800u32)
        .map(|i| json!({"jti": format!("{i:032x}"), "exp": NOW}))
        .collect();
    let r = with(fx.revocations_json(), &["revoked"], json!(revoked));
    assert!(serde_json::to_vec(&r).unwrap().len() > MAX_PAYLOAD_BYTES * 8);
    let got = verify_revocations(
        &sign(&fx.signer, payload_types::REVOCATIONS, &r),
        &fx.keys(),
        NOW,
        600,
        0,
    )
    .unwrap();
    assert!(got.contains(&format!("{:032x}", 799)));
}

/// An oversized envelope is refused before it is parsed: garbage that is not
/// even JSON reports PayloadTooLarge, not Envelope.
// rivet: verifies REQ-45
#[test]
fn oversized_envelope_refused_before_parsing() {
    let fx = Fx::new();
    let junk = vec![b'x'; 20_000];
    assert_eq!(
        verify_grant(&junk, &fx.keys(), &fx.expect(), NOW),
        Err(GrantError::PayloadTooLarge)
    );
    assert_eq!(
        verify_grant(b"not json", &fx.keys(), &fx.expect(), NOW),
        Err(GrantError::Envelope)
    );
}

/// Path fields must be canonical: no `..`, `.`, empty component or control
/// character, so a prefix cannot reach outside itself by spelling.
// rivet: verifies REQ-45
#[test]
fn neg_non_canonical_paths() {
    let fx = Fx::new();
    let read = |p: &str| {
        with(
            fx.grant_json(),
            &["authorization_details"],
            json!([{"type": "path-read", "prefix": p}]),
        )
    };
    for bad in [
        "/srv/../etc/",
        "/srv/./x/",
        "/srv//x/",
        "/srv/x\u{0}/",
        "/srv/x\n/",
        "srv/",
        "/srv",
    ] {
        assert!(
            matches!(fx.grant(&read(bad)), Err(GrantError::Invalid(_))),
            "{bad:?} accepted"
        );
    }
    assert!(fx.grant(&read("/srv/data/")).is_ok());
    assert!(fx.grant(&read("/")).is_ok());
    let argv = |tool: &str, p: Value| {
        with(
            fx.grant_json(),
            &["authorization_details"],
            json!([{"type": "exec-argv", "tool": tool, "argv": [], "path_arg": p}]),
        )
    };
    assert!(matches!(
        fx.grant(&argv("/usr/bin/../bin/sh", Value::Null)),
        Err(GrantError::Invalid(_))
    ));
    assert!(matches!(
        fx.grant(&argv("/usr/bin/", Value::Null)),
        Err(GrantError::Invalid(_))
    ));
    assert!(matches!(
        fx.grant(&argv("/usr/bin/git", json!("/repo/../"))),
        Err(GrantError::Invalid(_))
    ));
    assert!(fx.grant(&argv("/usr/bin/git", json!("/repo/"))).is_ok());
}

/// An event carries the kid that signed it, so the caller can bind
/// enforcer-report keys to the enforcer and host it expects.
// rivet: verifies REQ-46
#[test]
fn grant_event_reports_its_signer() {
    let fx = Fx::new();
    let ev = json!({"v": 1, "jti": JTI, "enforcer": "kapsel", "host": "h1", "kind_of_scope": "credential",
                    "outcome": "refused", "at": NOW, "seq": 2});
    let e = verify_grant_event(
        &sign(&fx.reporter, payload_types::GRANT_EVENT, &ev),
        &fx.keys(),
        NOW,
    )
    .unwrap();
    assert_eq!(e.signer_kid, kid(&PublicKey::Ed25519(pk(&fx.reporter))));
    // signer_kid is not a payload field: sending it is an unknown field.
    let forged = with(ev, &["signer_kid"], json!("0000000000000000"));
    assert_eq!(
        verify_grant_event(
            &sign(&fx.reporter, payload_types::GRANT_EVENT, &forged),
            &fx.keys(),
            NOW
        ),
        Err(GrantError::Schema)
    );
}

/// A revocation entry must outlive the last second its grant verifies.
// rivet: verifies REQ-46
#[test]
fn retention_covers_the_skew() {
    let fx = Fx::new();
    let exp = NOW + 3600;
    let grant = sign(&fx.signer, payload_types::GRANT, &fx.grant_json());
    assert!(verify_grant(&grant, &fx.keys(), &fx.expect(), retain_until(exp)).is_ok());
    assert_eq!(
        verify_grant(&grant, &fx.keys(), &fx.expect(), retain_until(exp) + 1),
        Err(GrantError::Expired)
    );
}

/// An enforcer-report key bound to an enforcer and host cannot report for
/// another; a key list with an unbound enforcer-report key, or a bound
/// grant-signer key, is rejected.
// rivet: verifies REQ-46
#[test]
fn neg_event_from_other_enforcer() {
    let fx = Fx::new();
    let mut bound = Fx::key_entry(&fx.reporter, "enforcer-report");
    bound["enforcer"] = json!({"name": "kapsel", "host": "h1"});
    let list = json!({"v": 1, "version": 5, "expires": NOW + 100_000,
                      "keys": [Fx::key_entry(&fx.signer, "grant-signer"), bound]});
    let keys = verify_key_list(
        &sign(&fx.root, payload_types::KEYLIST, &list),
        &fx.root_key(),
        5,
        NOW,
    )
    .unwrap();
    let ev = |enforcer: &str, host: &str| {
        sign(
            &fx.reporter,
            payload_types::GRANT_EVENT,
            &json!({
        "v": 1, "jti": JTI, "enforcer": enforcer, "host": host, "kind_of_scope": "net-host",
        "outcome": "used", "at": NOW, "seq": 1}),
        )
    };
    assert!(verify_grant_event(&ev("kapsel", "h1"), &keys, NOW).is_ok());
    assert_eq!(
        verify_grant_event(&ev("zwinger", "h1"), &keys, NOW),
        Err(GrantError::EnforcerMismatch)
    );
    assert_eq!(
        verify_grant_event(&ev("kapsel", "h2"), &keys, NOW),
        Err(GrantError::EnforcerMismatch)
    );
    // An enforcer-report key without a binding is rejected in the key list.
    let mut unbound = Fx::key_entry(&fx.reporter, "enforcer-report");
    unbound.as_object_mut().unwrap().remove("enforcer");
    let ul = json!({"v": 1, "version": 5, "expires": NOW + 1, "keys": [unbound]});
    assert!(matches!(
        verify_key_list(
            &sign(&fx.root, payload_types::KEYLIST, &ul),
            &fx.root_key(),
            0,
            NOW
        ),
        Err(GrantError::Invalid(_))
    ));
    let mut signer_bound = Fx::key_entry(&fx.signer, "grant-signer");
    signer_bound["enforcer"] = json!({"name": "kapsel", "host": "h1"});
    let bad = json!({"v": 1, "version": 5, "expires": NOW + 1, "keys": [signer_bound]});
    assert!(matches!(
        verify_key_list(
            &sign(&fx.root, payload_types::KEYLIST, &bad),
            &fx.root_key(),
            0,
            NOW
        ),
        Err(GrantError::Invalid(_))
    ));
    let mut null_bound = Fx::key_entry(&fx.reporter, "enforcer-report");
    null_bound["enforcer"] = Value::Null;
    let nb = json!({"v": 1, "version": 5, "expires": NOW + 1, "keys": [null_bound]});
    assert_eq!(
        verify_key_list(
            &sign(&fx.root, payload_types::KEYLIST, &nb),
            &fx.root_key(),
            0,
            NOW
        ),
        Err(GrantError::Schema)
    );
}

/// A grant issued to one agent session cannot be presented by another.
// rivet: verifies REQ-45
#[test]
fn neg_wrong_subject() {
    let fx = Fx::new();
    let env = sign(&fx.signer, payload_types::GRANT, &fx.grant_json());
    let other_agent = Expect {
        agent: "kapsel-agent".into(),
        ..fx.expect()
    };
    assert_eq!(
        verify_grant(&env, &fx.keys(), &other_agent, NOW),
        Err(GrantError::Subject)
    );
    // Session ids are named per host: the same agent and session on
    // another host is another subject.
    let other_subject_host = Expect {
        subject_host: "h2".into(),
        ..fx.expect()
    };
    assert_eq!(
        verify_grant(&env, &fx.keys(), &other_subject_host, NOW),
        Err(GrantError::Subject)
    );
    // A proxied grant: the subject on h9, the enforcer on h1.
    let proxied = with(fx.grant_json(), &["sub", "host"], json!("h9"));
    let penv = sign(&fx.signer, payload_types::GRANT, &proxied);
    let from_h9 = Expect {
        subject_host: "h9".into(),
        ..fx.expect()
    };
    assert!(verify_grant(&penv, &fx.keys(), &from_h9, NOW).is_ok());
    // The same proxied grant presented from any other host is refused: no
    // claim or presenter input skips the comparison.
    for host in ["h1", "h2"] {
        let elsewhere = Expect {
            subject_host: host.into(),
            ..fx.expect()
        };
        assert_eq!(
            verify_grant(&penv, &fx.keys(), &elsewhere, NOW),
            Err(GrantError::Subject),
            "proxied grant accepted from {host}"
        );
    }
    let other_session = Expect {
        session: "s2".into(),
        ..fx.expect()
    };
    assert_eq!(
        verify_grant(&env, &fx.keys(), &other_session, NOW),
        Err(GrantError::Subject)
    );
}

/// Every key carries a v1 `alg`; the public key is sized for it and the kid
/// covers it. Keys without it, or with another algorithm, are refused.
// rivet: verifies REQ-44
#[test]
fn neg_key_alg_rules() {
    let fx = Fx::new();
    let list_with = |entry: Value| {
        let l = json!({"v": 1, "version": 5, "expires": NOW + 1, "keys": [entry]});
        verify_key_list(
            &sign(&fx.root, payload_types::KEYLIST, &l),
            &fx.root_key(),
            0,
            NOW,
        )
    };
    let base = Fx::key_entry(&fx.signer, "grant-signer");
    assert!(list_with(base.clone()).is_ok());
    let mut missing = base.clone();
    missing.as_object_mut().unwrap().remove("alg");
    assert_eq!(list_with(missing), Err(GrantError::Schema));
    for other in ["ml-dsa-65", "Ed25519", "ed25519+ml-dsa-65", ""] {
        assert_eq!(
            list_with(with(base.clone(), &["alg"], json!(other))),
            Err(GrantError::UnsupportedAlg),
            "{other:?} accepted"
        );
    }
    let short = with(
        base.clone(),
        &["public_key"],
        json!(&hex(&pk(&fx.signer))[..62]),
    );
    assert!(matches!(list_with(short), Err(GrantError::Invalid(_))));
    let long = with(
        base.clone(),
        &["public_key"],
        json!(hex(&pk(&fx.signer)) + "00"),
    );
    assert!(matches!(list_with(long), Err(GrantError::Invalid(_))));
    // The kid of the same key without the alg prefix is a mismatch.
    let raw = {
        use sha2::{Digest, Sha256};
        let d = Sha256::digest(pk(&fx.signer));
        d[..8]
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    };
    assert_eq!(
        list_with(with(base, &["kid"], json!(raw))),
        Err(GrantError::KidMismatch)
    );
}

/// The root pin includes its algorithm through the kid: a list signed by
/// the root key, but under a kid computed for another algorithm or without
/// the alg, does not match the pin.
// rivet: verifies REQ-44
#[test]
fn neg_root_pin_alg_mismatch() {
    let fx = Fx::new();
    let payload = serde_json::to_vec(&fx.key_list_json()).unwrap();
    let raw_kid = {
        use sha2::{Digest, Sha256};
        let d = Sha256::digest(pk(&fx.root));
        d[..8]
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    };
    let bytes = sign_as(&fx.root, Some(raw_kid), payload_types::KEYLIST, &payload);
    assert_eq!(
        verify_key_list(&bytes, &fx.root_key(), 0, NOW),
        Err(GrantError::RootNotPinned)
    );
}
