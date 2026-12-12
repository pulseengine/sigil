//! The TLS provider sigil uses on native targets negotiates the hybrid
//! post-quantum key exchange X25519MLKEM768 with a server that supports it.
//!
//! An in-memory TLS 1.3 handshake: the client takes its provider from
//! `wsc::tls_roots::tls_provider()`, exactly as every sigil client does; the
//! server offers every group aws-lc-rs has. The test fails if the handshake
//! falls back to a classical group, and a classical-only client in the same
//! test shows that the check can tell the two apart.
#![cfg(not(target_arch = "wasm32"))]

use std::sync::Arc;

use rustls::crypto::CryptoProvider;
use rustls::crypto::aws_lc_rs::{self, kx_group};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::{
    ClientConfig, ClientConnection, NamedGroup, RootCertStore, ServerConfig, ServerConnection,
};

fn server_config(cert: CertificateDer<'static>, key: PrivateKeyDer<'static>) -> Arc<ServerConfig> {
    let mut provider = aws_lc_rs::default_provider();
    provider.kx_groups = aws_lc_rs::ALL_KX_GROUPS.to_vec();
    Arc::new(
        ServerConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert], key)
            .unwrap(),
    )
}

fn client_config(provider: CryptoProvider, root: CertificateDer<'static>) -> Arc<ClientConfig> {
    let mut roots = RootCertStore::empty();
    roots.add(root).unwrap();
    Arc::new(
        ClientConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    )
}

/// Run a handshake to completion in memory and return the group the client
/// negotiated.
fn negotiated_group(client: Arc<ClientConfig>, server: Arc<ServerConfig>) -> NamedGroup {
    let mut c = ClientConnection::new(client, ServerName::try_from("localhost").unwrap()).unwrap();
    let mut s = ServerConnection::new(server).unwrap();
    for _ in 0..16 {
        if !c.is_handshaking() && !s.is_handshaking() {
            break;
        }
        let mut buf = Vec::new();
        while c.wants_write() {
            c.write_tls(&mut buf).unwrap();
        }
        let mut rd = &buf[..];
        while !rd.is_empty() {
            s.read_tls(&mut rd).unwrap();
        }
        s.process_new_packets().unwrap();
        let mut buf = Vec::new();
        while s.wants_write() {
            s.write_tls(&mut buf).unwrap();
        }
        let mut rd = &buf[..];
        while !rd.is_empty() {
            c.read_tls(&mut rd).unwrap();
        }
        c.process_new_packets().unwrap();
    }
    assert!(!c.is_handshaking(), "handshake did not complete");
    c.negotiated_key_exchange_group()
        .expect("no key exchange group")
        .name()
}

#[test]
fn sigil_tls_negotiates_x25519mlkem768() {
    let ck = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let cert = ck.cert.der().clone();
    let key = || PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(ck.signing_key.serialize_der()));
    let server = server_config(cert.clone(), key());

    let provider = wsc::tls_roots::tls_provider();
    assert_eq!(
        provider.kx_groups.first().map(|g| g.name()),
        Some(NamedGroup::X25519MLKEM768),
        "sigil's TLS provider must offer X25519MLKEM768 first"
    );
    assert_eq!(
        negotiated_group(client_config(provider, cert.clone()), server.clone()),
        NamedGroup::X25519MLKEM768,
        "sigil's TLS client fell back to a classical key exchange"
    );

    // Control: a classical-only client against the same server negotiates
    // X25519, so the assertion above distinguishes the two outcomes.
    let classical = CryptoProvider {
        kx_groups: vec![kx_group::X25519],
        ..aws_lc_rs::default_provider()
    };
    assert_eq!(
        negotiated_group(client_config(classical, cert), server),
        NamedGroup::X25519
    );
}
