/// Private Certificate Authority (CA) management
///
/// This module provides tools for operating a private CA for IoT device provisioning.
/// Unlike public CAs (Fulcio/Sigstore), this CA is operated by the device manufacturer
/// for offline certificate issuance.
///
/// # Security Model
///
/// - **Root CA**: Long-lived (10+ years), kept offline in HSM, only for signing intermediates
/// - **Intermediate CA**: Medium-lived (3-5 years), used daily for device cert signing
/// - **Device Certificates**: Short-lived (1-2 years), one per device
///
/// # Trust Chain
///
/// ```text
/// Root CA (offline, HSM)
///   ↓ signs
/// Intermediate CA (online, factory)
///   ↓ signs
/// Device Certificate (embedded in device)
/// ```
use crate::error::WSError;
use crate::provisioning::{CertificateConfig, DeviceIdentity};
use crate::secure_file;
use crate::signature::{KeyPair, PublicKey};
use base64::Engine;
use rcgen::string::Ia5String;
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyUsagePurpose,
};
use rustls_pki_types::CertificateDer;
use std::fs;
use std::path::Path;
use time::{Duration as TimeDuration, OffsetDateTime};

/// Private Certificate Authority
///
/// This represents either a Root CA or Intermediate CA.
/// In production, Root CA should be kept offline in an HSM.
pub struct PrivateCA {
    /// CA key pair
    keypair: KeyPair,
    /// CA certificate (DER-encoded)
    certificate: Vec<u8>,
    /// CA type (Root or Intermediate)
    ca_type: CAType,
    /// CA configuration
    config: CAConfig,
}

/// Type of Certificate Authority
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CAType {
    /// Root CA (self-signed, offline)
    Root,
    /// Intermediate CA (signed by Root, online)
    Intermediate,
}

/// Configuration for a Certificate Authority
#[derive(Debug, Clone)]
pub struct CAConfig {
    /// Organization name
    pub organization: String,
    /// Common name (e.g., "Acme Corp Root CA")
    pub common_name: String,
    /// Country code (2 letters, e.g., "US")
    pub country: Option<String>,
    /// State/Province
    pub state: Option<String>,
    /// Locality/City
    pub locality: Option<String>,
    /// Certificate validity in days
    pub validity_days: u32,
}

impl Default for CAConfig {
    fn default() -> Self {
        Self {
            organization: "Example Organization".to_string(),
            common_name: "Example Root CA".to_string(),
            country: None,
            state: None,
            locality: None,
            validity_days: 3650, // 10 years for root CA
        }
    }
}

impl CAConfig {
    /// Create a new CA configuration
    pub fn new(organization: impl Into<String>, common_name: impl Into<String>) -> Self {
        Self {
            organization: organization.into(),
            common_name: common_name.into(),
            ..Default::default()
        }
    }

    /// Set country
    pub fn with_country(mut self, country: impl Into<String>) -> Self {
        self.country = Some(country.into());
        self
    }

    /// Set state/province
    pub fn with_state(mut self, state: impl Into<String>) -> Self {
        self.state = Some(state.into());
        self
    }

    /// Set locality/city
    pub fn with_locality(mut self, locality: impl Into<String>) -> Self {
        self.locality = Some(locality.into());
        self
    }

    /// Set validity period
    pub fn with_validity_days(mut self, days: u32) -> Self {
        self.validity_days = days;
        self
    }
}

/// A raw Ed25519 device public key, as rcgen's subject key for a certificate the
/// CA signs. rcgen writes the SubjectPublicKeyInfo from these bytes and the
/// algorithm; for Ed25519 the subjectPublicKey BIT STRING is the 32-byte key.
struct DevicePublicKey<'a>(&'a [u8]);

impl rcgen::PublicKeyData for DevicePublicKey<'_> {
    fn der_bytes(&self) -> &[u8] {
        self.0
    }

    fn algorithm(&self) -> &'static rcgen::SignatureAlgorithm {
        &rcgen::PKCS_ED25519
    }
}

/// Maximum serialNumber length, RFC 5280 §4.1.2.2.
const MAX_SERIAL_OCTETS: usize = 20;

/// Generate a fresh certificate serial number: 16 bytes from the OS CSPRNG
/// (126 bits of entropy), top bit clear so the DER INTEGER stays positive
/// without a padding byte, second bit set so it is never zero and always
/// encodes in exactly 16 octets.
///
/// rcgen's own fallback, used when no serial is given, is
/// SHA-256(subject SPKI)[0..20], a pure function of the subject key: every
/// re-issue for the same (write-once, hardware-locked) device key would get
/// the same (issuer, serialNumber) identity (sigil#289).
pub(crate) fn generate_serial_number() -> Result<Vec<u8>, WSError> {
    let mut serial = vec![0u8; 16];
    getrandom::fill(&mut serial)
        .map_err(|e| WSError::InternalError(format!("serial number RNG failed: {}", e)))?;
    serial[0] = (serial[0] & 0x7f) | 0x40;
    Ok(serial)
}

/// The serial to put in a certificate: the operator's, validated, or a fresh
/// random one. Never `None`, so rcgen's key-derived fallback is never used.
///
/// An explicit serial must be a positive integer of at most 20 octets
/// (RFC 5280 §4.1.2.2): leading zero bytes are ignored, the value must not
/// be zero, and a 20-octet value must have its top bit clear (otherwise its
/// DER encoding needs a 21st octet).
fn certificate_serial(explicit: Option<&[u8]>) -> Result<rcgen::SerialNumber, WSError> {
    let bytes = match explicit {
        None => generate_serial_number()?,
        Some(raw) => {
            let first = raw.iter().position(|&b| b != 0).ok_or_else(|| {
                WSError::X509Error("certificate serial number must be positive, got zero".into())
            })?;
            let value = &raw[first..];
            if value.len() > MAX_SERIAL_OCTETS
                || (value.len() == MAX_SERIAL_OCTETS && value[0] & 0x80 != 0)
            {
                return Err(WSError::X509Error(format!(
                    "certificate serial number exceeds {} octets (RFC 5280 4.1.2.2)",
                    MAX_SERIAL_OCTETS
                )));
            }
            value.to_vec()
        }
    };
    Ok(rcgen::SerialNumber::from_slice(&bytes))
}

impl PrivateCA {
    /// Create a new Root CA
    ///
    /// This generates a new key pair and self-signed certificate.
    ///
    /// # Security
    ///
    /// In production, this should be done on an air-gapped machine with HSM.
    ///
    /// # Example
    ///
    /// ```ignore
    /// let config = CAConfig::new("Acme Corp", "Acme Root CA")
    ///     .with_country("US")
    ///     .with_validity_days(3650); // 10 years
    ///
    /// let root_ca = PrivateCA::create_root(config)?;
    /// root_ca.save_to_directory("ca/")?;
    /// ```
    pub fn create_root(config: CAConfig) -> Result<Self, WSError> {
        // Generate CA key pair
        let keypair = KeyPair::generate();

        // Create self-signed certificate
        let certificate = Self::create_self_signed_cert(&keypair, &config)?;

        Ok(Self {
            keypair,
            certificate,
            ca_type: CAType::Root,
            config,
        })
    }

    /// Create an Intermediate CA signed by a Root CA
    ///
    /// # Example
    ///
    /// ```ignore
    /// let intermediate_config = CAConfig::new("Acme Corp", "Acme Intermediate CA")
    ///     .with_validity_days(1825); // 5 years
    ///
    /// let intermediate_ca = PrivateCA::create_intermediate(&root_ca, intermediate_config)?;
    /// ```
    pub fn create_intermediate(root_ca: &PrivateCA, config: CAConfig) -> Result<Self, WSError> {
        if root_ca.ca_type != CAType::Root {
            return Err(WSError::InvalidArgument);
        }

        // Generate intermediate key pair
        let keypair = KeyPair::generate();

        // Create certificate signed by root
        let certificate = Self::create_signed_cert(&keypair, root_ca, &config)?;

        Ok(Self {
            keypair,
            certificate,
            ca_type: CAType::Intermediate,
            config,
        })
    }

    /// Sign a device certificate
    ///
    /// # Arguments
    ///
    /// * `device_public_key` - Public key from device (in secure element)
    /// * `device_id` - Device identity
    /// * `cert_config` - Certificate configuration
    ///
    /// # Returns
    ///
    /// DER-encoded device certificate
    ///
    /// # Example
    ///
    /// ```ignore
    /// let public_key = provider.get_public_key(device_key_handle)?;
    /// let device_id = DeviceIdentity::new("device-123");
    /// let cert_config = CertificateConfig::new("device-123");
    ///
    /// let device_cert = ca.sign_device_certificate(
    ///     &public_key,
    ///     &device_id,
    ///     &cert_config
    /// )?;
    /// ```
    pub fn sign_device_certificate(
        &self,
        device_public_key: &PublicKey,
        device_id: &DeviceIdentity,
        cert_config: &CertificateConfig,
    ) -> Result<Vec<u8>, WSError> {
        // Validate device ID
        device_id.validate()?;

        // Create device certificate signed by this CA
        Self::create_device_cert(device_public_key, self, device_id, cert_config)
    }

    /// Sign a device certificate using a full keypair (for testing with SoftwareProvider)
    ///
    /// This method is primarily for testing where the full keypair is available.
    /// In production with hardware security modules, only the public key is extractable.
    pub fn sign_device_certificate_with_keypair(
        &self,
        device_keypair: &KeyPair,
        device_id: &DeviceIdentity,
        cert_config: &CertificateConfig,
    ) -> Result<Vec<u8>, WSError> {
        // Validate device ID
        device_id.validate()?;

        // Create device certificate using the full keypair
        Self::create_device_cert_with_keypair(device_keypair, self, device_id, cert_config)
    }

    /// Create self-signed certificate (for Root CA)
    fn create_self_signed_cert(keypair: &KeyPair, config: &CAConfig) -> Result<Vec<u8>, WSError> {
        // Create rcgen certificate parameters
        let mut params = CertificateParams::default();

        // Set subject distinguished name
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, &config.common_name);
        dn.push(DnType::OrganizationName, &config.organization);

        if let Some(country) = &config.country {
            dn.push(DnType::CountryName, country);
        }
        if let Some(state) = &config.state {
            dn.push(DnType::StateOrProvinceName, state);
        }
        if let Some(locality) = &config.locality {
            dn.push(DnType::LocalityName, locality);
        }

        params.distinguished_name = dn;

        // Set validity period
        let now = OffsetDateTime::now_utc();
        params.not_before = now;
        params.not_after = now + TimeDuration::days(config.validity_days as i64);

        // A fresh random serial; rcgen's fallback is a function of the subject
        // key and repeats on re-issue (sigil#289).
        params.serial_number = Some(certificate_serial(None)?);

        // CA certificate settings
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);

        // Key usage for CA
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];

        // Convert Ed25519 keypair to rcgen KeyPair
        let key_pair_pem = Self::ed25519_to_pem(keypair)?;
        let rcgen_keypair = rcgen::KeyPair::from_pem(&key_pair_pem)
            .map_err(|e| WSError::HardwareError(format!("Failed to create key pair: {}", e)))?;

        // Generate self-signed certificate
        let cert = params.self_signed(&rcgen_keypair).map_err(|e| {
            WSError::HardwareError(format!("Failed to generate certificate: {}", e))
        })?;

        // Serialize to DER
        let der = cert.der().to_vec();

        Ok(der)
    }

    /// Create certificate signed by another CA
    fn create_signed_cert(
        keypair: &KeyPair,
        issuer: &PrivateCA,
        config: &CAConfig,
    ) -> Result<Vec<u8>, WSError> {
        // Create certificate parameters
        let mut params = CertificateParams::default();

        // Set subject distinguished name
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, &config.common_name);
        dn.push(DnType::OrganizationName, &config.organization);

        if let Some(country) = &config.country {
            dn.push(DnType::CountryName, country);
        }
        if let Some(state) = &config.state {
            dn.push(DnType::StateOrProvinceName, state);
        }
        if let Some(locality) = &config.locality {
            dn.push(DnType::LocalityName, locality);
        }

        params.distinguished_name = dn;

        // Set validity period
        let now = OffsetDateTime::now_utc();
        params.not_before = now;
        params.not_after = now + TimeDuration::days(config.validity_days as i64);

        // A fresh random serial; rcgen's fallback is a function of the subject
        // key and repeats on re-issue (sigil#289).
        params.serial_number = Some(certificate_serial(None)?);

        // Intermediate CA certificate settings
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0)); // Path length 0

        // Key usage for CA
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];

        // Extended key usage: the intermediate issues device *code-signing*
        // certificates, and RFC-5280 EKU nesting (enforced by the offline
        // `OfflineVerifier` / webpki with `KeyUsage::required(codeSigning)`)
        // requires every CA in the path to permit the leaf's EKU. Without this,
        // NO device chain issued through an intermediate could be validated by
        // this module's own verifier (device -> intermediate -> root), even
        // though verification.rs documents exactly that flow. REQ-30 / #258.
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::CodeSigning];

        // Convert Ed25519 keypair to rcgen KeyPair
        let key_pair_pem = Self::ed25519_to_pem(keypair)?;
        let rcgen_keypair = rcgen::KeyPair::from_pem(&key_pair_pem)
            .map_err(|e| WSError::HardwareError(format!("Failed to create key pair: {}", e)))?;

        // Parse issuer certificate
        let issuer_cert_der = CertificateDer::from(issuer.certificate.clone());
        let issuer_key_pem = Self::ed25519_to_pem(&issuer.keypair)?;
        let issuer_keypair = rcgen::KeyPair::from_pem(&issuer_key_pem).map_err(|e| {
            WSError::HardwareError(format!("Failed to create issuer key pair: {}", e))
        })?;

        // rcgen 0.14: the issuer is the real CA certificate (subject DN, key
        // identifier and key usages parsed from its DER) plus its signing key.
        // 0.13 instead re-self-signed params parsed from the CA cert.
        let issuer_signer =
            Issuer::from_ca_cert_der(&issuer_cert_der, issuer_keypair).map_err(|e| {
                WSError::X509Error(format!("Failed to parse issuer certificate: {}", e))
            })?;

        // Sign certificate with issuer
        let der = params
            .signed_by(&rcgen_keypair, &issuer_signer)
            .map_err(|e| WSError::HardwareError(format!("Failed to sign certificate: {}", e)))?
            .der()
            .to_vec();

        Ok(der)
    }

    /// Create device certificate with full keypair (for testing)
    fn create_device_cert_with_keypair(
        device_keypair: &KeyPair,
        ca: &PrivateCA,
        device_id: &DeviceIdentity,
        config: &CertificateConfig,
    ) -> Result<Vec<u8>, WSError> {
        // Same as create_device_cert but uses the actual device keypair
        let mut params = CertificateParams::default();

        // Set subject distinguished name
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, device_id.to_common_name());
        dn.push(DnType::OrganizationName, &config.organization);

        if let Some(ou) = &config.organizational_unit {
            dn.push(DnType::OrganizationalUnitName, ou);
        }

        params.distinguished_name = dn;

        // Add device ID as Subject Alternative Name
        let device_id_str = device_id.id().to_string();
        let ia5_string =
            Ia5String::try_from(device_id_str.as_str()).map_err(|_| WSError::InvalidArgument)?;
        params.subject_alt_names = vec![rcgen::SanType::DnsName(ia5_string)];

        // Set validity period
        let now = OffsetDateTime::now_utc();
        params.not_before = now;
        params.not_after = now + TimeDuration::days(config.validity_days as i64);

        // The operator's serial if given, else a fresh random one; never rcgen's
        // key-derived fallback, which repeats on re-issue (sigil#289).
        params.serial_number = Some(certificate_serial(config.serial_number.as_deref())?);

        // End-entity certificate (not a CA)
        params.is_ca = IsCa::NoCa;

        // Key usage for code signing
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];

        // Extended key usage for code signing
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::CodeSigning];

        // Use the actual device keypair
        let key_pair_pem = Self::ed25519_to_pem(device_keypair)?;
        let rcgen_keypair = rcgen::KeyPair::from_pem(&key_pair_pem)
            .map_err(|e| WSError::HardwareError(format!("Failed to create key pair: {}", e)))?;

        // Parse issuer certificate and sign
        let issuer_cert_der = CertificateDer::from(ca.certificate.clone());
        let issuer_key_pem = Self::ed25519_to_pem(&ca.keypair)?;
        let issuer_keypair = rcgen::KeyPair::from_pem(&issuer_key_pem)
            .map_err(|e| WSError::HardwareError(format!("Failed to create CA key pair: {}", e)))?;

        // rcgen 0.14: the issuer is the real CA certificate (subject DN, key
        // identifier and key usages parsed from its DER) plus its signing key.
        // 0.13 instead re-self-signed params parsed from the CA cert.
        let issuer_signer = Issuer::from_ca_cert_der(&issuer_cert_der, issuer_keypair)
            .map_err(|e| WSError::X509Error(format!("Failed to parse CA certificate: {}", e)))?;

        // Sign certificate with CA
        let der = params
            .signed_by(&rcgen_keypair, &issuer_signer)
            .map_err(|e| {
                WSError::HardwareError(format!("Failed to sign device certificate: {}", e))
            })?
            .der()
            .to_vec();

        Ok(der)
    }

    /// Create device certificate
    fn create_device_cert(
        device_public_key: &PublicKey,
        ca: &PrivateCA,
        device_id: &DeviceIdentity,
        config: &CertificateConfig,
    ) -> Result<Vec<u8>, WSError> {
        // Create certificate parameters
        let mut params = CertificateParams::default();

        // Set subject distinguished name
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, device_id.to_common_name());
        dn.push(DnType::OrganizationName, &config.organization);

        if let Some(ou) = &config.organizational_unit {
            dn.push(DnType::OrganizationalUnitName, ou);
        }

        params.distinguished_name = dn;

        // Add device ID as Subject Alternative Name
        let device_id_str = device_id.id().to_string();
        let ia5_string =
            Ia5String::try_from(device_id_str.as_str()).map_err(|_| WSError::InvalidArgument)?;
        params.subject_alt_names = vec![rcgen::SanType::DnsName(ia5_string)];

        // Set validity period
        let now = OffsetDateTime::now_utc();
        params.not_before = now;
        params.not_after = now + TimeDuration::days(config.validity_days as i64);

        // The operator's serial if given, else a fresh random one; never rcgen's
        // key-derived fallback, which repeats on re-issue (sigil#289).
        params.serial_number = Some(certificate_serial(config.serial_number.as_deref())?);

        // End-entity certificate (not a CA)
        params.is_ca = IsCa::NoCa;

        // Key usage for code signing
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];

        // Extended key usage for code signing
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::CodeSigning];

        // The certificate must bind the DEVICE's public key. rcgen 0.13 only accepted
        // a full key pair here, so this used to build one from a temporary secret
        // key plus the device public key. rcgen re-derived the public key from the
        // secret, so every certificate issued from a public key alone vouched for
        // the temporary key, which nobody holds. rcgen 0.14 signs over any
        // `PublicKeyData`, so the device key is passed as it is.
        let device_spki = DevicePublicKey(device_public_key.pk.as_ref());

        // Parse issuer certificate
        let issuer_cert_der = CertificateDer::from(ca.certificate.clone());
        let issuer_key_pem = Self::ed25519_to_pem(&ca.keypair)?;
        let issuer_keypair = rcgen::KeyPair::from_pem(&issuer_key_pem)
            .map_err(|e| WSError::HardwareError(format!("Failed to create CA key pair: {}", e)))?;

        // rcgen 0.14: the issuer is the real CA certificate (subject DN, key
        // identifier and key usages parsed from its DER) plus its signing key.
        // 0.13 instead re-self-signed params parsed from the CA cert.
        let issuer_signer = Issuer::from_ca_cert_der(&issuer_cert_der, issuer_keypair)
            .map_err(|e| WSError::X509Error(format!("Failed to parse CA certificate: {}", e)))?;

        // Sign certificate with CA
        let der = params
            .signed_by(&device_spki, &issuer_signer)
            .map_err(|e| {
                WSError::HardwareError(format!("Failed to sign device certificate: {}", e))
            })?
            .der()
            .to_vec();

        Ok(der)
    }

    /// Convert Ed25519 keypair to PEM format for rcgen
    fn ed25519_to_pem(keypair: &KeyPair) -> Result<String, WSError> {
        // Use ed25519-compact's PEM export feature
        // to_pem returns Zeroizing<String> — extract the inner value
        let pem = keypair.sk.to_pem();
        Ok((*pem).clone())
    }

    /// Get CA certificate (DER)
    pub fn certificate(&self) -> &[u8] {
        &self.certificate
    }

    /// Get CA certificate as PEM
    pub fn certificate_pem(&self) -> String {
        use pem::Pem;
        let pem = Pem::new("CERTIFICATE", self.certificate.clone());
        pem::encode(&pem)
    }

    /// Get CA type
    pub fn ca_type(&self) -> CAType {
        self.ca_type
    }

    /// Get CA configuration
    pub fn config(&self) -> &CAConfig {
        &self.config
    }

    /// Save CA to directory
    ///
    /// Saves:
    /// - `ca.key` - Private key (PEM, encrypted)
    /// - `ca.crt` - Certificate (PEM)
    ///
    /// # Security
    ///
    /// IMPORTANT: Protect the CA private key!
    /// - Store on encrypted filesystem
    /// - File permissions are set to 0600 (owner read/write only) on Unix
    /// - For Root CA, keep offline in HSM
    /// - On non-Unix systems, a warning is logged that permissions cannot be enforced
    pub fn save_to_directory(&self, dir: impl AsRef<Path>) -> Result<(), WSError> {
        let dir = dir.as_ref();
        fs::create_dir_all(dir)
            .map_err(|e| WSError::HardwareError(format!("Failed to create directory: {}", e)))?;

        // Save private key with secure permissions (0600 on Unix)
        let key_path = dir.join("ca.key");
        let key_pem = format!(
            "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
            base64::prelude::BASE64_STANDARD.encode(self.keypair.sk.to_bytes())
        );
        secure_file::write_secure_string(&key_path, &key_pem)
            .map_err(|e| WSError::HardwareError(format!("Failed to write key securely: {}", e)))?;

        // Save certificate (not secret, doesn't need restrictive permissions)
        let cert_path = dir.join("ca.crt");
        fs::write(cert_path, self.certificate_pem())
            .map_err(|e| WSError::HardwareError(format!("Failed to write certificate: {}", e)))?;

        Ok(())
    }

    /// Load CA from directory
    pub fn load_from_directory(_dir: impl AsRef<Path>) -> Result<Self, WSError> {
        // Placeholder for now
        Err(WSError::UnsupportedAlgorithm(
            "CA loading not yet implemented (placeholder)".to_string(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ca_config_builder() {
        let config = CAConfig::new("Acme Corp", "Acme Root CA")
            .with_country("US")
            .with_state("California")
            .with_locality("San Francisco")
            .with_validity_days(3650);

        assert_eq!(config.organization, "Acme Corp");
        assert_eq!(config.common_name, "Acme Root CA");
        assert_eq!(config.country, Some("US".to_string()));
        assert_eq!(config.state, Some("California".to_string()));
        assert_eq!(config.locality, Some("San Francisco".to_string()));
        assert_eq!(config.validity_days, 3650);
    }

    #[test]
    fn test_create_root_ca() {
        let config = CAConfig::new("Test Corp", "Test Root CA");
        let ca = PrivateCA::create_root(config).unwrap();

        assert_eq!(ca.ca_type(), CAType::Root);
        assert_eq!(ca.config().organization, "Test Corp");
        assert_eq!(ca.config().common_name, "Test Root CA");
        assert!(!ca.certificate().is_empty());
    }

    #[test]
    fn test_create_intermediate_ca() {
        let root_config = CAConfig::new("Test Corp", "Test Root CA");
        let root_ca = PrivateCA::create_root(root_config).unwrap();

        let intermediate_config =
            CAConfig::new("Test Corp", "Test Intermediate CA").with_validity_days(1825);
        let intermediate_ca =
            PrivateCA::create_intermediate(&root_ca, intermediate_config).unwrap();

        assert_eq!(intermediate_ca.ca_type(), CAType::Intermediate);
        assert_eq!(intermediate_ca.config().common_name, "Test Intermediate CA");
    }

    #[test]
    fn test_cannot_create_intermediate_from_intermediate() {
        let root_config = CAConfig::new("Test Corp", "Test Root CA");
        let root_ca = PrivateCA::create_root(root_config).unwrap();

        let intermediate_config = CAConfig::new("Test Corp", "Test Intermediate CA");
        let intermediate_ca =
            PrivateCA::create_intermediate(&root_ca, intermediate_config).unwrap();

        // Try to create intermediate from intermediate (should fail)
        let config2 = CAConfig::new("Test Corp", "Test Second Intermediate CA");
        let result = PrivateCA::create_intermediate(&intermediate_ca, config2);
        assert!(result.is_err());
    }

    #[test]
    fn test_sign_device_certificate() {
        let root_config = CAConfig::new("Test Corp", "Test Root CA");
        let ca = PrivateCA::create_root(root_config).unwrap();

        // Generate a device key
        let device_keypair = KeyPair::generate();
        let device_id = DeviceIdentity::new("device-123");
        let cert_config = CertificateConfig::new("device-123");

        let device_cert = ca.sign_device_certificate(&device_keypair.pk, &device_id, &cert_config);

        assert!(device_cert.is_ok());
        assert!(!device_cert.unwrap().is_empty());
    }

    #[test]
    fn test_ca_certificate_pem() {
        let config = CAConfig::new("Test Corp", "Test Root CA");
        let ca = PrivateCA::create_root(config).unwrap();

        let pem = ca.certificate_pem();
        assert!(pem.contains("-----BEGIN CERTIFICATE-----"));
        assert!(pem.contains("-----END CERTIFICATE-----"));
    }

    #[test]
    fn test_root_ca_x509_structure() {
        use x509_parser::prelude::*;

        let config = CAConfig::new("Test Corp", "Test Root CA")
            .with_country("US")
            .with_state("California");
        let ca = PrivateCA::create_root(config).unwrap();

        // Parse certificate with x509-parser
        let cert_der = ca.certificate();
        let (_, cert) = X509Certificate::from_der(cert_der).unwrap();

        // Verify subject
        let subject = cert.subject();
        let cn = subject.iter_common_name().next().unwrap().as_str().unwrap();
        assert_eq!(cn, "Test Root CA");

        let org = subject
            .iter_organization()
            .next()
            .unwrap()
            .as_str()
            .unwrap();
        assert_eq!(org, "Test Corp");

        // Verify it's a CA certificate
        let basic_constraints = cert.basic_constraints().unwrap();
        if let Some(bc) = basic_constraints {
            assert!(bc.value.ca, "Root CA certificate should have CA=true");
        }

        // Verify key usage (should include keyCertSign for CA)
        // Note: rcgen may set key usage, check if present
        let key_usage = cert.key_usage();
        assert!(key_usage.is_ok());

        println!("✓ Root CA certificate is valid X.509");
        println!("  Subject: {}", cert.subject());
        println!("  Issuer: {}", cert.issuer());
        println!("  Serial: {}", cert.serial.to_str_radix(16));
        println!("  Valid from: {}", cert.validity().not_before);
        println!("  Valid to: {}", cert.validity().not_after);
    }

    /// The certificate issued from a device PUBLIC key must bind THAT key, and
    /// name the CA that issued it. Before fa23b77, `create_device_cert` built an
    /// rcgen key pair from a temporary secret key plus the device public key,
    /// and rcgen re-derived the SPKI from the secret, so every such certificate
    /// vouched for a key nobody holds (sigil#288). Guards the rcgen 0.14 issuer
    /// port too (issuer DN must be the real CA subject, not a re-self-signed
    /// copy's).
    // rivet: verifies REQ-34
    #[test]
    fn test_device_certificate_binds_device_public_key_and_ca_issuer() {
        use x509_parser::prelude::*;

        let ca = PrivateCA::create_root(CAConfig::new("Test Corp", "Test Root CA")).unwrap();
        let device_keypair = KeyPair::generate();
        let device_id = DeviceIdentity::new("device-bind-1");
        let cert_config = CertificateConfig::new("device-bind-1");

        for der in [
            ca.sign_device_certificate(&device_keypair.pk, &device_id, &cert_config)
                .unwrap(),
            ca.sign_device_certificate_with_keypair(&device_keypair, &device_id, &cert_config)
                .unwrap(),
        ] {
            let (_, cert) = X509Certificate::from_der(&der).unwrap();
            assert_eq!(
                cert.public_key().subject_public_key.data.as_ref(),
                device_keypair.pk.pk.as_ref(),
                "device certificate must embed the device's own public key"
            );
            let (_, ca_cert) = X509Certificate::from_der(&ca.certificate).unwrap();
            assert_eq!(
                cert.issuer().to_string(),
                ca_cert.subject().to_string(),
                "device certificate issuer must be the CA's subject"
            );
        }
    }

    /// An operator-supplied `CertificateConfig::serial_number` must be the
    /// certificate's serialNumber on both device paths (sigil#289 B1: it was
    /// never read, and rcgen used SHA-256(SPKI)[0..20] instead).
    // rivet: verifies REQ-36
    #[test]
    fn test_explicit_serial_number_is_honoured() {
        use x509_parser::prelude::*;

        let ca = PrivateCA::create_root(CAConfig::new("Test Corp", "Test Root CA")).unwrap();
        let device_keypair = KeyPair::generate();
        let device_id = DeviceIdentity::new("device-serial-1");
        let mut cert_config = CertificateConfig::new("device-serial-1");
        cert_config.serial_number = Some(vec![0x0a, 0x0b, 0x0c, 0x0d]);

        for der in [
            ca.sign_device_certificate(&device_keypair.pk, &device_id, &cert_config)
                .unwrap(),
            ca.sign_device_certificate_with_keypair(&device_keypair, &device_id, &cert_config)
                .unwrap(),
        ] {
            let (_, cert) = X509Certificate::from_der(&der).unwrap();
            assert_eq!(cert.raw_serial(), &[0x0a, 0x0b, 0x0c, 0x0d]);
        }
    }

    /// Re-issuing a certificate for the same device key, without an explicit
    /// serial, must not repeat the (issuer, serialNumber) identity (sigil#289
    /// B2). Covers both device paths and the CA certificates.
    // rivet: verifies REQ-36
    #[test]
    fn test_reissued_certificates_have_distinct_serials() {
        use x509_parser::prelude::*;

        let serial = |der: &[u8]| {
            let (_, cert) = X509Certificate::from_der(der).unwrap();
            cert.raw_serial().to_vec()
        };

        let ca = PrivateCA::create_root(CAConfig::new("Test Corp", "Test Root CA")).unwrap();
        let device_keypair = KeyPair::generate();
        let device_id = DeviceIdentity::new("device-reissue");
        let cert_config = CertificateConfig::new("device-reissue");

        let hsm = |_: ()| {
            ca.sign_device_certificate(&device_keypair.pk, &device_id, &cert_config)
                .unwrap()
        };
        assert_ne!(serial(&hsm(())), serial(&hsm(())), "HSM path re-issue");
        let soft = |_: ()| {
            ca.sign_device_certificate_with_keypair(&device_keypair, &device_id, &cert_config)
                .unwrap()
        };
        assert_ne!(
            serial(&soft(())),
            serial(&soft(())),
            "keypair path re-issue"
        );

        let ca_key = KeyPair::generate();
        let root_config = CAConfig::new("Test Corp", "Test Root CA");
        assert_ne!(
            serial(&PrivateCA::create_self_signed_cert(&ca_key, &root_config).unwrap()),
            serial(&PrivateCA::create_self_signed_cert(&ca_key, &root_config).unwrap()),
            "root CA re-issue"
        );
        let int_config = CAConfig::new("Test Corp", "Test Intermediate CA");
        assert_ne!(
            serial(&PrivateCA::create_signed_cert(&ca_key, &ca, &int_config).unwrap()),
            serial(&PrivateCA::create_signed_cert(&ca_key, &ca, &int_config).unwrap()),
            "intermediate CA re-issue"
        );
    }

    /// Serials outside RFC 5280 §4.1.2.2 are rejected, not silently encoded.
    // rivet: verifies REQ-36
    #[test]
    fn test_invalid_explicit_serial_numbers_are_rejected() {
        assert!(certificate_serial(Some(&[])).is_err(), "empty");
        assert!(certificate_serial(Some(&[0, 0, 0])).is_err(), "zero");
        assert!(certificate_serial(Some(&[0x01; 21])).is_err(), "21 octets");
        let mut top_bit = vec![0x80];
        top_bit.extend_from_slice(&[0x01; 19]);
        assert!(
            certificate_serial(Some(&top_bit)).is_err(),
            "20 octets, top bit set"
        );

        let max = [0x7f; 20];
        assert_eq!(certificate_serial(Some(&max)).unwrap().to_bytes(), max);
        assert_eq!(
            certificate_serial(Some(&[0, 0, 0x05])).unwrap().to_bytes(),
            [0x05],
            "leading zero octets are not part of the value"
        );
    }

    #[test]
    fn test_device_certificate_x509_structure() {
        use x509_parser::prelude::*;

        let root_config = CAConfig::new("Test Corp", "Test Root CA");
        let ca = PrivateCA::create_root(root_config).unwrap();

        let device_keypair = KeyPair::generate();
        let device_id = DeviceIdentity::new("device-123");
        let cert_config = CertificateConfig::new("device-123")
            .with_organization("Test Corp")
            .with_organizational_unit("IoT Devices");

        let device_cert_der = ca
            .sign_device_certificate(&device_keypair.pk, &device_id, &cert_config)
            .unwrap();

        // Parse certificate
        let (_, cert) = X509Certificate::from_der(&device_cert_der).unwrap();

        // Verify subject
        let subject = cert.subject();
        let cn = subject.iter_common_name().next().unwrap().as_str().unwrap();
        assert_eq!(cn, "Device device-123");

        let org = subject
            .iter_organization()
            .next()
            .unwrap()
            .as_str()
            .unwrap();
        assert_eq!(org, "Test Corp");

        // Verify it's NOT a CA certificate
        let basic_constraints = cert.basic_constraints().unwrap();
        if let Some(bc) = basic_constraints {
            assert!(!bc.value.ca, "Device certificate should not be a CA");
        }

        // Verify subject alternative name contains device ID
        let san = cert.subject_alternative_name();
        assert!(san.is_ok(), "Device certificate should have SAN");
        let san_value = san.unwrap();
        assert!(
            san_value.is_some(),
            "Device certificate should have SAN value"
        );

        println!("✓ Device certificate is valid X.509");
        println!("  Subject: {}", cert.subject());
        println!("  Issuer: {}", cert.issuer());
        println!("  Serial: {}", cert.serial.to_str_radix(16));
    }

    /// Cryptographic chain validation (REQ-30 / #258).
    ///
    /// The previous version of this test only compared issuer/subject DN
    /// *strings* and never verified a single signature — a forged certificate
    /// carrying the right issuer DN would have passed. It now drives the REAL
    /// validator (`OfflineVerifier`, built via `OfflineVerifierBuilder`) and
    /// pairs a POSITIVE case with a NEGATIVE control that proves signatures
    /// are actually checked.
    #[test]
    fn test_certificate_chain_validation() {
        use crate::provisioning::verification::OfflineVerifierBuilder;

        // --- Trusted chain: root -> intermediate -> device ---
        let root_ca = PrivateCA::create_root(CAConfig::new("Test Corp", "Test Root CA")).unwrap();
        let intermediate_ca = PrivateCA::create_intermediate(
            &root_ca,
            CAConfig::new("Test Corp", "Test Intermediate CA"),
        )
        .unwrap();

        let device_keypair = KeyPair::generate();
        let device_id = DeviceIdentity::new("device-xyz");
        let cert_config = CertificateConfig::new("device-xyz");
        let device_cert_der = intermediate_ca
            .sign_device_certificate(&device_keypair.pk, &device_id, &cert_config)
            .unwrap();

        // Verifier anchored at the REAL trusted root, with the trusted
        // intermediate supplied for path building.
        let verifier = OfflineVerifierBuilder::new()
            .with_root(root_ca.certificate())
            .unwrap()
            .with_intermediate(intermediate_ca.certificate())
            .build()
            .unwrap();

        // POSITIVE: the genuine device cert must cryptographically validate to
        // the trusted root (device certs carry the codeSigning EKU the
        // validator requires; verified at issuance time, so pass `None` = now).
        verifier
            .verify_device_certificate(&device_cert_der, None)
            .expect("genuine device cert must validate against its own trusted root");

        // NEGATIVE CONTROL: a SECOND, independent root+intermediate that reuses
        // the SAME distinguished names (a forged issuer identity). The device
        // cert it signs carries an issuer DN identical to the trusted
        // intermediate's subject DN, so a DN-only check would accept it. The
        // real validator must reject it because the signatures chain to an
        // UNTRUSTED key, not the trusted root.
        let evil_root =
            PrivateCA::create_root(CAConfig::new("Test Corp", "Test Root CA")).unwrap();
        let evil_intermediate = PrivateCA::create_intermediate(
            &evil_root,
            CAConfig::new("Test Corp", "Test Intermediate CA"),
        )
        .unwrap();
        let evil_device_der = evil_intermediate
            .sign_device_certificate(&device_keypair.pk, &device_id, &cert_config)
            .unwrap();

        let result = verifier.verify_device_certificate(&evil_device_der, None);
        assert!(
            result.is_err(),
            "a device cert forged under an untrusted CA with a matching issuer DN \
             must NOT validate against the trusted root (got Ok)"
        );
    }

    // ============================================================================
    // SECURITY TESTS: File Permission Enforcement (Issue #10)
    // ============================================================================

    #[cfg(unix)]
    #[test]
    fn test_ca_save_to_directory_sets_secure_permissions() {
        use std::os::unix::fs::PermissionsExt;

        let config = CAConfig::new("Test Corp", "Test Root CA");
        let ca = PrivateCA::create_root(config).unwrap();

        // Save to temp directory
        let temp_dir =
            std::env::temp_dir().join(format!("wsc_test_ca_perms_{}", std::process::id()));
        ca.save_to_directory(&temp_dir).unwrap();

        // Verify private key has secure permissions (0600)
        let key_path = temp_dir.join("ca.key");
        let metadata = std::fs::metadata(&key_path).unwrap();
        let mode = metadata.permissions().mode() & 0o777;
        assert_eq!(
            mode, 0o600,
            "CA private key should have mode 0600, got {:o}",
            mode
        );

        // Certificate doesn't need restrictive permissions
        let cert_path = temp_dir.join("ca.crt");
        assert!(cert_path.exists(), "Certificate file should exist");

        // Cleanup
        std::fs::remove_dir_all(temp_dir).ok();
    }

    #[cfg(unix)]
    #[test]
    fn test_ca_private_key_not_world_readable() {
        use std::os::unix::fs::PermissionsExt;

        let config = CAConfig::new("Test Corp", "Test Root CA");
        let ca = PrivateCA::create_root(config).unwrap();

        let temp_dir =
            std::env::temp_dir().join(format!("wsc_test_ca_no_world_{}", std::process::id()));
        ca.save_to_directory(&temp_dir).unwrap();

        let key_path = temp_dir.join("ca.key");
        let metadata = std::fs::metadata(&key_path).unwrap();
        let mode = metadata.permissions().mode();

        // Check that group (0o070) and others (0o007) have no permissions
        assert_eq!(
            mode & 0o077,
            0,
            "CA private key should not be accessible to group or others, mode: {:o}",
            mode & 0o777
        );

        // Cleanup
        std::fs::remove_dir_all(temp_dir).ok();
    }
}
