use std::collections::HashSet;
use std::fmt;
use std::fs;
use std::io::BufReader;
use std::path::Path;
use std::sync::Arc;

use data_encoding::BASE32_NOPAD;
use rcgen::{CertificateParams, DistinguishedName, DnType, KeyPair, PKCS_ED25519};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{verify_tls12_signature, verify_tls13_signature, WebPkiSupportedAlgorithms};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{ClientConfig, DigitallySignedStruct, DistinguishedName as RustlsDN, Error as TlsError, ServerConfig, SignatureScheme};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum IdentityError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("certificate generation error: {0}")]
    CertGen(String),
    #[error("TLS config error: {0}")]
    Tls(#[from] rustls::Error),
    #[error("invalid PEM certificate or key: {0}")]
    InvalidPem(String),
    #[error("invalid device ID: {0}")]
    InvalidDeviceId(String),
}

/// 32-byte device identifier derived from the BLAKE3 hash of the device's DER certificate.
/// Formatted as Syncthing-like uppercase Base32 groups (XXXXXXX-XXXXXXX-...) for readability.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct DeviceId(pub [u8; 32]);

impl DeviceId {
    pub fn from_cert_der(der: &[u8]) -> Self {
        let hash = blake3::hash(der);
        Self(*hash.as_bytes())
    }

    pub fn parse(s: &str) -> Result<Self, IdentityError> {
        let clean: String = s
            .chars()
            .filter(|c| !matches!(c, '-' | ' ' | '\t' | '\n' | '\r'))
            .map(|c| c.to_ascii_uppercase())
            .collect();
        let bytes = BASE32_NOPAD
            .decode(clean.as_bytes())
            .map_err(|e| IdentityError::InvalidDeviceId(format!("{s}: {e}")))?;
        if bytes.len() != 32 {
            return Err(IdentityError::InvalidDeviceId(format!(
                "{s}: expected 32 decoded bytes, got {}",
                bytes.len()
            )));
        }
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&bytes);
        Ok(Self(arr))
    }

    /// Compact 64-bit numeric ID used in vector clocks.
    pub fn short_u64(&self) -> u64 {
        u64::from_be_bytes(self.0[0..8].try_into().unwrap())
    }

    /// 7-character uppercase Base32 short ID (matching Syncthing's conflict suffix style).
    pub fn short_str(&self) -> String {
        let full = BASE32_NOPAD.encode(&self.0);
        full[..7].to_string()
    }

    pub fn to_formatted_string(&self) -> String {
        let full = BASE32_NOPAD.encode(&self.0);
        full.as_bytes()
            .chunks(7)
            .map(|c| std::str::from_utf8(c).unwrap())
            .collect::<Vec<_>>()
            .join("-")
    }
}

impl fmt::Display for DeviceId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_formatted_string())
    }
}

impl fmt::Debug for DeviceId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "DeviceId({})", self.short_str())
    }
}

pub struct Identity {
    pub device_id: DeviceId,
    pub cert_der: CertificateDer<'static>,
    pub key_der: Vec<u8>,
}

impl Identity {
    /// Load existing cert.pem / key.pem from `dir`, or generate a fresh Ed25519 keypair.
    pub fn load_or_generate(dir: &Path) -> Result<Self, IdentityError> {
        fs::create_dir_all(dir)?;
        let cert_path = dir.join("cert.pem");
        let key_path = dir.join("key.pem");

        if cert_path.exists() && key_path.exists() {
            return Self::load(&cert_path, &key_path);
        }

        let key_pair = KeyPair::generate_for(&PKCS_ED25519)
            .map_err(|e| IdentityError::CertGen(e.to_string()))?;
        let mut params = CertificateParams::new(vec!["syncthing-rs".to_string()])
            .map_err(|e| IdentityError::CertGen(e.to_string()))?;
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, "syncthing-rs");
        params.distinguished_name = dn;
        // Valid for 30 years so self-signed pinned cert never unexpectedly expires.
        params.not_before = rcgen::date_time_ymd(2024, 1, 1);
        params.not_after = rcgen::date_time_ymd(2055, 1, 1);

        let cert = params
            .self_signed(&key_pair)
            .map_err(|e| IdentityError::CertGen(e.to_string()))?;

        let cert_pem = cert.pem();
        let key_pem = key_pair.serialize_pem();

        fs::write(&cert_path, &cert_pem)?;
        write_private_file(&key_path, key_pem.as_bytes())?;

        Self::load(&cert_path, &key_path)
    }

    pub fn load(cert_path: &Path, key_path: &Path) -> Result<Self, IdentityError> {
        let cert_bytes = fs::read(cert_path)?;
        let key_bytes = fs::read(key_path)?;

        let mut cert_reader = BufReader::new(cert_bytes.as_slice());
        let cert_der = rustls_pemfile::certs(&mut cert_reader)
            .next()
            .ok_or_else(|| IdentityError::InvalidPem("no certificate in cert.pem".into()))?
            .map_err(|e| IdentityError::InvalidPem(e.to_string()))?;

        let mut key_reader = BufReader::new(key_bytes.as_slice());
        let key = rustls_pemfile::private_key(&mut key_reader)
            .map_err(|e| IdentityError::InvalidPem(e.to_string()))?
            .ok_or_else(|| IdentityError::InvalidPem("no private key in key.pem".into()))?;

        let device_id = DeviceId::from_cert_der(cert_der.as_ref());
        Ok(Self {
            device_id,
            cert_der,
            key_der: key.secret_der().to_vec(),
        })
    }

    fn private_key(&self) -> PrivateKeyDer<'static> {
        PrivateKeyDer::Pkcs8(self.key_der.clone().into())
    }

    #[allow(deprecated)]
    pub fn make_server_config(&self, allowed_peers: HashSet<DeviceId>) -> Result<Arc<ServerConfig>, IdentityError> {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let verifier = Arc::new(PinnedPeerVerifier {
            allowed: allowed_peers,
            algs: provider.signature_verification_algorithms,
        });
        let cfg = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .with_client_cert_verifier(verifier)
            .with_single_cert(vec![self.cert_der.clone()], self.private_key())?;
        Ok(Arc::new(cfg))
    }

    #[allow(deprecated)]
    pub fn make_client_config(&self, expected_peer: DeviceId) -> Result<Arc<ClientConfig>, IdentityError> {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut allowed = HashSet::new();
        allowed.insert(expected_peer);
        let verifier = Arc::new(PinnedPeerVerifier {
            allowed,
            algs: provider.signature_verification_algorithms,
        });
        let cfg = ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_client_auth_cert(vec![self.cert_der.clone()], self.private_key())?;
        Ok(Arc::new(cfg))
    }
}

#[cfg(unix)]
fn write_private_file(path: &Path, data: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .mode(0o600)
        .open(path)?;
    f.write_all(data)?;
    Ok(())
}

#[cfg(not(unix))]
fn write_private_file(path: &Path, data: &[u8]) -> std::io::Result<()> {
    fs::write(path, data)
}

#[derive(Debug)]
struct PinnedPeerVerifier {
    allowed: HashSet<DeviceId>,
    algs: WebPkiSupportedAlgorithms,
}

impl ServerCertVerifier for PinnedPeerVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        let peer_id = DeviceId::from_cert_der(end_entity.as_ref());
        if self.allowed.contains(&peer_id) {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(TlsError::General(format!(
                "unexpected peer certificate device_id={}",
                peer_id
            )))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_tls12_signature(message, cert, dss, &self.algs)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_tls13_signature(message, cert, dss, &self.algs)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algs.supported_schemes()
    }
}

impl ClientCertVerifier for PinnedPeerVerifier {
    fn root_hint_subjects(&self) -> &[RustlsDN] {
        &[]
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, TlsError> {
        let peer_id = DeviceId::from_cert_der(end_entity.as_ref());
        if self.allowed.contains(&peer_id) {
            Ok(ClientCertVerified::assertion())
        } else {
            Err(TlsError::General(format!(
                "unauthorized client certificate device_id={}",
                peer_id
            )))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_tls12_signature(message, cert, dss, &self.algs)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_tls13_signature(message, cert, dss, &self.algs)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algs.supported_schemes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn generate_reload_and_parse_device_id() {
        let dir = tempdir().unwrap();
        let id1 = Identity::load_or_generate(dir.path()).unwrap();
        let id2 = Identity::load_or_generate(dir.path()).unwrap();
        assert_eq!(id1.device_id, id2.device_id);
        let formatted = id1.device_id.to_formatted_string();
        let parsed = DeviceId::parse(&formatted).unwrap();
        assert_eq!(parsed, id1.device_id);
        assert_eq!(id1.device_id.short_str().len(), 7);
    }
}
