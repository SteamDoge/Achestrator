//! rustls client configurations.
//!
//! Two verifiers, both TLS 1.3 only and both bound to the fixed workspace service name:
//! - [`WorkspaceVerifier`]: the normal path. Trusts exactly the workspace CA stored on disk.
//! - [`PinnedCaVerifier`]: the enrollment path. The joining device has only the CA fingerprint
//!   from the invite; the server presents `[leaf, CA]` and the CA must hash to that fingerprint.
//!
//! Neither has a "skip verification" mode.

use std::sync::Arc;

use anyhow::{anyhow, Result};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::WebPkiServerVerifier;
use rustls::crypto::{verify_tls12_signature, verify_tls13_signature, CryptoProvider};
use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme};
use rustls_pki_types::{CertificateDer, ServerName, UnixTime};

/// The ring provider. rustls 0.23.48 deprecates it because it lacks post-quantum key
/// exchange; aws-lc-rs would need cmake/nasm on Windows GNU builds. Revisit with ADR 0004.
#[allow(deprecated)]
pub fn provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

fn base_builder() -> Result<rustls::ConfigBuilder<ClientConfig, rustls::WantsVerifier>> {
    ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| anyhow!("tls config: {e}"))
}

/// Config used by enrolled devices: trusts only `ca_pem`, authenticates with the device cert.
pub fn workspace_client_config(
    workspace_id: &str,
    ca_pem: &str,
    cert_pem: &str,
    key_pem: &str,
) -> Result<ClientConfig> {
    let verifier = WorkspaceVerifier::new(workspace_id, ca_pem)?;
    let chain = crate::pki::cert_chain(cert_pem)?;
    let key = crate::pki::private_key(key_pem)?;
    base_builder()?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(verifier))
        .with_client_auth_cert(chain, key)
        .map_err(|e| anyhow!("client certificate: {e}"))
}

/// Config used before enrollment completes: no client certificate, CA pinned by fingerprint.
pub fn enrollment_client_config(workspace_id: &str, ca_fingerprint: &str) -> Result<ClientConfig> {
    let verifier = PinnedCaVerifier {
        fingerprint: ca_fingerprint.to_ascii_lowercase(),
        name: server_name(workspace_id)?,
        provider: provider(),
    };
    Ok(base_builder()?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(verifier))
        .with_no_client_auth())
}

fn server_name(workspace_id: &str) -> Result<ServerName<'static>> {
    ServerName::try_from(crate::coordinator_server_name(workspace_id))
        .map_err(|e| anyhow!("invalid workspace id for server name: {e}"))
}

/// Verifies the coordinator chain against the workspace CA and the fixed service name,
/// ignoring whatever host/IP the URL used.
#[derive(Debug)]
pub struct WorkspaceVerifier {
    inner: Arc<WebPkiServerVerifier>,
    name: ServerName<'static>,
}

impl WorkspaceVerifier {
    pub fn new(workspace_id: &str, ca_pem: &str) -> Result<Self> {
        let mut roots = RootCertStore::empty();
        for cert in crate::pki::cert_chain(ca_pem)? {
            roots
                .add(cert)
                .map_err(|e| anyhow!("workspace CA rejected: {e}"))?;
        }
        let inner = WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider())
            .build()
            .map_err(|e| anyhow!("verifier: {e}"))?;
        Ok(Self {
            inner,
            name: server_name(workspace_id)?,
        })
    }
}

impl ServerCertVerifier for WorkspaceVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        self.inner
            .verify_server_cert(end_entity, intermediates, &self.name, ocsp_response, now)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

#[derive(Debug)]
struct PinnedCaVerifier {
    fingerprint: String,
    name: ServerName<'static>,
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for PinnedCaVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let ca = intermediates
            .iter()
            .find(|c| crate::pki::cert_fingerprint(c) == self.fingerprint)
            .ok_or_else(|| {
                rustls::Error::General(
                    "coordinator did not present the workspace CA from the invite".into(),
                )
            })?;
        let mut roots = RootCertStore::empty();
        roots
            .add(ca.clone().into_owned())
            .map_err(|e| rustls::Error::General(format!("workspace CA rejected: {e}")))?;
        let inner =
            WebPkiServerVerifier::builder_with_provider(Arc::new(roots), self.provider.clone())
                .build()
                .map_err(|e| rustls::Error::General(format!("verifier: {e}")))?;
        inner.verify_server_cert(end_entity, intermediates, &self.name, ocsp_response, now)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}
