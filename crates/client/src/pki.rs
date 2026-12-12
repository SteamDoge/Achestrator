//! Key, CSR and certificate helpers shared by joining devices and the coordinator.

use anyhow::{anyhow, Context, Result};
use rcgen::{CertificateParams, DistinguishedName, DnType, KeyPair, PublicKeyData};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};

/// A freshly generated ECDSA P-256 key and a CSR signed by it.
pub struct KeyAndCsr {
    pub key_pem: String,
    pub csr_pem: String,
    /// SHA-256 of the public key (SPKI DER), shown to both sides for out-of-band comparison.
    pub key_fingerprint: String,
}

pub fn generate_key_and_csr(common_name: &str) -> Result<KeyAndCsr> {
    let key = KeyPair::generate().context("generate device key")?;
    csr_for_key(&key, common_name)
}

pub fn csr_for_key(key: &KeyPair, common_name: &str) -> Result<KeyAndCsr> {
    let mut params = CertificateParams::new(Vec::<String>::new())?;
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, common_name);
    params.distinguished_name = dn;
    let csr = params.serialize_request(key).context("serialize CSR")?;
    Ok(KeyAndCsr {
        key_pem: key.serialize_pem(),
        csr_pem: csr.pem()?,
        key_fingerprint: crate::sha256_hex(&key.subject_public_key_info()),
    })
}

/// SHA-256 of a certificate's DER encoding, lowercase hex.
pub fn cert_fingerprint(der: &[u8]) -> String {
    crate::sha256_hex(der)
}

pub fn first_cert_der(pem: &str) -> Result<CertificateDer<'static>> {
    CertificateDer::pem_slice_iter(pem.as_bytes())
        .next()
        .ok_or_else(|| anyhow!("no certificate in PEM"))?
        .map_err(|e| anyhow!("bad certificate PEM: {e:?}"))
}

pub fn cert_chain(pem: &str) -> Result<Vec<CertificateDer<'static>>> {
    CertificateDer::pem_slice_iter(pem.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| anyhow!("bad certificate PEM: {e:?}"))
}

pub fn private_key(pem: &str) -> Result<PrivateKeyDer<'static>> {
    PrivateKeyDer::from_pem_slice(pem.as_bytes()).map_err(|e| anyhow!("bad private key PEM: {e:?}"))
}

/// `notAfter` of a certificate as unix seconds.
pub fn cert_not_after(der: &[u8]) -> Result<i64> {
    let (_, cert) =
        x509_parser::parse_x509_certificate(der).map_err(|e| anyhow!("parse certificate: {e}"))?;
    Ok(cert.validity().not_after.timestamp())
}

/// SHA-256 of the SPKI of a certificate (matches `KeyAndCsr::key_fingerprint`).
pub fn cert_key_fingerprint(der: &[u8]) -> Result<String> {
    let (_, cert) =
        x509_parser::parse_x509_certificate(der).map_err(|e| anyhow!("parse certificate: {e}"))?;
    Ok(crate::sha256_hex(cert.public_key().raw))
}

/// Short human comparison code: first 16 hex chars in groups of four.
pub fn short_code(fingerprint: &str) -> String {
    fingerprint
        .chars()
        .take(16)
        .collect::<Vec<_>>()
        .chunks(4)
        .map(|c| c.iter().collect::<String>())
        .collect::<Vec<_>>()
        .join("-")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn csr_round_trip_keeps_key_fingerprint() {
        let k = generate_key_and_csr("test-device").unwrap();
        let parsed = rcgen::CertificateSigningRequestParams::from_pem(&k.csr_pem).unwrap();
        assert_eq!(
            crate::sha256_hex(&parsed.public_key.subject_public_key_info()),
            k.key_fingerprint
        );
        assert!(private_key(&k.key_pem).is_ok());
        assert_eq!(short_code("0123456789abcdef0000").len(), 19);
    }
}
