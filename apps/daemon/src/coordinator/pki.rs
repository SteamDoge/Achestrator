//! Workspace certificate authority. The CA key never leaves `<home>/coordinator`.
//!
//! - CA: self-signed, 10 years, path length 0, key usage certSign/crlSign.
//! - Server: 1 year, EKU serverAuth only, SAN = fixed workspace service name + configured
//!   addresses (so standard TLS clients can also verify by address).
//! - Device/app: 30 days, EKU clientAuth only (cannot impersonate the coordinator),
//!   CN = principal id. CSR extensions are ignored; only the CSR public key is used.

use std::net::IpAddr;

use anyhow::{Context, Result};
use rcgen::{
    BasicConstraints, CertificateParams, CertificateSigningRequestParams, DistinguishedName,
    DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair, KeyUsagePurpose, PublicKeyData,
    SanType, SerialNumber,
};
use time::{Duration, OffsetDateTime};

pub struct CaMaterial {
    pub cert_pem: String,
    pub key_pem: String,
    pub fingerprint: String,
}

fn random_serial() -> SerialNumber {
    let mut b = [0u8; 16];
    getrandom::fill(&mut b).expect("random");
    b[0] &= 0x7f; // keep it a positive INTEGER
    SerialNumber::from_slice(&b)
}

fn dn(cn: &str) -> DistinguishedName {
    let mut d = DistinguishedName::new();
    d.push(DnType::OrganizationName, "Achestrator private workspace");
    d.push(DnType::CommonName, cn);
    d
}

pub fn create_ca(workspace_id: &str) -> Result<CaMaterial> {
    let key = KeyPair::generate()?;
    let mut p = CertificateParams::new(Vec::<String>::new())?;
    p.distinguished_name = dn(&format!("Achestrator CA {workspace_id}"));
    p.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    p.key_usages = vec![
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::CrlSign,
        KeyUsagePurpose::DigitalSignature,
    ];
    let now = OffsetDateTime::now_utc();
    p.not_before = now - Duration::hours(1);
    p.not_after = now + Duration::days(3650);
    p.serial_number = Some(random_serial());
    let cert = p.self_signed(&key)?;
    Ok(CaMaterial {
        fingerprint: ache_client::pki::cert_fingerprint(cert.der()),
        cert_pem: cert.pem(),
        key_pem: key.serialize_pem(),
    })
}

pub struct Signer {
    issuer: Issuer<'static, KeyPair>,
    pub ca_pem: String,
    pub workspace_id: String,
}

pub struct Issued {
    pub cert_pem: String,
    pub fingerprint: String,
    pub serial_hex: String,
    pub not_after_ms: i64,
}

impl Signer {
    pub fn load(workspace_id: &str, ca_pem: &str, ca_key_pem: &str) -> Result<Self> {
        let key = KeyPair::from_pem(ca_key_pem).context("parse CA key")?;
        let issuer = Issuer::from_ca_cert_pem(ca_pem, key).context("parse CA certificate")?;
        Ok(Self {
            issuer,
            ca_pem: ca_pem.to_string(),
            workspace_id: workspace_id.to_string(),
        })
    }

    /// Issues the coordinator TLS certificate with a fresh key. Returns (cert chain PEM
    /// `[server, CA]`, key PEM).
    pub fn issue_server(&self, addresses: &[String]) -> Result<(String, String)> {
        let key = KeyPair::generate()?;
        let mut sans = vec![
            SanType::DnsName(ache_client::coordinator_server_name(&self.workspace_id).try_into()?),
            SanType::DnsName("localhost".try_into()?),
            SanType::IpAddress(IpAddr::from([127, 0, 0, 1])),
        ];
        for a in addresses {
            let host = host_of(a);
            let san = match host.parse::<IpAddr>() {
                Ok(ip) if !ip.is_unspecified() => SanType::IpAddress(ip),
                Ok(_) => continue,
                Err(_) => match host.to_string().try_into() {
                    Ok(name) => SanType::DnsName(name),
                    Err(_) => continue,
                },
            };
            if !sans.contains(&san) {
                sans.push(san);
            }
        }
        let mut p = CertificateParams::default();
        p.subject_alt_names = sans;
        p.distinguished_name = dn(&ache_client::coordinator_server_name(&self.workspace_id));
        p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        p.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        let now = OffsetDateTime::now_utc();
        p.not_before = now - Duration::hours(1);
        p.not_after = now + Duration::days(365);
        p.serial_number = Some(random_serial());
        p.use_authority_key_identifier_extension = true;
        let cert = p.signed_by(&key, &self.issuer)?;
        Ok((
            format!("{}{}", cert.pem(), self.ca_pem),
            key.serialize_pem(),
        ))
    }

    /// Issues a client certificate for `principal_id` binding the given public key.
    pub fn issue_client(
        &self,
        public_key: &impl PublicKeyData,
        principal_id: &str,
    ) -> Result<Issued> {
        let mut p = CertificateParams::default();
        p.distinguished_name = dn(principal_id);
        p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        p.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        let now = OffsetDateTime::now_utc();
        p.not_before = now - Duration::hours(1);
        let not_after = now + Duration::days(ache_domain::limits::DEVICE_CERT_VALIDITY_DAYS);
        p.not_after = not_after;
        let serial = random_serial();
        let serial_hex = hex::encode(serial.to_bytes());
        p.serial_number = Some(serial);
        p.use_authority_key_identifier_extension = true;
        let cert = p.signed_by(public_key, &self.issuer)?;
        Ok(Issued {
            fingerprint: ache_client::pki::cert_fingerprint(cert.der()),
            cert_pem: cert.pem(),
            serial_hex,
            not_after_ms: (not_after.unix_timestamp_nanos() / 1_000_000) as i64,
        })
    }

    /// Verifies a CSR's self-signature and issues a client certificate for its key.
    pub fn issue_from_csr(&self, csr_pem: &str, principal_id: &str) -> Result<Issued> {
        let csr = CertificateSigningRequestParams::from_pem(csr_pem).context("invalid CSR")?;
        self.issue_client(&csr.public_key, principal_id)
    }
}

/// Parses a CSR (verifying its signature) and returns the SPKI fingerprint.
pub fn csr_key_fingerprint(csr_pem: &str) -> Result<String> {
    let csr = CertificateSigningRequestParams::from_pem(csr_pem).context("invalid CSR")?;
    Ok(ache_client::sha256_hex(
        &csr.public_key.subject_public_key_info(),
    ))
}

/// `host` part of `host:port`, handling bracketed IPv6.
pub fn host_of(addr: &str) -> &str {
    if let Some(rest) = addr.strip_prefix('[') {
        return rest.split(']').next().unwrap_or(rest);
    }
    match addr.rsplit_once(':') {
        Some((h, p)) if p.chars().all(|c| c.is_ascii_digit()) && !h.contains(':') => h,
        _ => addr,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn issues_chain_verifiable_by_client_verifier() {
        let ca = create_ca("wtest").unwrap();
        let signer = Signer::load("wtest", &ca.cert_pem, &ca.key_pem).unwrap();
        let (chain, _key) = signer.issue_server(&["192.168.1.5:7443".into()]).unwrap();
        let certs = ache_client::pki::cert_chain(&chain).unwrap();
        assert_eq!(certs.len(), 2);
        assert_eq!(
            ache_client::pki::cert_fingerprint(&certs[1]),
            ca.fingerprint
        );

        let k = ache_client::pki::generate_key_and_csr("dev").unwrap();
        let issued = signer.issue_from_csr(&k.csr_pem, "d-1").unwrap();
        let der = ache_client::pki::first_cert_der(&issued.cert_pem).unwrap();
        assert_eq!(
            ache_client::pki::cert_key_fingerprint(&der).unwrap(),
            k.key_fingerprint
        );
        assert_eq!(csr_key_fingerprint(&k.csr_pem).unwrap(), k.key_fingerprint);
        assert!(csr_key_fingerprint("garbage").is_err());
    }

    #[test]
    fn host_parsing() {
        assert_eq!(host_of("1.2.3.4:7443"), "1.2.3.4");
        assert_eq!(host_of("[::1]:7443"), "::1");
        assert_eq!(host_of("example.com"), "example.com");
    }
}
