//! The device's membership in a workspace, stored under `<home>/device`.

use std::path::Path;

use ache_domain::Roles;
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

use crate::paths::{write_atomic, Layout};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IdentityMeta {
    pub workspace_id: String,
    pub workspace_name: String,
    pub device_id: String,
    pub device_name: String,
    /// Coordinator addresses (`host:port`), tried in order.
    pub addresses: Vec<String>,
    pub ca_fingerprint: String,
    pub roles: Roles,
    /// `notAfter` of `cert.pem`, unix seconds.
    pub cert_not_after: i64,
}

#[derive(Debug, Clone)]
pub struct DeviceIdentity {
    pub meta: IdentityMeta,
    pub ca_pem: String,
    pub cert_pem: String,
    pub key_pem: String,
}

impl DeviceIdentity {
    pub fn exists(layout: &Layout) -> bool {
        layout.device_dir().join("identity.json").is_file()
    }

    pub fn load(layout: &Layout) -> Result<Self> {
        let dir = layout.device_dir();
        let read = |name: &str| {
            std::fs::read_to_string(dir.join(name))
                .with_context(|| format!("read {}", dir.join(name).display()))
        };
        let meta: IdentityMeta =
            serde_json::from_str(&read("identity.json")?).context("parse identity.json")?;
        Ok(Self {
            meta,
            ca_pem: read("ca.pem")?,
            cert_pem: read("cert.pem")?,
            key_pem: read("key.pem")?,
        })
    }

    /// Persist all files. The key is written first and `identity.json` last, so a crash leaves
    /// either the previous identity or an incomplete directory without `identity.json`, which
    /// [`DeviceIdentity::exists`] treats as absent.
    pub fn save(&self, layout: &Layout) -> Result<()> {
        let dir = layout.device_dir();
        crate::paths::create_private_dir(&dir)?;
        write_atomic(&dir.join("key.pem"), self.key_pem.as_bytes(), true)?;
        write_atomic(&dir.join("cert.pem"), self.cert_pem.as_bytes(), false)?;
        write_atomic(&dir.join("ca.pem"), self.ca_pem.as_bytes(), false)?;
        write_atomic(
            &dir.join("identity.json"),
            serde_json::to_vec_pretty(&self.meta)?.as_slice(),
            false,
        )?;
        Ok(())
    }

    /// Replace certificate and key after a renewal.
    pub fn save_renewed(
        &mut self,
        layout: &Layout,
        cert_pem: String,
        key_pem: String,
    ) -> Result<()> {
        let der = crate::pki::first_cert_der(&cert_pem)?;
        self.meta.cert_not_after = crate::pki::cert_not_after(&der)?;
        self.cert_pem = cert_pem;
        self.key_pem = key_pem;
        self.save(layout)
    }

    pub fn client_config(&self) -> Result<rustls::ClientConfig> {
        crate::tls::workspace_client_config(
            &self.meta.workspace_id,
            &self.ca_pem,
            &self.cert_pem,
            &self.key_pem,
        )
    }

    pub fn remove(layout: &Layout) -> Result<()> {
        let dir = layout.device_dir();
        if Path::new(&dir).exists() {
            // identity.json first so a partial removal is "not enrolled".
            let _ = std::fs::remove_file(dir.join("identity.json"));
            for f in ["key.pem", "cert.pem", "ca.pem"] {
                let _ = std::fs::remove_file(dir.join(f));
            }
        }
        Ok(())
    }
}
