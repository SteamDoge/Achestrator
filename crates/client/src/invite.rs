//! Invite code encoding: `ache1:` + base64url(JSON [`InvitePayload`]).

use ache_domain::api::InvitePayload;
use anyhow::{anyhow, bail, Result};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;

pub const PREFIX: &str = "ache1:";

pub fn encode(payload: &InvitePayload) -> String {
    let json = serde_json::to_vec(payload).expect("serialize invite");
    format!("{PREFIX}{}", URL_SAFE_NO_PAD.encode(json))
}

pub fn decode(code: &str) -> Result<InvitePayload> {
    let code = code.trim();
    let body = code
        .strip_prefix(PREFIX)
        .ok_or_else(|| anyhow!("not an Achestrator invite (expected `{PREFIX}` prefix)"))?;
    let json = URL_SAFE_NO_PAD
        .decode(body)
        .map_err(|_| anyhow!("invite code is corrupted (base64)"))?;
    let p: InvitePayload =
        serde_json::from_slice(&json).map_err(|_| anyhow!("invite code is corrupted (json)"))?;
    if p.v != 1 {
        bail!("unsupported invite version {}", p.v);
    }
    if !ache_domain::is_valid_id(&p.w)
        || !ache_domain::is_valid_digest(&p.f)
        || p.s.len() != 32
        || p.a.is_empty()
    {
        bail!("invite code is incomplete");
    }
    Ok(p)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_rejects_garbage() {
        let p = InvitePayload {
            v: 1,
            w: "w0123".into(),
            a: vec!["192.168.1.2:7443".into()],
            f: "a".repeat(64),
            s: "b".repeat(32),
            e: 1,
        };
        let code = encode(&p);
        assert_eq!(decode(&code).unwrap(), p);
        assert!(decode("hello").is_err());
        assert!(decode("ache1:!!!").is_err());
    }
}
