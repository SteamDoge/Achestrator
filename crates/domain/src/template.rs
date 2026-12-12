//! Registry of built-in, signed-with-the-release templates. Workers only execute templates
//! listed here; the coordinator only accepts jobs naming them.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TemplateSpec {
    pub id: &'static str,
    /// Human description (English; UI localises by id).
    pub summary: &'static str,
    /// Maximum bytes of a single input artifact.
    pub max_input_bytes: u64,
    /// Exact or maximum output size in bytes.
    pub max_output_bytes: u64,
    /// Whether re-running on the same input is side-effect free.
    pub idempotent: bool,
}

pub const FILE_SHA256_V1: &str = "file.sha256.v1";

pub const TEMPLATES: &[TemplateSpec] = &[TemplateSpec {
    id: FILE_SHA256_V1,
    summary: "SHA-256 of each input file; output is 64 lowercase hex chars plus LF",
    max_input_bytes: crate::limits::MAX_ARTIFACT_BYTES,
    max_output_bytes: 65,
    idempotent: true,
}];

pub fn lookup(id: &str) -> Option<&'static TemplateSpec> {
    TEMPLATES.iter().find(|t| t.id == id)
}

pub fn ids() -> Vec<String> {
    TEMPLATES.iter().map(|t| t.id.to_string()).collect()
}
