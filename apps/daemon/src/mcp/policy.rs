//! Owner-controlled local policy and the pre-upload decision (ADR 0006).
//!
//! Everything here is local: reading the policy file, resolving and hashing the explicitly
//! listed inputs, and matching presets. Nothing in this module talks to the coordinator, so a
//! plan, a "needs confirmation" or a "denied" decision can never upload or create a job.

use std::collections::BTreeMap;
use std::path::{Component, Path, PathBuf};

use ache_domain::limits::{
    MAX_INPUTS_PER_JOB, MAX_JOB_INPUT_BYTES, MAX_QUEUE_TTL_S, MAX_RUN_TIMEOUT_S,
};
use serde::{Deserialize, Serialize};

pub const POLICY_VERSION: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RemoteMode {
    /// Presets may allow remote execution.
    Allowed,
    /// Local only: never contact the coordinator, every plan returns `local_only`.
    Disabled,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyFile {
    version: u32,
    remote: RemoteMode,
    workspace_id: String,
    input_roots: BTreeMap<String, PathBuf>,
    output_root: PathBuf,
    #[serde(default)]
    targets: BTreeMap<String, TargetSpec>,
    #[serde(default)]
    presets: Vec<PresetSpec>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TargetSpec {
    /// Fixed principal id of a compute node in the workspace (no discovery; ADR 0006 §3).
    pub node_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PresetSpec {
    pub id: String,
    pub template: String,
    pub target: String,
    pub input_roots: Vec<String>,
    pub max_files: u32,
    pub max_total_bytes: u64,
    #[serde(default = "default_queue_ttl_s")]
    pub queue_ttl_s: u64,
    #[serde(default = "default_run_timeout_s")]
    pub run_timeout_s: u64,
}

fn default_queue_ttl_s() -> u64 {
    3600
}
fn default_run_timeout_s() -> u64 {
    120
}

#[derive(Debug, Clone)]
pub struct InputRoot {
    /// As written in the policy, lexically normalised.
    pub configured: PathBuf,
    /// Canonical (links resolved) form used for containment checks.
    pub canonical: PathBuf,
}

/// A validated policy.
#[derive(Debug, Clone)]
pub struct Policy {
    pub remote: RemoteMode,
    pub workspace_id: String,
    pub input_roots: BTreeMap<String, InputRoot>,
    pub output_root: PathBuf,
    pub targets: BTreeMap<String, TargetSpec>,
    pub presets: Vec<PresetSpec>,
    /// SHA-256 of the policy file bytes, recorded in plans.
    pub digest: String,
}

impl Policy {
    /// Reads and validates the policy file. Creates `output_root` if it does not exist.
    pub fn load(path: &Path) -> Result<Self, String> {
        let bytes = std::fs::read(path)
            .map_err(|e| format!("cannot read policy {}: {e}", path.display()))?;
        let digest = ache_client::sha256_hex(&bytes);
        let f: PolicyFile = serde_json::from_slice(&bytes)
            .map_err(|e| format!("invalid policy {}: {e}", path.display()))?;
        if f.version != POLICY_VERSION {
            return Err(format!(
                "policy version {} is not supported (expected {POLICY_VERSION})",
                f.version
            ));
        }
        if !ache_domain::is_valid_id(&f.workspace_id) {
            return Err("policy workspace_id is not a valid id".into());
        }
        let mut input_roots = BTreeMap::new();
        for (alias, p) in &f.input_roots {
            check_alias("input root", alias)?;
            if !p.is_absolute() {
                return Err(format!("input root `{alias}` must be an absolute path"));
            }
            let canonical = std::fs::canonicalize(p)
                .map_err(|e| format!("input root `{alias}` ({}): {e}", p.display()))?;
            if !canonical.is_dir() {
                return Err(format!("input root `{alias}` is not a directory"));
            }
            input_roots.insert(
                alias.clone(),
                InputRoot {
                    configured: normalize(p),
                    canonical,
                },
            );
        }
        if !f.output_root.is_absolute() {
            return Err("output_root must be an absolute path".into());
        }
        std::fs::create_dir_all(&f.output_root)
            .map_err(|e| format!("output_root {}: {e}", f.output_root.display()))?;
        let output_root = std::fs::canonicalize(&f.output_root)
            .map_err(|e| format!("output_root {}: {e}", f.output_root.display()))?;
        for (alias, t) in &f.targets {
            check_alias("target", alias)?;
            if !ache_domain::is_valid_id(&t.node_id) {
                return Err(format!("target `{alias}` has an invalid node_id"));
            }
        }
        let mut ids = std::collections::HashSet::new();
        for p in &f.presets {
            check_alias("preset", &p.id)?;
            if !ids.insert(p.id.as_str()) {
                return Err(format!("duplicate preset id `{}`", p.id));
            }
            if ache_domain::template::lookup(&p.template).is_none() {
                return Err(format!(
                    "preset `{}`: unknown template `{}`",
                    p.id, p.template
                ));
            }
            if !f.targets.contains_key(&p.target) {
                return Err(format!("preset `{}`: unknown target `{}`", p.id, p.target));
            }
            if p.input_roots.is_empty() {
                return Err(format!("preset `{}`: input_roots is empty", p.id));
            }
            for r in &p.input_roots {
                if !input_roots.contains_key(r) {
                    return Err(format!("preset `{}`: unknown input root `{r}`", p.id));
                }
            }
            if p.max_files == 0 || p.max_files as usize > MAX_INPUTS_PER_JOB {
                return Err(format!(
                    "preset `{}`: max_files must be 1..={MAX_INPUTS_PER_JOB}",
                    p.id
                ));
            }
            if p.max_total_bytes == 0 || p.max_total_bytes > MAX_JOB_INPUT_BYTES {
                return Err(format!(
                    "preset `{}`: max_total_bytes must be 1..={MAX_JOB_INPUT_BYTES}",
                    p.id
                ));
            }
            if p.queue_ttl_s == 0 || p.queue_ttl_s > MAX_QUEUE_TTL_S {
                return Err(format!("preset `{}`: queue_ttl_s out of range", p.id));
            }
            if p.run_timeout_s == 0 || p.run_timeout_s > MAX_RUN_TIMEOUT_S {
                return Err(format!("preset `{}`: run_timeout_s out of range", p.id));
            }
        }
        Ok(Self {
            remote: f.remote,
            workspace_id: f.workspace_id,
            input_roots,
            output_root,
            targets: f.targets,
            presets: f.presets,
            digest,
        })
    }
}

fn check_alias(what: &str, s: &str) -> Result<(), String> {
    if ache_domain::is_valid_id(s) {
        Ok(())
    } else {
        Err(format!(
            "{what} name `{s}` must match [A-Za-z0-9_-]{{1,64}}"
        ))
    }
}

/// Lexical normalisation: drops `.`, resolves `..` against earlier components. No I/O.
pub fn normalize(p: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for c in p.components() {
        match c {
            Component::CurDir => {}
            Component::ParentDir => {
                // Never climb above the root/prefix.
                if !matches!(
                    out.components().next_back(),
                    None | Some(Component::RootDir) | Some(Component::Prefix(_))
                ) {
                    out.pop();
                }
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// Strips the Windows verbatim prefix for display (`\\?\C:\x` → `C:\x`).
pub fn display_path(p: &Path) -> String {
    let s = p.display().to_string();
    match s.strip_prefix(r"\\?\") {
        Some(rest) if !rest.starts_with("UNC\\") => rest.to_string(),
        _ => s,
    }
}

// ---- plan request and evaluation ----------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlanRequest {
    pub template: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    pub inputs: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Decision {
    Allowed,
    NeedsConfirmation,
    Denied,
    LocalOnly,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Reason {
    pub code: String,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub input: Option<String>,
}

fn reason(code: &str, message: impl Into<String>, input: Option<&str>) -> Reason {
    Reason {
        code: code.into(),
        message: message.into(),
        input: input.map(str::to_string),
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TargetRef {
    pub alias: String,
    pub node_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlannedInput {
    /// The string the caller passed.
    pub request: String,
    /// Canonical path that was hashed and will be uploaded.
    pub path: String,
    /// File name sent as `input_names` (the coordinator and node see it).
    pub name: String,
    pub bytes: u64,
    pub digest: String,
    /// Input roots containing the file.
    pub roots: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct Evaluation {
    pub decision: Decision,
    pub reasons: Vec<Reason>,
    pub preset: Option<PresetSpec>,
    pub target: Option<TargetRef>,
    pub inputs: Vec<PlannedInput>,
    pub total_bytes: u64,
    /// Requests skipped because their content duplicates an earlier input.
    pub duplicates: Vec<String>,
}

impl Evaluation {
    fn verdict(decision: Decision, reasons: Vec<Reason>) -> Self {
        Self {
            decision,
            reasons,
            preset: None,
            target: None,
            inputs: Vec::new(),
            total_bytes: 0,
            duplicates: Vec::new(),
        }
    }
}

/// Validates the shape of a plan request; failures are caller errors, not decisions.
pub fn check_request(req: &PlanRequest) -> Result<(), String> {
    if ache_domain::template::lookup(&req.template).is_none() {
        return Err(format!(
            "unknown template `{}`; available: {}",
            req.template,
            ache_domain::template::ids().join(", ")
        ));
    }
    if req.inputs.is_empty() || req.inputs.len() > MAX_INPUTS_PER_JOB {
        return Err(format!("inputs must list 1..={MAX_INPUTS_PER_JOB} files"));
    }
    if let Some(t) = &req.target {
        if !ache_domain::is_valid_id(t) {
            return Err("target must be an alias from compute_list".into());
        }
    }
    Ok(())
}

/// The pre-upload decision. Reads and hashes local files only.
pub fn evaluate(policy: &Policy, req: &PlanRequest) -> Result<Evaluation, String> {
    check_request(req)?;
    if policy.remote == RemoteMode::Disabled {
        return Ok(Evaluation::verdict(
            Decision::LocalOnly,
            vec![reason(
                "remote_disabled",
                "the local policy disables remote compute; run this step locally",
                None,
            )],
        ));
    }
    let spec = ache_domain::template::lookup(&req.template).expect("checked");

    // 1. Resolve every path before reading any content.
    let mut resolved = Vec::new();
    let mut denied = Vec::new();
    for s in &req.inputs {
        match resolve_input(policy, s) {
            Ok(r) => resolved.push((s.clone(), r)),
            Err(r) => denied.push(r),
        }
    }
    if !denied.is_empty() {
        return Ok(Evaluation::verdict(Decision::Denied, denied));
    }

    // 2. Hash the snapshot that a later submit must reproduce byte for byte.
    let mut inputs: Vec<PlannedInput> = Vec::new();
    let mut duplicates = Vec::new();
    let mut total = 0u64;
    let mut reasons = Vec::new();
    for (s, (path, roots)) in resolved {
        let (digest, bytes) = match hash_file(&path) {
            Ok(v) => v,
            Err(e) => {
                denied.push(reason(
                    "unreadable",
                    format!("cannot read file: {e}"),
                    Some(&s),
                ));
                continue;
            }
        };
        if inputs.iter().any(|i| i.digest == digest) {
            duplicates.push(s);
            continue;
        }
        if bytes > spec.max_input_bytes {
            denied.push(reason(
                "hard_limit",
                format!(
                    "file is {bytes} bytes; template {} accepts at most {} bytes per file",
                    spec.id, spec.max_input_bytes
                ),
                Some(&s),
            ));
        }
        total += bytes;
        inputs.push(PlannedInput {
            request: s,
            name: input_name(&path),
            path: display_path(&path),
            bytes,
            digest,
            roots,
        });
    }
    if total > MAX_JOB_INPUT_BYTES {
        denied.push(reason(
            "hard_limit",
            format!(
                "inputs total {total} bytes; a job accepts at most {MAX_JOB_INPUT_BYTES} bytes"
            ),
            None,
        ));
    }
    if !denied.is_empty() {
        return Ok(Evaluation::verdict(Decision::Denied, denied));
    }

    // 3. Match presets.
    let mut target = None;
    if let Some(alias) = &req.target {
        match policy.targets.get(alias) {
            Some(t) => {
                target = Some(TargetRef {
                    alias: alias.clone(),
                    node_id: t.node_id.clone(),
                })
            }
            None => reasons.push(reason(
                "unknown_target",
                format!("target `{alias}` is not configured in the local policy"),
                None,
            )),
        }
    }
    let candidates: Vec<&PresetSpec> = policy
        .presets
        .iter()
        .filter(|p| p.template == req.template)
        .filter(|p| req.target.as_deref().is_none_or(|t| t == p.target))
        .collect();
    if candidates.is_empty() && reasons.is_empty() {
        reasons.push(reason(
            "no_preset",
            match &req.target {
                Some(t) => format!("no preset allows template {} on target `{t}`", req.template),
                None => format!("no preset allows template {}", req.template),
            },
            None,
        ));
    }
    let mut matched = None;
    for p in &candidates {
        let misses = preset_misses(p, &inputs, total);
        if misses.is_empty() {
            matched = Some((*p).clone());
            break;
        }
        reasons.extend(misses);
    }
    let decision = if let Some(p) = &matched {
        let t = &policy.targets[&p.target];
        target = Some(TargetRef {
            alias: p.target.clone(),
            node_id: t.node_id.clone(),
        });
        reasons = vec![reason(
            "preset_matched",
            format!(
                "preset `{}` allows {} on target `{}` for up to {} file(s) / {} bytes from root(s) {}",
                p.id,
                p.template,
                p.target,
                p.max_files,
                p.max_total_bytes,
                p.input_roots.join(", ")
            ),
            None,
        )];
        Decision::Allowed
    } else {
        if target.is_none() {
            let mut ts: Vec<&str> = candidates.iter().map(|p| p.target.as_str()).collect();
            ts.dedup();
            if let [only] = ts.as_slice() {
                target = Some(TargetRef {
                    alias: only.to_string(),
                    node_id: policy.targets[*only].node_id.clone(),
                });
            }
        }
        Decision::NeedsConfirmation
    };
    Ok(Evaluation {
        decision,
        reasons,
        preset: matched,
        target,
        inputs,
        total_bytes: total,
        duplicates,
    })
}

fn preset_misses(p: &PresetSpec, inputs: &[PlannedInput], total: u64) -> Vec<Reason> {
    let mut out = Vec::new();
    for i in inputs {
        if !i.roots.iter().any(|r| p.input_roots.contains(r)) {
            out.push(reason(
                "outside_preset_roots",
                format!(
                    "preset `{}` only covers input root(s) {}",
                    p.id,
                    p.input_roots.join(", ")
                ),
                Some(&i.request),
            ));
        }
    }
    if inputs.len() as u64 > p.max_files as u64 {
        out.push(reason(
            "too_many_files",
            format!(
                "{} files exceed preset `{}` limit of {}",
                inputs.len(),
                p.id,
                p.max_files
            ),
            None,
        ));
    }
    if total > p.max_total_bytes {
        out.push(reason(
            "over_byte_limit",
            format!(
                "{total} bytes exceed preset `{}` limit of {} bytes",
                p.id, p.max_total_bytes
            ),
            None,
        ));
    }
    out
}

/// Resolves one caller-supplied path to a canonical regular file inside an input root.
/// Returns the canonical path and the aliases of all roots containing it.
fn resolve_input(policy: &Policy, s: &str) -> Result<(PathBuf, Vec<String>), Reason> {
    let deny = |code: &str, msg: String| Err(reason(code, msg, Some(s)));
    if s.contains('\0') {
        return deny("invalid_path", "path contains NUL".into());
    }
    let p = Path::new(s);
    let lexical = if p.is_absolute() {
        normalize(p)
    } else {
        let mut comps = p.components();
        let alias = match comps.next() {
            Some(Component::Normal(a)) => a.to_string_lossy().to_string(),
            _ => {
                return deny(
                    "outside_roots",
                    "relative paths must start with an input root alias".into(),
                )
            }
        };
        let Some(root) = policy.input_roots.get(&alias) else {
            return deny(
                "outside_roots",
                format!("`{alias}` is not an input root alias"),
            );
        };
        normalize(&root.configured.join(comps.as_path()))
    };
    for c in lexical.components() {
        if let Component::Normal(n) = c {
            // Windows alternate data streams (`file:stream`) and device-ish names.
            if n.to_string_lossy().contains(':') {
                return deny("invalid_path", "path components may not contain ':'".into());
            }
        }
    }
    let lexically_inside = policy
        .input_roots
        .values()
        .any(|r| lexical.starts_with(&r.configured) || lexical.starts_with(&r.canonical));
    let canonical = match std::fs::canonicalize(&lexical) {
        Ok(c) => c,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return if lexically_inside {
                deny("not_found", "file does not exist".into())
            } else {
                deny(
                    "outside_roots",
                    "path is outside every allowed input root".into(),
                )
            }
        }
        Err(e) => return deny("unreadable", format!("cannot resolve path: {e}")),
    };
    let roots: Vec<String> = policy
        .input_roots
        .iter()
        .filter(|(_, r)| canonical.starts_with(&r.canonical))
        .map(|(a, _)| a.clone())
        .collect();
    if roots.is_empty() {
        return if lexically_inside {
            deny(
                "link_escape",
                "path resolves through a link to a location outside every allowed input root"
                    .into(),
            )
        } else {
            deny(
                "outside_roots",
                "path is outside every allowed input root".into(),
            )
        };
    }
    match std::fs::metadata(&canonical) {
        Ok(m) if m.is_file() => Ok((canonical, roots)),
        Ok(_) => deny("not_a_file", "only regular files can be inputs".into()),
        Err(e) => deny("unreadable", format!("cannot stat file: {e}")),
    }
}

fn input_name(path: &Path) -> String {
    path.file_name()
        .map(|n| {
            n.to_string_lossy()
                .chars()
                .filter(|c| !c.is_control())
                .take(ache_domain::limits::MAX_INPUT_NAME_CHARS)
                .collect()
        })
        .unwrap_or_default()
}

/// Streaming SHA-256 (hex) and length of a file.
pub fn hash_file(path: &Path) -> std::io::Result<(String, u64)> {
    use sha2::Digest;
    use std::io::Read;
    let mut f = std::fs::File::open(path)?;
    let mut hasher = sha2::Sha256::new();
    let mut buf = vec![0u8; 256 * 1024];
    let mut total = 0u64;
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total += n as u64;
    }
    Ok((hex::encode(hasher.finalize()), total))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn setup() -> (tempfile::TempDir, PathBuf) {
        let t = tempfile::tempdir().unwrap();
        let data = t.path().join("data");
        std::fs::create_dir_all(data.join("sub")).unwrap();
        std::fs::create_dir_all(t.path().join("secret")).unwrap();
        std::fs::write(data.join("a.txt"), b"abc").unwrap();
        std::fs::write(data.join("b.txt"), b"abc").unwrap();
        std::fs::write(data.join("sub/c.bin"), vec![7u8; 100]).unwrap();
        std::fs::write(t.path().join("secret/s.txt"), b"secret").unwrap();
        let policy = serde_json::json!({
            "version": 1,
            "remote": "allowed",
            "workspace_id": "w-test",
            "input_roots": {"data": data},
            "output_root": t.path().join("out"),
            "targets": {"box": {"node_id": "d-box"}},
            "presets": [{"id": "small", "template": "file.sha256.v1", "target": "box",
                         "input_roots": ["data"], "max_files": 2, "max_total_bytes": 50}]
        });
        let pp = t.path().join("policy.json");
        std::fs::write(&pp, serde_json::to_vec(&policy).unwrap()).unwrap();
        (t, pp)
    }

    fn req(inputs: &[&str], target: Option<&str>) -> PlanRequest {
        PlanRequest {
            template: "file.sha256.v1".into(),
            target: target.map(str::to_string),
            inputs: inputs.iter().map(|s| s.to_string()).collect(),
        }
    }

    #[test]
    fn allowed_dedup_and_relative_alias() {
        let (t, pp) = setup();
        let p = Policy::load(&pp).unwrap();
        let abs = t.path().join("data/b.txt").display().to_string();
        let e = evaluate(&p, &req(&["data/a.txt", &abs], None)).unwrap();
        assert_eq!(e.decision, Decision::Allowed, "{:?}", e.reasons);
        assert_eq!(e.inputs.len(), 1);
        assert_eq!(e.duplicates, vec![abs]);
        assert_eq!(e.target.unwrap().node_id, "d-box");
        assert_eq!(e.preset.unwrap().id, "small");
    }

    #[test]
    fn over_limit_and_unknown_target_need_confirmation() {
        let (_t, pp) = setup();
        let p = Policy::load(&pp).unwrap();
        let e = evaluate(&p, &req(&["data/sub/c.bin"], None)).unwrap();
        assert_eq!(e.decision, Decision::NeedsConfirmation);
        assert!(e.reasons.iter().any(|r| r.code == "over_byte_limit"));
        assert_eq!(e.target.unwrap().alias, "box");
        let e = evaluate(&p, &req(&["data/a.txt"], Some("elsewhere"))).unwrap();
        assert_eq!(e.decision, Decision::NeedsConfirmation);
        assert_eq!(e.reasons[0].code, "unknown_target");
    }

    #[test]
    fn outside_roots_and_traversal_are_denied() {
        let (t, pp) = setup();
        let p = Policy::load(&pp).unwrap();
        let secret = t.path().join("secret/s.txt").display().to_string();
        for s in [
            secret.as_str(),
            "data/../secret/s.txt",
            "secret/s.txt",
            "data/missing",
        ] {
            let e = evaluate(&p, &req(&[s], None)).unwrap();
            assert_eq!(e.decision, Decision::Denied, "{s}");
            assert!(e.inputs.is_empty());
        }
        let e = evaluate(&p, &req(&["data/sub"], None)).unwrap();
        assert_eq!(e.reasons[0].code, "not_a_file");
        let e = evaluate(&p, &req(&["data/missing"], None)).unwrap();
        assert_eq!(e.reasons[0].code, "not_found");
        let e = evaluate(&p, &req(&["data/a.txt:ads"], None)).unwrap();
        assert_eq!(e.reasons[0].code, "invalid_path");
    }

    #[test]
    fn remote_disabled_is_local_only_without_reading_files() {
        let (_t, pp) = setup();
        let mut v: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&pp).unwrap()).unwrap();
        v["remote"] = "disabled".into();
        std::fs::write(&pp, serde_json::to_vec(&v).unwrap()).unwrap();
        let p = Policy::load(&pp).unwrap();
        let e = evaluate(&p, &req(&["data/does-not-exist"], None)).unwrap();
        assert_eq!(e.decision, Decision::LocalOnly);
    }

    #[test]
    fn invalid_policies_are_rejected() {
        let (_t, pp) = setup();
        let base: serde_json::Value = serde_json::from_slice(&std::fs::read(&pp).unwrap()).unwrap();
        type Mutation = Box<dyn Fn(&mut serde_json::Value)>;
        let cases: Vec<Mutation> = vec![
            Box::new(|v| v["version"] = 2.into()),
            Box::new(|v| v["presets"][0]["target"] = "nope".into()),
            Box::new(|v| v["presets"][0]["template"] = "shell".into()),
            Box::new(|v| v["presets"][0]["input_roots"] = serde_json::json!(["nope"])),
            Box::new(|v| v["presets"][0]["max_total_bytes"] = 0.into()),
            Box::new(|v| v["input_roots"]["rel"] = "relative/path".into()),
            Box::new(|v| v["approve_all"] = true.into()),
            Box::new(|v| {
                v.as_object_mut()
                    .unwrap()
                    .remove("remote")
                    .map(|_| ())
                    .unwrap()
            }),
        ];
        for (i, f) in cases.iter().enumerate() {
            let mut v = base.clone();
            f(&mut v);
            std::fs::write(&pp, serde_json::to_vec(&v).unwrap()).unwrap();
            assert!(Policy::load(&pp).is_err(), "case {i} should be rejected");
        }
    }

    #[test]
    fn contract_example_loads_once_paths_exist() {
        let t = tempfile::tempdir().unwrap();
        let mut v: serde_json::Value = serde_json::from_str(include_str!(
            "../../../../contracts/mcp/examples/policy.json"
        ))
        .unwrap();
        for alias in ["photos", "datasets"] {
            let d = t.path().join(alias);
            std::fs::create_dir_all(&d).unwrap();
            v["input_roots"][alias] = d.display().to_string().into();
        }
        v["output_root"] = t.path().join("results").display().to_string().into();
        let pp = t.path().join("policy.json");
        std::fs::write(&pp, serde_json::to_vec(&v).unwrap()).unwrap();
        let p = Policy::load(&pp).unwrap();
        assert_eq!(p.presets[0].id, "hash-on-desktop");
        assert!(t.path().join("results").is_dir(), "output root is created");
    }

    #[test]
    fn normalize_never_climbs_above_root() {
        let n = normalize(Path::new("/a/../../b/./c"));
        assert_eq!(n, PathBuf::from("/b/c"));
    }
}
