//! Template execution.
//!
//! The daemon runs each attempt as a separate child process (`ache-d runner <template> <in>
//! <out>`) with a private working directory, an empty environment and no network use; the
//! child is placed in a Windows Job Object / Unix process group so the whole tree is killed on
//! cancel, timeout or shutdown. Only templates compiled into this binary can run.

use std::io::{Read, Write};
use std::path::Path;

use sha2::Digest;

/// Exit codes of the runner process.
pub const EXIT_OK: i32 = 0;
pub const EXIT_BAD_REQUEST: i32 = 2;
pub const EXIT_IO: i32 = 3;

/// Entry point of the `runner` subcommand (runs inside the child process).
pub fn runner_main(template: &str, input: &Path, output: &Path) -> i32 {
    // Test hook (`ACHE_TEST_RUNNER_DELAY_MS`): simulate a slow template so cancellation, crash and
    // lease-expiry paths can be exercised end to end. Only the local worker operator can set it.
    if let Some(ms) = std::env::var("ACHE_TEST_RUNNER_DELAY_MS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
    {
        std::thread::sleep(std::time::Duration::from_millis(ms));
    }
    let result = match template {
        ache_domain::template::FILE_SHA256_V1 => file_sha256(input, output),
        other => {
            eprintln!("template {other} is not built into this runner");
            return EXIT_BAD_REQUEST;
        }
    };
    match result {
        Ok(()) => EXIT_OK,
        Err(e) => {
            eprintln!("{e}");
            EXIT_IO
        }
    }
}

/// `file.sha256.v1`: streams the input with a fixed buffer; output is the 64 lowercase hex
/// characters of its SHA-256 followed by LF (65 bytes).
fn file_sha256(input: &Path, output: &Path) -> std::io::Result<()> {
    let mut f = std::fs::File::open(input)?;
    let mut h = sha2::Sha256::new();
    let mut buf = vec![0u8; 256 * 1024];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    let mut out = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(output)?;
    out.write_all(format!("{}\n", hex::encode(h.finalize())).as_bytes())?;
    out.sync_all()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_template_matches_reference_and_rejects_unknown() {
        let dir = tempfile::tempdir().unwrap();
        let input = dir.path().join("in");
        std::fs::write(&input, b"abc").unwrap();
        let out = dir.path().join("out");
        assert_eq!(runner_main("file.sha256.v1", &input, &out), EXIT_OK);
        assert_eq!(
            std::fs::read_to_string(&out).unwrap(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad\n"
        );
        // Never overwrites an existing output.
        assert_eq!(runner_main("file.sha256.v1", &input, &out), EXIT_IO);
        assert_eq!(
            runner_main("shell.exec", &input, &dir.path().join("x")),
            EXIT_BAD_REQUEST
        );
    }
}
