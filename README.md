# Achestrator

**Let your local AI agent use your own compute, on your rules.**

English · [简体中文](README.zh-CN.md) · [Apache-2.0](LICENSE)

Achestrator hands the heavy steps of a local agent's task to machines you own, waits for them, verifies and downloads the results, and lets the agent carry on. You decide locally which data may go to which machine; a step that matches no preset stops before anything is uploaded.

> Early development. No installers yet; tested only on Windows 11 x64. Linux, macOS, cross-network and two-machine setups are not verified.

## Features

- **Private workspace**: one always-on machine acts as coordinator; other devices join with a one-time invite and owner approval. All traffic is TLS 1.3 with mutual certificates; listens on localhost by default.
- **Scheduling and recovery**: automatic, pinned-node or node-pool placement; lease renewal, retry on lost nodes, cancellation, coordinator restart recovery, immediate revocation; results verified by SHA-256.
- **Local agent entry**: `ache-d mcp` is a local stdio MCP server with `compute_list`, `compute_plan`, `compute_submit`, `compute_status`, `compute_wait`, `compute_fetch` and `compute_cancel`. Only steps matching a preset in the owner's policy are uploaded; results land in a local directory with a manifest.
- **Third-party programs**: each program gets its own revocable application identity and sees only its own jobs.

The only built-in template today is `file.sha256.v1`. It exercises scheduling and transfer; it is not a compute-heavy workload.

![A local agent goes through ache-d mcp, which forwards a step to the coordinator only if a preset matches; managers submit directly; compute nodes pull work and run built-in templates; the coordinator records state in workspace storage](docs/images/topology-en.svg)

## Build from source

Requires Rust stable and a C compiler (for ring and bundled SQLite). On Windows without MSVC, the `x86_64-pc-windows-gnu` toolchain with MSYS2 ucrt64 gcc works.

```sh
cargo build --release --locked -p ache-d      # target/release/ache-d
```

## Quick start

```sh
ache-d init --name home --device desktop --listen 0.0.0.0:7443
ache-d serve                                  # keep running: coordinator + local compute node
ache-d invite --roles manage,compute          # give the ache1:... code to another device
# other device: ache-d join 'ache1:...' --name laptop; here: ache-d approve laptop
ache-d submit a.bin b.bin --wait --out results/
```

Every command accepts `--home <dir>` and `--json`; `ache-d --help` lists all subcommands.

## Use from a local agent

```sh
ache-d app my-agent --out ./agent-app         # issue an application identity
claude mcp add achestrator -- ache-d mcp --app ./agent-app --policy ./policy.json
```

You maintain the policy file; keep it where the agent cannot write. Format: [contracts/mcp/policy.v1.schema.json](contracts/mcp/policy.v1.schema.json); example: [contracts/mcp/examples/policy.json](contracts/mcp/examples/policy.json); tool definitions: [contracts/mcp/tools.v1.json](contracts/mcp/tools.v1.json).

## Checks

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
python tests/contracts/check_jobs.py
python tests/contracts/check_mcp.py
```

## License

[Apache License 2.0](LICENSE)
