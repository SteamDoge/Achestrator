"""T11 smoke test with the official MCP Python SDK as the client.

Builds a throwaway workspace (coordinator without compute + separate worker + app identity +
owner policy) from real `ache-d` processes, then drives `ache-d mcp` through
`mcp.ClientSession` over stdio: list → plan (needs confirmation, zero upload) → plan (allowed)
→ submit → wait → fetch → verify against hashlib → write a report from the manifest.

    python -m venv <venv> && <venv>/python -m pip install "mcp>=2.3,<3"
    <venv>/python -I tests/mcp/sdk_smoke.py --bin target/debug/ache-d[.exe] [--era legacy|modern|both]
    # --keep <dir>: leave the workspace running and print an MCP config for a real agent session.

Only the standard library plus the `mcp` package. Not run by `cargo test`.
"""

import argparse
import asyncio
import hashlib
import json
import os
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

TEST_ENV = {
    "ACHE_TEST_LEASE_TTL_MS": "3000",
    "ACHE_TEST_HEARTBEAT_MS": "500",
    "ACHE_TEST_NODE_LOST_MS": "3000",
}


class Workspace:
    def __init__(self, binary: Path, root: Path):
        self.bin, self.root = binary, root
        self.procs: list[subprocess.Popen] = []
        self.env = {k: v for k, v in os.environ.items() if k != "ACHE_HOME"}
        self.env.update(TEST_ENV)

    def ache(self, home: str, *args: str, check: bool = True) -> dict:
        out = subprocess.run(
            [str(self.bin), "--home", str(self.root / home), "--json", *args],
            capture_output=True, text=True, env=self.env, encoding="utf-8",
        )
        if check and out.returncode != 0:
            raise RuntimeError(f"ache-d {args} failed: {out.stdout} {out.stderr}")
        return json.loads(out.stdout) if out.stdout.strip() else {}

    def serve(self, home: str) -> None:
        log = open(self.root / f"{home}.log", "wb")
        self.procs.append(subprocess.Popen(
            [str(self.bin), "--home", str(self.root / home), "serve"],
            stdout=log, stderr=log, env=self.env,
        ))

    def stop(self) -> None:
        for p in self.procs:
            p.terminate()
            p.wait(timeout=10)

    def build(self) -> dict:
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
        self.ache("a", "init", "--name", "sdk", "--device", "desk-a",
                  "--listen", f"127.0.0.1:{port}", "--no-compute")
        self.serve("a")
        until(lambda: self.ache("a", "status", check=False).get("coordinator_reachable"))
        code = self.ache("a", "invite", "--roles", "manage,compute")["invite"]
        self.ache("b", "join", code, "--name", "node-b", "--no-wait")
        self.ache("a", "approve", "node-b")
        self.ache("b", "join", "--resume")
        self.serve("b")
        until(lambda: any(n["online"] for n in self.ache("a", "nodes")["nodes"]))
        node = next(n["id"] for n in self.ache("a", "nodes")["nodes"] if n["name"] == "node-b")
        app = self.root / "agent-app"
        self.ache("a", "app", "agent", "--out", str(app))
        conn = json.loads((app / "connection.json").read_text(encoding="utf-8"))
        data, out = self.root / "work" / "data", self.root / "work" / "results"
        data.mkdir(parents=True)
        (data / "a.txt").write_bytes(b"alpha\n")
        (data / "b.txt").write_bytes("βeta ü\n".encode())
        (data / "big.bin").write_bytes(b"\x09" * (2 * 1024 * 1024))
        policy = self.root / "policy.json"
        policy.write_text(json.dumps({
            "version": 1, "remote": "allowed", "workspace_id": conn["workspace_id"],
            "input_roots": {"data": str(data)}, "output_root": str(out),
            "targets": {"node-b": {"node_id": node, "description": "separate worker"}},
            "presets": [{"id": "sha-on-b", "template": "file.sha256.v1", "target": "node-b",
                         "input_roots": ["data"], "max_files": 8, "max_total_bytes": 1048576}],
        }, indent=2), encoding="utf-8")
        return {"app": app, "policy": policy, "state": self.root / "mcp-state", "data": data}

    def object_count(self) -> int:
        objs = self.root / "a" / "coordinator" / "objects"
        return sum(1 for p in objs.rglob("*") if p.is_file()) if objs.exists() else 0


def until(f, timeout=30.0):
    end = time.time() + timeout
    while time.time() < end:
        try:
            if f():
                return
        except Exception:
            pass
        time.sleep(0.3)
    raise TimeoutError("condition not reached")


def server_params(binary: Path, ws: dict) -> StdioServerParameters:
    return StdioServerParameters(
        command=str(binary),
        args=["mcp", "--app", str(ws["app"]), "--policy", str(ws["policy"]),
              "--state", str(ws["state"])],
    )


async def call(session: ClientSession, tool: str, args: dict) -> tuple[bool, dict]:
    r = await session.call_tool(tool, args)
    assert r.structured_content is not None, tool
    assert json.loads(r.content[0].text) == r.structured_content, tool
    return bool(r.is_error), r.structured_content


async def flow(binary: Path, ws: dict, w: Workspace, era: str) -> None:
    async with stdio_client(server_params(binary, ws)) as (read, write):
        async with ClientSession(read, write) as s:
            if era == "legacy":
                init = await s.initialize()
                print(f"[{era}] negotiated {init.protocol_version}, server {init.server_info.name}")
            else:
                disc = await s.discover()
                print(f"[{era}] discover → {disc.supported_versions}")
            tools = await s.list_tools()
            names = sorted(t.name for t in tools.tools)
            assert names == sorted(["compute_list", "compute_plan", "compute_submit", "compute_status",
                                    "compute_wait", "compute_fetch", "compute_cancel"]), names

            err, lst = await call(s, "compute_list", {})
            assert not err and lst["targets"][0]["status"] == "unknown"

            before = w.object_count()
            err, p = await call(s, "compute_plan", {"template": "file.sha256.v1",
                                                     "inputs": ["data/big.bin"]})
            assert not err and p["decision"] == "needs_confirmation", p
            err, e = await call(s, "compute_submit", {"plan_id": p["plan_id"]})
            assert err and e["error"]["code"] == "confirmation_required", e
            err, e = await call(s, "compute_submit", {"plan_id": p["plan_id"], "approved": True})
            assert err and e["error"]["code"] == "invalid_arguments", e
            assert w.object_count() == before, "needs_confirmation must not upload"

            err, p = await call(s, "compute_plan", {"template": "file.sha256.v1",
                                                     "inputs": ["data/a.txt", "data/b.txt"]})
            assert not err and p["decision"] == "allowed", p
            err, sub = await call(s, "compute_submit", {"plan_id": p["plan_id"]})
            assert not err, sub
            job = sub["job_id"]
            print(f"[{era}] submitted {job} → {sub['state']}")
            for _ in range(10):
                err, st = await call(s, "compute_wait", {"job_id": job, "timeout_ms": 10000})
                assert not err, st
                if st["terminal"]:
                    break
            assert st["state"] == "succeeded", st
            err, f = await call(s, "compute_fetch", {"job_id": job})
            assert not err and f["complete"], f
            manifest = json.loads(Path(f["manifest"]).read_text(encoding="utf-8"))
            lines = []
            for e in manifest["entries"]:
                want = hashlib.sha256((ws["data"] / e["input_name"]).read_bytes()).hexdigest()
                assert e["verified"] and e["value"] == want, e
                lines.append(f"{e['value']}  {e['input_name']}")
            report = Path(f["dir"]) / "report.txt"
            report.write_text("\n".join(lines) + "\n", encoding="utf-8")
            print(f"[{era}] verified {len(lines)} result(s); report at {report}")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--bin", required=True, type=Path)
    ap.add_argument("--era", choices=["legacy", "modern", "both"], default="both")
    ap.add_argument("--keep", type=Path, help="keep the workspace running in this empty directory")
    a = ap.parse_args()
    binary = a.bin.resolve()
    if a.keep:
        a.keep.mkdir(parents=True, exist_ok=False)
        root = a.keep.resolve()
    else:
        tmp = tempfile.TemporaryDirectory()
        root = Path(tmp.name)
    w = Workspace(binary, root)
    try:
        ws = w.build()
        eras = ["legacy", "modern"] if a.era == "both" else [a.era]
        for era in eras:
            asyncio.run(flow(binary, ws, w, era))
        if a.keep:
            cfg = {"mcpServers": {"achestrator": {
                "command": str(binary),
                "args": ["mcp", "--app", str(ws["app"]), "--policy", str(ws["policy"]),
                         "--state", str(ws["state"])]}}}
            (root / "mcp-config.json").write_text(json.dumps(cfg, indent=2), encoding="utf-8")
            print(f"workspace kept running; MCP config at {root / 'mcp-config.json'}")
            print("pids:", " ".join(str(p.pid) for p in w.procs))
            return 0
        print("PASS sdk smoke")
        return 0
    finally:
        if not a.keep:
            w.stop()


if __name__ == "__main__":
    sys.exit(main())
