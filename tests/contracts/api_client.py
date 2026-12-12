"""Non-Rust client for the Achestrator v1 API (acceptance A10). Standard library only.

Doubles as a minimal integration example for third-party applications:

    ache-d app create my-tool --out ./my-tool-identity       # on the owner's device
    python tests/contracts/api_client.py --identity ./my-tool-identity --input some.file

It verifies the coordinator against the workspace CA *and* the fixed workspace service name
(`coordinator.<workspace_id>.invalid`), presents the
application certificate, then exercises upload, idempotent submission, polling, verified result
download, object isolation, and cursor expiry. Exit code 0 means every check passed.
"""
import argparse
import hashlib
import http.client
import json
import socket
import ssl
import sys
import time
import uuid
from pathlib import Path


class Api:
    def __init__(self, identity: Path, address: str | None = None, with_cert: bool = True):
        conn = json.loads((identity / "connection.json").read_text(encoding="utf-8"))
        self.server_name = conn["server_name"]
        self.principal_id = conn["principal_id"]
        host, _, port = (address or conn["addresses"][0]).rpartition(":")
        self.host, self.port = host.strip("[]"), int(port)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ctx.load_verify_locations(cafile=str(identity / "ca.pem"))
        if with_cert:
            ctx.load_cert_chain(str(identity / "cert.pem"), str(identity / "key.pem"))
        self.ctx = ctx

    def _conn(self):
        api = self

        class Conn(http.client.HTTPConnection):
            def connect(self):
                raw = socket.create_connection((api.host, api.port), timeout=30)
                # Verify against the fixed service name regardless of the address dialled.
                self.sock = api.ctx.wrap_socket(raw, server_hostname=api.server_name)

        return Conn(self.host, self.port, timeout=60)

    def call(self, method, path, body=None, headers=None):
        c = self._conn()
        try:
            c.request(method, path, body=body, headers=headers or {})
            r = c.getresponse()
            data = r.read()
            return r.status, data
        finally:
            c.close()

    def json(self, method, path, obj=None, headers=None, expect=(200, 201)):
        h = dict(headers or {})
        body = None
        if obj is not None:
            body = json.dumps(obj, separators=(",", ":")).encode()
            h["Content-Type"] = "application/json"
        status, data = self.call(method, path, body, h)
        if status not in expect:
            raise AssertionError(f"{method} {path}: HTTP {status} {data[:300]!r}")
        return status, (json.loads(data) if data else None)


def check(cond, label):
    if not cond:
        raise AssertionError(label)
    print(f"  ok  {label}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--identity", required=True, type=Path)
    ap.add_argument("--address", help="host:port (default: first address in connection.json)")
    ap.add_argument("--input", required=True, type=Path)
    ap.add_argument("--foreign-job", help="a job id owned by someone else (must be invisible)")
    args = ap.parse_args()

    api = Api(args.identity, args.address)
    data = args.input.read_bytes()
    digest = hashlib.sha256(data).hexdigest()

    _, info = api.json("GET", "/v1/info")
    check(info["api_major"] == 1, "GET /v1/info speaks API v1")
    check(info["principal"]["kind"] == "app", "coordinator identifies the caller as an app")

    status, raw = api.call(
        "PUT", f"/v1/blobs/{digest}", body=data,
        headers={"Content-Type": "application/octet-stream", "Content-Length": str(len(data))},
    )
    check(status in (200, 201), f"PUT blob accepted (HTTP {status})")
    check(json.loads(raw)["digest"] == digest, "blob receipt digest matches")

    bad = hashlib.sha256(b"something else").hexdigest()
    status, raw = api.call(
        "PUT", f"/v1/blobs/{bad}", body=data,
        headers={"Content-Type": "application/octet-stream", "Content-Length": str(len(data))},
    )
    check(status == 400 and json.loads(raw)["error"]["code"] == "digest_mismatch",
          "upload under a wrong digest is rejected (digest_mismatch)")

    job = {
        "template": "file.sha256.v1",
        "inputs": [digest],
        "placement": {"mode": "auto"},
        "queue_ttl_s": 600,
        "run_timeout_s": 60,
    }
    key = uuid.uuid4().hex
    s1, first = api.json("POST", "/v1/jobs", job, {"Idempotency-Key": key})
    s2, second = api.json("POST", "/v1/jobs", job, {"Idempotency-Key": key})
    check(s1 == 201 and s2 == 200 and first["job_id"] == second["job_id"],
          "same key + same body returns the original job")
    status, raw = api.call("POST", "/v1/jobs", json.dumps({**job, "run_timeout_s": 61}).encode(),
                           {"Idempotency-Key": key, "Content-Type": "application/json"})
    check(status == 409 and json.loads(raw)["error"]["code"] == "idempotency_conflict",
          "same key + different body is 409 idempotency_conflict")
    status, raw = api.call("POST", "/v1/jobs", json.dumps({**job, "template": "shell.exec"}).encode(),
                           {"Idempotency-Key": uuid.uuid4().hex, "Content-Type": "application/json"})
    check(status == 422, "unregistered template is rejected (422)")

    job_id = first["job_id"]
    deadline = time.time() + 120
    while True:
        _, detail = api.json("GET", f"/v1/jobs/{job_id}")
        if detail["state"] in ("succeeded", "failed", "cancelled"):
            break
        if time.time() > deadline:
            raise AssertionError(f"job did not finish: {detail}")
        time.sleep(0.5)
    check(detail["state"] == "succeeded", "job succeeded")
    shard = detail["shards"][0]
    status, result = api.call("GET", f"/v1/jobs/{job_id}/shards/0/result")
    check(status == 200 and result == f"{digest}\n".encode(), "result content is the input digest + LF")
    check(hashlib.sha256(result).hexdigest() == shard["result_digest"] and shard["result_bytes"] == 65,
          "result_digest / result_bytes describe the downloaded bytes")

    _, listing = api.json("GET", "/v1/jobs")
    check(all(j["owner"] == api.principal_id for j in listing["jobs"]), "job list contains only this app's jobs")
    if args.foreign_job:
        status, raw = api.call("GET", f"/v1/jobs/{args.foreign_job}")
        check(status == 404, "another principal's job is indistinguishable from a missing one (404)")

    future = listing["event_cursor"] + 1000
    status, raw = api.call("GET", f"/v1/events?after={future}&wait_ms=0")
    check(status == 410 and json.loads(raw)["error"]["code"] == "cursor_expired",
          "invalid event cursor returns 410 cursor_expired")
    _, page = api.json("GET", "/v1/events?after=0&wait_ms=0")
    check(page["events"] and all(e.get("job_id") == job_id for e in page["events"]),
          "event page shows only this app's job events")

    anon = Api(args.identity, args.address, with_cert=False)
    status, raw = anon.call("GET", "/v1/info")
    check(status == 401, "request without a client certificate is 401")

    wrong = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    wrong.load_default_certs()
    anon.ctx = wrong
    try:
        anon.call("GET", "/v1/info")
        check(False, "server must not verify against public roots")
    except ssl.SSLError:
        check(True, "connection fails when not pinning the workspace CA")

    print("PASS A10 python mTLS client")


if __name__ == "__main__":
    try:
        main()
    except AssertionError as e:
        print(f"FAIL {e}", file=sys.stderr)
        sys.exit(1)
