"""Validate the local MCP contracts. Dev dependency: jsonschema >= 4.18, < 5.

- contracts/mcp/tools.v1.json: seven tools, each inputSchema a valid closed JSON Schema.
- contracts/mcp/policy.v1.schema.json: valid schema; the example passes; known-bad policies fail.
- Tool argument cases: forged approvals and target swaps are rejected by the schemas too.
"""
import copy
import json
from pathlib import Path

from jsonschema import Draft202012Validator

TOOLS = ["compute_list", "compute_plan", "compute_submit", "compute_status",
         "compute_wait", "compute_fetch", "compute_cancel"]


def load(root: Path, rel: str):
    return json.loads((root / rel).read_text(encoding="utf-8"))


def main():
    root = Path(__file__).resolve().parents[2]
    contract = load(root, "contracts/mcp/tools.v1.json")
    tools = {t["name"]: t for t in contract["tools"]}
    assert list(tools) == TOOLS, list(tools)
    for t in tools.values():
        Draft202012Validator.check_schema(t["inputSchema"])
        assert t["inputSchema"]["additionalProperties"] is False, t["name"]
        assert t["description"], t["name"]

    plan_id = "p-" + "a" * 24
    arg_cases = [
        ("compute_list", {}, True),
        ("compute_plan", {"template": "file.sha256.v1", "inputs": ["data/a.txt"]}, True),
        ("compute_plan", {"template": "file.sha256.v1", "inputs": []}, False),
        ("compute_plan", {"template": "file.sha256.v1", "inputs": ["a"], "approved": True}, False),
        ("compute_submit", {"plan_id": plan_id}, True),
        ("compute_submit", {"plan_id": plan_id, "approved": True}, False),
        ("compute_submit", {"plan_id": plan_id, "target": "other"}, False),
        ("compute_submit", {"plan_id": "../../etc"}, False),
        ("compute_wait", {"job_id": "j-1", "timeout_ms": 600000}, True),
        ("compute_wait", {"job_id": "j-1", "timeout_ms": 600001}, False),
        ("compute_fetch", {"job_id": "../x"}, False),
        ("compute_cancel", {"job_id": "j-1"}, True),
    ]
    for name, args, expected in arg_cases:
        ok = Draft202012Validator(tools[name]["inputSchema"]).is_valid(args)
        if ok != expected:
            raise AssertionError(f"{name} {args}: expected valid={expected}")

    schema = load(root, "contracts/mcp/policy.v1.schema.json")
    Draft202012Validator.check_schema(schema)
    v = Draft202012Validator(schema)
    example = load(root, "contracts/mcp/examples/policy.json")

    def mutate(f):
        p = copy.deepcopy(example)
        f(p)
        return p

    policy_cases = [
        ("example", example, True),
        ("local only", mutate(lambda p: p.update(remote="disabled")), True),
        ("no presets", mutate(lambda p: p.pop("presets")), True),
        ("version 2", mutate(lambda p: p.update(version=2)), False),
        ("missing remote", mutate(lambda p: p.pop("remote")), False),
        ("unknown field", mutate(lambda p: p.update(approve_all=True)), False),
        ("bad alias", mutate(lambda p: p["input_roots"].update({"a/b": "/x"})), False),
        ("unknown template", mutate(lambda p: p["presets"][0].update(template="shell")), False),
        ("zero bytes", mutate(lambda p: p["presets"][0].update(max_total_bytes=0)), False),
        ("too many files", mutate(lambda p: p["presets"][0].update(max_files=257)), False),
        ("empty roots", mutate(lambda p: p["presets"][0].update(input_roots=[])), False),
        ("target extra", mutate(lambda p: p["targets"]["home-desktop"].update(cost=0)), False),
    ]
    for label, body, expected in policy_cases:
        if v.is_valid(body) != expected:
            raise AssertionError(f"policy case {label}: expected valid={expected}")
    print(f"PASS mcp contracts: {len(TOOLS)} tools, {len(arg_cases)} argument cases, "
          f"{len(policy_cases)} policy cases")


if __name__ == "__main__":
    main()
