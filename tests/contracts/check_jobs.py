"""Validate v1 fixtures. Dev dependency: jsonschema >= 4.18, < 5."""
import json
from pathlib import Path

from jsonschema import Draft202012Validator


def main():
    root = Path(__file__).resolve().parents[2]
    schema = json.loads((root / "contracts/v1/job.schema.json").read_text(encoding="utf-8"))
    batch = json.loads((root / "contracts/examples/batch.json").read_text(encoding="utf-8"))
    Draft202012Validator.check_schema(schema)
    validator = Draft202012Validator(schema)
    cases = [
        ("pool fixture", batch, True),
        ("pin one", {**batch, "placement": {"mode": "pinned", "node": "desk-a"}}, True),
        ("automatic", {**batch, "placement": {"mode": "auto"}}, True),
        ("empty pool", {**batch, "placement": {"mode": "pool", "nodes": []}}, False),
        ("duplicate pool", {**batch, "placement": {"mode": "pool", "nodes": ["a", "a"]}}, False),
        ("ambiguous target", {**batch, "placement": {"mode": "auto", "node": "a"}}, False),
        ("invalid digest", {**batch, "inputs": ["not-a-sha256"]}, False),
        ("duplicate input", {**batch, "inputs": [batch["inputs"][0]] * 2}, False),
        ("empty input", {**batch, "inputs": []}, False),
        ("invalid timeout", {**batch, "run_timeout_s": 0}, False),
        ("unregistered template", {**batch, "template": "unknown"}, False),
        ("unknown option", {**batch, "command": "example"}, False),
        ("input names", {**batch, "input_names": ["a.txt", "图片.png"]}, True),
        ("control char in name", {**batch, "input_names": ["a\nb", "c"]}, False),
        ("overlong name", {**batch, "input_names": ["x" * 256, "c"]}, False),
    ]
    for label, body, expected in cases:
        if validator.is_valid(body) != expected:
            raise AssertionError(label)
    print(f"PASS v1 job schema: {len(cases)} cases")


if __name__ == "__main__":
    main()
