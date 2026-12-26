"""Qualification tests for the offline, zero-spend CI workflow (AB-040)."""

import re
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
WORKFLOW = ROOT / ".github" / "workflows" / "ci.yml"

FORBIDDEN = re.compile(
    r"ANTHROPIC_API_KEY|OPENAI_API_KEY|OPENROUTER_API_KEY|GEMINI_API_KEY|_API_KEY|\bclaude\b",
    re.IGNORECASE,
)

REQUIRED_RUNS = {
    "go": ["go vet ./...", "go test -race ./..."],
    "web": [
        "npm --prefix web ci --no-audit --no-fund",
        "npm --prefix web test",
        "npm --prefix web run build",
        "git diff --exit-code -- web/dist",
        "npm --prefix plugins/anvil-bench-shell test",
        "node --test adapters/pi-roam/plugin/server.test.mjs",
        "node --test adapters/pi-roam/swarm/*.test.ts",
    ],
    "python": ["python3 -m unittest", "tests/qualification/test_ci_workflow.py"],
}
REQUIRED_USES = {
    "go": ["actions/checkout@v4", "actions/setup-go@v5"],
    "web": ["actions/checkout@v4", "actions/setup-node@v4"],
    "python": ["actions/checkout@v4", "actions/setup-python@v5"],
}


def load(text):
    doc = yaml.safe_load(text)
    # PyYAML parses the bare key `on` as boolean True.
    if True in doc and "on" not in doc:
        doc["on"] = doc.pop(True)
    return doc


def violations(doc, raw):
    """Return a list of policy violations for a parsed workflow."""
    found = []
    if not isinstance(doc.get("on"), dict) or "push" not in doc["on"] or "pull_request" not in doc["on"]:
        found.append("must trigger on push and pull_request")
    elif doc["on"]["push"].get("branches") != ["main"]:
        found.append("push must be limited to main")
    if doc.get("permissions") != {"contents": "read"}:
        found.append("permissions must be exactly contents: read")
    for m in FORBIDDEN.finditer(raw):
        found.append(f"forbidden reference: {m.group(0)}")
    for name, runs in REQUIRED_RUNS.items():
        job = doc.get("jobs", {}).get(name)
        if not job:
            found.append(f"missing job {name}")
            continue
        steps = job.get("steps", [])
        blob = "\n".join(s.get("run", "") for s in steps)
        uses = [s.get("uses") for s in steps]
        found += [f"{name}: missing run {r!r}" for r in runs if r not in blob]
        found += [f"{name}: missing uses {u}" for u in REQUIRED_USES[name] if u not in uses]
        if "env" in job or any("env" in s for s in steps):
            found.append(f"{name}: env must be unset")
    go_steps = doc.get("jobs", {}).get("go", {}).get("steps", [])
    if not any(s.get("with", {}).get("go-version-file") == "go.mod" for s in go_steps):
        found.append("go: setup-go must use go-version-file: go.mod")
    web_steps = doc.get("jobs", {}).get("web", {}).get("steps", [])
    if not any(str(s.get("with", {}).get("node-version")) == "24" for s in web_steps):
        found.append("web: setup-node must use Node 24")
    return found


class CIWorkflowTest(unittest.TestCase):
    def test_workflow_policy(self):
        raw = WORKFLOW.read_text()
        self.assertEqual(violations(load(raw), raw), [])

    def test_negative_self_test(self):
        raw = WORKFLOW.read_text()
        bad = raw.replace(
            "    steps:\n      - uses: actions/checkout@v4\n      - uses: actions/setup-go@v5",
            "    env:\n      OPENAI_API_KEY: x\n    steps:\n      - uses: actions/checkout@v4\n      - uses: actions/setup-go@v5",
            1,
        )
        self.assertNotEqual(bad, raw)
        self.assertTrue(any("OPENAI_API_KEY" in v for v in violations(load(bad), bad)))
        bad = raw.replace("run: go vet ./...", "run: claude -p review")
        self.assertTrue(any("claude" in v for v in violations(load(bad), bad)))
        bad = raw.replace("contents: read", "contents: write")
        self.assertTrue(any("permissions" in v for v in violations(load(bad), bad)))
        bad = raw.replace("  pull_request:\n", "")
        self.assertTrue(any("pull_request" in v for v in violations(load(bad), bad)))


if __name__ == "__main__":
    unittest.main()
