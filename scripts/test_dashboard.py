#!/usr/bin/env python3
# /// script
# requires-python = ">=3.10"
# dependencies = ["jsonschema"]
# ///
"""Test the findings dashboard generator (skills/killchain/scripts/dashboard.py).

Run with a path argument to also keep the sample dashboard: test_dashboard.py out.html
"""

import copy
import json
import subprocess
import sys
import tempfile
from pathlib import Path

import jsonschema

SCRIPT = Path(__file__).resolve().parent.parent / "skills/killchain/scripts/dashboard.py"
SCHEMA = json.loads((SCRIPT.parent.parent / "references/findings.schema.json").read_text(encoding="utf-8"))

SAMPLE = {
    "target": "acme-shop",
    "date": "2026-11-11",
    "commit": "8560c26",
    "findings": [
        {
            "id": "SA-API-01-001", "checkpoint": "SA-API-01", "class": "Broken object-level authorization",
            "cwe": "CWE-639", "verdict": "confirmed", "severity": "high",
            "location": "app/api/orders.py:52",
            "trace": ["app/api/orders.py:44 order_id read from the URL",
                      "app/api/orders.py:52 Order.get(order_id) with no owner check"],
            "preconditions": "Any authenticated customer",
            "impact": "Reads any customer's order, including the support note field",
            "cvss": "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N",
            "fix": "Filter the query by the session's customer id",
        },
        {
            "id": "SA-JS-06-001", "checkpoint": "SA-JS-06", "class": "Stored XSS",
            "cwe": "CWE-79", "verdict": "confirmed", "severity": "medium",
            "location": "web/admin/OrderNote.jsx:19-24",
            "trace": ["app/api/orders.py:71 note stored unescaped",
                      "web/admin/OrderNote.jsx:19 dangerouslySetInnerHTML={{__html: note}}"],
            "preconditions": "Write access to an order's support note",
            "impact": "Runs script in an admin's browser session",
            "fix": "Render the note as text",
        },
        {
            "id": "SA-PY-03-001", "checkpoint": "SA-PY-03", "class": "Command injection",
            "cwe": "CWE-78", "verdict": "unproven",
            "location": "app/tasks/export.py:88",
            "open_fact": "Whether EXPORT_FORMATS is restricted in the production config",
        },
        {
            "id": "SA-HDR-01-001", "class": "Missing Content-Security-Policy", "verdict": "hardening",
            "location": "app/middleware.py:12", "defeated_by": "Not a vulnerability on its own",
        },
        {
            # Hostile text from the audited code must never become markup.
            "id": "SA-PY-01-001", "class": "</script><script>alert(1)</script>", "verdict": "refuted",
            "location": "app/db.py:30", "defeated_by": "app/db.py:28 query is parameterised",
        },
    ],
    "chains": [
        {
            "id": "CH-1", "title": "Customer to admin session", "severity": "critical",
            "steps": ["SA-API-01-001", "SA-JS-06-001"],
            "impact": "Any customer takes over an admin session",
        },
        {
            "id": "CH-2", "title": "Admin session to worker shell", "severity": "critical",
            "steps": ["SA-JS-06-001", "SA-PY-03-001"],
            "impact": "Shell commands as the export worker, if the open fact holds",
        },
    ],
}


def run(data, out: Path, *extra):
    src = out.with_suffix(".json")
    src.write_text(json.dumps(data), encoding="utf-8")
    return subprocess.run([sys.executable, str(SCRIPT), str(src), str(out), *extra], capture_output=True, text=True)


def schema_errors(data) -> list[str]:
    return [e.message for e in jsonschema.Draft202012Validator(SCHEMA).iter_errors(data)]


def sarif_failures(tmp: Path) -> list[str]:
    r = run(SAMPLE, tmp / "sarif.html", "--sarif")
    if r.returncode != 0:
        return [f"--sarif run failed: {r.stderr}"]
    run_ = json.loads((tmp / "sarif.sarif").read_text(encoding="utf-8"))["runs"][0]
    by_id = {x["partialFingerprints"]["killchainFindingId"]: x for x in run_["results"]}
    rules = {x["id"]: x for x in run_["tool"]["driver"]["rules"]}
    fails = []
    if "SA-PY-01-001" in by_id:
        fails.append("sarif: refuted finding exported")
    bola = by_id.get("SA-API-01-001", {})
    if bola.get("level") != "error" or bola["locations"][0]["physicalLocation"]["region"]["startLine"] != 52:
        fails.append(f"sarif: high finding mapped wrong: {bola}")
    if by_id.get("SA-PY-03-001", {}).get("level") != "warning":
        fails.append("sarif: unproven finding should be a warning")
    if rules.get("SA-API-01", {}).get("properties", {}).get("security-severity") != "8.0":
        fails.append("sarif: rule security-severity missing")
    xss = by_id.get("SA-JS-06-001", {}).get("locations", [{}])[0].get("physicalLocation", {})
    if xss.get("artifactLocation", {}).get("uri") != "web/admin/OrderNote.jsx" or xss.get("region") != {"startLine": 19, "endLine": 24}:
        fails.append(f"sarif: line range not parsed: {xss}")
    if len(run_["properties"].get("chains", [])) != 2:
        fails.append("sarif: chains missing from run properties")
    return fails


CUSTOM_MD = """# My framework
## Section A
| Control | Title | Checks | Coverage |
|---|---|---|---|
| MY-1 | Object access | SA-API-01 | **Full** |
| MY-2 | Policies | N/A | **N/A** |
| MY-3 | Range | SA-04 to SA-06 | **Partial** |
"""
CUSTOM_JSON = {"title": "My JSON framework", "controls": [
    {"control": "J-1", "title": "Output encoding", "checkpoints": ["SA-JS-06"], "coverage": "Full"},
    {"control": "J-2", "title": "Training", "checkpoints": []},
    {"control": "J-3", "title": "Shell", "checkpoints": []},
]}


def compliance_failures(tmp: Path) -> list[str]:
    (tmp / "mine.md").write_text(CUSTOM_MD, encoding="utf-8")
    (tmp / "mine-json.json").write_text(json.dumps(CUSTOM_JSON), encoding="utf-8")
    data = copy.deepcopy(SAMPLE)
    data["findings"][2]["controls"] = {"mine-json": ["J-3"]}  # model-suggested mapping
    spec = f"iso27001,{tmp / 'mine.md'},{tmp / 'mine-json.json'}"
    r = run(data, tmp / "comp.html", "--sarif", "--compliance", spec)
    if r.returncode != 0:
        return [f"--compliance run failed: {r.stderr}"]
    html = (tmp / "comp.html").read_text(encoding="utf-8")
    blob = html.split('<script id="data" type="application/json">', 1)[1].split("</script>", 1)[0]
    fws = {fw["name"]: {c["control"]: c for c in fw["controls"]} for fw in json.loads(blob)["compliance"]}
    fails = []
    md, js = fws.get("mine", {}), fws.get("mine-json", {})
    if md.get("MY-1", {}).get("findings") != ["SA-API-01-001"]:
        fails.append(f"md framework: MY-1 not matched: {md.get('MY-1')}")
    if md.get("MY-2", {}).get("status") != "not_covered":
        fails.append("md framework: N/A control should be not_covered")
    if "SA-05" not in md.get("MY-3", {}).get("checkpoints", []):
        fails.append("md framework: range SA-04 to SA-06 not expanded")
    if js.get("J-1", {}).get("findings") != ["SA-JS-06-001"] or js.get("J-2", {}).get("status") != "not_covered":
        fails.append(f"json framework mapped wrong: {js}")
    if js.get("J-3", {}).get("suggested") != ["SA-PY-03-001"]:
        fails.append("json framework: controls field not shown as suggested")
    if len(fws.get("iso27001", {})) < 20:
        fails.append("built-in iso27001 not parsed")
    tags = {t for x in json.loads((tmp / "comp.sarif").read_text(encoding="utf-8"))["runs"][0]["results"]
            for t in x.get("properties", {}).get("tags", [])}
    if not {"compliance/mine/MY-1", "compliance/mine-json/J-3"} <= tags:
        fails.append(f"sarif: compliance tags missing: {tags}")
    if run(SAMPLE, tmp / "x.html", "--compliance", "no-such-framework").returncode == 0:
        fails.append("unknown framework accepted")
    return fails


def broken(change):
    data = copy.deepcopy(SAMPLE)
    change(data)
    return data


BAD = [
    ("chain step that is not a finding", lambda d: d["chains"][0]["steps"].append("NOPE")),
    ("chain step that is refuted", lambda d: d["chains"][0]["steps"].append("SA-PY-01-001")),
    ("chain with one step", lambda d: d["chains"][0].update(steps=["SA-API-01-001"])),
    ("confirmed without severity", lambda d: d["findings"][0].pop("severity")),
    ("unknown verdict", lambda d: d["findings"][0].update(verdict="maybe")),
    ("duplicate id", lambda d: d["findings"].append(d["findings"][0])),
    ("no findings list", lambda d: d.pop("findings")),
    ("cwe not in CWE-n form", lambda d: d["findings"][0].update(cwe="CWE-639 (IDOR)")),
    ("cvss not a 4.0 vector", lambda d: d["findings"][0].update(cvss="8.7")),
    ("unknown severity on an unproven finding", lambda d: d["findings"][2].update(severity="urgent")),
    ("controls not a map of lists", lambda d: d["findings"][0].update(controls={"nis2": "(i)"})),
]

SCHEMA_BLIND = {"chain step that is not a finding", "chain step that is refuted", "duplicate id"}


def main() -> int:
    failures = []
    with tempfile.TemporaryDirectory() as tmp:
        out = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else Path(tmp) / "dashboard.html"
        r = run(SAMPLE, Path(tmp) / "good.html")
        html = (Path(tmp) / "good.html").read_text(encoding="utf-8") if r.returncode == 0 else ""
        if r.returncode != 0:
            failures.append(f"valid sample rejected: {r.stderr}")
        elif "<script>alert(1)" in html or "SA-API-01-001" not in html:
            failures.append("sample output is missing data or contains unescaped markup")
        elif len(sys.argv) > 1:
            out.write_text(html, encoding="utf-8")
        if errs := schema_errors(SAMPLE):
            failures.append(f"schema rejects the valid sample: {errs}")
        for name, change in BAD:
            data = broken(change)
            if run(data, Path(tmp) / "bad.html").returncode == 0:
                failures.append(f"accepted: {name}")
            # the schema cannot check chain steps against finding ids or duplicate ids
            if name not in SCHEMA_BLIND and not schema_errors(data):
                failures.append(f"schema accepted: {name}")
        failures += sarif_failures(Path(tmp))
        failures += compliance_failures(Path(tmp))
    for f in failures:
        print(f"FAIL {f}")
    total = 4 + 2 * len(BAD) - len(SCHEMA_BLIND)  # sample, schema sample, sarif, compliance
    print(f"{total - len(failures)}/{total} dashboard tests passed" if not failures else f"{len(failures)} failure(s)")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
