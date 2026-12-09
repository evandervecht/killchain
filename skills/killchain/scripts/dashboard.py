#!/usr/bin/env python3
# /// script
# requires-python = ">=3.10"
# dependencies = []
# ///
"""Turn an audit's findings.json into one self-contained dashboard.html.

Usage: dashboard.py findings.json [dashboard.html] [--sarif] [--compliance nis2,iso27001,./mine.md]

--sarif also writes findings.sarif (SARIF 2.1.0) next to findings.json, for GitHub code
scanning, DefectDojo and other platforms.
--compliance adds a view per framework: controls with findings, controls with mapped checks
and no findings, and controls a code scan cannot cover. A name loads
references/compliance-<name>.md; a path loads your own framework: a .md file in the same table
format, or a .json file {"title": ..., "controls": [{"control", "title", "section", "checkpoints", "coverage"}]}. The file format is described in
references/finding-verification.md and references/findings.schema.json.
Finding text comes from the audited code, so it is untrusted: it is embedded
as escaped JSON and rendered with textContent only, never as HTML.
"""
import json
import re
import sys
from pathlib import Path

VERDICTS = ("confirmed", "unproven", "hardening", "refuted")
SEVERITIES = ("critical", "high", "medium", "low")


def validate(data) -> list[str]:
    if not isinstance(data, dict) or not isinstance(data.get("findings"), list):
        return ["top level must be an object with a 'findings' list"]
    errs = []
    verdicts = {}
    for i, f in enumerate(data["findings"]):
        if not isinstance(f, dict):
            errs.append(f"findings[{i}]: must be an object")
            continue
        fid = f.get("id") or f"findings[{i}]"
        for key in ("id", "class", "location", "verdict"):
            if not isinstance(f.get(key), str) or not f[key]:
                errs.append(f"{fid}: missing '{key}'")
        if f.get("verdict") not in VERDICTS:
            errs.append(f"{fid}: verdict must be one of {', '.join(VERDICTS)}")
        if f.get("verdict") == "confirmed" and f.get("severity") not in SEVERITIES:
            errs.append(f"{fid}: confirmed needs severity ({', '.join(SEVERITIES)})")
        # the same field rules as references/findings.schema.json
        if "severity" in f and f["severity"] not in SEVERITIES:
            errs.append(f"{fid}: severity must be one of {', '.join(SEVERITIES)}")
        if "cwe" in f and not re.fullmatch(r"CWE-[0-9]+", str(f["cwe"])):
            errs.append(f"{fid}: cwe must look like CWE-79")
        if "cvss" in f and not str(f["cvss"]).startswith("CVSS:4.0/"):
            errs.append(f"{fid}: cvss must be a CVSS:4.0/ vector")
        ctl = f.get("controls")
        if ctl is not None and not (isinstance(ctl, dict) and all(
                isinstance(v, list) and all(isinstance(x, str) for x in v) for v in ctl.values())):
            errs.append(f"{fid}: controls must map a framework name to a list of control ids")
        if fid in verdicts:
            errs.append(f"{fid}: duplicate id")
        verdicts[fid] = f.get("verdict")

    chains = data.get("chains", [])
    if not isinstance(chains, list):
        return errs + ["'chains' must be a list"]
    for i, c in enumerate(chains):
        if not isinstance(c, dict):
            errs.append(f"chains[{i}]: must be an object")
            continue
        cid = c.get("id") or f"chains[{i}]"
        for key in ("id", "title", "impact"):
            if not isinstance(c.get(key), str) or not c[key]:
                errs.append(f"{cid}: missing '{key}'")
        if c.get("severity") not in SEVERITIES:
            errs.append(f"{cid}: severity must be one of {', '.join(SEVERITIES)}")
        steps = c.get("steps")
        if not isinstance(steps, list) or len(steps) < 2:
            errs.append(f"{cid}: a chain needs at least two steps")
            continue
        for s in steps:
            if s not in verdicts:
                errs.append(f"{cid}: step '{s}' is not a finding id")
            elif verdicts[s] == "refuted":
                errs.append(f"{cid}: step '{s}' is refuted and cannot be part of a chain")
    return errs


def render(data) -> str:
    # Escape <, > and & so nothing in the data can end the script element.
    blob = json.dumps(data).replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")
    return PAGE.replace("__DATA__", blob)


REFERENCES = Path(__file__).resolve().parent.parent / "references"
CHECK_ID = re.compile(r"\b(?:SA|LIVE)-[A-Z0-9]+(?:-[A-Z0-9]+)*\b")
CHECK_RANGE = re.compile(r"\b(SA-(?:[A-Z0-9]+-)*?)(\d+)\s+(?:to|through)\s+(?:SA-(?:[A-Z0-9]+-)*?)?(\d+)\b")
COVERAGE = re.compile(r"\*\*(Full|Partial|Supporting|Good|Excellent|Low|None|N/A|Procedural)\*\*", re.I)
NOT_COVERED = {"n/a", "none", "procedural"}


def framework_file(spec: str) -> Path:
    """A bare name is a built-in framework; anything that looks like a path is the user's own file."""
    if spec.endswith((".md", ".json")) or "/" in spec or "\\" in spec:
        return Path(spec)
    if not re.fullmatch(r"[a-z0-9][a-z0-9-]*", spec):
        raise ValueError(f"unknown framework name: {spec}")
    return REFERENCES / f"compliance-{spec}.md"


def parse_framework(text: str) -> list[dict]:
    """Every markdown table row is a control: first cell the control, second the title when the
    row has 4+ cells, checkpoint IDs anywhere in the row (ranges like SA-04 to SA-06 expand),
    coverage as **Full|Partial|Supporting|N/A|...**. Header and separator rows are skipped."""
    lines, rows, section = text.splitlines(), [], ""
    sep = lambda ln: "-" in ln and re.fullmatch(r"[|\s:-]+", ln.strip()) is not None
    for i, line in enumerate(lines):
        if line.startswith("#"):
            section = line.lstrip("#").strip()
            continue
        nxt = lines[i + 1] if i + 1 < len(lines) else ""
        if not line.startswith("|") or sep(line) or sep(nxt):
            continue
        cells = [c.replace("**", "").strip() for c in line.strip().strip("|").split("|")]
        ids = set(CHECK_ID.findall(line))
        for prefix, a, b in CHECK_RANGE.findall(line):
            ids |= {f"{prefix}{n:0{len(a)}d}" for n in range(int(a), int(b) + 1)}
        cov = COVERAGE.search(line)
        coverage = cov.group(1) if cov else ""
        rows.append({
            "section": section, "control": cells[0], "title": cells[1] if len(cells) > 3 else "",
            "coverage": coverage, "checkpoints": sorted(ids),
            "status": "not_covered" if not ids or coverage.lower() in NOT_COVERED else "evidence",
        })
    return rows


def parse_json_framework(fw) -> tuple[str, list[dict]]:
    """{"title": ..., "controls": [{"control", "title"?, "section"?, "checkpoints": [...], "coverage"?}]}"""
    if not isinstance(fw, dict) or not isinstance(fw.get("controls"), list):
        raise ValueError('a JSON framework needs {"controls": [...]}')
    rows = []
    for c in fw["controls"]:
        ids = c.get("checkpoints", []) if isinstance(c, dict) else None
        if not isinstance(c, dict) or not isinstance(c.get("control"), str) or not isinstance(ids, list)                 or not all(isinstance(x, str) for x in ids):
            raise ValueError(f"control needs a string control and a list of checkpoint ids: {c}")
        coverage = str(c.get("coverage", ""))
        rows.append({
            "section": str(c.get("section", "")), "control": c["control"], "title": str(c.get("title", "")),
            "coverage": coverage, "checkpoints": sorted(set(ids)),
            "status": "not_covered" if not ids or coverage.lower() in NOT_COVERED else "evidence",
        })
    return str(fw.get("title", "")), rows


def checkpoint_of(f: dict) -> str:
    return f.get("checkpoint") or re.sub(r"-\d+$", "", f["id"])


def compliance(data: dict, specs: list[str]) -> list[dict]:
    """Match each framework's controls to the findings: by checkpoint from the mapping table, or
    by a control the record names itself in `controls` (marked suggested)."""
    live = [f for f in data["findings"] if f["verdict"] != "refuted"]
    out = []
    for spec in specs:
        path = framework_file(spec)
        text = path.read_text(encoding="utf-8")
        name = path.stem.removeprefix("compliance-")
        if path.suffix == ".json":
            title, rows = parse_json_framework(json.loads(text))
            title = title or name
        else:
            title = next((ln.lstrip("#").strip() for ln in text.splitlines() if ln.startswith("# ")), name)
            rows = parse_framework(text)
        for r in rows:
            r["findings"] = [f["id"] for f in live if checkpoint_of(f) in r["checkpoints"]]
            r["suggested"] = [f["id"] for f in live if f["id"] not in r["findings"]
                              and r["control"] in f.get("controls", {}).get(name, [])]
        out.append({"name": name, "title": title, "controls": rows})
    return out


LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note"}
# GitHub code scanning reads rule.properties["security-severity"] as a CVSS-like score
SCORE = {"critical": 9.5, "high": 8.0, "medium": 5.5, "low": 2.0}
LOCATION = re.compile(r"^(.+?):(\d+)(?:-(\d+))?(?::\d+)?$")


def to_sarif(data) -> dict:
    """Refuted records are left out: they are not findings."""
    rules, results = {}, []
    for f in data["findings"]:
        if f["verdict"] == "refuted":
            continue
        rid = f.get("checkpoint") or f["id"]
        rule = rules.setdefault(rid, {"id": rid, "name": f["class"], "shortDescription": {"text": f["class"]},
                                      "properties": {"tags": ["security"]}})
        if f.get("cwe") and f["cwe"] not in rule["properties"]["tags"]:
            rule["properties"]["tags"].append(f["cwe"])
        sev = f.get("severity") if f["verdict"] == "confirmed" else None
        if sev:
            rule["properties"]["security-severity"] = str(max(SCORE[sev], float(rule["properties"].get("security-severity", 0))))
        # file:line, file:line-end or file:line:col; anything else is a file only
        m = LOCATION.match(f["location"])
        path = m.group(1) if m else f["location"]
        loc = {"physicalLocation": {"artifactLocation": {"uri": path.replace("\\", "/")}}}
        if m:
            region = {"startLine": int(m.group(2))}
            if m.group(3):
                region["endLine"] = int(m.group(3))
            loc["physicalLocation"]["region"] = region
        why = f.get("impact") or f.get("open_fact") or f.get("defeated_by") or f["class"]
        tags = sorted({f"compliance/{fw['name']}/{r['control']}" for fw in data.get("compliance", [])
                       for r in fw["controls"] if f["id"] in r["findings"] + r["suggested"]})
        results.append({
            "ruleId": rid,
            "level": LEVEL[sev] if sev else ("warning" if f["verdict"] == "unproven" else "note"),
            "message": {"text": f"{f['class']} ({f['verdict']}): {why}"},
            "locations": [loc],
            "partialFingerprints": {"killchainFindingId": f["id"]},
            "properties": {**{k: f[k] for k in ("verdict", "severity", "cwe", "cvss", "trace", "fix") if k in f},
                           **({"tags": tags} if tags else {})},
        })
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "killchain", "informationUri": "https://github.com/evandervecht/killchain",
                                "rules": list(rules.values())}},
            "results": results,
            "properties": {k: data[k] for k in ("target", "date", "commit", "chains") if k in data},
        }],
    }


def main(argv: list[str]) -> int:
    sarif = "--sarif" in argv
    argv = [a for a in argv if a != "--sarif"]
    specs = []
    if "--compliance" in argv:
        i = argv.index("--compliance")
        if i + 1 >= len(argv):
            print("--compliance needs a comma-separated list of frameworks", file=sys.stderr)
            return 2
        specs = [x for x in argv[i + 1].split(",") if x]
        argv = argv[:i] + argv[i + 2:]
    if len(argv) not in (2, 3):
        print(__doc__.strip(), file=sys.stderr)
        return 2
    src = Path(argv[1])
    out = Path(argv[2]) if len(argv) == 3 else src.with_name("dashboard.html")
    try:
        data = json.loads(src.read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        print(f"{src}: {e}", file=sys.stderr)
        return 1
    errs = validate(data)
    if errs:
        print("\n".join(errs), file=sys.stderr)
        return 1
    try:
        if specs:
            data["compliance"] = compliance(data, specs)
    except (OSError, ValueError) as e:
        print(f"--compliance: {e}", file=sys.stderr)
        return 1
    out.write_text(render(data), encoding="utf-8")
    print(out)
    if sarif:
        sarif_out = src.with_suffix(".sarif")
        sarif_out.write_text(json.dumps(to_sarif(data), indent=2), encoding="utf-8")
        print(sarif_out)
    return 0


PAGE = r"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'">
<title>Security audit</title>
<style>
:root{--bg:#f6f7f9;--card:#fff;--ink:#1a1f2b;--mute:#5d6678;--line:#dfe3ea;--critical:#b3261e;--high:#b9500a;--medium:#7d6300;--low:#2c6e49;--accent:#3b5bdb}
@media(prefers-color-scheme:dark){:root{--bg:#12151c;--card:#1b202b;--ink:#e8ebf1;--mute:#9aa4b8;--line:#2c3443;--critical:#ff8a80;--high:#ffb074;--medium:#e6c74c;--low:#7fd1a0;--accent:#91a7ff}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.5 system-ui,sans-serif}
main{max-width:1100px;margin:0 auto;padding:24px 16px 64px}
h1{font-size:24px;margin:0}
h2{font-size:18px;margin:36px 0 12px}
.meta,.mute{color:var(--mute)}
code{font:13px ui-monospace,Consolas,monospace;overflow-wrap:anywhere}
.tiles{display:grid;grid-template-columns:repeat(auto-fit,minmax(130px,1fr));gap:12px;margin-top:20px}
.tile,.chain,details{background:var(--card);border:1px solid var(--line);border-radius:10px}
.tile{padding:14px 16px}
.tile b{display:block;font-size:28px;line-height:1.1}
.sev{display:flex;flex-wrap:wrap;gap:8px;margin-top:12px}
.badge{display:inline-block;border:1px solid currentColor;border-radius:999px;padding:0 8px;font-size:12px;font-weight:600;white-space:nowrap;color:var(--mute)}
.critical{color:var(--critical)}.high{color:var(--high)}.medium{color:var(--medium)}.low{color:var(--low)}
.confirmed{color:var(--critical)}.unproven,.potential{color:var(--medium)}.hardening{color:var(--accent)}
.chain{padding:16px;margin-bottom:12px}
.chain header{display:flex;flex-wrap:wrap;gap:8px;align-items:center;margin-bottom:12px}
.steps{display:flex;flex-wrap:wrap;gap:8px;align-items:stretch}
.step{flex:1 1 170px;max-width:260px;border:1px solid var(--line);border-radius:8px;padding:10px;color:inherit;text-decoration:none;display:flex;flex-direction:column;gap:4px}
a.step:hover{border-color:var(--accent)}
.goal{border-color:currentColor}
.arrow{align-self:center;color:var(--mute);font-size:20px}
small{color:var(--mute);font-size:12px;text-transform:uppercase;letter-spacing:.04em}
.controls{display:flex;flex-wrap:wrap;gap:8px;margin-bottom:12px}
button,input{font:inherit;color:inherit;background:var(--card);border:1px solid var(--line);border-radius:8px;padding:6px 12px}
button{cursor:pointer}
button[aria-pressed=true]{border-color:var(--accent);color:var(--accent)}
input{flex:1 1 200px}
details{margin-bottom:8px}
summary{cursor:pointer;padding:10px 14px;display:flex;flex-wrap:wrap;gap:8px;align-items:center}
.body{padding:4px 14px 14px;border-top:1px solid var(--line)}
dt{color:var(--mute);font-size:12px;text-transform:uppercase;letter-spacing:.04em;margin-top:12px}
dd{margin:2px 0 0}
ol{margin:0;padding-left:20px}
ul.body{list-style:none;margin:0}
ul.body li{display:flex;flex-wrap:wrap;gap:6px;align-items:center;padding-top:10px}
ul.body a{text-decoration:none}
</style>
</head>
<body>
<main id="app"></main>
<script id="data" type="application/json">__DATA__</script>
<script>
const D = JSON.parse(document.getElementById('data').textContent);
const F = D.findings, C = D.chains || [];
const VERDICTS = ['confirmed', 'unproven', 'hardening', 'refuted'];
const SEVERITIES = ['critical', 'high', 'medium', 'low'];
const byId = Object.fromEntries(F.map(f => [f.id, f]));
const inChain = {};
C.forEach(c => c.steps.forEach(s => (inChain[s] = inChain[s] || []).push(c.id)));
const list = v => [].concat(v || []);

// Builds elements from text nodes only; finding text is never parsed as HTML.
function h(tag, attrs, ...kids) {
  const e = document.createElement(tag);
  for (const k in attrs || {}) {
    if (k.startsWith('on')) e.addEventListener(k.slice(2), attrs[k]);
    else e.setAttribute(k, attrs[k]);
  }
  e.append(...kids.flat().filter(k => k != null && k !== false));
  return e;
}
const badge = (text, cls) => h('span', {class: 'badge ' + (cls || text)}, text);
const count = (arr, key, val) => arr.filter(x => x[key] === val).length;
const rank = f => VERDICTS.indexOf(f.verdict) * 10 + (SEVERITIES.indexOf(f.severity) + 5) % 5;

const app = document.getElementById('app');
document.title = 'Security audit: ' + (D.target || 'report');
app.append(
  h('h1', null, document.title),
  h('p', {class: 'meta'}, [D.date, D.commit && 'commit ' + D.commit].filter(Boolean).join(' · ')),
  h('div', {class: 'tiles'},
    VERDICTS.map(v => h('div', {class: 'tile'}, h('b', null, String(count(F, 'verdict', v))), v)),
    h('div', {class: 'tile'}, h('b', null, String(C.length)), 'attack chains')),
  h('div', {class: 'sev'}, h('span', {class: 'mute'}, 'Confirmed by severity:'),
    SEVERITIES.map(s => badge(count(F.filter(f => f.verdict === 'confirmed'), 'severity', s) + ' ' + s, s)))
);

function show(id) {
  const el = document.getElementById('f-' + id);
  if (el) { el.hidden = false; el.open = true; }
}

if (C.length) {
  app.append(h('h2', null, 'Attack chains'));
  for (const c of C) {
    const status = c.steps.every(s => byId[s].verdict === 'confirmed') ? 'confirmed' : 'potential';
    const steps = [];
    c.steps.forEach((s, i) => {
      const f = byId[s];
      steps.push(
        h('a', {class: 'step', href: '#f-' + s, onclick: () => show(s)},
          h('small', null, 'Step ' + (i + 1)), h('strong', null, f.class),
          h('code', null, f.location), h('span', null, badge(f.verdict))),
        h('span', {class: 'arrow', 'aria-hidden': 'true'}, '→'));
    });
    steps.push(h('div', {class: 'step goal ' + c.severity}, h('small', null, 'Result'), c.impact));
    app.append(h('section', {class: 'chain'},
      h('header', null, h('code', null, c.id), h('strong', null, c.title),
        badge(c.severity), badge(status === 'confirmed' ? 'all steps confirmed' : 'potential', status)),
      h('div', {class: 'steps'}, steps)));
  }
}

for (const fw of list(D.compliance)) {
  const hit = fw.controls.filter(c => c.findings.length || c.suggested.length);
  const quiet = fw.controls.filter(c => !hit.includes(c) && c.status === 'evidence');
  const out = fw.controls.filter(c => !hit.includes(c) && c.status === 'not_covered');
  const row = c => h('li', null,
    h('code', null, c.control), c.title || c.section, c.coverage && badge(c.coverage, 'mute'),
    c.findings.map(id => h('a', {href: '#f-' + id, onclick: () => show(id)}, badge(id, byId[id].severity || byId[id].verdict))),
    c.suggested.map(id => h('a', {href: '#f-' + id, onclick: () => show(id)}, badge(id + ' (suggested)', 'potential'))));
  const group = (label, items, open) => items.length && h('details', open ? {open: ''} : null,
    h('summary', null, h('strong', null, label + ' (' + items.length + ')')),
    h('ul', {class: 'body'}, items.map(row)));
  app.append(h('h2', null, 'Compliance: ' + fw.title),
    h('p', {class: 'mute'}, 'Evidence from code scanning for an assessment, not a certification. Controls come from ' + fw.name + '.'),
    group('Controls with findings', hit, true),
    group('Mapped checks, no findings in this audit', quiet, false),
    group('Not covered by code scanning', out, false));
}

app.append(h('h2', null, 'Findings'));
let verdict = '', query = '';
const rows = [];
function apply() {
  for (const r of rows) r.el.hidden = (verdict && r.f.verdict !== verdict) || (query && !r.text.includes(query));
  for (const b of buttons) b.setAttribute('aria-pressed', String(b.dataset.v === verdict));
}
const buttons = ['', ...VERDICTS].map(v => h('button', {
  'data-v': v, onclick: () => { verdict = v; apply(); }
}, v ? v + ' (' + count(F, 'verdict', v) + ')' : 'all (' + F.length + ')'));
app.append(h('div', {class: 'controls'}, buttons,
  h('input', {type: 'search', placeholder: 'Filter by text', 'aria-label': 'Filter findings by text',
    oninput: e => { query = e.target.value.toLowerCase(); apply(); }})));

const field = (label, value) => value && [h('dt', null, label), h('dd', null, value)];
for (const f of [...F].sort((a, b) => rank(a) - rank(b))) {
  const el = h('details', {id: 'f-' + f.id},
    h('summary', null,
      f.severity && badge(f.severity), h('code', null, f.id), h('strong', null, f.class),
      h('code', {class: 'mute'}, f.location), badge(f.verdict),
      list(inChain[f.id]).map(c => badge('chain ' + c, 'hardening'))),
    h('dl', {class: 'body'},
      field('Impact', f.impact),
      field('Preconditions', f.preconditions),
      list(f.trace).length && field('Trace', h('ol', null, list(f.trace).map(t => h('li', null, h('code', null, t))))),
      field('Fix', f.fix),
      field('Defeated by', f.defeated_by),
      field('Open fact', f.open_fact),
      field('CWE', f.cwe),
      field('CVSS', f.cvss && h('code', null, f.cvss)),
      field('Checkpoint', f.checkpoint),
      f.controls && field('Controls (suggested)', Object.entries(f.controls).map(([k, v]) => k + ': ' + v.join(', ')).join('; '))));
  rows.push({el, f, text: JSON.stringify(f).toLowerCase()});
  app.append(el);
}
if (!F.length) app.append(h('p', {class: 'mute'}, 'No findings recorded.'));
apply();
if (location.hash.startsWith('#f-')) show(decodeURIComponent(location.hash.slice(3)));
</script>
</body>
</html>
"""

if __name__ == "__main__":
    sys.exit(main(sys.argv))
