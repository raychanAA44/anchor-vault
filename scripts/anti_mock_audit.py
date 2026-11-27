#!/usr/bin/env python3
"""Anti-Mock & Empty-Stub Audit for Anchor Vault (Rust / Svelte / TS / Python)."""

from __future__ import annotations

import argparse
import json
import os
import pathlib
import re
import sys

if sys.stdout and hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")

WORKSPACE_ROOT = pathlib.Path(__file__).resolve().parent.parent
SCAN_DIRS = ("src-tauri/src", "src", "packages", "tests")
RUST_STUB_RE = re.compile(r"\b(?:unimplemented!|todo!)\s*\(")
PY_BARE_EXCEPT_RE = re.compile(r"^\s*except\s*(?:Exception\s*)?:\s*(?:pass|\.\.\.)\s*$")
MOCK_IMPORT_RE = re.compile(r"\b(?:unittest\.mock|MagicMock|monkeypatch|vi\.mock|jest\.mock)\b")


def audit_project(project_root: pathlib.Path) -> tuple[int, dict]:
    findings: list[dict] = []
    scanned = 0

    for rel_dir in SCAN_DIRS:
        base = project_root / rel_dir
        if not base.is_dir():
            continue
        is_test_tree = rel_dir == "tests"
        for fp in sorted(base.rglob("*")):
            if not fp.is_file() or fp.suffix.lower() not in (".rs", ".ts", ".js", ".svelte", ".py"):
                continue
            if "node_modules" in fp.parts or "target" in fp.parts:
                continue
            scanned += 1
            rel = fp.relative_to(project_root).as_posix()
            in_rust_tests = False
            for lineno, line in enumerate(fp.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
                if "#[cfg(test)]" in line:
                    in_rust_tests = True
                if "# MOCK-OK:" in line or "// MOCK-OK:" in line:
                    continue
                if fp.suffix == ".rs" and not in_rust_tests and RUST_STUB_RE.search(line):
                    findings.append({"file": rel, "line": lineno, "kind": "rust_stub", "text": line.strip()[:100]})
                if fp.suffix == ".py" and PY_BARE_EXCEPT_RE.match(line):
                    findings.append({"file": rel, "line": lineno, "kind": "swallowed_exception", "text": line.strip()[:100]})
                if is_test_tree and MOCK_IMPORT_RE.search(line):
                    findings.append({"file": rel, "line": lineno, "kind": "unannotated_acceptance_mock", "text": line.strip()[:100]})

    ok = len(findings) == 0
    return (0 if ok else 1), {"ok": ok, "scanned_app_files": scanned, "findings": findings}


def main() -> int:
    p = argparse.ArgumentParser(description="Anti-mock and empty-stub scanner")
    p.add_argument("--project", default=str(WORKSPACE_ROOT))
    p.add_argument("--json", action="store_true")
    args = p.parse_args()

    rc, rep = audit_project(pathlib.Path(args.project))
    if args.json:
        print(json.dumps(rep, ensure_ascii=False, indent=2))
    else:
        status = "PASS" if rep["ok"] else "FAIL"
        print(f"[{status}] anti_mock_audit: scanned={rep['scanned_app_files']} findings={len(rep['findings'])}")
        for f in rep["findings"]:
            print(f"  {f['file']}:{f['line']} [{f['kind']}] {f['text']}")
    return rc


if __name__ == "__main__":
    raise SystemExit(main())
