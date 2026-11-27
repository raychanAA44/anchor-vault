#!/usr/bin/env python3
"""Anchor Vault (mm) L0/Merge E2E & Contract Integrity Sanity Gate."""

from __future__ import annotations

import argparse
import json
import pathlib
import shutil
import subprocess
import sys

if sys.stdout and hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")

WORKSPACE_ROOT = pathlib.Path(__file__).resolve().parent.parent


def check_fixture_integrity(repo_root: pathlib.Path) -> tuple[bool, dict]:
    fixture = repo_root / "schemas" / "fixtures" / "mock_vault_v01.json"
    schema = repo_root / "schemas" / "graph.schema.json"
    if not fixture.is_file() and not schema.is_file():
        return True, {"status": "pre_wo_001", "detail": "schemas/graph.schema.json not yet created"}
    if not (fixture.is_file() and schema.is_file()):
        return False, {"status": "incomplete", "detail": "Both schemas/graph.schema.json and mock_vault_v01.json must exist"}

    json.loads(schema.read_text(encoding="utf-8"))
    doc = json.loads(fixture.read_text(encoding="utf-8"))
    nodes = {n["id"]: n for n in doc.get("nodes", [])}
    errors: list[str] = []
    for edge in doc.get("edges", []):
        if edge.get("source_hub_id") not in nodes:
            errors.append(f"edge {edge.get('id')}: missing source_hub_id {edge.get('source_hub_id')}")
        plat = nodes.get(edge.get("platform_id"))
        if not plat or plat.get("type") != "platform":
            errors.append(f"edge {edge.get('id')}: invalid platform_id {edge.get('platform_id')}")
        for aid in edge.get("linked_asset_ids", []):
            if aid not in nodes:
                errors.append(f"edge {edge.get('id')}: missing linked_asset_id {aid}")
    return len(errors) == 0, {"status": "checked", "nodes": len(nodes), "edges": len(doc.get("edges", [])), "errors": errors}


def run_e2e_gate(repo_root: pathlib.Path) -> tuple[int, dict]:
    checks: dict[str, dict] = {}
    ok_all = True

    # 1. Fixture & Schema integrity (if WO-001 landed)
    ok_fix, rep_fix = check_fixture_integrity(repo_root)
    checks["fixtures"] = {"ok": ok_fix, **rep_fix}
    if not ok_fix:
        ok_all = False

    # 2. Rust cargo test (if src-tauri/Cargo.toml exists)
    cargo_toml = repo_root / "src-tauri" / "Cargo.toml"
    if cargo_toml.is_file():
        cargo_bin = shutil.which("cargo")
        if not cargo_bin:
            checks["cargo_test"] = {"ok": False, "error": "cargo not installed on PATH"}
            ok_all = False
        else:
            p = subprocess.run(
                [cargo_bin, "test", "--manifest-path", str(cargo_toml)],
                cwd=str(repo_root),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                check=False,
            )
            checks["cargo_test"] = {"ok": p.returncode == 0, "rc": p.returncode, "tail": (p.stdout + p.stderr).splitlines()[-15:]}
            if p.returncode != 0:
                ok_all = False
    else:
        checks["cargo_test"] = {"ok": True, "status": "pre_wo_001"}

    # 3. Frontend check (if package.json exists)
    pkg_json = repo_root / "package.json"
    if pkg_json.is_file():
        pkg = json.loads(pkg_json.read_text(encoding="utf-8"))
        scripts = pkg.get("scripts") or {}
        if "check" in scripts:
            pnpm_bin = shutil.which("pnpm") or "pnpm"
            p = subprocess.run(
                [pnpm_bin, "check"],
                cwd=str(repo_root),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                check=False,
            )
            checks["svelte_check"] = {"ok": p.returncode == 0, "rc": p.returncode, "tail": (p.stdout + p.stderr).splitlines()[-15:]}
            if p.returncode != 0:
                ok_all = False
    else:
        checks["svelte_check"] = {"ok": True, "status": "pre_wo_001"}

    return (0 if ok_all else 1), {"ok": ok_all, "checks": checks}


def main() -> int:
    p = argparse.ArgumentParser(description="Anchor Vault E2E sanity gate")
    p.add_argument("--repo", default=str(WORKSPACE_ROOT))
    p.add_argument("--json", action="store_true")
    args = p.parse_args()

    rc, rep = run_e2e_gate(pathlib.Path(args.repo))
    if args.json:
        print(json.dumps(rep, ensure_ascii=False, indent=2))
    else:
        print(f"[{'PASS' if rep['ok'] else 'FAIL'}] gate_e2e_zero_arg: {json.dumps(rep['checks'], ensure_ascii=False)}")
    return rc


if __name__ == "__main__":
    raise SystemExit(main())
