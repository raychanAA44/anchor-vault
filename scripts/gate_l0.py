#!/usr/bin/env python3
"""Deterministic L0 Physical Gate: Freeze/Redline + Tier Boundary + Contract Hash + Anti-Mock + Syntax/Tests."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import pathlib
import py_compile
import subprocess
import sys

SCRIPTS_DIR = pathlib.Path(__file__).resolve().parent
WORKSPACE_ROOT = SCRIPTS_DIR.parent

if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from verify_freeze_list import FROZEN_FILES


def sha256_file(path: pathlib.Path) -> str:
    return "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest()


def run_l0_gate(
    repo_root: pathlib.Path,
    tier: str = "feature",
    modified_files: list[str] | None = None,
    spec_path: pathlib.Path | None = None,
    boss_freeze_token: str | None = None,
    pytest_targets: list[str] | None = None,
    skip_tests: bool = False,
) -> tuple[int, dict]:
    checks: dict[str, dict] = {}
    overall_ok = True
    exit_code = 0

    norm_files = [f.replace("\\", "/").removeprefix("./") for f in (modified_files or [])]

    # 1. Spec consistency & contract hash
    if spec_path and spec_path.is_file():
        spec = json.loads(spec_path.read_text(encoding="utf-8"))
        if not norm_files:
            norm_files = [f.replace("\\", "/").removeprefix("./") for f in spec.get("write_scope_lock", [])]
        if not boss_freeze_token:
            boss_freeze_token = spec.get("boss_freeze_override_token")
        cref = spec.get("contract_ref")
        chash = spec.get("contract_hash")
        if cref and chash:
            cpath = WORKSPACE_ROOT / cref
            if not cpath.is_file():
                cpath = repo_root / cref
            if not cpath.is_file():
                checks["contract_hash"] = {"ok": False, "error": f"missing contract {cref}"}
                overall_ok = False
                exit_code = 1
            else:
                actual = sha256_file(cpath)
                match = actual == chash or actual.startswith(chash)
                checks["contract_hash"] = {"ok": match, "expected": chash, "actual": actual}
                if not match:
                    overall_ok = False
                    exit_code = 1

    # 2. Tier boundary check (L1 micro <= 2 files, zero contracts, zero frozen touch)
    touched_frozen = [f for f in norm_files if f in FROZEN_FILES]
    if tier == "micro":
        contract_touch = [
            f for f in norm_files
            if f.startswith("contracts/") or f.startswith("schemas/") or f.endswith(".contract.json")
        ]
        if len(norm_files) > 2 or contract_touch or touched_frozen:
            checks["tier_boundary"] = {
                "ok": False,
                "error": "TIER_UPGRADE_REQUIRED",
                "file_count": len(norm_files),
                "contract_touch": contract_touch,
                "frozen_touch": touched_frozen,
            }
            overall_ok = False
            exit_code = 2
        else:
            checks["tier_boundary"] = {"ok": True, "tier": "micro", "file_count": len(norm_files)}
    else:
        if touched_frozen and not (tier == "arch" and boss_freeze_token):
            checks["freeze_write_guard"] = {
                "ok": False,
                "error": "FREEZE_VIOLATION",
                "touched_frozen": touched_frozen,
            }
            overall_ok = False
            exit_code = 2
        else:
            checks["freeze_write_guard"] = {"ok": True, "touched_frozen": touched_frozen}

    # 3. Repo freeze & redline script (if present)
    freeze_script = repo_root / "scripts" / "verify_freeze_list.py"
    if freeze_script.is_file():
        proc = subprocess.run(
            [sys.executable, "-X", "utf8", str(freeze_script), "--repo", str(repo_root), "--json"],
            cwd=str(repo_root),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
        checks["freeze_and_redlines"] = {"ok": proc.returncode == 0, "rc": proc.returncode, "out": (proc.stdout or proc.stderr)[:600]}
        if proc.returncode != 0:
            overall_ok = False
            exit_code = exit_code or 1

    # 4. Anti-mock audit (if present)
    mock_script = repo_root / "scripts" / "anti_mock_audit.py"
    if mock_script.is_file():
        proc = subprocess.run(
            [sys.executable, "-X", "utf8", str(mock_script), "--project", str(repo_root), "--json"],
            cwd=str(repo_root),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
        checks["anti_mock"] = {"ok": proc.returncode == 0, "rc": proc.returncode, "out": (proc.stdout or proc.stderr)[:600]}
        if proc.returncode != 0:
            overall_ok = False
            exit_code = exit_code or 1

    # 5. Syntax / py_compile check on modified Python files
    compile_errors: list[str] = []
    for rel in norm_files:
        if rel.endswith(".py"):
            target = repo_root / rel
            if target.is_file():
                try:
                    py_compile.compile(str(target), doraise=True)
                except py_compile.PyCompileError as exc:
                    compile_errors.append(f"{rel}: {exc}")
    checks["py_compile"] = {"ok": len(compile_errors) == 0, "errors": compile_errors}
    if compile_errors:
        overall_ok = False
        exit_code = exit_code or 1

    # 6. Targeted tests
    if not skip_tests and pytest_targets:
        env = {**os.environ, "PYTHONIOENCODING": "utf-8", "PYTHONUTF8": "1"}
        proc = subprocess.run(
            [sys.executable, "-X", "utf8", "-m", "pytest", *pytest_targets, "-q", "-W", "error::SyntaxWarning"],
            cwd=str(repo_root),
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
        out = ((proc.stdout or "") + "\n" + (proc.stderr or "")).strip()
        tail = "\n".join(out.splitlines()[-20:])
        checks["pytest"] = {"ok": proc.returncode == 0, "rc": proc.returncode, "tail": tail}
        if proc.returncode != 0:
            overall_ok = False
            exit_code = exit_code or 1

    return exit_code, {"ok": overall_ok, "exit_code": exit_code, "tier": tier, "files": norm_files, "checks": checks}


def main() -> int:
    p = argparse.ArgumentParser(description="Run V2.1 L0 physical gate")
    p.add_argument("--repo", default=str(WORKSPACE_ROOT))
    p.add_argument("--tier", default="feature", choices=["micro", "feature", "arch"])
    p.add_argument("--spec")
    p.add_argument("--files", nargs="*", default=[])
    p.add_argument("--boss-token")
    p.add_argument("--pytest", nargs="*", default=[])
    p.add_argument("--skip-tests", action="store_true")
    args = p.parse_args()

    rc, rep = run_l0_gate(
        repo_root=pathlib.Path(args.repo),
        tier=args.tier,
        modified_files=args.files,
        spec_path=pathlib.Path(args.spec) if args.spec else None,
        boss_freeze_token=args.boss_token,
        pytest_targets=args.pytest,
        skip_tests=args.skip_tests,
    )
    print(json.dumps(rep, ensure_ascii=False, indent=2))
    return rc


if __name__ == "__main__":
    raise SystemExit(main())
