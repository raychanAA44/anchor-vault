#!/usr/bin/env python3
"""Anchor Vault (mm) Freeze-Zone & Zero-Outbound Redline Hard Gate."""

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

FROZEN_FILES = {
    "AGENTS.md",
    "config/PROJECT_BINDING.md",
    "docs/00-全局开发红线与多Agent协作契约.md",
    "agentsplan/AnchorVault-产品总纲-V0.1至V1.0.md",
    ".claude/settings.json",
    "schemas/graph.schema.json",
    "src-tauri/tauri.conf.json",
    "src-tauri/src/core/storage.rs",
}

FORBIDDEN_RUST_CRATES = {
    "reqwest", "ureq", "surf", "hyper", "tokio-tungstenite",
    "rusqlite", "sqlx", "tauri-plugin-sql", "isahc", "attohttpc",
}
FORBIDDEN_JS_PACKAGES = {
    "axios", "socket.io-client", "react", "vue", "antd",
    "element-plus", "bootstrap", "@mui/material", "echarts",
    "svelte-routing", "vue-router", "react-router-dom",
}
FRONTEND_NET_RE = re.compile(
    r"\b(?:fetch\s*\(|XMLHttpRequest\b|new\s+WebSocket\b|localStorage\b|sessionStorage\b)"
)


def verify_repo(repo_root: pathlib.Path) -> tuple[int, dict]:
    errors: list[str] = []
    warnings: list[str] = []
    checked: list[str] = []

    # 1. Core governance files presence
    for rel in (
        "AGENTS.md",
        "config/PROJECT_BINDING.md",
        "config/schemas/intent.schema.json",
        "docs/00-全局开发红线与多Agent协作契约.md",
        "agentsplan/AnchorVault-产品总纲-V0.1至V1.0.md",
        "docs/specs/Phase1-V0.1-开发工单与接口契约.md",
        "contracts/WO-001-数据契约与Mock测试套件.md",
    ):
        if not (repo_root / rel).is_file():
            errors.append(f"Missing core baseline file: {rel}")
        else:
            checked.append(rel)

    # 2. Tauri CSP check (when scaffolded)
    tauri_conf = repo_root / "src-tauri" / "tauri.conf.json"
    if tauri_conf.is_file():
        checked.append("src-tauri/tauri.conf.json")
        try:
            data = json.loads(tauri_conf.read_text(encoding="utf-8"))
            csp = ((data.get("app") or {}).get("security") or {}).get("csp") or ""
            if "connect-src 'none'" not in str(csp):
                errors.append("tauri.conf.json security.csp MUST contain \"connect-src 'none'\"")
        except Exception as exc:
            errors.append(f"Invalid tauri.conf.json: {exc}")
    else:
        warnings.append("scaffold_pending: src-tauri/tauri.conf.json not yet created (WO-001)")

    # 3. Cargo.toml forbidden crates check
    cargo_toml = repo_root / "src-tauri" / "Cargo.toml"
    if cargo_toml.is_file():
        checked.append("src-tauri/Cargo.toml")
        txt = cargo_toml.read_text(encoding="utf-8", errors="replace").lower()
        for crate in sorted(FORBIDDEN_RUST_CRATES):
            if re.search(rf"(?m)^\s*{re.escape(crate)}\s*=", txt):
                errors.append(f"Forbidden Rust crate in Cargo.toml: {crate}")

    # 4. package.json forbidden packages check
    pkg_json = repo_root / "package.json"
    if pkg_json.is_file():
        checked.append("package.json")
        try:
            pkg = json.loads(pkg_json.read_text(encoding="utf-8"))
            deps = {**(pkg.get("dependencies") or {}), **(pkg.get("devDependencies") or {})}
            for bad in sorted(FORBIDDEN_JS_PACKAGES):
                if bad in deps:
                    errors.append(f"Forbidden JS dependency in package.json: {bad}")
        except Exception as exc:
            errors.append(f"Invalid package.json: {exc}")

    # 5. Frontend source scan for fetch/WebSocket/localStorage/sessionStorage
    src_dir = repo_root / "src"
    if src_dir.is_dir():
        for fp in sorted(src_dir.rglob("*")):
            if fp.suffix.lower() not in (".ts", ".js", ".svelte"):
                continue
            rel = fp.relative_to(repo_root).as_posix()
            for lineno, line in enumerate(fp.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
                stripped = line.strip()
                if stripped.startswith("//"):
                    continue
                m = FRONTEND_NET_RE.search(line)
                if m:
                    errors.append(f"{rel}:{lineno}: Forbidden frontend API '{m.group(0).strip()}'")

    ok = len(errors) == 0
    return (0 if ok else 1), {
        "ok": ok,
        "repo_root": str(repo_root),
        "checked_count": len(checked),
        "errors": errors,
        "warnings": warnings,
    }


def main() -> int:
    p = argparse.ArgumentParser(description="Verify Anchor Vault freeze list and redlines")
    p.add_argument("--repo", default=str(WORKSPACE_ROOT))
    p.add_argument("--json", action="store_true")
    args = p.parse_args()

    rc, report = verify_repo(pathlib.Path(args.repo))
    if args.json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        status = "PASS" if report["ok"] else "FAIL"
        print(f"[{status}] verify_freeze_list: checked={report['checked_count']} errors={len(report['errors'])} warnings={len(report['warnings'])}")
        for w in report["warnings"]:
            print(f"  WARN: {w}")
        for e in report["errors"]:
            print(f"  ERR : {e}")
    return rc


if __name__ == "__main__":
    raise SystemExit(main())
