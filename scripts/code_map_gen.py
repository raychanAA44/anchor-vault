#!/usr/bin/env python3
"""Deterministic symbol fingerprint & .agent/02_CODE_MAP.md generator for Anchor Vault (Rust/Svelte/TS/Py)."""

from __future__ import annotations

import argparse
import ast
import hashlib
import json
import os
import pathlib
import re
import stat
import time

WORKSPACE_ROOT = pathlib.Path(__file__).resolve().parent.parent
SKIP_DIRS = {
    ".git", "__pycache__", ".pytest_cache", "node_modules", ".venv", "target",
    "dist", "build", ".svelte-kit", ".worktrees", "tmp", ".agents",
}

RUST_SYM_RE = re.compile(r"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?(fn|struct|enum|trait)\s+([A-Za-z0-9_]+)")
TS_SYM_RE = re.compile(r"^\s*export\s+(?:async\s+)?(function|class|interface|type|const|enum)\s+([A-Za-z0-9_]+)")


def _is_reparse(path: pathlib.Path) -> bool:
    try:
        st = os.lstat(path)
        return stat.S_ISLNK(st.st_mode) or bool(getattr(st, "st_file_attributes", 0) & 0x400)
    except OSError:
        return False


def _sig_of_func(node: ast.FunctionDef | ast.AsyncFunctionDef) -> str:
    args = [a.arg for a in node.args.posonlyargs + node.args.args]
    if node.args.vararg:
        args.append("*" + node.args.vararg.arg)
    args.extend(a.arg for a in node.args.kwonlyargs)
    if node.args.kwarg:
        args.append("**" + node.args.kwarg.arg)
    prefix = "async " if isinstance(node, ast.AsyncFunctionDef) else ""
    return f"{prefix}{node.name}({','.join(args)})"


def extract_py_symbols(py_path: pathlib.Path) -> tuple[str, list[str]]:
    src = py_path.read_text(encoding="utf-8", errors="replace")
    try:
        tree = ast.parse(src, filename=str(py_path))
    except SyntaxError as exc:
        return f"ast:syntax_error:{exc.lineno}", []
    symbols: list[str] = []
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            symbols.append(_sig_of_func(node))
        elif isinstance(node, ast.ClassDef):
            methods = [
                _sig_of_func(item)
                for item in node.body
                if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef))
            ]
            symbols.append(f"class {node.name} [{', '.join(methods)}]")
    digest = hashlib.sha256("\n".join(symbols).encode("utf-8")).hexdigest()[:16]
    return f"ast:{digest}", symbols


def extract_regex_symbols(file_path: pathlib.Path, pattern: re.Pattern[str]) -> tuple[str, list[str]]:
    lines = file_path.read_text(encoding="utf-8", errors="replace").splitlines()
    symbols = []
    for line in lines:
        m = pattern.match(line)
        if m:
            symbols.append(f"{m.group(1)} {m.group(2)}")
    digest = hashlib.sha256("\n".join(symbols).encode("utf-8")).hexdigest()[:16]
    return f"sym:{digest}", symbols


def generate_code_map(repo_root: pathlib.Path, out_dir: pathlib.Path) -> dict:
    scan_roots = [
        repo_root / "src-tauri" / "src",
        repo_root / "src",
        repo_root / "packages",
        repo_root / "scripts",
    ]
    modules: dict[str, dict] = {}
    for base in scan_roots:
        if not base.is_dir():
            continue
        for root, dirs, files in os.walk(base):
            dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS and not _is_reparse(pathlib.Path(root) / d))
            for name in sorted(files):
                fp = pathlib.Path(root) / name
                rel = fp.relative_to(repo_root).as_posix()
                if fp.suffix == ".py":
                    sig, syms = extract_py_symbols(fp)
                elif fp.suffix == ".rs":
                    sig, syms = extract_regex_symbols(fp, RUST_SYM_RE)
                elif fp.suffix in (".ts", ".js"):
                    sig, syms = extract_regex_symbols(fp, TS_SYM_RE)
                elif fp.suffix == ".svelte":
                    sig, syms = extract_regex_symbols(fp, TS_SYM_RE)
                else:
                    continue
                modules[rel] = {"fingerprint": sig, "symbol_count": len(syms), "symbols": syms[:25]}

    out_dir.mkdir(parents=True, exist_ok=True)
    payload = {
        "schema_version": "2.1",
        "generated_at": int(time.time()),
        "repo_root": ".",
        "module_count": len(modules),
        "modules": modules,
    }
    (out_dir / "code_map.json").write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n")

    lines = [
        "# 02_CODE_MAP (Deterministic Symbol Fingerprints)",
        "",
        f"- Generated At: `{time.strftime('%Y-%m-%d %H:%M:%S')}`",
        f"- Modules Indexed: `{len(modules)}`",
        "",
        "| Module | Fingerprint | Exported Symbols (Top) |",
        "| :--- | :--- | :--- |",
    ]
    for rel, info in modules.items():
        top_syms = "; ".join(info["symbols"][:4]).replace("|", "\\|")
        lines.append(f"| `{rel}` | `{info['fingerprint']}` | {top_syms or '(module-level)'} |")
    (out_dir / "02_CODE_MAP.md").write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
    return payload


def main() -> int:
    p = argparse.ArgumentParser(description="Generate .agent/02_CODE_MAP.md symbol fingerprints")
    p.add_argument("--repo", default=str(WORKSPACE_ROOT))
    p.add_argument("--out-dir", default=str(WORKSPACE_ROOT / ".agent"))
    p.add_argument("--json", action="store_true")
    args = p.parse_args()

    res = generate_code_map(pathlib.Path(args.repo), pathlib.Path(args.out_dir))
    if args.json:
        print(json.dumps({"ok": True, "module_count": res["module_count"], "out_dir": args.out_dir}, ensure_ascii=False))
    else:
        print(f"Generated code map: {res['module_count']} modules -> {args.out_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
