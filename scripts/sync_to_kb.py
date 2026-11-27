#!/usr/bin/env python3
"""sync_to_kb.py · Anchor Vault (moneymoney) 核心文档增量同步至 Obsidian 知识库。

目标库：D:\\Obsidian\\程序开发\\moneymoney
用法：
  python -X utf8 scripts/sync_to_kb.py --check
  python -X utf8 scripts/sync_to_kb.py --dry-run
  python -X utf8 scripts/sync_to_kb.py
"""

from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import pathlib
import sys

if sys.stdout and hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")

WORKSPACE_ROOT = pathlib.Path(__file__).resolve().parent.parent
DEFAULT_KB_TARGET = pathlib.Path(r"D:\Obsidian\程序开发\moneymoney")

DOC_MAPPINGS = [
    ("README.md", "00-项目总览与知识索引.md", "Anchor Vault (mm) 项目总览与知识索引", ["moneymoney", "AnchorVault", "索引"]),
    ("docs/00-全局开发红线与多Agent协作契约.md", "01-全局开发红线与多Agent协作契约.md", "Anchor Vault 全局开发红线与多 Agent 协作契约", ["moneymoney", "AnchorVault", "红线"]),
    ("agentsplan/AnchorVault-产品总纲-V0.1至V1.0.md", "02-产品总纲-V0.1至V1.0.md", "Anchor Vault 产品总纲 (V0.1 至 V1.0)", ["moneymoney", "AnchorVault", "总纲"]),
    ("docs/specs/Phase1-V0.1-开发工单与接口契约.md", "03-Phase1-V0.1开发工单与接口契约.md", "Anchor Vault Phase 1 (V0.1) 开发工单与接口契约", ["moneymoney", "AnchorVault", "V0.1"]),
    ("contracts/WO-001-数据契约与Mock测试套件.md", "04-WO-001-数据契约与Mock测试套件.md", "Anchor Vault WO-001 数据契约与 Mock 测试套件", ["moneymoney", "AnchorVault", "WO-001"]),
    ("config/COLLABORATION_RULES.md", "05-多Agent协同与环境运行手册.md", "Anchor Vault 多 Agent 协同与双 CLI 运行手册", ["moneymoney", "AnchorVault", "协作"]),
    ("state/CURRENT.md", "06-当前阶段状态与环境快照.md", "Anchor Vault 当前阶段状态与环境快照", ["moneymoney", "AnchorVault", "状态"]),
]


def _render_note(title: str, tags: list[str], src_rel: str, body: str) -> str:
    body_clean = body.replace("\r\n", "\n").lstrip("\n")
    if body_clean.startswith("---\n"):
        return body_clean.rstrip() + "\n"
    today = datetime.date.today().isoformat()
    tags_yaml = ", ".join(tags)
    fm = (
        f"---\n"
        f"title: {title}\n"
        f"date: {today}\n"
        f"tags: [{tags_yaml}]\n"
        f"status: 已同步\n"
        f"source_rel: {src_rel}\n"
        f"---\n\n"
    )
    return fm + body_clean.rstrip() + "\n"


def sync_docs(dst_root: pathlib.Path, dry_run: bool = False, check_only: bool = False) -> tuple[int, dict]:
    if not dst_root.parent.is_dir():
        return 2, {"ok": False, "error": f"Obsidian parent vault missing: {dst_root.parent}"}
    if check_only:
        missing = [src for src, *_ in DOC_MAPPINGS if not (WORKSPACE_ROOT / src).is_file()]
        return (0 if not missing and dst_root.is_dir() else 2), {
            "ok": not missing and dst_root.is_dir(),
            "dst_root": str(dst_root),
            "missing_sources": missing,
            "dst_exists": dst_root.is_dir(),
        }

    if not dry_run:
        dst_root.mkdir(parents=True, exist_ok=True)

    written: list[str] = []
    skipped: list[str] = []
    for src_rel, dst_name, title, tags in DOC_MAPPINGS:
        src_path = WORKSPACE_ROOT / src_rel
        if not src_path.is_file():
            return 2, {"ok": False, "error": f"Missing source doc: {src_rel}"}
        rendered = _render_note(title, tags, src_rel, src_path.read_text(encoding="utf-8"))
        dst_path = dst_root / dst_name
        src_hash = hashlib.sha256(rendered.encode("utf-8")).hexdigest()
        dst_hash = hashlib.sha256(dst_path.read_bytes()).hexdigest() if dst_path.is_file() else None
        if src_hash == dst_hash:
            skipped.append(dst_name)
            continue
        if not dry_run:
            dst_path.write_text(rendered, encoding="utf-8", newline="\n")
        written.append(dst_name)

    return 0, {
        "ok": True,
        "dry_run": dry_run,
        "dst_root": str(dst_root),
        "written": written,
        "skipped": skipped,
        "next_step": "Call obsidian-kb MCP kb_sync(lib='程序开发') to refresh vector index",
    }


def main() -> int:
    p = argparse.ArgumentParser(description="Sync Anchor Vault docs to Obsidian 程序开发/moneymoney")
    p.add_argument("--dst", default=str(DEFAULT_KB_TARGET))
    p.add_argument("--dry-run", action="store_true")
    p.add_argument("--check", action="store_true")
    p.add_argument("--json", action="store_true")
    args = p.parse_args()

    rc, rep = sync_docs(pathlib.Path(args.dst), dry_run=args.dry_run, check_only=args.check)
    if args.json:
        print(json.dumps(rep, ensure_ascii=False, indent=2))
    else:
        print(f"[{'PASS' if rep.get('ok') else 'FAIL'}] sync_to_kb: {json.dumps(rep, ensure_ascii=False)}")
    return rc


if __name__ == "__main__":
    raise SystemExit(main())
