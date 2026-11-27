# -*- coding: utf-8 -*-
"""session_start.py · SessionStart 钩子（工作区活黑板动态注入）"""

from __future__ import annotations

import json
import sys
from pathlib import Path

if sys.stdout and hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")

ROOT = Path(__file__).resolve().parents[2]


def _read(path: Path, limit: int = 3000) -> str:
    try:
        return path.read_text(encoding="utf-8", errors="replace")[:limit].strip()
    except OSError:
        return ""


def main() -> int:
    lines: list[str] = ["【Anchor Vault (mm) · 工作区黑板自动注入】"]

    slice_text = _read(ROOT / "docs" / "specs" / "CURRENT_SLICE.md", 1200)
    if slice_text:
        lines.append("\n## 当前唯一切片\n" + slice_text)

    state_text = _read(ROOT / "state" / "CURRENT.md", 1500)
    if state_text:
        lines.append("\n## 当前断点 (state/CURRENT.md)\n" + state_text)

    active_text = _read(ROOT / ".agent" / "01_ACTIVE_STATE.md", 1500)
    if active_text:
        lines.append("\n## flow.db 状态投影\n" + active_text)

    gate_raw = _read(ROOT / ".workspace" / "logs" / "gate_result.json", 1200)
    if gate_raw:
        try:
            data = json.loads(gate_raw)
            lines.append(f"\n## 最近门禁\n{json.dumps(data, ensure_ascii=False)}")
        except ValueError:
            lines.append(f"\n## 最近门禁\n{gate_raw}")

    lines.append(
        "\n## 核心门禁与双 CLI 调度速查（禁用 Orca）\n"
        "- 零外连(`connect-src 'none'`) / 无 SQLite / 顶栏 ≤5 控件 / 无居中弹窗 / 无明文 localStorage\n"
        "- 调度：指挥 `agy` (`gemini-4-hydrogen-xhigh`) | UX `opencode` (`oc/muse-spark-1.3-contributor#xhigh`) | Worker `opencode` (`oc/deepseek-v4.1-flash#max`) | 调研 `opencode` (`oc/hy4-flash-free#high`)\n"
        "- 状态与同步：`python -X utf8 scripts/flowctl.py status` & `python -X utf8 scripts/sync_to_kb.py`\n"
        "- 门禁：`python -X utf8 scripts/verify_freeze_list.py` & `scripts/anti_mock_audit.py` & `scripts/verify_isolation.py`"
    )
    print("\n".join(lines))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception:
        sys.exit(0)
