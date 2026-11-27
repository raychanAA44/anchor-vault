# 00_CONTEXT_INIT.md · Anchor Vault (`mm`) 入驻初始化引导

1. **首读真源**：`AGENTS.md` → `state/CURRENT.md` → `docs/specs/CURRENT_SLICE.md` → `docs/00-全局开发红线与多Agent协作契约.md`。
2. **双 CLI 调度（不用 Orca）**：Anti 客户端通过 `scripts/role_launcher.py` 拉起 `agy` CLI（指挥 `gemini-4-hydrogen-xhigh` / `judge`）与 `opencode` CLI（UX `oc/muse-spark-1.3-contributor#xhigh` / Worker `oc/deepseek-v4.1-flash#max` / 调研 `oc/hy4-flash-free#high`）。
3. **协作状态机**：`python -X utf8 scripts/flowctl.py status`（唯一写入入口，禁止直改 `flow.db`）。
4. **知识库同步**：`python -X utf8 scripts/sync_to_kb.py` 同步至 `D:\Obsidian\程序开发\moneymoney`。
5. **首期边界**：Phase 1 (`V0.1`) 只做 `WO-001`~`WO-008`，严禁提前偷做 V0.2+ 能力。
