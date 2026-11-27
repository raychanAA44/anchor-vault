# 00_CONTEXT_INIT.md · Anchor Vault (`mm`) 入驻初始化引导

1. **首读真源**：`AGENTS.md` → `state/CURRENT.md` → `docs/specs/CURRENT_SLICE.md` → `docs/00-全局开发红线与多Agent协作契约.md`。
2. **协作状态机**：`python -X utf8 scripts/flowctl.py status`（唯一写入入口，禁止直改 `flow.db`）。
3. **角色隔离配置**：`python -X utf8 scripts/role_launcher.py list` / `prepare --role <role> --worktree <dir>`。
4. **首期边界**：Phase 1 (`V0.1`) 只做 `WO-001`~`WO-008`，严禁提前偷做 V0.2+ 能力。
