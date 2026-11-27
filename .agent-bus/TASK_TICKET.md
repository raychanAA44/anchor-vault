# TASK_TICKET · 轻量工单交接槽（当前待认领）

```yaml
ticket_id: WO-001-READY
phase: Phase 1 (V0.1)
slice: WO-001 工程脚手架、零外连加固与 Schema 冻结
owner_role: commander
status: READY_FOR_INTAKE
spec_ref: docs/specs/Phase1-V0.1-开发工单与接口契约.md
contract_ref: contracts/WO-001-数据契约与Mock测试套件.md
ALLOWED_FILES:
  - package.json
  - src-tauri/tauri.conf.json
  - schemas/graph.schema.json
  - schemas/fixtures/mock_vault_v01.json
  - schemas/fixtures/mock_import_sample.csv
FORBIDDEN:
  - docs/specs/**
  - config/PROJECT_BINDING.md
  - config/schemas/**
  - .claude/**
```

## 说明
- 正式协同流建议通过 `python -X utf8 scripts/flowctl.py intake --file artifacts/intents/INTENT-V01-WO001.json` 启动 V2.1 状态机。
- 完成后需附真实 `cargo test` / `svelte-check` / `verify_freeze_list.py` / `anti_mock_audit.py` 退出码输出。
