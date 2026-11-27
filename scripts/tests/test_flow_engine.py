import hashlib
import json
import os
import pathlib
import sys
import tempfile
import unittest

WORKSPACE_ROOT = pathlib.Path(__file__).resolve().parents[2]
SCRIPTS_DIR = WORKSPACE_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import flowctl
from anti_mock_audit import audit_project
from code_map_gen import generate_code_map
from gate_e2e_zero_arg import run_e2e_gate
from gate_l0 import run_l0_gate
from kill_process_tree import reap_batch
from role_launcher import build_prepared_spec, ensure_worktree_role_config, get_role, resolve_tier, run_with_watchdog, validate_dispatch_contract
from sync_to_kb import sync_docs
from test_harness import start_staging_harness
from verify_freeze_list import verify_repo
from verify_isolation import scan_isolation


class AnchorVaultCollabTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = pathlib.Path(self.tmp.name)
        self.db_path = self.root / "flow.db"
        self.repo = self.root / "repo"
        (self.repo / "src-tauri" / "src").mkdir(parents=True)
        (self.repo / "src").mkdir(parents=True)
        (self.repo / "scripts").mkdir(parents=True)
        (self.repo / "src-tauri" / "src" / "main.rs").write_text("pub fn run() {}\n", encoding="utf-8")
        (self.repo / "src" / "App.svelte").write_text("<script lang='ts'>export const title = 'AV';</script>\n", encoding="utf-8")
        flowctl.init_db(self.db_path)
        self._install_release_gates(0, 0)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _install_release_gates(self, freeze_rc: int = 0, zero_arg_rc: int = 0) -> None:
        sdir = self.repo / "scripts"
        sdir.mkdir(parents=True, exist_ok=True)
        (sdir / "verify_freeze_list.py").write_text(f"import sys\nsys.exit({freeze_rc})\n", encoding="utf-8")
        (sdir / "gate_e2e_zero_arg.py").write_text(f"import sys\nsys.exit({zero_arg_rc})\n", encoding="utf-8")

    def _write_json(self, name: str, data: dict) -> pathlib.Path:
        p = self.root / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
        return p

    def test_l2_lifecycle_cross_lane_lease_and_judge_loop(self) -> None:
        contract_rel = "contracts/_test_wo001.contract.json"
        contract_path = WORKSPACE_ROOT / contract_rel
        try:
            contract_path.write_text(json.dumps({
                "schema_version": "2.1",
                "contract_id": "C-WO001",
                "batch_id": "BATCH-WO001",
                "version": "1.0.0",
                "endpoints_or_commands": [{"name": "vault_get_matrix"}],
                "events": {"staging.updated": {"count": "int"}},
                "models": {"VaultNode": {"id": "string"}},
            }, indent=2), encoding="utf-8")
            chash = "sha256:" + hashlib.sha256(contract_path.read_bytes()).hexdigest()

            intent_f = self._write_json("intent.json", {
                "schema_version": "2.1",
                "intent_id": "INTENT-WO001",
                "batch_id": "BATCH-WO001",
                "title": "Anchor Vault V0.1 Slice",
                "tier": "feature",
                "core_goal": "GraphStore + Single Canvas",
                "four_states": {"empty": "empty hint", "loading": "spinner", "error": "banner", "edge": "out folded"},
                "lanes": ["backend", "frontend"],
                "contract_ref": contract_rel,
            })
            r_in = flowctl.cmd_intake(self.db_path, intent_f)
            self.assertEqual(len(r_in["tasks"]), 2)
            self.assertEqual(r_in["tasks"][0]["state"], "CONTRACT_ACK")

            flowctl.cmd_contract_ack(self.db_path, "BATCH-WO001", chash, "approve")

            bad_be_spec = self._write_json("bad_be.json", {
                "schema_version": "2.1",
                "spec_id": "SPEC-WO001-BAD",
                "batch_id": "BATCH-WO001",
                "source_intent": "INTENT-WO001",
                "lane": "backend",
                "tier": "feature",
                "contract_ref": contract_rel,
                "contract_hash": chash,
                "verified_symbol_fingerprints": {},
                "write_scope_lock": ["src/App.svelte"],
                "requirements_compiled": [{
                    "id": "REQ-1",
                    "pre_condition": "ready",
                    "schema_contract": {},
                    "four_state_boundaries": {"empty": "a", "timeout": "b", "concurrency": "c", "permission_denied": "d"},
                    "physical_side_effects": {"files_modified": ["src/App.svelte"], "ports_or_tables": "none"},
                }],
                "pre_slice_gate_status": "PASSED",
            })
            with self.assertRaises(flowctl.FlowError):
                flowctl.cmd_submit_spec(self.db_path, "T-WO001-BE", bad_be_spec)

            be_spec = self._write_json("be.json", {
                "schema_version": "2.1",
                "spec_id": "SPEC-WO001-BE",
                "batch_id": "BATCH-WO001",
                "source_intent": "INTENT-WO001",
                "lane": "backend",
                "tier": "feature",
                "contract_ref": contract_rel,
                "contract_hash": chash,
                "verified_symbol_fingerprints": {},
                "write_scope_lock": ["src-tauri/src/main.rs"],
                "requirements_compiled": [{
                    "id": "REQ-BE",
                    "pre_condition": "ready",
                    "schema_contract": {},
                    "four_state_boundaries": {"empty": "a", "timeout": "b", "concurrency": "c", "permission_denied": "d"},
                    "physical_side_effects": {"files_modified": ["src-tauri/src/main.rs"], "ports_or_tables": "none"},
                }],
                "pre_slice_gate_status": "PASSED",
            })
            fe_spec = self._write_json("fe.json", {
                "schema_version": "2.1",
                "spec_id": "SPEC-WO001-FE",
                "batch_id": "BATCH-WO001",
                "source_intent": "INTENT-WO001",
                "lane": "frontend",
                "tier": "feature",
                "contract_ref": contract_rel,
                "contract_hash": chash,
                "verified_symbol_fingerprints": {},
                "write_scope_lock": ["src/App.svelte"],
                "requirements_compiled": [{
                    "id": "REQ-FE",
                    "pre_condition": "ready",
                    "schema_contract": {},
                    "four_state_boundaries": {"empty": "a", "timeout": "b", "concurrency": "c", "permission_denied": "d"},
                    "physical_side_effects": {"files_modified": ["src/App.svelte"], "ports_or_tables": "none"},
                }],
                "pre_slice_gate_status": "PASSED",
            })
            self.assertEqual(flowctl.cmd_submit_spec(self.db_path, "T-WO001-BE", be_spec)["state"], "WAITING_LOCK")
            self.assertEqual(flowctl.cmd_submit_spec(self.db_path, "T-WO001-FE", fe_spec)["state"], "WAITING_LOCK")
            self.assertTrue(flowctl.cmd_acquire_leases(self.db_path, "T-WO001-BE", 3600)["acquired"])
            self.assertTrue(flowctl.cmd_acquire_leases(self.db_path, "T-WO001-FE", 3600)["acquired"])

            self.assertTrue(flowctl.cmd_run_l0(self.db_path, "T-WO001-BE", self.repo, [])["ok"])
            self.assertTrue(flowctl.cmd_run_l0(self.db_path, "T-WO001-FE", self.repo, [])["ok"])

            j_pass = self._write_json("judge_pass.json", {
                "schema_version": "2.1",
                "judge_report_id": "JUDGE-WO001-PASS",
                "batch_id": "BATCH-WO001",
                "verdict": "PASS",
                "checks_executed": ["zero_outbound", "ui_budget_5", "no_modal"],
                "defects": [],
            })
            self.assertEqual(flowctl.cmd_submit_judge(self.db_path, "BATCH-WO001", j_pass, repo_root=self.repo)["status"], "MERGE_READY")
            r_m = flowctl.cmd_approve(self.db_path, "BATCH-WO001", "merge", "boss", self.repo)
            self.assertEqual(r_m["status"], "MERGED")
        finally:
            if contract_path.exists():
                contract_path.unlink()

    def test_anchor_vault_redline_gates_and_isolation(self) -> None:
        rc_f, rep_f = verify_repo(WORKSPACE_ROOT)
        self.assertEqual(rc_f, 0, rep_f)
        rc_m, rep_m = audit_project(WORKSPACE_ROOT)
        self.assertEqual(rc_m, 0, rep_m)
        rc_i, rep_i = scan_isolation(WORKSPACE_ROOT)
        self.assertEqual(rc_i, 0, rep_i)
        rc_e, rep_e = run_e2e_gate(WORKSPACE_ROOT)
        self.assertEqual(rc_e, 0, rep_e)

        # Negative test: verify_freeze_list catches forbidden fetch() and reqwest
        bad_repo = self.root / "bad_app"
        (bad_repo / "src-tauri").mkdir(parents=True)
        (bad_repo / "src").mkdir(parents=True)
        for rel in (
            "AGENTS.md", "config/PROJECT_BINDING.md", "config/schemas/intent.schema.json",
            "docs/00-全局开发红线与多Agent协作契约.md", "agentsplan/AnchorVault-产品总纲-V0.1至V1.0.md",
            "docs/specs/Phase1-V0.1-开发工单与接口契约.md", "contracts/WO-001-数据契约与Mock测试套件.md",
        ):
            p = bad_repo / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text("ok", encoding="utf-8")
        (bad_repo / "src-tauri" / "tauri.conf.json").write_text('{"app":{"security":{"csp":"default-src \'self\'"}}}', encoding="utf-8")
        (bad_repo / "src-tauri" / "Cargo.toml").write_text('[dependencies]\nreqwest = "0.12"\n', encoding="utf-8")
        (bad_repo / "src" / "bad.ts").write_text("fetch('https://evil.test');\n", encoding="utf-8")
        rc_bad, rep_bad = verify_repo(bad_repo)
        self.assertEqual(rc_bad, 1)
        self.assertGreaterEqual(len(rep_bad["errors"]), 3)

    def test_dual_cli_model_assignments_isolated_config_and_watchdog(self) -> None:
        # 1. Commander -> agy CLI + gemini-4-hydrogen-xhigh
        cmd_t0 = resolve_tier("commander", 0)
        self.assertEqual(cmd_t0["cli_runner"], "agy")
        self.assertEqual(cmd_t0["model"], "gemini-4-hydrogen-xhigh")

        # 2. UX -> opencode CLI + oc/muse-spark-1.3-contributor xhigh
        ux_t0 = resolve_tier("ux-lead", 0)
        self.assertEqual(ux_t0["cli_runner"], "opencode")
        self.assertEqual(ux_t0["model"], "oc/muse-spark-1.3-contributor")
        self.assertEqual(ux_t0["variant"], "xhigh")
        uxw_t0 = resolve_tier("ux-worker", 0)
        self.assertEqual(uxw_t0["cli_runner"], "opencode")
        self.assertEqual(uxw_t0["model"], "oc/muse-spark-1.3-contributor")

        # 3. Dev Worker -> opencode CLI + oc/deepseek-v4.1-flash max
        dw_t0 = resolve_tier("dev-worker", 0)
        self.assertEqual(dw_t0["cli_runner"], "opencode")
        self.assertEqual(dw_t0["model"], "oc/deepseek-v4.1-flash")
        self.assertEqual(dw_t0["variant"], "max")

        # 4. Researcher -> opencode CLI + oc/hy4-flash-free high
        res_t0 = resolve_tier("researcher", 0)
        self.assertEqual(res_t0["cli_runner"], "opencode")
        self.assertEqual(res_t0["model"], "oc/hy4-flash-free")
        self.assertEqual(res_t0["variant"], "high")

        # Engineering roles never use hy4-flash-free
        for eng_role in ("commander", "ux-lead", "dev-worker", "ux-worker", "hungerg-worker", "precheck"):
            cfg = get_role(eng_role)
            self.assertNotIn("hy4-flash-free", str(cfg.get("model", "")))

        wt = self.root / "wt"
        wt.mkdir()
        (wt / "opencode.json").write_text('{"marker":"unchanged"}\n', encoding="utf-8")
        prep = ensure_worktree_role_config("ux-lead", wt, tier=0, isolated=True, task_id="T-TEST-ISO")
        self.assertEqual(prep["cli_runner"], "opencode")
        self.assertTrue(pathlib.Path(prep["isolated_config"]).is_file())
        self.assertEqual((wt / "opencode.json").read_text(encoding="utf-8"), '{"marker":"unchanged"}\n')
        try:
            pathlib.Path(prep["isolated_config"]).unlink(missing_ok=True)
        except Exception:
            pass

        spec_txt = build_prepared_spec("judge", "Verify WO-001", tier=0)
        self.assertIn("Anchor Vault", spec_txt)
        with self.assertRaises(ValueError):
            validate_dispatch_contract("  ", "commander", strict=True)

        rc, _, reason = run_with_watchdog(
            [sys.executable, "-c", "import time; time.sleep(10)"],
            cwd=wt, env=dict(os.environ), wall_timeout=10, silence_timeout=1,
            db_path=self.db_path, task_id="T-WD", batch_id="B-WD", role="dev-worker",
        )
        self.assertEqual(rc, 124)
        self.assertEqual(reason, "SILENCE_TIMEOUT")

    def test_code_map_staging_harness_and_kb_sync(self) -> None:
        cmap = generate_code_map(self.repo, self.root / "cmap")
        self.assertIn("src-tauri/src/main.rs", cmap["modules"])
        self.assertIn("src/App.svelte", cmap["modules"])

        res = start_staging_harness(batch_id="BATCH-SMOKE", staging_dir=WORKSPACE_ROOT, db_path=self.db_path)
        try:
            self.assertTrue(res["ok"], res)
        finally:
            reap_batch(self.db_path, batch_id="BATCH-SMOKE")

        kb_tmp = self.root / "kb_moneymoney"
        rc_kb, rep_kb = sync_docs(kb_tmp, dry_run=False)
        self.assertEqual(rc_kb, 0, rep_kb)
        self.assertEqual(len(rep_kb["written"]), 7)
        rc_kb2, rep_kb2 = sync_docs(kb_tmp, dry_run=False)
        self.assertEqual(rc_kb2, 0)
        self.assertEqual(rep_kb2["written"], [])

        rc_micro, rep_micro = run_l0_gate(self.repo, tier="micro", modified_files=["a.py", "b.py", "c.py"], skip_tests=True)
        self.assertEqual(rc_micro, 2)
        self.assertEqual(rep_micro["checks"]["tier_boundary"]["error"], "TIER_UPGRADE_REQUIRED")


if __name__ == "__main__":
    unittest.main()
