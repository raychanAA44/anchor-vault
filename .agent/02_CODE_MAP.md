# 02_CODE_MAP (Deterministic Symbol Fingerprints)

- Generated At: `2026-11-26 23:08:27`
- Modules Indexed: `17`

| Module | Fingerprint | Exported Symbols (Top) |
| :--- | :--- | :--- |
| `scripts/anti_mock_audit.py` | `ast:cffecb30452431e9` | audit_project(project_root); main() |
| `scripts/check_diff_whitelist.py` | `ast:afdc508cc17e3530` | load_allowed_files(ticket_path); git_changed_files(repo_root); main() |
| `scripts/code_map_gen.py` | `ast:1456b5024a72428a` | _is_reparse(path); _sig_of_func(node); extract_py_symbols(py_path); extract_regex_symbols(file_path,pattern) |
| `scripts/flowctl.py` | `ast:c6c3743c51f19f45` | class FlowError []; now_ts(); _runtime_root(db_path); connect_db(db_path) |
| `scripts/gate_e2e_zero_arg.py` | `ast:a8148e9efb980055` | check_fixture_integrity(repo_root); run_e2e_gate(repo_root); main() |
| `scripts/gate_l0.py` | `ast:87aacaf4a7694e68` | sha256_file(path); run_l0_gate(repo_root,tier,modified_files,spec_path,boss_freeze_token,pytest_targets,skip_tests); main() |
| `scripts/kill_process_tree.py` | `ast:cefa3d16a21bf1ab` | kill_pid_tree(pid,pgid); reap_batch(db_path,batch_id,task_id,pid,repo_root,staging_worktree); main() |
| `scripts/ops_hygiene.py` | `ast:66a37d74613391ea` | scan_hygiene(repo_root,db_path,stale_hours); main() |
| `scripts/orchestrator.py` | `ast:80fd450a5aa122dd` | run_once(db_path,repo_root,dry_run,backend_cmd,frontend_cmd); main() |
| `scripts/role_launcher.py` | `ast:f257f105fbe634d7` | load_presets(); get_role(role); resolve_tier(role,tier); read_role_card(role) |
| `scripts/schema_validator.py` | `ast:764f502cca0122cb` | load_schema(schema_name); _check_type(val,expected); _validate_node(val,schema,path,errors); validate_data(data,schema_name) |
| `scripts/sync_to_kb.py` | `ast:f03a59dc9ed57283` | _render_note(title,tags,src_rel,body); sync_docs(dst_root,dry_run,check_only); main() |
| `scripts/test_harness.py` | `ast:67aba5cc1355e789` | allocate_free_ports(count); _spawn_service(cmd_str,cwd,env); _register_proc(db_path,proc_id,batch_id,role_name,pid,ports); poll_http_200(url,timeout_sec) |
| `scripts/verify_freeze_list.py` | `ast:1ea304ce91627f37` | verify_repo(repo_root); main() |
| `scripts/verify_isolation.py` | `ast:97833eaf54e25a21` | is_reparse_point(path); scan_isolation(project_dir); main() |
| `scripts/hooks/session_start.py` | `ast:dbebcc45a5fa75ce` | _read(path,limit); main() |
| `scripts/tests/test_flow_engine.py` | `ast:5fe763fca6d0eb77` | class AnchorVaultCollabTests [setUp(self), tearDown(self), _install_release_gates(self,freeze_rc,zero_arg_rc), _write_json(self,name,data), test_l2_lifecycle_cross_lane_lease_and_judge_loop(self), test_anchor_vault_redline_gates_and_isolation(self), test_dual_cli_model_assignments_isolated_config_and_watchdog(self), test_code_map_staging_harness_and_kb_sync(self)] |
