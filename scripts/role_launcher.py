#!/usr/bin/env python3
"""Role Presets, Isolated Config Injection, Watchdog Launcher (agy CLI + opencode CLI) & Stdio MCP Server."""

from __future__ import annotations

import argparse
import json
import os
import pathlib
import queue
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time

SCRIPTS_DIR = pathlib.Path(__file__).resolve().parent
WORKSPACE_ROOT = SCRIPTS_DIR.parent
PRESETS_PATH = WORKSPACE_ROOT / "config" / "role_presets.json"
DEFAULT_DB = WORKSPACE_ROOT / "flow.db"

if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from kill_process_tree import kill_pid_tree

DEFAULT_WALL_TIMEOUTS = {
    "commander": 600,
    "ux-lead": 480,
    "pm-reviewer": 480,
    "judge": 600,
    "dev-worker": 600,
    "ux-worker": 600,
    "hungerg-worker": 600,
    "doc-worker": 360,
    "precheck": 360,
    "researcher": 360,
}
DEFAULT_SILENCE_TIMEOUT = 180


def load_presets() -> dict:
    return json.loads(PRESETS_PATH.read_text(encoding="utf-8"))


def get_role(role: str) -> dict:
    presets = load_presets().get("roles", {})
    if role not in presets:
        raise ValueError(f"Unknown role '{role}'. Available: {', '.join(sorted(presets))}")
    return presets[role]


def resolve_tier(role: str, tier: int = 0) -> dict:
    info = get_role(role)
    chain = info.get("fallback_chain")
    if isinstance(chain, list) and chain:
        if tier < 0 or tier >= len(chain):
            raise ValueError(f"Tier {tier} out of range for '{role}' (0..{len(chain)-1})")
        entry = dict(chain[tier])
        entry.setdefault("opencode_agent", info.get("opencode_agent"))
        entry.setdefault("cli_runner", info.get("cli_runner", "opencode"))
        entry.setdefault("agy_mode", info.get("agy_mode", "accept-edits"))
        return entry
    return {
        "cli_runner": info.get("cli_runner", "opencode"),
        "agy_mode": info.get("agy_mode", "accept-edits"),
        "opencode_agent": info.get("opencode_agent"),
        "model": info["model"],
        "effort": info.get("effort"),
        "variant": info.get("variant"),
    }


def read_role_card(role: str) -> str:
    info = get_role(role)
    card_path = WORKSPACE_ROOT / info["role_card"]
    if not card_path.exists():
        return f"# Role: {role}\n(role card missing: {card_path})"
    return card_path.read_text(encoding="utf-8").strip()


def sync_skills_if_needed(worktree: pathlib.Path, is_root: bool) -> list[str]:
    """Mirror .agents/skills junctions into a git worktree so agy & opencode CLIs discover skills there."""
    linked: list[str] = []
    if is_root:
        return linked
    src_skills = WORKSPACE_ROOT / ".agents" / "skills"
    dst_skills = worktree / ".agents" / "skills"
    if not src_skills.is_dir():
        return linked
    dst_skills.mkdir(parents=True, exist_ok=True)
    for item in src_skills.iterdir():
        if not item.is_dir():
            continue
        target = dst_skills / item.name
        if target.exists():
            continue
        try:
            real_src = os.readlink(item)
            if real_src.startswith("\\\\?\\"):
                real_src = real_src[4:]
        except OSError:
            real_src = str(item)
        if os.name == "nt":
            r = subprocess.run(["cmd", "/c", "mklink", "/J", str(target), real_src], capture_output=True, check=False)
            if r.returncode == 0:
                linked.append(item.name)
        else:
            os.symlink(real_src, target)
            linked.append(item.name)
    return linked


def _normalize_worktree_input(raw_worktree: pathlib.Path | str | None) -> pathlib.Path | None:
    if raw_worktree is None:
        return None
    if isinstance(raw_worktree, pathlib.Path):
        return raw_worktree if raw_worktree.is_absolute() else (WORKSPACE_ROOT / raw_worktree).resolve()
    raw = str(raw_worktree).strip()
    if not raw:
        return None
    if raw.startswith("path:"):
        raw = raw[len("path:"):].strip()
    p = pathlib.Path(raw)
    return p if p.is_absolute() else (WORKSPACE_ROOT / p).resolve()


def _normalize_opencode_model(model: str) -> str:
    return model[3:] if model.startswith("gw/") else model


def build_opencode_config_dict(role: str, worktree: pathlib.Path | None, tier: int = 0, force_primary: bool = False) -> dict:
    info = get_role(role)
    tier_cfg = resolve_tier(role, tier)
    oc_agent = tier_cfg.get("opencode_agent") or info.get("opencode_agent") or role

    base_oc = (worktree / "opencode.json") if (worktree is not None and (worktree / "opencode.json").exists()) else (WORKSPACE_ROOT / "opencode.json")
    cfg = json.loads(base_oc.read_text(encoding="utf-8")) if base_oc.exists() else {"$schema": "https://opencode.ai/config.json"}

    cfg["default_agent"] = oc_agent
    agents_cfg = cfg.setdefault("agent", {})
    agent_entry = agents_cfg.setdefault(oc_agent, {})
    perm_cfg = agent_entry.setdefault("permission", {})
    skill_perms = perm_cfg.setdefault("skill", {"*": "deny"})
    if isinstance(skill_perms, dict):
        skill_perms.setdefault("*", "deny")
        for sk in info.get("recommended_skills", []):
            skill_perms[sk] = "allow"
    agents_cfg[oc_agent]["model"] = _normalize_opencode_model(tier_cfg["model"])
    if force_primary:
        agents_cfg[oc_agent]["mode"] = "primary"
    variant = tier_cfg.get("variant") or info.get("variant")
    if variant:
        agents_cfg[oc_agent]["variant"] = variant

    if info.get("subagent_policy") == "required":
        all_roles = load_presets().get("roles", {})
        subagent_pins = {"explore": {"model": "oc/beam-free", "variant": "max"}}
        for sr in ("dev-worker", "ux-worker", "hungerg-worker", "doc-worker", "precheck"):
            if sr in all_roles:
                sr_info = all_roles[sr]
                subagent_pins[sr] = {
                    "model": _normalize_opencode_model(sr_info["model"]),
                    "variant": sr_info.get("variant"),
                }
        for sname, spin in subagent_pins.items():
            scfg = agents_cfg.setdefault(sname, {})
            scfg["model"] = spin["model"]
            if spin.get("variant"):
                scfg["variant"] = spin["variant"]
            if sname in all_roles:
                sperm = scfg.setdefault("permission", {}).setdefault("skill", {"*": "deny"})
                if isinstance(sperm, dict):
                    sperm.setdefault("*", "deny")
                    for sk in all_roles[sname].get("recommended_skills", []):
                        sperm[sk] = "allow"
    return cfg


def ensure_worktree_role_config(
    role: str,
    worktree: pathlib.Path | str | None,
    tier: int = 0,
    isolated: bool = True,
    task_id: str | None = None,
) -> dict:
    info = get_role(role)
    tier_cfg = resolve_tier(role, tier)
    cli_runner = tier_cfg.get("cli_runner", "opencode")
    oc_agent = tier_cfg.get("opencode_agent") or info.get("opencode_agent") or role
    wt_path = _normalize_worktree_input(worktree)

    if cli_runner == "agy":
        return {
            "worktree": str(wt_path) if wt_path is not None else str(WORKSPACE_ROOT),
            "cli_runner": "agy",
            "agy_mode": tier_cfg.get("agy_mode") or info.get("agy_mode", "accept-edits"),
            "model": tier_cfg["model"],
            "tier": tier,
            "recommended_skills": info["recommended_skills"],
            "skills_synced": [],
            "opencode_json": None,
            "isolated_config": None,
        }

    if info["mode"] != "primary" and not isolated:
        raise ValueError(f"Role '{role}' is mode=subagent and cannot overwrite worktree opencode.json; use isolated=True.")

    cfg = build_opencode_config_dict(role, wt_path, tier=tier, force_primary=(info["mode"] != "primary"))
    if isolated:
        run_cfg_dir = WORKSPACE_ROOT / "tmp" / "run_configs"
        run_cfg_dir.mkdir(parents=True, exist_ok=True)
        tag = (task_id or f"{role}_{int(time.time())}_{os.getpid()}").replace("/", "_").replace(":", "_")
        iso_path = run_cfg_dir / f"{tag}.json"
        iso_path.write_text(json.dumps(cfg, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n")
        return {
            "worktree": str(wt_path) if wt_path is not None else str(WORKSPACE_ROOT),
            "cli_runner": "opencode",
            "default_agent": oc_agent,
            "model": tier_cfg["model"],
            "variant": tier_cfg.get("variant") or info.get("variant"),
            "tier": tier,
            "recommended_skills": info["recommended_skills"],
            "skills_synced": [],
            "opencode_json": None,
            "isolated_config": str(iso_path),
            "isolated_config_json": json.dumps(cfg, ensure_ascii=False),
        }

    assert wt_path is not None
    oc_path = wt_path / "opencode.json"
    oc_path.write_text(json.dumps(cfg, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n")
    is_root = wt_path.resolve() == WORKSPACE_ROOT.resolve()
    linked = sync_skills_if_needed(wt_path, is_root)
    return {
        "worktree": str(wt_path),
        "cli_runner": "opencode",
        "default_agent": oc_agent,
        "model": tier_cfg["model"],
        "variant": tier_cfg.get("variant") or info.get("variant"),
        "tier": tier,
        "recommended_skills": info["recommended_skills"],
        "skills_synced": linked,
        "opencode_json": str(oc_path),
        "isolated_config": None,
    }


def validate_dispatch_contract(spec_text: str, role: str, strict: bool = False) -> dict:
    info = get_role(role)
    policy = info.get("subagent_policy", "leaf")
    text = (spec_text or "").strip()
    ok = bool(text)
    if strict and not ok:
        raise ValueError(f"Empty task spec for role '{role}'")
    return {"ok": ok, "checked": policy != "leaf", "missing": [] if ok else ["non-empty spec"]}


def build_prepared_spec(role: str, spec_text: str, tier: int = 0, strict_contract: bool = False) -> str:
    info = get_role(role)
    tier_cfg = resolve_tier(role, tier)
    cli_runner = tier_cfg.get("cli_runner", "opencode")
    oc_agent = tier_cfg.get("opencode_agent") or info.get("opencode_agent") or role
    card = read_role_card(role)
    reason_level = tier_cfg.get("variant") or info.get("variant") or tier_cfg.get("effort")
    effort_str = f", variant/effort: `{reason_level}`" if reason_level else ""

    policy = info.get("subagent_policy", "leaf")
    subagent_override = ""
    if policy == "required":
        if role == "commander":
            subagent_override = (
                "- **WORKER DISPATCH**: Split implementation slices cleanly: Rust/Core slices via `opencode` `dev-worker` (`oc/deepseek-v4.1-flash#max`), "
                "UI slices via `ux-lead` / `ux-worker` (`oc/muse-spark-1.3-contributor#xhigh`), research via `researcher` (`oc/hy4-flash-free#high`).\n"
            )
        elif role == "ux-lead" or oc_agent == "ux-lead":
            subagent_override = (
                "- **EXPLICIT SUBAGENT OVERRIDE**: Split multi-file UI slices and spawn `ux-worker` (`oc/muse-spark-1.3-contributor#xhigh`), "
                "`dev-worker`, `explore`, `precheck` via `task` (NEVER `general`).\n"
            )
        else:
            subagent_override = "- **SUBAGENT DISPATCH**: For >=3-file scans, spawn `explore` (`oc/beam-free#max`) via `task`.\n"
    elif policy == "solo":
        subagent_override = "- **SOLO HIGH-REASONING MANDATE (NO SUBAGENTS)**: Complete verification SOLO; DO NOT spawn subagents.\n"

    validate_dispatch_contract(spec_text, role, strict=strict_contract)
    kb_block = (
        "- **按需知识与红线核查**: 必读 `docs/00-全局开发红线与多Agent协作契约.md`、`docs/specs/CURRENT_SLICE.md`；"
        "参考知识库 `D:\\Obsidian\\程序开发\\moneymoney\\00-项目总览与知识索引.md` 与 `state/KB_INDEX.md`（最多抽读 2–3 篇，禁整库盲扫）。\n"
    )
    rec_skills = [str(s).strip() for s in info.get("recommended_skills", []) if str(s).strip()]
    skill_load_block = (
        f"- **按需真实加载技能**: 动手/定方案前按需调用 `skill`（或读取 `.agents/skills/<name>/SKILL.md`）加载: **{', '.join(rec_skills)}**。\n"
        if rec_skills else ""
    )

    judge_mandate = ""
    if role == "judge" or oc_agent == "judge":
        judge_mandate = (
            "- **JUDGE 两段式与 Anchor Vault 硬审**: 第一段对照目标锚点与指挥路线防 UI 膨胀/V0.1 越界；"
            "第二段逐条审验零外连、顶栏 <=5 控件、无侧栏/无弹窗/无空白表单、零明文 localStorage、`cargo test` + `svelte-check` + `verify_freeze_list.py`。\n"
        )

    collab_block = (
        "[COLLABORATION: config/WAVE_PROTOCOL.md + 连带背书]\n"
        "- 开波或碰撞前先读 `records/DECISIONS.md` 最近 5 条；无异议签字即承担第一设计连带责任。\n"
        if policy != "leaf"
        else "[LEAF WORKER]\n- 直接交付授权范围内真实改动与验证命令退出码，遇上游契约隐患直接指出。\n"
    )

    header = (
        f"[AUTO-INJECTED ROLE CONTEXT]\n"
        f"- Assigned Role: {role} (cli_runner: `{cli_runner}`, agent: `{oc_agent}`, "
        f"model: `{tier_cfg['model']}`{effort_str}, policy: `{policy}`, tier: {tier})\n"
        f"{kb_block}{skill_load_block}{subagent_override}{judge_mandate}{collab_block}\n"
        f"{card}\n\n---\n\n"
    )
    return header + spec_text.lstrip()


def _register_runtime_proc(db_path: pathlib.Path, proc_id: str, task_id: str | None, batch_id: str | None, role: str, pid: int) -> None:
    if not db_path.is_file():
        return
    now = int(time.time())
    conn = sqlite3.connect(str(db_path), timeout=5.0)
    try:
        conn.execute("PRAGMA busy_timeout = 5000;")
        conn.execute(
            "INSERT OR REPLACE INTO runtime_processes (proc_id, task_id, batch_id, role_name, pid, pgid, assigned_ports, started_at, last_heartbeat_at) VALUES (?, ?, ?, ?, ?, ?, NULL, ?, ?)",
            (proc_id, task_id, batch_id, role, pid, pid, now, now),
        )
        conn.commit()
    finally:
        conn.close()


def _heartbeat_proc(db_path: pathlib.Path, proc_id: str) -> None:
    if not db_path.is_file():
        return
    conn = sqlite3.connect(str(db_path), timeout=5.0)
    try:
        conn.execute("UPDATE runtime_processes SET last_heartbeat_at = ? WHERE proc_id = ?", (int(time.time()), proc_id))
        conn.commit()
    finally:
        conn.close()


def _unregister_proc(db_path: pathlib.Path, proc_id: str) -> None:
    if not db_path.is_file():
        return
    conn = sqlite3.connect(str(db_path), timeout=5.0)
    try:
        conn.execute("DELETE FROM runtime_processes WHERE proc_id = ?", (proc_id,))
        conn.commit()
    finally:
        conn.close()


def run_with_watchdog(
    cmd: list[str],
    cwd: pathlib.Path,
    env: dict[str, str],
    wall_timeout: int,
    silence_timeout: int,
    stdin_text: str | None = None,
    db_path: pathlib.Path = DEFAULT_DB,
    task_id: str | None = None,
    batch_id: str | None = None,
    role: str = "worker",
) -> tuple[int, str, str | None]:
    popen_kwargs: dict = {
        "cwd": str(cwd),
        "env": env,
        "stdin": subprocess.PIPE if stdin_text is not None else subprocess.DEVNULL,
        "stdout": subprocess.PIPE,
        "stderr": subprocess.STDOUT,
        "text": True,
        "encoding": "utf-8",
        "errors": "replace",
        "bufsize": 1,
    }
    if os.name == "nt":
        popen_kwargs["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP
    else:
        popen_kwargs["start_new_session"] = True

    proc = subprocess.Popen(cmd, **popen_kwargs)
    proc_id = f"{role}-{task_id or 'adhoc'}-{proc.pid}"
    _register_runtime_proc(db_path, proc_id, task_id, batch_id, role, proc.pid)

    if stdin_text is not None and proc.stdin is not None:
        try:
            proc.stdin.write(stdin_text)
            proc.stdin.close()
        except Exception:
            pass

    out_q: queue.Queue[str | None] = queue.Queue()

    def _reader() -> None:
        assert proc.stdout is not None
        for line in proc.stdout:
            out_q.put(line)
        out_q.put(None)

    t = threading.Thread(target=_reader, daemon=True)
    t.start()

    lines: list[str] = []
    start_ts = time.monotonic()
    last_out_ts = start_ts
    last_hb = start_ts
    fail_reason: str | None = None

    try:
        while True:
            now = time.monotonic()
            if now - start_ts > wall_timeout:
                fail_reason = "WALL_TIMEOUT"
                kill_pid_tree(proc.pid, proc.pid)
                break
            if now - last_out_ts > silence_timeout:
                fail_reason = "SILENCE_TIMEOUT"
                kill_pid_tree(proc.pid, proc.pid)
                break
            if now - last_hb >= 10.0:
                _heartbeat_proc(db_path, proc_id)
                last_hb = now
            try:
                item = out_q.get(timeout=0.5)
            except queue.Empty:
                if proc.poll() is not None and not t.is_alive():
                    break
                continue
            if item is None:
                break
            last_out_ts = time.monotonic()
            lines.append(item)

        rc = proc.wait(timeout=5) if fail_reason is None else 124
    finally:
        try:
            if proc.poll() is None:
                proc.wait(timeout=2)
        except Exception:
            pass
        if proc.stdout is not None:
            try:
                proc.stdout.close()
            except Exception:
                pass
        _unregister_proc(db_path, proc_id)

    return rc, "".join(lines), fail_reason


def cmd_list() -> int:
    roles = load_presets().get("roles", {})
    for name, info in roles.items():
        t0 = resolve_tier(name, 0)
        var = t0.get("variant") or info.get("variant") or ""
        model_disp = f"{t0['model']}#{var}" if var else t0["model"]
        chain_len = len(info.get("fallback_chain", [])) or 1
        print(
            f"{name:17s} | mode={info['mode']:8s} | cli={t0.get('cli_runner','opencode'):8s} "
            f"| model={model_disp:42s} | tiers={chain_len} | skills={','.join(info['recommended_skills'])}"
        )
    return 0


def cmd_prepare(role: str, worktree: str, spec_file: str | None, out_spec: str | None, tier: int = 0, in_place: bool = False, task_id: str | None = None, strict_contract: bool = False) -> int:
    wt = _normalize_worktree_input(worktree)
    tier_cfg = resolve_tier(role, tier)
    if wt is not None and tier_cfg.get("cli_runner", "opencode") == "opencode" and in_place:
        wt.mkdir(parents=True, exist_ok=True)
    res = ensure_worktree_role_config(role, wt, tier=tier, isolated=not in_place, task_id=task_id)
    res.pop("isolated_config_json", None)
    if spec_file:
        spec_body = pathlib.Path(spec_file).read_text(encoding="utf-8")
        c_check = validate_dispatch_contract(spec_body, role, strict=strict_contract)
        res["contract_check"] = c_check
        prepared = build_prepared_spec(role, spec_body, tier=tier, strict_contract=strict_contract)
        if out_spec:
            pathlib.Path(out_spec).write_text(prepared, encoding="utf-8", newline="\n")
            res["prepared_spec"] = out_spec
        else:
            res["prepared_spec_preview"] = prepared[:300]
    print(json.dumps(res, ensure_ascii=False, indent=2))
    return 0


def cmd_launch(
    role: str,
    worktree: str,
    spec_file: str,
    title: str | None,
    dry_run: bool,
    tier: int = 0,
    exec_mode: str = "isolated",
    task_id: str | None = None,
    batch_id: str | None = None,
    wall_timeout: int | None = None,
    silence_timeout: int | None = None,
    db_path: pathlib.Path = DEFAULT_DB,
    strict_contract: bool = False,
) -> int:
    info = get_role(role)
    chain = info.get("fallback_chain") or [resolve_tier(role, tier)]
    max_tier = len(chain) - 1
    wt = _normalize_worktree_input(worktree)
    if wt is not None and not wt.exists():
        wt = WORKSPACE_ROOT
    eff_wt = wt or WORKSPACE_ROOT

    spec_body = pathlib.Path(spec_file).read_text(encoding="utf-8")
    validate_dispatch_contract(spec_body, role, strict=strict_contract)

    w_cfg = info.get("watchdog") or {}
    eff_wall = wall_timeout or int(w_cfg.get("wall_timeout_sec") or DEFAULT_WALL_TIMEOUTS.get(role, 600))
    eff_silence = silence_timeout or int(w_cfg.get("silence_timeout_sec") or DEFAULT_SILENCE_TIMEOUT)

    tier_cfg = resolve_tier(role, tier)
    cli_runner = tier_cfg.get("cli_runner", "opencode")
    use_isolated = exec_mode != "in-place"

    prep = ensure_worktree_role_config(role, eff_wt, tier=tier, isolated=(use_isolated or dry_run or cli_runner == "agy"), task_id=task_id)
    prepared = build_prepared_spec(role, spec_body, tier=tier, strict_contract=strict_contract)

    run_spec_dir = WORKSPACE_ROOT / "tmp" / "run_specs"
    run_spec_dir.mkdir(parents=True, exist_ok=True)
    spec_tag = (task_id or f"{role}_{int(time.time())}_{os.getpid()}").replace("/", "_").replace(":", "_")
    temp_spec_path = run_spec_dir / f"{spec_tag}.md"
    temp_spec_path.write_text(prepared, encoding="utf-8", newline="\n")
    temp_spec = str(temp_spec_path)

    env = dict(os.environ)
    env["PYTHONIOENCODING"] = "utf-8"
    env["PYTHONUTF8"] = "1"

    if cli_runner == "agy":
        agy_bin = shutil.which("agy") or "agy"
        agy_mode = tier_cfg.get("agy_mode") or info.get("agy_mode", "accept-edits")
        prompt_arg = f"Read and strictly execute the full role context and task instructions in: {temp_spec}"
        cmd = [
            agy_bin, "-p", prompt_arg,
            "--model", tier_cfg["model"],
            "--mode", agy_mode,
            "--output-format", "json",
            "--add-dir", str(eff_wt),
        ]
        if agy_mode == "accept-edits":
            cmd.append("--dangerously-skip-permissions")
        if dry_run:
            print(json.dumps({"exec_mode": "agy-cli", "prepared": {k: v for k, v in prep.items() if k != "isolated_config_json"}, "command": cmd, "temp_spec": temp_spec, "watchdog": {"wall": eff_wall, "silence": eff_silence}}, ensure_ascii=False, indent=2))
            temp_spec_path.unlink(missing_ok=True)
            return 0
        rc, out, fail_reason = run_with_watchdog(
            cmd, eff_wt, env, eff_wall, eff_silence, stdin_text=None, db_path=db_path, task_id=task_id, batch_id=batch_id, role=role
        )
        sys.stdout.write(out)
        if rc != 0 and tier < max_tier:
            sys.stderr.write(f"[role_launcher] agy tier={tier} failed ({fail_reason or rc}), deterministic fallback -> tier={tier+1}\n")
            return cmd_launch(role, worktree, spec_file, title, dry_run, tier + 1, exec_mode, task_id, batch_id, wall_timeout, silence_timeout, db_path, strict_contract)
        return rc

    oc_bin = shutil.which("opencode") or "opencode"
    oc_agent = tier_cfg.get("opencode_agent") or info.get("opencode_agent") or role
    model_arg = _normalize_opencode_model(tier_cfg["model"])
    variant = tier_cfg.get("variant") or info.get("variant")
    if variant and "#" not in model_arg:
        model_arg = f"{model_arg}#{variant}"
    cmd = [
        oc_bin, "run", "--format", "json",
        "--agent", oc_agent,
        "--model", model_arg,
        "--title", title or f"{role} ({task_id or 'isolated'})",
        "--file", temp_spec,
        "Follow the attached role context and task instructions strictly.",
    ]
    if prep.get("isolated_config"):
        env["OPENCODE_CONFIG"] = prep["isolated_config"]
    if prep.get("isolated_config_json"):
        env["OPENCODE_CONFIG_CONTENT"] = prep["isolated_config_json"]
    if dry_run:
        print(json.dumps({"exec_mode": "opencode-cli", "prepared": {k: v for k, v in prep.items() if k != "isolated_config_json"}, "command": cmd, "env_injected": ["OPENCODE_CONFIG", "OPENCODE_CONFIG_CONTENT"], "temp_spec": temp_spec, "watchdog": {"wall": eff_wall, "silence": eff_silence}}, ensure_ascii=False, indent=2))
        temp_spec_path.unlink(missing_ok=True)
        if prep.get("isolated_config"):
            pathlib.Path(prep["isolated_config"]).unlink(missing_ok=True)
        return 0

    rc, out, fail_reason = run_with_watchdog(
        cmd, eff_wt, env, eff_wall, eff_silence, stdin_text=None, db_path=db_path, task_id=task_id, batch_id=batch_id, role=role
    )
    sys.stdout.write(out)
    if rc != 0 and tier < max_tier:
        sys.stderr.write(f"[role_launcher] opencode tier={tier} failed ({fail_reason or rc}), deterministic fallback -> tier={tier+1}\n")
        return cmd_launch(role, worktree, spec_file, title, dry_run, tier + 1, exec_mode, task_id, batch_id, wall_timeout, silence_timeout, db_path, strict_contract)
    return rc


MCP_TOOLS = [
    {
        "name": "list_role_presets",
        "description": "List all Anchor Vault project role presets (agy CLI + opencode CLI).",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "get_role_card",
        "description": "Return role card, model chain, recommended skills and KB pointer for a given role.",
        "inputSchema": {
            "type": "object",
            "properties": {"role": {"type": "string", "description": "Role name in config/role_presets.json"}},
            "required": ["role"],
        },
    },
    {
        "name": "prepare_worktree_role",
        "description": "Generate isolated role config before launching an agy or OpenCode CLI session.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "role": {"type": "string"},
                "worktree_path": {"type": "string"},
                "tier": {"type": "integer"},
                "isolated": {"type": "boolean"},
            },
            "required": ["role", "worktree_path"],
        },
    },
]


def handle_mcp_call(name: str, args: dict) -> dict:
    if name == "list_role_presets":
        return {"content": [{"type": "text", "text": json.dumps(load_presets(), ensure_ascii=False, indent=2)}]}
    if name == "get_role_card":
        role = str(args.get("role", "")).strip()
        info = get_role(role)
        card = read_role_card(role)
        chain_desc = json.dumps(info.get("fallback_chain", [{"cli_runner": info.get("cli_runner", "opencode"), "model": info["model"]}]), ensure_ascii=False)
        text = (
            f"Role: {role}\nCLI Runner: {info.get('cli_runner', 'opencode')} / {info.get('opencode_agent', role)}\n"
            f"Model Chain: {chain_desc}\n"
            f"Recommended Skills: {', '.join(info.get('recommended_skills', []))}\n"
            f"KB Index: state/KB_INDEX.md\n\n{card}"
        )
        return {"content": [{"type": "text", "text": text}]}
    if name == "prepare_worktree_role":
        role = str(args.get("role", "")).strip()
        wt = pathlib.Path(str(args.get("worktree_path", "")).strip())
        tier = int(args.get("tier", 0))
        isolated = bool(args.get("isolated", True))
        res = ensure_worktree_role_config(role, wt, tier=tier, isolated=isolated)
        res.pop("isolated_config_json", None)
        return {"content": [{"type": "text", "text": json.dumps(res, ensure_ascii=False, indent=2)}]}
    raise ValueError(f"Unknown tool: {name}")


def run_mcp_stdio() -> int:
    for raw in sys.stdin:
        line = raw.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except Exception:
            continue
        req_id = req.get("id")
        method = req.get("method", "")
        params = req.get("params") or {}
        if method == "notifications/initialized":
            continue
        try:
            if method == "initialize":
                result = {
                    "protocolVersion": params.get("protocolVersion", "2024-11-05"),
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "role-presets", "version": "2.1.0"},
                }
            elif method == "tools/list":
                result = {"tools": MCP_TOOLS}
            elif method == "tools/call":
                result = handle_mcp_call(params.get("name", ""), params.get("arguments") or {})
            elif method == "ping":
                result = {}
            else:
                if req_id is not None:
                    sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Method not found: {method}"}}) + "\n")
                    sys.stdout.flush()
                continue
            if req_id is not None:
                sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": req_id, "result": result}, ensure_ascii=False) + "\n")
                sys.stdout.flush()
        except Exception as exc:
            if req_id is not None:
                sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": req_id, "error": {"code": -32000, "message": str(exc)}}) + "\n")
                sys.stdout.flush()
    return 0


def main() -> int:
    p = argparse.ArgumentParser(description="Anchor Vault V2.1 dual-CLI (agy + opencode) role launcher & MCP server")
    p.add_argument("--mcp", action="store_true", help="Run as stdio MCP server")
    sub = p.add_subparsers(dest="cmd")

    sub.add_parser("list", help="List role presets")

    sp = sub.add_parser("prepare", help="Prepare isolated config & role card")
    sp.add_argument("--role", required=True)
    sp.add_argument("--worktree", required=True)
    sp.add_argument("--tier", type=int, default=0)
    sp.add_argument("--spec-file")
    sp.add_argument("--out-spec")
    sp.add_argument("--task-id")
    sp.add_argument("--in-place", action="store_true")
    sp.add_argument("--strict-contract", action="store_true")

    sl = sub.add_parser("launch", help="Launch role via agy CLI or opencode CLI with Watchdog")
    sl.add_argument("--role", required=True)
    sl.add_argument("--worktree", required=True)
    sl.add_argument("--tier", type=int, default=0)
    sl.add_argument("--spec-file", required=True)
    sl.add_argument("--task-title")
    sl.add_argument("--dry-run", action="store_true")
    sl.add_argument("--exec-mode", choices=["isolated", "in-place"], default="isolated")
    sl.add_argument("--task-id")
    sl.add_argument("--batch-id")
    sl.add_argument("--wall-timeout", type=int)
    sl.add_argument("--silence-timeout", type=int)
    sl.add_argument("--db", default=str(DEFAULT_DB))
    sl.add_argument("--strict-contract", action="store_true")

    scd = sub.add_parser("check-dispatch")
    scd.add_argument("--role", required=True)
    scd.add_argument("--file", required=True)
    scd.add_argument("--strict", action="store_true")

    args = p.parse_args()
    if args.mcp:
        return run_mcp_stdio()
    if args.cmd == "list":
        return cmd_list()
    if args.cmd == "prepare":
        return cmd_prepare(args.role, args.worktree, args.spec_file, args.out_spec, tier=args.tier, in_place=args.in_place, task_id=args.task_id, strict_contract=args.strict_contract)
    if args.cmd == "check-dispatch":
        text = pathlib.Path(args.file).read_text(encoding="utf-8")
        try:
            res = validate_dispatch_contract(text, args.role, strict=args.strict)
        except ValueError as exc:
            print(json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False, indent=2), file=sys.stderr)
            return 2
        print(json.dumps(res, ensure_ascii=False, indent=2))
        return 0
    if args.cmd == "launch":
        try:
            return cmd_launch(
                args.role, args.worktree, args.spec_file, args.task_title, args.dry_run,
                tier=args.tier, exec_mode=args.exec_mode, task_id=args.task_id,
                batch_id=args.batch_id, wall_timeout=args.wall_timeout, silence_timeout=args.silence_timeout,
                db_path=pathlib.Path(args.db), strict_contract=args.strict_contract,
            )
        except ValueError as exc:
            print(json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False, indent=2), file=sys.stderr)
            return 2
    p.print_help()
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
