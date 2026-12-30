<!-- WO-UX-D2-02 · 顶栏过境防窥盾牌（Travel Mode 5 步归位 2 步）
     盾牌钮常驻顶栏掩码钮旁；浮层两区：快速掩码切换 + 过境瘦身控制。
     过境激活必须填 64 位十六进制备份锚点并长按 650ms 物理摩擦充能（拦 Enter，松开/失焦归零）。
     OverlayCoordinator 由 AnchoredPopover 统一接入，本组件另注册导航 Esc 退栈句柄。 -->
<script lang="ts">
  import { onDestroy, onMount } from "svelte";
  import { appState, togglePrivacyMask } from "../../stores/appState.svelte";
  import { bootstrap, hasTauriRuntime, reset, vaultStore } from "../../stores/vaultStore.svelte";
  import {
    closeTravelShield,
    navigationStore,
    openTravelShield,
    registerEscHandler,
  } from "../../stores/navigationStore.svelte";
  import {
    extractR6ErrorMessage,
    R6_PREVIEW_HINT,
    travelActivate,
    travelSetGroupSafe,
  } from "../../ipc/r6Bridge";
  import type { TravelActivateResponse, TravelSetGroupSafeResponse } from "../../generated/ipcTypes";
  import { PHYSICS_TIMING_MS } from "../../shared-ux/shared-tokens/physics";
  import AnchoredPopover from "../shared/AnchoredPopover.svelte";
  import AnchoredSelect from "../shared/AnchoredSelect.svelte";
  import VaultIcon from "../VaultIcon.svelte";

  const HOLD_MS = PHYSICS_TIMING_MS.holdDesktop;
  const zh = $derived(appState.lang === "zh");
  const isPreview = $derived(!hasTauriRuntime());
  const fullMask = $derived(appState.maskingMode === "full");
  const shieldOpen = $derived(navigationStore.travelShieldOpen);

  let groupId = $state("");
  let groupSafe = $state(true);
  let backupAnchor = $state("");
  let busy = $state(false);
  let err = $state<string | null>(null);
  let ok = $state<string | null>(null);
  let groupResult = $state<TravelSetGroupSafeResponse | null>(null);
  let activateResult = $state<TravelActivateResponse | null>(null);
  let announceText = $state("");

  const groups = $derived(vaultStore.groups ?? []);
  const groupCounts = $derived.by(() => {
    const counts = new Map<string, number>();
    for (const g of groups) counts.set(g.id, 0);
    for (const e of vaultStore.entities) {
      for (const gid of e.group_ids ?? []) {
        if (counts.has(gid)) counts.set(gid, (counts.get(gid) ?? 0) + 1);
      }
    }
    return counts;
  });
  const snapshotAnchors = $derived.by(() =>
    [...(vaultStore.snapshots ?? [])]
      .filter((s) => /^[0-9a-fA-F]{64}$/.test((s.db_sha256 ?? "").trim()))
      .sort((a, b) => (b.created_at ?? 0) - (a.created_at ?? 0) || (b.generation ?? 0) - (a.generation ?? 0))
      .map((s) => ({
        id: s.id,
        generation: s.generation,
        kind: s.kind,
        fileName: s.file_name,
        createdAt: s.created_at,
        anchor: s.db_sha256.trim().toLowerCase(),
      })),
  );
  const anchorOptions = $derived.by(() => {
    const seen = new Set<string>();
    return snapshotAnchors.filter((s) => {
      if (seen.has(s.anchor)) return false;
      seen.add(s.anchor);
      return true;
    });
  });

  let wasShieldOpen = false;
  $effect(() => {
    if (shieldOpen && !wasShieldOpen) {
      wasShieldOpen = true;
      if (!backupAnchor && anchorOptions.length > 0) backupAnchor = anchorOptions[0].anchor;
    } else if (!shieldOpen) {
      wasShieldOpen = false;
    }
  });

  function groupLabel(id: string): string {
    const g = groups.find((item) => item.id === id);
    return g?.name ?? (zh ? "未知分组" : "Unknown group");
  }

  function anchorLabel(s: { generation: number; kind: string; fileName: string; anchor: string }): string {
    const short = `${s.anchor.slice(0, 8)}…${s.anchor.slice(-6)}`;
    return `#${s.generation} · ${s.kind} · ${s.fileName} · ${short}`;
  }

  // ---- 650ms 长按物理摩擦充能（rAF 驱动，拦 Enter，松开/失焦/切页归零） ----
  let holding = $state(false);
  let holdProgress = $state(0);
  let holdStartMs = 0;
  let holdRafId = 0;
  let holdFired = false;

  const anchorValid = $derived(/^[0-9a-fA-F]{64}$/.test(backupAnchor.trim()));
  const holdPercent = $derived(Math.round(holdProgress * 100));

  function cancelHold(): void {
    holding = false;
    holdProgress = 0;
    holdFired = false;
    if (holdRafId) {
      cancelAnimationFrame(holdRafId);
      holdRafId = 0;
    }
  }

  function clearSensitive(): void {
    cancelHold();
    groupId = "";
    backupAnchor = "";
    err = null;
    ok = null;
    groupResult = null;
    activateResult = null;
  }

  function closeShield(): void {
    clearSensitive();
    closeTravelShield(true);
  }

  function holdStep(nowMs: number): void {
    if (!holding || holdFired) return;
    const progress = (nowMs - holdStartMs) / HOLD_MS;
    holdProgress = Math.min(1, Math.max(0, progress));
    if (progress >= 1) {
      holdFired = true;
      cancelHold();
      void doActivate();
      return;
    }
    holdRafId = requestAnimationFrame(holdStep);
  }

  function startHold(event: PointerEvent | KeyboardEvent): void {
    if (busy || isPreview || holding || holdFired || appState.locked) return;
    event.preventDefault();
    if (!anchorValid) {
      err = zh ? "请先选择或粘贴 64 位十六进制备份锚点（SHA-256）" : "Choose or paste the 64-char hex backup anchor (SHA-256) first";
      announceText = err;
      return;
    }
    if (event instanceof PointerEvent) {
      try {
        (event.currentTarget as HTMLElement).setPointerCapture(event.pointerId);
      } catch {
        /* 合成事件容错 */
      }
    }
    holding = true;
    holdProgress = 0;
    holdStartMs = performance.now();
    holdRafId = requestAnimationFrame(holdStep);
    announceText = zh ? "按住确认中，保持按压直至充能完成" : "Hold to confirm; keep pressing until charged";
  }

  function onHoldKeyDown(event: KeyboardEvent): void {
    if (event.key === "Enter") {
      // 硬拦 Enter：防键盘一键误触过境瘦身，必须按住空格真实摩擦确认。
      event.preventDefault();
      announceText = zh
        ? "已拦截 Enter 键：请按住空格完成摩擦确认"
        : "Enter blocked: hold Space to friction-confirm";
      return;
    }
    if (event.key === " " && !event.repeat) startHold(event);
  }

  function onHoldKeyUp(event: KeyboardEvent): void {
    if (event.key === " " || event.key === "Enter") {
      event.preventDefault();
      if (holding && !holdFired) {
        cancelHold();
        announceText = zh ? "已松开，确认进度已归零" : "Released; confirmation progress reset";
      }
    }
  }

  function onHoldRelease(): void {
    if (holding && !holdFired) {
      cancelHold();
      announceText = zh ? "已松开，确认进度已归零" : "Released; confirmation progress reset";
    }
  }

  async function doSetGroupSafe(): Promise<void> {
    if (busy) return;
    if (!groupId.trim()) {
      err = zh ? "请选择分组" : "Choose a group";
      return;
    }
    busy = true;
    err = null;
    ok = null;
    try {
      groupResult = await travelSetGroupSafe({ group_id: groupId.trim(), travel_safe: groupSafe });
      const safeName = groupLabel(groupResult.group_id);
      ok = groupResult.travel_safe
        ? zh
          ? `分组已标记为过境安全 · ${safeName}`
          : `Group marked travel-safe · ${safeName}`
        : zh
          ? `分组已取消过境安全标记 · ${safeName}`
          : `Group travel-safe mark removed · ${safeName}`;
    } catch (raw) {
      err = extractR6ErrorMessage(raw, zh ? "标记安全分组失败" : "Failed to mark group safe");
    } finally {
      busy = false;
    }
  }

  async function doActivate(): Promise<void> {
    if (busy || !anchorValid) return;
    busy = true;
    err = null;
    ok = null;
    const anchor = backupAnchor.trim().toLowerCase();
    backupAnchor = "";
    try {
      activateResult = await travelActivate({ backup_anchor_sha256: anchor });
      reset();
      if (hasTauriRuntime()) {
        await bootstrap().catch(() => undefined);
      }
      ok = zh
        ? `过境瘦身完成 · 保留 ${activateResult.kept_group_count} 组 / 瘦身 ${activateResult.purged_group_count} 组`
        : `Travel slimming done · kept ${activateResult.kept_group_count} groups / purged ${activateResult.purged_group_count}`;
    } catch (raw) {
      err = extractR6ErrorMessage(raw, zh ? "过境激活失败，请核对备份锚点" : "Travel activation failed; check backup anchor");
    } finally {
      busy = false;
    }
  }

  function onVisibilityChange(): void {
    if (document.hidden) {
      cancelHold();
      clearSensitive();
    }
  }

  // 切页瞬间长按充能归零（浮层本身不卸载，输入仅在收起/锁屏/隐藏时清零）。
  $effect(() => {
    void appState.page;
    cancelHold();
  });

  // 收起 / 锁屏瞬间清零全部输入与结果缓冲。
  $effect(() => {
    if (!shieldOpen || appState.locked) clearSensitive();
  });

  // Esc 逐层退栈：注册导航 Esc 栈句柄（AnchoredPopover 同步处理浮层 Esc 与单实例互斥）。
  $effect(() => {
    if (!shieldOpen) return;
    const unregister = registerEscHandler("travel-shield-popover", () => {
      closeShield();
      return true;
    });
    return unregister;
  });

  onMount(() => {
    document.addEventListener("visibilitychange", onVisibilityChange);
  });
  onDestroy(() => {
    document.removeEventListener("visibilitychange", onVisibilityChange);
    clearSensitive();
  });
</script>

<AnchoredPopover
  open={shieldOpen}
  onClose={() => closeShield()}
  placement="bottom-end"
  width="348px"
  ariaLabel={zh ? "过境防窥盾牌" : "Travel shield"}
>
  {#snippet trigger()}
    <button
      type="button"
      class="top-ctrl icon-only tsp-trigger"
      class:mask-on={fullMask}
      data-topbar-travel-btn="true"
      aria-expanded={shieldOpen}
      aria-haspopup="dialog"
      title={zh ? "过境盾牌：掩码切换与 Travel Mode 过境瘦身" : "Travel shield: mask toggle & Travel Mode slimming"}
      aria-label={zh ? "过境防窥盾牌" : "Travel shield"}
      onclick={(e) => {
        if (shieldOpen) closeShield();
        else openTravelShield({ triggerEl: e.currentTarget });
      }}
    >
      <VaultIcon name="shield" size={14} />
    </button>
  {/snippet}

  {#snippet content()}
    <div class="tsp-panel" data-travel-shield-panel>
      <div class="tsp-head">
        <span class="tsp-title">{zh ? "过境盾牌" : "Travel shield"}</span>
        <button type="button" class="tsp-close" aria-label={zh ? "关闭" : "Close"} onclick={closeShield}>
          <VaultIcon name="close" size={12} />
        </button>
      </div>

      {#if isPreview}
        <div class="tsp-hint f-mono" role="status">{R6_PREVIEW_HINT}</div>
      {/if}
      {#if err}
        <div class="tsp-err f-mono" role="alert">{err}</div>
      {/if}
      {#if ok}
        <div class="tsp-hint f-mono" role="status">{ok}</div>
      {/if}

      <div class="tsp-zone">
        <span class="tsp-zone-title">{zh ? "快速掩码态" : "Privacy mask"}</span>
        <button
          type="button"
          class="tsp-mask-btn"
          class:on={fullMask}
          aria-pressed={fullMask}
          onclick={() => togglePrivacyMask()}
        >
          <VaultIcon name={fullMask ? "eye_off" : "eye"} size={13} />
          <span>
            {fullMask
              ? zh
                ? "全防窥遮罩中 · 点击露头尾"
                : "Full mask on · tap for head-tail"
              : zh
                ? "露头尾记忆态 · 点击全防窥"
                : "Head-tail preview · tap for full mask"}
          </span>
        </button>
      </div>

      <div class="tsp-zone">
        <span class="tsp-zone-title">{zh ? "Travel Mode 过境瘦身" : "Travel Mode slimming"}</span>
        <p class="tsp-note f-mono">
          {zh
            ? "先把仅需随行分组标记为安全，再长按充能执行过境瘦身；未标记数据将被物理清除。"
            : "Mark only the groups you need to carry as safe, then hold to run travel slimming; unmarked data is physically purged."}
        </p>

        {#if groups.length > 0}
          <div class="tsp-field">
            <span>{zh ? "分组（名称 · 账号数）" : "Group (name · account count)"}</span>
            <AnchoredSelect
              class="tsp-input"
              size="sm"
              options={[
                { value: "", label: zh ? "选择分组…" : "Choose a group…" },
                ...groups.map((g) => ({
                  value: g.id,
                  label: `${g.name} · ${zh ? `${groupCounts.get(g.id) ?? 0} 个账号` : `${groupCounts.get(g.id) ?? 0} accounts`}`,
                })),
              ]}
              bind:value={groupId}
              ariaLabel={zh ? "选择分组" : "Choose group"}
            />
          </div>
        {:else}
          <div class="tsp-hint f-mono" role="status">
            {zh ? "未检测到本地分组；请先在资产库创建分组，或展开下方「高级手动输入」填写分组标识。" : "No local groups detected; create one in Vault or expand Advanced manual input below."}
          </div>
        {/if}
        <div class="tsp-row">
          <AnchoredSelect
            class="tsp-input f-mono tsp-grow"
            size="sm"
            options={[
              { value: "true", label: zh ? "标记为安全分组" : "Mark travel-safe" },
              { value: "false", label: zh ? "取消安全标记" : "Remove safe mark" },
            ]}
            value={groupSafe ? "true" : "false"}
            onchange={(v) => { groupSafe = v === "true"; }}
            ariaLabel={zh ? "是否过境安全" : "Travel safe"}
          />
          <button
            type="button"
            class="btn btn-xs tsp-act"
            disabled={busy || isPreview || !groupId.trim()}
            onclick={() => void doSetGroupSafe()}
          >
            {groupSafe ? (zh ? "设为安全" : "Set safe") : (zh ? "取消安全" : "Remove safe")}
          </button>
        </div>
        {#if groupResult}
          <div class="tsp-meta f-mono">
            {groupLabel(groupResult.group_id)} · {groupResult.travel_safe ? (zh ? "过境安全" : "travel safe") : (zh ? "未标记安全" : "unmarked")} · {groupResult.updated_at}
          </div>
        {/if}

        {#if anchorOptions.length > 0}
          <div class="tsp-field">
            <span>{zh ? "备份锚点（最新本地加密快照）" : "Backup anchor (latest local snapshot)"}</span>
            <AnchoredSelect
              class="tsp-input f-mono"
              size="sm"
              options={[
                ...(!anchorValid ? [{ value: "", label: zh ? "选择最新加密快照…" : "Choose latest encrypted snapshot…" }] : []),
                ...anchorOptions.map((opt) => ({ value: opt.anchor, label: anchorLabel(opt) })),
              ]}
              bind:value={backupAnchor}
              ariaLabel={zh ? "选择备份锚点" : "Choose backup anchor"}
            />
          </div>
        {:else}
          <div class="tsp-hint f-mono" role="status">
            {zh ? "未检测到本地加密快照：请先前往「设置 → 备份」创建快照并导出 .avbackup，再回来选用锚点。" : "No local encrypted snapshot found: create/export a backup in Settings → Backup first, then pick its anchor here."}
          </div>
        {/if}
        {#if backupAnchor.length > 0 && !anchorValid}
          <div class="tsp-err f-mono" role="alert">
            {zh ? `锚点格式无效 · ${backupAnchor.trim().length}/64 位十六进制` : `Invalid anchor · ${backupAnchor.trim().length}/64 hex chars`}
          </div>
        {/if}
        <details class="tsp-adv" open={anchorOptions.length === 0}>
          <summary>{zh ? "高级手动输入" : "Advanced manual input"}</summary>
          <div class="tsp-adv-body">
            <label class="tsp-field">
              <span>{zh ? "手动分组标识（离线/跨机应急）" : "Manual group id (offline/emergency)"}</span>
              <input
                class="tsp-input f-mono"
                bind:value={groupId}
                autocomplete="off"
                spellcheck={false}
                placeholder="group-id"
              />
            </label>
            <label class="tsp-field">
              <span>{zh ? "手动备份锚点（64 位十六进制 SHA-256）" : "Manual backup anchor (64-char hex SHA-256)"}</span>
              <input
                class="tsp-input f-mono"
                bind:value={backupAnchor}
                autocomplete="off"
                spellcheck={false}
                maxlength="64"
                placeholder={zh ? "粘贴备份锚点" : "Paste backup anchor"}
                aria-invalid={!anchorValid && backupAnchor.length > 0}
              />
            </label>
          </div>
        </details>

        <button
          type="button"
          class="tsp-hold"
          class:holding={holding}
          disabled={busy || isPreview || appState.locked}
          aria-label={zh ? "长按 650ms 执行 Travel Mode 过境瘦身" : "Hold 650ms to run Travel Mode slimming"}
          data-hold-ms={HOLD_MS}
          onpointerdown={(e) => startHold(e)}
          onpointerup={onHoldRelease}
          onpointercancel={cancelHold}
          onpointerleave={onHoldRelease}
          onkeydown={onHoldKeyDown}
          onkeyup={onHoldKeyUp}
          onblur={cancelHold}
        >
          <span class="tsp-hold-fill" style={`transform: scaleX(${holdProgress})`}></span>
          <span class="tsp-hold-label">
            {#if busy}
              {zh ? "执行中…" : "Running…"}
            {:else if holding}
              {zh ? `充能中 ${holdPercent}%` : `Charging ${holdPercent}%`}
            {:else}
              {zh ? "长按 650ms 过境瘦身" : "Hold 650ms travel slimming"}
            {/if}
          </span>
        </button>
        <span class="tsp-hint f-mono">
          {zh ? "指针按住或按住空格；Enter 已拦截，松开/失焦即归零" : "Pointer hold or hold Space; Enter blocked, release resets"}
        </span>

        {#if activateResult}
          <dl class="tsp-kv">
            <div class="tsp-kv-row"><dt>{zh ? "保留分组" : "Kept groups"}</dt><dd class="f-mono">{activateResult.kept_group_count}</dd></div>
            <div class="tsp-kv-row"><dt>{zh ? "瘦身分组" : "Purged groups"}</dt><dd class="f-mono">{activateResult.purged_group_count}</dd></div>
            <div class="tsp-kv-row"><dt>{zh ? "瘦身资产" : "Purged entities"}</dt><dd class="f-mono">{activateResult.purged_entity_count}</dd></div>
            <div class="tsp-kv-row"><dt>{zh ? "审计序号" : "Audit seq"}</dt><dd class="f-mono">{activateResult.audit_seq}</dd></div>
          </dl>
        {/if}
      </div>

      <span class="tsp-sr-only" aria-live="polite">{announceText}</span>
    </div>
  {/snippet}
</AnchoredPopover>

<style>
  .top-ctrl {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    gap: 5px;
    height: 28px;
    padding: 0 9px;
    border: 1px solid transparent;
    border-radius: var(--r-control, 7px);
    background: transparent;
    color: var(--t-1);
    font-size: 12px;
    cursor: pointer;
    white-space: nowrap;
    flex-shrink: 0;
    transition: color 0.13s, background-color 0.13s, border-color 0.13s;
  }
  .top-ctrl.icon-only {
    width: 28px;
    padding: 0;
  }
  .top-ctrl:hover {
    color: var(--gold);
    background: var(--hov);
  }
  .top-ctrl.mask-on {
    color: var(--gold);
    background: var(--act);
    border-color: var(--gold);
  }

  .tsp-panel {
    display: flex;
    flex-direction: column;
    gap: 10px;
  }
  .tsp-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
  }
  .tsp-title {
    font-size: 13px;
    font-weight: 600;
    font-family: var(--font-serif);
    color: var(--t-1);
  }
  .tsp-close {
    width: 24px;
    height: 24px;
    display: inline-flex;
    align-items: center;
    justify-content: center;
    border: 1px solid var(--l-1);
    background: transparent;
    color: var(--t-3);
    cursor: pointer;
    flex-shrink: 0;
  }
  .tsp-close:hover {
    border-color: var(--l-g);
    color: var(--t-1);
  }
  .tsp-zone {
    display: flex;
    flex-direction: column;
    gap: 7px;
    padding-top: 9px;
    border-top: 1px solid var(--l-1);
  }
  .tsp-zone-title {
    font-size: 11.5px;
    font-weight: 600;
    color: var(--t-3);
    letter-spacing: 0.03em;
  }
  .tsp-note,
  .tsp-hint {
    font-size: 11px;
    color: var(--t-4);
    line-height: 1.5;
    margin: 0;
  }
  .tsp-err {
    font-size: 11.5px;
    color: var(--err);
    line-height: 1.5;
    overflow-wrap: anywhere;
  }
  .tsp-meta {
    font-size: 11px;
    color: var(--t-3);
    overflow-wrap: anywhere;
  }
  .tsp-mask-btn {
    display: flex;
    align-items: center;
    gap: 8px;
    min-height: 32px;
    padding: 6px 10px;
    border: 1px solid var(--l-2);
    border-radius: 7px;
    background: var(--bg-in);
    color: var(--t-2);
    font-size: 12px;
    cursor: pointer;
    text-align: left;
    transition: border-color 0.13s, background-color 0.13s, color 0.13s;
  }
  .tsp-mask-btn:hover {
    border-color: var(--gold);
    color: var(--t-1);
  }
  .tsp-mask-btn.on {
    border-color: var(--gold);
    background: var(--act);
    color: var(--gold);
  }
  .tsp-field {
    display: flex;
    flex-direction: column;
    gap: 4px;
    font-size: 11.5px;
    color: var(--t-3);
    line-height: 1.45;
  }
  .tsp-input {
    border: 1px solid var(--l-2);
    border-radius: 7px;
    background: var(--bg-in);
    color: var(--t-1);
    font-size: 12px;
    padding: 6px 10px;
    outline: none;
    min-height: 32px;
    min-width: 0;
    transition: border-color 0.13s;
  }
  .tsp-input:focus {
    border-color: var(--gold);
  }
  .tsp-row {
    display: flex;
    gap: 6px;
    align-items: stretch;
  }
  :global(.tsp-grow) {
    flex: 1;
  }
  .tsp-act {
    flex-shrink: 0;
  }
  .tsp-hold {
    position: relative;
    overflow: hidden;
    width: 100%;
    min-height: 44px;
    border: 1px solid var(--gold);
    border-radius: 9px;
    background: var(--bg-0);
    cursor: pointer;
    touch-action: none;
    user-select: none;
    -webkit-user-select: none;
    -webkit-touch-callout: none;
    padding: 0;
  }
  .tsp-hold:disabled {
    border-color: var(--l-2);
    cursor: default;
  }
  .tsp-hold-fill {
    position: absolute;
    inset: 0;
    background: var(--gold);
    opacity: 0.28;
    transform-origin: left center;
    transform: scaleX(0);
  }
  .tsp-hold-label {
    position: relative;
    display: block;
    text-align: center;
    font-size: 12.5px;
    font-weight: 600;
    color: var(--t-1);
    padding: 11px 10px;
    pointer-events: none;
  }
  .tsp-hold:disabled .tsp-hold-label {
    color: var(--t-4);
  }
  .tsp-kv {
    margin: 0;
    display: flex;
    flex-direction: column;
    gap: 4px;
  }
  .tsp-kv-row {
    display: flex;
    align-items: baseline;
    justify-content: space-between;
    gap: 10px;
    padding: 4px 8px;
    border: 1px solid var(--l-1);
    border-radius: 7px;
    background: var(--bg-0);
  }
  .tsp-kv dt {
    font-size: 10.5px;
    color: var(--t-3);
    white-space: nowrap;
  }
  .tsp-kv dd {
    margin: 0;
    font-size: 11.5px;
    color: var(--t-1);
    text-align: right;
  }
  .tsp-adv {
    border: 1px solid var(--l-1);
    border-radius: 7px;
    background: var(--bg-0);
    padding: 5px 8px;
  }
  .tsp-adv summary {
    font-size: 11px;
    color: var(--t-3);
    cursor: pointer;
    user-select: none;
  }
  .tsp-adv-body {
    display: flex;
    flex-direction: column;
    gap: 6px;
    padding-top: 7px;
  }
  .tsp-sr-only {
    position: absolute;
    width: 1px;
    height: 1px;
    overflow: hidden;
    clip: rect(0 0 0 0);
    white-space: nowrap;
  }
  @media (prefers-reduced-motion: reduce) {
    .tsp-hold-fill {
      transition: none;
    }
  }
</style>
