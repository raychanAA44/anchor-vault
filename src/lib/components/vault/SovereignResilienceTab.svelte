<!-- Anchor Vault · 主权恢复中枢：Shamir M-of-N 离线分片/重组 + 家庭共享子库建组与前向保密轮换（直连 r6Bridge） -->
<script lang="ts">
  import { onDestroy, onMount, tick } from "svelte";
  import { navigationStore } from "../../stores/navigationStore.svelte";
  import { appState, showToast } from "../../stores/appState.svelte";
  import { hasTauriRuntime, privateCopy, vaultStore } from "../../stores/vaultStore.svelte";
  import { claimClipboardLease, clipboardLease } from "../../stores/clipboardLease.svelte";
  import { extractR6ErrorMessage, R6_PREVIEW_HINT, shamirRecover, shamirSplit, shareGroupCreate, shareGroupRotateKey } from "../../ipc/r6Bridge";
  import { PHYSICS_TIMING_MS } from "../../shared-ux/shared-tokens/physics";
  import type { ShamirRecoverResponse, ShamirSplitResponse, ShareGroupCreateResponse, ShareGroupMemberInput, ShareGroupRoleDto, ShareGroupRotateKeyResponse } from "../../generated/ipcTypes";
  import VaultIcon from "../VaultIcon.svelte";
  import AnchoredSelect from "../shared/AnchoredSelect.svelte";
  interface MemberDraft { memberId: string; role: ShareGroupRoleDto; pubkey: string }
  const HOLD_MS = PHYSICS_TIMING_MS.holdDesktop;
  const ROLES: ShareGroupRoleDto[] = ["owner", "editor", "viewer"];
  let { active = true }: { active?: boolean } = $props();
  let srRootEl = $state<HTMLElement | null>(null);
  $effect(() => {
    const target = navigationStore.recoveryKitSovereignTarget;
    if (!active || !srRootEl) return;
    void tick().then(() => {
      const idx = target === "share_create" || target === "share_rotate" ? 1 : 0;
      const secs = srRootEl?.querySelectorAll<HTMLElement>("section");
      const sec = secs?.[idx];
      sec?.scrollIntoView({ block: "nearest" });
      const focusEl =
        target === "shamir_recover"
          ? sec?.querySelector<HTMLElement>("textarea")
          : sec?.querySelector<HTMLElement>("input, button");
      focusEl?.focus();
    });
  });
  const zh = $derived(appState.lang === "zh");
  const isPreview = $derived(!hasTauriRuntime());
  const fullMask = $derived(appState.maskingMode === "full" || appState.mask);
  let busy = $state(false);
  let err = $state<string | null>(null);
  let ok = $state<string | null>(null);
  let announce = $state("");
  let secretB64 = $state("");
  let threshold = $state(3);
  let totalShares = $state(5);
  let vaultPrefix = $state("vault");
  let splitResult = $state<ShamirSplitResponse | null>(null);
  let recoverText = $state("");
  let recoverResult = $state<ShamirRecoverResponse | null>(null);
  let shareGroupId = $state("");
  let shareGroupTarget = $state("");
  let shareSalt = $state("");
  let members = $state<MemberDraft[]>([{ memberId: "", role: "owner", pubkey: "" }]);
  let shareResult = $state<ShareGroupCreateResponse | null>(null);
  let removedMemberId = $state("");
  let rotateResult = $state<ShareGroupRotateKeyResponse | null>(null);
  let holding = $state(false);
  let holdProgress = $state(0);
  let holdStartMs = 0;
  let holdRafId = 0;
  let holdFired = false;
  let runSeq = 0;
  const groups = $derived(vaultStore.groups ?? []);
  const groupShareNames = $derived(Array.from(new Set(groups.map((g) => g.name.trim()).filter(Boolean))));
  const memberCandidates = $derived.by(() => {
    const ids = new Set<string>();
    for (const m of members) {
      const id = m.memberId.trim();
      if (id) ids.add(id);
    }
    for (const env of shareResult?.envelopes ?? []) {
      if (env.member_id) ids.add(env.member_id);
    }
    return Array.from(ids);
  });
  function groupNameById(id: string): string {
    return groups.find((g) => g.id === id)?.name ?? (zh ? "手动分组" : "Manual group");
  }
  const shamirValid = $derived(threshold >= 2 && totalShares >= threshold && totalShares <= 16);
  const rotateBlocked = $derived(fullMask || appState.locked || busy || !shareResult);
  function cancelHold(): void {
    holding = false; holdProgress = 0; holdFired = false;
    if (holdRafId) { cancelAnimationFrame(holdRafId); holdRafId = 0; }
  }
  function clearSensitive(): void {
    runSeq += 1; busy = false; cancelHold();
    secretB64 = ""; splitResult = null; recoverText = ""; recoverResult = null;
    shareGroupId = ""; shareGroupTarget = ""; shareSalt = "";
    members = [{ memberId: "", role: "owner", pubkey: "" }];
    shareResult = null; removedMemberId = ""; rotateResult = null;
  }
  function clearAll(): void { clearSensitive(); err = null; ok = null; announce = ""; }
  function report(message: string): void { ok = message; announce = message; }
  function clampShamir(): void {
    if (!Number.isFinite(threshold) || threshold < 2) threshold = 2;
    if (threshold > 16) threshold = 16;
    if (!Number.isFinite(totalShares) || totalShares < threshold) totalShares = threshold;
    if (totalShares > 16) totalShares = 16;
  }
  function setPreset(m: number, n: number): void { threshold = m; totalShares = n; }
  function roleLabel(role: ShareGroupRoleDto): string {
    if (role === "owner") return zh ? "所有者" : "Owner";
    if (role === "editor") return zh ? "编辑者" : "Editor";
    return zh ? "只读" : "Viewer";
  }
  function randomSaltB64(): string {
    const bytes = new Uint8Array(32);
    crypto.getRandomValues(bytes);
    let binary = "";
    bytes.forEach((b) => { binary += String.fromCharCode(b); });
    return btoa(binary);
  }
  function validMembers(): ShareGroupMemberInput[] {
    return members
      .filter((m) => m.memberId.trim() && m.pubkey.trim())
      .map((m) => ({ member_id: m.memberId.trim(), role: m.role, recipient_pubkey_b64: m.pubkey.trim() }));
  }
  function addMember(): void { members = [...members, { memberId: "", role: "viewer", pubkey: "" }]; }
  function removeMember(index: number): void {
    members = members.filter((_, i) => i !== index);
    if (members.length === 0) members = [{ memberId: "", role: "owner", pubkey: "" }];
  }
  async function copyWithLease(leaseId: string, value: string, label: string): Promise<void> {
    if (fullMask || appState.locked) { showToast(zh ? "全防窥态已拦截明文复制" : "Blocked in privacy mask mode"); return; }
    try {
      const res = await privateCopy({ text: value, action: "private_copy", context: "vault", target_field: leaseId }, `${zh ? "已复制" : "Copied"} · ${label} · 30s`);
      if (!res) throw new Error("copy_failed");
      claimClipboardLease(leaseId, 30_000, label);
    } catch { showToast(zh ? "复制失败，未写入剪贴板" : "Copy failed"); }
  }
  async function copyRecoveredSecret(): Promise<void> {
    const secret = recoverResult?.secret_b64;
    if (!secret) return;
    await copyWithLease("sr:recover", secret, zh ? "重组结果" : "Recovered secret");
  }
  async function doSplit(): Promise<void> {
    if (busy || fullMask || appState.locked) return;
    clampShamir();
    if (!secretB64.trim()) { err = zh ? "请输入待分片种子（Base64）" : "Enter secret (Base64) to split"; return; }
    if (!shamirValid) { err = zh ? "门限须满足 2 ≤ M ≤ N ≤ 16" : "Threshold must satisfy 2 ≤ M ≤ N ≤ 16"; return; }
    const seq = ++runSeq;
    const secret = secretB64.trim();
    const m = threshold;
    const n = totalShares;
    const prefix = vaultPrefix.trim() || "vault";
    busy = true; err = null; ok = null; announce = ""; splitResult = null; recoverResult = null;
    try {
      const res = await shamirSplit({ secret_b64: secret, threshold: m, total_shares: n, vault_id_prefix: prefix });
      if (seq !== runSeq) return;
      splitResult = res;
      secretB64 = "";
      report(zh ? `已生成 ${res.shares.length} 份 AVSH 纸卡分片（${m}-of-${n}）` : `Generated ${res.shares.length} AVSH paper shares (${m}-of-${n})`);
    } catch (raw) {
      if (seq !== runSeq) return;
      err = extractR6ErrorMessage(raw, zh ? "分片失败" : "Split failed");
    } finally { if (seq === runSeq) busy = false; }
  }
  function splitShareInputs(raw: string): string[] {
    const trimmed = raw.trim();
    if (!trimmed) return [];
    const header = "ANCHOR-VAULT SHAMIR SHARE CARD v1";
    if (!trimmed.includes(header)) {
      return trimmed.split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
    }
    const parts: string[] = [];
    let current: string[] = [];
    for (const line of raw.split(/\r?\n/)) {
      const clean = line.trim();
      if (clean === header && current.some(Boolean)) {
        parts.push(current.join("\n").trim());
        current = [];
      }
      if (clean || current.length > 0) current.push(clean);
    }
    if (current.some(Boolean)) parts.push(current.join("\n").trim());
    return parts.filter(Boolean);
  }

  async function doRecover(): Promise<void> {
    if (busy || fullMask || appState.locked) return;
    const lines = splitShareInputs(recoverText);
    if (lines.length === 0) { err = zh ? "请粘贴分片（每行一份 Base64，或直接粘贴 AVSH 纸卡文本）" : "Paste shares (one Base64 per line or AVSH paper card text)"; return; }
    const seq = ++runSeq;
    busy = true; err = null; ok = null; announce = ""; recoverResult = null;
    try {
      const res = await shamirRecover({ shares_b64: lines });
      if (seq !== runSeq) return;
      recoverResult = res;
      recoverText = "";
      report(zh ? `重组校验通过 · 门限 ${res.threshold} · 已集齐 ${res.share_count}/${res.total_shares} 份` : `Recovered · threshold ${res.threshold} · ${res.share_count}/${res.total_shares} shares`);
    } catch (raw) {
      if (seq !== runSeq) return;
      err = extractR6ErrorMessage(raw, zh ? "重组失败，请核对集齐份数与分片完整性" : "Recovery failed; check share count and integrity");
    } finally { if (seq === runSeq) busy = false; }
  }
  async function doShareCreate(): Promise<void> {
    if (busy || fullMask || appState.locked) return;
    if (!shareGroupId.trim()) { err = zh ? "请选择或输入共享组标识" : "Choose or enter share group id"; return; }
    const list = validMembers();
    if (list.length === 0) { err = zh ? "请填写至少一名成员标识与公钥" : "Enter at least one member with public key"; return; }
    if (!shareSalt.trim()) shareSalt = randomSaltB64();
    const seq = ++runSeq;
    const salt = shareSalt.trim();
    busy = true; err = null; ok = null; announce = ""; shareResult = null; rotateResult = null;
    try {
      const res = await shareGroupCreate({ share_group_id: shareGroupId.trim(), group_id: shareGroupTarget.trim() || undefined, members: list, hkdf_salt_b64: salt });
      if (seq !== runSeq) return;
      shareResult = res;
      shareSalt = "";
      report(zh ? `共享子库已创建 · 密钥纪元 ${res.key_epoch} · ${res.kem_alg}` : `Share group created · epoch ${res.key_epoch} · ${res.kem_alg}`);
    } catch (raw) {
      if (seq !== runSeq) return;
      err = extractR6ErrorMessage(raw, zh ? "建组失败" : "Create group failed");
    } finally { if (seq === runSeq) busy = false; }
  }
  async function doShareRotate(): Promise<void> {
    if (busy || fullMask || appState.locked || !shareResult) return;
    const removed = removedMemberId.trim();
    if (!removed) { err = zh ? "请选择或输入待移出的成员标识" : "Choose or enter member to remove"; return; }
    const remaining = validMembers().filter((m) => m.member_id !== removed);
    if (remaining.length === 0) { err = zh ? "移除后至少保留一名成员" : "Keep at least one member after removal"; return; }
    if (!shareSalt.trim()) shareSalt = randomSaltB64();
    const seq = ++runSeq;
    const salt = shareSalt.trim();
    const base = shareResult;
    busy = true; err = null; ok = null; announce = ""; rotateResult = null;
    try {
      const res = await shareGroupRotateKey({
        share_group_id: base.share_group_id,
        current_key_cold_blob_id: base.key_cold_blob_id,
        removed_member_id: removed,
        remaining_members: remaining,
        hkdf_salt_b64: salt,
      });
      if (seq !== runSeq) return;
      rotateResult = res;
      shareResult = { share_group_id: res.share_group_id, key_epoch: res.key_epoch, kem_alg: res.kem_alg, key_cold_blob_id: res.key_cold_blob_id, envelopes: res.envelopes };
      removedMemberId = "";
      shareSalt = "";
      report(zh ? `前向保密轮换完成 · 纪元 ${res.previous_key_epoch} → ${res.key_epoch}` : `Forward-secret rotation done · epoch ${res.previous_key_epoch} → ${res.key_epoch}`);
    } catch (raw) {
      if (seq !== runSeq) return;
      err = extractR6ErrorMessage(raw, zh ? "轮换失败" : "Rotation failed");
    } finally { if (seq === runSeq) busy = false; }
  }
  function holdStep(nowMs: number): void {
    if (!holding || holdFired) return;
    const progress = (nowMs - holdStartMs) / HOLD_MS;
    holdProgress = Math.min(1, Math.max(0, progress));
    if (progress >= 1) { holdFired = true; cancelHold(); void doShareRotate(); return; }
    holdRafId = requestAnimationFrame(holdStep);
  }
  function startHold(event: PointerEvent | KeyboardEvent): void {
    if (rotateBlocked || holding || holdFired) return;
    if (event instanceof KeyboardEvent && event.key === "Enter") return;
    event.preventDefault();
    if (event instanceof PointerEvent) {
      try { (event.currentTarget as HTMLElement).setPointerCapture(event.pointerId); } catch { /* 合成事件容错 */ }
    }
    holding = true; holdProgress = 0; holdStartMs = performance.now();
    holdRafId = requestAnimationFrame(holdStep);
    announce = zh ? "按住确认中，保持按压直至充能完成" : "Hold to confirm; keep pressing until charged";
  }
  function onHoldKeyDown(event: KeyboardEvent): void {
    if (event.key === "Enter") {
      event.preventDefault();
      announce = zh ? "已拦截 Enter 键：请按住空格完成摩擦确认" : "Enter blocked: hold Space to friction-confirm";
      return;
    }
    if (event.key === " " && !event.repeat) startHold(event);
  }
  function onHoldKeyUp(event: KeyboardEvent): void {
    if (event.key === " " || event.key === "Enter") {
      event.preventDefault();
      if (holding && !holdFired) { cancelHold(); announce = zh ? "已松开，确认进度已归零" : "Released; confirmation progress reset"; }
    }
  }
  function onHoldPointerUp(): void {
    if (holding && !holdFired) { cancelHold(); announce = zh ? "已松开，确认进度已归零" : "Released; confirmation progress reset"; }
  }
  function onVisibilityChange(): void {
    if (typeof document !== "undefined" && document.hidden) clearAll();
  }
  $effect(() => {
    if (appState.locked || fullMask || !active) clearAll();
  });
  onMount(() => {
    document.addEventListener("visibilitychange", onVisibilityChange);
    return () => document.removeEventListener("visibilitychange", onVisibilityChange);
  });
  onDestroy(() => { clearAll(); });
</script>
<div bind:this={srRootEl} class="sr-panel" data-sovereign-resilience>
  {#if isPreview}<div class="sr-note f-mono" role="status">{R6_PREVIEW_HINT}</div>{/if}
  {#if !fullMask && !appState.locked}
    {#if err}<div class="sr-err f-mono" role="alert">{err}</div>{/if}
    {#if ok}<div class="sr-ok f-mono" role="status" aria-live="polite">{ok}</div>{/if}
    <section class="sr-card">
      <div class="sr-title-row">
        <span class="sr-title">{zh ? "Shamir M-of-N 离线纸卡分片" : "Shamir M-of-N offline paper shards"}</span>
        <span class="sr-tag f-mono">{threshold}-of-{totalShares}</span>
      </div>
      <div class="sr-actions">
        <button type="button" class="btn btn-xs" class:is-on={threshold === 2 && totalShares === 3} onclick={() => setPreset(2, 3)}>2-of-3</button>
        <button type="button" class="btn btn-xs" class:is-on={threshold === 3 && totalShares === 5} onclick={() => setPreset(3, 5)}>3-of-5</button>
      </div>
      <label class="sr-field">
        <span>{zh ? "待分片种子（Base64）" : "Secret to shard (Base64)"}</span>
        <textarea class="sr-input f-mono" bind:value={secretB64} rows="2" autocomplete="off" spellcheck={false} placeholder={zh ? "仅驻留内存，分片后立即清零" : "Memory only; zeroed right after split"}></textarea>
      </label>
      <div class="sr-row">
        <label class="sr-field sr-grow"><span>{zh ? "门限 M" : "Threshold M"}</span><input class="sr-input f-mono" type="number" min="2" max="16" bind:value={threshold} onchange={clampShamir} /></label>
        <label class="sr-field sr-grow"><span>{zh ? "总片数 N" : "Total shares N"}</span><input class="sr-input f-mono" type="number" min="2" max="16" bind:value={totalShares} onchange={clampShamir} /></label>
        <label class="sr-field sr-grow"><span>{zh ? "金库前缀" : "Vault prefix"}</span><input class="sr-input f-mono" bind:value={vaultPrefix} maxlength="24" autocomplete="off" spellcheck={false} /></label>
      </div>
      {#if !shamirValid}<div class="sr-hint f-mono">{zh ? "须满足 2 ≤ 门限 ≤ 总数 ≤ 16" : "Must satisfy 2 ≤ M ≤ N ≤ 16"}</div>{/if}
      <div class="sr-actions">
        <button type="button" class="btn btn-xs btn-gold" disabled={busy || isPreview || !shamirValid || !secretB64.trim()} onclick={() => void doSplit()}>{zh ? "生成 AVSH 分片纸卡" : "Generate AVSH paper shards"}</button>
      </div>
      {#if splitResult}
        <div class="sr-shares" aria-live="polite">
          {#each splitResult.shares as share (share.share_index)}
            {@const shareLease = `sr:share:${share.share_index}`}
            <div class="sr-share">
              <div class="sr-share-head">
                <span class="sr-tag f-mono">#{share.share_index} / {share.total_shares}</span>
                <span class="sr-hash f-mono">{zh ? "校验" : "SHA"} {share.sha256_hex.slice(0, 12)}…</span>
                <button type="button" class="btn btn-xs" disabled={clipboardLease.activeId === shareLease} onclick={() => void copyWithLease(shareLease, share.share_b64, zh ? `分片 #${share.share_index}` : `Share #${share.share_index}`)}>
                  {clipboardLease.activeId === shareLease ? (zh ? "已租用 30s" : "Leased 30s") : (zh ? "复制单片" : "Copy share")}
                </button>
              </div>
              <pre class="sr-pre f-mono">{share.paper_card}</pre>
            </div>
          {/each}
        </div>
      {/if}
      <div class="sr-sub">{zh ? "粘贴 M 份分片离线重组核验（支持 AVSH 纸卡或 Base64）" : "Paste M shares to recover offline (AVSH paper cards or Base64)"}</div>
      <textarea class="sr-input f-mono" bind:value={recoverText} rows="4" autocomplete="off" spellcheck={false} placeholder={zh ? "每行一份 Base64 分片，或整段粘贴 AVSH 纸卡文本" : "One Base64 share per line, or paste AVSH paper card text"}></textarea>
      <div class="sr-actions">
        <button type="button" class="btn btn-xs btn-gold" disabled={busy || isPreview || !recoverText.trim()} onclick={() => void doRecover()}>{zh ? "离线重组并核验" : "Recover & verify"}</button>
      </div>
      {#if recoverResult}
        <div class="sr-result">
          <div class="sr-meta f-mono" aria-live="polite">{zh ? `门限 ${recoverResult.threshold} · 已集齐 ${recoverResult.share_count} / ${recoverResult.total_shares} 份` : `Threshold ${recoverResult.threshold} · ${recoverResult.share_count} / ${recoverResult.total_shares} shares`}</div>
          <pre class="sr-pre f-mono">{recoverResult.secret_b64}</pre>
          <div class="sr-actions">
            <button type="button" class="btn btn-xs" disabled={clipboardLease.activeId === "sr:recover"} onclick={() => void copyRecoveredSecret()}>{clipboardLease.activeId === "sr:recover" ? (zh ? "已租用 30s" : "Leased 30s") : (zh ? "复制重组结果" : "Copy recovered secret")}</button>
          </div>
        </div>
      {/if}
    </section>
    <section class="sr-card">
      <div class="sr-title-row">
        <span class="sr-title">{zh ? "家庭共享子库与前向保密轮换" : "Family share group & forward-secret rotation"}</span>
        {#if shareResult}<span class="sr-tag f-mono">{zh ? "纪元" : "Epoch"} {shareResult.key_epoch}</span>{/if}
      </div>
      {#if groups.length === 0}
        <div class="sr-hint f-mono">{zh ? "尚未检测到本地分组；可在下方「高级手动输入」填写共享组标识与绑定分组。" : "No local groups detected; use Advanced manual input below for share group id and bound group."}</div>
      {/if}
      <div class="sr-row">
        <div class="sr-field sr-grow">
          <span>{zh ? "共享组标识（现存分组名）" : "Share group id (existing group name)"}</span>
          <AnchoredSelect
            class="sr-input"
            size="sm"
            options={[
              { value: "", label: zh ? "选择共享组标识…" : "Choose share group id…" },
              ...groupShareNames.map((name) => ({ value: name, label: name })),
              ...(shareGroupId && !groupShareNames.includes(shareGroupId) ? [{ value: shareGroupId, label: shareGroupId }] : []),
            ]}
            bind:value={shareGroupId}
            ariaLabel={zh ? "共享组标识" : "Share group id"}
          />
        </div>
        <div class="sr-field sr-grow">
          <span>{zh ? "绑定分组（可选）" : "Bound group (optional)"}</span>
          <AnchoredSelect
            class="sr-input"
            size="sm"
            options={[
              { value: "", label: zh ? "不绑定分组" : "Unbound group" },
              ...groups.map((g) => ({ value: g.id, label: g.name })),
              ...(shareGroupTarget && !groups.some((g) => g.id === shareGroupTarget) ? [{ value: shareGroupTarget, label: groupNameById(shareGroupTarget) }] : []),
            ]}
            bind:value={shareGroupTarget}
            ariaLabel={zh ? "绑定分组" : "Bound group"}
          />
        </div>
      </div>
      {#each members as member, i (i)}
        <div class="sr-member">
          <input class="sr-input f-mono" bind:value={member.memberId} placeholder={zh ? "成员标识" : "Member id"} autocomplete="off" spellcheck={false} aria-label={zh ? "成员标识" : "Member id"} />
          <AnchoredSelect
            class="sr-input f-mono"
            size="sm"
            options={ROLES.map((role) => ({ value: role, label: roleLabel(role) }))}
            value={member.role}
            onchange={(v) => { member.role = v as ShareGroupRoleDto; }}
            ariaLabel={zh ? "成员角色" : "Member role"}
          />
          <input class="sr-input f-mono sr-grow" bind:value={member.pubkey} placeholder={zh ? "接收方公钥 Base64" : "Recipient public key Base64"} autocomplete="off" spellcheck={false} aria-label={zh ? "接收方公钥" : "Recipient public key"} />
          <button type="button" class="btn btn-xs" onclick={() => removeMember(i)}>{zh ? "移除" : "Remove"}</button>
        </div>
      {/each}
      <div class="sr-actions">
        <button type="button" class="btn btn-xs" onclick={addMember}>{zh ? "添加成员" : "Add member"}</button>
        <button type="button" class="btn btn-xs btn-gold" disabled={busy || isPreview} onclick={() => void doShareCreate()}>{zh ? "创建共享子库" : "Create share group"}</button>
      </div>
      <details class="sr-adv">
        <summary>{zh ? "高级手动输入" : "Advanced manual input"}</summary>
        <div class="sr-adv-body">
          <label class="sr-field">
            <span>{zh ? "共享组标识（手动）" : "Share group id (manual)"}</span>
            <input class="sr-input f-mono" bind:value={shareGroupId} placeholder={zh ? "共享组标识" : "Share group id"} autocomplete="off" spellcheck={false} />
          </label>
          <label class="sr-field">
            <span>{zh ? "绑定分组 ID（手动）" : "Bound group id (manual)"}</span>
            <input class="sr-input f-mono" bind:value={shareGroupTarget} placeholder={zh ? "绑定分组 ID（可选）" : "Bound group id (optional)"} autocomplete="off" spellcheck={false} />
          </label>
          <label class="sr-field">
            <span>{zh ? "待移出成员标识（手动）" : "Member to remove (manual)"}</span>
            <input class="sr-input f-mono" bind:value={removedMemberId} placeholder={zh ? "成员标识" : "Member id"} autocomplete="off" spellcheck={false} />
          </label>
        </div>
      </details>
      {#if shareResult}
        <div class="sr-result">
          <div class="sr-meta f-mono">{zh ? `共享组 ${shareResult.share_group_id} · 密钥纪元 ${shareResult.key_epoch} · ${shareResult.kem_alg} · 冷块 ${shareResult.key_cold_blob_id}` : `Group ${shareResult.share_group_id} · epoch ${shareResult.key_epoch} · ${shareResult.kem_alg} · cold blob ${shareResult.key_cold_blob_id}`}</div>
          <div class="sr-sub">{zh ? "成员密钥信封" : "Member key envelopes"}</div>
          {#each shareResult.envelopes as env (env.member_id)}
            <div class="sr-env">
              <span class="sr-env-head f-mono">{env.member_id} · {roleLabel(env.role)} · {env.kem_alg}</span>
              <pre class="sr-pre f-mono">{env.wrapped_key_b64}</pre>
            </div>
          {/each}
          {#if memberCandidates.length > 0}
            <div class="sr-field">
              <span>{zh ? "待移出成员（点击选择 · 前向保密）" : "Member to remove (click to select · forward secrecy)"}</span>
              <div class="sr-actions" role="group" aria-label={zh ? "选择待移出成员" : "Choose member to remove"}>
                {#each memberCandidates as candidate (candidate)}
                  <button
                    type="button"
                    class="btn btn-xs"
                    class:is-on={removedMemberId === candidate}
                    aria-pressed={removedMemberId === candidate}
                    onclick={() => { removedMemberId = candidate; }}
                  >
                    {candidate}
                  </button>
                {/each}
              </div>
            </div>
          {:else}
            <div class="sr-hint">{zh ? "当前没有可移出的成员；请先录入成员或创建共享组。" : "No members available; add members or create a group first."}</div>
          {/if}
          <button
            type="button"
            class="sr-hold"
            class:is-holding={holding}
            disabled={rotateBlocked}
            aria-label={zh ? "按住 650ms 确认密钥轮换" : "Hold 650ms to confirm key rotation"}
            aria-describedby="sr-hold-hint"
            data-hold-ms={HOLD_MS}
            onpointerdown={(e) => startHold(e)}
            onpointerup={onHoldPointerUp}
            onpointercancel={cancelHold}
            onpointerleave={onHoldPointerUp}
            onkeydown={onHoldKeyDown}
            onkeyup={onHoldKeyUp}
            onblur={cancelHold}
          >
            <span class="sr-hold-fill" style={`transform: scaleX(${holdProgress})`}></span>
            <span class="sr-hold-label">{holding ? (zh ? `继续按住… ${Math.round(holdProgress * 100)}%` : `Keep holding… ${Math.round(holdProgress * 100)}%`) : (zh ? "按住 650ms 确认密钥轮换" : "Hold 650ms to rotate key")}</span>
          </button>
          <div id="sr-hold-hint" class="sr-hint">{zh ? "移出成员触发前向保密轮换；Enter 键已拦截，中途松开或失焦即归零。" : "Removing a member rotates the key; Enter is blocked and release or blur resets."}</div>
        </div>
      {/if}
      {#if rotateResult}
        <div class="sr-result">
          <div class="sr-meta f-mono" aria-live="polite">{zh ? `已轮换 · 纪元 ${rotateResult.previous_key_epoch} → ${rotateResult.key_epoch} · 移出 ${rotateResult.removed_member_id}` : `Rotated · epoch ${rotateResult.previous_key_epoch} → ${rotateResult.key_epoch} · removed ${rotateResult.removed_member_id}`}</div>
          <div class="sr-meta f-mono">{zh ? "新密钥冷块" : "New key cold blob"} {rotateResult.key_cold_blob_id}</div>
          {#each rotateResult.envelopes as env (env.member_id)}
            <div class="sr-env">
              <span class="sr-env-head f-mono">{env.member_id} · {roleLabel(env.role)} · {env.kem_alg}</span>
              <pre class="sr-pre f-mono">{env.wrapped_key_b64}</pre>
            </div>
          {/each}
        </div>
      {/if}
    </section>
  {:else}
    <div class="sr-blocked" role="alert">
      <VaultIcon name="lock" size={13} />
      <span>{zh ? "全防窥 / 锁定态已拦截分片、重组与共享密钥输出；退出后重新生成" : "Full-mask / locked state blocks shard, recovery and share-key output"}</span>
    </div>
  {/if}
  <div class="sr-live f-mono" role="status" aria-live="polite">{announce}</div>
</div>
<style>
  .sr-panel { display: flex; flex-direction: column; gap: 10px; min-width: 0; } .sr-card { display: flex; flex-direction: column; gap: 7px; padding: 10px 11px; border-radius: 10px; background: var(--bg-2); border: 1px solid var(--l-1); min-width: 0; }
  .sr-note, .sr-hint, .sr-err, .sr-ok, .sr-meta, .sr-env-head, .sr-hash, .sr-live { font-size: 11.5px; line-height: 1.5; overflow-wrap: anywhere; }
  .sr-note { color: var(--t-4); } .sr-sub { font-size: 11.5px; font-weight: 600; color: var(--t-3); line-height: 1.45; margin-top: 4px; }
  .sr-title-row, .sr-actions, .sr-row, .sr-member, .sr-share-head { display: flex; gap: 6px; flex-wrap: wrap; }
  .sr-title-row { align-items: center; justify-content: space-between; gap: 8px; } .sr-title { font-size: 12.5px; font-weight: 600; color: var(--t-1); line-height: 1.45; }
  .sr-tag { font-size: 10.5px; color: var(--gold); background: var(--act); border-radius: 6px; padding: 2px 7px; white-space: nowrap; }
  .sr-hint, .sr-env-head, .sr-hash, .sr-live { font-size: 11px; color: var(--t-3); } .sr-meta { color: var(--t-2); } .sr-err { color: var(--err); } .sr-ok { color: var(--ok); } .sr-live:empty { display: none; }
  .sr-row { align-items: flex-end; } .sr-grow { flex: 1 1 120px; min-width: 0; }
  .sr-field { display: flex; flex-direction: column; gap: 4px; font-size: 11.5px; color: var(--t-3); line-height: 1.45; min-width: 0; }
  .sr-input { border: 1px solid transparent; border-radius: 7px; background: var(--bg-in); color: var(--t-1); font-size: 12px; padding: 6px 9px; outline: none; width: 100%; min-width: 0; min-height: 32px; resize: vertical; overflow-wrap: anywhere; transition: border-color 140ms ease; } .sr-input:focus { border-color: var(--gold); }
  .sr-actions { align-items: center; } .sr-actions .btn.is-on { border-color: var(--l-g); background: var(--act); color: var(--gold); }
  .sr-shares, .sr-result { display: flex; flex-direction: column; gap: 6px; min-width: 0; } .sr-share, .sr-env { display: flex; flex-direction: column; gap: 4px; padding: 7px 8px; border-radius: 8px; background: var(--bg-in); min-width: 0; }
  .sr-share-head { align-items: center; } .sr-hash, .sr-env-head { flex: 1; min-width: 0; }
  .sr-pre { font-size: 11px; color: var(--t-2); line-height: 1.5; overflow-wrap: anywhere; white-space: pre-wrap; margin: 0; max-height: 140px; overflow: auto; }
  .sr-member { align-items: stretch; } .sr-member .sr-input { flex: 1 1 110px; width: auto; }
  .sr-hold { position: relative; overflow: hidden; width: 100%; min-height: 48px; border: 1px solid var(--gold); border-radius: 9px; background: var(--bg-0); cursor: pointer; touch-action: none; user-select: none; padding: 0; } .sr-hold:disabled { border-color: var(--l-2); cursor: default; }
  .sr-hold-fill { position: absolute; inset: 0; background: var(--gold); opacity: 0.28; transform-origin: left center; pointer-events: none; }
  .sr-hold-label { position: relative; display: flex; align-items: center; justify-content: center; min-height: 48px; padding: 10px 12px; font-size: 12px; font-weight: 600; color: var(--gold); font-family: var(--font-sans); pointer-events: none; } .sr-hold:disabled .sr-hold-label { color: var(--t-4); }
  .sr-blocked { display: flex; align-items: flex-start; gap: 7px; border-radius: 8px; background: var(--act); color: var(--t-1); padding: 10px 11px; font-size: 12px; line-height: 1.5; }
  .sr-adv { border: 1px solid var(--l-1); border-radius: 8px; background: var(--bg-in); padding: 6px 8px; } .sr-adv summary { font-size: 11px; color: var(--t-3); cursor: pointer; user-select: none; }
  .sr-adv-body { display: flex; flex-direction: column; gap: 6px; padding-top: 7px; } .sr-adv-body .sr-input { width: 100%; }
</style>
