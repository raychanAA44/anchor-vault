<!-- Anchor Vault · R6 设置备份页签折叠高敏灾备区：Shamir 分片 / 行程模式 / 家庭共享（默认收起，敏感输出离开即清零） -->
<script lang="ts">
  import { onDestroy, untrack } from "svelte";
  import { appState } from "../../stores/appState.svelte";
  import { navigationStore } from "../../stores/navigationStore.svelte";
  import { hasTauriRuntime, vaultStore } from "../../stores/vaultStore.svelte";
  import {
    extractR6ErrorMessage,
    R6_PREVIEW_HINT,
    shamirRecover,
    shamirSplit,
    shareGroupCreate,
    shareGroupRotateKey,
    travelActivate,
    travelSetGroupSafe,
  } from "../../ipc/r6Bridge";
  import type {
    ShareGroupCreateResponse,
    ShareGroupMemberInput,
    ShareGroupRoleDto,
    ShareGroupRotateKeyResponse,
    ShamirRecoverResponse,
    ShamirSplitResponse,
    TravelActivateResponse,
  } from "../../generated/ipcTypes";

  const zh = $derived(appState.lang === "zh");
  const isPreview = $derived(!hasTauriRuntime());
  const fullMask = $derived(appState.maskingMode === "full" || appState.mask);

  let open = $state(false);
  let busy = $state(false);
  let err = $state<string | null>(null);
  let ok = $state<string | null>(null);

  // Shamir 离线分片
  let secretB64 = $state("");
  let threshold = $state(3);
  let totalShares = $state(5);
  let vaultPrefix = $state("vault");
  let splitResult = $state<ShamirSplitResponse | null>(null);
  let recoverText = $state("");
  let recoverResult = $state<ShamirRecoverResponse | null>(null);

  // 行程模式
  let safeMap = $state<Record<string, boolean>>({});
  let anchorHash = $state("");
  let travelConfirm = $state(false);
  let travelResult = $state<TravelActivateResponse | null>(null);

  // 家庭共享组
  interface MemberDraft { memberId: string; role: ShareGroupRoleDto; pubkey: string }
  let shareGroupId = $state("");
  let shareGroupTarget = $state("");
  let shareSalt = $state("");
  let members = $state<MemberDraft[]>([{ memberId: "", role: "owner", pubkey: "" }]);
  let shareResult = $state<ShareGroupCreateResponse | null>(null);
  let removedMemberId = $state("");
  let rotateResult = $state<ShareGroupRotateKeyResponse | null>(null);

  function clearSensitive(): void {
    secretB64 = "";
    splitResult = null;
    recoverText = "";
    recoverResult = null;
    anchorHash = "";
    travelConfirm = false;
    travelResult = null;
    shareSalt = "";
  }

  function clearAll(): void {
    clearSensitive();
    err = null;
    ok = null;
  }

  $effect(() => {
    if (appState.locked) clearAll();
  });

  // ⌘K 直达灾备/家庭共享段时自动展开
  $effect(() => {
    if (
      navigationStore.activeDrawer === "settings" &&
      navigationStore.settingsFocusSection === "r6-resilience" &&
      !appState.locked
    ) {
      untrack(() => {
        if (!open) open = true;
      });
    }
  });

  onDestroy(() => clearSensitive());

  function toggleOpen(): void {
    open = !open;
    if (!open) clearSensitive();
  }

  const anchorValid = $derived(/^[0-9a-fA-F]{64}$/.test(anchorHash.trim()));
  const shamirValid = $derived(threshold >= 2 && totalShares >= threshold && totalShares <= 16);

  function clampShamir(): void {
    if (threshold < 2) threshold = 2;
    if (threshold > 16) threshold = 16;
    if (totalShares < threshold) totalShares = threshold;
    if (totalShares > 16) totalShares = 16;
  }

  async function doSplit(): Promise<void> {
    if (busy) return;
    clampShamir();
    if (!secretB64.trim()) {
      err = zh ? "请输入待分片秘密" : "Enter secret to split first";
      return;
    }
    if (!shamirValid) {
      err = zh ? "门限须满足 2 ≤ 门限 ≤ 总数 ≤ 16" : "Threshold must satisfy 2 ≤ M ≤ N ≤ 16";
      return;
    }
    busy = true;
    err = null;
    ok = null;
    try {
      splitResult = await shamirSplit({
        secret_b64: secretB64.trim(),
        threshold,
        total_shares: totalShares,
        vault_id_prefix: vaultPrefix.trim() || "vault",
      });
      secretB64 = "";
      ok = zh ? `已生成 ${splitResult.shares.length} 份纸卡分片` : `Generated ${splitResult.shares.length} paper shares`;
    } catch (raw) {
      err = extractR6ErrorMessage(raw, zh ? "分片失败" : "Split failed");
    } finally {
      busy = false;
    }
  }

  async function doRecover(): Promise<void> {
    if (busy || fullMask) return;
    const lines = recoverText.split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
    if (lines.length === 0) {
      err = zh ? "请逐行粘贴分片" : "Paste shares, one per line";
      return;
    }
    busy = true;
    err = null;
    ok = null;
    try {
      recoverResult = await shamirRecover({ shares_b64: lines });
      recoverText = "";
      ok = zh
        ? `复原校验通过 · 门限 ${recoverResult.threshold} · 已集齐 ${recoverResult.share_count} 份`
        : `Recovered · threshold ${recoverResult.threshold} · shares ${recoverResult.share_count}`;
    } catch (raw) {
      err = extractR6ErrorMessage(raw, zh ? "复原失败，请核对集齐份数与分片完整性" : "Recovery failed; check share count and integrity");
    } finally {
      busy = false;
    }
  }

  async function toggleGroupSafe(groupId: string, groupName: string): Promise<void> {
    if (busy) return;
    busy = true;
    err = null;
    try {
      const res = await travelSetGroupSafe({ group_id: groupId, travel_safe: safeMap[groupId] !== true });
      safeMap = { ...safeMap, [groupId]: res.travel_safe };
      ok = res.travel_safe
        ? (zh ? `已设为行程安全组 · ${groupName}` : `Marked travel-safe · ${groupName}`)
        : (zh ? `已取消行程安全标记 · ${groupName}` : `Travel-safe cleared · ${groupName}`);
    } catch (raw) {
      err = extractR6ErrorMessage(raw, zh ? "切换失败" : "Toggle failed");
    } finally {
      busy = false;
    }
  }

  async function doTravelActivate(): Promise<void> {
    if (busy || fullMask) return;
    if (!anchorValid) {
      err = zh ? "备份锚点哈希须为 64 位十六进制" : "Backup anchor hash must be 64 hex characters";
      return;
    }
    if (!travelConfirm) {
      err = zh ? "请先勾选二次确认" : "Confirm first";
      return;
    }
    busy = true;
    err = null;
    ok = null;
    const anchor = anchorHash.trim();
    anchorHash = "";
    travelConfirm = false;
    try {
      travelResult = await travelActivate({ backup_anchor_sha256: anchor });
      ok = zh
        ? `行程模式已激活 · 保留实体 ${travelResult.kept_entity_count} · 清除实体 ${travelResult.purged_entity_count}`
        : `Travel mode active · kept ${travelResult.kept_entity_count} · purged ${travelResult.purged_entity_count}`;
    } catch (raw) {
      err = extractR6ErrorMessage(raw, zh ? "激活失败" : "Activation failed");
    } finally {
      busy = false;
    }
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

  async function doShareCreate(): Promise<void> {
    if (busy) return;
    if (!shareGroupId.trim()) {
      err = zh ? "请输入共享组标识" : "Enter share group id";
      return;
    }
    const list = validMembers();
    if (list.length === 0) {
      err = zh ? "请填写至少一名成员与公钥" : "Enter at least one member with public key";
      return;
    }
    if (!shareSalt.trim()) shareSalt = randomSaltB64();
    busy = true;
    err = null;
    ok = null;
    try {
      shareResult = await shareGroupCreate({
        share_group_id: shareGroupId.trim(),
        group_id: shareGroupTarget.trim() || undefined,
        members: list,
        hkdf_salt_b64: shareSalt.trim(),
      });
      shareSalt = "";
      ok = zh
        ? `建组完成 · 密钥纪元 ${shareResult.key_epoch} · ${shareResult.kem_alg}`
        : `Group created · epoch ${shareResult.key_epoch} · ${shareResult.kem_alg}`;
    } catch (raw) {
      err = extractR6ErrorMessage(raw, zh ? "建组失败" : "Create group failed");
    } finally {
      busy = false;
    }
  }

  async function doShareRotate(): Promise<void> {
    if (busy || !shareResult) return;
    const removed = removedMemberId.trim();
    if (!removed) {
      err = zh ? "请输入要移除的成员标识" : "Enter member to remove";
      return;
    }
    const remaining = validMembers().filter((m) => m.member_id !== removed);
    if (remaining.length === 0) {
      err = zh ? "移除后至少保留一名成员" : "Keep at least one member after removal";
      return;
    }
    if (!shareSalt.trim()) shareSalt = randomSaltB64();
    busy = true;
    err = null;
    ok = null;
    try {
      rotateResult = await shareGroupRotateKey({
        share_group_id: shareResult.share_group_id,
        current_key_cold_blob_id: shareResult.key_cold_blob_id,
        removed_member_id: removed,
        remaining_members: remaining,
        hkdf_salt_b64: shareSalt.trim(),
      });
      shareSalt = "";
      shareResult = {
        share_group_id: rotateResult.share_group_id,
        key_epoch: rotateResult.key_epoch,
        kem_alg: rotateResult.kem_alg,
        key_cold_blob_id: rotateResult.key_cold_blob_id,
        envelopes: rotateResult.envelopes,
      };
      removedMemberId = "";
      ok = zh
        ? `轮换完成 · 纪元 ${rotateResult.previous_key_epoch} → ${rotateResult.key_epoch}`
        : `Rotated · epoch ${rotateResult.previous_key_epoch} → ${rotateResult.key_epoch}`;
    } catch (raw) {
      err = extractR6ErrorMessage(raw, zh ? "轮换失败" : "Rotation failed");
    } finally {
      busy = false;
    }
  }

  function addMember(): void {
    members = [...members, { memberId: "", role: "viewer", pubkey: "" }];
  }

  function removeMember(index: number): void {
    members = members.filter((_, i) => i !== index);
    if (members.length === 0) members = [{ memberId: "", role: "owner", pubkey: "" }];
  }
</script>

<section class="r6-sec" data-section="r6-resilience">
  <button type="button" class="r6-head" onclick={toggleOpen} aria-expanded={open}>
    <span class="r6-title">{zh ? "离线灾备与家庭共享" : "Offline resilience & family sharing"}</span>
    <span class="f-mono r6-go">{open ? "—" : "+"}</span>
  </button>

  {#if open}
    <div class="r6-body">
      {#if isPreview}
        <div class="r6-hint f-mono" role="status">{R6_PREVIEW_HINT} · {zh ? "预览只读" : "Preview read-only"}</div>
      {/if}
      {#if fullMask}
        <div class="r6-hint f-mono" role="alert">{zh ? "全防窥模式下已禁用复原与行程激活等高敏操作" : "Recovery and travel activation are disabled in full shield mode"}</div>
      {/if}
      {#if err}
        <div class="r6-err f-mono" role="alert">{err}</div>
      {/if}
      {#if ok}
        <div class="r6-hint f-mono" role="status">{ok}</div>
      {/if}

      <div class="r6-sub">{zh ? "离线分片（门限复原）" : "Offline sharding (threshold recovery)"}</div>
      <label class="r6-field">
        <span>{zh ? "待分片秘密（编码文本）" : "Secret to shard (encoded text)"}</span>
        <textarea class="r6-textarea f-mono" bind:value={secretB64} rows="3" autocomplete="off" spellcheck={false}></textarea>
      </label>
      <div class="r6-row">
        <label class="r6-field r6-grow">
          <span>{zh ? "门限份数" : "Threshold"}</span>
          <input class="r6-input f-mono" type="number" min="2" max="16" bind:value={threshold} onchange={clampShamir} />
        </label>
        <label class="r6-field r6-grow">
          <span>{zh ? "总份数" : "Total shares"}</span>
          <input class="r6-input f-mono" type="number" min="2" max="16" bind:value={totalShares} onchange={clampShamir} />
        </label>
        <label class="r6-field r6-grow">
          <span>{zh ? "金库前缀" : "Vault prefix"}</span>
          <input class="r6-input f-mono" bind:value={vaultPrefix} autocomplete="off" spellcheck={false} />
        </label>
      </div>
      {#if !shamirValid}
        <div class="r6-hint f-mono">{zh ? "须满足 2 ≤ 门限 ≤ 总数 ≤ 16" : "Must satisfy 2 ≤ threshold ≤ total ≤ 16"}</div>
      {/if}
      <div class="r6-actions">
        <button type="button" class="btn btn-xs btn-gold" onclick={() => void doSplit()} disabled={busy || isPreview || !shamirValid || !secretB64.trim()}>{zh ? "生成纸卡分片" : "Generate paper shares"}</button>
      </div>
      {#if splitResult}
        {#each splitResult.shares as share (share.share_index)}
          <div class="r6-paper">
            <div class="r6-meta f-mono">#{share.share_index} · {zh ? "校验" : "Check"} {share.sha256_hex.slice(0, 12)}…</div>
            <pre class="r6-pre f-mono">{share.paper_card}</pre>
          </div>
        {/each}
        <div class="r6-hint f-mono">{zh ? "关闭或锁屏将立即清空分片显示" : "Closing or locking clears shares now"}</div>
      {/if}

      <label class="r6-field">
        <span>{zh ? "集齐分片复原（每行一份）" : "Collect shares to recover (one per line)"}</span>
        <textarea class="r6-textarea f-mono" bind:value={recoverText} rows="4" autocomplete="off" spellcheck={false} disabled={fullMask}></textarea>
      </label>
      <div class="r6-actions">
        <button type="button" class="btn btn-xs btn-gold" onclick={() => void doRecover()} disabled={busy || isPreview || fullMask || !recoverText.trim()}>{zh ? "复原校验" : "Recover"}</button>
      </div>
      {#if recoverResult}
        <textarea class="r6-textarea f-mono" readonly value={recoverResult.secret_b64} rows="3" aria-label={zh ? "复原秘密" : "Recovered secret"}></textarea>
      {/if}

      <div class="r6-sub">{zh ? "行程模式 · 安全组标记" : "Travel mode · safe groups"}</div>
      {#if vaultStore.groups.length === 0}
        <div class="r6-hint f-mono">{zh ? "暂无分组" : "No groups"}</div>
      {:else}
        {#each vaultStore.groups as group (group.id)}
          <div class="r6-item-line">
            <span class="r6-item-main">{group.name}</span>
            <span class="r6-badge f-mono">{safeMap[group.id] ? (zh ? "行程安全" : "Travel-safe") : (zh ? "未标记" : "Unmarked")}</span>
            <button type="button" class="btn btn-xs" onclick={() => void toggleGroupSafe(group.id, group.name)} disabled={busy || isPreview}>
              {safeMap[group.id] ? (zh ? "取消" : "Clear") : (zh ? "设为安全" : "Mark safe")}
            </button>
          </div>
        {/each}
      {/if}
      <div class="r6-redline f-mono" role="note">
        {zh ? "激活行程模式将物理清除非安全组全部实体与附件并执行真空回收，不可撤销" : "Activating travel mode permanently purges non-safe groups and vacuums storage. Irreversible."}
      </div>
      <label class="r6-field">
        <span>{zh ? "备份锚点哈希（64 位）" : "Backup anchor hash (64 chars)"}</span>
        <input class="r6-input f-mono" bind:value={anchorHash} autocomplete="off" spellcheck={false} disabled={fullMask} placeholder={zh ? "填写已备份校验值" : "Enter backed-up checksum"} />
      </label>
      <label class="r6-check">
        <input type="checkbox" bind:checked={travelConfirm} disabled={fullMask} />
        <span>{zh ? "我已确认备份完整，并理解非安全组将被物理清除" : "Backup verified; non-safe groups will be permanently purged"}</span>
      </label>
      <div class="r6-actions">
        <button type="button" class="btn btn-xs btn-gold" onclick={() => void doTravelActivate()} disabled={busy || isPreview || fullMask || !anchorValid || !travelConfirm}>{zh ? "激活行程模式" : "Activate travel mode"}</button>
      </div>
      {#if travelResult}
        <div class="r6-meta f-mono">
          {zh ? "保留分组" : "Kept groups"} {travelResult.kept_group_count} · {zh ? "清除分组" : "Purged groups"} {travelResult.purged_group_count} ·
          {zh ? "保留实体" : "Kept entities"} {travelResult.kept_entity_count} · {zh ? "清除实体" : "Purged entities"} {travelResult.purged_entity_count} ·
          {zh ? "清除附件" : "Purged blobs"} {travelResult.purged_cold_blob_count} · VACUUM {travelResult.vacuumed ? "OK" : "—"}
        </div>
      {/if}

      <div class="r6-sub">{zh ? "家庭共享子库建组" : "Family share group"}</div>
      <div class="r6-row">
        <input class="r6-input f-mono r6-grow" bind:value={shareGroupId} placeholder={zh ? "共享组标识" : "Share group id"} autocomplete="off" spellcheck={false} />
        <select class="r6-input f-mono r6-grow" bind:value={shareGroupTarget} aria-label={zh ? "绑定分组（可选）" : "Bound group (optional)"}>
          <option value="">{zh ? "不绑定分组" : "No bound group"}</option>
          {#each vaultStore.groups as group (group.id)}
            <option value={group.id}>{group.name}</option>
          {/each}
        </select>
      </div>
      <label class="r6-field">
        <span>{zh ? "派生盐（编码文本，留空自动生成）" : "Derivation salt (encoded, auto-generated if blank)"}</span>
        <input class="r6-input f-mono" bind:value={shareSalt} autocomplete="off" spellcheck={false} />
      </label>
      {#each members as member, i (i)}
        <div class="r6-member">
          <input class="r6-input f-mono" bind:value={member.memberId} placeholder={zh ? "成员标识" : "Member id"} autocomplete="off" spellcheck={false} />
          <select class="r6-input f-mono" bind:value={member.role} aria-label={zh ? "角色" : "Role"}>
            <option value="owner">owner</option>
            <option value="editor">editor</option>
            <option value="viewer">viewer</option>
          </select>
          <input class="r6-input f-mono r6-grow" bind:value={member.pubkey} placeholder={zh ? "成员公钥（编码文本）" : "Member public key (encoded)"} autocomplete="off" spellcheck={false} />
          <button type="button" class="btn btn-xs" onclick={() => removeMember(i)}>{zh ? "移除" : "Remove"}</button>
        </div>
      {/each}
      <div class="r6-actions">
        <button type="button" class="btn btn-xs" onclick={addMember}>{zh ? "加成员" : "Add member"}</button>
        <button type="button" class="btn btn-xs btn-gold" onclick={() => void doShareCreate()} disabled={busy || isPreview}>{zh ? "建组" : "Create group"}</button>
      </div>
      {#if shareResult}
        <div class="r6-meta f-mono">
          {zh ? "共享组" : "Group"} {shareResult.share_group_id} · {zh ? "密钥纪元" : "Key epoch"} {shareResult.key_epoch} · {shareResult.kem_alg}（x25519-mlkem768 {zh ? "预留槽" : "reserved slot"}）
        </div>
        {#each shareResult.envelopes as env (env.member_id)}
          <div class="r6-meta f-mono">{env.member_id} · {env.role} · epoch {env.key_epoch} · {env.kem_alg}</div>
        {/each}
        <label class="r6-field">
          <span>{zh ? "要移除的成员（移除后自动轮换密钥）" : "Member to remove (rotates key after removal)"}</span>
          <input class="r6-input f-mono" bind:value={removedMemberId} autocomplete="off" spellcheck={false} />
        </label>
        <div class="r6-actions">
          <button type="button" class="btn btn-xs btn-gold" onclick={() => void doShareRotate()} disabled={busy || isPreview || !removedMemberId.trim()}>{zh ? "移除并轮换" : "Remove & rotate"}</button>
        </div>
      {/if}
      {#if rotateResult}
        <div class="r6-meta f-mono">{zh ? "轮换后纪元" : "New epoch"} {rotateResult.key_epoch} · {zh ? "已移除" : "Removed"} {rotateResult.removed_member_id}</div>
      {/if}
    </div>
  {/if}
</section>

<style>
  .r6-sec { display: flex; flex-direction: column; gap: 8px; padding-bottom: 14px; border-bottom: 1px solid var(--l-1); }
  .r6-head { width: 100%; display: flex; align-items: center; justify-content: space-between; border: none; border-radius: 8px; background: transparent; padding: 6px 8px; cursor: pointer; text-align: left; }
  .r6-head:hover { background: var(--hov); }
  .r6-title { font-size: 13.5px; font-weight: 600; font-family: var(--font-serif); color: var(--t-1); letter-spacing: 0.01em; line-height: 1.45; }
  .r6-go { font-size: 11.5px; color: var(--t-4); }
  .r6-body { display: flex; flex-direction: column; gap: 8px; }
  .r6-sub { font-size: 11.5px; font-weight: 600; color: var(--t-3); letter-spacing: 0.03em; margin-top: 6px; line-height: 1.45; }
  .r6-hint { font-size: 11.5px; color: var(--t-4); line-height: 1.45; overflow-wrap: anywhere; }
  .r6-err { font-size: 11.5px; color: var(--err); line-height: 1.45; overflow-wrap: anywhere; }
  .r6-meta { font-size: 11.5px; color: var(--t-4); line-height: 1.45; overflow-wrap: anywhere; }
  .r6-redline { border: none; border-radius: 8px; background: color-mix(in srgb, var(--err) 10%, transparent); color: var(--err); padding: 8px 10px; font-size: 11.5px; line-height: 1.45; overflow-wrap: anywhere; }
  .r6-row { display: flex; gap: 6px; align-items: stretch; flex-wrap: wrap; }
  .r6-grow { flex: 1; min-width: 0; }
  .r6-field { display: flex; flex-direction: column; gap: 4px; font-size: 11.5px; color: var(--t-3); line-height: 1.45; }
  .r6-input { border: 1px solid transparent; border-radius: 7px; background: var(--bg-in); color: var(--t-1); font-size: 12px; padding: 6px 10px; outline: none; min-height: 32px; min-width: 0; width: 100%; transition: border-color 140ms ease; }
  .r6-input:focus { border-color: var(--gold); }
  .r6-input:disabled { color: var(--t-4); }
  .r6-textarea { border: 1px solid transparent; border-radius: 7px; background: var(--bg-in); color: var(--t-1); font-size: 11.5px; padding: 8px 10px; outline: none; width: 100%; min-width: 0; resize: vertical; overflow-wrap: anywhere; transition: border-color 140ms ease; }
  .r6-textarea:focus { border-color: var(--gold); }
  .r6-check { display: flex; align-items: flex-start; gap: 8px; font-size: 11.5px; color: var(--t-2); line-height: 1.45; cursor: pointer; }
  .r6-check input[type="checkbox"] { appearance: none; -webkit-appearance: none; width: 15px; height: 15px; margin-top: 1px; border-radius: 4px; border: 1px solid var(--l-2); background: var(--bg-in); cursor: pointer; flex-shrink: 0; position: relative; transition: background-color 140ms ease, border-color 140ms ease; }
  .r6-check input[type="checkbox"]:checked { background: var(--gold); border-color: var(--gold); }
  .r6-check input[type="checkbox"]:checked::after { content: ""; position: absolute; left: 4px; top: 1.5px; width: 4px; height: 8px; border: solid var(--gold-ink); border-width: 0 1.8px 1.8px 0; transform: rotate(45deg); }
  .r6-actions { display: flex; gap: 6px; flex-wrap: wrap; margin-top: 2px; }
  .r6-actions .btn { border-radius: 7px; height: 28px; padding: 0 11px; }
  .r6-actions .btn:disabled { background: var(--bg-in); color: var(--t-4); border-color: transparent; cursor: default; }
  .r6-item-line { display: flex; align-items: center; gap: 8px; min-height: 30px; min-width: 0; }
  .r6-item-main { font-size: 12.5px; color: var(--t-1); flex: 1; min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .r6-badge { font-size: 10.5px; color: var(--gold); background: var(--act); border-radius: 6px; padding: 2px 7px; white-space: nowrap; }
  .r6-paper { border-radius: 8px; background: var(--bg-in); padding: 8px 10px; }
  .r6-pre { font-size: 11px; color: var(--t-2); line-height: 1.5; overflow-wrap: anywhere; white-space: pre-wrap; margin: 4px 0 0; }
  .r6-member { display: flex; gap: 6px; align-items: stretch; flex-wrap: wrap; }
  .r6-member .r6-input { flex: 0 1 auto; width: auto; }
</style>
