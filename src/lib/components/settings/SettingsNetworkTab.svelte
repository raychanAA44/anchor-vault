<!-- Anchor Vault · 设置抽屉网络页签（拆自 SettingsPanel，状态由父组件绑定持有） -->
<script lang="ts">
  import { untrack } from "svelte";
  import { appState, showToast } from "../../stores/appState.svelte";
  import { navigationStore, closeDrawer, returnToOrigin } from "../../stores/navigationStore.svelte";
  import { addScanWhitelistRoot, backfillPasswordHmac, executeShred, pickFolder, hasTauriRuntime, listMailChannels, listPasswordPatterns, listProxyNodeDetails, listScanWhitelistRoots, listShredReceipts, removeScanWhitelistRoot, scanWhitelist, setMailPolicy, setProxyEgressPolicy, stageScannedFiles, upsertMailChannel, upsertPasswordPattern, vaultStore } from "../../stores/vaultStore.svelte";
  import type { Entity, PasswordPatternSummary, UpsertMailChannelRequest } from "../../types";
  import { t } from "../../i18n";
  interface Props {
    syncingCache: boolean; lastCacheSync: string | null; proxyDetails: Entity[]; proxyLoading: boolean;
    proxyTogglingId: string | null; patternsLoading: boolean; patternsError: string | null; patternName: string;
    patternTemplate: string; minLengthText: string; minClassesText: string; patternIsDefault: boolean;
    submittingPattern: boolean; backfilling: boolean; whitelistPath: string; whitelistLabel: string;
    whitelistBusy: boolean; scanning: boolean; stagingChecked: boolean; stageSuccess: boolean;
    shredBusyId: string | null; shredConfirmId: string | null; shredRefreshing: boolean; checkedIds: Record<string, boolean>;
    pulseSection: string | null; pulseProxyId: string | null;
  }
  let { syncingCache = $bindable(), lastCacheSync = $bindable(), proxyDetails = $bindable(), proxyLoading = $bindable(), proxyTogglingId = $bindable(), patternsLoading = $bindable(), patternsError = $bindable(), patternName = $bindable(), patternTemplate = $bindable(), minLengthText = $bindable(), minClassesText = $bindable(), patternIsDefault = $bindable(), submittingPattern = $bindable(), backfilling = $bindable(), whitelistPath = $bindable(), whitelistLabel = $bindable(), whitelistBusy = $bindable(), scanning = $bindable(), stagingChecked = $bindable(), stageSuccess = $bindable(), shredBusyId = $bindable(), shredConfirmId = $bindable(), shredRefreshing = $bindable(), checkedIds = $bindable(), pulseSection, pulseProxyId }: Props = $props();
  function shredReceiptInvalid(status: string, recoverableValid?: boolean): boolean {
    return status === "ready" && recoverableValid === false;
  }

  function shredInvalidText(invalidReason?: string): string {
    if (invalidReason) return invalidReason;
    const keyed = t("shred_invalid_reason");
    if (keyed && keyed !== "shred_invalid_reason") return keyed;
    return appState.lang === "zh" ? "回执已失效" : "Receipt expired";
  }
  function gotoConsoleMcp(): void {
    appState.consoleTab = "mcp";
    appState.consoleOpen = true;
  }
  let whitelistPathEl = $state<HTMLInputElement | null>(null);
  function focusWhitelistPath(): void {
    whitelistPathEl?.focus();
  }
  function gotoVaultNew(): void {
    appState.page = "vault";
    closeDrawer(true);
  }
  async function browsePickFolder(_target: "sync" | "whitelist"): Promise<void> {
    if (!hasTauriRuntime()) {
      showToast(appState.lang === "zh" ? "预览模式·非持久化" : "Preview · non-persistent");
      return;
    }
    try {
      const res = await pickFolder({ title: t("native_pick_folder") });
      if (res.cancelled || !res.path) return;
      whitelistPath = res.path;
    } catch {
      // 取消时保留手填值。
    }
  }
  const mailPolicy = $derived(vaultStore.mailPolicy);
  const mailChannelViews = $derived(vaultStore.mailChannels ?? []);
  function proxyEgressOf(e: Entity): boolean {
    const a = (e.attributes ?? {}) as unknown as Record<string, unknown>;
    return a.egress_private_ip_blocked === true;
  }
  function proxyHostPort(e: Entity): string {
    const a = (e.attributes ?? {}) as unknown as Record<string, unknown>;
    const h = typeof a.host === "string" ? a.host : "";
    const p = typeof a.port === "number" ? String(a.port) : "";
    if (h && p) return h + ":" + p;
    return h || p || "";
  }
  async function refreshProxyEgressList(): Promise<void> {
    if (!hasTauriRuntime()) {
      proxyDetails = [];
      return;
    }
    if (proxyLoading) return;
    proxyLoading = true;
    try {
      const list = await listProxyNodeDetails();
      untrack(() => {
        proxyDetails = (list ?? []).filter((e) => e.entity_type === "proxy_node");
      });
    } catch {
      untrack(() => {
        proxyDetails = [];
      });
    } finally {
      proxyLoading = false;
    }
  }
  async function toggleProxyEgress(e: Entity): Promise<void> {
    if (!hasTauriRuntime() || proxyTogglingId) return;
    proxyTogglingId = e.id;
    try {
      const next = !proxyEgressOf(e);
      const saved = await setProxyEgressPolicy(e.id, next);
      if (saved) {
        await refreshProxyEgressList();
        showToast(appState.lang === "zh" ? (next ? "已开启受信出口" : "已关闭受信出口") : (next ? "Egress enforced ON" : "Egress enforced OFF"));
      }
    } catch (raw) {
      const err = raw as { message?: string };
      showToast(err.message ?? (appState.lang === "zh" ? "切换失败" : "Toggle failed"));
    } finally {
      proxyTogglingId = null;
    }
  }

  function setCacheDays(days: 0 | 30 | 90) {
    setMailPolicy({ defaultCacheDays: days });
    lastCacheSync = null;
    if (hasTauriRuntime()) {
      void syncCacheToChannels();
    } else {
      showToast(appState.lang === "zh" ? "已设为默认 · 新建通道生效（预览态非持久化）" : "Saved as default · applies to new channels (preview non-persistent)");
    }
  }

  function isLoopbackHost(host: string | undefined): boolean {
    return host?.trim() === "127.0.0.1";
  }

  async function syncCacheToChannels() {
    if (!hasTauriRuntime()) {
      showToast(appState.lang === "zh" ? "预览模式·通道同步不可用" : "Preview · channel sync unavailable");
      return;
    }
    if (syncingCache) return;
    syncingCache = true;
    try {
      const views = await listMailChannels();
      if (views.length === 0) {
        lastCacheSync = appState.lang === "zh"
          ? "已设为默认 · 新建通道生效"
          : "Saved as default · applies to new channels";
        showToast(lastCacheSync);
        return;
      }
      let updated = 0;
      let skipped = 0;
      for (const view of views) {
        const ch = view.channel;
        // 缺代理告警的通道跳过，避免写入不合法编辑；隔离开启时非本地直连同样跳过。
        if (view.proxy_missing_warning) { skipped += 1; continue; }
        if (mailPolicy.requireProxyIsolation && ch.protocol === "imap_readonly" && !ch.proxy_node_id && !isLoopbackHost(ch.host)) { skipped += 1; continue; }
        try {
          // 保留既有凭据：不传 secret_plaintext / credential_ref，后端沿用已封存凭据。
          const req: UpsertMailChannelRequest = {
            id: ch.id,
            mailbox_entity_id: ch.mailbox_entity_id,
            protocol: ch.protocol,
            tls_mode: ch.tls_mode,
            host: ch.host,
            port: ch.port,
            username: ch.username,
            proxy_node_id: ch.proxy_node_id,
            folder: ch.folder,
            cache_days: mailPolicy.defaultCacheDays,
            expected_channel_version: ch.channel_version,
          };
          const saved = await upsertMailChannel(req);
          if (saved) updated += 1; else skipped += 1;
        } catch { skipped += 1; }
      }
      lastCacheSync = appState.lang === "zh"
        ? "已同步 " + updated + " 个通道 · 跳过 " + skipped + " 个（缺代理）"
        : "Synced " + updated + " · skipped " + skipped + " (missing proxy)";
      showToast(lastCacheSync);
    } catch (raw) {
      const err = raw as { message?: string };
      showToast(err.message ?? (appState.lang === "zh" ? "同步失败" : "Sync failed"));
    } finally {
      syncingCache = false;
    }
  }
  const patterns = $derived<PasswordPatternSummary[]>(vaultStore.passwordPatterns);
  const whitelistRoots = $derived(vaultStore.whitelistRoots);
  const scanResult = $derived(vaultStore.scanResult);
  const shredReceipts = $derived(vaultStore.shredReceipts);
  async function refreshLocalData(): Promise<void> {
    if (!hasTauriRuntime()) return;
    try {
      await listScanWhitelistRoots().catch(() => undefined);
    } catch { /* 保持空态 */ }
    try {
      await listShredReceipts({}).catch(() => undefined);
    } catch { /* 保持空态 */ }
  }

  async function addWhitelist(): Promise<void> {
    if (whitelistBusy || !hasTauriRuntime()) return;
    const p = whitelistPath.trim();
    if (!p) {
      showToast(appState.lang === "zh" ? "请填写目录路径" : "Directory path required");
      return;
    }
    whitelistBusy = true;
    try {
      await addScanWhitelistRoot({ path: p, label: whitelistLabel.trim() || undefined });
      whitelistPath = "";
      whitelistLabel = "";
      showToast(appState.lang === "zh" ? "已添加白名单" : "Whitelist added");
    } catch (raw) {
      const err = raw as { message?: string };
      showToast(err.message ?? (appState.lang === "zh" ? "添加失败" : "Add failed"));
    } finally {
      whitelistBusy = false;
    }
  }

  async function removeWhitelist(rootId: string): Promise<void> {
    if (whitelistBusy || !hasTauriRuntime()) return;
    whitelistBusy = true;
    try {
      await removeScanWhitelistRoot({ root_id: rootId });
      showToast(appState.lang === "zh" ? "已移除" : "Removed");
    } catch (raw) {
      const err = raw as { message?: string };
      showToast(err.message ?? (appState.lang === "zh" ? "移除失败" : "Remove failed"));
    } finally {
      whitelistBusy = false;
    }
  }

  async function runScan(rootId?: string): Promise<void> {
    if (scanning || !hasTauriRuntime()) return;
    scanning = true;
    stageSuccess = false;
    try {
      await scanWhitelist(rootId ? { root_ids: [rootId] } : { root_ids: [] });
      checkedIds = {};
    } catch (raw) {
      const err = raw as { message?: string };
      showToast(err.message ?? (appState.lang === "zh" ? "扫盘失败" : "Scan failed"));
    } finally {
      scanning = false;
    }
  }

  function toggleChecked(findingId: string): void {
    if (checkedIds[findingId]) {
      const next = { ...checkedIds };
      delete next[findingId];
      checkedIds = next;
    } else {
      checkedIds = { ...checkedIds, [findingId]: true };
    }
  }

  async function stageChecked(): Promise<void> {
    if (stagingChecked || !hasTauriRuntime() || !scanResult) return;
    const picks = scanResult.findings.filter((f) => checkedIds[f.finding_id] && !f.already_staged);
    if (picks.length === 0) {
      showToast(appState.lang === "zh" ? "请先勾选未入审的发现项" : "Select unstaged findings first");
      return;
    }
    stagingChecked = true;
    try {
      await stageScannedFiles({
        selections: picks.map((f) => ({
          whitelist_root_id: f.whitelist_root_id,
          canonical_path: f.canonical_path,
          expected_file_sha256: f.file_sha256,
          display_name: f.suggested_display_name,
        })),
      });
      checkedIds = {};
      stageSuccess = true;
      showToast(appState.lang === "zh" ? "已送入待审提案" : "Staged for review");
    } catch (raw) {
      const err = raw as { message?: string };
      showToast(err.message ?? (appState.lang === "zh" ? "送审失败" : "Stage failed"));
    } finally {
      stagingChecked = false;
    }
  }

  async function confirmShred(receiptId: string): Promise<void> {
    if (shredBusyId || !hasTauriRuntime()) return;
    shredBusyId = receiptId;
    try {
      const res = await executeShred({ receipt_id: receiptId, confirm_irreversible: true });
      shredConfirmId = null;
      const st = res?.receipt?.status;
      if (st === "shredded") {
        showToast(appState.lang === "zh" ? "已执行粉碎" : "Shredded");
      } else {
        showToast(res?.receipt?.error_message ?? (appState.lang === "zh" ? "粉碎失败" : "Shred failed"));
      }
      void listShredReceipts({}).catch(() => undefined);
    } catch (raw) {
      const err = raw as { message?: string };
      showToast(err.message ?? (appState.lang === "zh" ? "粉碎失败" : "Shred failed"));
    } finally {
      shredBusyId = null;
    }
  }

  async function refreshShredReceipts(): Promise<void> {
    if (shredRefreshing || !hasTauriRuntime()) return;
    shredRefreshing = true;
    try {
      await listShredReceipts({});
    } catch (raw) {
      const err = raw as { message?: string };
      showToast(err.message ?? (appState.lang === "zh" ? "刷新失败" : "Refresh failed"));
    } finally {
      shredRefreshing = false;
    }
  }
  async function loadPatterns() {
    if (patternsLoading) return;
    patternsLoading = true;
    patternsError = null;
    try {
      await listPasswordPatterns();
    } catch (raw) {
      const err = raw as { message?: string };
      patternsError = err.message ?? (appState.lang === "zh" ? "加载失败" : "Load failed");
    } finally {
      patternsLoading = false;
    }
  }
  const PATTERN_TOKENS: string[] = ["{prefix}", "{site_code:4}", "{sep}", "{rand_digits:4}", "{sym:2}", "{salt_hash:4}"];
  const ALLOWED_PATTERN_TOKENS = new Set(["prefix", "site_code", "sep", "rand_digits", "sym", "salt_hash"]);
  const hmacLabel = $derived(
    appState.lang === "zh" ? "本地 HMAC 密码公式" : "Local HMAC pattern",
  );
  const backfillDone = $derived(patterns.length > 0 && patterns.every((p) => p.backfill_completed));

  function appendToken(tok: string) {
    patternTemplate += tok;
  }

  function estimateTemplateLength(tpl: string): number {
    const re = /\{([^{}]*)\}/g;
    let len = 0;
    let last = 0;
    let m: RegExpExecArray | null;
    re.lastIndex = 0;
    while ((m = re.exec(tpl)) !== null) {
      len += m.index - last;
      const inner = m[1] ?? "";
      const parts = inner.split(":");
      if (parts.length > 1) {
        const n = Number(parts[1] ?? "");
        len += Number.isFinite(n) && n > 0 ? Math.floor(n) : 0;
      } else {
        len += (parts[0] ?? "") === "sep" ? 1 : 4;
      }
      last = m.index + m[0].length;
    }
    return len + (tpl.length - last);
  }

  const patternIssues = $derived.by((): string[] => {
    const zh = appState.lang === "zh";
    const issues: string[] = [];
    const tpl = patternTemplate;
    if (tpl.trim().length === 0) return [];
    const opens = (tpl.match(/\{/g) ?? []).length;
    const closes = (tpl.match(/\}/g) ?? []).length;
    if (opens !== closes) issues.push(zh ? "花括号未闭合：每个 { 需配对 }" : "Unbalanced braces: every { needs }");
    const re = /\{([^{}]*)\}/g;
    re.lastIndex = 0;
    const seen: string[] = [];
    let m: RegExpExecArray | null;
    while ((m = re.exec(tpl)) !== null) seen.push(m[1] ?? "");
    for (const inner of seen) {
      const mm = /^([a-z_]+)(?::(\d+))?$/.exec(inner);
      const tokName = mm?.[1] ?? "";
      if (!mm || !ALLOWED_PATTERN_TOKENS.has(tokName)) {
        issues.push(zh
          ? "非法占位 {" + inner + "}：仅支持 prefix / site_code / sep / rand_digits / sym / salt_hash"
          : "Invalid token {" + inner + "}: allowed prefix / site_code / sep / rand_digits / sym / salt_hash");
        break;
      }
    }
    const hasRand = seen.some((s) => s === "rand_digits" || s.startsWith("rand_digits:"));
    const hasSalt = seen.some((s) => s === "salt_hash" || s.startsWith("salt_hash:"));
    if (!hasRand && !hasSalt) {
      issues.push(zh
        ? "静态模板风险：缺少随机源，请追加 {rand_digits:4} 或 {salt_hash:4}"
        : "Static-only template: append {rand_digits:4} or {salt_hash:4}");
    }
    if (estimateTemplateLength(tpl) < 12) {
      issues.push(zh
        ? "展开长度不足 12 位：加长字面量或调大 :N 参数"
        : "Expanded length under 12: extend literals or raise :N");
    }
    const minLen = Number(minLengthText);
    if (!Number.isFinite(minLen) || minLen < 12) issues.push(zh ? "最小长度须 >= 12" : "min_length must be >= 12");
    const minCls = Number(minClassesText);
    if (!Number.isFinite(minCls) || minCls < 3) issues.push(zh ? "字符类别数须 >= 3" : "min_char_classes must be >= 3");
    return issues;
  });

  const patternValid = $derived(patternName.trim().length > 0 && patternIssues.length === 0);

  async function submitPattern() {
    if (!patternValid || submittingPattern) return;
    submittingPattern = true;
    try {
      const saved = await upsertPasswordPattern({
        name: patternName.trim(),
        template_plaintext: patternTemplate,
        is_default: patternIsDefault,
        min_length: Number(minLengthText),
        min_char_classes: Number(minClassesText),
      });
      if (saved) {
        // 模板与 16B salt 已入 ColdStore：立即擦除明文输入并刷新列表。
        patternName = "";
        patternTemplate = "";
        patternIsDefault = false;
        showToast(appState.lang === "zh" ? "模板已封存" : "Pattern sealed");
      }
    } catch (raw) {
      const err = raw as { message?: string };
      showToast(err.message ?? (appState.lang === "zh" ? "保存失败" : "Save failed"));
    } finally {
      submittingPattern = false;
    }
  }

  async function backfillHmac() {
    if (backfilling) return;
    backfilling = true;
    try {
      const res = await backfillPasswordHmac();
      showToast(appState.lang === "zh"
        ? "已扫描 " + res.scanned_blobs + " 条密文记录 · 新增指纹 " + res.inserted_fingerprints + " 条"
        : "Scanned " + res.scanned_blobs + " blobs · inserted " + res.inserted_fingerprints);
    } catch (raw) {
      const err = raw as { message?: string };
      showToast(err.message ?? (appState.lang === "zh" ? "回填失败" : "Backfill failed"));
    } finally {
      backfilling = false;
    }
  }
  let wasOpen = false;
  $effect(() => {
    const open = navigationStore.activeDrawer === "settings";
    if (!open) { wasOpen = false; return; }
    if (wasOpen) return;
    wasOpen = true;
    untrack(() => {
      void listMailChannels().catch(() => {});
      void refreshProxyEgressList().catch(() => {});
      void refreshLocalData().catch(() => {});
      void loadPatterns();
    });
  });
</script>
      <section class="st-section" data-section="05" class:diff-pulse={pulseSection === "05"}>
        <div class="st-sec-title">{appState.lang === "zh" ? "邮箱中枢与通道隔离" : "Mail hub & channel isolation"}</div>
        {#if navigationStore.returnStack.length > 0}
          <div class="st-actions">
            <button class="btn btn-xs" onclick={() => { returnToOrigin(); }}>{appState.lang === "zh" ? "返回邮件重试" : "Back to mail retry"}</button>
          </div>
        {/if}
        <div class="st-status-row">
          <span class="dot-ok"></span>
          <span>{appState.lang === "zh" ? "强制非本地 IMAP 绑定独立代理节点" : "Require proxy for non-local IMAP"}</span>
          <b class="f-mono">{appState.lang === "zh" ? "强制锁定 · 仅本机 Proton Bridge 免代理" : "Enforced · Local Proton Bridge only"}</b>
        </div>
        <div class="st-hint">{appState.lang === "zh" ? "非本地 IMAP 统一经独立代理出站；仅本机 Proton Bridge 例外" : "Non-local IMAP always routes via bound proxy; local Proton Bridge exempt"}</div>
        <div class="st-row">
          <span class="st-label">{appState.lang === "zh" ? "默认缓存窗口" : "Default cache window"}</span>
          <div class="seg" role="group" aria-label={appState.lang === "zh" ? "默认缓存窗口" : "Default cache window"}>
            <button class="seg-b" class:on={mailPolicy.defaultCacheDays === 30} onclick={() => setCacheDays(30)}>{appState.lang === "zh" ? "30 天" : "30d"}</button>
            <button class="seg-b" class:on={mailPolicy.defaultCacheDays === 90} onclick={() => setCacheDays(90)}>{appState.lang === "zh" ? "90 天" : "90d"}</button>
            <button class="seg-b" class:on={mailPolicy.defaultCacheDays === 0} onclick={() => setCacheDays(0)}>{appState.lang === "zh" ? "仅元数据" : "Meta"}</button>
          </div>
        </div>
        <div class="st-actions">
          <button class="btn btn-xs" onclick={() => void syncCacheToChannels()} disabled={syncingCache}>{syncingCache ? (appState.lang === "zh" ? "同步中" : "Syncing") : (appState.lang === "zh" ? "同步到已有通道" : "Sync to channels")}</button>
        </div>
        {#if mailChannelViews.length > 0}
          <div class="st-hint f-mono">{appState.lang === "zh" ? "已有 " + mailChannelViews.length + " 个通道" : mailChannelViews.length + " channels"}</div>
        {/if}
        {#if lastCacheSync}
          <div class="st-hint f-mono diff-pulse">{lastCacheSync}</div>
        {/if}
        <div class="st-sub-title f-mono">{appState.lang === "zh" ? "受信出口策略（代理服务端硬拦截）" : "Trusted-egress policy"}</div>
        {#if proxyLoading}
          <div class="st-hint f-mono">{appState.lang === "zh" ? "加载中" : "Loading"}</div>
        {:else if proxyDetails.length === 0}
          <div class="st-hint f-mono">{appState.lang === "zh" ? "暂无代理节点 · 新建代理请去资产" : "No proxy nodes · create one in Vault"}</div>
          <div class="st-actions">
            <button class="btn btn-xs" onclick={gotoVaultNew}>{appState.lang === "zh" ? "去资产新建" : "New in Vault"}</button>
          </div>
        {:else}
          {#each proxyDetails as px (px.id)}
            <div class="st-row" data-proxy-id={px.id} class:diff-pulse={pulseProxyId === px.id}>
              <span class="st-label f-mono">{px.display_name}{proxyHostPort(px) ? " · " + proxyHostPort(px) : ""}</span>
              <button
                class="st-toggle"
                class:on={proxyEgressOf(px)}
                onclick={() => void toggleProxyEgress(px)}
                disabled={proxyTogglingId === px.id}
                aria-pressed={proxyEgressOf(px)}
              >{proxyEgressOf(px) ? "ON" : "OFF"}</button>
            </div>
          {/each}
        {/if}
        <div class="st-warn f-mono">
          <span>{appState.lang === "zh" ? "默认关闭。仅当您确认该代理服务端已拦截私网与本地回环出口时才可开启，否则邮件远图与域名代收将保持拦截。" : "Disabled by default. Enable only after verifying the proxy blocks private and local loopback egress; otherwise remote images and catch-all workers stay blocked."}</span>
        </div>
        <div class="st-status-row">
          <span class="dot-ok"></span>
          <span>{appState.lang === "zh" ? "远程追踪图与外链资源" : "Remote tracking & externals"}</span>
          <b>{appState.lang === "zh" ? "默认全部硬拦截" : "Blocked by default"}</b>
        </div>
      </section>
      <section class="st-section" data-section="06" class:diff-pulse={pulseSection === "06"}>
        <div class="st-sec-title">{appState.lang === "zh" ? "密码习惯公式模板" : "Password formula patterns"}</div>
        <div class="st-status-row">
          <span class={backfillDone ? "dot-ok" : "dot-warn"}></span>
          <span class="f-mono">{hmacLabel}</span>
          <b><span class="diff-badge">{backfillDone ? (appState.lang === "zh" ? "已回填" : "backfilled") : (appState.lang === "zh" ? "待回填" : "pending")}</span></b>
        </div>
        {#if patternsLoading}
          <div class="st-hint f-mono">{appState.lang === "zh" ? "加载中" : "Loading"}</div>
        {:else if patternsError}
          <div class="st-err f-mono" role="alert">{patternsError}</div>
        {:else if patterns.length === 0}
          <div class="st-hint f-mono">{appState.lang === "zh" ? "暂无已存模板" : "No saved patterns"}</div>
        {:else}
          {#each patterns as p (p.id)}
            <div class="st-row">
              <span class="st-label f-mono">{p.template_masked_hint}</span>
              {#if p.is_default}
                <span class="diff-badge">DEFAULT</span>
              {/if}
            </div>
          {/each}
        {/if}
        <label class="st-field">
          <span>{appState.lang === "zh" ? "模板名称" : "Name"}</span>
          <input class="st-input f-mono" type="text" bind:value={patternName} maxlength={64} />
        </label>
        <div class="seg st-tokens-seg" role="group" aria-label="tokens">
          {#each PATTERN_TOKENS as tok (tok)}
            <button class="seg-b" onclick={() => appendToken(tok)} title={tok}>{tok}</button>
          {/each}
        </div>
        <label class="st-field">
          <span>{appState.lang === "zh" ? "公式模板" : "Formula template"}</span>
          <input class="st-input f-mono" type="text" bind:value={patternTemplate} autocomplete="off" spellcheck={false} />
        </label>
        <details class="st-details">
          <summary class="st-summary">{appState.lang === "zh" ? "进阶参数" : "Advanced params"}</summary>
          <label class="st-field">
            <span>{appState.lang === "zh" ? "最小长度（至少 12 位）" : "Min length (12+)"}</span>
            <input class="st-input f-mono" type="number" min={12} bind:value={minLengthText} />
          </label>
          <label class="st-field">
            <span>{appState.lang === "zh" ? "字符类别数（至少 3 类）" : "Char classes (3+)"}</span>
            <input class="st-input f-mono" type="number" min={3} bind:value={minClassesText} />
          </label>
          <div class="st-row">
            <span class="st-label">{appState.lang === "zh" ? "设为默认" : "Set as default"}</span>
            <button class="st-toggle" class:on={patternIsDefault} onclick={() => { patternIsDefault = !patternIsDefault; }} aria-pressed={patternIsDefault}>
              {patternIsDefault ? "ON" : "OFF"}
            </button>
          </div>
          <div class="st-actions">
            <button class="btn btn-xs" onclick={() => void backfillHmac()} disabled={backfilling}>{backfilling ? (appState.lang === "zh" ? "回填中" : "Backfilling") : (appState.lang === "zh" ? "回填存量指纹" : "Backfill fingerprints")}</button>
          </div>
        </details>
        {#if patternIssues.length > 0}
          <div class="st-err f-mono" role="alert">
            {#each patternIssues as issue (issue)}
              <div>{issue}</div>
            {/each}
          </div>
        {/if}
        <div class="st-actions">
          <button class="btn btn-xs btn-gold" onclick={() => void submitPattern()} disabled={!patternValid || submittingPattern}>{submittingPattern ? (appState.lang === "zh" ? "保存中" : "Saving") : (appState.lang === "zh" ? "保存模板" : "Save pattern")}</button>
        </div>
      </section>
      <section class="st-section" data-section="07" class:diff-pulse={pulseSection === "07"}>
        <details class="st-details" open={pulseSection === "07" || shredReceipts.length > 0}>
          <summary class="st-summary">
            <span class="st-sec-title">{appState.lang === "zh" ? "本地文件扫描与安全粉碎" : "Local scan & secure shred"}</span>
            <span class="st-hint f-mono">
              {appState.lang === "zh"
                ? `白名单 ${whitelistRoots.length} · 回执 ${shredReceipts.length}`
                : `${whitelistRoots.length} roots · ${shredReceipts.length} receipts`}
            </span>
          </summary>
        <div class="st-sub-title f-mono">{appState.lang === "zh" ? "白名单目录" : "Whitelist directories"}</div>
        <label class="st-field">
          <span>{appState.lang === "zh" ? "目录路径" : "Directory path"}</span>
          <div class="st-path-row">
            <input class="st-input f-mono" type="text" bind:this={whitelistPathEl} bind:value={whitelistPath} placeholder="C:\Users\..." autocomplete="off" spellcheck={false} />
            <button class="btn btn-xs" onclick={() => void browsePickFolder("whitelist")}>{t("native_pick_folder")}</button>
          </div>
        </label>
        <label class="st-field">
          <span>{appState.lang === "zh" ? "标签（可选）" : "Label (optional)"}</span>
          <input class="st-input f-mono" type="text" bind:value={whitelistLabel} maxlength={64} />
        </label>
        <div class="st-actions">
          <button class="btn btn-xs btn-gold" onclick={() => void addWhitelist()} disabled={whitelistBusy || !whitelistPath.trim()}>{whitelistBusy ? (appState.lang === "zh" ? "添加中" : "Adding") : (appState.lang === "zh" ? "添加白名单" : "Add whitelist")}</button>
          <button class="btn btn-xs" onclick={() => void refreshLocalData()}>{appState.lang === "zh" ? "刷新" : "Refresh"}</button>
        </div>
        {#if whitelistRoots.length === 0}
          <div class="st-hint f-mono">{appState.lang === "zh" ? "暂无白名单目录 · 先填写上方目录路径" : "No whitelisted directories · fill the path above"}</div>
          <div class="st-actions">
            <button class="btn btn-xs" onclick={focusWhitelistPath}>{appState.lang === "zh" ? "去填写目录" : "Fill path"}</button>
          </div>
        {:else}
          {#each whitelistRoots as root (root.id)}
            <div class="st-row">
              <span class="st-label f-mono st-trunc" title={root.canonical_path}>{root.canonical_path}</span>
              <span style="display:flex;gap:6px;">
                <button class="btn btn-xs" onclick={() => void runScan(root.id)} disabled={scanning}>{scanning ? (appState.lang === "zh" ? "扫盘中" : "Scanning") : (appState.lang === "zh" ? "只读扫盘" : "Scan")}</button>
                <button class="btn btn-xs" onclick={() => void removeWhitelist(root.id)} disabled={whitelistBusy}>{appState.lang === "zh" ? "移除" : "Remove"}</button>
              </span>
            </div>
          {/each}
        {/if}
        <div class="st-sub-title">{appState.lang === "zh" ? "第一步 · 只读扫描（不直接入库）" : "Step 1 · Read-only scan (zero direct writes)"}</div>
        {#if !scanResult}
          <div class="st-hint f-mono">{appState.lang === "zh" ? "尚未扫盘" : "Not scanned yet"}</div>
        {:else if scanResult.findings.length === 0}
          <div class="st-hint f-mono">{appState.lang === "zh" ? "无发现项" : "No findings"}</div>
        {:else}
          {#each scanResult.findings as f (f.finding_id)}
            <div class="st-row">
              <button
                class="st-toggle"
                class:on={Boolean(checkedIds[f.finding_id])}
                onclick={() => toggleChecked(f.finding_id)}
                disabled={Boolean(f.already_staged)}
                aria-pressed={Boolean(checkedIds[f.finding_id])}
              >{checkedIds[f.finding_id] ? "ON" : "OFF"}</button>
              <span class="st-label f-mono st-trunc" title={`${f.relative_path} · ${f.file_sha256}`}>
                <span class="diff-badge">{f.kind}</span> {f.relative_path} · {f.masked_preview} · {f.file_sha256.slice(0, 12)}
                {#if f.already_staged}
                  <span class="diff-badge">{appState.lang === "zh" ? "已送审" : "staged"}</span>
                {/if}
              </span>
            </div>
          {/each}
          <div class="st-actions">
            <button class="btn btn-xs btn-gold" onclick={() => void stageChecked()} disabled={stagingChecked}>{stagingChecked ? (appState.lang === "zh" ? "送审中" : "Staging") : (appState.lang === "zh" ? "勾选送入待审提案" : "Stage checked")}</button>
          </div>
          {#if stageSuccess}
            <div class="st-actions">
              <button class="btn btn-xs" onclick={gotoConsoleMcp}>{appState.lang === "zh" ? "去数字助手审核" : "Review in Assistant"}</button>
            </div>
          {/if}
        {/if}
        <div class="st-sub-title f-mono">{appState.lang === "zh" ? "阶段 2 凭据粉碎回执" : "Stage 2 shred receipts"}</div>
        {#if shredReceipts.length === 0}
          <div class="st-hint f-mono">{appState.lang === "zh" ? "暂无粉碎回执" : "No shred receipts"}</div>
        {:else}
          {#each shredReceipts as r (r.id)}
            <div class="st-row">
              <span class="st-label f-mono st-trunc" title={r.canonical_path}>
                <span class="diff-badge">{r.status}</span> {r.canonical_path} · {r.file_sha256.slice(0, 12)}
              </span>
              {#if r.status === "ready"}
                <button
                  class="btn btn-xs"
                  onclick={() => { shredConfirmId = shredConfirmId === r.id ? null : r.id; }}
                  disabled={shredReceiptInvalid(r.status, r.recoverable_valid)}
                >{appState.lang === "zh" ? "按句柄粉碎" : "Shred by handle"}</button>
              {/if}
            </div>
            {#if shredReceiptInvalid(r.status, r.recoverable_valid)}
              <div class="st-err f-mono" role="alert">{shredInvalidText(r.invalid_reason)}</div>
            {/if}
            {#if shredConfirmId === r.id && r.status === "ready" && !shredReceiptInvalid(r.status, r.recoverable_valid)}
              <div class="st-rotate">
                <span class="st-label f-mono st-trunc" title={r.canonical_path}>{r.canonical_path}</span>
                <span class="st-hint f-mono">{r.file_sha256}</span>
                <span class="st-warn f-mono">
                  <span>{appState.lang === "zh" ? "仅从当前卷按 Win32 排他句柄三遍覆写并删除。SSD 磨损均衡、NTFS 日志与 Git 历史副本无法通过文件覆写抹除。" : "Overwrites 3 passes and unlinks via exclusive Win32 handle. SSD wear-leveling, NTFS journal, and Git history copies cannot be erased by file overwrite."}</span>
                </span>
                <div class="st-actions">
                  <button class="btn btn-xs btn-gold" onclick={() => void confirmShred(r.id)} disabled={shredBusyId === r.id}>{shredBusyId === r.id ? (appState.lang === "zh" ? "粉碎中" : "Shredding") : (appState.lang === "zh" ? "确认不可逆粉碎" : "Confirm irreversible shred")}</button>
                  <button class="btn btn-xs" onclick={() => { shredConfirmId = null; }}>{appState.lang === "zh" ? "取消" : "Cancel"}</button>
                </div>
              </div>
            {/if}
            {#if r.status === "shred_failed"}
              <div class="st-err f-mono" role="alert">{r.error_message ?? (appState.lang === "zh" ? "粉碎失败" : "Shred failed")}</div>
              <div class="st-actions">
                <button class="btn btn-xs" onclick={() => void refreshShredReceipts()} disabled={shredRefreshing}>{shredRefreshing ? (appState.lang === "zh" ? "刷新中" : "Refreshing") : (appState.lang === "zh" ? "刷新回执" : "Refresh receipts")}</button>
              </div>
            {/if}
          {/each}
        {/if}
        </details>
      </section>
<style>

  .st-path-row { display: flex; gap: 6px; align-items: stretch; }
  .st-path-row .st-input { flex: 1; min-width: 0; height: 32px; border-radius: 7px; }
  .st-path-row .btn { height: 32px; padding: 0 11px; border-radius: 7px; flex-shrink: 0; }
  .st-section { display: flex; flex-direction: column; gap: 8px; padding-bottom: 14px; border-bottom: 1px solid var(--l-1); }
  .st-section:last-child { border-bottom: none; padding-bottom: 0; }
  .st-sec-title { font-size: 13.5px; font-weight: 600; font-family: var(--font-serif); color: var(--t-1); letter-spacing: 0.01em; margin-bottom: 2px; }
  .st-row { display: flex; align-items: center; justify-content: space-between; min-height: 32px; gap: 8px; }
  .st-label { font-size: 12.5px; color: var(--t-2); line-height: 1.45; }
  /* 2026 Segmented Track */
  .seg {
    display: inline-flex;
    gap: 2px;
    padding: 2px;
    border: none;
    border-radius: 8px;
    background: var(--bg-in);
    overflow: hidden;
  }
  .seg-b {
    border: none;
    border-radius: 6px;
    background: transparent;
    color: var(--t-3);
    font-size: 11.5px;
    padding: 4px 10px;
    cursor: pointer;
    min-height: 24px;
    line-height: 1.4;
    transition: background-color 140ms ease, color 140ms ease;
  }
  .seg-b:hover { color: var(--t-1); }
  .seg-b.on {
    background: var(--bg-3);
    color: var(--t-1);
    font-weight: 600;
    box-shadow: var(--dark-ridge), 0 1px 2px rgba(0, 0, 0, 0.18);
  }
  :global([data-theme="light"]) .seg-b.on {
    background: #FAF7F0;
    color: var(--gold);
    box-shadow: 0 1px 2px rgba(26, 25, 23, 0.08);
  }.st-toggle{
    border: 1px solid transparent;
    background: var(--bg-in);
    color: var(--t-3);
    font-size: 11.5px;
    padding: 3px 11px;
    border-radius: 7px;
    cursor: pointer;
    min-height: 26px;
    line-height: 1.4;
    white-space: nowrap;
  }.st-toggle.on{
    color: var(--gold);
    background: var(--act);
    font-weight: 600;
  }
  .st-status-row { display: flex; align-items: center; gap: 8px; min-height: 30px; font-size: 12.5px; color: var(--t-2); line-height: 1.45; }
  .st-status-row b { margin-left: auto; font-size: 11.5px; font-weight: 500; color: var(--t-2); text-align: right; line-height: 1.45; min-width: 0; overflow-wrap: anywhere; }
  .st-actions { display: flex; gap: 6px; margin-top: 4px; flex-wrap: wrap; }
  .st-actions .btn { border-radius: 7px; height: 28px; padding: 0 11px; }
  .st-sub-title { font-size: 11.5px; font-weight: 600; color: var(--t-3); letter-spacing: 0.03em; margin-top: 6px; line-height: 1.45; }
  .st-hint { font-size: 11.5px; color: var(--t-4); line-height: 1.45; overflow-wrap: anywhere; }
  .st-trunc { max-width: 170px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; display: inline-block; vertical-align: bottom; }.st-rotate{
    display: flex;
    flex-direction: column;
    gap: 8px;
    padding: 10px 12px;
    border: none;
    border-radius: 10px;
    background: var(--bg-in);
  }
  .st-tokens-seg { flex-wrap: wrap; }
  .btn:disabled { background: var(--bg-in); color: var(--t-4); border-color: transparent; cursor: default; }
  .st-field { display: flex; flex-direction: column; gap: 4px; font-size: 11.5px; color: var(--t-3); line-height: 1.45; }
  .st-input {
    border: 1px solid transparent;
    border-radius: 7px;
    background: var(--bg-in);
    color: var(--t-1);
    font-size: 12px;
    padding: 6px 10px;
    outline: none;
    min-height: 32px;
    transition: border-color 140ms ease;
  }
  .st-input:focus { border-color: var(--gold); }
  .st-warn { display: flex; flex-direction: column; gap: 3px; font-size: 11.5px; color: var(--warn); line-height: 1.45; overflow-wrap: anywhere; }
  .st-err { font-size: 11.5px; color: var(--err); line-height: 1.45; overflow-wrap: anywhere; }

  .st-details { border: none; border-radius: 8px; background: var(--bg-in); padding: 6px 10px; }
  .st-summary { font-size: 11.5px; color: var(--t-2); cursor: pointer; line-height: 1.45; padding: 2px 0; }
  .diff-pulse { box-shadow: inset 2px 0 0 var(--gold); background: var(--act); }</style>
