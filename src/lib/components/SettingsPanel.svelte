<!-- Anchor Vault v4.4 · 设置抽屉（S6）
     P1A-FE-WIRE：02 安全状态接真实 vaultStore.securityStatus，预览态显式 warn，桌面态如实渲染。
-->
<script lang="ts">
  import { appState, setTheme, showToast, showNotice } from "../stores/appState.svelte";
import { navigationStore, closeDrawer, returnToOrigin } from "../stores/navigationStore.svelte";
  import {
    addScanWhitelistRoot,
    backfillPasswordHmac,
    checkPassphraseStrength,
    executeShred,
    getSecurityPrefs,
    hasTauriRuntime,
    listMailChannels,
    listPasswordPatterns,
    listProxyNodeDetails,
    listScanWhitelistRoots,
    listShredReceipts,
    lockVault as lockVaultIpc,
    refreshSecurityStatus,
    removeScanWhitelistRoot,
    reset as resetVaultStore,
    rotatePassphrase,
    scanWhitelist,
    setMailPolicy,
    setProxyEgressPolicy,
    stageScannedFiles,
    updateSecurityPrefs,
    upsertMailChannel,
    upsertPasswordPattern,
    vaultStore,
  } from "../stores/vaultStore.svelte";
  import type { CheckPassphraseStrengthResponse, Entity, PasswordPatternSummary, SecurityPrefs, UpsertMailChannelRequest } from "../types";
  import { t } from "../i18n";
  import { untrack } from "svelte";

  function close() {
    clearRotationInputs();
    closeDrawer(true);
  }

  function toggleMask() {
    appState.mask = !appState.mask;
    document.body.classList.toggle("masked", appState.mask);
  }

  function replayBoot() {
    closeDrawer(true);
    appState.coldStartOpen = true;
  }

  function demoEmpty() {
    appState.demoEmpty = !appState.demoEmpty;
    closeDrawer(true);
    showToast(appState.demoEmpty ? t("settings_empty_toggle") : t("nav_ov"));
  }

  function demoError() {
    closeDrawer(true);
    showNotice({
      tone: "error",
      title: t("err_channel_title"),
      message: t("err_channel_msg"),
      retry: true,
      switchProxy: true,
    });
  }

  function demoFieldError() {
    appState.demoFieldError = true;
    closeDrawer(true);
    showToast(t("err_field_demo"));
  }

  function openKeymap() {
    closeDrawer(true);
    appState.keymapOpen = true;
  }

  function lockVault() {
    clearRotationInputs();
    if (hasTauriRuntime()) {
      void lockVaultIpc().catch(() => {});
    }
    resetVaultStore();
    appState.locked = true;
    closeDrawer(false);
    showToast(t("lock_locked_toast"));
  }

  // 抽屉打开即刷新真实安全状态 + 安全偏好 + 通道列表；预览态由 store 短路为空并标记 preview。
  // P0 guard：plain boolean 边沿触发 + untrack，避免同步读写 patternsLoading 造成无限微任务循环。
  let wasDrawerOpen = false;
  $effect(() => {
    const open = navigationStore.activeDrawer === "settings";
    if (!open) {
      wasDrawerOpen = false;
      return;
    }
    if (wasDrawerOpen) return;
    wasDrawerOpen = true;
    untrack(() => {
      if (hasTauriRuntime()) {
        void refreshSecurityStatus().catch(() => {});
        void getSecurityPrefs().catch(() => {});
        void listMailChannels().catch(() => {});
        void refreshProxyEgressList().catch(() => {});
        void refreshLocalData().catch(() => {});
      }
      void loadPatterns();
    });
  });

  // 锁屏或关闭抽屉时立即擦除轮换输入框，防止口令残留。
  $effect(() => {
    if (appState.locked || navigationStore.activeDrawer !== "settings") {
      clearRotationInputs();
      rotationOpen = false;
    }
  });

  // 同步历史：打开时自动定位滚动高亮目标代理行或 05/07 分节。
  let pulseProxyId = $state<string | null>(null);
  let pulseSection = $state<string | null>(null);
  $effect(() => {
    const open = navigationStore.activeDrawer === "settings";
    const pid = navigationStore.settingsFocusProxyId;
    const secFocus = navigationStore.settingsFocusSection;
    if (!open) {
      pulseProxyId = null;
      pulseSection = null;
      return;
    }
    pulseProxyId = pid;
    pulseSection = secFocus;
    if (!pid && !secFocus) return;
    const sel = pid ? '[data-proxy-id="' + pid + '"]' : '[data-section="' + (secFocus ?? "") + '"]';
    queueMicrotask(() => {
      const el = document.querySelector(sel);
      if (el instanceof HTMLElement) el.scrollIntoView({ block: "nearest" });
    });
  });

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

  // ── 安全偏好（直连 vault_get/update_security_prefs） ──
  const prefs = $derived<SecurityPrefs | null>(vaultStore.securityPrefs);
  let savingPrefs = $state(false);

  async function setIdleLock(minutes: number) {
    if (!hasTauriRuntime() || !prefs || savingPrefs) return;
    savingPrefs = true;
    try {
      await updateSecurityPrefs({ ...prefs, idle_lock_minutes: minutes });
    } catch (raw) {
      const err = raw as { message?: string };
      showToast(err.message ?? (appState.lang === "zh" ? "保存失败" : "Save failed"));
    } finally {
      savingPrefs = false;
    }
  }

  async function setClipboardTtl(secs: number) {
    if (!hasTauriRuntime() || !prefs || savingPrefs) return;
    savingPrefs = true;
    try {
      await updateSecurityPrefs({ ...prefs, clipboard_ttl_secs: secs });
    } catch (raw) {
      const err = raw as { message?: string };
      showToast(err.message ?? (appState.lang === "zh" ? "保存失败" : "Save failed"));
    } finally {
      savingPrefs = false;
    }
  }

  async function toggleSuspendLock() {
    if (!hasTauriRuntime() || !prefs || savingPrefs) return;
    savingPrefs = true;
    try {
      await updateSecurityPrefs({ ...prefs, lock_on_suspend: !prefs.lock_on_suspend });
    } catch (raw) {
      const err = raw as { message?: string };
      showToast(err.message ?? (appState.lang === "zh" ? "保存失败" : "Save failed"));
    } finally {
      savingPrefs = false;
    }
  }

  // ── 修改主口令（内联折叠表单） ──
  let rotationOpen = $state(false);
  let curPass = $state("");
  let newPass = $state("");
  let confirmNew = $state("");
  let rotating = $state(false);
  let rotationError = $state<string | null>(null);
  let rotationReport = $state<CheckPassphraseStrengthResponse | null>(null);
  let rotationSeq = 0;

  function clearRotationInputs(): void {
    curPass = "";
    newPass = "";
    confirmNew = "";
    rotationError = null;
  }

  $effect(() => {
    const pwd = newPass;
    if (!rotationOpen || !hasTauriRuntime() || pwd.length === 0) {
      rotationReport = null;
      return;
    }
    const seq = ++rotationSeq;
    const timer = setTimeout(() => {
      void checkPassphraseStrength(pwd).then((res) => {
        if (seq === rotationSeq) rotationReport = res;
      }).catch(() => {
        if (seq === rotationSeq) rotationReport = null;
      });
    }, 220);
    return () => clearTimeout(timer);
  });

  const rotationMeets = $derived(
    !hasTauriRuntime() ? newPass.length >= 12 : (rotationReport?.report.meets_minimum ?? false),
  );
  const rotationValid = $derived(
    curPass.length > 0 && newPass.length >= 12 && newPass === confirmNew && rotationMeets && !rotating,
  );

  async function submitRotation() {
    if (!rotationValid) return;
    if (!hasTauriRuntime()) {
      showToast(appState.lang === "zh" ? "预览模式·非持久化" : "Preview · non-persistent");
      return;
    }
    rotating = true;
    rotationError = null;
    const req = { current_passphrase: curPass, new_passphrase: newPass, confirm_weak_ack: false as const, strength_check: rotationReport?.report };
    curPass = "";
    newPass = "";
    confirmNew = "";
    try {
      await rotatePassphrase(req);
      rotationOpen = false;
      await refreshSecurityStatus().catch(() => null);
      showToast(appState.lang === "zh" ? "主口令已更新" : "Passphrase rotated");
    } catch (raw) {
      const err = raw as { code?: string; message?: string };
      rotationError = err.message ?? (appState.lang === "zh" ? "轮换失败" : "Rotation failed");
    } finally {
      rotating = false;
    }
  }

  // ── 05 · 邮箱中枢与通道隔离（读 vaultStore.mailPolicy 真源，经 setMailPolicy 合并） ──
  const mailPolicy = $derived(vaultStore.mailPolicy);
  let syncingCache = $state(false);
  let lastCacheSync = $state<string | null>(null);
  const mailChannelViews = $derived(vaultStore.mailChannels);
  let proxyDetails = $state<Entity[]>([]);
  let proxyLoading = $state(false);
  let proxyTogglingId = $state<string | null>(null);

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
        proxyDetails = list ?? [];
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

  // ── 06 · 密码习惯公式模板（经 vault_list/upsert_password_pattern + 回填指纹） ──
  const patterns = $derived<PasswordPatternSummary[]>(vaultStore.passwordPatterns);
  let patternsLoading = $state(false);
  let patternsError = $state<string | null>(null);
  let patternName = $state("");
  let patternTemplate = $state("");
  let minLengthText = $state("12");
  let minClassesText = $state("3");
  let patternIsDefault = $state(false);
  let submittingPattern = $state(false);
  let backfilling = $state(false);

  // ── 07 · 本地数据与自动化（白名单扫盘 / 两阶段粉碎） ──
  let whitelistPath = $state("");
  let whitelistLabel = $state("");
  let whitelistBusy = $state(false);
  let scanning = $state(false);
  let stagingChecked = $state(false);
  let stageSuccess = $state(false);
  let shredBusyId = $state<string | null>(null);
  let shredConfirmId = $state<string | null>(null);
  let shredRefreshing = $state(false);
  let checkedIds = $state<Record<string, boolean>>({});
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

  const hmacLabel = $derived(patterns[0]?.hmac_version ?? "password-hmac/v1");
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
    if (tpl.length === 0) return [zh ? "公式模板不可为空" : "Template must not be empty"];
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
        ? "已扫描 " + res.scanned_blobs + " 个冷块 · 新增指纹 " + res.inserted_fingerprints + " 条"
        : "Scanned " + res.scanned_blobs + " blobs · inserted " + res.inserted_fingerprints);
    } catch (raw) {
      const err = raw as { message?: string };
      showToast(err.message ?? (appState.lang === "zh" ? "回填失败" : "Backfill failed"));
    } finally {
      backfilling = false;
    }
  }

  const isPreview = $derived(appState.isPreviewMode || !hasTauriRuntime());
  const sec = $derived(vaultStore.securityStatus);

  const cipherDot = $derived.by(() => {
    if (isPreview) return "dot-warn";
    if (!sec) return "dot-warn";
    if (sec.cipher_integrity === true) return "dot-ok";
    if (sec.cipher_integrity === false) return "dot-err";
    return "dot-warn";
  });
  const netDot = $derived.by(() => {
    if (isPreview) return "dot-warn";
    if (!sec) return "dot-warn";
    return sec.outbound_connections === 0 ? "dot-ok" : "dot-err";
  });
  const envLabel = $derived.by(() => {
    if (isPreview) return appState.lang === "zh" ? "预览模式" : "Preview";
    if (!sec) return appState.lang === "zh" ? "未检查" : "Unchecked";
    const parts: string[] = [`v${sec.envelope_version ?? "—"}`];
    if (sec.argon2_params) {
      parts.push(`Argon2id ${Math.round(sec.argon2_params.memory_kib / 1024)}MiB · t=${sec.argon2_params.iterations} · p=${sec.argon2_params.parallelism}`);
    }
    parts.push(sec.envelope_status);
    if (sec.dev_mode) parts.push("dev");
    parts.push(sec.locked
      ? (appState.lang === "zh" ? "已锁定" : "locked")
      : (appState.lang === "zh" ? "已解锁" : "unlocked"));
    return parts.join(" · ");
  });
  const outboundLabel = $derived.by(() => {
    if (isPreview) return appState.lang === "zh" ? "预览模式·不出网" : "Preview · offline";
    if (!sec) return appState.lang === "zh" ? "未检查" : "Unchecked";
    return `OUTBOUND = ${sec.outbound_connections} · ${sec.csp_connect_src || "connect-src 'none'"}`;
  });
  const sqlcipherLabel = $derived.by(() => {
    if (isPreview) return appState.lang === "zh" ? "预览模式·非持久化" : "Preview · non-persistent";
    if (!sec) return appState.lang === "zh" ? "未检查" : "Unchecked";
    return `SQLCipher / WAL ${sec.sqlcipher_wal ? "on" : "off"} / Schema v${sec.schema_version ?? "—"} / ${sec.cipher_integrity === true ? "integrity ok" : sec.cipher_integrity === false ? (appState.lang === "zh" ? "完整性异常" : "integrity error") : (appState.lang === "zh" ? "未检查" : "unchecked")}`;
  });
</script>

{#if navigationStore.activeDrawer === "settings"}
  <div class="drawer-scrim" onclick={() => closeDrawer(true)} aria-hidden="true"></div>
  <div class="settings-drawer" role="dialog" aria-modal="false" aria-label={t("settings_title")}>
    <header class="st-head">
      <div>
        <strong>{t("settings_title")}</strong>
        <span class="f-mono st-sub">{t("settings_sub")}</span>
      </div>
      <span class="st-head-actions">
        {#if navigationStore.returnStack.length > 0}
          <button class="btn btn-xs" onclick={() => { returnToOrigin(); }}>{appState.lang === "zh" ? "返回邮件重试" : "Back to mail retry"}</button>
        {/if}
        <button class="lnk btn-xs" onclick={close} aria-label={t("settings_close")}>{t("collapse")}</button>
      </span>
    </header>

    <div class="st-body">
      <section class="st-section">
        <div class="st-sec-title">01 · {t("settings_appearance")}</div>
        <div class="st-row">
          <span class="st-label">{t("settings_theme")}</span>
          <div class="seg">
            <button class="seg-b" class:on={appState.theme === "dark"} onclick={() => setTheme("dark")}>{t("theme_dark")}</button>
            <button class="seg-b" class:on={appState.theme === "light"} onclick={() => setTheme("light")}>{t("theme_light")}</button>
          </div>
        </div>
        <div class="st-row">
          <span class="st-label">{t("settings_lang")}</span>
          <div class="seg">
            <button class="seg-b" class:on={appState.lang === "zh"} onclick={() => { appState.lang = "zh"; }}>中文</button>
            <button class="seg-b" class:on={appState.lang === "en"} onclick={() => { appState.lang = "en"; }}>EN</button>
          </div>
        </div>
        <div class="st-row">
          <span class="st-label">{t("k_mask")}</span>
          <button class="st-toggle" class:on={appState.mask} onclick={toggleMask} aria-pressed={appState.mask}>
            {appState.mask ? t("mask_on") : t("mask_off")}
          </button>
        </div>
      </section>

      <section class="st-section">
        <div class="st-sec-title">02 · {t("settings_security")}</div>
        <div class="st-status-row">
          <span class={cipherDot}></span>
          <span>{t("settings_db")}</span>
          <b class="f-mono">{sqlcipherLabel}</b>
        </div>
        <div class="st-status-row">
          <span class={netDot}></span>
          <span>{t("settings_airgap")}</span>
          <b class="f-mono">{outboundLabel}</b>
        </div>
        <div class="st-status-row">
          <span class={isPreview || !sec || sec.locked || sec.dev_mode ? "dot-warn" : "dot-ok"}></span>
          <span>{appState.lang === "zh" ? "信封 / Envelope" : "Envelope"}</span>
          <b class="f-mono">{envLabel}</b>
        </div>
        <div class="st-sub-title f-mono">{appState.lang === "zh" ? "安全偏好" : "Security prefs"}</div>
        <div class="st-row">
          <span class="st-label">{appState.lang === "zh" ? "空闲锁定" : "Idle lock"}</span>
          <div class="seg" role="group" aria-label={appState.lang === "zh" ? "空闲锁定" : "Idle lock"}>
            {#each [5, 15, 30, 60] as m (m)}
              <button class="seg-b" class:on={prefs?.idle_lock_minutes === m} onclick={() => void setIdleLock(m)} disabled={isPreview || savingPrefs}>{m}m</button>
            {/each}
          </div>
        </div>
        <div class="st-row">
          <span class="st-label">{appState.lang === "zh" ? "隐私剪贴板清空" : "Clipboard TTL"}</span>
          <div class="seg" role="group" aria-label={appState.lang === "zh" ? "隐私剪贴板清空" : "Clipboard TTL"}>
            {#each [15, 30, 60] as s (s)}
              <button class="seg-b" class:on={prefs?.clipboard_ttl_secs === s} onclick={() => void setClipboardTtl(s)} disabled={isPreview || savingPrefs}>{s}s</button>
            {/each}
          </div>
        </div>
        <div class="st-row">
          <span class="st-label">{appState.lang === "zh" ? "系统挂起自动锁定" : "Lock on suspend"}</span>
          <button class="st-toggle" class:on={prefs?.lock_on_suspend === true} onclick={() => void toggleSuspendLock()} disabled={isPreview || savingPrefs} aria-pressed={prefs?.lock_on_suspend === true}>
            {prefs?.lock_on_suspend ? "ON" : "OFF"}
          </button>
        </div>
        {#if isPreview}
          <div class="st-hint f-mono">{appState.lang === "zh" ? "预览模式·偏好不可调" : "Preview · prefs read-only"}</div>
        {/if}
        <button class="st-lab-row" onclick={() => { rotationOpen = !rotationOpen; rotationError = null; }} aria-expanded={rotationOpen}>
          <span>{appState.lang === "zh" ? "修改主口令" : "Rotate passphrase"}</span>
          <span class="lab-go f-mono">{rotationOpen ? "—" : "+"}</span>
        </button>
        {#if rotationOpen}
          <div class="st-rotate">
            <label class="st-field">
              <span>{appState.lang === "zh" ? "当前主口令" : "Current passphrase"}</span>
              <input class="st-input f-mono" type="password" bind:value={curPass} autocomplete="current-password" />
            </label>
            <label class="st-field">
              <span>{appState.lang === "zh" ? "新主口令" : "New passphrase"}</span>
              <input class="st-input f-mono" type="password" bind:value={newPass} autocomplete="new-password" />
            </label>
            <label class="st-field">
              <span>{appState.lang === "zh" ? "确认新主口令" : "Confirm new"}</span>
              <input class="st-input f-mono" type="password" bind:value={confirmNew} autocomplete="new-password" />
            </label>
            {#if newPass.length > 0 && rotationReport}
              <details class="st-details">
                <summary class="st-summary">{appState.lang === "zh" ? "进阶参数" : "Advanced params"}</summary>
                <div class="st-hint f-mono">
                  {appState.lang === "zh" ? "强度" : "Strength"}: {rotationReport.report.level} ({rotationReport.report.score}/100)
                </div>
                {#if (rotationReport.report.warnings ?? []).length > 0}
                  <div class="st-warn f-mono">
                    {#each rotationReport.report.warnings ?? [] as w (w)}
                      <span>{w}</span>
                    {/each}
                  </div>
                {/if}
              </details>
            {/if}
            {#if confirmNew.length > 0 && newPass !== confirmNew}
              <div class="st-err f-mono">{t("cold_mismatch")}</div>
            {/if}
            {#if rotationError}
              <div class="st-err f-mono" role="alert">{rotationError}</div>
            {/if}
            <div class="st-actions">
              <button class="btn btn-xs btn-gold" onclick={() => void submitRotation()} disabled={!rotationValid}>{rotating ? (appState.lang === "zh" ? "更新中" : "Rotating") : (appState.lang === "zh" ? "确认轮换" : "Rotate")}</button>
            </div>
          </div>
        {/if}
        <div class="st-actions">
          <button class="btn btn-xs" onclick={replayBoot}>{t("settings_replay_boot")}</button>
          <button class="btn btn-xs" onclick={lockVault}>{t("settings_lock")}</button>
        </div>
      </section>

      <section class="st-section">
        <div class="st-sec-title">03 · {t("settings_state_lab")}</div>
        <details class="st-details">
          <summary class="st-summary">{appState.lang === "zh" ? "进阶参数 / 实验开关" : "Advanced / Lab switches"}</summary>
          <button class="st-lab-row" onclick={demoEmpty}>
            <span>{t("settings_empty_toggle")}</span>
            <span class="lab-switch" class:on={appState.demoEmpty}>{appState.demoEmpty ? "ON" : "OFF"}</span>
          </button>
          <button class="st-lab-row" onclick={demoError}>
            <span>{t("settings_error_demo")}</span>
            <span class="lab-go f-mono">ERR</span>
          </button>
          <button class="st-lab-row" onclick={demoFieldError}>
            <span>{t("settings_field_error_demo")}</span>
            <span class="lab-go f-mono">FIELD</span>
          </button>
          <button class="st-lab-row" onclick={openKeymap}>
            <span>{t("settings_keymap")}</span>
            <span class="lab-go f-mono">Keymap</span>
          </button>
        </details>
      </section>

      <section class="st-section st-about">
        <div class="st-sec-title">04 · {t("settings_about")}</div>
        <div class="about-brand">
          <svg width="18" height="18" viewBox="0 0 24 24" fill="none" aria-hidden="true">
            <path d="M4 3H17L20 6V21H4V3Z" stroke="var(--gold)" stroke-width="1.5"/>
            <circle cx="12" cy="12" r="2.6" stroke="var(--t-1)" stroke-width="1.3"/>
          </svg>
          <span>Anchor Vault · v4.4</span>
        </div>
        <p>{t("settings_about_body")}</p>
      </section>
      <section class="st-section" data-section="05" class:diff-pulse={pulseSection === "05"}>
        <div class="st-sec-title">05 · {appState.lang === "zh" ? "邮箱中枢与通道隔离" : "Mail hub & channel isolation"}</div>
        {#if navigationStore.returnStack.length > 0}
          <div class="st-actions">
            <button class="btn btn-xs" onclick={() => { returnToOrigin(); }}>{appState.lang === "zh" ? "返回邮件重试" : "Back to mail retry"}</button>
          </div>
        {/if}
        <div class="st-status-row">
          <span class="dot-ok"></span>
          <span>{appState.lang === "zh" ? "强制非本地 IMAP 绑定独立代理节点" : "Require proxy for non-local IMAP"}</span>
          <b class="f-mono">{appState.lang === "zh" ? "强制锁定 · 仅 127.0.0.1 Proton Bridge 免代理" : "Enforced · 127.0.0.1 Proton Bridge only"}</b>
        </div>
        <div class="st-hint f-mono">{appState.lang === "zh" ? "2A imap_readonly 经代理出站；127.0.0.1 Proton Bridge 本地回环例外" : "2A imap_readonly via proxy; 127.0.0.1 Proton Bridge loopback exempt"}</div>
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
          <div class="st-hint f-mono">{appState.lang === "zh" ? "暂无代理节点 · 新建代理请去资产库" : "No proxy nodes · create one in Vault"}</div>
          <div class="st-actions">
            <button class="btn btn-xs" onclick={gotoVaultNew}>{appState.lang === "zh" ? "去资产库新建" : "New in Vault"}</button>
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
          <span>{appState.lang === "zh" ? "默认关闭。仅当您确认该代理服务端已硬拦截私网/回环(127.0.0.1/::1)/链路本地(169.254.0.0/16)出口时才可开启，否则邮件远图与自定义 Cloudflare Worker 将被拒绝。" : "Disabled by default. Enable ONLY after verifying the proxy server blocks private, loopback, and link-local (169.254.0.0/16) egress; otherwise remote images and custom Cloudflare Workers stay blocked."}</span>
        </div>
        <div class="st-status-row">
          <span class="dot-ok"></span>
          <span>{appState.lang === "zh" ? "2A 远程追踪图与外链资源" : "2A remote tracking & externals"}</span>
          <b class="f-mono">{appState.lang === "zh" ? "100% 硬阻断 (connect-src 'none' · sandbox=\"\")" : "100% hard-blocked (connect-src 'none' · sandbox=\"\")"}</b>
        </div>
      </section>

      <section class="st-section">
        <div class="st-sec-title">06 · {appState.lang === "zh" ? "密码习惯公式模板" : "Password formula patterns"}</div>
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
          <span>{appState.lang === "zh" ? "名称 (name)" : "Name"}</span>
          <input class="st-input f-mono" type="text" bind:value={patternName} maxlength={64} />
        </label>
        <div class="seg" role="group" aria-label="tokens">
          {#each PATTERN_TOKENS as tok (tok)}
            <button class="seg-b" onclick={() => appendToken(tok)} title={tok}>{tok}</button>
          {/each}
        </div>
        <label class="st-field">
          <span>{appState.lang === "zh" ? "公式模板 (template_plaintext)" : "Formula template"}</span>
          <input class="st-input f-mono" type="text" bind:value={patternTemplate} autocomplete="off" spellcheck={false} />
        </label>
        <details class="st-details">
          <summary class="st-summary">{appState.lang === "zh" ? "进阶参数" : "Advanced params"}</summary>
          <label class="st-field">
            <span>{appState.lang === "zh" ? "最小长度 (min_length >= 12)" : "Min length (>= 12)"}</span>
            <input class="st-input f-mono" type="number" min={12} bind:value={minLengthText} />
          </label>
          <label class="st-field">
            <span>{appState.lang === "zh" ? "字符类别数 (min_char_classes >= 3)" : "Char classes (>= 3)"}</span>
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
        <div class="st-sec-title">07 · {appState.lang === "zh" ? "本地数据与自动化" : "Local data & automation"}</div>
        <div class="st-sub-title f-mono">{appState.lang === "zh" ? "白名单目录" : "Whitelist directories"}</div>
        <label class="st-field">
          <span>{appState.lang === "zh" ? "目录路径" : "Directory path"}</span>
          <input class="st-input f-mono" type="text" bind:this={whitelistPathEl} bind:value={whitelistPath} placeholder="C:\Users\..." autocomplete="off" spellcheck={false} />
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
        <div class="st-sub-title f-mono">{appState.lang === "zh" ? "阶段 1 只读扫盘：未写 ColdStore（0 冷块写入）" : "Stage 1 read-only scan: 0 ColdStore writes"}</div>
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
              <button class="btn btn-xs" onclick={gotoConsoleMcp}>{appState.lang === "zh" ? "去指令台审核" : "Review in console"}</button>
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
      </section>
    </div>
  </div>
{/if}

<style>
  .drawer-scrim {
    position: fixed; top: 44px; left: 0; right: 0; bottom: 28px;
    background: var(--drawer-scrim); z-index: var(--z-drawer);
  }
  .settings-drawer {
    position: fixed; top: 44px; right: 0; bottom: 28px; width: 300px;
    background: var(--bg-1); border-left: 1px solid var(--l-1);
    display: flex; flex-direction: column; z-index: var(--z-drawer);
  }
  .st-head {
    height: 40px; display: flex; align-items: center; justify-content: space-between;
    padding: 0 12px; border-bottom: 1px solid var(--l-1); flex: none;
  }
  .st-head strong { font-size: 13px; color: var(--t-1); }
  .st-head-actions { display: flex; align-items: center; gap: 6px; }
  .st-sub { font-size: 11.5px; color: var(--t-4); margin-left: 6px; line-height: 1.45; }
  .st-body { overflow-y: auto; padding: 10px 12px 16px; display: flex; flex-direction: column; gap: 14px; }
  .st-section { display: flex; flex-direction: column; gap: 6px; }
  .st-sec-title { font-size: 14px; font-weight: 600; font-family: var(--font-serif); color: var(--t-1); letter-spacing: 0.02em; }
  .st-row { display: flex; align-items: center; justify-content: space-between; min-height: 32px; gap: 8px; }
  .st-label { font-size: 12.5px; color: var(--t-2); line-height: 1.45; }
  .seg { display: flex; border: 1px solid var(--l-1); border-radius: 3px; overflow: hidden; }
  .seg-b {
    border: none; background: transparent; color: var(--t-3);
    font-size: 11.5px; padding: 4px 10px; cursor: pointer; min-height: 24px; line-height: 1.45;
  }
  .seg-b.on, .seg-b.class\:on, .seg-b[class~="on"] { background: var(--act); color: var(--gold); }
  .seg-b.on { background: var(--act); color: var(--gold); }
  .st-toggle {
    border: 1px solid var(--l-1); background: transparent; color: var(--t-3);
    font-size: 11.5px; padding: 3px 10px; border-radius: 3px; cursor: pointer; min-height: 24px; line-height: 1.45;
  }
  .st-toggle.on { border-color: var(--l-g); color: var(--gold); background: var(--act); }
  .st-status-row { display: flex; align-items: center; gap: 8px; min-height: 32px; font-size: 12.5px; color: var(--t-2); line-height: 1.45; }
  .st-status-row b { margin-left: auto; font-size: 11.5px; font-weight: 400; color: var(--t-2); text-align: right; line-height: 1.45; }
  .st-actions { display: flex; gap: 6px; margin-top: 4px; flex-wrap: wrap; }
  .st-sub-title { font-size: 11.5px; color: var(--t-4); letter-spacing: 0.04em; margin-top: 6px; line-height: 1.45; }
  .st-hint { font-size: 11.5px; color: var(--t-4); line-height: 1.45; }
  .st-trunc { max-width: 170px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; display: inline-block; vertical-align: bottom; }
  .st-rotate { display: flex; flex-direction: column; gap: 6px; padding: 8px; border: 1px solid var(--l-1); background: var(--bg-in); }
  .st-field { display: flex; flex-direction: column; gap: 4px; font-size: 11.5px; color: var(--t-2); line-height: 1.45; }
  .st-input { border: 1px solid var(--l-1); background: var(--bg-0); color: var(--t-1); font-size: 12px; padding: 6px 8px; outline: none; min-height: 32px; }
  .st-input:focus { border-color: var(--gold); }
  .st-warn { display: flex; flex-direction: column; gap: 3px; font-size: 11.5px; color: var(--warn); line-height: 1.45; }
  .st-err { font-size: 11.5px; color: var(--err); line-height: 1.45; }

  .st-lab-row {
    width: 100%; display: flex; align-items: center; justify-content: space-between;
    border: none; border-left: 1px solid transparent; background: transparent;
    padding: 6px 4px; cursor: pointer; text-align: left;
    font-size: 11.5px; color: var(--t-2); line-height: 1.45;
  }
  .st-lab-row:hover { background: var(--hov); border-left-color: var(--gold); }
  .lab-switch {
    font-family: var(--font-mono); font-size: 11.5px; color: var(--t-4);
    border: 1px solid var(--l-1); padding: 1px 5px; border-radius: 2px; line-height: 1.45;
  }
  .lab-switch.on { color: var(--gold); border-color: var(--l-g); background: var(--act); }
  .lab-go { font-size: 11.5px; color: var(--t-4); line-height: 1.45; }

  .st-details { border: 1px solid var(--l-1); border-radius: 3px; padding: 4px 6px; }
  .st-summary { font-size: 11.5px; color: var(--t-2); cursor: pointer; line-height: 1.45; padding: 2px 0; }
  .diff-pulse { box-shadow: inset 2px 0 0 var(--gold); background: var(--act); }

  .about-brand { display: flex; align-items: center; gap: 7px; font-size: 13px; font-weight: 600; color: var(--t-1); }
  .st-about p { font-size: 11.5px; color: var(--t-4); margin-top: 4px; line-height: 1.45; }
</style>
