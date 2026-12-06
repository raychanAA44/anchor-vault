<!-- Anchor Vault v4.4 · 注册台视图（S3）
     布局/交互参照：注册区.html（v4.3）
     视觉 Token 参照：mm4.4..html（v4.4，含 --ivory / --pocket-* 变量）
     规格书：CH-03 §3.3
     P1A-FE-WIRE：全量接真实 vaultStore，0 假数据；OTP 初始 null，无命中隐藏。

     布局：左右二分（1.04fr / 1fr）
       左翼：6 类常驻可勾选资产底座 + 风险三梯队选择器 + IP 健康体检仪表 + 联N透视徽标
       右翼：预填清单 + 密码策略切换 + OTP 被动展示条 + 3秒关联边核对摘要 + 确认入库
-->
<script lang="ts">
  import { onDestroy, onMount, untrack } from "svelte";
  import { listen, type UnlistenFn } from "@tauri-apps/api/event";
  import { appState, showToast } from "../stores/appState.svelte";
  import {
    clearPasteCompile,
    hasTauriRuntime,
    vaultStore,
    listEntities,
    listGroups,
    listIpSnapshots,
    getEntity,
    preflightScore,
    saveRegistrationDraft,
    commitRegistration,
    upsertEdge,
    sealSecret,
    refreshOverview,
    refreshGraphProjection,
    getActiveMailOtp,
    setActiveMailOtp,
    privateCopy,
    listPasswordPatterns,
    generatePatternPassword,
    checkPasswordCollision,
    registerSnapshot,
    clearConsoleInjection,
  } from "../stores/vaultStore.svelte";
  import { t } from "../i18n";
  import { navigationStore, openTarget } from "../stores/navigationStore.svelte";
  import type { CheckPasswordCollisionResponse, ConsoleDiffItem, MailOtpBannerDto } from "../types";
  import type {
    Checklist,
    ChecklistSlot,
    DraftField,
    EntitySummary,
    PreflightCandidateScore,
    RegistrationDraft,
    RiskSeverityTier,
    TempAsset,
  } from "../types";

  type SlotKind = "email" | "phone" | "proxy" | "id" | "card" | "addr";
  type AuthMode = "password" | "google" | "github" | "passkey";
  type PwdMode = "manual" | "pattern" | "phrase" | "random";
  interface RegisterSnapshot {
    platform: string;
    groupId: string;
    slots: Record<SlotKind, string>;
    checked: Record<SlotKind, boolean>;
    authMode: AuthMode;
    pwdMode: PwdMode;
  }
  interface DiffPulse { old_value: string; new_value: string }
  interface TempDraft { temp_id: string; label: string; payload: string; created_at: number }
  const SLOT_KINDS: SlotKind[] = ["email", "phone", "proxy", "id", "card", "addr"];
  const SLOT_ASSET_TYPE: Record<SlotKind, TempAsset["asset_type"]> = {
    email: "email",
    phone: "phone",
    proxy: "ip_container",
    id: "identity",
    card: "card",
    addr: "billing_address",
  };
  function emptyTempDraft(): TempDraft {
    return { temp_id: "", label: "", payload: "", created_at: 0 };
  }

  // ---- 注册台 UI 状态 ----
  let platform = $state("Oracle Cloud");
  let regGroup = $state("");
  let source = $state<"manual"|"rule"|"ai">("manual");
  let authMode = $state<AuthMode>("password");
  let pwdMode = $state<PwdMode>("pattern");

  // 6 类勾选状态（永不隐藏任何块）
  let checked = $state({ email: true, phone: true, proxy: true, id: true, card: true, addr: true });

  // ---- [基础注册 | 完整档案] 双态预设：由 6 槽勾选双向派生，勾选变化即时反映，0px 抖动 ----
  const isFullPreset = $derived(SLOT_KINDS.every((k) => checked[k]));
  const isBasicPreset = $derived(checked.email && checked.phone && checked.proxy && !checked.id && !checked.card && !checked.addr);

  // 6 类当前选中槽位（真实 entity id，无则 ""）
  let slots = $state({ email: "", phone: "", proxy: "", id: "", card: "", addr: "" });

  // 账单地址联动：默认随卡账单锁定
  let addrLockedToCard = $state(true);

  // 展开选择器
  let expandedSlot = $state<string|null>(null);

  // 被动 OTP 条：零明文 MailOtpBannerDto，按 slots.email 过滤，无命中隐藏渲染
  let passiveOtp = $state<MailOtpBannerDto | null>(null);
  let otpNow = $state(Date.now());
  let otpTimer: ReturnType<typeof setInterval> | null = null;
  let otpUnlisten: UnlistenFn | null = null;
  let slotRiskTimer: ReturnType<typeof setTimeout> | null = null;

  // 确认入库摘要弹出 + 真实 3 秒倒计时（关闭 / 完成 / 卸载即清，重复开启不堆叠）
  let showConfirm = $state(false);
  let confirmCountdown = $state(0);
  let committing = $state(false);
  let confirmTimer: ReturnType<typeof setInterval> | null = null;

  // [临时] 勾选与归档语义
  let tempMarks = $state({ email: false, phone: false, proxy: false, id: false, card: false, addr: false });
  let archiveTemp = $state(true);

  // [临时] 真实草稿 TempAsset：专属 temp_id，绝不冒用既有实体 slots[kind]
  let tempSeq = 0;
  let tempDrafts = $state<Record<SlotKind, TempDraft>>({
    email: emptyTempDraft(),
    phone: emptyTempDraft(),
    proxy: emptyTempDraft(),
    id: emptyTempDraft(),
    card: emptyTempDraft(),
    addr: emptyTempDraft(),
  });

  // 密码策略：manual 真实输入；phrase / random 由 CSPRNG 生成；pattern 走真实公式 IPC
  let manualPassword = $state("");
  let phrasePassword = $state("");
  let randomPassword = $state("");
  let patternPassword = $state("");
  let patternLength = $state(0);
  let patternClasses = $state(0);
  let patternRerolls = $state(0);
  let patternError = $state<string | null>(null);
  let patternLoading = $state(false);
  let patternsError = $state<string | null>(null);
  let patternsLoaded = $state(false);
  let patternsLoading = $state(false);
  let selectedPatternId = $state<string | undefined>(undefined);
  let patternSeq = 0;
  const patterns = $derived(vaultStore.passwordPatterns);

  // 抗撞库：任一新口令先撤销旧确认；碰撞未处理时禁止密封 / 入库
  let collision = $state<CheckPasswordCollisionResponse | null>(null);
  let collisionAcked = $state(false);
  let collisionError = $state<string | null>(null);
  let collisionSeq = 0;

  // 指令台注入：1500ms diff 脉冲 + 可逆快照
  let pulseKeys = $state<Record<string, DiffPulse>>({});
  let pulseTimer: ReturnType<typeof setTimeout> | null = null;
  let lastInjectionSeq = -1;
  let lastRestoreSnapshot: RegisterSnapshot | null = null;
  let commitError = $state<string[] | null>(null);

  // P2B Batch 2 · 全局粘贴预填（单调 seq 守卫，防 $effect 自环）
  let lastPasteSeq = 0;
  function matchEmailEntityId(addr: string | null | undefined): string {
    const needle = (addr ?? "").trim().toLowerCase();
    if (!needle) return "";
    const pool = untrack(() => emails);
    const exact = pool.find((e) => e.display_name.trim().toLowerCase() === needle);
    if (exact) return exact.id;
    const hit = pool.find(
      (e) => e.display_name.toLowerCase().includes(needle) || needle.includes(e.display_name.toLowerCase()),
    );
    return hit?.id ?? "";
  }
  function applyPlatformWithPulse(next: string): void {
    const cur = untrack(() => platform);
    const value = next.trim().slice(0, 120);
    if (!value || value === cur) return;
    untrack(() => {
      pulseKeys = { ...pulseKeys, platform: { old_value: cur, new_value: value } };
    });
    platform = value;
    if (pulseTimer) clearTimeout(pulseTimer);
    pulseTimer = setTimeout(() => {
      pulseKeys = {};
      pulseTimer = null;
    }, 1500);
  }
  function applyEmailMatch(addr: string | null | undefined, source: string): void {
    const id = matchEmailEntityId(addr);
    if (!id) return;
    const cur = untrack(() => slots.email);
    if (cur === id) return;
    untrack(() => {
      pulseKeys = { ...pulseKeys, email: { old_value: cur || "—", new_value: addr?.trim() ?? id } };
    });
    slots.email = id;
    checked.email = true;
    tempMarks.email = false;
    if (pulseTimer) clearTimeout(pulseTimer);
    pulseTimer = setTimeout(() => {
      pulseKeys = {};
      pulseTimer = null;
    }, 1500);
    void source;
  }
  $effect(() => {
    const pre = vaultStore.pastePrefill;
    if (!pre || pre.seq === lastPasteSeq) return;
    lastPasteSeq = pre.seq;
    const nextPlatform = (pre.targetPlatformName?.trim() || pre.host?.trim() || pre.account?.trim() || "").slice(0, 120);
    if (nextPlatform) applyPlatformWithPulse(nextPlatform);
    const hint = vaultStore.pasteCompileResult?.prefill;
    if (hint) {
      prefillMeta = {
        host: hint.host ?? hint.domain,
        port: hint.port,
        username: hint.username,
        account: hint.account_identifier ?? hint.email_address,
        domain: hint.domain,
        loginUrl: hint.login_url,
        otpHint: hint.otp_hint,
        serviceType: hint.service_type,
      };
      applyPlatformWithPulse(hint.platform_name ?? "");
      applyEmailMatch(hint.email_address ?? hint.account_identifier, "paste");
    } else {
      prefillMeta = null;
    }
  });
  // 跨页交接：邮箱 OTP 一键到注册台（按 seq 单调防自环）
  $effect(() => {
    const h = navigationStore.registerHandoff;
    if (!h || h.seq === lastHandoffSeq) return;
    lastHandoffSeq = h.seq;
    const nextPlatform = (h.targetPlatformName?.trim() || h.host?.trim() || h.domain?.trim() || "").slice(0, 120);
    if (nextPlatform) applyPlatformWithPulse(nextPlatform);
    if (h.email) applyEmailMatch(h.email, "handoff");
    handoffMeta = {
      host: h.host,
      domain: h.domain,
      loginUrl: h.loginUrl,
      account: h.account,
      serviceType: h.serviceType,
    };
  });

  function clearPasteSummary(): void {
    vaultStore.pastePrefill = null;
    prefillMeta = null;
    handoffMeta = null;
    pasteExpanded = false;
    clearPasteCompile();
  }

  function formatTtlSecs(secs?: number): string {
    if (typeof secs !== "number" || !Number.isFinite(secs)) return "—";
    const d = new Date(secs * 1000);
    const y = d.getFullYear();
    const m = String(d.getMonth() + 1).padStart(2, "0");
    const dd = String(d.getDate()).padStart(2, "0");
    return `${y}-${m}-${dd}`;
  }

  // 原子分段速拷：选中身份 / 账单地址经 getEntity 水合后渲染 [名][姓] / [街道][城市][州][邮编]
  let identityDetail = $state<{ first_name?: string; last_name?: string } | null>(null);
  let addressDetail = $state<{ line1?: string; city?: string; admin_area?: string; postal_code?: string } | null>(null);
  let microCopied = $state<string | null>(null);
  let microTimer: ReturnType<typeof setTimeout> | null = null;
  $effect(() => {
    const id = slots.id;
    if (!id || tempMarks.id) { identityDetail = null; return; }
    let cancelled = false;
    void getEntity(id).then((d) => {
      if (cancelled) return;
      const a = d?.entity.attributes;
      if (a && a.kind === "identity") identityDetail = { first_name: a.first_name, last_name: a.last_name };
      else identityDetail = null;
    });
    return () => { cancelled = true; };
  });
  $effect(() => {
    const id = slots.addr;
    if (!id || tempMarks.addr) { addressDetail = null; return; }
    let cancelled = false;
    void getEntity(id).then((d) => {
      if (cancelled) return;
      const a = d?.entity.attributes;
      if (a && a.kind === "address") addressDetail = { line1: a.line1, city: a.city, admin_area: a.admin_area, postal_code: a.postal_code };
      else addressDetail = null;
    });
    return () => { cancelled = true; };
  });
  async function copyMicro(text: string, key: string) {
    if (appState.mask) { showToast(t("mask_blocked")); return; }
    if (!text) return;
    await privateCopy({ text, target_entity_id: slots.addr || undefined, target_field: key, action: "address_copy", context: "registration" }, `${t("copied")} · ${key}`);
    microCopied = key;
    if (microTimer) clearTimeout(microTimer);
    microTimer = setTimeout(() => { microCopied = null; }, 1200);
  }

  async function copyPassiveOtp() {
    if (appState.mask || !passiveOtp) return;
    await privateCopy(
      {
        cold_blob_id: passiveOtp.cold_blob_id,
        target_entity_id: passiveOtp.mailbox_entity_id,
        target_field: "verification_code",
        action: "totp_copy",
        kind: "otp_copy",
        context: "registration",
      },
      appState.lang === "zh" ? "OTP 已复制" : "OTP copied",
    );
  }

  const isPreview = $derived(appState.isPreviewMode || !hasTauriRuntime());
  const entities: EntitySummary[] = $derived(vaultStore.entities);
  const groups = $derived(vaultStore.groups);
  const preflight = $derived(vaultStore.preflight);
  let ipSnaps = $state<Array<{ id: string; exact_ip: string; cidr: string; country_code: string; risk_score: number }>>([]);

  function byType(type: string): EntitySummary[] {
    return entities.filter((e) => e.entity_type === type);
  }
  const emails = $derived(byType("email"));
  const phones = $derived(byType("phone"));
  const containers = $derived(byType("browser_container"));
  const proxies = $derived(byType("proxy_node"));
  const identities = $derived(byType("identity"));
  const cards = $derived(byType("card"));
  const addresses = $derived(byType("address"));

  // 03 出口槽：隔离浏览器容器与独立出口代理节点拆清
  let containerId = $state("");
  let committedEntityId: string | null = $state(null);
  let pasteExpanded = $state(false);
  let lastHandoffSeq = 0;
  let handoffMeta = $state<{
    host?: string;
    domain?: string;
    loginUrl?: string;
    account?: string;
    serviceType?: string;
    otpHint?: string;
  } | null>(null);
  let prefillMeta = $state<{
    host?: string;
    port?: number;
    username?: string;
    account?: string;
    domain?: string;
    loginUrl?: string;
    otpHint?: string;
    serviceType?: string;
  } | null>(null);

  function labelOf(id: string): string {
    const found = entities.find((e) => e.id === id)?.display_name;
    if (found) return found;
    if (!id) return "—";
    return id.startsWith("ent_") ? "—" : id;
  }
  function linkedOf(id: string): number {
    if (!id) return 0;
    const e = entities.find((x) => x.id === id);
    const g = e?.group_ids?.[0];
    if (!g) return 0;
    return entities.filter((x) => x.group_ids?.includes(g)).length;
  }
  function riskOf(id: string): number {
    return entities.find((x) => x.id === id)?.risk_weight_max ?? 0;
  }

  // 默认选中每类首个
  $effect(() => {
    if (!slots.email && emails[0]) slots.email = emails[0].id;
    if (!slots.phone && phones[0]) slots.phone = phones[0].id;
    if (!containerId && containers[0]) containerId = containers[0].id;
    if (!slots.proxy && proxies[0]) slots.proxy = proxies[0].id;
    if (!slots.id && identities[0]) slots.id = identities[0].id;
    if (!slots.card && cards[0]) slots.card = cards[0].id;
    if (!slots.addr && addresses[0]) slots.addr = addresses[0].id;
  });

  // 随卡账单 SSOT：选卡且启用随卡账单时自动定位卡的 billing_address_id
  $effect(() => {
    if (!addrLockedToCard || !slots.card || !hasTauriRuntime()) return;
    let cancelled = false;
    void getEntity(slots.card).then((d) => {
      if (cancelled) return;
      const attrs = d?.entity.attributes as unknown as Record<string, unknown> | undefined;
      const bid = typeof attrs?.["billing_address_id"] === "string" ? String(attrs["billing_address_id"]) : "";
      if (bid && entities.some((e) => e.id === bid)) {
        slots.addr = bid;
      }
    });
    return () => { cancelled = true; };
  });

  // 风险分 / 三梯队 / IP 快照：真实 IPC
  async function refreshRisk() {
    if (!hasTauriRuntime()) return;
    const ids = SLOT_KINDS
      .filter((kind) => checked[kind] && !tempMarks[kind])
      .map((kind) => (kind === "proxy" ? containerId : slots[kind]))
      .filter((id): id is string => Boolean(id));
    if (checked.proxy && !tempMarks.proxy && slots.proxy && !ids.includes(slots.proxy)) {
      ids.push(slots.proxy);
    }
    try {
      await preflightScore({
        target_platform_name: platform,
        group_id: regGroup || undefined,
        candidate_entity_ids: ids,
      });
    } catch { /* 保持空态 */ }
    try {
      const pg = await listIpSnapshots({});
      ipSnaps = (pg.items ?? []).map((s) => ({ id: s.id, exact_ip: s.exact_ip, cidr: s.cidr, country_code: s.country_code, risk_score: s.risk_score }));
    } catch { /* 保持空态 */ }
  }

  async function refreshPassiveOtp() {
    passiveOtp = null;
    if (!hasTauriRuntime() || !slots.email) return;
    try {
      const otp = await getActiveMailOtp(slots.email);
      if (!otp) return;
      if (otp.mailbox_entity_id !== slots.email) return;
      if (otp.expires_at <= Date.now()) return;
      passiveOtp = otp;
    } catch { passiveOtp = null; }
  }

  onMount(() => {
    void loadPatterns();
    if (!hasTauriRuntime()) return;
    void listGroups().catch(() => {});
    void listEntities({}).catch(() => {});
    void refreshPassiveOtp();
    void refreshRisk();
    void listen<MailOtpBannerDto>("vault://mail-otp", (event) => {
      const otp = event.payload;
      if (!otp || typeof otp.session_epoch !== "number") return;
      if (appState.locked) return;
      if (otp.mailbox_entity_id !== slots.email) return;
      if (typeof otp.expires_at === "number" && otp.expires_at <= Date.now()) {
        if (passiveOtp?.message_id === otp.message_id) passiveOtp = null;
        return;
      }
      if (!setActiveMailOtp(otp)) return;
      passiveOtp = otp;
    })
      .then((fn) => {
        otpUnlisten = fn;
      })
      .catch(() => {});
    otpTimer = setInterval(() => {
      otpNow = Date.now();
      if (passiveOtp && passiveOtp.expires_at <= otpNow) passiveOtp = null;
    }, 1000);
    return () => {
      otpUnlisten?.();
      otpUnlisten = null;
      if (otpTimer) clearInterval(otpTimer);
      otpTimer = null;
    };
  });

  onDestroy(() => {
    if (otpTimer) clearInterval(otpTimer);
    if (slotRiskTimer) clearTimeout(slotRiskTimer);
    if (pulseTimer) clearTimeout(pulseTimer);
    // 卸载即失效所有在途生成 / 校验，并擦除组件内存中的口令明文。
    patternSeq += 1;
    collisionSeq += 1;
    patternPassword = "";
    manualPassword = "";
    phrasePassword = "";
    randomPassword = "";
    collision = null;
    vaultStore.pastePrefill = null;
    clearConsoleInjection();
  });

  // ---- 注册台实时镜像（非敏感：平台 / 分组 / 槽位 / 勾选 / 认证策略） ----
  $effect(() => {
    registerSnapshot({
      platform,
      groupId: regGroup,
      slots: { ...slots },
      checked: { ...checked },
      authMode,
      pwdMode,
    });
  });

  // ---- 指令台注入：按 slot_key 应用 diff，1500ms 脉冲，撤销时逐字还原 ----
  function captureSnapshot(): RegisterSnapshot {
    return {
      platform,
      groupId: regGroup,
      slots: { ...slots },
      checked: { ...checked },
      authMode,
      pwdMode,
    };
  }

  function mergeSnapshot(
    partial: {
      platform: string;
      groupId: string;
      slots: Record<string, string>;
      checked: Record<string, boolean>;
      authMode: string;
      pwdMode: string;
    } | null,
    base: RegisterSnapshot,
  ): RegisterSnapshot {
    const mergedSlots: Record<SlotKind, string> = { ...base.slots };
    const mergedChecked: Record<SlotKind, boolean> = { ...base.checked };
    for (const kind of SLOT_KINDS) {
      const slotValue = partial?.slots?.[kind];
      if (typeof slotValue === "string") mergedSlots[kind] = slotValue;
      const checkedValue = partial?.checked?.[kind];
      if (typeof checkedValue === "boolean") mergedChecked[kind] = checkedValue;
    }
    return {
      platform: partial?.platform || base.platform,
      groupId: partial?.groupId ?? base.groupId,
      slots: mergedSlots,
      checked: mergedChecked,
      authMode: (partial?.authMode as AuthMode) || base.authMode,
      pwdMode: (partial?.pwdMode as PwdMode) || base.pwdMode,
    };
  }

  function restoreSnapshot(snapshot: RegisterSnapshot) {
    platform = snapshot.platform;
    regGroup = snapshot.groupId;
    slots = { ...snapshot.slots };
    checked = { ...snapshot.checked };
    authMode = snapshot.authMode;
    pwdMode = snapshot.pwdMode;
  }

  function applyDiffs(diffs: ConsoleDiffItem[]) {
    for (const diff of diffs) {
      if (diff.slot_key === "platform") {
        platform = diff.new_value;
      } else if (diff.slot_key === "group" || diff.slot_key === "group_id") {
        regGroup = diff.new_value;
      } else if (SLOT_KINDS.includes(diff.slot_key as SlotKind)) {
        slots[diff.slot_key as SlotKind] = diff.new_entity_id || diff.new_value;
      }
    }
  }

  function startDiffPulse(diffs: ConsoleDiffItem[]) {
    const next: Record<string, DiffPulse> = {};
    for (const diff of diffs) {
      next[diff.slot_key] = { old_value: diff.old_value, new_value: diff.new_value };
    }
    pulseKeys = next;
    if (pulseTimer) clearTimeout(pulseTimer);
    pulseTimer = setTimeout(() => {
      pulseKeys = {};
      pulseTimer = null;
    }, 1500);
  }

  function clearDiffPulse() {
    if (pulseTimer) clearTimeout(pulseTimer);
    pulseTimer = null;
    pulseKeys = {};
  }

  $effect(() => {
    const injection = vaultStore.consoleInjection;
    if (injection.seq === lastInjectionSeq) return;
    lastInjectionSeq = injection.seq;
    if (injection.active) {
      const live = captureSnapshot();
      lastRestoreSnapshot = mergeSnapshot(injection.prevSnapshot, live);
      applyDiffs(injection.diffs);
      startDiffPulse(injection.diffs);
      return;
    }
    if (lastRestoreSnapshot || injection.prevSnapshot) {
      restoreSnapshot(mergeSnapshot(injection.prevSnapshot, lastRestoreSnapshot ?? captureSnapshot()));
      lastRestoreSnapshot = null;
      clearDiffPulse();
      clearConsoleInjection();
      lastInjectionSeq = 0;
    }
  });

  // 槽位切换消抖 120ms：避免快速切换反复重建 RiskWorld / 刷 IPC
  $effect(() => {
    void slots.email; void slots.phone; void slots.proxy; void containerId;
    void slots.id; void slots.card; void slots.addr;
    void checked.email; void checked.phone; void checked.proxy;
    void checked.id; void checked.card; void checked.addr;
    void tempMarks.email; void tempMarks.phone; void tempMarks.proxy;
    void tempMarks.id; void tempMarks.card; void tempMarks.addr;
    void platform; void regGroup;
    if (slotRiskTimer) clearTimeout(slotRiskTimer);
    slotRiskTimer = setTimeout(() => {
      void refreshRisk();
    }, 120);
    return () => {
      if (slotRiskTimer) clearTimeout(slotRiskTimer);
    };
  });

  // 邮箱槽位变更即刷新被动 OTP（零明文横幅，按 slots.email 过滤）
  $effect(() => {
    const mailId = slots.email;
    if (!mailId) {
      passiveOtp = null;
      return;
    }
    void refreshPassiveOtp();
  });

  // ---- 密码生成（CSPRNG，本地内存，不写盘、不外连） ----
  const PWD_LOWER = "abcdefghijkmnopqrstuvwxyz";
  const PWD_UPPER = "ABCDEFGHJKLMNPQRSTUVWXYZ";
  const PWD_DIGITS = "23456789";
  const PWD_SYMBOLS = "!@#$%^&*()-_=+[]{}:,.?";
  const PWD_ALL = PWD_LOWER + PWD_UPPER + PWD_DIGITS + PWD_SYMBOLS;
  const PHRASE_WORDS = [
    "amber", "anchor", "basalt", "birch", "cedar", "cobalt", "coral", "delta",
    "ember", "falcon", "garnet", "harbor", "ivory", "juniper", "kestrel", "linen",
    "maple", "nimbus", "onyx", "pepper", "quartz", "raven", "saffron", "topaz",
    "umber", "velvet", "willow", "zephyr",
  ];

  function randInt(max: number): number {
    if (max <= 1) return 0;
    const buf = new Uint32Array(1);
    const limit = Math.floor(0x100000000 / max) * max;
    let value = 0;
    do {
      crypto.getRandomValues(buf);
      value = buf[0];
    } while (value >= limit);
    return value % max;
  }

  function requireCsprng() {
    if (typeof globalThis.crypto?.getRandomValues !== "function") {
      throw new Error(appState.lang === "zh" ? "当前环境缺少 CSPRNG，拒绝生成弱密码" : "CSPRNG unavailable; refusing weak password");
    }
  }

  function genRandomPassword(len = 20): string {
    requireCsprng();
    const size = Math.max(12, len);
    const chars: string[] = [
      PWD_LOWER.charAt(randInt(PWD_LOWER.length)),
      PWD_UPPER.charAt(randInt(PWD_UPPER.length)),
      PWD_DIGITS.charAt(randInt(PWD_DIGITS.length)),
      PWD_SYMBOLS.charAt(randInt(PWD_SYMBOLS.length)),
    ];
    while (chars.length < size) chars.push(PWD_ALL.charAt(randInt(PWD_ALL.length)));
    for (let i = chars.length - 1; i > 0; i -= 1) {
      const j = randInt(i + 1);
      const tmp = chars[i];
      chars[i] = chars[j];
      chars[j] = tmp;
    }
    return chars.join("");
  }

  function genPhrasePassword(): string {
    requireCsprng();
    const count = 4 + randInt(2);
    const parts: string[] = [];
    for (let i = 0; i < count; i += 1) {
      parts.push(PHRASE_WORDS[randInt(PHRASE_WORDS.length)] ?? "amber");
    }
    return `${parts.join("-")}-${1000 + randInt(9000)}`;
  }

  function charClassCount(value: string): number {
    let count = 0;
    if (/[a-z]/.test(value)) count += 1;
    if (/[A-Z]/.test(value)) count += 1;
    if (/\d/.test(value)) count += 1;
    if (/[^A-Za-z0-9]/.test(value)) count += 1;
    return count;
  }

  const password = $derived(
    pwdMode === "manual"
      ? manualPassword
      : pwdMode === "pattern"
        ? patternPassword
        : pwdMode === "phrase"
          ? phrasePassword
          : randomPassword,
  );
  const pwdLength = $derived(pwdMode === "pattern" && patternLength > 0 ? patternLength : password.length);
  const pwdClasses = $derived(pwdMode === "pattern" && patternClasses > 0 ? patternClasses : charClassCount(password));
  const collisionBlocked = $derived(authMode === "password" && collision?.collides === true && !collisionAcked);
  const patternBlocked = $derived(authMode === "password" && pwdMode === "pattern" && !patternPassword);

  function resetCollisionState() {
    collisionSeq += 1;
    collision = null;
    collisionAcked = false;
    collisionError = null;
  }

  async function checkCollisionNow(candidate: string) {
    if (!candidate || authMode !== "password") return;
    const seq = collisionSeq + 1;
    collisionSeq = seq;
    collisionError = null;
    try {
      const result = await checkPasswordCollision({ candidate_password: candidate });
      if (seq !== collisionSeq || authMode !== "password") return;
      collision = result;
      collisionAcked = false;
    } catch (raw) {
      if (seq !== collisionSeq || authMode !== "password") return;
      collisionError = errorReasons(raw).join(" · ");
    }
  }

  async function loadPatterns() {
    if (patternsLoading || patternsLoaded) return;
    patternsLoading = true;
    try {
      await listPasswordPatterns();
      patternsLoaded = true;
    } catch (raw) {
      patternsError = errorReasons(raw).join(" · ");
      patternsLoaded = true;
    } finally {
      patternsLoading = false;
    }
  }

  async function generatePattern(site = platform, patternId = selectedPatternId) {
    if (authMode !== "password" || pwdMode !== "pattern") return;
    const seq = patternSeq + 1;
    patternSeq = seq;
    patternLoading = true;
    patternError = null;
    patternPassword = "";
    patternLength = 0;
    patternClasses = 0;
    patternRerolls = 0;
    resetCollisionState();
    try {
      const result = await generatePatternPassword({
        pattern_id: patternId || undefined,
        site_name: site,
        seal_to_cold: false,
      });
      if (seq !== patternSeq || authMode !== "password" || pwdMode !== "pattern") return;
      if (!result.generated_password) {
        patternError = appState.lang === "zh"
          ? "公式未返回可用口令，请检查模板或重新生成"
          : "Pattern returned no usable password; check the template and regenerate";
        return;
      }
      const generated = result.generated_password;
      patternPassword = generated;
      patternLength = result.length;
      patternClasses = result.char_classes;
      patternRerolls = result.collision_rerolls;
      void checkCollisionNow(generated);
    } catch (raw) {
      if (seq !== patternSeq || authMode !== "password" || pwdMode !== "pattern") return;
      patternError = errorReasons(raw).join(" · ");
    } finally {
      if (seq === patternSeq) patternLoading = false;
    }
  }

  function regenPassword() {
    if (pwdMode === "pattern") {
      void generatePattern();
      return;
    }
    try {
      resetCollisionState();
      if (pwdMode === "random") {
        randomPassword = genRandomPassword(20);
        void checkCollisionNow(randomPassword);
      } else if (pwdMode === "phrase") {
        phrasePassword = genPhrasePassword();
        void checkCollisionNow(phrasePassword);
      }
    } catch (err) {
      showToast(err instanceof Error ? err.message : String(err));
    }
  }

  function openPatternSettings() {
    appState.settingsOpen = true;
  }

  $effect(() => {
    if (authMode !== "password") return;
    if (pwdMode === "random" && !randomPassword) regenPassword();
    if (pwdMode === "phrase" && !phrasePassword) regenPassword();
  });

  // 习惯公式加载：挂载 / 进入 pattern 时补齐；Store 已有列表则不重复 IPC。
  $effect(() => {
    if (authMode === "password" && pwdMode === "pattern") void loadPatterns();
  });

  // Store 列表变化时自动选默认公式；仅当当前选择失效时写回，防环。
  $effect(() => {
    const list = patterns;
    if (list.length === 0) {
      if (selectedPatternId !== undefined) selectedPatternId = undefined;
      return;
    }
    if (!selectedPatternId || !list.some((pattern) => pattern.id === selectedPatternId)) {
      selectedPatternId = (list.find((pattern) => pattern.is_default) ?? list[0]).id;
    }
  });

  // 初次进入 / 平台变更 / 公式切换：真实生成（seal_to_cold=false，绝不提前落冷块）。
  $effect(() => {
    void patterns;
    if (authMode !== "password" || pwdMode !== "pattern" || !patternsLoaded) return;
    const site = platform;
    const patternId = selectedPatternId;
    // 站点 / 公式切换后立即失效旧口令与在途结果，避免 220ms 消抖窗口内误用上一站点密码。
    patternSeq += 1;
    patternLoading = false;
    patternPassword = "";
    patternError = null;
    patternRerolls = 0;
    const timer = setTimeout(() => {
      void generatePattern(site, patternId);
    }, 220);
    return () => clearTimeout(timer);
  });

  // 手动输入：300ms 消抖后碰撞校验；任一字符变化立即撤销旧确认。
  $effect(() => {
    if (authMode !== "password" || pwdMode !== "manual") return;
    const candidate = manualPassword;
    resetCollisionState();
    if (!candidate) return;
    const timer = setTimeout(() => {
      void checkCollisionNow(candidate);
    }, 300);
    return () => clearTimeout(timer);
  });

  // 切换策略 / 认证方式：旧口令的碰撞结论立即作废。
  $effect(() => {
    void authMode;
    void pwdMode;
    resetCollisionState();
  });

  function pwdModeLabel(): string {
    if (pwdMode === "pattern") return t("pwd_habit");
    if (pwdMode === "phrase") return t("pwd_phrase");
    if (pwdMode === "random") return t("pwd_rand");
    return appState.lang === "zh" ? "手动输入" : "Manual";
  }

  // ---- 隐私遮蔽辅助 ----
  function masked(v: string): string { return appState.mask ? "••••••" : v; }

  // ---- 风险颜色 ----
  function riskColor(risk: number): string {
    if (risk <= 10) return "ok";
    if (risk <= 20) return "warn";
    return "err";
  }
  function riskTag(risk: number): string {
    if (risk <= 10) return "tag-ok";
    if (risk <= 20) return "tag-w";
    return "tag-r";
  }
  function linkBadgeClass(linked: number, risk: number): string {
    if (risk > 20) return "lin-badge err";
    if (risk > 10) return "lin-badge warn";
    return "lin-badge";
  }
  function scoreTier(score: number): RiskSeverityTier {
    if (score <= 10) return "ok";
    if (score <= 20) return "warn";
    return "err";
  }
  function tierTag(tier: RiskSeverityTier): string {
    if (tier === "ok") return "tag-ok";
    if (tier === "warn") return "tag-w";
    return "tag-r";
  }
  function candidateOf(id: string): PreflightCandidateScore | undefined {
    if (!id) return undefined;
    return preflight?.candidates?.find((candidate) => candidate.entity_id === id);
  }
  function slotRisk(kind: SlotKind): { score: number; tier: RiskSeverityTier; linked: number; conflict: boolean; reasons: string[] } {
    const id = kind === "proxy" ? containerId : slots[kind];
    const candidate = candidateOf(id);
    if (candidate) {
      return {
        score: candidate.score,
        tier: candidate.tier,
        linked: candidate.linked_count,
        conflict: candidate.cross_group_conflict,
        reasons: candidate.reasons ?? [],
      };
    }
    const score = riskOf(id);
    return { score, tier: scoreTier(score), linked: linkedOf(id), conflict: false, reasons: [] };
  }
  function proxyNodeRisk(): { score: number; tier: RiskSeverityTier; linked: number; conflict: boolean; reasons: string[] } {
    const candidate = candidateOf(slots.proxy);
    if (candidate) {
      return {
        score: candidate.score,
        tier: candidate.tier,
        linked: candidate.linked_count,
        conflict: candidate.cross_group_conflict,
        reasons: candidate.reasons ?? [],
      };
    }
    const score = riskOf(slots.proxy);
    return { score, tier: scoreTier(score), linked: linkedOf(slots.proxy), conflict: false, reasons: [] };
  }

  // ---- 预设切换（写 checked；读侧由 isFullPreset / isBasicPreset 派生回显） ----
  function applyPreset(full: boolean) {
    if (full) {
      checked = { email: true, phone: true, proxy: true, id: true, card: true, addr: true };
    } else {
      checked = { email: true, phone: true, proxy: true, id: false, card: false, addr: false };
    }
    source = "manual";
  }

  // ---- [手动 | 规则 | 助手] 三源切换：切到规则自动跑 preflight 并按槽位选最低风险候选 ----
  async function applySource(next: "manual" | "rule" | "ai") {
    source = next;
    if (next === "manual") return;
    await refreshRisk();
    if (next === "rule") {
      const cands = vaultStore.preflight?.candidates ?? [];
      const pickBest = (pool: EntitySummary[], current: string): string => {
        let best: { id: string; score: number } | null = null;
        for (const item of pool) {
          const c = cands.find((x) => x.entity_id === item.id);
          const s = c ? c.score : riskOf(item.id);
          if (!best || s < best.score) best = { id: item.id, score: s };
        }
        return best && best.id !== current ? best.id : current;
      };
      for (const kind of SLOT_KINDS) {
        if (!checked[kind] || tempMarks[kind]) continue;
        if (kind === "proxy") {
          containerId = pickBest(containers, containerId);
          slots.proxy = pickBest(proxies, slots.proxy);
          continue;
        }
        const pool = slotList(kind);
        if (pool.length === 0) continue;
        slots[kind] = pickBest(pool, slots[kind]);
      }
      showToast(appState.lang === "zh" ? "已按规则选出各槽最低风险候选" : "Lowest-risk candidates picked per slot");
    } else {
      showToast(appState.lang === "zh" ? "助手建议见预检评分，槽位未自动改动" : "Assistant advice in preflight; slots untouched");
    }
  }

  function slotList(kind: SlotKind): EntitySummary[] {
    if (kind === "email") return emails;
    if (kind === "phone") return phones;
    if (kind === "proxy") return proxies;
    if (kind === "id") return identities;
    if (kind === "card") return cards;
    return addresses;
  }

  function slotSummary(kind: SlotKind): string {
    if (!checked[kind]) return appState.lang === "zh" ? "未勾选" : "unchecked";
    if (tempMarks[kind]) {
      const draft = tempDrafts[kind];
      return `[${appState.lang === "zh" ? "临时" : "temp"}] ${masked(draft.label || draft.temp_id || "—")}`;
    }
    if (kind === "proxy") {
      const c = containerId ? labelOf(containerId) : "—";
      const p = slots.proxy ? labelOf(slots.proxy) : "—";
      return `${masked(c)} + ${masked(p)}`;
    }
    return masked(labelOf(slots[kind]));
  }

  // ---- [临时] 真实草稿 TempAsset ----
  function ensureTempDraft(kind: SlotKind): TempDraft {
    const draft = tempDrafts[kind];
    if (!draft.temp_id) {
      draft.temp_id = `tmp_${kind}_${Date.now()}_${++tempSeq}`;
      draft.created_at = Date.now();
    }
    return draft;
  }

  function toggleTemp(kind: SlotKind) {
    tempMarks[kind] = !tempMarks[kind];
    source = "manual";
    if (tempMarks[kind]) ensureTempDraft(kind);
  }

  function tempPayloadHint(kind: SlotKind): string {
    const zh = appState.lang === "zh";
    if (kind === "email") return zh ? "值（含 @，如 alias@mail.com）" : "Value (e.g. alias@mail.com)";
    if (kind === "phone") return zh ? "号码（4–20 位数字）" : "Number (4–20 digits)";
    if (kind === "proxy") return zh ? "容器标识" : "Container handle";
    if (kind === "id") return zh ? "身份名" : "Identity name";
    if (kind === "card") return zh ? "卡尾号（严格 4 位数字）" : "Card last 4 (4 digits)";
    return zh ? "地址（国家 城市 街道 邮编）" : "Address (country city street postal)";
  }

  function buildTempAssets(): { assets: TempAsset[]; error: string | null } {
    const assets: TempAsset[] = [];
    for (const kind of SLOT_KINDS) {
      if (!checked[kind] || !tempMarks[kind]) continue;
      const draft = ensureTempDraft(kind);
      const label = draft.label.trim();
      const payload = draft.payload.trim();
      if (!label || !payload) {
        const zh = appState.lang === "zh";
        return {
          assets: [],
          error: zh ? `[临时] ${kind} 需填写标签与值` : `[temp] ${kind} needs label and value`,
        };
      }
      if (kind === "card" && !/^\d{4}$/.test(payload)) {
        const zh = appState.lang === "zh";
        return {
          assets: [],
          error: zh
            ? `[临时] card 仅允许卡尾号（严格 4 位数字），已拦截完整卡号或非 4 位输入`
            : `[temp] card only allows last 4 (exactly 4 digits), full card number blocked`,
        };
      }
      assets.push({
        temp_id: draft.temp_id,
        asset_type: SLOT_ASSET_TYPE[kind],
        label,
        payload_masked: payload,
        created_at: draft.created_at || Date.now(),
      });
    }
    return { assets, error: null };
  }

  function currentSource(): "manual" | "rule" | "assistant" {
    return source === "manual" ? "manual" : source === "rule" ? "rule" : "assistant";
  }

  function buildChecklist(): Checklist {
    const slot = (kind: SlotKind): ChecklistSlot => {
      const isTemp = checked[kind] && tempMarks[kind];
      if (kind === "proxy") {
        return {
          checked: checked[kind],
          asset_id: checked[kind] && !isTemp && containerId ? containerId : undefined,
          is_temporary: isTemp,
        };
      }
      return {
        checked: checked[kind],
        asset_id: checked[kind] && !isTemp && slots[kind] ? slots[kind] : undefined,
        is_temporary: isTemp,
        source: kind === "email" ? currentSource() : undefined,
      };
    };
    return {
      email: slot("email"),
      phone: slot("phone"),
      ip_container: slot("proxy"),
      identity: slot("id"),
      card: slot("card"),
      billing_address: slot("addr"),
    };
  }

  function errorReasons(raw: unknown): string[] {
    if (raw && typeof raw === "object") {
      const err = raw as { code?: unknown; message?: unknown; detail?: unknown };
      const code = typeof err.code === "string" ? err.code : "";
      const message = typeof err.message === "string" ? err.message : "";
      const detail = typeof err.detail === "string" ? err.detail : "";
      const lines: string[] = [];
      if (message) lines.push(code ? `[${code}] ${message}` : message);
      else if (code) lines.push(`[${code}]`);
      if (detail.trim()) lines.push(detail);
      if (lines.length) return lines;
    }
    if (raw instanceof Error) return [raw.message];
    return [String(raw)];
  }

  async function sealPasswordField(): Promise<DraftField | null> {
    if (authMode !== "password") return null;
    if (collision?.collides && !collisionAcked) {
      throw new Error(
        appState.lang === "zh"
          ? "密码碰撞未处理：请重新生成或显式确认风险后再密封"
          : "Unresolved password collision: regenerate or explicitly acknowledge before sealing",
      );
    }
    const plaintext = password;
    if (!plaintext) {
      if (pwdMode === "pattern") {
        throw new Error(
          appState.lang === "zh"
            ? "习惯公式尚未生成可用口令，请修正公式或改用其他策略"
            : "Pattern has not produced a usable password; fix the pattern or switch strategy",
        );
      }
      return null;
    }
    const pwRef = await sealSecret({ kind: "password", plaintext, hint: `${platform} login` });
    return { key: "password", value_masked: "••••••", value_ref: pwRef, source: currentSource() };
  }

  async function persistDraft(): Promise<RegistrationDraft> {
    const temp = buildTempAssets();
    if (temp.error) throw new Error(temp.error);
    const fields: DraftField[] = [];
    const pwField = await sealPasswordField();
    if (pwField) fields.push(pwField);
    return saveRegistrationDraft({
      title: platform,
      target_platform_name: platform,
      checklist: buildChecklist(),
      form_mode: isFullPreset ? "full" : "basic",
      fields,
      temp_assets: temp.assets,
    });
  }

  async function saveDraft(): Promise<RegistrationDraft | null> {
    if (!hasTauriRuntime()) {
      showToast(appState.lang === "zh" ? "预览模式·草稿不持久化" : "Preview · draft not persisted");
      return null;
    }
    try {
      const draft = await persistDraft();
      showToast(appState.lang === "zh" ? "草稿已保存" : "Draft saved");
      return draft;
    } catch (raw) {
      showToast(errorReasons(raw).join(" · "));
      return null;
    }
  }

  // ---- 3 秒确认倒计时：真实每秒递减，关闭 / 完成 / 卸载必须清零，防重复开启堆叠 ----
  function clearConfirmTimer() {
    if (confirmTimer !== null) {
      clearInterval(confirmTimer);
      confirmTimer = null;
    }
  }
  function stopConfirmCountdown() {
    clearConfirmTimer();
    confirmCountdown = 0;
  }
  function openConfirm() {
    if (showConfirm || collisionBlocked || patternBlocked) return;
    clearConfirmTimer();
    showConfirm = true;
    confirmCountdown = 3;
    confirmTimer = setInterval(() => {
      if (confirmCountdown <= 1) {
        confirmCountdown = 0;
        clearConfirmTimer();
        return;
      }
      confirmCountdown -= 1;
    }, 1000);
  }
  function closeConfirm() {
    showConfirm = false;
    stopConfirmCountdown();
  }
  onDestroy(stopConfirmCountdown);

  // ---- 确认入库（密码先经 sealSecret 封入冷块，仅掩码 + SecretRef 落草稿） ----
  async function commitReg() {
    if (committing) return;
    committing = true;
    commitError = null;
    try {
      if (!hasTauriRuntime()) {
        showToast(appState.lang === "zh" ? "预览模式·不持久化" : "Preview · not persisted");
        return;
      }
      const draft = await persistDraft();
      const savedIds = new Set((draft.temp_assets ?? []).map((asset) => asset.temp_id));
      const tempIds = SLOT_KINDS
        .filter((kind) => checked[kind] && tempMarks[kind])
        .map((kind) => tempDrafts[kind].temp_id)
        .filter((id): id is string => Boolean(id));
      const missing = tempIds.filter((id) => !savedIds.has(id));
      if (missing.length > 0) {
        throw new Error(
          appState.lang === "zh"
            ? `临时资产未随草稿保存：${missing.join(", ")}`
            : `Temp assets not persisted: ${missing.join(", ")}`,
        );
      }
      const res = await commitRegistration({
        draft_id: draft.id,
        promote_temp_asset_ids: tempIds,
        archive_remaining_temp_assets: archiveTemp,
        group_id: regGroup || undefined,
        note: `${source} / ${authMode} / ${pwdMode}`,
      });
      committedEntityId = res.platform_entity?.id ?? null;
      if (committedEntityId && checked.proxy && !tempMarks.proxy && slots.proxy) {
        try {
          await upsertEdge({
            from_entity_id: committedEntityId,
            to_entity_id: slots.proxy,
            relation: "uses",
            group_id: regGroup || undefined,
          });
        } catch {
          /* 代理使用边持久化失败不阻塞入库主流程 */
        }
      }
      showToast(`${platform} → ${appState.lang === "zh" ? "已入库" : "Committed"}`);
      await listEntities({}).catch(() => {});
      await refreshOverview().catch(() => {});
      await refreshGraphProjection().catch(() => {});
    } catch (raw) {
      commitError = errorReasons(raw);
      showToast(`${appState.lang === "zh" ? "入库失败" : "Commit failed"} · ${commitError.join(" · ")}`);
    } finally {
      committing = false;
      closeConfirm();
    }
  }

  const tier = $derived(preflight?.overall_tier ?? null);
  const tierScore = $derived(preflight?.overall_score ?? null);
</script>

<div class="reg">
  <div class="sub-bar">
    <strong class="sub-title">{t("nav_re")}</strong>
    <span class="sub-hint">{appState.lang === "zh" ? "六槽位 · 真实资产" : "Six slots · live assets"}</span>
    {#if isPreview}
      <span class="sub-hint">· {appState.lang === "zh" ? "预览模式·非持久化" : "Preview · non-persistent"}</span>
    {/if}
    <span style="flex:1;"></span>
    <button class="btn btn-xs" onclick={() => { void saveDraft(); }}>{appState.lang === "zh" ? "保存草稿" : "Save draft"}</button>
    <button class="btn btn-xs" onclick={() => { void refreshPassiveOtp(); }}>{appState.lang === "zh" ? "刷新 OTP" : "Refresh OTP"}</button>
  </div>

  <div class="reg-split">
    <!-- 左翼：6 槽位 -->
    <section class="compose-pane">
      <div class="sync-bar" role="group" aria-label={`${t("reg_basic")} / ${t("reg_full")}`}>
        <button class="seg-b" class:on={isBasicPreset} onclick={() => applyPreset(false)} aria-pressed={isBasicPreset}>{t("reg_basic")}</button>
        <button class="seg-b" class:on={isFullPreset} onclick={() => applyPreset(true)} aria-pressed={isFullPreset}>{t("reg_full")}</button>
        {#if tier}
          <span class={tierTag(tier)}>{tier} · {tierScore}</span>
        {/if}
      </div>
      {#if preflight?.blocked_reasons?.length}
        <div class="cand-why err" title={preflight.blocked_reasons.join("；")}>
          {preflight.blocked_reasons.join(" · ")}
        </div>
      {/if}

      {#each SLOT_KINDS as kind}
        {@const list = slotList(kind)}
        {@const cur = slots[kind]}
        {@const info = slotRisk(kind)}
        {@const diff = pulseKeys[kind]}
        <div class="block" class:unchecked={!checked[kind]} class:diff-pulse={Boolean(diff)}>
          <div class="blk-head">
            <label class="blk-title">
              <input type="checkbox" checked={checked[kind]} onchange={() => { checked[kind] = !checked[kind]; source = "manual"; }} />
              <b>{kind}</b>
            </label>
            {#if diff}
              <span class="diff-badge f-mono" title={`${diff.old_value} -> ${diff.new_value}`}>
                {diff.old_value} -&gt; {diff.new_value}
              </span>
            {/if}
            {#if !tempMarks[kind]}
              {#if kind === "proxy"}
                {@const nodeInfo = proxyNodeRisk()}
                {#if containerId}
                  <span class={linkBadgeClass(info.linked, info.score)} title={info.reasons.join(" · ")}>联 {info.linked}</span>
                {/if}
                <span class={tierTag(info.tier)} title={`BrowserContainer · ${info.reasons.join(" · ")}`}>{info.tier} · {info.score}</span>
                {#if slots.proxy}
                  <span class={tierTag(nodeInfo.tier)} title={`proxy_node · ${nodeInfo.reasons.join(" · ")}`}>uses · {nodeInfo.tier} · {nodeInfo.score}</span>
                {/if}
                {#if info.conflict || nodeInfo.conflict}
                  <span class="tag-r" title={(info.reasons.join(" · ") + " " + nodeInfo.reasons.join(" · ")).trim()}>{appState.lang === "zh" ? "跨组冲突" : "Cross-group"}</span>
                {/if}
              {:else}
                {#if cur}
                  <span class={linkBadgeClass(info.linked, info.score)} title={info.reasons.join(" · ")}>联 {info.linked}</span>
                {/if}
                <span class={tierTag(info.tier)} title={info.reasons.join(" · ")}>{info.tier} · {info.score}</span>
                {#if info.conflict}
                  <span class="tag-r" title={info.reasons.join(" · ")}>{appState.lang === "zh" ? "跨组冲突" : "Cross-group"}</span>
                {/if}
              {/if}
            {/if}
            <span style="flex:1;"></span>
            <label class="temp-check" title="[临时]">
              <input type="checkbox" checked={tempMarks[kind]} onchange={() => toggleTemp(kind)} />
              [{appState.lang === "zh" ? "临时" : "temp"}]
            </label>
            {#if tempMarks[kind]}
              <span class="temp-id f-mono" title={tempDrafts[kind].temp_id}>{tempDrafts[kind].temp_id || "—"}</span>
            {:else if kind === "proxy"}
              <button class="lnk btn-xs" onclick={() => { expandedSlot = expandedSlot === kind ? null : kind; }} title={containerId ? `BrowserContainer: ${labelOf(containerId)}` : ""}>
                {masked(containerId ? labelOf(containerId) : "—")} + {masked(slots.proxy ? labelOf(slots.proxy) : "—")}
              </button>
            {:else}
              <button class="lnk btn-xs" onclick={() => { expandedSlot = expandedSlot === kind ? null : kind; }}>
                {masked(labelOf(cur))}
              </button>
            {/if}
          </div>
          {#if info.reasons.length > 0 && !tempMarks[kind]}
            <div class="cand-why" title={info.reasons.join("；")}>{info.reasons.join(" · ")}</div>
          {/if}
          {#if tempMarks[kind]}
            <div class="temp-editor">
              <input class="temp-input" bind:value={tempDrafts[kind].label}
                placeholder={appState.lang === "zh" ? "标签（必填）" : "Label (required)"} />
              <input class="temp-input" bind:value={tempDrafts[kind].payload}
                placeholder={tempPayloadHint(kind)} />
            </div>
            {#if !checked[kind]}
              <div class="cand-why c-warn">{appState.lang === "zh" ? "勾选左侧方块后临时资产才随草稿提交" : "Check the slot to persist this temp asset"}</div>
            {/if}
          {:else if expandedSlot === kind}
            {#if kind === "proxy"}
              {@const nodeInfo = proxyNodeRisk()}
              <div class="proxy-split" role="group" aria-label="BrowserContainer">
                <span class="proxy-lbl">BrowserContainer</span>
                <div class="blk-pills">
                  {#each containers as item (item.id)}
                    {@const cand = candidateOf(item.id)}
                    <button class="cp pill-dashed" title={cand?.reasons?.join("；") ?? ""}
                      onclick={() => { containerId = item.id; expandedSlot = null; source = "manual"; }}>
                      <span>{masked(item.display_name)}</span>
                      <span class="f-mono" style="color:var(--t-4);font-size:12px;line-height:1.45;">
                        {#if cand}
                          {cand.tier} · {cand.score} · 联 {cand.linked_count}{cand.cross_group_conflict ? (appState.lang === "zh" ? " · 跨组冲突" : " · cross-group") : ""}
                        {:else}
                          {item.entity_type} · {item.risk_weight_max}
                        {/if}
                      </span>
                    </button>
                  {/each}
                  {#if containers.length === 0}
                    <span class="c-warn">{appState.lang === "zh" ? "暂无隔离浏览器容器" : "No browser containers"}</span>
                  {/if}
                </div>
              </div>
              <div class="proxy-split" role="group" aria-label="proxy_node">
                <span class="proxy-lbl">proxy_node · {nodeInfo.tier} · {nodeInfo.score}</span>
                <div class="blk-pills">
                  {#each proxies as item (item.id)}
                    {@const cand = candidateOf(item.id)}
                    <button class="cp pill-dashed" title={cand?.reasons?.join("；") ?? ""}
                      onclick={() => { slots.proxy = item.id; expandedSlot = null; source = "manual"; }}>
                      <span>{masked(item.display_name)}</span>
                      <span class="f-mono" style="color:var(--t-4);font-size:12px;line-height:1.45;">
                        {#if cand}
                          {cand.tier} · {cand.score} · 联 {cand.linked_count}{cand.cross_group_conflict ? (appState.lang === "zh" ? " · 跨组冲突" : " · cross-group") : ""}
                        {:else}
                          {item.entity_type} · {item.risk_weight_max}
                        {/if}
                      </span>
                    </button>
                  {/each}
                  {#if proxies.length === 0}
                    <span class="c-warn">{appState.lang === "zh" ? "暂无出口代理节点" : "No proxy nodes"}</span>
                  {/if}
                </div>
              </div>
            {:else}
              <div class="blk-pills">
                {#each list as item (item.id)}
                  {@const cand = candidateOf(item.id)}
                  <button class="cp pill-dashed" title={cand?.reasons?.join("；") ?? ""}
                    onclick={() => { slots[kind] = item.id; expandedSlot = null; source = "manual"; }}>
                    <span>{masked(item.display_name)}</span>
                    <span class="f-mono" style="color:var(--t-4);font-size:12px;line-height:1.45;">
                      {#if cand}
                        {cand.tier} · {cand.score} · 联 {cand.linked_count}{cand.cross_group_conflict ? (appState.lang === "zh" ? " · 跨组冲突" : " · cross-group") : ""}
                      {:else}
                        {item.entity_type} · {item.risk_weight_max}
                      {/if}
                    </span>
                  </button>
                {/each}
                {#if list.length === 0}
                  <span class="c-warn">{appState.lang === "zh" ? "暂无该类资产" : "No assets of this kind"}</span>
                {/if}
              </div>
            {/if}
          {/if}
        </div>
      {/each}

      <!-- IP 快照体检 -->
      <div class="ip-meter" aria-label="IP 健康体检结果">
        <div class="blk-head">
          <b>{appState.lang === "zh" ? "IP 快照体检" : "IP snapshots"}</b>
          <span class="f-mono" style="font-size:12px;line-height:1.45;color:var(--t-4);">{ipSnaps.length}</span>
        </div>
        {#each ipSnaps.slice(0, 3) as snap (snap.id)}
          <div class="ip-row">
            <span class="f-mono">{snap.exact_ip}</span>
            <span class="f-mono" style="color:var(--t-4);">{snap.cidr} · {snap.country_code} · {snap.risk_score}</span>
          </div>
        {/each}
        {#if ipSnaps.length === 0}
          <span class="c-warn">{appState.lang === "zh" ? "暂无 IP 快照" : "No IP snapshots"}</span>
        {/if}
      </div>

      {#if checked.card && addrLockedToCard}
        <div class="addr-locked">{appState.lang === "zh" ? "账单地址随卡账单锁定" : "Billing locked to card"}</div>
      {/if}
      <button class="lnk btn-xs" onclick={() => { addrLockedToCard = !addrLockedToCard; source = "manual"; }}>
        {addrLockedToCard ? t("custom_addr") : t("card_bill")}
      </button>
    </section>

    <!-- 右翼：预填清单 + 确认 -->
    <section class="sheet-pane">
      {#if vaultStore.pastePrefill || handoffMeta || prefillMeta || (slots.email && passiveOtp && passiveOtp.mailbox_entity_id === slots.email && passiveOtp.expires_at > otpNow) || committedEntityId || commitError}
        {@const pre = vaultStore.pastePrefill}
        {@const ttl = pre?.cookieTtl}
        {@const expiringSoon = ttl && typeof ttl.soonest_expires_at_secs === "number" ? ttl.soonest_expires_at_secs * 1000 - Date.now() < 7 * 86400000 : false}
        {@const ttlBad = ttl ? ttl.expired_count > 0 || expiringSoon : false}
        {@const hasOtp = Boolean(slots.email && passiveOtp && passiveOtp.mailbox_entity_id === slots.email && passiveOtp.expires_at > otpNow)}
        {@const otpTtl = hasOtp && passiveOtp ? Math.max(0, Math.ceil((passiveOtp.expires_at - otpNow) / 1000)) : 0}
        <div class="status-strip" role="status">
          <button class="status-main" onclick={() => { pasteExpanded = !pasteExpanded; }} aria-expanded={pasteExpanded} title={pre?.summary ?? ""}>
            <span class="tag tag-g f-mono">{pre?.format ?? (handoffMeta ? "handoff" : "ready")}</span>
            <span class="status-summary">{pre?.summary ?? (handoffMeta ? `${handoffMeta.host ?? handoffMeta.domain ?? handoffMeta.account ?? ""}` : (appState.lang === "zh" ? "就绪·无粘贴摘要" : "Ready · no paste"))}</span>
            {#if hasOtp}
              <span class="f-mono status-otp">OTP {otpTtl}s</span>
            {/if}
            {#if committedEntityId}
              <span class="status-ok">{appState.lang === "zh" ? "已入库" : "Committed"}</span>
            {/if}
            {#if commitError}
              <span class="c-err">{appState.lang === "zh" ? "提交被拒绝" : "Rejected"}</span>
            {/if}
            <span class="fold-state">{pasteExpanded ? (appState.lang === "zh" ? "收起" : "Fold") : (appState.lang === "zh" ? "展开" : "Expand")}</span>
          </button>
          {#if pasteExpanded}
            <div class="status-detail">
              {#if pre}
                <div class="paste-strip-fields f-mono">
                  {#each pre.fields as f (f.key)}
                    <span class="paste-field">{f.key}: {f.masked_value}</span>
                  {/each}
                </div>
                {#if ttl}
                  <div class="pwd-alert" class:ttl-warn={ttlBad} role="alert">
                    <span class="f-mono">
                      {appState.lang === "zh" ? "Cookie TTL" : "Cookie TTL"} · total {ttl.total_cookies} · valid {ttl.valid_persistent_count} · session {ttl.session_only_count} · expired {ttl.expired_count} · soonest {formatTtlSecs(ttl.soonest_expires_at_secs)}
                    </span>
                    {#if ttl.domains.length > 0}
                      <span class="f-mono paste-domains">{ttl.domains.join(", ")}</span>
                    {/if}
                  </div>
                {/if}
              {/if}
              {#if prefillMeta && (prefillMeta.host || prefillMeta.port || prefillMeta.username || prefillMeta.account || prefillMeta.domain || prefillMeta.loginUrl || prefillMeta.otpHint)}
                <div class="paste-strip-fields f-mono">
                  {#if prefillMeta.host}<span class="paste-field">host: {prefillMeta.host}</span>{/if}
                  {#if prefillMeta.port}<span class="paste-field">port: {prefillMeta.port}</span>{/if}
                  {#if prefillMeta.username}<span class="paste-field">user: {prefillMeta.username}</span>{/if}
                  {#if prefillMeta.account}<span class="paste-field">account: {prefillMeta.account}</span>{/if}
                  {#if prefillMeta.domain}<span class="paste-field">domain: {prefillMeta.domain}</span>{/if}
                  {#if prefillMeta.loginUrl}<span class="paste-field">login: {prefillMeta.loginUrl}</span>{/if}
                  {#if prefillMeta.otpHint}<span class="paste-field">otp: {prefillMeta.otpHint}</span>{/if}
                </div>
              {/if}
              {#if handoffMeta && (handoffMeta.host || handoffMeta.domain || handoffMeta.loginUrl || handoffMeta.account)}
                <div class="paste-strip-fields f-mono">
                  {#if handoffMeta.host}<span class="paste-field">host: {handoffMeta.host}</span>{/if}
                  {#if handoffMeta.domain}<span class="paste-field">domain: {handoffMeta.domain}</span>{/if}
                  {#if handoffMeta.account}<span class="paste-field">account: {handoffMeta.account}</span>{/if}
                  {#if handoffMeta.loginUrl}<span class="paste-field">login: {handoffMeta.loginUrl}</span>{/if}
                </div>
              {/if}
              {#if hasOtp && passiveOtp}
                <div class="status-row">
                  <span class="f-mono" style="font-size:15px;letter-spacing:0.12em;">{passiveOtp.masked_code || "••••••"}</span>
                  <span class="status-sub">({passiveOtp.from_address}) · <span class="f-mono">{otpTtl}s</span></span>
                  <button class="cp" onclick={() => void copyPassiveOtp()}>{t("otp_copy_now")}</button>
                </div>
              {/if}
              {#if committedEntityId}
                <div class="status-row">
                  <span class="status-ok">{appState.lang === "zh" ? "已入库" : "Committed"} · {committedEntityId.slice(0, 12)}</span>
                  <button class="cp" onclick={() => openTarget({ view: "vault", entityId: committedEntityId })}>{appState.lang === "zh" ? "查看新资产" : "View asset"}</button>
                  <button class="cp" onclick={() => openTarget({ view: "graph", entityId: committedEntityId })}>{appState.lang === "zh" ? "在图谱定位" : "Locate in graph"}</button>
                </div>
              {/if}
              {#if commitError}
                <div class="status-row">
                  <span class="c-err">{commitError.join(" · ")}</span>
                </div>
              {/if}
              <div class="status-row">
                <button class="btn btn-xs" onclick={clearPasteSummary}>{appState.lang === "zh" ? "清除粘贴摘要" : "Clear paste summary"}</button>
              </div>
            </div>
          {/if}
        </div>
      {/if}
      <div class="sh-group" class:diff-pulse={Boolean(pulseKeys.platform)}>
        <span>platform</span>
        <span class="sh-acts">
          {#if pulseKeys.platform}
            <span class="diff-badge f-mono" title={`${pulseKeys.platform.old_value} -> ${pulseKeys.platform.new_value}`}>
              {pulseKeys.platform.old_value} -&gt; {pulseKeys.platform.new_value}
            </span>
          {/if}
          <input class="plat-input" bind:value={platform} />
        </span>
      </div>
      <div class="sh-group" class:diff-pulse={Boolean(pulseKeys.group)}>
        <span>group</span>
        <span class="sh-acts">
        {#if pulseKeys.group}
          <span class="diff-badge f-mono" title={`${pulseKeys.group.old_value} -> ${pulseKeys.group.new_value}`}>
            {pulseKeys.group.old_value} -&gt; {pulseKeys.group.new_value}
          </span>
        {/if}
        <select class="sh-select" bind:value={regGroup}>
          <option value="">—</option>
          {#each groups as g (g.id)}
            <option value={g.id}>{g.name}</option>
          {/each}
        </select>
        </span>
        <span>{t("reg_source")}</span>
        <span class="sh-acts">
        <div class="seg seg-sm" role="tablist" aria-label={t("reg_source")}>
          <button class="seg-b" class:on={source === "manual"} role="tab" aria-selected={source === "manual"} onclick={() => { void applySource("manual"); }}>{t("src_manual")}</button>
          <button class="seg-b" class:on={source === "rule"} role="tab" aria-selected={source === "rule"} onclick={() => { void applySource("rule"); }}>{t("src_rule")}</button>
          <button class="seg-b" class:on={source === "ai"} role="tab" aria-selected={source === "ai"} onclick={() => { void applySource("ai"); }}>{t("src_ai")}</button>
        </div>
        </span>
      </div>
      <div class="sh-group">
        <span>auth</span>
        <span class="sh-acts">
        <select class="sh-select" bind:value={authMode}>
          <option value="password">password</option>
          <option value="google">google</option>
          <option value="github">github</option>
          <option value="passkey">passkey</option>
        </select>
        {#if authMode === "password"}
          <select class="sh-select" bind:value={pwdMode}>
            <option value="pattern">{t("pwd_habit")}</option>
            <option value="phrase">{t("pwd_phrase")}</option>
            <option value="random">{t("pwd_rand")}</option>
            <option value="manual">{appState.lang === "zh" ? "手动输入" : "Manual"}</option>
          </select>
          {#if pwdMode === "pattern"}
            <select
              class="sh-select pwd-pattern-select"
              value={selectedPatternId ?? ""}
              onchange={(event) => {
                const value = (event.currentTarget as HTMLSelectElement).value;
                selectedPatternId = value || undefined;
                source = "manual";
              }}
              disabled={patternsLoading || patterns.length === 0}
              aria-label={t("pwd_habit")}
            >
              {#if patterns.length === 0}
                <option value="">
                  {patternsLoading
                    ? appState.lang === "zh" ? "加载中" : "Loading"
                    : appState.lang === "zh" ? "未配置公式" : "No pattern"}
                </option>
              {:else}
                {#each patterns as pattern (pattern.id)}
                  <option value={pattern.id}>{pattern.name}</option>
                {/each}
              {/if}
            </select>
          {/if}
        {/if}
        </span>
        {#if authMode === "password" && pwdMode !== "manual"}
          <span class="f-mono">{password ? masked(password) : "—"}</span>
          <button class="cp" onclick={regenPassword} disabled={pwdMode === "pattern" && patternLoading}>
            {patternLoading
              ? appState.lang === "zh" ? "生成中" : "Generating"
              : appState.lang === "zh" ? "重新生成" : "Regenerate"}
          </button>
        {/if}
      </div>
      {#if authMode === "password" && pwdMode === "pattern"}
        <div class="pwd-status" role="status" aria-live="polite">
          {#if patternLoading}
            <span class="f-mono">{appState.lang === "zh" ? "习惯公式生成中" : "Generating pattern"}</span>
          {:else if patternError}
            <span class="c-err pwd-status-msg" title={patternError}>{patternError}</span>
            <span class="pwd-status-fix">
              {appState.lang === "zh"
                ? "请修正公式模板或最小长度 / 字符类要求。"
                : "Fix the pattern template or its minimum length / class requirements."}
            </span>
            <button class="btn btn-xs" onclick={openPatternSettings}>
              {appState.lang === "zh" ? "打开设置配置公式" : "Open settings"}
            </button>
          {:else if !patternPassword}
            <span class="c-warn pwd-status-msg">
              {appState.lang === "zh" ? "正在等待公式口令…" : "Waiting for the pattern password…"}
            </span>
          {:else}
            <span class="pwd-badge f-mono">
              {appState.lang === "zh"
                ? `${pwdLength} 字符 · ${pwdClasses} 类`
                : `${pwdLength} chars · ${pwdClasses} classes`}
            </span>
            {#if patternRerolls > 0}
              <span class="pwd-badge f-mono" title={appState.lang === "zh" ? "生成时自动重掷次数" : "Automatic rerolls"}>
                {appState.lang === "zh" ? `重掷 ${patternRerolls}` : `Rerolls ${patternRerolls}`}
              </span>
            {/if}
            {#if patterns.length === 0}
              <span class="c-warn pwd-status-msg">
                {appState.lang === "zh" ? "尚无已存公式，后端将使用默认模板。" : "No saved pattern; the backend default will be used."}
              </span>
            {/if}
            {#if patternsError && patterns.length === 0}
              <span class="c-err pwd-status-msg" title={patternsError}>{patternsError}</span>
            {/if}
          {/if}
        </div>
      {/if}
      {#if authMode === "password" && pwdMode === "manual"}
        <div class="sh-group">
          <span>password</span>
          <span class="sh-acts">
            <input class="pwd-input" type={appState.mask ? "password" : "text"} bind:value={manualPassword}
              placeholder={appState.lang === "zh" ? "输入真实密码（不落明文）" : "Enter password (never stored plaintext)"} />
          </span>
        </div>
      {/if}

      {#if authMode === "password" && collision?.collides}
        <div class="pwd-alert" role="alert">
          <span class="c-err pwd-status-msg">
            {appState.lang === "zh"
              ? `密码碰撞：命中 ${collision.matched_entity_ids?.length ?? 0} 条既有指纹。`
              : `Password collision: ${collision.matched_entity_ids?.length ?? 0} existing fingerprint(s).`}
          </span>
          <span style="flex:1;"></span>
          {#if pwdMode !== "manual"}
            <button class="btn btn-xs" onclick={regenPassword}>
              {appState.lang === "zh" ? "重新生成" : "Regenerate"}
            </button>
          {:else}
            <span class="c-warn pwd-status-msg">{appState.lang === "zh" ? "请修改手动密码" : "Change the manual password"}</span>
          {/if}
          {#if !collisionAcked}
            <button class="btn btn-xs" onclick={() => { collisionAcked = true; }}>
              {appState.lang === "zh" ? "已知悉，仍要使用" : "Acknowledge and use"}
            </button>
          {:else}
            <span class="c-warn f-mono">{appState.lang === "zh" ? "已确认碰撞风险" : "Collision acknowledged"}</span>
          {/if}
        </div>
      {:else if authMode === "password" && collisionError}
        <div class="pwd-alert" role="alert">
          <span class="c-err pwd-status-msg">
            {appState.lang === "zh" ? "碰撞检查失败：" : "Collision check failed: "}{collisionError}
          </span>
        </div>
      {/if}

      {#if identityDetail && (identityDetail.first_name || identityDetail.last_name) && !tempMarks.id}
        <div class="micro-row" role="group" aria-label={labelOf(slots.id)}>
          <span class="micro-k f-mono">{appState.mask ? "••••••" : labelOf(slots.id)}</span>
          {#if identityDetail.first_name}
            <button class="micro-cp" onclick={() => copyMicro(identityDetail?.first_name ?? "", "first")} aria-label={`${t("atom_first")} · ${t("va_copy")}`}>
              {#if microCopied === "first"}
                <svg width="11" height="11" viewBox="0 0 24 24" fill="none" aria-hidden="true"><path d="M5 12.5 L10 17.5 L19 7" fill="none" stroke="var(--ok)" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"/></svg>
              {:else}
                <span>{t("atom_first")}</span>
              {/if}
            </button>
          {/if}
          {#if identityDetail.last_name}
            <button class="micro-cp" onclick={() => copyMicro(identityDetail?.last_name ?? "", "last")} aria-label={`${t("atom_last")} · ${t("va_copy")}`}>
              {#if microCopied === "last"}
                <svg width="11" height="11" viewBox="0 0 24 24" fill="none" aria-hidden="true"><path d="M5 12.5 L10 17.5 L19 7" fill="none" stroke="var(--ok)" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"/></svg>
              {:else}
                <span>{t("atom_last")}</span>
              {/if}
            </button>
          {/if}
        </div>
      {/if}
      {#if addressDetail && (addressDetail.line1 || addressDetail.city || addressDetail.admin_area || addressDetail.postal_code) && !tempMarks.addr}
        <div class="micro-row" role="group" aria-label={labelOf(slots.addr)}>
          <span class="micro-k f-mono">{appState.mask ? "••••••" : labelOf(slots.addr)}</span>
          {#if addressDetail.line1}
            <button class="micro-cp" onclick={() => copyMicro(addressDetail?.line1 ?? "", "street")} aria-label={`${t("atom_street")} · ${t("va_copy")}`}>
              {#if microCopied === "street"}
                <svg width="11" height="11" viewBox="0 0 24 24" fill="none" aria-hidden="true"><path d="M5 12.5 L10 17.5 L19 7" fill="none" stroke="var(--ok)" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"/></svg>
              {:else}
                <span>{t("atom_street")}</span>
              {/if}
            </button>
          {/if}
          {#if addressDetail.city}
            <button class="micro-cp" onclick={() => copyMicro(addressDetail?.city ?? "", "city")} aria-label={`${t("atom_city")} · ${t("va_copy")}`}>
              {#if microCopied === "city"}
                <svg width="11" height="11" viewBox="0 0 24 24" fill="none" aria-hidden="true"><path d="M5 12.5 L10 17.5 L19 7" fill="none" stroke="var(--ok)" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"/></svg>
              {:else}
                <span>{t("atom_city")}</span>
              {/if}
            </button>
          {/if}
          {#if addressDetail.admin_area}
            <button class="micro-cp" onclick={() => copyMicro(addressDetail?.admin_area ?? "", "state")} aria-label={`${t("atom_state")} · ${t("va_copy")}`}>
              {#if microCopied === "state"}
                <svg width="11" height="11" viewBox="0 0 24 24" fill="none" aria-hidden="true"><path d="M5 12.5 L10 17.5 L19 7" fill="none" stroke="var(--ok)" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"/></svg>
              {:else}
                <span>{t("atom_state")}</span>
              {/if}
            </button>
          {/if}
          {#if addressDetail.postal_code}
            <button class="micro-cp" onclick={() => copyMicro(addressDetail?.postal_code ?? "", "zip")} aria-label={`${t("atom_zip")} · ${t("va_copy")}`}>
              {#if microCopied === "zip"}
                <svg width="11" height="11" viewBox="0 0 24 24" fill="none" aria-hidden="true"><path d="M5 12.5 L10 17.5 L19 7" fill="none" stroke="var(--ok)" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"/></svg>
              {:else}
                <span>{t("atom_zip")}</span>
              {/if}
            </button>
          {/if}
        </div>
      {/if}

      <div class="cs-body">
        <div class="cs-head"><span>checklist</span></div>
        {#each SLOT_KINDS as kind}
          <div class="cs-row">
            <span class="cs-k">{kind}</span>
            <span class={checked[kind] ? "" : "c-warn"}>{slotSummary(kind)}</span>
          </div>
        {/each}
        <div class="cs-row"><span class="cs-k">{pwdModeLabel()}</span><span class="f-mono">{authMode === "password" ? masked(password) : "—"}</span></div>
        {#if preflight?.blocked_reasons?.length}
          <div class="cs-row"><span class="cs-k">blocked</span><span class="c-err">{preflight.blocked_reasons.join(" · ")}</span></div>
        {/if}
        <label class="cs-row" style="cursor:pointer;">
          <input type="checkbox" checked={archiveTemp} onchange={() => { archiveTemp = !archiveTemp; }} />
          <span class="cs-k">{appState.lang === "zh" ? "归档其余临时资产" : "Archive remaining temp assets"}</span>
        </label>
      </div>

      <div class="cs-actions">
        {#if collisionBlocked || patternBlocked}
          <span class="c-err pwd-status-msg" style="flex:1;">
            {collisionBlocked
              ? appState.lang === "zh" ? "密码碰撞未处理，已阻止入库" : "Resolve the password collision before commit"
              : appState.lang === "zh" ? "习惯公式口令未就绪，已阻止入库" : "Pattern password not ready; commit blocked"}
          </span>
        {/if}
        <button
          class="btn btn-xs btn-gold"
          onclick={openConfirm}
          disabled={collisionBlocked || patternBlocked}
          title={collisionBlocked
            ? appState.lang === "zh" ? "请重新生成或显式确认碰撞风险" : "Regenerate or acknowledge the collision"
            : patternBlocked
              ? appState.lang === "zh" ? "请等待公式生成或先修正公式" : "Wait for pattern generation or fix the pattern"
              : undefined}
        >{t("commit_reg")}</button>
      </div>

      {#if showConfirm}
        <div class="confirm-summary" role="dialog" aria-label={t("cf_title")}>
          <div class="cs-head">
            <span>{t("cf_title")}</span>
            <span class="cd f-mono" role="timer">{confirmCountdown > 0 ? `${confirmCountdown}s` : appState.lang === "zh" ? "就绪" : "ready"}</span>
          </div>
          <div class="cs-row"><span class="cs-k">platform</span><b>{platform}</b></div>
          <div class="cs-row"><span class="cs-k">group</span><b>{regGroup || "—"}</b></div>
          <div class="cs-row"><span class="cs-k">tier</span><b>{tier ?? "—"}{tierScore !== null && tierScore !== undefined ? ` · ${tierScore}` : ""}</b></div>
          {#each SLOT_KINDS.filter((k) => checked[k]) as kind (kind)}
            <div class="cs-row"><span class="cs-k">edge</span><span><b>{platform}</b> ↔ {slotSummary(kind)}</span></div>
          {/each}
          <div class="cs-row"><span class="cs-k">{t("cf_temp")}</span><span>{archiveTemp ? t("cf_archive") : t("cf_promote")}</span></div>
          <div class="cs-row"><span class="cs-k">{t("cf_billing")}</span><span>{checked.card && addrLockedToCard ? t("card_bill") : t("custom_addr")}</span></div>
          <div class="cs-row"><span class="cs-k">{pwdModeLabel()}</span><span class="f-mono">{authMode === "password" ? masked(password) : "—"}</span></div>
          <div class="cs-actions">
            <button
              class="btn btn-xs btn-gold"
              disabled={confirmCountdown > 0 || committing || collisionBlocked || patternBlocked}
              onclick={() => { void commitReg(); }}
            >
              {#if confirmCountdown > 0}
                {t("commit_reg")} · {confirmCountdown}s
              {:else if committing}
                {appState.lang === "zh" ? "入库中" : "Committing"}
              {:else}
                {t("commit_reg")}
              {/if}
            </button>
            <button class="btn btn-xs" onclick={closeConfirm} aria-label={appState.lang === "zh" ? "关闭" : "Close"}><svg width="11" height="11" viewBox="0 0 24 24" fill="none" aria-hidden="true"><path d="M6 6 L18 18 M18 6 L6 18" stroke="currentColor" stroke-width="1.25" stroke-linecap="round"/></svg></button>
          </div>
        </div>
      {/if}

      {#if commitError}
        <div class="confirm-summary" role="alertdialog" aria-label={appState.lang === "zh" ? "提交被拒绝原因" : "Commit rejection reasons"}>
          <div class="cs-head"><span>{appState.lang === "zh" ? "提交被拒绝" : "Commit rejected"}</span></div>
          <div class="cs-body">
            {#each commitError as reason}
              <div class="cs-row"><span class="cs-k">reason</span><span class="c-err">{reason}</span></div>
            {/each}
            {#if preflight?.blocked_reasons?.length}
              {#each preflight.blocked_reasons as reason}
                <div class="cs-row"><span class="cs-k">{appState.lang === "zh" ? "拦截" : "gate"}</span><span class="c-err">{reason}</span></div>
              {/each}
            {/if}
          </div>
          <div class="cs-actions">
            <button class="btn btn-xs" onclick={() => { commitError = null; }}>{appState.lang === "zh" ? "关闭" : "Close"}</button>
          </div>
        </div>
      {/if}
    </section>
  </div>
</div>

<style>
/* ---- 次级工具栏内元素 ---- */
.sub-title  { font-size: 12px; font-weight: 600; color: var(--t-1); }
.plat-input {
  width: 140px; height: var(--h-cell);
  padding: 0 8px; font-size: 12px; font-family: var(--font-serif);
  background: var(--bg-in); border: 1px solid var(--l-2); border-radius: 2px;
  color: var(--t-1); outline: none;
}
.plat-input:focus { border-color: var(--t-3); }
.plat-input.invalid { border-color: var(--err); }
.pwd-input {
  width: 220px; height: var(--h-cell);
  padding: 0 8px; font-size: 12px; font-family: var(--font-mono);
  background: var(--bg-in); border: 1px solid var(--l-2); border-radius: 2px;
  color: var(--t-1); outline: none;
}
.pwd-input:focus { border-color: var(--t-3); }

.field-err-pop {
  position: absolute; left: 92px; top: 37px; z-index: 8;
  padding: 3px 8px; background: var(--bg-1);
  border: 1px solid var(--err); border-left-width: 2px;
  font-size: 12px; color: var(--err); white-space: nowrap;
}

/* ---- 注册台主体布局 ---- */
.reg-split {
  display: grid; grid-template-columns: 1.04fr 1fr;
  flex: 1; min-height: 0; overflow: hidden;
}

/* ---- 左翼：常驻资产底座 ---- */
.compose-pane {
  display: flex; flex-direction: column;
  min-height: 0; overflow-y: auto;
  padding: 10px 22px 14px;
  border-right: 1px solid var(--l-1);
}

.sync-bar {
  display: flex; align-items: center; justify-content: space-between; gap: 8px;
  padding: 5px 10px; margin-bottom: 6px;
  border-bottom: 1px solid var(--l-1);
  background: transparent; font-size: 12px; color: var(--t-3);
}

/* 紧凑分段（源切换）：行高 24px，零抖动 */
.seg-sm { padding: 1px; flex-shrink: 0; }
.seg-sm .seg-b { padding: 1px 8px; font-size: 12px; line-height: 1.45; }

/* 原子分段速拷行：32px 行内 24px 按钮，1px 暗金聚焦环 */
.micro-row {
  display: flex; align-items: center; gap: 6px;
  height: var(--h-row); border-bottom: 1px solid var(--l-1);
  font-size: 12px; overflow: hidden;
}
.micro-k { font-size: 12px; line-height: 1.45; color: var(--t-4); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; max-width: 40%; flex-shrink: 0; }
.micro-cp {
  display: inline-flex; align-items: center; justify-content: center; gap: 4px;
  height: 24px; min-width: 52px; padding: 0 8px; flex-shrink: 0;
  border: 1px solid var(--l-1); border-radius: 2px; background: transparent;
  color: var(--t-3); font-size: 12px; line-height: 1.45; font-family: var(--font-mono); font-variant-numeric: tabular-nums;
  cursor: pointer; white-space: nowrap;
}
.micro-cp:hover { color: var(--t-1); border-color: var(--l-1); background: var(--hov); }
.micro-cp:focus-visible { outline: 1px solid var(--t-3); outline-offset: -1px; }

/* 资产块：永不隐藏；未勾选以实色底板 + 结构发丝线降权，绝不以透明度压低对比度 */
.block {
  position: relative; padding: 8px 0 9px 10px; margin-left: -10px;
  border-bottom: 1px solid var(--l-1);
  transition: background 0.2s, box-shadow 0.2s;
}
.block.unchecked {
  background: var(--bg-1);
  box-shadow: inset 2px 0 0 var(--l-1);
}
.block.unchecked:hover {
  background: var(--hov);
  box-shadow: inset 2px 0 0 var(--l-1);
}
.block.unchecked .blk-title { color: var(--t-4); }

.blk-head {
  display: flex; align-items: center; justify-content: space-between; gap: 8px;
  margin-bottom: 5px;
}
.blk-title {
  font-size: 12px; font-weight: 600; color: var(--t-2);
  letter-spacing: 0.03em;
  display: flex; align-items: center; gap: 7px;
  cursor: pointer; user-select: none;
}
.blk-title input[type="checkbox"] { accent-color: var(--gold); cursor: pointer; }

.blk-pills { display: flex; align-items: center; gap: 5px; flex-wrap: wrap; padding-left: 20px; }
.pill-dashed { border-style: dashed; color: var(--t-4); }

/* [临时] 真实草稿输入（行内控件 24px，行高 32px 不抖动） */
.temp-editor { display: flex; gap: 6px; padding: 4px 0 2px 20px; }
.temp-input {
  flex: 1; min-width: 0; height: var(--h-cell);
  padding: 0 8px; font-size: 12px; font-family: var(--font-mono);
  background: var(--bg-in); border: 1px solid var(--l-2); border-radius: 2px;
  color: var(--t-1); outline: none;
}
.temp-input:focus { border-color: var(--t-3); }
.temp-id { max-width: 180px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; color: var(--t-4); font-size: 12px; line-height: 1.45; font-variant-numeric: tabular-nums; }
.cand-why { padding: 3px 0 1px 20px; font-size: 12px; line-height: 1.45; font-variant-numeric: tabular-nums; color: var(--t-4); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.cand-why.err { color: var(--err); }

/* 联N徽标 */
.lin-badge {
  display: inline-flex; align-items: center; gap: 3px;
  height: 20px; padding: 0 6px; border-radius: 2px;
  border: 1px solid var(--l-1); background: transparent;
  font-family: var(--font-mono); font-size: 12px; line-height: 1.45; font-variant-numeric: tabular-nums; color: var(--t-4);
  cursor: pointer;
}
.lin-badge:hover { border-color: var(--l-1); color: var(--t-1); }
.lin-badge.warn  { border-color: rgba(221,160,59,0.45); color: var(--warn); }
.lin-badge.err   { border-color: rgba(212,91,91,0.45);  color: var(--err); }

/* IP 健康体检仪表 */
.ip-meter {
  margin-top: 6px; padding: 5px 9px; padding-left: 20px;
  background: var(--bg-1); border: 1px solid var(--l-1); border-radius: 2px;
  display: flex; gap: 14px; font-size: 12px; flex-wrap: wrap;
}
.c-ok   { color: var(--ok); }
.c-warn { color: var(--warn); }
.c-err  { color: var(--err); }

.addr-locked { font-size: 12px; color: var(--t-3); padding-left: 20px; margin-top: 4px; }

/* ---- 右翼：预填注册单 ---- */
.sheet-pane {
  display: flex; flex-direction: column; min-height: 0; overflow-y: auto;
  padding: 10px 20px; background: var(--bg-1);
}
.sheet-head {
  display: flex; align-items: center; justify-content: space-between; gap: 8px;
  padding-bottom: 8px; border-bottom: 1px solid var(--l-1); flex-shrink: 0;
}
.sheet-list { flex: 1; overflow-y: auto; }

.sh-group {
  font-size: 12px; line-height: 1.45; font-variant-numeric: tabular-nums; font-family: var(--font-mono); color: var(--t-4); letter-spacing: 0.08em;
  padding: 7px 2px 3px; border-bottom: 1px solid var(--l-1);
  display: flex; justify-content: space-between; align-items: center;
}

/* sh-row 已在 app.css 定义，此处仅补充 sh-acts */
.sh-acts { display: flex; align-items: center; gap: 3px; flex-shrink: 0; }
.sh-acts .sh-select { width: 92px; flex: 0 0 auto; font-size: 12px; }

/* OTP 被动条（已并入统一状态沿，此处保留兼容不再单独渲染） */
.otp-hint {
  margin-top: 6px; padding: 5px 10px;
  border: 1px solid var(--l-1); background: transparent;
  border-radius: 2px; display: flex; align-items: center; justify-content: space-between;
  font-size: 12px; flex-shrink: 0;
}

/* 确认入库核对摘要（内联非弹窗） */
.confirm-summary {
  margin-top: 8px; border: 1px solid var(--l-1); border-radius: 2px;
  background: var(--bg-0); flex-shrink: 0; overflow: hidden;
}
.cs-head {
  display: flex; align-items: center; justify-content: space-between; gap: 8px;
  padding: 6px 10px; font-size: 12px; font-weight: 600; color: var(--t-1);
  border-bottom: 1px solid var(--l-1); background: transparent;
  line-height: 1.45;
}
.cd { min-width: 34px; text-align: right; font-variant-numeric: tabular-nums; }
.cs-body { padding: 4px 0; }
.cs-row {
  display: grid; grid-template-columns: 60px 1fr; gap: 8px; align-items: center;
  padding: 4px 10px; border-bottom: 1px solid var(--l-1);
  font-size: 12px; color: var(--t-2);
}
.cs-k { font-size: 12px; line-height: 1.45; font-variant-numeric: tabular-nums; color: var(--t-4); }
.cs-actions {
  display: flex; justify-content: flex-end; gap: 6px;
  padding: 6px 10px; border-top: 1px solid var(--l-1);
}
/* 倒计时宽度锁定：秒数递减时按钮不抽动相邻控件（0px 抖动） */
.cs-actions .btn-gold { min-width: 108px; justify-content: center; }
/* 禁用态：实色底 + 实色文字，不用 opacity / 半透明压低对比度 */
.cs-actions .btn:disabled,
.cs-actions .btn:disabled:hover {
  background: var(--bg-2); border-color: var(--l-1); color: var(--t-3);
  filter: none; cursor: not-allowed;
}

/* ---- 习惯公式 / 碰撞 / 指令注入 diff（0px 抖动：仅 inset 阴影与背景） ---- */
.sh-acts .pwd-pattern-select { width: 118px; }
.pwd-status {
  display: flex; align-items: center; gap: 8px; flex-wrap: wrap;
  padding: 4px 2px; border-bottom: 1px solid var(--l-1);
  font-size: 12px; line-height: 1.45;
}
.pwd-status-msg { min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.pwd-status-fix { color: var(--t-4); font-size: 12px; line-height: 1.45; }
.pwd-badge {
  display: inline-flex; align-items: center; height: 20px; padding: 0 6px;
  border: 1px solid var(--l-1); border-radius: 2px;
  color: var(--t-4); font-size: 12px; line-height: 1.45;
  font-variant-numeric: tabular-nums; white-space: nowrap;
}
.pwd-alert {
  display: flex; align-items: center; gap: 6px; flex-wrap: wrap;
  padding: 4px 8px; border-left: 2px solid var(--err); background: var(--bg-1);
  font-size: 12px; line-height: 1.45;
}
.ttl-warn { border-left-color: var(--warn); }
.paste-strip {
  display: flex; flex-direction: column; gap: 6px;
  padding: 8px; border-bottom: 1px solid var(--l-1);
  background: transparent;
}
.paste-strip-head { display: flex; align-items: center; gap: 8px; }
.paste-strip-summary { flex: 1; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; font-size: 12px; color: var(--t-2); }
.paste-strip-fields { display: flex; flex-wrap: wrap; gap: 4px 10px; font-size: 12px; line-height: 1.45; color: var(--t-3); }
.paste-field { white-space: nowrap; }
.paste-domains { word-break: break-all; }
.status-strip {
  display: flex; flex-direction: column;
  border-bottom: 1px solid var(--l-1);
  background: transparent;
}
.status-main {
  display: flex; align-items: center; gap: 8px;
  width: 100%; min-height: 32px; padding: 4px 2px;
  background: transparent; border: none; cursor: pointer;
  color: var(--t-2); font-size: 12px; text-align: left;
}
.status-summary { flex: 1; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; color: var(--t-2); }
.status-otp { color: var(--t-2); }
.status-ok { color: var(--t-2); }
.status-sub { color: var(--t-3); font-size: 12px; }
.status-detail { display: flex; flex-direction: column; gap: 6px; padding: 2px 0 8px; }
.status-row { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.proxy-split { display: flex; flex-direction: column; gap: 4px; padding: 4px 0 2px 20px; }
.proxy-lbl { font-family: var(--font-mono); font-size: 12px; line-height: 1.45; color: var(--t-4); letter-spacing: 0.08em; }
.diff-pulse { box-shadow: inset 2px 0 0 var(--gold); background: var(--act); }
.block.diff-pulse, .sh-group.diff-pulse { box-shadow: inset 2px 0 0 var(--gold); background: var(--act); }
.diff-badge {
  display: inline-flex; align-items: center;
  font-family: var(--font-mono); font-variant-numeric: tabular-nums;
  font-size: 12px; line-height: 1.45; color: var(--t-2);
  border: 1px solid var(--l-1); border-radius: 2px;
  padding: 1px 5px; white-space: nowrap;
  max-width: 150px; overflow: hidden; text-overflow: ellipsis;
}
</style>
