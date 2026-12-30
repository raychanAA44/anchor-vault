<!-- Anchor Vault v4.4 · 本地秒搜 / 命令面板（S6）
     规格书 CH-09/CH-13：纯本地索引，0 网络请求；⌘K / Ctrl+K 全局呼出。
     资产行一步私拷：仅拉取 EntityDetail 元数据中的 SecretRef 指针，
     绝不解封、绝不在面板 DOM 中渲染任何密码或 TOTP 明文。
-->
<script lang="ts">
  import { tick } from "svelte";
  import { invoke } from "@tauri-apps/api/core";
  import { appState, requestVaultLock, showToast } from "../stores/appState.svelte";
  import { sharedOverlayCoordinator } from "../shared-ux/shared-ui";
  import { isImeComposing } from "../attachments/uxGuards";
  import { hasTauriRuntime, vaultStore, setVaultSubView } from "../stores/vaultStore.svelte";
  import {
    openDocumentPrivacyDrawer,
    openDrawer,
    openImportWizard,
    openTravelShield,
    requestLedgerSpendGuardFocus,
    requestRecoverySovereignFocus,
  } from "../stores/navigationStore.svelte";
  import type { EntityDetail, Page, SecretRef } from "../types";
  import type { EntitySummary } from "../generated/ipcTypes";
  import { entityStatusLabel, entityTypeLabel, normalizeEntityType, t, type CanonicalEntityType } from "../i18n";
  import { isMac, modCombo } from "../platform";

  interface AssetMeta {
    mainRef?: SecretRef;
    mainField?: string;
    cvvRef?: SecretRef;
  }

  interface Item {
    id: string;
    group: "nav" | "asset" | "r6" | "action";
    label: string;
    hint: string;
    /** 中英文与能力代号双语检索词（R6 项专用，模糊命中不依赖当前界面语言） */
    keywords?: string;
    assetId?: string;
    entityType?: CanonicalEntityType;
    /** 来自 vault_list_entities 非敏摘要，单次 IPC 直接消费。 */
    hasTotp?: boolean;
    primaryRef?: string;
    action: () => void;
  }

  let query = $state("");
  let selected = $state(0);
  let inputEl = $state<HTMLInputElement | null>(null);
  let panelEl = $state<HTMLElement | null>(null);

  // 资产组数据源：真实 SQLCipher 实体（vault_list_entities），绝不使用示例资产。
  let entityItems = $state<Item[]>([]);
  let entityTotal = $state(0);
  let searching = $state(false);
  let searchError = $state<string | null>(null);
  let searchSeq = 0;
  // 资产元数据缓存：仅存按需拉取的 SecretRef 指针，绝不存明文。
  let metaCache = $state<Record<string, AssetMeta>>({});
  // Raycast 式原位二级动作栏：Tab / Ctrl+Enter 展开，Esc 退回列表不关面板。
  let actionOpen = $state(false);
  let actionIndex = $state(0);

  const navItems = $derived<Item[]>([
    { id: "nav-ov", group: "nav", label: t("nav_ov"), hint: modCombo("1"), action: () => { appState.page = "overview"; } },
    { id: "nav-va", group: "nav", label: t("nav_va"), hint: modCombo("2"), action: () => { appState.page = "vault"; } },
    { id: "nav-re", group: "nav", label: t("nav_re"), hint: modCombo("3"), action: () => { appState.page = "register"; } },
    { id: "nav-ma", group: "nav", label: t("nav_ma"), hint: modCombo("4"), action: () => { appState.page = "mail"; } },
    { id: "nav-gr", group: "nav", label: t("nav_gr"), hint: modCombo("5"), action: () => { appState.page = "graph"; } },
  ]);

  function isPrivacyBlocked(): boolean {
    return appState.mask || appState.maskingMode === "full";
  }

  function toAssetItem(e: EntitySummary): Item {
    const normType = normalizeEntityType(e.entity_type);
    const primaryRef = e.primary_ref?.trim() || undefined;
    const meta = [
      entityTypeLabel(normType),
      isPrivacyBlocked() ? null : primaryRef,
      e.region_code ?? "—",
      entityStatusLabel(e.status),
    ]
      .filter(Boolean)
      .join(" · ");
    return {
      id: `as-${e.id}`,
      group: "asset",
      label: e.display_name,
      hint: meta,
      assetId: e.id,
      entityType: normType,
      hasTotp: Boolean(e.has_totp),
      primaryRef,
      action: () => {
        appState.focusVaultId = e.id;
        appState.page = "vault";
      },
    };
  }

  // 主密料指针优先级（兼容顶层与 attrs 嵌套、兼容 mail_channel 内嵌凭据）。
  const SECRET_PRIORITY = [
    "password_ref",
    "pan_ref",
    "full_uri_ref",
    "root_credential_ref",
    "private_key_ref",
    "credential_ref",
    "value_ref",
    "proxy_password_ref",
    "proxy_full_uri_ref",
  ] as const;

  function scopesOf(detail: EntityDetail): Array<Record<string, unknown>> {
    const scopes: Array<Record<string, unknown>> = [];
    const ent = (detail?.entity ?? {}) as unknown as Record<string, unknown>;
    const attrs = (ent["attributes"] ?? {}) as Record<string, unknown>;
    if (attrs && typeof attrs === "object") scopes.push(attrs);
    scopes.push(ent);
    const mc = attrs["mail_channel"] as Record<string, unknown> | undefined;
    if (mc && typeof mc === "object") scopes.push(mc);
    return scopes;
  }

  function pickMainRef(detail: EntityDetail): { ref?: SecretRef; field?: string } {
    for (const scope of scopesOf(detail)) {
      for (const f of SECRET_PRIORITY) {
        const v = scope[f] as { cold_blob_id?: string } | undefined;
        if (v && typeof v.cold_blob_id === "string" && v.cold_blob_id.length > 0) {
          return { ref: v as SecretRef, field: f };
        }
      }
    }
    return {};
  }

  function pickTotpRef(detail: EntityDetail): SecretRef | undefined {
    for (const scope of scopesOf(detail)) {
      const v = scope["totp_secret_ref"] as { cold_blob_id?: string } | undefined;
      if (v && typeof v.cold_blob_id === "string" && v.cold_blob_id.length > 0) {
        return v as SecretRef;
      }
    }
    return undefined;
  }

  function pickCvvRef(detail: EntityDetail): SecretRef | undefined {
    for (const scope of scopesOf(detail)) {
      const v = scope["cvv_ref"] as { cold_blob_id?: string } | undefined;
      if (v && typeof v.cold_blob_id === "string" && v.cold_blob_id.length > 0) {
        return v as SecretRef;
      }
    }
    return undefined;
  }

  /** 直查 vault_list_entities（不写入 vaultStore.entities 主列表，零副作用）。 */
  async function searchEntities(text: string) {
    const q = text.trim();
    if (!hasTauriRuntime()) {
      entityItems = [];
      entityTotal = 0;
      searching = false;
      searchError = appState.lang === "zh" ? "预览模式 · 非持久化" : "preview mode · non-persistent";
      return;
    }
    const seq = ++searchSeq;
    searching = true;
    searchError = null;
    try {
      const page = await invoke<Page<EntitySummary>>("vault_list_entities", {
        query: {
          ...(q.length > 0 ? { text: q } : {}),
          page: { limit: 20 },
        },
      });
      if (seq !== searchSeq) return;
      entityItems = (page.items ?? []).map(toAssetItem);
      entityTotal = page.total ?? entityItems.length;
      actionOpen = false;
      actionIndex = 0;
    } catch (raw) {
      if (seq !== searchSeq) return;
      entityItems = [];
      entityTotal = 0;
      const msg = raw && typeof raw === "object" && "message" in raw
        ? String((raw as { message?: unknown }).message ?? "")
        : String(raw ?? "");
      searchError = msg || (appState.lang === "zh" ? "库未解锁或不可用" : "vault locked or unavailable");
    } finally {
      if (seq === searchSeq) searching = false;
    }
  }

  const actionItems = $derived<Item[]>([
    {
      id: "ac-keymap", group: "action", label: t("settings_keymap"), hint: modCombo("/"),
      action: () => { appState.keymapOpen = true; },
    },
    {
      id: "ac-console", group: "action", label: t("k_console"), hint: modCombo("J"),
      action: () => { appState.consoleOpen = true; appState.consoleTab = "cmd"; },
    },
    {
      id: "ac-tools", group: "action", label: t("tab_tools"), hint: isMac ? "⌘⇧2" : "Ctrl+Shift+2",
      action: () => { appState.consoleOpen = true; appState.consoleTab = "tools"; },
    },
    {
      id: "ac-import", group: "action", label: t("palette_import"), hint: "CSV",
      action: () => { openImportWizard(); },
    },
    {
      id: "ac-lock", group: "action", label: t("k_lock"), hint: modCombo("L"),
      action: () => {
        // 严守唯一全局锁定总线：由 App.svelte triggerManualLock() 统一 await 后端锁并执行全链清零，杜绝假锁屏
        void requestVaultLock();
      },
    },
  ]);

  // WO-UX-D2-02 · 19 项 Wave R6 能力全量注册至 ⌘K，中英文关键词均可直达情境视图/抽屉（避免 5 步翻找设置）。
  const r6Items = $derived.by<Item[]>(() => {
    const isZh = appState.lang === "zh";
    const at = (section: string): (() => void) => () => {
      openDrawer("settings", { settingsFocusSection: section });
    };
    const r6 = (
      id: string,
      labelZh: string,
      labelEn: string,
      code: string,
      keywords: string,
      action: () => void,
    ): Item => ({
      id,
      group: "r6",
      label: isZh ? labelZh : labelEn,
      hint: `R6 · ${code}`,
      keywords: `${labelZh} ${labelEn} ${code} r6 ${keywords}`,
      action,
    });
    return [
      r6("r6-passkey-list", "原生 Passkey 列表与托管", "Native passkey list & custody", "passkey_list", "passkey webauthn 密钥", at("r6-passkey-cxf")),
      r6("r6-passkey-create", "新建 Passkey", "Create passkey", "passkey_create", "passkey webauthn 注册 新建", at("r6-passkey-cxf")),
      r6("r6-passkey-sign", "Passkey 断言签名", "Passkey assertion signing", "passkey_sign_assertion", "passkey assertion sign 断言 签名", at("r6-passkey-cxf")),
      r6("r6-passkey-delete", "删除 Passkey", "Delete passkey", "passkey_delete", "passkey delete 删除", at("r6-passkey-cxf")),
      r6("r6-cxf-export", "FIDO CXF 无损导出", "FIDO CXF lossless export", "cxf_export", "cxf fido export 导出 迁移", () => openImportWizard({ tab: "cxf", cxfDirection: "export" })),
      r6("r6-cxf-import", "FIDO CXF 无损导入", "FIDO CXF lossless import", "cxf_import", "cxf fido import 导入 迁移", () => openImportWizard({ tab: "cxf", cxfDirection: "import" })),
      r6("r6-shamir-split", "Shamir M-of-N 离线分片", "Shamir M-of-N offline split", "shamir_split", "shamir split 分片 灾备", () => { appState.page = "vault"; requestRecoverySovereignFocus("shamir_split"); }),
      r6("r6-shamir-recover", "Shamir M-of-N 分片重组", "Shamir M-of-N recover", "shamir_recover", "shamir recover 重组 恢复", () => { appState.page = "vault"; requestRecoverySovereignFocus("shamir_recover"); }),
      r6("r6-travel-safe", "Travel Mode 标记安全分组", "Travel Mode mark group safe", "travel_set_group_safe", "travel 过境 安全分组", () => openTravelShield()),
      r6("r6-travel-activate", "Travel Mode 过境物理瘦身", "Travel Mode physical slimming", "travel_activate", "travel 过境 瘦身 激活", () => openTravelShield()),
      r6("r6-share-create", "家庭共享子库建组", "Family share group create", "share_group_create", "share 家庭共享 子库 建组", () => { appState.page = "vault"; requestRecoverySovereignFocus("share_create"); }),
      r6("r6-share-rotate", "家庭共享子库密钥轮换", "Family share key rotation", "share_group_rotate_key", "share rotate 密钥轮换", () => { appState.page = "vault"; requestRecoverySovereignFocus("share_rotate"); }),
      r6("r6-spend-limits", "Spend Guard 消费限额配置", "Spend Guard limits", "spend_guard_limits", "spend guard 限额 消费护栏", () => { appState.page = "vault"; setVaultSubView("ledger"); requestLedgerSpendGuardFocus("limits"); }),
      r6("r6-spend-submit", "Spend Guard 消费申请提交", "Spend Guard request submit", "spend_guard_submit", "spend guard submit 申请提交", () => { appState.page = "vault"; setVaultSubView("ledger"); requestLedgerSpendGuardFocus("submit"); }),
      r6("r6-spend-resolve", "Spend Guard 人工审单签核", "Spend Guard human signing", "spend_guard_resolve", "spend guard resolve 审单 签核", () => { appState.page = "vault"; setVaultSubView("ledger"); requestLedgerSpendGuardFocus("resolve"); }),
      r6("r6-privacy-strip", "证件图片 EXIF 元数据擦除", "Document EXIF strip", "privacy_strip_image_metadata", "exif strip 擦除 证件隐私", () => openDocumentPrivacyDrawer({ tool: "exif" })),
      r6("r6-privacy-watermark", "证件斜向防盗水印生成", "Diagonal document watermark", "privacy_apply_watermark", "watermark 水印 斜向 防盗", () => openDocumentPrivacyDrawer({ tool: "watermark" })),
      r6("r6-privacy-sdjwt", "只读 SD-JWT 凭证本地解码", "Read-only SD-JWT local decode", "privacy_decode_sd_jwt", "sd-jwt sdjwt decode 解码 凭证", () => openDocumentPrivacyDrawer({ tool: "sdjwt" })),
      r6("r6-http-acl", "HTTP 代理白名单 / 开发护盾", "HTTP proxy allowlist / coding shield", "http_acl", "http acl coding_shield 代理白名单 开发护盾 mcp", () => {
        appState.consoleOpen = true;
        appState.consoleTab = "mcp";
      }),
    ];
  });

  const results = $derived.by<Item[]>(() => {
    const q = query.trim().toLowerCase();
    const hit = (i: Item) =>
      !q || `${i.label} ${i.hint} ${i.keywords ?? ""}`.toLowerCase().includes(q);
    // 资产组已由 SQLCipher 侧 text 检索，本地不再二次裁剪。
    return [...navItems.filter(hit), ...entityItems, ...r6Items.filter(hit), ...actionItems.filter(hit)];
  });

  const grouped = $derived.by(() => {
    const groups: Array<{ key: "nav" | "asset" | "r6" | "action"; label: string; items: Item[] }> = [
      { key: "nav", label: t("palette_nav"), items: [] },
      { key: "asset", label: t("palette_assets"), items: [] },
      { key: "r6", label: appState.lang === "zh" ? "R6 能力直达" : "R6 capabilities", items: [] },
      { key: "action", label: t("palette_actions"), items: [] },
    ];
    for (const item of results) groups.find((g) => g.key === item.group)?.items.push(item);
    return groups.filter((g) => g.items.length > 0);
  });

  function close() {
    appState.paletteOpen = false;
    query = "";
    selected = 0;
    actionOpen = false;
    actionIndex = 0;
    searchSeq += 1; // 作废在途检索响应，避免关闭后回填
    entityItems = [];
    metaCache = {};
    entityTotal = 0;
    searching = false;
  }

  function run(item: Item) {
    close();
    item.action();
  }

  function highlightedAsset(): Item | null {
    const item = results[selected];
    if (item && item.group === "asset" && item.assetId) return item;
    return null;
  }

  interface SecondaryAction {
    id: "copy_password" | "copy_totp" | "open_detail" | "open_recovery" | "copy_pointer";
    label: string;
    run: () => void | Promise<void>;
  }

  function assetActionsFor(item: Item): SecondaryAction[] {
    const zh = appState.lang === "zh";
    const actions: SecondaryAction[] = [
      {
        id: "copy_password",
        label: zh ? "隐私复制密码" : "Masked copy password",
        run: () => void copyAssetSecret(item),
      },
    ];
    if (item.hasTotp) {
      actions.push({
        id: "copy_totp",
        label: zh ? "隐私复制 2FA" : "Masked copy 2FA",
        run: () => void copyAssetTotp(item),
      });
    }
    actions.push(
      {
        id: "open_detail",
        label: zh ? "跳转到资产库详情" : "Open asset detail",
        run: () => {
          if (!item.assetId) return;
          appState.focusVaultId = item.assetId;
          appState.page = "vault";
          close();
        },
      },
      {
        id: "open_recovery",
        label: zh ? "打开找回指南" : "Open recovery guide",
        run: () => {
          if (!item.assetId) return;
          appState.focusVaultId = item.assetId;
          appState.page = "vault";
          requestRecoverySovereignFocus();
          close();
        },
      },
      {
        id: "copy_pointer",
        label: zh ? "复制 av:// 安全引用指针" : "Copy av:// safe pointer",
        run: () => void copyAvPointer(item),
      },
    );
    return actions;
  }

  const activeAssetItem = $derived(highlightedAsset());
  const secondaryActions = $derived(activeAssetItem ? assetActionsFor(activeAssetItem) : []);

  async function copyAssetSecret(item: Item): Promise<void> {
    if (isPrivacyBlocked()) {
      showToast(t("mask_blocked"));
      return;
    }
    if (!item.assetId) return;
    let meta: AssetMeta | undefined = metaCache[item.assetId];
    if (!meta && hasTauriRuntime()) {
      try {
        const detail = await invoke<EntityDetail>("vault_get_entity", { entity_id: item.assetId });
        if (appState.locked) return;
        const { ref, field } = pickMainRef(detail);
        meta = { mainRef: ref, mainField: field };
        metaCache[item.assetId] = meta;
      } catch {
        meta = undefined;
      }
    }
    const ref = meta?.mainRef;
    if (!ref?.cold_blob_id) {
      showToast(t("palette_no_secret"));
      return;
    }
    try {
      const res = await vaultStore.privateCopy(
        {
          cold_blob_id: ref.cold_blob_id,
          target_entity_id: item.assetId,
          target_field: meta?.mainField ?? "password",
          action: "private_copy",
          kind: "private_copy",
          context: "vault",
        },
        t("copied"),
        { id: `palette:secret:${item.assetId}:${meta?.mainField ?? "password"}`, durationMs: 30_000, label: "secret" },
      );
      if (res) close();
    } catch (raw) {
      const err = raw as { message?: string };
      showToast(err.message ?? (appState.lang === "zh" ? "复制失败" : "Copy failed"));
    }
  }

  async function copyAssetTotp(item: Item): Promise<void> {
    if (isPrivacyBlocked()) {
      showToast(t("mask_blocked"));
      return;
    }
    if (!item.assetId) return;
    try {
      const detail = await invoke<EntityDetail>("vault_get_entity", { entity_id: item.assetId });
      if (appState.locked) return;
      const totpRef = pickTotpRef(detail);
      if (!totpRef?.cold_blob_id) {
        showToast(t("palette_no_totp"));
        return;
      }
      const res = await vaultStore.privateCopy(
        {
          cold_blob_id: totpRef.cold_blob_id,
          target_entity_id: item.assetId,
          target_field: "attributes.totp_secret_ref",
          action: "totp_copy",
          kind: "totp_copy",
          context: "vault",
        },
        t("copied"),
        { id: `palette:totp:${item.assetId}`, durationMs: 30_000, label: "totp" },
      );
      if (res) close();
    } catch (raw) {
      const err = raw as { message?: string };
      showToast(err.message ?? (appState.lang === "zh" ? "复制失败" : "Copy failed"));
    }
  }

  async function copyCardCvv(item: Item): Promise<void> {
    if (isPrivacyBlocked()) {
      showToast(t("mask_blocked"));
      return;
    }
    if (!item.assetId) return;
    let cvvRef = metaCache[item.assetId]?.cvvRef;
    if (!cvvRef && hasTauriRuntime()) {
      try {
        const detail = await invoke<EntityDetail>("vault_get_entity", { entity_id: item.assetId });
        cvvRef = pickCvvRef(detail);
      } catch {
        cvvRef = undefined;
      }
    }
    if (!cvvRef?.cold_blob_id) {
      appState.focusVaultId = item.assetId;
      appState.page = "vault";
      close();
      return;
    }
    try {
      const res = await vaultStore.privateCopy(
        {
          cold_blob_id: cvvRef.cold_blob_id,
          target_entity_id: item.assetId,
          target_field: "cvv_ref",
          action: "private_copy",
          kind: "private_copy",
          context: "vault",
        },
        appState.lang === "zh" ? "已隐私复制 CVV" : "CVV copied",
        { id: `palette:cvv:${item.assetId}`, durationMs: 30_000, label: "cvv" },
      );
      if (res) close();
    } catch (raw) {
      const err = raw as { message?: string };
      showToast(err?.message ?? (appState.lang === "zh" ? "复制失败" : "Copy failed"));
    }
  }

  async function copyPlainField(item: Item, label: string): Promise<void> {
    if (isPrivacyBlocked()) {
      showToast(t("mask_blocked"));
      return;
    }
    if (!item.assetId) return;
    const text = item.primaryRef || item.label;
    try {
      const res = await vaultStore.privateCopy(
        { text, target_entity_id: item.assetId, target_field: "display_name", action: "private_copy", context: "vault" },
        label,
        { id: `palette:field:${item.assetId}:${label}`, durationMs: 30_000, label },
      );
      if (res) close();
    } catch (raw) {
      const err = raw as { message?: string };
      showToast(err?.message ?? (appState.lang === "zh" ? "复制失败" : "Copy failed"));
    }
  }

  async function copyAvPointer(item: Item): Promise<void> {
    if (isPrivacyBlocked()) {
      showToast(t("mask_blocked"));
      return;
    }
    if (!item.assetId) return;
    const field = item.entityType === "card" ? "secret" : "password";
    const pointer = `av://entity/${item.assetId}/${field}`;
    try {
      const res = await vaultStore.privateCopy(
        {
          text: pointer,
          target_entity_id: item.assetId,
          target_field: "av_pointer",
          action: "private_copy",
          context: "vault",
        },
        appState.lang === "zh" ? "已复制安全引用指针" : "Safe pointer copied",
        { id: `palette:pointer:${item.assetId}`, durationMs: 30_000, label: "av_pointer" },
      );
      if (res) close();
    } catch (raw) {
      const err = raw as { message?: string };
      showToast(err.message ?? (appState.lang === "zh" ? "复制失败" : "Copy failed"));
    }
  }

  function inspectProxyHealth(item: Item): void {
    close();
    appState.consoleTab = "tools";
    appState.consoleOpen = true;
    appState.consoleDraft = `/ip ${item.label}`;
    appState.consoleDraftSeq += 1;
  }

  function openMailForItem(): void {
    close();
    appState.page = "mail";
  }

  function onInputKey(e: KeyboardEvent) {
    if (isImeComposing(e)) return;
    if (actionOpen) {
      if (e.key === "ArrowDown") {
        e.preventDefault();
        actionIndex = secondaryActions.length ? (actionIndex + 1) % secondaryActions.length : 0;
      } else if (e.key === "ArrowUp") {
        e.preventDefault();
        actionIndex = secondaryActions.length
          ? (actionIndex - 1 + secondaryActions.length) % secondaryActions.length
          : 0;
      } else if (e.key === "Enter") {
        e.preventDefault();
        const action = secondaryActions[actionIndex];
        if (action) void action.run();
      } else if (e.key === "Escape") {
        e.preventDefault();
        actionOpen = false;
        actionIndex = 0;
      } else if (e.key === "Tab" || ((e.ctrlKey || e.metaKey) && e.key === "Enter")) {
        e.preventDefault();
        actionOpen = false;
        actionIndex = 0;
      }
      return;
    }
    if (e.key === "Tab") {
      const item = highlightedAsset();
      if (item) {
        e.preventDefault();
        actionOpen = true;
        actionIndex = 0;
      }
      return;
    }
    if ((e.ctrlKey || e.metaKey) && e.key === "Enter") {
      const item = highlightedAsset();
      if (item) {
        e.preventDefault();
        actionOpen = true;
        actionIndex = 0;
      }
      return;
    }
    if (e.key === "ArrowDown") {
      e.preventDefault();
      selected = results.length ? (selected + 1) % results.length : 0;
    } else if (e.key === "ArrowUp") {
      e.preventDefault();
      selected = results.length ? (selected - 1 + results.length) % results.length : 0;
    } else if (e.key === "Enter") {
      e.preventDefault();
      const item = results[selected];
      if (item) run(item);
    } else if (e.key === "Escape") {
      e.preventDefault();
      close();
    } else if ((e.ctrlKey || e.metaKey) && (e.key === "c" || e.key === "C")) {
      // 高亮资产行一步私拷：输入框有选中文本时让位给文本复制。
      const selStart = inputEl?.selectionStart ?? 0;
      const selEnd = inputEl?.selectionEnd ?? 0;
      if (selStart !== selEnd) return;
      const item = highlightedAsset();
      if (!item) return;
      e.preventDefault();
      if (e.shiftKey) void copyAssetTotp(item);
      else void copyAssetSecret(item);
    }
  }

  $effect(() => {
    if (appState.paletteOpen && !appState.locked && !appState.privacyCurtainActive) {
      const tok = sharedOverlayCoordinator.pushOverlay({
        id: "command-palette",
        containerEl: panelEl,
        triggersStageRetreat: false,
        onRequestClose: close,
      });
      tick().then(() => inputEl?.focus());
      return () => {
        sharedOverlayCoordinator.popOverlay("command-palette", tok);
      };
    }
  });

  // 锁屏即擦除面板暂存并关闭面板，阻断资产明文残留。
  $effect(() => {
    if (appState.locked) {
      query = "";
      entityItems = [];
      metaCache = {};
      entityTotal = 0;
      searchError = null;
      searching = false;
      selected = 0;
      actionOpen = false;
      actionIndex = 0;
      searchSeq += 1;
      appState.paletteOpen = false;
    }
  });

  // 打开面板与每次输入都向真实库检索（120ms 去抖）。
  $effect(() => {
    if (!appState.paletteOpen) return;
    const q = query;
    const timer = setTimeout(() => { void searchEntities(q); }, 120);
    return () => clearTimeout(timer);
  });

  function onQuery() {
    selected = 0;
    actionOpen = false;
    actionIndex = 0;
  }

  function indexOfItem(id: string): number {
    return results.findIndex((i) => i.id === id);
  }
</script>

{#if appState.paletteOpen && !appState.locked && !appState.privacyCurtainActive}
  <button class="cp-backdrop" aria-label={t("palette_hint")} onclick={close}></button>
  <div bind:this={panelEl} class="cp-panel" role="dialog" aria-modal="true" aria-label={t("palette_title")} tabindex="-1">
    <div class="cp-search">
      <span class="cp-mark f-mono">/</span>
      <input
        bind:this={inputEl}
        class="cp-input f-mono"
        type="text"
        bind:value={query}
        oninput={onQuery}
        onkeydown={onInputKey}
        placeholder={t("palette_placeholder")}
        aria-label={t("palette_title")}
      />
      <span class="cp-kbd f-mono">ESC</span>
    </div>

    <div class="cp-results" role="listbox" aria-label={t("palette_title")}>
      {#if results.length === 0}
        <div class="cp-empty">
          {#if searching}
            {appState.lang === "zh" ? "检索中…" : "Searching…"}
          {:else if searchError}
            {appState.lang === "zh" ? "资产检索不可用" : "Asset search unavailable"}
            <span class="cp-empty-meta f-mono">{searchError}</span>
          {:else}
            {t("palette_empty")}
            <span class="cp-empty-meta f-mono">{appState.lang === "zh" ? `本地索引 · ${entityTotal} 项` : `Local index · ${entityTotal}`}</span>
          {/if}
        </div>
      {:else}
        {#each grouped as group (group.key)}
          <div class="cp-group-title">{group.label}</div>
          {#each group.items as item (item.id)}
            {@const idx = indexOfItem(item.id)}
            {#if item.group === "asset" && item.assetId}
              {@const et = item.entityType ?? "platform_account"}
              <div
                class="cp-item-row"
                class:on={idx === selected}
                class:actions-open={actionOpen && activeAssetItem?.id === item.id}
                role="option"
                tabindex="-1"
                aria-selected={idx === selected}
                onpointerenter={() => { selected = idx; if (actionOpen) { actionOpen = false; actionIndex = 0; } }}
              >
                <button
                  class="cp-item cp-main"
                  onclick={() => run(item)}
                  aria-label={item.label}
                >
                  <span class="cp-label">{item.label}</span>
                  <span class="cp-hint">{item.hint}</span>
                </button>
                <span class="cp-side">
                  {#if et === "card"}
                    <button
                      class="cp-side-btn"
                      onclick={(e) => { e.stopPropagation(); void copyAssetSecret(item); }}
                    >{appState.lang === "zh" ? "复制卡号" : "Copy card"}</button>
                    <button
                      class="cp-side-btn"
                      onclick={(e) => { e.stopPropagation(); void copyCardCvv(item); }}
                    >{appState.lang === "zh" ? "显露 CVV" : "CVV"}</button>
                  {:else if et === "email"}
                    <button
                      class="cp-side-btn"
                      onclick={(e) => { e.stopPropagation(); void copyPlainField(item, appState.lang === "zh" ? "已复制邮箱" : "Email copied"); }}
                    >{appState.lang === "zh" ? "复制地址" : "Copy email"}</button>
                    <button
                      class="cp-side-btn"
                      onclick={(e) => { e.stopPropagation(); openMailForItem(); }}
                    >{appState.lang === "zh" ? "查看收件" : "Inbox"}</button>
                  {:else if et === "proxy_node"}
                    <button
                      class="cp-side-btn"
                      onclick={(e) => { e.stopPropagation(); void copyPlainField(item, appState.lang === "zh" ? "已复制注册 IP" : "Registration IP copied"); }}
                    >{appState.lang === "zh" ? "复制注册 IP" : "Copy IP"}</button>
                    <button
                      class="cp-side-btn"
                      onclick={(e) => { e.stopPropagation(); inspectProxyHealth(item); }}
                    >{appState.lang === "zh" ? "检测健康度" : "Health"}</button>
                  {:else}
                    <button
                      class="cp-side-btn"
                      title={t("palette_copy_pwd")}
                      aria-label={t("palette_copy_pwd")}
                      onclick={(e) => { e.stopPropagation(); void copyAssetSecret(item); }}
                    >{t("palette_copy_pwd")}</button>
                    {#if item.hasTotp}
                      <button
                        class="cp-side-btn"
                        title="TOTP"
                        aria-label="TOTP"
                        onclick={(e) => { e.stopPropagation(); void copyAssetTotp(item); }}
                      >TOTP</button>
                    {/if}
                  {/if}
                </span>
              </div>
            {:else}
              <button
                class="cp-item"
                class:on={idx === selected}
                role="option"
                aria-selected={idx === selected}
                onclick={() => run(item)}
                onpointerenter={() => { selected = idx; if (actionOpen) { actionOpen = false; actionIndex = 0; } }}
              >
                <span class="cp-label">{item.label}</span>
                <span class="cp-hint f-mono">{item.hint}</span>
              </button>
            {/if}
          {/each}
        {/each}
      {/if}
    </div>

    {#if actionOpen && activeAssetItem && secondaryActions.length > 0}
      <div
        class="cp-actions"
        role="menu"
        aria-label={appState.lang === "zh" ? "资产快捷动作" : "Asset actions"}
      >
        <div class="cp-actions-title f-mono">
          {activeAssetItem.label} · {appState.lang === "zh" ? "快捷动作" : "Actions"}
        </div>
        {#each secondaryActions as action, idx (action.id)}
          <button
            type="button"
            class="cp-action"
            class:on={idx === actionIndex}
            role="menuitem"
            onpointerenter={() => { actionIndex = idx; }}
            onclick={(e) => { e.stopPropagation(); void action.run(); }}
          >
            <span class="cp-action-label">{action.label}</span>
            {#if idx === actionIndex}
              <span class="cp-action-key f-mono">ENTER</span>
            {/if}
          </button>
        {/each}
      </div>
    {/if}

    <footer class="cp-foot f-mono">
      {#if actionOpen}
        {appState.lang === "zh"
          ? "↑↓ 选择动作 · Enter 执行 · Esc 返回列表"
          : "↑↓ select action · Enter run · Esc back"}
      {:else}
        {t("palette_hint")}
      {/if}
    </footer>
  </div>
{/if}

<style>
  .cp-backdrop {
    position: fixed; inset: 0; z-index: 190;
    border: none; background: var(--drawer-scrim); cursor: default;
  }
  .cp-panel {
    position: fixed; z-index: 191; left: 50%; top: 12vh; transform: translateX(-50%);
    width: min(620px, calc(100vw - 80px)); max-height: 66vh;
    display: flex; flex-direction: column;
    background: var(--bg-1); border: 1px solid var(--l-g);
    border-radius: var(--r-surface, 10px);
    box-shadow: 0 24px 80px rgba(0,0,0,0.5);
  }

  .cp-search {
    display: flex; align-items: center; gap: 9px; height: 42px;
    padding: 0 14px; border-bottom: 1px solid var(--l-1); background: var(--bg-0);
  }
  .cp-mark { color: var(--gold); font-size: 14px; }
  .cp-input {
    flex: 1; border: none; background: transparent; color: var(--t-1);
    font-family: var(--font-sans); font-size: 0.95rem; outline: none;
  }
  .cp-input::placeholder { color: var(--t-4); }
  .cp-kbd {
    font-size: 11.5px; color: var(--t-4); border: 1px solid var(--l-1);
    padding: 1px 4px; border-radius: 5px; line-height: 1.45;
  }

  .cp-results { overflow-y: auto; padding: 5px 0 8px; }
  .cp-group-title {
    font-size: 11.5px; letter-spacing: 0.14em; color: var(--gold);
    padding: 7px 14px 3px; line-height: 1.45;
  }
  .cp-item {
    width: 100%; display: flex; align-items: center; gap: 9px;
    border: none; border-left: 2px solid transparent; background: transparent;
    padding: 5px 14px; cursor: pointer; text-align: left; min-height: 32px;
  }
  .cp-item.on { background: var(--act); border-left-color: var(--gold); }
  .cp-item-row {
    display: flex; align-items: center; gap: 6px;
    border-left: 2px solid transparent; padding-right: 8px; min-height: 32px;
  }
  .cp-item-row.on { background: var(--act); border-left-color: var(--gold); }
  .cp-main { flex: 1; min-width: 0; padding-right: 6px; }
  .cp-side { display: flex; align-items: center; gap: 4px; flex-shrink: 0; }
  .cp-side-btn {
    border: 1px solid var(--l-1); background: var(--bg-0); color: var(--t-2);
    font-family: var(--font-mono); font-size: 11.5px; line-height: 1.45;
    padding: 2px 6px; min-height: 24px; cursor: pointer; white-space: nowrap;
  }
  .cp-side-btn:hover { border-color: var(--gold); color: var(--gold); background: var(--act); }
  .cp-label { font-size: 12.5px; color: var(--t-2); flex: 1; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .cp-item.on .cp-label, .cp-item-row.on .cp-label { color: var(--t-1); }
  .cp-hint { font-size: 11.5px; color: var(--t-3); flex-shrink: 0; line-height: 1.45; }
  .cp-empty { padding: 22px 14px; font-size: 11.5px; color: var(--t-3); }
  .cp-empty-meta { margin-left: 8px; font-size: 11.5px; color: var(--t-3); letter-spacing: 0.04em; line-height: 1.45; }
  .cp-item-row.actions-open { border-left-color: var(--gold); background: var(--act); }
  .cp-actions {
    border-top: 1px solid var(--l-1);
    background: var(--bg-0);
    padding: 6px 8px 8px;
    display: flex;
    flex-direction: column;
    gap: 2px;
    flex-shrink: 0;
  }
  .cp-actions-title {
    padding: 2px 6px 4px;
    font-size: 11px;
    color: var(--t-3);
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .cp-action {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    width: 100%;
    min-height: 30px;
    padding: 4px 8px;
    border: 1px solid transparent;
    border-left: 2px solid transparent;
    background: transparent;
    color: var(--t-2);
    font-family: var(--font-sans);
    font-size: 12.5px;
    text-align: left;
    cursor: pointer;
  }
  .cp-action:hover, .cp-action.on {
    background: var(--act);
    border-left-color: var(--gold);
    color: var(--t-1);
  }
  .cp-action-label { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .cp-action-key { font-size: 11px; color: var(--gold); flex-shrink: 0; }
  .cp-foot {
    padding: 6px 14px; border-top: 1px solid var(--l-1); background: var(--bg-0);
    font-size: 11.5px; color: var(--t-3); line-height: 1.45;
  }
</style>
