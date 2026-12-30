/**
 * Anchor Vault P2C-FE-BASE · 右侧抽屉互斥导航与跨页交接（Svelte 5 Runes）
 *
 * 单右侧抽屉互斥槽 + 类型化跨页交接 + 返回栈 + 统一 Esc 栈与焦点归还。
 * 零密码 / 零 Secret / 零 Token 明文：MailChannelDraft 仅白名单非密字段。
 * 所有持久化走 Tauri IPC，前端 Store 绝不触碰网络与本地明文存储。
 */

import { appState } from "./appState.svelte";
import type { Page } from "./appState.svelte";
import type { EntityType, MailChannelProtocol, MailChannelTlsMode } from "../types";

export type RightDrawerKind =
  | "none"
  | "settings"
  | "ssh_workshop"
  | "mail_channel"
  | "entity_history"
  | "document_privacy"
  | "import_wizard";

export interface NavigationOrigin {
  view: Page;
  drawer?: RightDrawerKind | null;
  entityId?: string | null;
}

export interface RegisterHandoff {
  targetPlatformName?: string;
  host?: string;
  account?: string;
  email?: string;
  domain?: string;
  loginUrl?: string;
  serviceType?: string;
  source?: string;
  seq: number;
}

export interface MailChannelDraft {
  mailboxEntityId: string;
  channelId?: string;
  protocol?: MailChannelProtocol;
  host?: string;
  port?: number;
  tlsMode?: MailChannelTlsMode;
  username?: string;
  proxyNodeId?: string;
  folder?: string;
  clientId?: string;
  redirectUri?: string;
  cacheDays?: number;
  workerUrl?: string;
  dirty?: boolean;
}

export interface NavigationTarget {
  view?: Page;
  entityId?: string | null;
  registerHandoff?: RegisterHandoff | null;
  drawer?: RightDrawerKind;
  settingsFocusProxyId?: string | null;
  settingsFocusSection?: string | null;
  entityHistoryEntityId?: string | null;
  returnTo?: NavigationOrigin | null;
  triggerEl?: HTMLElement | null;
}

export interface OpenDrawerOptions {
  settingsFocusProxyId?: string | null;
  settingsFocusSection?: string | null;
  entityHistoryEntityId?: string | null;
  triggerEl?: HTMLElement | null;
}

interface EscEntry {
  id: string;
  handler: () => boolean | void;
}

/** 单右侧抽屉互斥槽 + 跨页交接上下文（Svelte 5 Runes 响应式单例）。 */
export const navigationStore = $state({
  activeDrawer: "none" as RightDrawerKind,
  /** 顶栏过境盾牌 Popover 开关（供 ⌘K 与 TopBar 协同唤起，锁屏强制清零）。 */
  travelShieldOpen: false as boolean,
  importWizardOpen: false as boolean,
  importWizardInitialTab: "classic" as "classic" | "cxf",
  importWizardCxfDirection: "import" as "import" | "export",
  ledgerSpendGuardOpenSeq: 0 as number,
  ledgerSpendGuardTarget: "limits" as "limits" | "submit" | "resolve",
  recoveryKitSovereignTarget: "shamir_split" as "shamir_split" | "shamir_recover" | "share_create" | "share_rotate",
  documentPrivacyTool: "exif" as "exif" | "watermark" | "sdjwt",
  recoveryKitSovereignOpenSeq: 0 as number,
  settingsFocusProxyId: null as string | null,
  settingsFocusSection: null as string | null,
  entityHistoryEntityId: null as string | null,
  registerHandoff: null as RegisterHandoff | null,
  returnStack: [] as NavigationOrigin[],
  mailChannelDraft: null as MailChannelDraft | null,
  escStack: [] as EscEntry[],
  lastFocusEl: null as HTMLElement | null,
  focusSyncConflictEntityId: null as string | null,
  focusSyncConflictSeq: 0 as number,
  pendingVaultCreateType: null as EntityType | null,
  pendingVaultCreateSeq: 0 as number,
});

/** 白名单拷贝：显式剥离任何高敏字段，绝不残留明文密码与令牌。 */
function sanitizeMailChannelDraft(input: Record<string, unknown>): MailChannelDraft {
  const clean: MailChannelDraft = {
    mailboxEntityId: typeof input["mailboxEntityId"] === "string" ? (input["mailboxEntityId"] as string) : "",
  };
  if (typeof input["channelId"] === "string") clean.channelId = input["channelId"] as string;
  if (typeof input["protocol"] === "string") clean.protocol = input["protocol"] as MailChannelProtocol;
  if (typeof input["host"] === "string") clean.host = input["host"] as string;
  if (typeof input["port"] === "number" && Number.isFinite(input["port"])) clean.port = input["port"] as number;
  if (typeof input["tlsMode"] === "string") clean.tlsMode = input["tlsMode"] as MailChannelTlsMode;
  if (typeof input["username"] === "string") clean.username = input["username"] as string;
  if (typeof input["proxyNodeId"] === "string") clean.proxyNodeId = input["proxyNodeId"] as string;
  if (typeof input["folder"] === "string") clean.folder = input["folder"] as string;
  if (typeof input["clientId"] === "string") clean.clientId = input["clientId"] as string;
  if (typeof input["redirectUri"] === "string") clean.redirectUri = input["redirectUri"] as string;
  if (typeof input["cacheDays"] === "number" && Number.isFinite(input["cacheDays"])) clean.cacheDays = input["cacheDays"] as number;
  if (typeof input["workerUrl"] === "string") clean.workerUrl = input["workerUrl"] as string;
  if (typeof input["dirty"] === "boolean") clean.dirty = input["dirty"] as boolean;
  return clean;
}

/** 写入非密通道草案：白名单拷贝，显式拒绝高敏字段。 */
export function setMailChannelDraft(draft: MailChannelDraft | Record<string, unknown> | null): void {
  if (!draft || typeof draft !== "object") {
    navigationStore.mailChannelDraft = null;
    return;
  }
  navigationStore.mailChannelDraft = sanitizeMailChannelDraft(draft as Record<string, unknown>);
}

/** 显式清空通道草案（关闭抽屉默认保留，锁屏与返回栈关闭除外）。 */
export function clearMailChannelDraft(): void {
  navigationStore.mailChannelDraft = null;
}

function trackTriggerEl(triggerEl?: HTMLElement | null): void {
  if (triggerEl && typeof HTMLElement !== "undefined" && triggerEl instanceof HTMLElement) {
    navigationStore.lastFocusEl = triggerEl;
  }
}

function syncDrawerFlags(): void {
  const isSettings = navigationStore.activeDrawer === "settings";
  const isImportWizard = navigationStore.activeDrawer === "import_wizard";
  appState.settingsOpen = isSettings;
  appState.importWizardOpen = isImportWizard;
  navigationStore.importWizardOpen = isImportWizard;
}

/** 类型化跨页交接：压栈返回源、切换视图与焦点、互斥开抽屉。 */
export function openTarget(target: NavigationTarget): void {
  if (target.returnTo) {
    navigationStore.returnStack.push({ ...target.returnTo });
  }
  if (target.registerHandoff) {
    navigationStore.registerHandoff = { ...target.registerHandoff };
  }
  if (target.view) {
    appState.page = target.view;
  }
  if (target.entityId !== undefined && target.entityId !== null && target.entityId !== "") {
    appState.focusVaultId = target.entityId;
  }
  if (target.settingsFocusProxyId !== undefined) {
    navigationStore.settingsFocusProxyId = target.settingsFocusProxyId;
  }
  if (target.settingsFocusSection !== undefined) {
    navigationStore.settingsFocusSection = target.settingsFocusSection;
  }
  if (target.entityHistoryEntityId !== undefined) {
    navigationStore.entityHistoryEntityId = target.entityHistoryEntityId;
  }
  if (target.drawer && target.drawer !== "none") {
    trackTriggerEl(target.triggerEl ?? null);
    navigationStore.activeDrawer = target.drawer;
    syncDrawerFlags();
  } else if (target.drawer === "none") {
    navigationStore.activeDrawer = "none";
    navigationStore.settingsFocusProxyId = null;
    navigationStore.settingsFocusSection = null;
    navigationStore.entityHistoryEntityId = null;
    syncDrawerFlags();
  }
}

/** 互斥打开右侧抽屉并记录触发元素。 */
export function openDrawer(
  drawer: Exclude<RightDrawerKind, "none">,
  opts?: OpenDrawerOptions,
): void {
  navigationStore.travelShieldOpen = false;
  navigationStore.activeDrawer = drawer;
  navigationStore.settingsFocusProxyId = opts?.settingsFocusProxyId ?? null;
  navigationStore.settingsFocusSection = opts?.settingsFocusSection ?? null;
  navigationStore.entityHistoryEntityId = opts?.entityHistoryEntityId ?? null;
  trackTriggerEl(opts?.triggerEl ?? null);
  syncDrawerFlags();
}

/** 互斥打开 5 步导入向导（支持直达常规导入或 FIDO CXF 2 步迁移轨，保证单右抽屉 <= 1）。 */
export function openImportWizard(opts?: {
  triggerEl?: HTMLElement | null;
  tab?: "classic" | "cxf";
  cxfDirection?: "import" | "export";
}): void {
  navigationStore.importWizardInitialTab = opts?.tab ?? "classic";
  navigationStore.importWizardCxfDirection = opts?.cxfDirection ?? "import";
  openDrawer("import_wizard", { triggerEl: opts?.triggerEl ?? null });
}

/** 请求展开并定位资产账本内置的 Spend Guard 限额卡（同时收起互斥抽屉与过境盾牌）。 */
export function requestLedgerSpendGuardFocus(target: "limits" | "submit" | "resolve" = "limits"): void {
  navigationStore.travelShieldOpen = false;
  if (navigationStore.activeDrawer !== "none") {
    closeDrawer(false);
  }
  navigationStore.ledgerSpendGuardTarget = target;
  navigationStore.ledgerSpendGuardOpenSeq += 1;
}

/** 请求打开资产页找回抽屉并直达主权分片与家庭共享分页（同时收起互斥抽屉与过境盾牌）。 */
export function requestRecoverySovereignFocus(
  target: "shamir_split" | "shamir_recover" | "share_create" | "share_rotate" = "shamir_split",
): void {
  navigationStore.travelShieldOpen = false;
  if (navigationStore.activeDrawer !== "none") {
    closeDrawer(false);
  }
  navigationStore.recoveryKitSovereignTarget = target;
  navigationStore.recoveryKitSovereignOpenSeq += 1;
}

/** 互斥打开离线证件隐私抽屉（EXIF 擦除 / 斜向水印 / 只读 SD-JWT），自动收起顶栏过境盾牌。 */
export function openDocumentPrivacyDrawer(opts?: {
  triggerEl?: HTMLElement | null;
  tool?: "exif" | "watermark" | "sdjwt";
}): void {
  navigationStore.documentPrivacyTool = opts?.tool ?? "exif";
  openDrawer("document_privacy", { triggerEl: opts?.triggerEl ?? null });
}

/** 唤起顶栏过境盾牌 Popover（⌘K 与 TopBar 盾牌钮共用，记录触发钮供关闭归还焦点）。 */
export function openTravelShield(opts?: { triggerEl?: HTMLElement | null }): void {
  // 无触发元素时先清零旧焦点锚点，避免收起盾牌时误聚焦到陈旧抽屉触发钮。
  const el = opts?.triggerEl ?? null;
  navigationStore.lastFocusEl =
    el && typeof HTMLElement !== "undefined" && el instanceof HTMLElement ? el : null;
  navigationStore.travelShieldOpen = true;
}

/** 收起顶栏过境盾牌 Popover 并按需归还焦点至触发钮。 */
export function closeTravelShield(restoreFocus = true): void {
  navigationStore.travelShieldOpen = false;
  if (!restoreFocus) return;
  const el = navigationStore.lastFocusEl;
  if (el && el.isConnected) {
    queueMicrotask(() => {
      if (el.isConnected) el.focus();
    });
  }
}

/** 关闭导入向导抽屉并按需归还焦点。 */
export function closeImportWizard(restoreFocus = true): void {
  if (navigationStore.activeDrawer === "import_wizard") {
    closeDrawer(restoreFocus);
  } else {
    navigationStore.importWizardOpen = false;
    appState.importWizardOpen = false;
  }
}

/** 切开底部 IDE 控制台并聚焦对应实体的同步冲突 Diff 审单卡。 */
export function focusSyncConflict(entityId: string): void {
  const clean = entityId.trim();
  if (!clean) return;
  appState.consoleTab = "mcp";
  appState.consoleOpen = true;
  navigationStore.focusSyncConflictEntityId = clean;
  navigationStore.focusSyncConflictSeq += 1;
}

/** 清除同步冲突一次性聚焦锚点。 */
export function clearFocusSyncConflict(): void {
  navigationStore.focusSyncConflictEntityId = null;
}

/** 跨视图无竞态打开资产库 420px 新建抽屉，并可选预设资产类型。 */
export function requestVaultCreate(type?: EntityType): void {
  appState.demoEmpty = false;
  navigationStore.pendingVaultCreateType = type ?? null;
  navigationStore.pendingVaultCreateSeq += 1;
  appState.page = "vault";
}

/** 消费跨视图新建抽屉一次性请求。 */
export function clearPendingVaultCreate(): void {
  navigationStore.pendingVaultCreateType = null;
}

/** 关闭抽屉：清空聚焦上下文、保留非密草案、归还焦点。 */
export function closeDrawer(restoreFocus = true): void {
  navigationStore.activeDrawer = "none";
  navigationStore.settingsFocusProxyId = null;
  navigationStore.settingsFocusSection = null;
  navigationStore.entityHistoryEntityId = null;
  syncDrawerFlags();
  if (restoreFocus) {
    const el = navigationStore.lastFocusEl;
    navigationStore.lastFocusEl = null;
    if (el && el.isConnected) {
      queueMicrotask(() => {
        if (el.isConnected) el.focus();
      });
    }
  } else {
    navigationStore.lastFocusEl = null;
  }
}

/** 弹栈返回：恢复视图，必要时重开抽屉，保留非密草案供重试。 */
export function returnToOrigin(): boolean {
  const origin = navigationStore.returnStack.pop();
  if (!origin) return false;
  appState.page = origin.view;
  if (origin.entityId !== undefined) {
    appState.focusVaultId = origin.entityId;
  }
  if (origin.drawer && origin.drawer !== "none") {
    navigationStore.activeDrawer = origin.drawer;
    syncDrawerFlags();
  } else {
    navigationStore.activeDrawer = "none";
    navigationStore.settingsFocusProxyId = null;
    navigationStore.settingsFocusSection = null;
    navigationStore.entityHistoryEntityId = null;
    syncDrawerFlags();
  }
  return true;
}

/** 注册统一 Esc 处理：按压入顺序维护 LIFO 栈，返回注销函数。 */
export function registerEscHandler(id: string, handler: () => boolean | void): () => void {
  const existing = navigationStore.escStack.findIndex((entry) => entry.id === id);
  if (existing >= 0) navigationStore.escStack.splice(existing, 1);
  navigationStore.escStack.push({ id, handler });
  return () => {
    const idx = navigationStore.escStack.findIndex((entry) => entry.id === id);
    if (idx >= 0) navigationStore.escStack.splice(idx, 1);
  };
}

/** 统一 Esc 栈顶消费：栈顶非 false 即消费，否则抽屉关闭兜底。 */
export function handleTopmostEsc(): boolean {
  const top = navigationStore.escStack[navigationStore.escStack.length - 1];
  if (top) {
    let consumed = false;
    try {
      consumed = top.handler() !== false;
    } catch {
      consumed = true;
    }
    if (consumed) return true;
  }
  if (navigationStore.activeDrawer !== "none") {
    closeDrawer(true);
    return true;
  }
  return false;
}

/** 锁屏强制清零：清空抽屉、交接、返回栈、非密草案、Esc 栈与焦点。 */
export function resetNavigationStore(): void {
  navigationStore.activeDrawer = "none";
  navigationStore.travelShieldOpen = false;
  navigationStore.importWizardOpen = false;
  navigationStore.importWizardInitialTab = "classic";
  navigationStore.importWizardCxfDirection = "import";
  navigationStore.ledgerSpendGuardOpenSeq = 0;
  navigationStore.recoveryKitSovereignOpenSeq = 0;
  navigationStore.settingsFocusProxyId = null;
  navigationStore.settingsFocusSection = null;
  navigationStore.entityHistoryEntityId = null;
  navigationStore.registerHandoff = null;
  navigationStore.returnStack = [];
  navigationStore.mailChannelDraft = null;
  navigationStore.escStack = [];
  navigationStore.lastFocusEl = null;
  navigationStore.focusSyncConflictEntityId = null;
  navigationStore.focusSyncConflictSeq = 0;
  navigationStore.pendingVaultCreateType = null;
  navigationStore.pendingVaultCreateSeq = 0;
  appState.settingsOpen = false;
  appState.importWizardOpen = false;
}
