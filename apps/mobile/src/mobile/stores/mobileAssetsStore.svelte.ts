/**
 * Anchor Vault Mobile v4.0 · 移动端响应式支付卡、通讯方式与待审变更真源
 * 严格与桌面端 vaultStore CARD_PROFILE_MAP（card_1: prof_main, card_2: prof_main, card_3: prof_biz）
 * 100% 同源，并在锁屏时由 requestMobileLock() 彻底擦除清零，解锁后恢复预览种子。
 */
import type { MaskingMode, ServiceDomain, ServiceSubcategory } from "@shared/types";
import { formatMaskedValue } from "@shared/vault/masking";
import { vaultStore, updateEntityField, rebindQuickAccount } from "@shared/stores/vaultStore.svelte";

export interface MobilePaymentCard {
  id: string;
  profileId: string;
  bankName: string;
  network: "VISA" | "MC";
  tail4: string;
  fullNumber: string;
  exp: string;
  cvv: string;
  holder: string;
  status: "active" | "expired";
  accentHex: string;
  tintGradientDark: string;
  tintGradientLight: string;
}

export interface MobileContactMethod {
  id: string;
  profileId: string;
  label: string;
  kind: "email" | "phone";
  value: string;
  lineType?: "physical_sim" | "voip";
}

export interface StagingDiffField {
  key: string;
  label: string;
  oldValue: string;
  newValue: string;
}

export interface MobileStagingItem {
  id: string;
  kind: "field_update" | "new_account";
  sourceLabel: string;
  platformId: string;
  platformName: string;
  targetAccountId?: string;
  domain: string;
  serviceDomain?: ServiceDomain;
  serviceSubcategory?: ServiceSubcategory;
  loginIdentifier?: string;
  newCardId?: string;
  newNote?: string;
  summary: string;
  fields: StagingDiffField[];
}

function buildSeedCards(): MobilePaymentCard[] {
  return [
    {
      id: "card_1",
      profileId: "prof_main",
      bankName: "Mercury Visa",
      network: "VISA",
      tail4: "4821",
      fullNumber: "4242424242424821",
      exp: "08/28",
      cvv: "842",
      holder: "ANCHOR STUDIO",
      status: "active",
      accentHex: "#CAA862",
      tintGradientDark: "linear-gradient(145deg, #1E1B15 0%, #12110F 100%)",
      tintGradientLight: "linear-gradient(145deg, #FAF6EE 0%, #EFE8D8 100%)",
    },
    {
      id: "card_2",
      profileId: "prof_main",
      bankName: "Brex Corporate MC",
      network: "MC",
      tail4: "9104",
      fullNumber: "5411222233339104",
      exp: "08/25",
      cvv: "319",
      holder: "ALEX CHEN",
      status: "expired",
      accentHex: "#E05A47",
      tintGradientDark: "linear-gradient(145deg, #241615 0%, #131010 100%)",
      tintGradientLight: "linear-gradient(145deg, #FCF2F0 0%, #F4E2DF 100%)",
    },
    {
      id: "card_3",
      profileId: "prof_biz",
      bankName: "Wise Business",
      network: "VISA",
      tail4: "3309",
      fullNumber: "4522888877773309",
      exp: "06/29",
      cvv: "605",
      holder: "ANCHOR OPS LLC",
      status: "active",
      accentHex: "#6EA8D8",
      tintGradientDark: "linear-gradient(145deg, #141B24 0%, #101216 100%)",
      tintGradientLight: "linear-gradient(145deg, #F2F6FA 0%, #E4ECF4 100%)",
    },
  ];
}

function buildSeedContacts(): MobileContactMethod[] {
  return [
    {
      id: "ct_ops_mail",
      profileId: "prof_biz",
      label: "工作主邮箱",
      kind: "email",
      value: "ops@us-core.io",
    },
    {
      id: "ct_personal_mail",
      profileId: "prof_main",
      label: "个人备用邮箱",
      kind: "email",
      value: "alex@personal.dev",
    },
    {
      id: "ct_cn_sim",
      profileId: "prof_main",
      label: "实体 SIM 主号",
      kind: "phone",
      value: "+86 13800138000",
      lineType: "physical_sim",
    },
    {
      id: "ct_voip_us",
      profileId: "prof_biz",
      label: "美国虚拟号 (VoIP)",
      kind: "phone",
      value: "+1 4155556021",
      lineType: "voip",
    },
  ];
}

function buildSeedStagingItems(): MobileStagingItem[] {
  return [
    {
      id: "stg_lan_openai",
      kind: "field_update",
      sourceLabel: "桌面局域网加密同步",
      platformId: "openai",
      platformName: "OpenAI Plus",
      targetAccountId: "acc_openai",
      domain: "openai.com",
      newCardId: "card_3",
      newNote: "已切至 Wise Business 扣款，保留 Plus 团队月付",
      summary: "扣款卡与备注变更（2 项字段差异）",
      fields: [
        {
          key: "payment_method_id",
          label: "扣款卡",
          oldValue: "Mercury Visa •••• 4821",
          newValue: "Wise Business •••• 3309",
        },
        {
          key: "note",
          label: "备注",
          oldValue: "个人主力大模型订阅",
          newValue: "已切至 Wise Business 扣款，保留 Plus 团队月付",
        },
      ],
    },
    {
      id: "stg_csv_linear",
      kind: "new_account",
      sourceLabel: "批量 CSV 导入提案",
      platformId: "linear",
      platformName: "Linear Workspace",
      domain: "linear.app",
      serviceDomain: "workspace",
      serviceSubcategory: "productivity",
      loginIdentifier: "ops@us-core.io",
      summary: "新增独立业务档案协作账号（免密/SSO）",
      fields: [
        {
          key: "login_identifier",
          label: "登录邮箱",
          oldValue: "未纳管",
          newValue: "ops@us-core.io",
        },
        {
          key: "profile_id",
          label: "归属档案",
          oldValue: "—",
          newValue: "独立业务档案",
        },
      ],
    },
  ];
}

export const mobileAssetsStore = $state({
  cards: buildSeedCards() as MobilePaymentCard[],
  contacts: buildSeedContacts() as MobileContactMethod[],
  stagingItems: buildSeedStagingItems() as MobileStagingItem[],
});

export function wipeMobileAssets(): void {
  mobileAssetsStore.cards = [];
  mobileAssetsStore.contacts = [];
  mobileAssetsStore.stagingItems = [];
}

export function restoreMobileAssetsIfNeeded(): void {
  if (mobileAssetsStore.cards.length === 0) {
    mobileAssetsStore.cards = buildSeedCards();
  }
  if (mobileAssetsStore.contacts.length === 0) {
    mobileAssetsStore.contacts = buildSeedContacts();
  }
  if (mobileAssetsStore.stagingItems.length === 0) {
    mobileAssetsStore.stagingItems = buildSeedStagingItems();
  }
}

export function applyStagingDecision(
  itemId: string,
  decision: "keep_local" | "accept_remote",
): MobileStagingItem | null {
  const item = mobileAssetsStore.stagingItems.find((x) => x.id === itemId);
  if (!item) return null;

  if (decision === "accept_remote") {
    if (item.kind === "field_update" && item.targetAccountId) {
      if (item.newCardId) {
        rebindQuickAccount(item.targetAccountId, { paymentMethodId: item.newCardId });
      }
      if (item.newNote) {
        updateEntityField(item.targetAccountId, "note", item.newNote);
      }
    } else if (item.kind === "new_account") {
      const nowIso = new Date().toISOString();
      const exists = vaultStore.quickAccounts.some(
        (a) => a.platform_id === item.platformId && a.login_identifier === item.loginIdentifier,
      );
      if (!exists) {
        vaultStore.quickAccounts = [
          {
            id: `acc_stg_${item.platformId}_${Date.now().toString(36)}`,
            profile_id: "prof_biz",
            platform_id: item.platformId,
            display_name: item.platformName,
            domain: item.domain,
            service_domain: item.serviceDomain ?? "workspace",
            service_subcategory: item.serviceSubcategory ?? "productivity",
            auth_method: "email_otp",
            login_identifier: item.loginIdentifier ?? "ops@us-core.io",
            lifecycle_status: "active",
            last_used_at: nowIso,
            use_count: 1,
            created_at: nowIso,
          },
          ...vaultStore.quickAccounts,
        ];
      }
    }
  }

  mobileAssetsStore.stagingItems = mobileAssetsStore.stagingItems.filter((x) => x.id !== itemId);
  return item;
}

export function acceptAllStagingItems(): number {
  const ids = mobileAssetsStore.stagingItems.map((x) => x.id);
  for (const id of ids) {
    applyStagingDecision(id, "accept_remote");
  }
  return ids.length;
}

export function getScopedCards(activeProfileId: string | null): MobilePaymentCard[] {
  if (!activeProfileId || activeProfileId === "all") return mobileAssetsStore.cards;
  return mobileAssetsStore.cards.filter((c) => c.profileId === activeProfileId);
}

export function getScopedContacts(activeProfileId: string | null): MobileContactMethod[] {
  if (!activeProfileId || activeProfileId === "all") return mobileAssetsStore.contacts;
  return mobileAssetsStore.contacts.filter((c) => c.profileId === activeProfileId);
}

export function getCardById(cardId: string | undefined | null): MobilePaymentCard | null {
  if (!cardId) return null;
  return mobileAssetsStore.cards.find((c) => c.id === cardId) ?? null;
}

/**
 * Step 0 P0 智能掩码工具：自动识别手机号（+86 13800138000 / 11 位数字）与邮箱，
 * 杜绝手机号误套邮箱脱敏出现 `+8•••` 截断缺陷。
 */
export function isPhoneIdentifier(raw: string): boolean {
  const trimmed = (raw || "").trim();
  if (!trimmed || trimmed.includes("@")) return false;
  return /^\+?\d[\d\s-]{6,}$/.test(trimmed);
}

export function formatSmartIdentifier(raw: string, mode: MaskingMode): string {
  const trimmed = (raw || "").trim();
  if (!trimmed) return "—";
  if (mode === "full") return "••••••••";

  if (isPhoneIdentifier(trimmed)) {
    const m = trimmed.match(/^(\+\d{1,3}\s+)?(\d{3})\d+(\d{4})$/);
    if (m) {
      return `${m[1] ?? ""}${m[2]}••••${m[3]}`;
    }
    const digits = trimmed.replace(/\D/g, "");
    if (digits.length >= 7) {
      return `${trimmed.slice(0, 3)}••••${digits.slice(-4)}`;
    }
    return formatMaskedValue(trimmed, "phone", mode);
  }

  if (trimmed.includes("@")) {
    return formatMaskedValue(trimmed, "email", mode);
  }
  return formatMaskedValue(trimmed, "generic", mode);
}

export function getSmartCopyLabel(
  authMethod: string | undefined,
  loginIdentifier: string | undefined,
): string {
  if (authMethod === "password") return "复制密码";
  if (isPhoneIdentifier(loginIdentifier ?? "")) return "复制手机号";
  return "复制账号";
}

export function getCardDisplayLabel(cardId: string | undefined | null): string {
  const c = getCardById(cardId);
  if (!c) return "未绑定扣款卡";
  return `${c.bankName} •••• ${c.tail4}${c.status === "expired" ? "（已过期）" : ""}`;
}

export function maskLoginIdentifier(raw: string, mode: MaskingMode): string {
  return formatSmartIdentifier(raw, mode);
}
