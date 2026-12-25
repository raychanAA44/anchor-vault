<!-- Anchor Vault v0.8 · R6.3b 资产主视图（目录 | 账本 | 关联）
     - 左栏：纯净「基础资料 + 6 大一级服务域 + 底部归档折叠」，零常驻虚线占位框；仅在拖拽瞬间动态浮现柔和发光吸附靶区
     - 中栏：库内即时检索 + 渐进式二级子类胶囊 + 真实矢量 BrandLogo 行 + 同平台「+」快建
     - 右栏：物理翻转卡严格守界 + FocusCardDeck/ServicePassCard 多态通行卡 + CompactTagCluster + VaultInlineEditor + 融合订阅账单 + 历史/找回/归档
-->
<script lang="ts">
  import { appState, openQuickAdd, openSshWorkshop, showPrivacyMaskBlockedToast } from "../stores/appState.svelte";
  import { clipboardLease, claimClipboardLease } from "../stores/clipboardLease.svelte";
  import {
    hasTauriRuntime,
    vaultStore,
    privateCopy,
    setVaultSubView,
    rebindQuickAccount,
    setLifecycleStatus,
    getArchivedOrTrashedAccounts,
    getAccountSubscription,
    getScopedLedgerReport,
    getSiblingAccounts,
  } from "../stores/vaultStore.svelte";
  import {
    SERVICE_DOMAINS,
    getSubcategoriesForDomain,
    getServiceDomainLabel,
    getSubcategoryLabel,
  } from "../registry/categoryTaxonomy";
  import { formatMinorCurrency } from "../vault/billingLedger";
  import { formatMaskedValue } from "../vault/masking";
  import BrandLogo from "./shared/BrandLogo.svelte";
  import VaultIcon from "./VaultIcon.svelte";
  import VernierTabs from "./shared/VernierTabs.svelte";
  import PaymentFlipCard from "./cards/PaymentFlipCard.svelte";
  import IdentityFlipCard from "./cards/IdentityFlipCard.svelte";
  import SimFlipCard from "./cards/SimFlipCard.svelte";
  import RuntimeNodeFlipCard from "./cards/RuntimeNodeFlipCard.svelte";
  import FocusCardDeck from "./vault/FocusCardDeck.svelte";
  import CompactTagCluster, { type ClusterTag } from "./vault/CompactTagCluster.svelte";
  import VaultInlineEditor from "./vault/VaultInlineEditor.svelte";
  import BillingEditorSection from "./vault/BillingEditorSection.svelte";
  import VaultLedgerView from "./vault/VaultLedgerView.svelte";
  import RecoveryKitDrawer from "./vault/RecoveryKitDrawer.svelte";
  import NhiLedgerWorkspace from "./vault/NhiLedgerWorkspace.svelte";
  import ViewGraph from "./ViewGraph.svelte";
  import { nhiState, refreshNhiLedger } from "../stores/nhiState.svelte";
  import type { QuickAddAccountRecord, ServiceDomain } from "../types";

  const zh = $derived(appState.lang === "zh");
  const subView = $derived(vaultStore.vaultSubView);

  const topTabs = $derived([
    { key: "directory", label: zh ? "目录" : "Directory" },
    { key: "ledger", label: zh ? "账本" : "Ledger" },
    { key: "graph", label: zh ? "关联" : "Graph" },
  ]);

  type BaseCategory = "profiles" | "cards" | "contacts" | "essentials";
  type NavBucket =
    | { kind: "base"; id: BaseCategory }
    | { kind: "all_services" }
    | { kind: "domain"; id: ServiceDomain }
    | { kind: "nhi" }
    | { kind: "archive" };

  let activeBucket = $state<NavBucket>({ kind: "all_services" });
  let activeSubcategory = $state<string>("all");
  let filterCardId = $state<string | null>(null);
  let searchQuery = $state("");
  let selectedAccountId = $state<string>("acc_gh");
  let selectedBaseItemId = $state<string>("card_1");
  let archiveExpanded = $state(false);
  let recoveryOpen = $state(false);
  let historyOpen = $state(false);
  let billingOpenTrigger = $state(false);
  let baseCardFlipped = $state(false);

  // 动态拖拽改绑状态（常态下左栏不显示任何虚线占位框）
  let draggingAccountId = $state<string | null>(null);
  let hoverDropTarget = $state<string | null>(null);
  let toastMsg = $state<string | null>(null);
  let undoAction = $state<(() => void) | null>(null);
  let toastTimer: ReturnType<typeof setTimeout> | null = null;

  function showToast(msg: string, undo?: () => void) {
    toastMsg = msg;
    undoAction = undo ?? null;
    if (toastTimer) clearTimeout(toastTimer);
    toastTimer = setTimeout(() => {
      toastMsg = null;
      undoAction = null;
    }, 5200);
  }

  const CARDS_SEED = [
    { id: "card_1", profileId: "prof_main", bank: "Mercury Visa", last4: "4821", expiry: "09/28", cvv: "842", holder: "ALEX CHEN", physicalState: "normal" as const },
    { id: "card_2", profileId: "prof_main", bank: "Brex Corporate MC", last4: "9104", expiry: "04/26", cvv: "319", holder: "ALEX CHEN", physicalState: "expired" as const },
    { id: "card_3", profileId: "prof_biz", bank: "Wise Business", last4: "3309", expiry: "11/29", cvv: "507", holder: "US CORE LLC", physicalState: "normal" as const },
  ];

  const CONTACTS_SEED = [
    { id: "sim_1", profileId: "prof_main", carrier: "中国移动", number: "+86 138 0013 8000", iccid: "898600D2192340018821", puk: "48291034" },
    { id: "sim_2", profileId: "prof_biz", carrier: "T-Mobile US", number: "+1 (415) 555-0194", iccid: "89012608823100491204", puk: "99104428" },
  ];

  $effect(() => {
    const targetId = appState.focusVaultId;
    if (!targetId) return;
    const matchedAcc = vaultStore.quickAccounts.find((a) => a.id === targetId);
    if (matchedAcc) {
      if (appState.activeProfileId !== "all" && matchedAcc.profile_id !== appState.activeProfileId) {
        appState.activeProfileId = "all";
      }
      activeBucket = { kind: "all_services" };
      activeSubcategory = "all";
      filterCardId = null;
      searchQuery = "";
      selectedAccountId = matchedAcc.id;
    } else {
      const matchedCard = scopedCards.find((c) => c.id === targetId);
      if (matchedCard) {
        if (appState.activeProfileId !== "all" && matchedCard.profileId !== appState.activeProfileId) {
          appState.activeProfileId = "all";
        }
        activeBucket = { kind: "base", id: "cards" };
        selectedBaseItemId = matchedCard.id;
      } else {
        const matchedContact = scopedContacts.find((s) => s.id === targetId);
        if (matchedContact) {
          if (appState.activeProfileId !== "all" && matchedContact.profileId !== appState.activeProfileId) {
            appState.activeProfileId = "all";
          }
          activeBucket = { kind: "base", id: "contacts" };
          selectedBaseItemId = matchedContact.id;
        } else {
          const matchedEss = vaultStore.essentials.find((e) => e.id === targetId);
          if (matchedEss) {
            if (appState.activeProfileId !== "all" && matchedEss.profile_id !== appState.activeProfileId) {
              appState.activeProfileId = "all";
            }
            activeBucket = { kind: "base", id: "essentials" };
            selectedBaseItemId = matchedEss.id;
          } else {
            const matchedProf = vaultStore.profiles.find((p) => p.id === targetId);
            if (matchedProf) {
              activeBucket = { kind: "base", id: "profiles" };
              selectedBaseItemId = matchedProf.id;
            }
          }
        }
      }
    }
    appState.focusVaultId = null;
  });

  $effect(() => {
    if (nhiState.focusVaultNhiSeq > 0) {
      setVaultSubView("directory");
      activeBucket = { kind: "nhi" };
      activeSubcategory = "all";
      filterCardId = null;
      historyOpen = false;
    }
  });

  $effect(() => {
    if (!appState.locked && nhiState.items.length === 0 && !nhiState.loadingLedger) {
      void refreshNhiLedger();
    }
  });

  const nhiRiskCount = $derived(
    nhiState.items.filter((x) => x.risk_flags.length > 0).length,
  );

  const scopedLedger = $derived(getScopedLedgerReport(appState.activeProfileId, "CNY"));

  const scopedAccounts = $derived(
    vaultStore.quickAccounts.filter(
      (a) =>
        a.lifecycle_status !== "archived" &&
        a.lifecycle_status !== "deleted_upstream" &&
        (appState.activeProfileId === "all" || a.profile_id === appState.activeProfileId),
    ),
  );

  const archivedAccounts = $derived([
    ...getArchivedOrTrashedAccounts(appState.activeProfileId, "archived"),
    ...getArchivedOrTrashedAccounts(appState.activeProfileId, "trash"),
  ]);

  const fullMaskBlocked = $derived(appState.mask || appState.maskingMode === "full");

  const scopedCards = $derived(
    hasTauriRuntime()
      ? vaultStore.hydratedCards
          .filter((c) => appState.activeProfileId === "all" || c.profile_id === appState.activeProfileId)
          .map((c) => ({
            id: c.id,
            profileId: c.profile_id,
            bank: c.bank_name,
            last4: c.last4,
            expiry: c.expiry,
            cvv: c.has_cvv ? "•••" : "—",
            holder: c.holder,
            physicalState: c.physical_state,
          }))
      : CARDS_SEED.filter((c) => appState.activeProfileId === "all" || c.profileId === appState.activeProfileId),
  );
  const scopedContacts = $derived(
    hasTauriRuntime()
      ? vaultStore.hydratedContacts
          .filter((s) => s.kind === "phone" && (appState.activeProfileId === "all" || s.profile_id === appState.activeProfileId))
          .map((s) => ({
            id: s.id,
            profileId: s.profile_id,
            carrier: s.carrier || s.label,
            number: s.raw_value,
            iccid: "—",
            puk: "—",
            regionCode: s.region_code || "US",
            countryCode: s.country_code || "",
          }))
      : CONTACTS_SEED.filter((s) => appState.activeProfileId === "all" || s.profileId === appState.activeProfileId).map((s) => ({
          ...s,
          regionCode: s.id === "sim_1" ? "CN" : "US",
          countryCode: s.id === "sim_1" ? "+86" : "+1",
        })),
  );
  const scopedIdentities = $derived(
    vaultStore.hydratedIdentities.filter(
      (i) => appState.activeProfileId === "all" || i.profile_id === appState.activeProfileId,
    ),
  );
  const scopedEssentials = $derived(
    vaultStore.essentials.filter((e) => appState.activeProfileId === "all" || e.profile_id === appState.activeProfileId),
  );

  const domainCounts = $derived.by(() => {
    const m = new Map<ServiceDomain, number>();
    for (const d of SERVICE_DOMAINS) m.set(d.id, 0);
    for (const a of scopedAccounts) {
      m.set(a.service_domain, (m.get(a.service_domain) ?? 0) + 1);
    }
    return m;
  });

  const activeSubcategories = $derived.by(() => {
    const bucket = activeBucket;
    if (bucket.kind !== "domain") return [];
    return getSubcategoriesForDomain(bucket.id);
  });

  function cycleSuffix(cycle?: string): string {
    if (cycle === "yearly") return zh ? "/年" : "/yr";
    if (cycle === "quarterly") return zh ? "/季" : "/qtr";
    if (cycle === "one_time") return zh ? "/买断" : "/once";
    return zh ? "/月" : "/mo";
  }

  function cardLast4(cardId?: string): string {
    return scopedCards.find((c) => c.id === cardId)?.last4 ?? "";
  }

  function profileNameById(profileId: string): string {
    return vaultStore.profiles.find((p) => p.id === profileId)?.name ?? profileId;
  }

  const visibleAccounts = $derived.by(() => {
    const bucket = activeBucket;
    if (bucket.kind === "archive") return archivedAccounts;
    let list = scopedAccounts;
    if (bucket.kind === "domain") {
      list = list.filter((a) => a.service_domain === bucket.id);
      if (activeSubcategory !== "all") {
        list = list.filter((a) => a.service_subcategory === activeSubcategory);
      }
    }
    if (filterCardId) {
      list = list.filter((a) => a.payment_method_id === filterCardId);
    }
    const q = searchQuery.trim().toLowerCase();
    if (q) {
      list = list.filter((a) => {
        const last4 = cardLast4(a.payment_method_id);
        return (
          a.display_name.toLowerCase().includes(q) ||
          (a.domain ?? "").toLowerCase().includes(q) ||
          (a.login_identifier ?? "").toLowerCase().includes(q) ||
          (a.original_login_id ?? "").toLowerCase().includes(q) ||
          last4.includes(q)
        );
      });
    }
    return list;
  });

  const selectedAccount = $derived(
    visibleAccounts.find((a) => a.id === selectedAccountId) ??
      vaultStore.quickAccounts.find((a) => a.id === selectedAccountId) ??
      visibleAccounts[0] ??
      null,
  );

  // 同平台兄弟账号列表（驱动 FocusCardDeck）
  const siblingAccounts = $derived.by(() => {
    if (!selectedAccount) return [];
    const sibs = getSiblingAccounts(selectedAccount.id, appState.activeProfileId);
    return sibs.length > 0 ? sibs : [selectedAccount];
  });

  // 仅纯网络节点/VPS/SSH 密钥使用 RuntimeNodeFlipCard，普通服务账号统一走多态 ServicePassCard
  const isPureInfraNode = $derived(
    Boolean(
      selectedAccount &&
        (selectedAccount.service_subcategory === "vps" || selectedAccount.service_subcategory === "proxy"),
    ),
  );

  function getSsoParent(acc: QuickAddAccountRecord): QuickAddAccountRecord | undefined {
    if (!acc.auth_provider_account_id) return undefined;
    return vaultStore.quickAccounts.find((a) => a.id === acc.auth_provider_account_id);
  }

  // 构建详情 CompactTagCluster 标签簇（常态最多 3 枚 + +N 展开）
  const detailTags = $derived.by((): ClusterTag[] => {
    if (!selectedAccount) return [];
    const tags: ClusterTag[] = [];
    tags.push({
      id: "domain",
      label: getServiceDomainLabel(selectedAccount.service_domain, appState.lang),
      tone: "gold",
    });
    const parent = getSsoParent(selectedAccount);
    if (parent) {
      tags.push({
        id: "sso_parent",
        label: zh ? `SSO · ${parent.display_name}` : `SSO · ${parent.display_name}`,
        tone: "sso",
        clickable: true,
        actionType: "sso_parent",
        actionId: parent.id,
      });
    } else {
      tags.push({
        id: "profile",
        label: profileNameById(selectedAccount.profile_id),
        tone: "default",
      });
    }
    if (selectedAccount.payment_method_id) {
      const l4 = cardLast4(selectedAccount.payment_method_id);
      if (l4) {
        tags.push({
          id: "card",
          label: `••${l4}`,
          tone: "card",
          clickable: true,
          actionType: "card",
          actionId: selectedAccount.payment_method_id,
        });
      }
    }
    tags.push({
      id: "subcat",
      label: getSubcategoryLabel(selectedAccount.service_subcategory, appState.lang, selectedAccount.service_domain),
    });
    if (parent) {
      tags.push({
        id: "profile_extra",
        label: profileNameById(selectedAccount.profile_id),
      });
    }
    if (selectedAccount.domain) {
      tags.push({ id: "dom", label: selectedAccount.domain });
    }
    if (selectedAccount.lifecycle_status === "appealing") {
      tags.push({ id: "appeal", label: zh ? "申诉冷却中" : "Appealing", tone: "warn" });
    }
    return tags;
  });

  interface RelatedPill {
    key: string;
    kind: "profile" | "card" | "sso_parent" | "sso_child";
    targetId: string;
    label: string;
    meta?: string;
    platformId?: string;
    domain?: string;
  }

  const relatedPills = $derived.by((): RelatedPill[] => {
    if (!selectedAccount) return [];
    const out: RelatedPill[] = [];
    const prof = vaultStore.profiles.find((p) => p.id === selectedAccount.profile_id);
    if (prof) {
      out.push({
        key: `prof:${prof.id}`,
        kind: "profile",
        targetId: prof.id,
        label: prof.name,
        meta: zh ? "档案" : "Profile",
      });
    }
    const sub = getAccountSubscription(selectedAccount.id);
    const cardId = selectedAccount.payment_method_id || sub?.payment_method_id;
    if (cardId) {
      const card = scopedCards.find((c) => c.id === cardId);
      if (card) {
        out.push({
          key: `card:${card.id}`,
          kind: "card",
          targetId: card.id,
          label: `${card.bank} · ${card.last4}`,
          meta: zh ? "支付卡" : "Card",
        });
      }
    }
    const parent = getSsoParent(selectedAccount);
    if (parent) {
      out.push({
        key: `sso-p:${parent.id}`,
        kind: "sso_parent",
        targetId: parent.id,
        label: parent.display_name,
        meta: zh ? "SSO 上游" : "SSO Parent",
        platformId: parent.platform_id,
        domain: parent.domain,
      });
    }
    const children = vaultStore.quickAccounts.filter(
      (a) => a.auth_provider_account_id === selectedAccount.id && a.lifecycle_status !== "deleted_upstream",
    );
    for (const ch of children.slice(0, 4)) {
      out.push({
        key: `sso-c:${ch.id}`,
        kind: "sso_child",
        targetId: ch.id,
        label: ch.display_name,
        meta: zh ? "SSO 派生" : "SSO Child",
        platformId: ch.platform_id,
        domain: ch.domain,
      });
    }
    return out;
  });

  function jumpToRelatedPill(pill: RelatedPill) {
    if (pill.kind === "profile") {
      selectBucket({ kind: "base", id: "profiles" });
    } else if (pill.kind === "card") {
      activeBucket = { kind: "base", id: "cards" };
      selectedBaseItemId = pill.targetId;
      historyOpen = false;
    } else {
      jumpToAccount(pill.targetId);
    }
  }

  function handleTagClick(tag: ClusterTag) {
    if (tag.actionType === "sso_parent" && tag.actionId) {
      jumpToAccount(tag.actionId);
    } else if (tag.actionType === "card" && tag.actionId) {
      activeBucket = { kind: "base", id: "cards" };
      selectedBaseItemId = tag.actionId;
    }
  }

  function jumpToAccount(id: string) {
    setVaultSubView("directory");
    activeBucket = { kind: "all_services" };
    activeSubcategory = "all";
    filterCardId = null;
    searchQuery = "";
    selectedAccountId = id;
    historyOpen = false;
  }

  function selectBucket(bucket: NavBucket) {
    activeBucket = bucket;
    activeSubcategory = "all";
    filterCardId = null;
    historyOpen = false;
    if (bucket.kind === "base") {
      if (bucket.id === "cards" && scopedCards[0]) selectedBaseItemId = scopedCards[0].id;
      if (bucket.id === "contacts" && scopedContacts[0]) selectedBaseItemId = scopedContacts[0].id;
      if (bucket.id === "essentials" && scopedEssentials[0]) selectedBaseItemId = scopedEssentials[0].id;
    }
  }

  function handleDropOnTarget(targetType: "profile" | "card", targetId: string, label: string) {
    if (!draggingAccountId) return;
    const accId = draggingAccountId;
    draggingAccountId = null;
    hoverDropTarget = null;
    const res = rebindQuickAccount(
      accId,
      targetType === "profile" ? { profileId: targetId } : { paymentMethodId: targetId },
    );
    if (res) {
      showToast(
        zh ? `已改绑至「${label}」并记入历史` : `Rebound to "${label}"`,
        res.undo,
      );
    }
  }

  function handleArchiveToggle(acc: QuickAddAccountRecord) {
    const isArch = acc.lifecycle_status === "archived" || acc.lifecycle_status === "deleted_upstream";
    setLifecycleStatus(acc.id, isArch ? "active" : "archived");
    showToast(
      isArch
        ? (zh ? `已恢复「${acc.display_name}」至主目录` : `Restored ${acc.display_name}`)
        : (zh ? `已归档「${acc.display_name}」` : `Archived ${acc.display_name}`),
    );
  }

  async function copyField(key: string, val: string, label: string, entityId?: string) {
    if (fullMaskBlocked) {
      showPrivacyMaskBlockedToast("复制明文字段", "Copy plaintext field");
      return;
    }
    if (!val) return;
    try {
      const res = await privateCopy({
        text: val,
        target_entity_id: entityId,
        target_field: label,
        action: "private_copy",
        context: "vault",
      });
      if (!res) throw new Error("copy_failed");
      claimClipboardLease(key, (res.ttl_secs > 0 ? res.ttl_secs : 30) * 1000, label);
      showToast(zh ? `已复制 ${label}（${res.ttl_secs || 30}s 自动清空）` : `Copied ${label} (${res.ttl_secs || 30}s lease)`);
    } catch {
      showToast(zh ? "复制被拦截或失败，未写入剪贴板" : "Copy blocked or failed");
    }
  }

  function openSamePlatformAdd(acc: QuickAddAccountRecord) {
    openQuickAdd({ prefillPlatformId: acc.platform_id, prefillProfileId: acc.profile_id });
  }

  function handleFilterCardFromLedger(cardId: string) {
    setVaultSubView("directory");
    activeBucket = { kind: "all_services" };
    filterCardId = cardId;
  }
</script>

<div class="vv-shell" data-view-vault="true" data-dragging-active={draggingAccountId ? "true" : "false"}>
  <!-- 资产三态次顶栏：目录 | 账本 | 关联 + 实时月支出胶囊 -->
  <div class="vv-subbar">
    <VernierTabs
      items={topTabs}
      activeKey={subView}
      onSelect={(id: string) => setVaultSubView(id as "directory" | "ledger" | "graph")}
    />

    {#if subView === "directory"}
      <button
        type="button"
        class="vv-ledger-pill f-mono"
        onclick={() => setVaultSubView("ledger")}
      >
        <span>{zh ? "月均" : "Monthly"} {formatMinorCurrency(scopedLedger.monthly_total_minor, "CNY")}</span>
        <span class="vv-pill-dot">·</span>
        <span>{zh ? `30日续费 ${scopedLedger.upcoming_30d.length}` : `${scopedLedger.upcoming_30d.length} due`}</span>
        <VaultIcon name="chevron_right" size={11} />
      </button>
    {/if}
  </div>

  {#if subView === "ledger"}
    <VaultLedgerView onFilterByCard={handleFilterCardFromLedger} />
  {:else if subView === "graph"}
    <ViewGraph embedded={true} onJumpAccount={jumpToAccount} />
  {:else}
    <!-- 目录视角三栏布局 -->
    <div class="vv-body">
      <!-- 左栏：基础资料 + 6 大服务域 + 底部归档折叠（零常驻虚线占位框） -->
      <aside class="vv-left" aria-label={zh ? "资产导航" : "Asset navigation"}>
        <div class="vv-nav-group">
          <div class="vv-nav-title">{zh ? "基础资料" : "CORE ASSETS"}</div>
          <button type="button" class="vv-nav-item" class:active={activeBucket.kind === "base" && activeBucket.id === "profiles"} onclick={() => selectBucket({ kind: "base", id: "profiles" })}>
            <span>{zh ? "个人档案" : "Profiles"}</span>
            <span class="vv-cnt f-mono">{vaultStore.profiles.length}</span>
          </button>
          <button type="button" class="vv-nav-item" class:active={activeBucket.kind === "base" && activeBucket.id === "cards"} onclick={() => selectBucket({ kind: "base", id: "cards" })}>
            <span>{zh ? "支付方式" : "Payment Cards"}</span>
            <span class="vv-cnt f-mono">{scopedCards.length}</span>
          </button>
          <button type="button" class="vv-nav-item" class:active={activeBucket.kind === "base" && activeBucket.id === "contacts"} onclick={() => selectBucket({ kind: "base", id: "contacts" })}>
            <span>{zh ? "通讯方式" : "SIM / Contacts"}</span>
            <span class="vv-cnt f-mono">{scopedContacts.length}</span>
          </button>
          <button type="button" class="vv-nav-item" class:active={activeBucket.kind === "base" && activeBucket.id === "essentials"} onclick={() => selectBucket({ kind: "base", id: "essentials" })}>
            <span>{zh ? "日用凭据" : "Essentials"}</span>
            <span class="vv-cnt f-mono">{scopedEssentials.length}</span>
          </button>
        </div>

        <!-- 仅在用户真实拖起某条账号时动态浮现柔和发光吸附靶区 -->
        {#if draggingAccountId}
          <div class="vv-drag-targets" data-drag-targets="true">
            <div class="vv-drag-hd">{zh ? "松手改绑至档案 / 扣款卡" : "Drop to rebind"}</div>
            <div class="vv-drag-grid">
              {#each vaultStore.profiles as prof (prof.id)}
                <div
                  class="vv-drop-pill"
                  class:over={hoverDropTarget === `p:${prof.id}`}
                  role="region"
                  aria-label={prof.name}
                  ondragover={(e) => { e.preventDefault(); hoverDropTarget = `p:${prof.id}`; }}
                  ondragleave={() => { hoverDropTarget = null; }}
                  ondrop={(e) => { e.preventDefault(); handleDropOnTarget("profile", prof.id, prof.name); }}
                >
                  <VaultIcon name="identity" size={11} />
                  <span>{prof.name}</span>
                </div>
              {/each}
              {#each scopedCards.slice(0, 2) as c (c.id)}
                <div
                  class="vv-drop-pill f-mono"
                  class:over={hoverDropTarget === `c:${c.id}`}
                  role="region"
                  aria-label={c.bank}
                  ondragover={(e) => { e.preventDefault(); hoverDropTarget = `c:${c.id}`; }}
                  ondragleave={() => { hoverDropTarget = null; }}
                  ondrop={(e) => { e.preventDefault(); handleDropOnTarget("card", c.id, `${c.bank} ••${c.last4}`); }}
                >
                  <VaultIcon name="card" size={11} />
                  <span>••{c.last4}</span>
                </div>
              {/each}
            </div>
          </div>
        {/if}

        <div class="vv-nav-group">
          <div class="vv-nav-title">{zh ? "机器身份" : "MACHINE IDENTITIES"}</div>
          <button
            type="button"
            class="vv-nav-item"
            class:active={activeBucket.kind === "nhi"}
            data-nav-nhi="true"
            onclick={() => selectBucket({ kind: "nhi" })}
          >
            <span class="vv-nhi-label">
              {zh ? "机器凭据 (NHI)" : "Machine Keys (NHI)"}
              {#if nhiRiskCount > 0}
                <span class="vv-nhi-dot" aria-hidden="true"></span>
              {/if}
            </span>
            <span class="vv-cnt f-mono">{nhiState.items.length}</span>
          </button>
        </div>

        <div class="vv-nav-group">
          <div class="vv-nav-title">{zh ? "服务域" : "SERVICE DOMAINS"}</div>
          <button
            type="button"
            class="vv-nav-item"
            class:active={activeBucket.kind === "all_services"}
            onclick={() => selectBucket({ kind: "all_services" })}
          >
            <span>{zh ? "全部服务账号" : "All Services"}</span>
            <span class="vv-cnt f-mono">{scopedAccounts.length}</span>
          </button>

          {#each SERVICE_DOMAINS as dom (dom.id)}
            <button
              type="button"
              class="vv-nav-item"
              class:active={activeBucket.kind === "domain" && activeBucket.id === dom.id}
              data-nav-domain={dom.id}
              onclick={() => selectBucket({ kind: "domain", id: dom.id })}
            >
              <span>{zh ? dom.label_zh : dom.label_en}</span>
              <span class="vv-cnt f-mono">{domainCounts.get(dom.id) ?? 0}</span>
            </button>
          {/each}
        </div>

        <!-- 底部折叠：无盘 SSH 工坊 + 已归档 / 回收站 -->
        <div class="vv-left-foot">
          <button
            type="button"
            class="vv-arch-toggle"
            data-open-ssh-workshop
            onclick={openSshWorkshop}
          >
            <VaultIcon name="key" size={11} />
            <span>{zh ? "无盘 SSH 工坊" : "SSH Workshop"}</span>
          </button>
          <button
            type="button"
            class="vv-arch-toggle"
            class:active={activeBucket.kind === "archive"}
            onclick={() => {
              archiveExpanded = !archiveExpanded;
              if (archivedAccounts.length > 0) selectBucket({ kind: "archive" });
            }}
          >
            <VaultIcon name={archiveExpanded ? "chevron_down" : "chevron_right"} size={11} />
            <span>{zh ? "已归档 / 回收站" : "Archived / Trash"}</span>
            <span class="vv-cnt f-mono">{archivedAccounts.length}</span>
          </button>
        </div>
      </aside>

      {#if activeBucket.kind === "nhi"}
        <NhiLedgerWorkspace />
      {:else}
      <!-- 中栏：库内即时检索 + 渐进式二级子类胶囊 + 实体行 -->
      <section class="vv-mid" aria-label={zh ? "资产列表" : "Asset list"}>
        {#if activeBucket.kind !== "base"}
          <div class="vv-search-bar">
            <VaultIcon name="search" size={12} />
            <input
              type="text"
              data-vault-search="true"
              bind:value={searchQuery}
              placeholder={zh ? "检索平台、邮箱、卡尾号、原始 ID..." : "Filter name, email, card last4..."}
              aria-label={zh ? "库内即时检索" : "Filter vault items"}
            />
            {#if searchQuery}
              <button type="button" class="vv-search-clear" onclick={() => { searchQuery = ""; }}>×</button>
            {/if}
          </div>
        {/if}

        {#if filterCardId}
          <div class="vv-filter-banner">
            <span>{zh ? `按扣款卡筛选：••${cardLast4(filterCardId)}` : `Card filter: ••${cardLast4(filterCardId)}`}</span>
            <button type="button" onclick={() => { filterCardId = null; }}>{zh ? "清除" : "Clear"}</button>
          </div>
        {/if}

        {#if activeBucket.kind === "domain" && activeSubcategories.length > 0}
          <div class="vv-sub-pills">
            <button
              type="button"
              class="vv-sub-pill"
              class:active={activeSubcategory === "all"}
              onclick={() => { activeSubcategory = "all"; }}
            >
              {zh ? "全部" : "All"}
            </button>
            {#each activeSubcategories as sub (sub.id)}
              <button
                type="button"
                class="vv-sub-pill"
                class:active={activeSubcategory === sub.id}
                onclick={() => { activeSubcategory = sub.id; }}
              >
                {zh ? sub.label_zh : sub.label_en}
              </button>
            {/each}
          </div>
        {/if}

        <div class="vv-list">
          {#if activeBucket.kind === "base"}
            {#if activeBucket.id === "cards"}
              {#each scopedCards as card (card.id)}
                <button
                  type="button"
                  class="vv-row"
                  class:selected={selectedBaseItemId === card.id}
                  onclick={() => { selectedBaseItemId = card.id; baseCardFlipped = false; }}
                >
                  <VaultIcon name="card" size={16} />
                  <div class="vv-row-info">
                    <span class="vv-row-name">{card.bank}</span>
                    <span class="vv-row-sub f-mono">•••• {card.last4} · {card.expiry}</span>
                  </div>
                </button>
              {/each}
            {:else if activeBucket.id === "contacts"}
              {#each scopedContacts as sim (sim.id)}
                <button
                  type="button"
                  class="vv-row"
                  class:selected={selectedBaseItemId === sim.id}
                  onclick={() => { selectedBaseItemId = sim.id; }}
                >
                  <VaultIcon name="phone" size={16} />
                  <div class="vv-row-info">
                    <span class="vv-row-name">{sim.carrier}</span>
                    <span class="vv-row-sub f-mono">{formatMaskedValue(sim.number, "phone", appState.maskingMode)}</span>
                  </div>
                </button>
              {/each}
            {:else if activeBucket.id === "essentials"}
              {#each scopedEssentials as ess (ess.id)}
                <button
                  type="button"
                  class="vv-row"
                  class:selected={selectedBaseItemId === ess.id}
                  onclick={() => { selectedBaseItemId = ess.id; }}
                >
                  <VaultIcon name="key" size={15} />
                  <div class="vv-row-info">
                    <span class="vv-row-name">{ess.label}</span>
                    <span class="vv-row-sub f-mono">{ess.ssid || ess.kind}</span>
                  </div>
                </button>
              {/each}
            {:else}
              {#each vaultStore.profiles as prof (prof.id)}
                <button type="button" class="vv-row selected">
                  <VaultIcon name="identity" size={15} />
                  <div class="vv-row-info">
                    <span class="vv-row-name">{prof.name}</span>
                    <span class="vv-row-sub f-mono">{prof.default_currency}</span>
                  </div>
                </button>
              {/each}
            {/if}
          {:else if visibleAccounts.length === 0}
            <div class="vv-empty">{zh ? "当前条件下暂无账号" : "No matching accounts"}</div>
          {:else}
            {#each visibleAccounts as acc (acc.id)}
              {@const sub = getAccountSubscription(acc.id)}
              <div
                class="vv-row"
                class:selected={selectedAccount?.id === acc.id}
                data-account-row={acc.id}
                draggable="true"
                role="button"
                tabindex="0"
                ondragstart={() => { draggingAccountId = acc.id; }}
                ondragend={() => { draggingAccountId = null; hoverDropTarget = null; }}
                onclick={() => { selectedAccountId = acc.id; historyOpen = false; }}
                onkeydown={(e) => { if (e.key === "Enter") { selectedAccountId = acc.id; historyOpen = false; } }}
              >
                <BrandLogo platformId={acc.platform_id} domain={acc.domain} name={acc.display_name} size="sm" />
                <div class="vv-row-info">
                  <span class="vv-row-name">{acc.display_name}</span>
                  <span class="vv-row-sub f-mono">
                    {acc.login_identifier
                      ? formatMaskedValue(acc.login_identifier, acc.login_identifier.includes("@") ? "email" : "phone", appState.maskingMode)
                      : acc.domain}
                  </span>
                </div>
                <div class="vv-row-right">
                  {#if sub && (sub.status === "active" || sub.status === "trial")}
                    <span class="vv-row-amt f-mono" data-row-cycle={sub.cycle}>{formatMinorCurrency(sub.amount_minor, sub.currency)}{cycleSuffix(sub.cycle)}</span>
                  {:else if acc.auth_method === "sso"}
                    <span class="vv-row-sso f-mono">SSO</span>
                  {/if}
                  <button
                    type="button"
                    class="vv-row-add"
                    title={zh ? `新增 ${acc.display_name} 同平台账号` : `Add another ${acc.display_name}`}
                    onclick={(e) => { e.stopPropagation(); openSamePlatformAdd(acc); }}
                  >
                    +
                  </button>
                </div>
              </div>
            {/each}
          {/if}
        </div>
      </section>

      <!-- 右栏：多态原生卡牌 / FocusCardDeck + CompactTagCluster + VaultInlineEditor + 融合账单 -->
      <main class="vv-right">
        {#if activeBucket.kind === "base"}
          {#if activeBucket.id === "cards"}
            {@const card = scopedCards.find((c) => c.id === selectedBaseItemId) ?? scopedCards[0]}
            {#if card}
              <div class="vv-card-box">
                <PaymentFlipCard
                  cardId={`vault:${card.id}`}
                  label={card.bank}
                  holderName={card.holder}
                  last4={card.last4}
                  expiry={card.expiry}
                  cvvDisplay={card.cvv}
                  physicalState={card.physicalState}
                  bind:flipped={baseCardFlipped}
                  onCopyField={(f) => copyField(`vault:card:${card.id}:${f}`, f === "cvv" ? card.cvv : card.last4, f.toUpperCase())}
                />
              </div>
            {/if}
          {:else if activeBucket.id === "profiles"}
            {@const ident = scopedIdentities[0]}
            {#if ident}
              <div class="vv-card-box">
                <IdentityFlipCard
                  entityId={`vault:id:${ident.id}`}
                  displayName={ident.display_name}
                  englishName={ident.english_name}
                  regionCode={ident.region_code}
                  docType={ident.doc_type}
                  docLast4={ident.doc_last4}
                  docNumber={`••••${ident.doc_last4}`}
                  dob={ident.dob}
                  expiryDate={ident.expiry_date}
                  onCopyField={(f) => copyField(`vault:id:${ident.id}:${f}`, ident.doc_last4, f, ident.id)}
                />
              </div>
            {:else if !hasTauriRuntime()}
              <div class="vv-card-box">
                <IdentityFlipCard
                  entityId="vault:id:preview"
                  displayName={zh ? "示例档案（预览）" : "Preview Profile"}
                  englishName="PREVIEW HOLDER"
                  regionCode="US"
                  docType={zh ? "护照" : "PASSPORT"}
                  docLast4="0000"
                  docNumber="PREVIEW-0000"
                  dob="1990-01-01"
                  expiryDate="2031-01-01"
                  onCopyField={(f) => copyField(`vault:id:preview:${f}`, "PREVIEW-0000", f)}
                />
              </div>
            {:else}
              <div class="vv-ess-card">
                <h3>{zh ? "尚未录入实名证件档案" : "No identity records yet"}</h3>
                <p class="vv-muted">{zh ? "通过顶部「+ 速录」或导入向导录入真实加密身份档案。" : "Use + Quick Add or Import Wizard to store encrypted identity records."}</p>
              </div>
            {/if}
          {:else if activeBucket.id === "contacts"}
            {@const sim = scopedContacts.find((s) => s.id === selectedBaseItemId) ?? scopedContacts[0]}
            {#if sim}
              <div class="vv-card-box">
                <SimFlipCard
                  entityId={`vault:${sim.id}`}
                  carrier={sim.carrier}
                  regionCode={sim.regionCode}
                  countryCode={sim.countryCode}
                  maskedNumber={formatMaskedValue(sim.number, "phone", appState.maskingMode)}
                  rawNumber={sim.number}
                  lineBadge="eSIM"
                  iccid={sim.iccid}
                  puk={sim.puk}
                  onCopyField={(f) => copyField(`vault:sim:${sim.id}:${f}`, sim.number, f)}
                />
              </div>
            {/if}
          {:else}
            {@const ess = scopedEssentials.find((e) => e.id === selectedBaseItemId) ?? scopedEssentials[0]}
            {#if ess}
              <div class="vv-ess-card">
                <h3>{ess.label}</h3>
                <div class="vv-ess-val f-mono">
                  {formatMaskedValue(ess.secret_value, ess.kind === "pin" ? "pin" : "password", appState.maskingMode)}
                </div>
              </div>
            {/if}
          {/if}
        {:else if selectedAccount}
          <div class="vv-detail">
            <!-- 详情操作顶条：紧凑标签束 + 历史 / 找回与支持 / 归档 -->
            <div class="vv-det-bar">
              <CompactTagCluster tags={detailTags} maxVisible={3} onTagClick={handleTagClick} />

              <div class="vv-det-actions">
                <button
                  type="button"
                  class="vv-act-btn"
                  class:active={historyOpen}
                  data-open-history="true"
                  onclick={() => { historyOpen = !historyOpen; }}
                >
                  <VaultIcon name="history" size={12} />
                  <span>{zh ? "历史" : "History"}</span>
                </button>
                <button
                  type="button"
                  class="vv-act-btn gold"
                  data-open-recovery="true"
                  onclick={() => { recoveryOpen = true; }}
                >
                  <VaultIcon name="shield" size={12} />
                  <span>{zh ? "找回与支持" : "Recovery"}</span>
                </button>
                <button
                  type="button"
                  class="vv-act-btn"
                  onclick={() => handleArchiveToggle(selectedAccount)}
                >
                  <span>
                    {selectedAccount.lifecycle_status === "archived" || selectedAccount.lifecycle_status === "deleted_upstream"
                      ? (zh ? "恢复" : "Restore")
                      : (zh ? "归档" : "Archive")}
                  </span>
                </button>
              </div>
            </div>

            <!-- 卡牌主舞台：纯网络/VPS节点用 RuntimeNodeFlipCard，普通服务账号统一用 FocusCardDeck + ServicePassCard -->
            {#if isPureInfraNode}
              <div class="vv-card-box compact">
                <RuntimeNodeFlipCard
                  entityId={`vault:node:${selectedAccount.id}`}
                  title={selectedAccount.display_name}
                  kindBadge="VPS / SSH"
                  regionCode="US"
                  endpointMasked={selectedAccount.domain || "node.edge.local"}
                  endpointRaw={selectedAccount.domain || "node.edge.local"}
                  fingerprintLabel={zh ? "登录标识" : "Login ID"}
                  fingerprintValue={formatMaskedValue(selectedAccount.login_identifier, "email", appState.maskingMode)}
                  secretLabel={zh ? "凭据" : "Secret"}
                  secretTail={(selectedAccount.password_value ?? "9921").slice(-4)}
                  hasSecret={true}
                  onCopyField={(f) => copyField(`vault:node:${selectedAccount.id}:${f}`, selectedAccount.password_value ?? selectedAccount.domain, f)}
                />
              </div>
            {:else}
              <FocusCardDeck
                accounts={siblingAccounts}
                activeId={selectedAccount.id}
                onSelect={(id) => { selectedAccountId = id; historyOpen = false; }}
                onAddSibling={() => openSamePlatformAdd(selectedAccount)}
                getSubscription={getAccountSubscription}
                getProfileName={profileNameById}
                {getSsoParent}
                onJumpParent={jumpToAccount}
                onRequestBilling={() => { billingOpenTrigger = true; }}
              />
            {/if}

            <!-- 轻量化原地编辑凭据区 + 紧凑历史回溯面板 -->
            <VaultInlineEditor
              account={selectedAccount}
              bind:historyOpen
              onSaved={(label) => showToast(zh ? `已保存「${label}」并写入历史` : `Saved ${label}`)}
            />

            <!-- 融合式订阅账单（无全宽虚线框） -->
            <BillingEditorSection
              account={selectedAccount}
              bind:externalOpen={billingOpenTrigger}
              onSaved={() => showToast(zh ? "订阅账单已同步至账本" : "Billing synced to ledger")}
            />

            <!-- R6.5c 关联资产穿透胶囊（无关联时静默隐藏） -->
            {#if relatedPills.length > 0}
              <div class="vv-related-strip" data-vault-related-strip="true">
                <span class="vv-related-lbl">{zh ? "关联资产" : "Linked Assets"}</span>
                <div class="vv-related-pills">
                  {#each relatedPills as pill (pill.key)}
                    <button
                      type="button"
                      class="vv-rel-pill"
                      data-vault-related-pill={pill.kind}
                      onclick={() => jumpToRelatedPill(pill)}
                    >
                      {#if pill.kind === "sso_parent" || pill.kind === "sso_child"}
                        <BrandLogo platformId={pill.platformId} domain={pill.domain} name={pill.label} size="xs" />
                      {:else if pill.kind === "card"}
                        <VaultIcon name="card" size={12} />
                      {:else}
                        <VaultIcon name="identity" size={12} />
                      {/if}
                      <span class="vv-rel-name">{pill.label}</span>
                      {#if pill.meta}<span class="vv-rel-meta">{pill.meta}</span>{/if}
                    </button>
                  {/each}
                </div>
              </div>
            {/if}
          </div>
        {/if}
      </main>
      {/if}
    </div>
  {/if}

  <!-- 找回与支持包抽屉 -->
  <RecoveryKitDrawer
    open={recoveryOpen}
    account={selectedAccount}
    onClose={() => { recoveryOpen = false; }}
    onSelectAccount={jumpToAccount}
  />

  <!-- Toast + 撤销按钮 -->
  {#if toastMsg}
    <div class="vv-toast" role="status">
      <span>{toastMsg}</span>
      {#if undoAction}
        <button
          type="button"
          class="vv-toast-undo"
          onclick={() => {
            undoAction?.();
            toastMsg = null;
            undoAction = null;
          }}
        >
          {zh ? "撤销" : "Undo"}
        </button>
      {/if}
    </div>
  {/if}
</div>

<style>
  .vv-shell {
    position: relative;
    display: flex;
    flex-direction: column;
    height: 100%;
    min-height: 0;
    background: var(--bg-0);
    color: var(--t-1);
  }

  .vv-subbar {
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding: 9px 20px;
    border-bottom: 1px solid var(--l-1);
    flex-shrink: 0;
  }

  .vv-ledger-pill {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    padding: 5px 11px;
    border-radius: var(--r-control, 7px);
    border: 1px solid transparent;
    background: var(--bg-2);
    color: var(--t-2);
    font-size: 11.5px;
    cursor: pointer;
    transition: border-color 140ms ease, color 140ms ease, background-color 140ms ease;
  }
  .vv-ledger-pill:hover {
    border-color: var(--l-g);
    color: var(--gold);
  }
  .vv-pill-dot { opacity: 0.45; }

  .vv-body {
    display: grid;
    grid-template-columns: 196px 312px minmax(0, 1fr);
    flex: 1;
    min-height: 0;
    overflow: hidden;
  }

  /* Left Navigation */
  .vv-left {
    display: flex;
    flex-direction: column;
    border-right: 1px solid var(--l-1);
    background: var(--bg-1);
    padding: 14px 10px;
    gap: 16px;
    overflow-y: auto;
  }
  :global([data-theme="light"]) .vv-left {
    background: #EFEBE1;
  }
  .vv-nav-group {
    display: flex;
    flex-direction: column;
    gap: 2px;
  }
  .vv-nhi-label {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    min-width: 0;
  }
  .vv-nhi-dot {
    width: 6px;
    height: 6px;
    border-radius: 50%;
    background: var(--warn);
    flex-shrink: 0;
  }
  .vv-nav-title {
    font-size: 11px;
    color: var(--muted);
    letter-spacing: 0.05em;
    padding: 0 9px 5px;
  }
  .vv-nav-item {
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding: 7px 9px;
    border-radius: 7px;
    border: 1px solid transparent;
    background: transparent;
    color: var(--t-2);
    font-size: 12.5px;
    cursor: pointer;
    text-align: left;
    transition: background-color 140ms ease, color 140ms ease, border-color 140ms ease;
  }
  .vv-nav-item:hover {
    background: rgba(255, 255, 255, 0.04);
    color: var(--t-1);
  }
  :global([data-theme="light"]) .vv-nav-item:hover {
    background: rgba(26, 25, 23, 0.05);
  }
  .vv-nav-item.active {
    background: var(--act);
    border-color: transparent;
    color: var(--gold);
    font-weight: 600;
  }
  .vv-cnt {
    font-size: 11px;
    color: var(--muted);
  }

  /* Dynamic drag-only drop targets */
  .vv-drag-targets {
    padding: 8px;
    border-radius: 9px;
    background: rgba(201, 162, 75, 0.08);
    border: 1px solid rgba(201, 162, 75, 0.32);
    display: flex;
    flex-direction: column;
    gap: 6px;
  }
  .vv-drag-hd {
    font-size: 11px;
    color: var(--gold);
    font-weight: 600;
  }
  .vv-drag-grid {
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 5px;
  }
  .vv-drop-pill {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    padding: 5px 6px;
    border-radius: 6px;
    border: 1px solid rgba(201, 162, 75, 0.28);
    background: var(--bg-1);
    color: var(--t-1);
    font-size: 11px;
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }
  .vv-drop-pill.over {
    border: 1.5px solid var(--gold);
    background: rgba(201, 162, 75, 0.22);
    color: var(--gold);
  }

  .vv-left-foot {
    margin-top: auto;
    padding-top: 8px;
    border-top: 1px solid rgba(255, 255, 255, 0.06);
  }
  :global([data-theme="light"]) .vv-left-foot {
    border-top-color: rgba(26, 25, 23, 0.08);
  }
  .vv-arch-toggle {
    width: 100%;
    display: flex;
    align-items: center;
    gap: 6px;
    padding: 6px 8px;
    border-radius: 7px;
    border: none;
    background: transparent;
    color: var(--muted);
    font-size: 11.5px;
    cursor: pointer;
  }
  .vv-arch-toggle .vv-cnt { margin-left: auto; }
  .vv-arch-toggle.active { color: var(--gold); }

  /* Middle column */
  .vv-mid {
    display: flex;
    flex-direction: column;
    border-right: 1px solid var(--l-1);
    padding: 12px;
    gap: 10px;
    overflow-y: auto;
  }

  .vv-search-bar {
    display: flex;
    align-items: center;
    gap: 7px;
    padding: 7px 10px;
    border-radius: var(--r-control, 7px);
    background: var(--bg-in);
    border: 1px solid var(--l-1);
    color: var(--muted);
  }
  :global([data-theme="light"]) .vv-search-bar {
    background: #EFEBE1;
    border-color: rgba(26, 25, 23, 0.09);
  }
  .vv-search-bar input {
    flex: 1;
    border: none;
    background: transparent;
    color: var(--t-1);
    font-size: 12px;
    outline: none;
  }
  .vv-search-clear {
    border: none;
    background: transparent;
    color: var(--muted);
    cursor: pointer;
    font-size: 14px;
    line-height: 1;
  }

  .vv-filter-banner {
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding: 5px 9px;
    border-radius: 7px;
    background: rgba(201, 162, 75, 0.1);
    color: var(--gold);
    font-size: 11.5px;
  }
  .vv-filter-banner button {
    border: none;
    background: transparent;
    color: var(--t-1);
    font-size: 11px;
    cursor: pointer;
  }

  .vv-sub-pills {
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: 5px;
  }
  .vv-sub-pill {
    padding: 3px 9px;
    border-radius: var(--r-micro, 5px);
    border: 1px solid transparent;
    background: transparent;
    color: var(--muted);
    font-size: 11.5px;
    cursor: pointer;
    transition: background-color 140ms ease, color 140ms ease;
  }
  .vv-sub-pill:hover {
    background: var(--hov);
    color: var(--t-1);
  }
  .vv-sub-pill.active {
    border-color: transparent;
    color: var(--gold);
    background: var(--act);
    font-weight: 500;
  }

  .vv-list {
    display: flex;
    flex-direction: column;
    gap: 3px;
  }
  .vv-empty {
    padding: 24px 12px;
    text-align: center;
    font-size: 12px;
    color: var(--muted);
  }

  .vv-row {
    display: flex;
    align-items: center;
    gap: 10px;
    padding: 9px 11px;
    border-radius: var(--r-surface, 10px);
    border: 1px solid transparent;
    background: transparent;
    color: var(--t-1);
    cursor: pointer;
    text-align: left;
    transition: border-color 140ms ease, background-color 140ms ease;
  }
  .vv-row:hover {
    background: var(--hov);
  }
  .vv-row.selected {
    border-color: var(--l-g);
    background: var(--bg-3);
  }
  :global([data-theme="light"]) .vv-row.selected {
    background: #FAF7F0;
    border-color: rgba(145, 103, 18, 0.28);
    box-shadow: 0 1px 4px rgba(26, 25, 23, 0.04);
  }
  .vv-row-info {
    flex: 1;
    min-width: 0;
    display: flex;
    flex-direction: column;
    gap: 2px;
  }
  .vv-row-name {
    font-size: 12.5px;
    font-weight: 600;
    color: var(--t-1);
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }
  .vv-row-sub {
    font-size: 11px;
    color: var(--muted);
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }
  .vv-row-right {
    display: flex;
    align-items: center;
    gap: 6px;
    flex-shrink: 0;
  }
  .vv-row-amt {
    font-size: 11px;
    color: var(--t-2);
    white-space: nowrap;
    font-variant-numeric: tabular-nums;
  }
  .vv-row-sso {
    font-size: 11px;
    font-weight: 500;
    padding: 1px 6px;
    border-radius: var(--r-micro, 5px);
    color: var(--steel);
    background: var(--steel-bg);
    border: none;
  }
  .vv-row-add {
    width: 22px;
    height: 22px;
    border-radius: var(--r-micro, 5px);
    border: 1px solid transparent;
    background: var(--bg-2);
    color: var(--muted);
    font-size: 13px;
    cursor: pointer;
    display: inline-flex;
    align-items: center;
    justify-content: center;
    opacity: 0;
    transition: opacity 140ms ease, color 140ms ease, border-color 140ms ease;
  }
  .vv-row:hover .vv-row-add,
  .vv-row:focus-within .vv-row-add,
  .vv-row.selected .vv-row-add {
    opacity: 1;
  }
  .vv-row-add:hover {
    border-color: var(--l-g);
    color: var(--gold);
  }

  /* Right detail pane */
  .vv-right {
    padding: 16px 24px 24px;
    overflow-y: auto;
  }
  .vv-detail {
    max-width: 920px;
    margin: 0 auto;
    display: flex;
    flex-direction: column;
    gap: 14px;
  }
  .vv-det-bar {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    flex-wrap: wrap;
  }
  .vv-det-actions {
    display: flex;
    align-items: center;
    gap: 6px;
    flex-shrink: 0;
  }
  .vv-act-btn {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    padding: 5px 10px;
    border-radius: var(--r-control, 7px);
    border: 1px solid transparent;
    background: transparent;
    color: var(--t-2);
    font-size: 11.5px;
    cursor: pointer;
    transition: border-color 140ms ease, color 140ms ease, background-color 140ms ease;
  }
  .vv-act-btn:hover, .vv-act-btn.active {
    background: var(--hov);
    border-color: transparent;
    color: var(--gold);
  }
  .vv-act-btn.gold {
    border-color: transparent;
    color: var(--t-2);
    background: transparent;
  }
  .vv-act-btn.gold:hover {
    background: var(--hov);
    color: var(--gold);
  }

  .vv-card-box {
    max-width: 440px;
  }
  .vv-ess-card {
    padding: 16px;
    border-radius: 10px;
    background: var(--bg-1);
    border: 1px solid var(--l-2);
  }
  .vv-ess-card h3 { margin: 0 0 8px 0; font-size: 14px; }
  .vv-ess-val { font-size: 13px; color: var(--gold); }

  .vv-related-strip {
    display: flex;
    flex-direction: column;
    gap: 7px;
    padding-top: 10px;
    border-top: 1px solid var(--l-1);
  }
  .vv-related-lbl {
    font-size: 11px;
    color: var(--muted);
    letter-spacing: 0.03em;
  }
  .vv-related-pills {
    display: flex;
    flex-wrap: wrap;
    gap: 6px;
  }
  .vv-rel-pill {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    height: 28px;
    padding: 0 10px;
    border-radius: var(--r-control, 7px);
    border: 1px solid transparent;
    background: var(--bg-2);
    color: var(--t-2);
    font-size: 11.5px;
    cursor: pointer;
    transition: border-color 140ms ease, color 140ms ease, background-color 140ms ease;
  }
  .vv-rel-pill:hover {
    border-color: var(--gold);
    color: var(--t-1);
  }
  .vv-rel-name {
    max-width: 160px;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .vv-rel-meta {
    font-size: 11px;
    color: var(--muted);
    flex-shrink: 0;
  }

  .vv-toast {
    position: fixed;
    right: 16px;
    bottom: 42px;
    z-index: 220;
    display: inline-flex;
    align-items: center;
    gap: 10px;
    padding: 8px 14px;
    border-radius: 9px;
    background: var(--bg-2);
    border: 1px solid var(--gold);
    color: var(--t-1);
    font-size: 12px;
    box-shadow: 0 6px 20px rgba(0, 0, 0, 0.32);
  }
  .vv-toast-undo {
    border: none;
    background: var(--gold);
    color: var(--gold-ink);
    padding: 3px 9px;
    border-radius: 5px;
    font-size: 11px;
    font-weight: 600;
    cursor: pointer;
  }
</style>
