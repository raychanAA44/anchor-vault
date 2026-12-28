<script lang="ts">
  import {
    BASE_ASSET_CATEGORIES,
    SERVICE_DOMAINS,
    getSubcategoriesForDomain,
  } from "@shared/registry/categoryTaxonomy";
  import {
    vaultStore,
    getScopedQuickAccounts,
    getScopedEssentials,
    getArchivedOrTrashedAccounts,
  } from "@shared/stores/vaultStore.svelte";
  import type { QuickAddAccountRecord, ServiceDomain } from "@shared/types";
  import {
    getScopedCards,
    getScopedContacts,
    getCardDisplayLabel,
    maskLoginIdentifier,
  } from "@mobile/stores/mobileAssetsStore.svelte";
  import {
    mobileState,
    openRebindSheet,
    openSheet,
    showMobileToast,
    type VaultBaseSection,
  } from "@mobile/stores/mobileState.svelte";
  import DetentSheet from "@mobile/primitives/DetentSheet.svelte";
  import PullToSearchStage from "@mobile/primitives/PullToSearchStage.svelte";
  import SwipeActionRow from "@mobile/primitives/SwipeActionRow.svelte";
  import MobileServicePassCard from "@mobile/vault/MobileServicePassCard.svelte";
  import MobileFocusCardDeck from "@mobile/vault/MobileFocusCardDeck.svelte";
  import WalletCardFan from "@mobile/now/WalletCardFan.svelte";
  import { copySensitiveToClipboard, triggerHaptic } from "@mobile/native/androidBridge";

  const scopeId = $derived(mobileState.activeProfileId ?? "all");
  const isFullShield = $derived(mobileState.maskMode === "full");

  let searchQuery = $state("");
  let archivedOpen = $state(false);

  const scopedAccounts = $derived(getScopedQuickAccounts(scopeId));
  const activeAccounts = $derived(
    scopedAccounts.filter(
      (a) => a.lifecycle_status !== "archived" && a.lifecycle_status !== "deleted_upstream",
    ),
  );
  const archivedAccounts = $derived([
    ...getArchivedOrTrashedAccounts(scopeId, "archived"),
    ...getArchivedOrTrashedAccounts(scopeId, "trash"),
  ]);

  const scopedCards = $derived(getScopedCards(mobileState.activeProfileId));
  const scopedContacts = $derived(getScopedContacts(mobileState.activeProfileId));
  const scopedEssentials = $derived(getScopedEssentials(scopeId));

  const baseCounts = $derived<Record<Exclude<VaultBaseSection, "none">, number>>({
    profiles: vaultStore.profiles.length,
    payments: scopedCards.length,
    contacts: scopedContacts.length,
    essentials: scopedEssentials.length,
  });

  const activeSubcategories = $derived(
    mobileState.vaultFilterDomain ? getSubcategoriesForDomain(mobileState.vaultFilterDomain) : [],
  );

  const filteredAccounts = $derived.by(() => {
    const q = searchQuery.trim().toLowerCase();
    return activeAccounts.filter((acc) => {
      if (mobileState.vaultFilterDomain && acc.service_domain !== mobileState.vaultFilterDomain) {
        return false;
      }
      if (
        mobileState.vaultFilterSubcategory &&
        acc.service_subcategory !== mobileState.vaultFilterSubcategory
      ) {
        return false;
      }
      if (mobileState.vaultFilterCardId && acc.payment_method_id !== mobileState.vaultFilterCardId) {
        return false;
      }
      if (q) {
        const hay = [
          acc.display_name,
          acc.platform_id,
          acc.domain,
          acc.login_identifier || "",
          acc.original_login_id || "",
          getCardDisplayLabel(acc.payment_method_id),
        ]
          .join(" ")
          .toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  });

  const platformGroups = $derived.by(() => {
    const map = new Map<string, QuickAddAccountRecord[]>();
    for (const acc of filteredAccounts) {
      const key = (acc.platform_id || acc.domain || acc.id).toLowerCase();
      const arr = map.get(key) ?? [];
      arr.push(acc);
      map.set(key, arr);
    }
    return Array.from(map.entries()).map(([platformId, list]) => ({
      platformId,
      accounts: list,
    }));
  });

  function openBaseSheet(id: Exclude<VaultBaseSection, "none">): void {
    mobileState.vaultBaseSection = id;
    triggerHaptic("tick");
  }

  function closeBaseSheet(): void {
    mobileState.vaultBaseSection = "none";
  }

  function selectDomain(domain: ServiceDomain | null): void {
    mobileState.vaultBaseSection = "none";
    mobileState.vaultFilterDomain = domain;
    mobileState.vaultFilterSubcategory = null;
    triggerHaptic("tick");
  }

  function selectSubcategory(subId: string | null): void {
    mobileState.vaultFilterSubcategory =
      mobileState.vaultFilterSubcategory === subId ? null : subId;
    triggerHaptic("tick");
  }

  async function copyContact(id: string, label: string, val: string): Promise<void> {
    const ok = await copySensitiveToClipboard(`dir:ct:${id}`, val, 30_000);
    if (ok) showMobileToast(`已隐私复制 ${label}（30s 自动清空）`, "success");
  }

  async function quickCopyAccount(acc: QuickAddAccountRecord): Promise<boolean> {
    const leaseId = `dir:acc:${acc.id}`;
    const isPwdCopy = acc.auth_method === "password" && Boolean(acc.password_value);
    const secretVal = isPwdCopy ? acc.password_value! : acc.login_identifier || acc.domain;
    const label = isPwdCopy ? "密码" : acc.auth_method === "phone_otp" ? "手机号" : "登录账号";
    const ok = await copySensitiveToClipboard(leaseId, secretVal, 30_000, { skipLeaseClaim: true });
    if (ok) showMobileToast(`已隐私复制 ${acc.display_name} ${label}（30s 自动清空）`, "success");
    return ok;
  }
</script>

<PullToSearchStage onTriggerSearch={() => openSheet("search")}>
<div class="space-y-4" data-testid="vault-directory-tab">
  <!-- 1. 4 项基础资料紧凑快览 -->
  <div class="grid grid-cols-4 gap-1.5" data-vault-base-row>
    {#each BASE_ASSET_CATEGORIES as base (base.id)}
      {@const active = mobileState.vaultBaseSection === base.id}
      <button
        type="button"
        class="min-h-[54px] rounded-[var(--mr-well,14px)] px-1.5 py-2 flex flex-col items-center justify-center gap-0.5 m3-press"
        style="
          background-color: {active ? 'var(--accent-soft)' : 'var(--surface)'};
          color: {active ? 'var(--accent)' : 'var(--ink)'};
        "
        onclick={() => openBaseSheet(base.id)}
        data-base-cat-btn={base.id}
      >
        <span class="text-[12px] font-semibold truncate max-w-full">{base.label_zh}</span>
        <span class="text-[12px] mono" style="color: {active ? 'var(--accent)' : 'var(--ink-muted)'};">
          {baseCounts[base.id]}
        </span>
      </button>
    {/each}
  </div>

  <!-- 4 项基础资料轻量托盘：点击唤起对应内容，不再页内撑开巨块推飞主列表 -->
  <DetentSheet
    open={mobileState.vaultBaseSection !== "none"}
    mode="tray"
    title={BASE_ASSET_CATEGORIES.find((b) => b.id === mobileState.vaultBaseSection)?.label_zh ?? "基础资料"}
    subtitle="基础资料 · 本地只读快览"
    onClose={closeBaseSheet}
    testId="vault-base-tray"
  >
    <div class="space-y-2.5" data-vault-base-panel={mobileState.vaultBaseSection}>
      {#if mobileState.vaultBaseSection === "profiles"}
        <div class="space-y-2">
          {#each vaultStore.profiles as prof (prof.id)}
            <div class="rounded-[var(--mr-well,14px)] p-3 flex items-center justify-between" style="background-color: var(--surface-elevated);">
              <div>
                <div class="text-[13.5px] font-semibold">{prof.name}</div>
                <div class="text-[12px]" style="color: var(--ink-muted);">{prof.is_default ? "默认主权档案" : `主币种 ${prof.default_currency}`}</div>
              </div>
              <span class="text-[12px] mono font-semibold" style="color: var(--accent);">
                {getScopedQuickAccounts(prof.id).length} 账号
              </span>
            </div>
          {/each}
        </div>
      {:else if mobileState.vaultBaseSection === "payments"}
        <WalletCardFan inlineOverflowPicker={true} />
      {:else if mobileState.vaultBaseSection === "contacts"}
        <div class="space-y-2">
          {#each scopedContacts as ct (ct.id)}
            <button
              type="button"
              disabled={isFullShield}
              class="w-full rounded-[var(--mr-well,14px)] px-3.5 py-2.5 min-h-[54px] flex items-center justify-between text-left m3-press"
              style="background-color: var(--surface-elevated); opacity: {isFullShield ? 0.5 : 1};"
              onclick={() => copyContact(ct.id, ct.label, ct.value)}
            >
              <div class="min-w-0">
                <div class="flex items-center gap-1.5">
                  <span class="text-[12px]" style="color: var(--ink-muted);">{ct.label}</span>
                  {#if ct.lineType === "physical_sim"}
                    <span class="rounded px-1.5 py-0.5 text-[12px] font-semibold" style="background-color: var(--ok-soft); color: var(--ok);">实体 SIM</span>
                  {:else if ct.lineType === "voip"}
                    <span class="rounded px-1.5 py-0.5 text-[12px] font-semibold" style="background-color: var(--warn-soft); color: var(--warn);">VoIP</span>
                  {/if}
                </div>
                <div class="text-[13px] mono font-medium truncate">{maskLoginIdentifier(ct.value, mobileState.maskMode)}</div>
              </div>
              <span class="text-[12px] font-semibold" style="color: var(--accent);">复制</span>
            </button>
          {/each}
        </div>
      {:else if mobileState.vaultBaseSection === "essentials"}
        <div class="space-y-2">
          {#each scopedEssentials as ess (ess.id)}
            <button
              type="button"
              class="w-full rounded-[var(--mr-well,14px)] px-3.5 py-2.5 min-h-[54px] flex items-center justify-between text-left m3-press"
              style="background-color: var(--surface-elevated);"
              onclick={() => {
                if (ess.kind === "wifi") {
                  closeBaseSheet();
                  mobileState.selectedWifiId = ess.id;
                  openSheet("wifi_qr");
                }
              }}
            >
              <div class="min-w-0">
                <div class="text-[13px] font-semibold truncate">{ess.label}</div>
                <div class="text-[12px] mono truncate" style="color: var(--ink-muted);">{ess.ssid || ess.kind}</div>
              </div>
              <span class="text-[12px] font-semibold" style="color: var(--accent);">
                {ess.kind === "wifi" ? "亮码" : "查看"}
              </span>
            </button>
          {/each}
        </div>
      {/if}
    </div>
  </DetentSheet>

  <!-- 2. 内置库内即搜条 -->
  <div class="relative">
    <input
      type="search"
      bind:value={searchQuery}
      placeholder="检索平台、邮箱、尾号或不可改原名"
      class="w-full h-12 rounded-[var(--mr-well,14px)] px-4 text-[13.5px]"
      style="background-color: var(--surface-well); color: var(--ink);"
      data-vault-dir-search
    />
  </div>

  <!-- 3. 6 大聚合服务域横滑胶囊（左右避让 24dp 边缘手势区） -->
  <div class="space-y-2">
    <div class="flex items-center gap-1.5 overflow-x-auto pb-1 no-scrollbar px-1" data-vault-domain-strip>
      <button
        type="button"
        class="touch-target px-3.5 rounded-[var(--mr-control,12px)] text-[12px] font-semibold shrink-0 m3-press"
        style="
          background-color: {!mobileState.vaultFilterDomain ? 'var(--accent)' : 'var(--surface)'};
          color: {!mobileState.vaultFilterDomain ? 'var(--accent-ink)' : 'var(--ink-secondary)'};
        "
        onclick={() => selectDomain(null)}
        data-domain-pill="all"
      >
        全部（{activeAccounts.length}）
      </button>
      {#each SERVICE_DOMAINS as dom (dom.id)}
        {@const active = mobileState.vaultFilterDomain === dom.id}
        <button
          type="button"
          class="touch-target px-3.5 rounded-[var(--mr-control,12px)] text-[12px] font-semibold shrink-0 m3-press"
          style="
            background-color: {active ? 'var(--accent)' : 'var(--surface)'};
            color: {active ? 'var(--accent-ink)' : 'var(--ink-secondary)'};
          "
          onclick={() => selectDomain(dom.id)}
          data-domain-pill={dom.id}
        >
          {dom.label_zh}
        </button>
      {/each}
    </div>

    <!-- 选中一级域后渐进展开二级子类 -->
    {#if activeSubcategories.length > 0}
      <div class="flex flex-wrap gap-1.5 px-0.5" data-vault-subcat-strip>
        {#each activeSubcategories as sub (sub.id)}
          {@const selected = mobileState.vaultFilterSubcategory === sub.id}
          <button
            type="button"
            class="min-h-[48px] min-w-[48px] px-3.5 rounded-[var(--mr-control,12px)] text-[12px] font-medium m3-press"
            style="
              background-color: {selected ? 'var(--accent-soft)' : 'var(--surface-elevated)'};
              color: {selected ? 'var(--accent)' : 'var(--ink-secondary)'};
            "
            onclick={() => selectSubcategory(sub.id)}
            data-subcat-pill={sub.id}
          >
            {sub.label_zh}
          </button>
        {/each}
      </div>
    {/if}

    <!-- 若存在单卡穿透筛选，显示可清除徽标 -->
    {#if mobileState.vaultFilterCardId}
      <div class="flex items-center justify-between rounded-[var(--mr-well,14px)] pl-3.5 pr-1 py-1" style="background-color: var(--accent-soft);">
        <span class="text-[12px] font-semibold" style="color: var(--accent);">
          按扣款卡过滤：{getCardDisplayLabel(mobileState.vaultFilterCardId)}
        </span>
        <button
          type="button"
          class="touch-target min-h-[48px] min-w-[48px] px-3 rounded-[var(--mr-control,12px)] text-[12px] font-bold m3-press"
          style="color: var(--accent);"
          onclick={() => (mobileState.vaultFilterCardId = null)}
          data-clear-card-filter
        >
          清除
        </button>
      </div>
    {/if}
  </div>

  <!-- 4. 按平台聚类的多态通行卡 / 同平台弹簧叠卡 -->
  <div class="space-y-2.5" data-vault-account-list>
    {#if platformGroups.length === 0}
      <div class="rounded-[var(--mr-card,20px)] p-6 text-center space-y-2" style="background-color: var(--surface);">
        <div class="text-[13.5px] font-semibold">当前筛选条件下暂无活跃账号</div>
        <button
          type="button"
          class="touch-target px-4 rounded-xl text-[12.5px] font-semibold"
          style="background-color: var(--accent-soft); color: var(--accent);"
          onclick={() => {
            searchQuery = "";
            mobileState.vaultFilterDomain = null;
            mobileState.vaultFilterSubcategory = null;
            mobileState.vaultFilterCardId = null;
          }}
        >
          重置筛选
        </button>
      </div>
    {:else}
      {#each platformGroups as grp (grp.platformId)}
        {#if grp.accounts.length >= 2}
          <MobileFocusCardDeck platformId={grp.platformId} accounts={grp.accounts} />
        {:else}
          {@const acc = grp.accounts[0]}
          <SwipeActionRow
            bleed={16}
            privacyLocked={isFullShield}
            ariaLabel={`${acc.display_name} 快捷操作`}
            testId={`dir-account-swipe-${acc.id}`}
          >
            <MobileServicePassCard account={acc} />
            {#snippet actions()}
              <button
                type="button"
                class="touch-target min-h-[48px] min-w-[48px] px-3 rounded-[var(--mr-control,12px)] text-[12px] font-semibold m3-press"
                style="background-color: var(--surface-elevated); color: var(--ink); border: 1px solid var(--hairline);"
                onclick={() => openRebindSheet(acc.id)}
                data-dir-action-rebind={acc.id}
              >
                改绑
              </button>
              <button
                type="button"
                class="touch-target min-h-[48px] min-w-[48px] px-3 rounded-[var(--mr-control,12px)] text-[12px] font-semibold m3-press"
                style="background-color: var(--accent); color: var(--accent-ink);"
                onclick={() => quickCopyAccount(acc)}
                data-dir-action-copy={acc.id}
              >
                直拷
              </button>
            {/snippet}
          </SwipeActionRow>
        {/if}
      {/each}
    {/if}
  </div>

  <!-- 5. 底部折叠收口：已归档 / 已注销 -->
  {#if archivedAccounts.length > 0}
    <div class="rounded-[var(--mr-well,14px)] overflow-hidden" style="background-color: var(--surface);" data-vault-archived-bucket>
      <button
        type="button"
        class="w-full touch-target justify-between px-4 text-[12.5px] font-semibold"
        style="color: var(--ink-muted);"
        onclick={() => (archivedOpen = !archivedOpen)}
        data-archived-toggle
      >
        <span>已归档 / 已注销（{archivedAccounts.length}）</span>
        <span>{archivedOpen ? "收起" : "展开"}</span>
      </button>
      {#if archivedOpen}
        <div class="px-3 pb-3 space-y-2 border-t pt-2.5" style="border-color: var(--hairline);">
          {#each archivedAccounts as arch (arch.id)}
            <MobileServicePassCard account={arch} compact />
          {/each}
        </div>
      {/if}
    </div>
  {/if}
</div>
</PullToSearchStage>

<style>
  .no-scrollbar {
    scrollbar-width: none;
    -ms-overflow-style: none;
  }
  .no-scrollbar::-webkit-scrollbar {
    display: none;
  }
</style>
