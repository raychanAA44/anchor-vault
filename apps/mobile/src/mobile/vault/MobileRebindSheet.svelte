<script lang="ts">
  import DetentSheet from "@mobile/primitives/DetentSheet.svelte";
  import DetentSlideConfirm from "@mobile/primitives/DetentSlideConfirm.svelte";
  import {
    vaultStore,
    rebindQuickAccount,
    setLifecycleStatus,
  } from "@shared/stores/vaultStore.svelte";
  import type { AccountLifecycleStatus } from "@shared/types";
  import { mobileAssetsStore } from "@mobile/stores/mobileAssetsStore.svelte";
  import {
    mobileState,
    closeTopSheet,
    showMobileToast,
  } from "@mobile/stores/mobileState.svelte";
  import { triggerHaptic } from "@mobile/native/androidBridge";

  const isOpen = $derived(mobileState.sheetStack.at(-1) === "rebind_account");
  const account = $derived(
    vaultStore.quickAccounts.find((a) => a.id === mobileState.rebindAccountId) ?? null,
  );

  let selectedProfileId = $state("");
  let selectedCardId = $state("");
  let selectedStatus = $state<AccountLifecycleStatus>("active");

  const STATUS_OPTS: { id: AccountLifecycleStatus; label: string; danger?: boolean }[] = [
    { id: "active", label: "正常使用" },
    { id: "appealing", label: "申诉冷却中" },
    { id: "archived", label: "已归档", danger: true },
    { id: "deleted_upstream", label: "上游已注销", danger: true },
  ];

  $effect(() => {
    if (isOpen && account) {
      selectedProfileId = account.profile_id;
      selectedCardId = account.payment_method_id || "";
      selectedStatus = account.lifecycle_status;
    }
  });

  const isDestructiveTransition = $derived(
    Boolean(
      account &&
        selectedStatus !== account.lifecycle_status &&
        (selectedStatus === "archived" || selectedStatus === "deleted_upstream"),
    ),
  );

  function commitRebind(): void {
    if (!account) return;
    let undoFn: (() => void) | undefined;
    const changes: string[] = [];

    const rebindRes = rebindQuickAccount(account.id, {
      profileId: selectedProfileId !== account.profile_id ? selectedProfileId : undefined,
      paymentMethodId: selectedCardId && selectedCardId !== account.payment_method_id ? selectedCardId : undefined,
    });
    if (rebindRes) {
      undoFn = rebindRes.undo;
      changes.push(rebindRes.summary);
    }

    if (selectedStatus !== account.lifecycle_status) {
      const prevStatus = account.lifecycle_status;
      setLifecycleStatus(account.id, selectedStatus);
      changes.push(`状态 → ${STATUS_OPTS.find((s) => s.id === selectedStatus)?.label ?? selectedStatus}`);
      const prevUndo = undoFn;
      undoFn = () => {
        prevUndo?.();
        setLifecycleStatus(account.id, prevStatus);
      };
    }

    triggerHaptic("heavy");
    closeTopSheet();
    if (changes.length > 0) {
      showMobileToast(`已更新：${changes.join(" · ")}`, "success", 4200, undoFn);
    } else {
      showMobileToast("关联与状态未变化", "default");
    }
  }
</script>

<DetentSheet
  open={isOpen && Boolean(account)}
  title={account ? `单手改绑 · ${account.display_name}` : "单手关联改绑"}
  subtitle="切换归属档案、绑定扣款卡或变更 7 态生命周期（支持撤销）"
  initialDetent={65}
  onClose={() => closeTopSheet()}
  testId="rebind-account-sheet"
>
  {#if account}
    <div class="space-y-4 pb-5">
      <!-- 1. 归属档案 -->
      <div class="space-y-2">
        <div class="text-[12px] font-semibold" style="color: var(--ink-muted);">归属档案</div>
        <div class="grid grid-cols-2 gap-2">
          {#each vaultStore.profiles as prof (prof.id)}
            <button
              type="button"
              class="touch-target rounded-2xl border px-3 text-[13px] font-semibold m3-press"
              style="
                background-color: {selectedProfileId === prof.id ? 'var(--accent-soft)' : 'var(--surface-elevated)'};
                border-color: {selectedProfileId === prof.id ? 'var(--accent)' : 'var(--hairline)'};
                color: {selectedProfileId === prof.id ? 'var(--accent)' : 'var(--ink)'};
              "
              onclick={() => {
                selectedProfileId = prof.id;
                triggerHaptic("tick");
              }}
              data-rebind-profile={prof.id}
            >
              {prof.name}
            </button>
          {/each}
        </div>
      </div>

      <!-- 2. 绑定扣款卡 -->
      <div class="space-y-2">
        <div class="text-[12px] font-semibold" style="color: var(--ink-muted);">绑定扣款卡</div>
        <div class="space-y-1.5">
          {#each mobileAssetsStore.cards as card (card.id)}
            <button
              type="button"
              class="w-full touch-target justify-between px-3.5 rounded-2xl border text-[13px] font-semibold m3-press"
              style="
                background-color: {selectedCardId === card.id ? 'var(--accent-soft)' : 'var(--surface-elevated)'};
                border-color: {selectedCardId === card.id ? 'var(--accent)' : card.status === 'expired' ? 'var(--err)' : 'var(--hairline)'};
                color: {selectedCardId === card.id ? 'var(--accent)' : 'var(--ink)'};
              "
              onclick={() => {
                selectedCardId = card.id;
                triggerHaptic("tick");
              }}
              data-rebind-card={card.id}
            >
              <span>{card.bankName}</span>
              <span class="mono text-[12px]">
                •••• {card.tail4}{card.status === "expired" ? "（已过期）" : ""}
              </span>
            </button>
          {/each}
        </div>
      </div>

      <!-- 3. 生命周期状态 -->
      <div class="space-y-2">
        <div class="text-[12px] font-semibold" style="color: var(--ink-muted);">生命周期状态</div>
        <div class="grid grid-cols-2 gap-2">
          {#each STATUS_OPTS as st (st.id)}
            <button
              type="button"
              class="touch-target rounded-2xl border px-3 text-[12.5px] font-semibold m3-press"
              style="
                background-color: {selectedStatus === st.id ? (st.danger ? 'var(--err-soft)' : 'var(--accent-soft)') : 'var(--surface-elevated)'};
                border-color: {selectedStatus === st.id ? (st.danger ? 'var(--err)' : 'var(--accent)') : 'var(--hairline)'};
                color: {selectedStatus === st.id ? (st.danger ? 'var(--err)' : 'var(--accent)') : 'var(--ink)'};
              "
              onclick={() => {
                selectedStatus = st.id;
                triggerHaptic("tick");
              }}
              data-rebind-status={st.id}
            >
              {st.label}
            </button>
          {/each}
        </div>
      </div>

      <!-- 确认区：破坏性状态走机械滑轨确认 -->
      {#if isDestructiveTransition}
        <DetentSlideConfirm
          label="右滑确认归档 / 标记注销"
          confirmedLabel="已确认状态变更"
          onConfirm={commitRebind}
        />
      {:else}
        <button
          type="button"
          class="touch-target w-full rounded-2xl text-[14px] font-semibold m3-press"
          style="background-color: var(--accent); color: var(--accent-ink);"
          onclick={commitRebind}
          data-rebind-confirm-btn
        >
          确认改绑（写入历史并可撤销）
        </button>
      {/if}
    </div>
  {/if}
</DetentSheet>
