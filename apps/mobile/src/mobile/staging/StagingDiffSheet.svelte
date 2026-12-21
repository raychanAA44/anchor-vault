<script lang="ts">
  import DetentSheet from "@mobile/primitives/DetentSheet.svelte";
  import DetentSlideConfirm from "@mobile/primitives/DetentSlideConfirm.svelte";
  import MobileBrandBadge from "@mobile/primitives/MobileBrandBadge.svelte";
  import {
    mobileAssetsStore,
    applyStagingDecision,
    acceptAllStagingItems,
  } from "@mobile/stores/mobileAssetsStore.svelte";
  import {
    mobileState,
    closeTopSheet,
    showMobileToast,
  } from "@mobile/stores/mobileState.svelte";
  import { syncPhysicsAuditTelemetry, triggerHaptic } from "@mobile/native/androidBridge";
  import {
    EquilibriumSweep,
    beginGestureBudget,
    dispatchBehavior,
    recordMotionChannel,
  } from "@anchor/shared-ui";

  const isOpen = $derived(mobileState.sheetStack.at(-1) === "staging_diff");
  const items = $derived(mobileAssetsStore.stagingItems);

  function decideOne(id: string, decision: "keep_local" | "accept_remote"): void {
    const resolved = applyStagingDecision(id, decision);
    if (!resolved) return;
    triggerHaptic("click");
    showMobileToast(
      decision === "accept_remote"
        ? `已采用远端变更：${resolved.platformName}`
        : `已保留本机版本：${resolved.platformName}`,
      decision === "accept_remote" ? "success" : "default",
      2200,
    );
    if (mobileAssetsStore.stagingItems.length === 0) {
      closeTopSheet();
    }
  }

  function handleBatchApprove(): void {
    const count = acceptAllStagingItems();
    const gid = beginGestureBudget("mobile:staging:merge");
    dispatchBehavior("resolve", {
      gestureId: gid,
      target: "staging-batch-merge",
    });
    recordMotionChannel(gid, "secondary", "reveal");
    syncPhysicsAuditTelemetry();
    closeTopSheet();
    showMobileToast(`已批量核准并合并 ${count} 项待审变更`, "success", 2600);
  }
</script>

<DetentSheet
  open={isOpen}
  title="待审变更 · 单列块状 Diff"
  subtitle="窄屏纵向逐项核对 · 旧值删除线 / 新值高亮 · 滑轨批量合入"
  initialDetent={92}
  onClose={() => closeTopSheet()}
  testId="staging-diff-sheet"
>
  <div class="space-y-3.5 pb-6" data-staging-diff-body data-staging-count={String(items.length)}>
    {#if items.length === 0}
      <div
        class="rounded-2xl border p-6 text-center space-y-2"
        style="background-color: var(--surface-elevated); border-color: var(--hairline);"
        data-staging-empty
      >
        <div class="relative overflow-hidden rounded-xl py-1 text-[14px] font-semibold" style="color: var(--ok);">
          <EquilibriumSweep active={true} triggerKey="staging-cleared" theme={mobileState.theme} />
          <span>全部待审变更已核准清空</span>
        </div>
        <div class="text-[12px]" style="color: var(--ink-muted);">
          本机金库数据已与核准结果同步一致
        </div>
      </div>
    {:else}
      {#each items as item (item.id)}
        <article
          class="rounded-[22px] border p-3.5 space-y-3 specular-card"
          style="background-color: var(--surface-elevated); border-color: var(--hairline-strong);"
          data-staging-card={item.id}
        >
          <div class="flex items-start justify-between gap-2">
            <div class="flex items-center gap-2.5 min-w-0">
              <MobileBrandBadge platformId={item.platformId} size="md" />
              <div class="min-w-0">
                <div class="text-[14px] font-bold truncate">{item.platformName}</div>
                <div class="text-[12px] truncate" style="color: var(--ink-muted);">
                  {item.sourceLabel} · {item.summary}
                </div>
              </div>
            </div>
            <span
              class="rounded-md px-2 py-0.5 text-[12px] font-semibold shrink-0"
              style="background-color: var(--accent-soft); color: var(--accent);"
            >
              {item.kind === "new_account" ? "新增" : "变更"}
            </span>
          </div>

          <!-- 纵向单列块状 Diff（绝不做左右双栏挤压） -->
          <div class="space-y-2">
            {#each item.fields as f (f.key)}
              <div
                class="rounded-xl border p-2.5 space-y-1.5"
                style="background-color: var(--surface); border-color: var(--hairline);"
              >
                <div class="text-[12px] font-semibold" style="color: var(--ink-muted);">{f.label}</div>
                <div
                  class="rounded-lg px-2.5 py-1 text-[12px] line-through"
                  style="background-color: var(--err-soft); color: var(--err);"
                  data-diff-old
                >
                  − {f.oldValue}
                </div>
                <div
                  class="rounded-lg px-2.5 py-1 text-[12px] font-semibold"
                  style="background-color: var(--ok-soft); color: var(--ok);"
                  data-diff-new
                >
                  + {f.newValue}
                </div>
              </div>
            {/each}
          </div>

          <!-- 单卡裁决双钮 -->
          <div class="grid grid-cols-2 gap-2 pt-1">
            <button
              type="button"
              class="touch-target rounded-xl border text-[12.5px] font-semibold m3-press"
              style="background-color: var(--surface); border-color: var(--hairline-strong); color: var(--ink);"
              onclick={() => decideOne(item.id, "keep_local")}
              data-staging-keep={item.id}
            >
              保留本机
            </button>
            <button
              type="button"
              class="touch-target rounded-xl text-[12.5px] font-semibold m3-press"
              style="background-color: var(--accent); color: var(--accent-ink);"
              onclick={() => decideOne(item.id, "accept_remote")}
              data-staging-accept={item.id}
            >
              采用远端
            </button>
          </div>
        </article>
      {/each}

      <!-- 底部滑轨批量合并确认 -->
      <div class="pt-1" data-staging-slide-all>
        <DetentSlideConfirm
          label="右滑批量采用全部待审变更"
          confirmedLabel="已全部核准合入"
          onConfirm={handleBatchApprove}
        />
      </div>
    {/if}
  </div>
</DetentSheet>
