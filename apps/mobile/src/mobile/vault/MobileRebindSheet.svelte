<script lang="ts">
  import DetentSheet from "@mobile/primitives/DetentSheet.svelte";
  import RebindFormBody from "@mobile/vault/RebindFormBody.svelte";
  import { vaultStore } from "@shared/stores/vaultStore.svelte";
  import { mobileState, closeTopSheet } from "@mobile/stores/mobileState.svelte";

  const isOpen = $derived(mobileState.sheetStack.at(-1) === "rebind_account");
  const account = $derived(
    vaultStore.quickAccounts.find((a) => a.id === mobileState.rebindAccountId) ?? null,
  );
</script>

<DetentSheet
  open={isOpen && Boolean(account)}
  title={account ? `单手改绑 · ${account.display_name}` : "单手关联改绑"}
  subtitle="切换归属档案、绑定扣款卡或变更 7 态生命周期（支持撤销）"
  mode="tray"
  onClose={() => closeTopSheet()}
  testId="rebind-account-sheet"
>
  {#if account}
    <RebindFormBody {account} onDone={() => closeTopSheet()} onCancel={() => closeTopSheet()} />
  {/if}
</DetentSheet>
