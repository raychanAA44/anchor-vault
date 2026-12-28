<script lang="ts">
  import DetentSheet from "@mobile/primitives/DetentSheet.svelte";
  import RecoveryKitBody from "@mobile/vault/RecoveryKitBody.svelte";
  import { getPlatformSpec } from "@shared/registry/platformRegistry";
  import {
    RECOVERY_ARTIFACT_META,
    resolvePlatformPolicyDefaults,
  } from "@shared/registry/platformPolicies";
  import { vaultStore } from "@shared/stores/vaultStore.svelte";
  import { mobileState, closeTopSheet } from "@mobile/stores/mobileState.svelte";

  const isOpen = $derived(mobileState.sheetStack.at(-1) === "recovery_kit");
  const account = $derived(
    vaultStore.quickAccounts.find((a) => a.id === mobileState.recoveryAccountId) ?? null,
  );
  const spec = $derived(account ? getPlatformSpec(account.platform_id) : undefined);
  const policy = $derived(spec ? resolvePlatformPolicyDefaults(spec) : null);
  const artifact = $derived(policy?.recovery_artifact ?? "backup_codes_8");
</script>

<DetentSheet
  open={isOpen && Boolean(account)}
  title={account ? `找回与支持包 · ${account.display_name}` : "找回与支持包"}
  subtitle={`2026 找回凭据形态：${RECOVERY_ARTIFACT_META[artifact]?.zh ?? artifact}`}
  mode="tray"
  onClose={() => closeTopSheet()}
  testId="recovery-kit-sheet"
>
  {#if account}
    <RecoveryKitBody {account} onClose={() => closeTopSheet()} />
  {/if}
</DetentSheet>
