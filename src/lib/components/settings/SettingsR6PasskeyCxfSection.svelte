<!-- R6 设置：Passkey 托管 -->
<script lang="ts">
import { onDestroy, untrack } from "svelte";
import { appState } from "../../stores/appState.svelte";
import { navigationStore, openImportWizard } from "../../stores/navigationStore.svelte";
import { hasTauriRuntime } from "../../stores/vaultStore.svelte";
import { extractR6ErrorMessage as r6Err, passkeyCreate, passkeyDelete, passkeyList, passkeySignAssertion, R6_PREVIEW_HINT } from "../../ipc/r6Bridge";
import type { PasskeyAssertionDto, PasskeyDto } from "../../generated/ipcTypes";
import AnchoredSelect from "../shared/AnchoredSelect.svelte";
const zh = $derived(appState.lang === "zh");
const preview = $derived(!hasTauriRuntime());
const fullMask = $derived(appState.maskingMode === "full" || appState.mask);
let open = $state(false), busy = $state(false), err = $state<string | null>(null), ok = $state<string | null>(null);
let items = $state<PasskeyDto[]>([]), filter = $state(""), eId = $state(""), rpId = $state(""), rpName = $state(""), user = $state(""), alg = $state(-7), trans = $state("internal");
let del = $state<string | null>(null), origin = $state(""), challenge = $state(""), sig = $state<PasskeyAssertionDto | null>(null);
$effect(() => { if (appState.locked) { sig = null; challenge = ""; items = []; del = null; err = null; ok = null; } });
$effect(() => {
  if (navigationStore.activeDrawer === "settings" && navigationStore.settingsFocusSection === "r6-passkey-cxf" && !appState.locked) {
    untrack(() => { if (!open) { open = true; if (items.length === 0 && !preview) void load(); } });
  }
});
onDestroy(() => { sig = null; challenge = ""; });
function toggle(): void { open = !open; if (!open) { sig = null; challenge = ""; } if (open && items.length === 0 && !preview) void load(); }
async function guard(msg: string, fn: () => Promise<void>): Promise<void> {
  busy = true; err = null;
  try { await fn(); } catch (raw) { err = r6Err(raw, msg); } finally { busy = false; }
}
async function load(): Promise<void> {
  err = null;
  try { items = await passkeyList(filter.trim() ? { rp_id: filter.trim() } : {}); }
  catch (raw) { err = r6Err(raw, zh ? "加载失败" : "Load failed"); }
}
async function create(): Promise<void> {
  if (busy) return;
  if (!rpId.trim() || !rpName.trim() || !user.trim()) { err = zh ? "请填 rp_id / 名称 / 用户名" : "Enter rp_id, name, user"; return; }
  ok = null;
  await guard(zh ? "新建失败" : "Create failed", async () => {
    const c = await passkeyCreate({ entity_id: eId.trim() || undefined, rp_id: rpId.trim(), rp_name: rpName.trim(), user_name: user.trim(), cose_alg: alg, transports: trans.split(",").map((s) => s.trim()).filter(Boolean) });
    ok = (zh ? "已托管 · " : "Hosted · ") + c.user_name;
    await load();
  });
}
async function sign(item: PasskeyDto): Promise<void> {
  if (busy) return;
  if (!origin.trim() || !challenge.trim()) { err = zh ? "请填来源与挑战值" : "Enter origin and challenge"; return; }
  await guard(zh ? "签名失败" : "Sign failed", async () => {
    sig = await passkeySignAssertion({ passkey_id: item.id, origin: origin.trim(), rp_id: item.rp_id, challenge: challenge.trim() });
    challenge = "";
    ok = (zh ? "已签名 · " : "Signed · ") + sig.sign_count;
    await load();
  });
}
async function remove(id: string): Promise<void> {
  if (busy) return;
  await guard(zh ? "删除失败" : "Delete failed", async () => {
    await passkeyDelete({ passkey_id: id });
    del = null; ok = zh ? "已删除" : "Deleted";
    await load();
  });
}
</script>
<section class="s" data-section="r6-passkey-cxf">
<button class="h" onclick={toggle} aria-expanded={open}>
<span class="t">{zh ? "通行密钥" : "Passkeys"}</span>
<span class="g">{open ? "—" : "+"}</span>
</button>
{#if open}
<div class="b">
{#if preview}<div class="hint">{R6_PREVIEW_HINT}</div>{/if}
{#if fullMask}<div class="hint">{zh ? "全防窥" : "Masked"}</div>{/if}
{#if err}<div class="err" role="alert">{err}</div>{/if}
{#if ok}<div class="hint">{ok}</div>{/if}
<div class="row">
<input class="in" bind:value={filter} placeholder="rp_id" />
<button class="btn btn-xs" onclick={() => void load()} disabled={busy || preview}>{zh ? "刷新" : "Refresh"}</button>
</div>
{#if items.length === 0}
<div class="hint">{zh ? "暂无" : "None"}</div>
{:else}
{#each items as item (item.id)}
<div class="it">
<div class="itl">
<span class="bdg">{item.cose_alg === -7 ? "ES256" : "Ed25519"}</span>
<span class="main">{item.rp_name} · {item.user_name}</span>
</div>
<div class="meta">{item.rp_id} · {item.sign_count} · {item.last_used_at ? new Date(item.last_used_at).toLocaleDateString() : "—"}</div>
<div class="act">
<button class="btn btn-xs" onclick={() => void sign(item)} disabled={busy || preview || fullMask}>{zh ? "签名验证" : "Sign"}</button>
{#if del === item.id}
<button class="btn btn-xs btn-gold" onclick={() => void remove(item.id)} disabled={busy}>{zh ? "确认删除" : "Confirm delete"}</button>
<button class="btn btn-xs" onclick={() => (del = null)}>{zh ? "取消" : "Cancel"}</button>
{:else}
<button class="btn btn-xs" onclick={() => (del = item.id)} disabled={preview}>{zh ? "删除" : "Delete"}</button>
{/if}
</div>
</div>
{/each}
{/if}
{#if sig}<div class="meta">{zh ? "签名" : "Sig"} · {sig.signature_b64u.slice(0, 24)}… · {sig.sign_count}</div>{/if}
<label class="fld">
<span>{zh ? "来源/挑战" : "Origin/Challenge"}</span>
<div class="row">
<input class="in" bind:value={origin} placeholder="origin" />
<input class="in" bind:value={challenge} placeholder="challenge" />
</div>
</label>
<label class="fld">
<span>{zh ? "新建" : "New"}</span>
<div class="grid">
<input class="in" bind:value={rpId} placeholder="rp_id" />
<input class="in" bind:value={rpName} placeholder="rp_name" />
<input class="in" bind:value={user} placeholder="user_name" />
<input class="in" bind:value={eId} placeholder="entity_id" />
<AnchoredSelect
  class="in"
  size="sm"
  options={[{ value: "-7", label: "ES256" }, { value: "-8", label: "Ed25519" }]}
  value={String(alg)}
  onchange={(v) => { alg = Number(v); }}
  ariaLabel="COSE algorithm"
/>
<input class="in" bind:value={trans} placeholder="transports (csv)" />
</div>
</label>
<div class="act"><button class="btn btn-xs btn-gold" onclick={() => void create()} disabled={busy || preview}>{zh ? "新建" : "Create"}</button></div>
<div class="row jump">
<span class="hint">{zh ? "CXF → 导入向导" : "CXF → Import Wizard"}</span>
<button class="btn btn-xs" onclick={() => openImportWizard({ tab: "cxf", cxfDirection: "export" })} disabled={preview || fullMask}>{zh ? "CXF 导出" : "CXF export"}</button>
<button class="btn btn-xs" onclick={() => openImportWizard({ tab: "cxf", cxfDirection: "import" })} disabled={preview}>{zh ? "CXF 导入" : "CXF import"}</button>
</div>
</div>
{/if}
</section>
<style>
.s{display:flex;flex-direction:column;gap:8px;padding-bottom:14px;border-bottom:1px solid var(--l-1)}
.h{display:flex;justify-content:space-between;align-items:center;width:100%;border:0;border-radius:8px;background:none;padding:6px 8px;cursor:pointer}
.t{font-weight:600;font-size:13.5px;font-family:var(--font-serif);color:var(--t-1)}
.g{font-size:11.5px;color:var(--t-4)}
.b{display:flex;flex-direction:column;gap:8px}
.hint,.err,.meta{font-size:11.5px;color:var(--t-4);line-height:1.45;overflow-wrap:anywhere}
.err{color:var(--err)}
.row{display:flex;gap:6px;flex-wrap:wrap}
.row .in{flex:1;min-width:0}
.jump{align-items:center;padding-top:6px;border-top:1px solid var(--l-1)}
.jump .hint{flex:1;min-width:0}
.grid{display:grid;grid-template-columns:1fr 1fr;gap:6px}
.fld{display:flex;flex-direction:column;gap:4px;font-size:11.5px;color:var(--t-3)}
.in{border:1px solid transparent;border-radius:7px;background:var(--bg-in);color:var(--t-1);font-size:12px;padding:6px 10px;outline:0;min-height:32px;min-width:0}
.in:focus{border-color:var(--gold)}
.act{display:flex;gap:6px;flex-wrap:wrap}
.act .btn{border-radius:7px;height:28px;padding:0 11px}
.it{display:flex;flex-direction:column;padding:7px 0;border-top:1px solid var(--l-1)}
.itl{display:flex;align-items:center;gap:8px}
.bdg{font-size:11px;color:var(--gold);background:var(--act);padding:2px 7px;border-radius:6px}
.main{font-size:12.5px;color:var(--t-1);flex:1;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
</style>
