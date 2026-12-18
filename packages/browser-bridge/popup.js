const $=(id)=>document.getElementById(id),badge=$("statusBadge"),domRow=$("domainRow"),banner=$("banner"),wakeWrap=$("wakeWrap"),wakeBtn=$("wakeBtn"),list=$("list"),pairIn=$("pairIn"),pairBtn=$("pairBtn"),pairClr=$("pairClr");
const PK="bridge_pair_secret";
let dom=null;
const setBanner=(k,t)=>{banner.className=k?`banner show ${k}`:"banner";banner.textContent=t||"";};
const setWake=(on,lbl)=>{wakeWrap.className=on?"wake-wrap show":"wake-wrap";if(lbl)wakeBtn.textContent=lbl;};
const sendRt=(m)=>new Promise((res)=>chrome.runtime.sendMessage(m,(r)=>res(chrome.runtime.lastError?{ok:false,error:{code:"storage",message:chrome.runtime.lastError.message}}:r||{ok:false,error:{code:"storage",message:"Empty response"}})));
const unpair=(e)=>Boolean(e)&&String(e.message||"").includes("NATIVE_BRIDGE_UNPAIRED");
const fmtErr=(e)=>!e?"桌面桥接未响应，请先一键注册":unpair(e)?"未配对：请粘贴配对码并点配对":e.code==="crypto_locked"?"金库已锁定：请唤醒桌面端并解锁。":e.code==="validation_failed"&&String(e.detail||"").includes("PRIVACY_MASK")?"公共防窥模式已开启：已屏蔽明文与快捷填充。":e.message||e.code||"请求被安全策略拦截";
const el=(tag,cls,txt)=>{const n=document.createElement(tag);if(cls)n.className=cls;if(txt!=null)n.textContent=txt;return n;};
function render(items,mask,unsup){
list.textContent="";
if(unsup||!items?.length)return void list.appendChild(el("div","empty",unsup?"当前标签页非受支持的网页域名":"当前域名未匹配到受管账号"));
for(const it of items){
const row=el("div","item"),meta=el("div","meta"),title=el("div","title",it.title||it.alias_l0||it.entity_id);
if(it.has_totp)title.appendChild(el("span","totp-pill","TOTP"));
meta.append(title,el("div","sub",[it.username_display,it.alias_l0].filter(Boolean).join(" · ")||it.domain));
const btn=el("button","fill-btn","单次填充");btn.type="button";btn.disabled=Boolean(mask);
btn.addEventListener("click",async()=>{
if(!dom)return;btn.disabled=true;setBanner("","");
const r=await sendRt({type:"bridge:request_fill",entityId:it.entity_id,domain:dom});btn.disabled=false;
if(!r.ok)return setBanner("err",fmtErr(r.error));
if(r.status==="confirmation_required")return setBanner("ok",r.message||"高危域需在桌面端二次确认");
setBanner("ok",`${r.injected?"已注入当前页面表单":"已获批单次填充凭据"}（${r.fill?.domain||dom}）${r.fill?.totp_code?` · 6位动态码 ${r.fill.totp_code}`:""}`);});
row.append(meta,btn);list.appendChild(row);}}
async function bgReset(){try{await sendRt({type:"bridge:auth_reset"});}catch{}}
pairBtn.addEventListener("click",async()=>{
const v=pairIn.value.trim().toLowerCase();
if(!/^[0-9a-f]{64}$/.test(v))return setBanner("err","配对码需为 64 位十六进制");
pairIn.value="";try{await chrome.storage.local.set({[PK]:v});}catch{}
await bgReset();setBanner("ok","配对码已保存");refresh();});
pairClr.addEventListener("click",async()=>{try{await chrome.storage.local.remove(PK);}catch{}await bgReset();setBanner("ok","已清除配对码");refresh();});
wakeBtn.addEventListener("click",async()=>{wakeBtn.disabled=true;const r=await sendRt({type:"bridge:wake_desktop",reason:"extension_popup"});wakeBtn.disabled=false;setBanner(r.ok?"ok":"err",r.ok?r.message||"已唤醒 Anchor Vault 桌面端，解锁后请重新打开扩展":fmtErr(r.error));});
async function refresh(){
const r=await sendRt({type:"bridge:query_active_tab"});dom=r.domain||null;
domRow.textContent=dom?`Domain: ${dom}`:"Domain: (unsupported tab)";
if(!r.ok&&(r.status==="unpaired"||unpair(r.error))){badge.textContent="UNPAIRED";setWake(false);setBanner("err","未配对：请在桌面端注册后粘贴配对码并点配对");return render([],true,false);}
const states={desktop_offline:["OFFLINE","启动 Anchor Vault 桌面端",r.message||fmtErr(r.error)],vault_locked:["LOCKED","唤醒桌面端并解锁",r.message||"金库已锁定，请唤醒桌面端解锁"]};
const st=!r.ok?"desktop_offline":r.status;
if(states[st]){const[b,w,m]=states[st];badge.textContent=b;setBanner("err",m);setWake(true,w);return render([],true,false);}
if(st==="privacy_mask_full"||r.masking_mode==="full"){badge.textContent="FULL MASK";setWake(true,"前往桌面端解除防窥");setBanner("err","公共防窥模式已开启：已屏蔽明文与快捷填充。");return render(r.items||[],true,Boolean(r.unsupported_tab));}
badge.textContent="READY";setWake(false);setBanner("","");render(r.items||[],false,Boolean(r.unsupported_tab));}
refresh();
