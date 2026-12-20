const $=(id)=>document.getElementById(id),bdg=$("bdg"),dr=$("dr"),bnr=$("bnr"),ww=$("ww"),wb=$("wb"),list=$("list"),pi=$("pi"),pb=$("pb"),pc=$("pc");
const PK="bridge_pair_secret";
let dom=null;
const setBn=(k,t)=>{bnr.className=k?`bn show ${k}`:"bn";bnr.textContent=t||"";};
const setWk=(on,lbl)=>{ww.className=on?"ww show":"ww";if(lbl)wb.textContent=lbl;};
const send=(m)=>new Promise((res)=>chrome.runtime.sendMessage(m,(r)=>res(chrome.runtime.lastError?{ok:false,error:{code:"storage",message:chrome.runtime.lastError.message}}:r||{ok:false,error:{code:"storage",message:"Empty response"}})));
const unpair=(e)=>Boolean(e)&&String(e.message||"").includes("NATIVE_BRIDGE_UNPAIRED");
const fmtE=(e)=>!e?"桌面桥接未响应，请先一键注册":unpair(e)?"未配对：请粘贴配对码并点配对":e.code==="crypto_locked"?"金库已锁定：请唤醒桌面端并解锁。":e.code==="validation_failed"&&String(e.detail||"").includes("PRIVACY_MASK")?"公共防窥模式已开启：已屏蔽明文与快捷填充。":e.message||e.code||"请求被安全策略拦截";
const el=(tag,cls,txt)=>{const n=document.createElement(tag);if(cls)n.className=cls;if(txt!=null)n.textContent=txt;return n;};
function draw(L,mask,unsup){
list.textContent="";
if(unsup||!L?.length)return void list.appendChild(el("div","empty",unsup?"当前标签页非受支持的网页域名":"当前域名未匹配到受管账号"));
for(const it of L){
const row=el("div","item"),meta=el("div","meta"),title=el("div","title",it.title||it.alias_l0||it.entity_id);
if(it.has_totp)title.appendChild(el("span","tp","TOTP"));
meta.append(title,el("div","sub",[it.username_display,it.alias_l0].filter(Boolean).join(" · ")||it.domain));
const btn=el("button","fb","单次填充");btn.type="button";btn.disabled=Boolean(mask);
btn.addEventListener("click",async()=>{
if(!dom)return;btn.disabled=true;setBn("","");
const r=await send({type:"bridge:request_fill",entityId:it.entity_id,domain:dom});btn.disabled=false;
if(!r.ok)return setBn("err",fmtE(r.error));
if(r.status==="confirmation_required")return setBn("ok",r.message||"高危域需在桌面端二次确认");
setBn("ok",`${r.injected?"已注入当前页面表单":"已获批单次填充凭据"}（${r.fill?.domain||dom}）${r.fill?.totp_code?` · 6位动态码 ${r.fill.totp_code}`:""}`);});
row.append(meta,btn);list.appendChild(row);}}
async function bgReset(){try{await send({type:"bridge:auth_reset"});}catch{}}
pb.addEventListener("click",async()=>{
const v=pi.value.trim().toLowerCase();
if(!/^[0-9a-f]{64}$/.test(v))return setBn("err","配对码需为 64 位十六进制");
pi.value="";try{await chrome.storage.local.set({[PK]:v});}catch{}
await bgReset();setBn("ok","配对码已保存");load();});
pc.addEventListener("click",async()=>{try{await chrome.storage.local.remove(PK);}catch{}await bgReset();setBn("ok","已清除配对码");load();});
wb.addEventListener("click",async()=>{wb.disabled=true;const r=await send({type:"bridge:wake_desktop",reason:"extension_popup"});wb.disabled=false;setBn(r.ok?"ok":"err",r.ok?r.message||"已唤醒 Anchor Vault 桌面端，解锁后请重新打开扩展":fmtE(r.error));});
async function load(){
const r=await send({type:"bridge:query_active_tab"});dom=r.domain||null;
dr.textContent=dom?`Domain: ${dom}`:"Domain: (unsupported tab)";
if(!r.ok&&(r.status==="unpaired"||unpair(r.error))){bdg.textContent="UNPAIRED";setWk(false);setBn("err","未配对：请在桌面端注册后粘贴配对码并点配对");return draw([],true,false);}
const states={desktop_offline:["OFFLINE","启动 Anchor Vault 桌面端",r.message||fmtE(r.error)],vault_locked:["LOCKED","唤醒桌面端并解锁",r.message||"金库已锁定，请唤醒桌面端解锁"]};
const st=!r.ok?"desktop_offline":r.status;
if(states[st]){const[b,w,m]=states[st];bdg.textContent=b;setBn("err",m);setWk(true,w);return draw([],true,false);}
if(st==="privacy_mask_full"||r.masking_mode==="full"){bdg.textContent="FULL MASK";setWk(true,"前往桌面端解除防窥");setBn("err","公共防窥模式已开启：已屏蔽明文与快捷填充。");return draw(r.items||[],true,Boolean(r.unsupported_tab));}
bdg.textContent="READY";setWk(false);setBn("","");draw(r.items||[],false,Boolean(r.unsupported_tab));}
load();
