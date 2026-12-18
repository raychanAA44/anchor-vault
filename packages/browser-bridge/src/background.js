import * as P from "./protocol.js";
let port=null,seq=1,offline=false,watch=null,authed=false,authing=null;
const pending=new Map(),grants=new Map(),SK="bridge_pair_secret",TTL=10000;
const err=(c,m)=>({ok:false,error:{code:c,message:m}}),unp=()=>({ok:false,status:"unpaired",error:{code:"forbidden",message:"NATIVE_BRIDGE_UNPAIRED"}});
const stopW=()=>{if(watch){watch.on=false;watch=null;}};
const dropP=()=>{authed=false;if(port){try{port.disconnect();}catch{}port=null;}};
const failAll=(c,m)=>{for(const[,e]of pending){clearTimeout(e.t);e.r(err(c,m));}pending.clear();};
const curTab=async(cur=true)=>(await chrome.tabs.query(cur?{active:true,currentWindow:true}:{active:true,lastFocusedWindow:true}))?.[0];
const wipe=(a)=>{if(a)a.username=a.password=a.totp_code="";};
const dropGrant=(id)=>{const g=grants.get(id);if(g){grants.delete(id);wipe(g);}};
const hex=(b)=>Array.from(new Uint8Array(b),(x)=>x.toString(16).padStart(2,"0")).join("");
function getPort(){
if(port)return port;
const p=chrome.runtime.connectNative(P.NATIVE_HOST_NAME);
p.onMessage.addListener((res)=>{
const id=res?.req_id?String(res.req_id):null;
if(res?.status==="desktop_offline"){offline=true;stopW();}else if(res?.ok)offline=false;
if(id&&pending.has(id)){const e=pending.get(id);pending.delete(id);clearTimeout(e.t);const rc=P.validateResponse(res);e.r(rc.valid?res:err("validation_failed",rc.reason));}});
p.onDisconnect.addListener(()=>{port=null;authed=false;offline=true;stopW();failAll("storage",chrome.runtime.lastError?.message||"Disconnected");});
return(port=p);}
async function hmacHex(secHex,msg){
const raw=new Uint8Array(secHex.match(/../g).map((h)=>parseInt(h,16)));
const key=await crypto.subtle.importKey("raw",raw,{name:"HMAC",hash:"SHA-256"},false,["sign"]);
raw.fill(0);
return hex(await crypto.subtle.sign("HMAC",key,new TextEncoder().encode(msg)));}
async function getSecret(){
try{const o=await chrome.storage.local.get(SK),s=typeof o?.[SK]==="string"?o[SK].trim().toLowerCase():"";return /^[0-9a-f]{64}$/.test(s)?s:"";}catch{return "";}}
function sendRaw(payload,ms=8000){
const ck=P.validateRequest(payload);
if(!ck.valid)return Promise.resolve(err("invalid_argument",ck.reason));
try{P.encodeNativeFrame(payload);}catch(e){return Promise.resolve(err("validation_failed",String(e.message||e)));}
return new Promise((r)=>{
let p;try{p=getPort();}catch(e){offline=true;return r(err("storage",String(e?.message||e||"Host unavailable")));}
const id=String(seq++),t=setTimeout(()=>{if(pending.delete(id))r(err("timeout","Timeout"));},ms);
pending.set(id,{r,t});
try{p.postMessage({...payload,req_id:id});}catch(e){pending.delete(id);clearTimeout(t);dropP();offline=true;r(err("storage",String(e?.message||e||"Post failed")));}});}
async function ensureAuth(){
if(authed)return null;
if(authing)return authing;
authing=(async()=>{
const sec=await getSecret();
if(!sec)return unp();
const ch=await sendRaw(P.buildAuthChallengeRequest());
if(!ch.ok)return ch;
let proof;try{proof=await hmacHex(sec,ch.nonce);}catch{return err("validation_failed","HMAC_FAILED");}
const vr=await sendRaw(P.buildAuthVerifyRequest(proof));
if(!vr.ok)return vr;
authed=true;return null;})();
try{return await authing;}finally{authing=null;}}
async function sendN(payload,ms=8000){
if(P.SENSITIVE_OPS.has(payload?.op)){const gate=await ensureAuth();if(gate)return gate;}
return sendRaw(payload,ms);}
async function sendTab(tabId,m){
try{return await chrome.tabs.sendMessage(tabId,m,{frameId:0});}catch{
if(!chrome.scripting?.executeScript)return null;
try{await chrome.scripting.executeScript({target:{tabId},files:["src/content.js"]});return await chrome.tabs.sendMessage(tabId,m,{frameId:0});}catch{return null;}}}
async function confirmGrant(msg,sender){
const g=typeof msg?.grant==="string"?grants.get(msg.grant):null;
if(!g)return false;
grants.delete(msg.grant);
try{
if(sender?.id!==chrome.runtime.id||!sender.tab?.id||(sender.frameId??0)!==0)return false;
if(sender.tab.id!==g.tabId||(g.windowId!=null&&sender.tab.windowId!==g.windowId))return false;
if(Date.now()>g.exp)return false;
const tab=await curTab(true),cur=P.httpsSite(tab?.url||"");
if(!tab?.id||tab.id!==g.tabId||tab.active!==true)return false;
if(g.windowId!=null&&tab.windowId!==g.windowId)return false;
if(!cur||cur.origin!==g.origin||cur.etld1!==g.etld1)return false;
return{ok:true,username:g.username||"",password:g.password||"",totp_code:g.totp_code||""};}catch{return false;}finally{wipe(g);}}
async function deliver(tabId,af,domain,origin){
let gid=null;
try{
const want=P.httpsSite(domain),cred=P.httpsSite(af?.domain);
if(!tabId||!af||!want||!cred||want.etld1!==cred.etld1||typeof origin!=="string")return null;
const tab=await curTab(true),cur=P.httpsSite(tab?.url||"");
if(!tab?.id||tab.id!==tabId||tab.active!==true||!cur||cur.origin!==origin||cur.etld1!==want.etld1)return null;
gid=crypto.randomUUID();
grants.set(gid,{tabId:tab.id,windowId:tab.windowId,origin:cur.origin,etld1:want.etld1,exp:Date.now()+TTL,username:af.username||"",password:af.password||"",totp_code:af.totp_code||""});
return await sendTab(tab.id,{type:"bridge:inject_fill",grant:gid,origin:cur.origin});}finally{wipe(af);if(gid)dropGrant(gid);}}
async function queryTab(){
const pr=await sendN(P.buildStatusProbeRequest()),tab=await curTab(true),info=P.httpsSite(tab?.url||"");
const d=info?.host||null,e=info?.etld1||null;
if(!pr.ok)return{ok:false,status:"desktop_offline",domain:d,etld1:e,error:pr.error};
if(pr.status!=="ready")return{ok:true,status:pr.status,locked:pr.locked,masking_mode:pr.masking_mode,message:pr.message,domain:d,etld1:e,items:[]};
if(!info)return{ok:true,status:"ready",domain:null,items:[],unsupported_tab:true};
if(tab?.id)await pushTab(tab);
const q=await sendN(P.buildQueryDomainRequest(d));
return q.ok?{...q,status:"ready",domain:d,etld1:e}:{...q,domain:d,etld1:e};}
async function execFill(entityId,domain){
const tab=await curTab(true),site=P.httpsSite(tab?.url||""),want=P.httpsSite(domain);
if(!tab?.id||tab.active!==true||!site||!want||site.etld1!==want.etld1)return err("forbidden","TAB_ORIGIN_MISMATCH");
const probe=await sendTab(tab.id,{type:"bridge:collect_probe",nonce:crypto.randomUUID()}),page=P.httpsSite(probe?.actual_url||"");
if(!probe||!page||page.origin!==site.origin||probe.is_https!==true||probe.is_top_frame!==true||probe.has_hidden_trap_fields===true||typeof probe.page_nonce!=="string"||!probe.page_nonce.trim())return err("forbidden","TAB_ORIGIN_MISMATCH");
let pr;try{pr=await sendN(P.buildPageProbeRequest(probe));}catch(e){return err("validation_failed",String(e?.message||e));}
if(!pr.ok)return pr;
let res;try{res=await sendN(P.buildRequestFillRequest(entityId,domain,site.origin,probe.page_nonce));}catch(e){return err("validation_failed",String(e?.message||e));}
if(!res.ok||res.status==="confirmation_required")return res;
if(!res.fill)return err("validation_failed","MISSING_FILL");
const fill=res.fill,r=await deliver(tab.id,fill,domain,site.origin);
if(!r||r.blocked)return err("forbidden","INJECTION_ORIGIN_MISMATCH");
return{ok:true,op:"request_fill",injected:Boolean(r.filledPass||r.filledUser||r.filledTotp),fill:{entity_id:fill.entity_id,domain:fill.domain}};}
async function startW(tabId,domain,origin){
if(!tabId||!domain||!origin||offline||(watch?.tabId===tabId&&watch?.domain===domain&&watch?.origin===origin&&watch.on))return;
stopW();
const w={tabId,domain,origin,on:true};watch=w;
while(w.on&&!offline){
const r=await sendN(P.buildPollAutofillRequest(domain,25000),28000);
if(!w.on)break;
if(r.ok&&r.autofill){const d=await deliver(tabId,r.autofill,domain,origin);delete r.autofill;if(!d||d.blocked){w.on=false;if(watch===w)watch=null;break;}continue;}
if(!r.ok||r.locked||r.status==="desktop_offline"){w.on=false;if(watch===w)watch=null;break;}}}
async function handleProbe(tid,probe){
if(!tid||!probe)return null;
let tab;try{tab=await chrome.tabs.get(tid);}catch{stopW();return null;}
const info=P.httpsSite(tab?.url||""),page=P.httpsSite(probe.actual_url||"");
if(!tab?.active||!info||!page||page.origin!==info.origin||probe.is_https!==true||probe.is_top_frame!==true){stopW();return null;}
const r=await sendN(P.buildPageProbeRequest(probe));
if(r.autofill){await deliver(tid,r.autofill,info.host,info.origin);delete r.autofill;}
if(r.ok&&!r.locked&&r.status!=="desktop_offline")startW(tid,info.host,info.origin);
return r;}
async function pushTab(tab){
const t=tab||(await curTab(false)),info=P.httpsSite(t?.url||"");
if(!t?.id||!info)return stopW();
if(offline)return;
try{const probe=await chrome.tabs.sendMessage(t.id,{type:"bridge:collect_probe",nonce:crypto.randomUUID()},{frameId:0});probe?.actual_url?await handleProbe(t.id,probe):stopW();}catch{stopW();}}
chrome.tabs.onActivated.addListener(async({tabId})=>{try{await pushTab(await chrome.tabs.get(tabId));}catch{stopW();}});
chrome.tabs.onUpdated.addListener((_id,info,tab)=>{if(info.status==="complete"&&tab?.active)pushTab(tab);});
chrome.runtime.onMessage.addListener((msg,sender,send)=>{
if(!msg||typeof msg.type!=="string")return false;
const t=msg.type,fromUi=sender?.id===chrome.runtime.id&&!sender.tab,fromTop=sender?.id===chrome.runtime.id&&Boolean(sender.tab?.id)&&(sender.frameId??0)===0;
const go=(p)=>(p.then(send),true);
if(t==="bridge:confirm_fill"){if(!fromTop){send(false);return false;}return go(confirmGrant(msg,sender));}
if(t==="bridge:content_probe"&&msg.probe){if(!fromTop){send(err("forbidden","Untrusted sender"));return false;}return(offline=false),go(handleProbe(sender.tab.id,msg.probe));}
if(!fromUi){send(err("forbidden","Untrusted sender"));return false;}
if(t==="bridge:auth_reset"){dropP();send({ok:true});return false;}
if(t==="bridge:ping")return(offline=false),go(sendN(P.buildPingRequest()));
if(t==="bridge:status_probe")return(offline=false),go(sendN(P.buildStatusProbeRequest()));
if(t==="bridge:wake_desktop")return(offline=false),go(sendN(P.buildWakeDesktopRequest(msg.reason||"browser_popup")));
if(t==="bridge:query_active_tab")return(offline=false),go(queryTab());
if(t==="bridge:poll_autofill")return go((async()=>{
const tab=await curTab(true),site=P.httpsSite(tab?.url||""),want=P.httpsSite(msg.domain);
if(!tab?.id||tab.active!==true||!site||!want||site.etld1!==want.etld1)return err("forbidden","TAB_ORIGIN_MISMATCH");
const r=await sendN(P.buildPollAutofillRequest(msg.domain));
if(r.ok&&r.autofill){const d=await deliver(tab.id,r.autofill,msg.domain,site.origin);delete r.autofill;if(!d||d.blocked)return err("forbidden","INJECTION_ORIGIN_MISMATCH");}
return r;})());
if(t==="bridge:request_fill")return go(execFill(msg.entityId,msg.domain));
send(err("forbidden","Unsupported bridge action"));
return false;});
