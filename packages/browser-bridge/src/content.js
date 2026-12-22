const OTP_RE=/otp|totp|2fa|mfa|passcode|verification|auth.?code/i,PWS='input[type="password"]';const so=()=>!!self.origin&&self.origin!=="null"&&window.isSecureContext===true;const vis=(el)=>{const cs=getComputedStyle(el),r=el.getBoundingClientRect();return cs.display!=="none"&&cs.visibility!=="hidden"&&parseFloat(cs.opacity||"1")>0&&r.width>0;};const si=(el)=>{const c=getComputedStyle(el),r=el.getBoundingClientRect(),h=document.elementsFromPoint?.(r.left+r.width/2,r.top+r.height/2)?.[0];return c.display!=="none"&&c.visibility==="visible"&&+(c.opacity||0)>=.9&&c.pointerEvents!=="none"&&r.width>0&&r.height>0&&r.left>=0&&r.top>=0&&r.right<=innerWidth&&r.bottom<=innerHeight&&(h===el||h?.tagName==="LABEL"&&h.control===el);};const q=(s)=>[...document.querySelectorAll(s)];const fo=(pw)=>{
const all=q("input").filter((e)=>e!==pw&&vis(e)&&!e.disabled&&!e.readOnly&&/^(text|tel|number|password)$/i.test(e.type||"text"));const one=all.find((e)=>(e.autocomplete||"").toLowerCase()==="one-time-code"||OTP_RE.test(`${e.name} ${e.id} ${e.placeholder} ${e.getAttribute("aria-label")||""}`));
if(one)return[one];const boxes=all.filter((e)=>e.maxLength===1);
return boxes.length>=6?boxes.slice(0,6):[];};const ih=()=>location.protocol==="ht"+"tps:",tk=()=>top===self;const form=()=>so()&&ih()&&tk()&&(q(PWS).some(vis)||fo(null).length>0);
function pr(nonce){
let hasPw=false,traps=0;
for(const el of q("input")){
const t=(el.getAttribute("type")||"text").toLowerCase();
if(t==="password")hasPw=true;
if((t==="password"||t==="email"||/pass|user/i.test(el.name||"")||OTP_RE.test(el.name||el.id||""))&&!si(el))traps++;}
return{actual_url:location.href,actual_host:location.hostname,is_https:ih(),is_top_frame:tk(),is_sandboxed_null_origin:!so(),has_password_field:hasPw,has_hidden_trap_fields:traps>0,page_nonce:nonce||crypto.randomUUID(),captured_at_ms:Date.now()};}
function ij(u,p,t){
const setVal=(el,v)=>{
if(!el||typeof v!=="string")return false;const d=Object.getOwnPropertyDescriptor(HTMLInputElement.prototype,"value");
d?.set?d.set.call(el,v):(el.value=v);
el.dispatchEvent(new Event("input",{bubbles:true}));
el.dispatchEvent(new Event("change",{bubbles:true}));
return true;};const pw=q(PWS).filter(vis);const us=q('input[type="email"],input[type="text"],input[name*="user"],input[name*="login"],input[autocomplete="username"]').filter(vis);const fuEl=u&&us.length?us[0]:null,pwEl=p&&pw.length?pw[0]:null;const tg=t?fo(pwEl):[],tgs=tg.length===1?tg:tg.length>=6?tg.slice(0,6):[];
if([fuEl,pwEl,...tgs].some((el)=>el&&!si(el)))return{...bk(),has_hidden_trap_fields:true};const fu=fuEl?setVal(fuEl,u):false;const fp=pwEl?setVal(pwEl,p):false;
let ft=false;
if(tgs.length===1)ft=setVal(tgs[0],t);
else if(tgs.length>=6)for(let i=0;i<Math.min(6,t.length);i++)ft=setVal(tgs[i],t[i])||ft;
return{filledUser:fu,filledPass:fp,filledTotp:ft};}
const bk=()=>({filledUser:false,filledPass:false,filledTotp:false,blocked:true});const wp=(o)=>{if(o&&typeof o==="object")o.username=o.password=o.totp_code="";};
if(form())chrome.runtime.sendMessage({type:"bridge:content_probe",probe:pr()});
chrome.runtime.onMessage.addListener((m,s,send)=>{
if(m?.type==="bridge:collect_probe"){send(form()?pr(m.nonce):null);return false;}
if(m?.type==="bridge:inject_fill"){
const origin=typeof m.origin==="string"?m.origin:"",grant=typeof m.grant==="string"?m.grant:"";const senderOk=s?.id===chrome.runtime.id;const ok0=senderOk&&grant&&so()&&ih()&&tk()&&origin&&location.origin===origin;
m.grant="";m.origin="";
if(!ok0){send(bk());return false;}
chrome.runtime.sendMessage({type:"bridge:confirm_fill",grant},(resp)=>{
let r=bk();const stillOk=senderOk&&resp?.ok===true&&so()&&ih()&&tk()&&location.origin===origin;
if(stillOk){
let u="",p="",t="";
try{
u=resp.username||"";p=resp.password||"";t=resp.totp_code||"";
wp(resp);
r=ij(u,p,t);
}finally{
u=p=t="";
wp(resp);
}
}else wp(resp);
send(r);
});
return true;}
return false;
});
