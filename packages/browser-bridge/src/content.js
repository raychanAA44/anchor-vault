const OTP_RE=/otp|totp|2fa|mfa|passcode|verification|auth.?code/i,PWS='input[type="password"]',so=()=>!!self.origin&&self.origin!=="null"&&window.isSecureContext===true,G=(e)=>getComputedStyle(e),R=(e)=>e.getBoundingClientRect(),vis=(e)=>{const c=G(e),r=R(e);return c.display!=="none"&&c.visibility!=="hidden"&&+c.opacity>0&&r.width>0&&r.height>0&&r.right>0&&r.bottom>0&&r.left<innerWidth&&r.top<innerHeight;},si=(e)=>{const c=G(e),r=R(e),h=document.elementsFromPoint?.(r.left+r.width/2,r.top+r.height/2)?.[0];return c.display!=="none"&&c.visibility==="visible"&&+(c.opacity||0)>=.9&&c.pointerEvents!=="none"&&r.width>0&&r.height>0&&r.left>=0&&r.top>=0&&r.right<=innerWidth&&r.bottom<=innerHeight&&(h===e||h?.tagName==="LABEL"&&h.control===e);},q=(s)=>[...document.querySelectorAll(s)],fo=(pw)=>{const a=q("input").filter((e)=>e!==pw&&vis(e)&&!e.disabled&&!e.readOnly&&/^(text|tel|number|password)$/i.test(e.type||"text")),o=a.find((e)=>(e.autocomplete||"").toLowerCase()==="one-time-code"||OTP_RE.test(`${e.name} ${e.id} ${e.placeholder} ${e.getAttribute("aria-label")||""}`));if(o)return[o];const b=a.filter((e)=>e.maxLength===1);return b.length>=6?b.slice(0,6):[];},ih=()=>location.protocol==="ht"+"tps:",tk=()=>top===self,form=()=>so()&&ih()&&tk()&&(q(PWS).some(vis)||fo(null).length>0),T=(e)=>(e.getAttribute("type")||"text").toLowerCase();
function pr(n){
const a=q("input"),p0=a.find((e)=>T(e)==="password"&&vis(e)),fm=p0?.form,fr=fm?.getBoundingClientRect?.();
let tr=0;
for(const e of a){
const r=R(e);
if(p0&&(r.right<=0||r.bottom<=0||r.left>=innerWidth||r.top>=innerHeight))continue;
if(fm&&e.form!==fm&&(!fr||r.right<fr.left||r.left>fr.right||r.bottom<fr.top||r.top>fr.bottom))continue;
const t=T(e);
if((t==="password"||t==="email"||/pass|user/i.test(e.name||"")||OTP_RE.test(e.name||e.id||""))&&!si(e))tr++;}
return{actual_url:location.href,actual_host:location.hostname,is_https:ih(),is_top_frame:tk(),is_sandboxed_null_origin:!so(),has_password_field:!!p0,has_hidden_trap_fields:tr>0,page_nonce:n||crypto.randomUUID(),captured_at_ms:Date.now()};}
function ij(u,p,t){
const sv=(e,v)=>{if(!e||typeof v!=="string")return false;const d=Object.getOwnPropertyDescriptor(HTMLInputElement.prototype,"value");d?.set?d.set.call(e,v):(e.value=v);for(const k of["input","change"])e.dispatchEvent(new Event(k,{bubbles:true}));return true;},pw=q(PWS).filter(vis),us=q('input[type="email"],input[type="text"],input[name*="user"],input[name*="login"],input[autocomplete="username"]').filter(vis),fuEl=u&&us.length?us[0]:null,pwEl=p&&pw.length?pw[0]:null,tg=t?fo(pwEl):[],tgs=tg.length===1?tg:tg.length>=6?tg.slice(0,6):[];
if([fuEl,pwEl,...tgs].some((e)=>e&&!si(e)))return{...bk(),has_hidden_trap_fields:true};
const fu=fuEl?sv(fuEl,u):false,fp=pwEl?sv(pwEl,p):false;let ft=false;
if(tgs.length===1)ft=sv(tgs[0],t);else if(tgs.length>=6)for(let i=0;i<Math.min(6,t.length);i++)ft=sv(tgs[i],t[i])||ft;
return{filledUser:fu,filledPass:fp,filledTotp:ft};}
const bk=()=>({filledUser:false,filledPass:false,filledTotp:false,blocked:true}),wp=(o)=>{if(o&&typeof o==="object")o.username=o.password=o.totp_code="";};
if(form())chrome.runtime.sendMessage({type:"bridge:content_probe",probe:pr()});
chrome.runtime.onMessage.addListener((m,s,send)=>{
if(m?.type==="bridge:collect_probe"){send(form()?pr(m.nonce):null);return false;}
if(m?.type==="bridge:inject_fill"){
const o=typeof m.origin==="string"?m.origin:"",g=typeof m.grant==="string"?m.grant:"",ok=s?.id===chrome.runtime.id,ok0=ok&&g&&so()&&ih()&&tk()&&o&&location.origin===o;
m.grant=m.origin="";if(!ok0){send(bk());return false;}
chrome.runtime.sendMessage({type:"bridge:confirm_fill",grant:g},(res)=>{
let r=bk();if(ok&&res?.ok===true&&so()&&ih()&&tk()&&location.origin===o){
let u="",p="",t="";try{u=res.username||"";p=res.password||"";t=res.totp_code||"";wp(res);r=ij(u,p,t);}finally{u=p=t="";wp(res);}
}else wp(res);send(r);});return true;}return false;});
