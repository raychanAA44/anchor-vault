export const NATIVE_HOST_NAME="local.anchor_vault.bridge";
export const NATIVE_PROTOCOL_VERSION=1;
export const MAX_NATIVE_FRAME_BYTES=65536;
const V=NATIVE_PROTOCOL_VERSION,H64=/^[0-9a-f]{64}$/i,H130=/^[0-9a-f]{130}$/i,str=(v)=>typeof v==="string";
export const ALLOWED_OPS=new Set("ping status_probe wake_desktop query_domain request_fill page_probe poll_autofill auth_challenge auth_verify".split(" "));
export const SENSITIVE_OPS=new Set("query_domain request_fill poll_autofill page_probe".split(" "));
const SCHEME="ht"+"tps://";
const MULTI=new Set("co.uk org.uk gov.uk ac.uk com.cn net.cn org.cn gov.cn co.jp ne.jp or.jp com.au net.au org.au com.hk com.tw com.sg co.kr com.br github.io vercel.app netlify.app pages.dev workers.dev herokuapp.com web.app firebaseapp.com azurewebsites.net cloudfront.net".split(" "));
const enc=new TextEncoder(),dec=new TextDecoder("utf-8",{fatal:true});
const ok=()=>({valid:true}),bad=(reason)=>({valid:false,reason});
const isObj=(v)=>Boolean(v)&&typeof v==="object"&&!Array.isArray(v);
const isHost=(h)=>Boolean(h)&&h.length<=253&&h.includes(".")&&!h.startsWith("[")&&!/^[0-9.]+$/.test(h)&&h.split(".").every((l)=>l&&l.length<=63&&l[0]!=="-"&&l.at(-1)!=="-"&&/^[a-z0-9-]+$/.test(l));
export const extractEtld1=(h)=>{
const p=h.split("."),n=p.length;
const root=n>=3&&p.at(-3)==="amazonaws"&&p.at(-2)==="com"&&p.at(-1)==="cn"?3:n>=2&&p.at(-2)==="amazonaws"&&p.at(-1)==="com"?2:0;
if(root&&p.slice(0,-root).some((l)=>l.startsWith("s3")))return h;
for(let k=3;k>=2;k--){if(n<k)continue;const s=p.slice(-k).join(".");if(MULTI.has(s))return n===k?s:p.slice(-(k+1)).join(".");}
return n<=2?h:p.slice(-2).join(".");};
export function extractDomainInfo(raw){
if(!str(raw))return null;
const t=raw.trim();
if(!t||t.length>2048)return null;
let u;try{u=new URL(t);}catch{return null;}
if(u.protocol!=="http:"&&u.protocol!=="https:")return null;
const host=u.hostname.replace(/\.+$/,"").toLowerCase();
return isHost(host)?{host,etld1:extractEtld1(host)}:null;}
export const httpsSite=(raw)=>{
if(!str(raw))return null;
const t=raw.trim();
if(!t)return null;
const u=t.includes("://")?t:SCHEME+t;
if(!u.toLowerCase().startsWith(SCHEME))return null;
const i=extractDomainInfo(u);
return i?{...i,origin:new URL(u).origin}:null;};
const normHost=(raw)=>{
if(!str(raw))return null;
const t=raw.trim();
if(!t)return null;
if(t.includes("://"))return extractDomainInfo(t)?.host??null;
const h=t.replace(/\.+$/,"").toLowerCase();
return isHost(h)?h:null;};
export function encodeNativeFrame(m){
if(!isObj(m))throw new RangeError("Payload must be object");
const p=enc.encode(JSON.stringify(m));
if(!p.byteLength||p.byteLength>MAX_NATIVE_FRAME_BYTES)throw new RangeError(`Frame exceeds ${MAX_NATIVE_FRAME_BYTES}`);
const f=new Uint8Array(4+p.byteLength);
new DataView(f.buffer).setUint32(0,p.byteLength,true);
f.set(p,4);
return f;}
export function decodeNativeFrame(input){
const b=input instanceof Uint8Array?input:new Uint8Array(input);
if(b.byteLength<5)throw new RangeError("Frame too short");
const len=new DataView(b.buffer,b.byteOffset,b.byteLength).getUint32(0,true);
if(!len||len>MAX_NATIVE_FRAME_BYTES)throw new RangeError(`Frame out of bounds: ${len}`);
if(b.byteLength!==4+len)throw new RangeError("Frame length mismatch");
const parsed=JSON.parse(dec.decode(b.subarray(4)));
if(!isObj(parsed))throw new TypeError("Payload must be object");
return parsed;}
const R=(op,x={})=>({op,version:V,...x});
export const buildPingRequest=()=>R("ping");
export const buildStatusProbeRequest=()=>R("status_probe");
export const buildWakeDesktopRequest=(reason="browser_extension")=>R("wake_desktop",{reason});
export const buildAuthChallengeRequest=()=>R("auth_challenge");
export const buildAuthVerifyRequest=(proof,epk,client_id)=>{
if(!str(proof)||!H64.test(proof))throw new RangeError("Invalid proof");
const r={proof:proof.toLowerCase()};
if(epk!=null)r.epk=(""+epk).toLowerCase();
if(client_id!=null)r.client_id=""+client_id;
return R("auth_verify",r);};
export const buildQueryDomainRequest=(raw)=>{
const domain=normHost(raw);
if(!domain)throw new RangeError("Invalid domain");
return R("query_domain",{domain});};
export const buildRequestFillRequest=(id,raw,origin,page_nonce)=>{
if(!str(id)||!id.trim())throw new RangeError("entity_id required");
const domain=normHost(raw),o=httpsSite(origin);
if(!domain||!o||o.etld1!==extractEtld1(domain))throw new RangeError("Invalid domain or origin");
if(!str(page_nonce)||!page_nonce.trim())throw new RangeError("page_nonce required");
return R("request_fill",{entity_id:id.trim(),domain,origin:o.origin,page_nonce:page_nonce.trim()});};
export const buildPageProbeRequest=(p)=>{
const url=p?.actual_url||p?.url||"";
return{op:"page_probe",version:V,page_nonce:p?.page_nonce||"",actual_url:url,actual_host:p?.actual_host||extractDomainInfo(url)?.host||"",is_https:Boolean(p?.is_https??url.toLowerCase().startsWith(SCHEME)),is_top_frame:Boolean(p?.is_top_frame),is_sandboxed_null_origin:p?.is_sandboxed_null_origin!==false,has_hidden_trap_fields:Boolean(p?.has_hidden_trap_fields??Number(p?.hidden_trap_fields||0)>0)};};
export const buildPollAutofillRequest=(raw,waitMs=0)=>{
const domain=normHost(raw);
if(!domain)throw new RangeError("Invalid domain");
const r=R("poll_autofill",{domain});
if(typeof waitMs==="number"&&waitMs>0)r.wait_ms=Math.min(Math.floor(waitMs),25000);
return r;};
export function validateRequest(m){
if(!isObj(m))return bad("payload_not_object");
if(!ALLOWED_OPS.has(m.op))return bad("op_not_allowed");
if(m.version!==V)return bad("unsupported_version");
if(m.op==="query_domain"||m.op==="poll_autofill")return normHost(m.domain)?ok():bad("invalid_domain");
if(m.op==="request_fill"){
if(!str(m.entity_id)||!m.entity_id.trim())return bad("missing_entity_id");
const d=normHost(m.domain),o=httpsSite(m.origin);
if(!d)return bad("invalid_domain");
if(!o||o.etld1!==extractEtld1(d))return bad("invalid_origin");
return str(m.page_nonce)&&m.page_nonce.trim()?ok():bad("missing_page_nonce");}
if(m.op==="auth_verify"){const p=m.proof,e=m.epk,c=m.client_id;return str(p)&&H64.test(p)&&(e===undefined||str(e)&&H130.test(e))&&(c===undefined||str(c)&&c.trim())?ok():bad("invalid_proof");}
if(m.op==="page_probe"){const n=m.page_nonce??m.probe?.page_nonce;return str(n)&&n.trim()?ok():bad("missing_page_probe");}
return ok();}
export function validateResponse(m){
if(!isObj(m))return bad("response_not_object");
if(typeof m.ok!=="boolean")return bad("missing_ok_boolean");
if(!m.ok)return m.error&&str(m.error.code)?ok():bad("missing_error_code");
if(m.op==="query_domain"&&!Array.isArray(m.items))return bad("missing_items_array");
if(m.op==="auth_challenge"&&!(str(m.nonce)&&H64.test(m.nonce)&&str(m.epk)&&H130.test(m.epk)))return bad("missing_auth_nonce");
if(m.enc){const e=m.enc;return isObj(e)&&str(e.n)&&/^[0-9a-f]{24}$/i.test(e.n)&&str(e.c)&&/^[0-9a-f]{34,}$/i.test(e.c)&&e.s>0?ok():bad("invalid_encrypted_payload");}
if(m.op==="request_fill"&&m.status!=="confirmation_required"&&(!m.fill||!str(m.fill.entity_id)||!str(m.fill.domain)))return bad("missing_fill_payload");
return ok();}
