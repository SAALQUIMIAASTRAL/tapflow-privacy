import http from 'node:http';
import {readFile} from 'node:fs/promises';
import {createSign,timingSafeEqual} from 'node:crypto';
import {PACKAGE,PRODUCT,entitlement,issueLease,hash} from './license.mjs';
const env=process.env;
const ready=()=>Boolean(env.GOOGLE_SERVICE_ACCOUNT_JSON&&env.REGISTRY_URL&&env.LEASE_PRIVATE_KEY);
let oauth;
async function googleAuth(){
 if(oauth&&oauth.expires>Date.now()+60000)return oauth.token;
 const account=JSON.parse(env.GOOGLE_SERVICE_ACCOUNT_JSON);
 const enc=x=>Buffer.from(JSON.stringify(x)).toString('base64url');const now=Math.floor(Date.now()/1000);
 const value=enc({alg:'RS256',typ:'JWT'})+'.'+enc({iss:account.client_email,scope:'https://www.googleapis.com/auth/androidpublisher',aud:'https://oauth2.googleapis.com/token',iat:now,exp:now+3600});
 const signer=createSign('RSA-SHA256');signer.update(value);const assertion=value+'.'+signer.sign(account.private_key).toString('base64url');
 const response=await fetch('https://oauth2.googleapis.com/token',{method:'POST',body:new URLSearchParams({grant_type:'urn:ietf:params:oauth:grant-type:jwt-bearer',assertion}),signal:AbortSignal.timeout(15000)});
 if(!response.ok)throw new Error('oauth');const data=await response.json();oauth={token:data.access_token,expires:Date.now()+data.expires_in*1000};return oauth.token;
}
async function play(path,method='GET',body){
 const token=await googleAuth();const r=await fetch('https://androidpublisher.googleapis.com/androidpublisher/v3/applications/'+PACKAGE+path,{method,headers:{Authorization:'Bearer '+token,'Content-Type':'application/json'},body:body?JSON.stringify(body):undefined,signal:AbortSignal.timeout(15000)});
 return r;
}
async function record(token,data,access){
 const row={token_hash:hash(token),product_id:PRODUCT,subscription_state:data.subscriptionState,expires_at:access?new Date(access.expiry).toISOString():null,auto_renew:access?.autoRenew??false,order_id:data.latestOrderId??null};
 const enc=x=>Buffer.from(JSON.stringify(x)).toString('base64url');const now=Math.floor(Date.now()/1000);
 const input=enc({alg:'RS256',typ:'JWT'})+'.'+enc({aud:'taploop-registry',iat:now,exp:now+30,record:row});
 const signer=createSign('RSA-SHA256');signer.update(input);const proof=input+'.'+signer.sign(env.LEASE_PRIVATE_KEY).toString('base64url');
 const r=await fetch(env.REGISTRY_URL,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({proof}),signal:AbortSignal.timeout(10000)});
 if(!r.ok)throw new Error('registry');
}
const limits=new Map();
function limited(req){const ip=(req.headers['x-forwarded-for']??req.socket.remoteAddress??'unknown').split(',').pop().trim();const now=Date.now();let state=limits.get(ip);if(!state||state.until<now){state={count:0,until:now+60000};limits.set(ip,state);}state.count++;return state.count>30;}
setInterval(()=>{const now=Date.now();for(const[k,v]of limits)if(v.until<now)limits.delete(k);},60000).unref();
function json(res,status,data){res.writeHead(status,{'Content-Type':'application/json; charset=utf-8','Cache-Control':'no-store','X-Content-Type-Options':'nosniff'});res.end(JSON.stringify(data));}
async function body(req){let size=0;const buffers=[];for await(const chunk of req){size+=chunk.length;if(size>8192)throw new Error('too_large');buffers.push(chunk);}return JSON.parse(Buffer.concat(buffers).toString('utf8'));}
const server=http.createServer(async(req,res)=>{
 try{
  const path=new URL(req.url,'http://localhost').pathname;
  if(req.method==='GET'&&path==='/health'){json(res,200,{ok:true,billingReady:ready(),app:PACKAGE});return;}
  if(req.method==='GET'&&(path==='/'||path==='/privacy')){const page=await readFile(new URL('./public/index.html',import.meta.url));res.writeHead(200,{'Content-Type':'text/html; charset=utf-8','X-Content-Type-Options':'nosniff'});res.end(page);return;}
  if(req.method!=='POST'){json(res,404,{error:'not_found'});return;}
  if(limited(req)){json(res,429,{error:'rate_limit'});return;}
  if(path==='/v1/review'){
   if(!env.REVIEW_CODE_SHA256||!env.LEASE_PRIVATE_KEY){json(res,503,{error:'not_configured'});return;}
   const data=await body(req);const value=typeof data.code==='string'?data.code:'';const actual=Buffer.from(hash(value),'hex'),expected=Buffer.from(env.REVIEW_CODE_SHA256,'hex');
   if(expected.length!==actual.length||!timingSafeEqual(actual,expected)){json(res,403,{error:'invalid_code'});return;}
   json(res,200,{lease:issueLease(env.LEASE_PRIVATE_KEY,Date.now()+86400000,'review')});return;
  }
  if(path!=='/v1/purchases/verify'){json(res,404,{error:'not_found'});return;}
  if(!ready()){json(res,503,{error:'billing_not_configured'});return;}
  const data=await body(req);if(typeof data.purchaseToken!=='string'||data.purchaseToken.length<10||data.purchaseToken.length>4096){json(res,400,{error:'invalid_request'});return;}
  const token=data.purchaseToken;
  const response=await play('/purchases/subscriptionsv2/tokens/'+encodeURIComponent(token));
  if(response.status===404||response.status===410){json(res,403,{error:'purchase_not_found'});return;}
  if(!response.ok)throw new Error('play_unavailable');
  const purchase=await response.json();const access=entitlement(purchase);await record(token,purchase,access);
  if(!access){json(res,403,{error:'subscription_inactive'});return;}
  if(purchase.acknowledgementState==='ACKNOWLEDGEMENT_STATE_PENDING'){
   const ack=await play('/purchases/subscriptions/'+PRODUCT+'/tokens/'+encodeURIComponent(token)+':acknowledge','POST',{});if(!ack.ok)throw new Error('acknowledgement');
  }
  json(res,200,{lease:issueLease(env.LEASE_PRIVATE_KEY,access.expiry),expiresAt:new Date(access.expiry).toISOString()});
 }catch(e){if(e instanceof SyntaxError){json(res,400,{error:'invalid_json'});return;}if(e.message==='too_large'){json(res,413,{error:'request_too_large'});return;}console.error('request_failed',e.message?.replace(/[^a-z_]/g,'').slice(0,40));json(res,503,{error:'temporarily_unavailable'});}
});
server.listen(Number(env.PORT??10000),'0.0.0.0',()=>console.log('TapLoop API listening'));
process.on('SIGTERM',()=>server.close(()=>process.exit(0)));
