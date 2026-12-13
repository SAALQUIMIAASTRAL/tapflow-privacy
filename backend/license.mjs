import {createHash,createSign} from 'node:crypto';
export const PACKAGE='com.tap.s819519714';
export const PRODUCT='taploop_premium';
export function entitlement(data,now=Date.now()){
 const allowed=['SUBSCRIPTION_STATE_ACTIVE','SUBSCRIPTION_STATE_IN_GRACE_PERIOD','SUBSCRIPTION_STATE_CANCELED'];
 if(!allowed.includes(data.subscriptionState))return null;
 const line=(data.lineItems??[]).find(x=>x.productId===PRODUCT&&x.offerDetails?.basePlanId==='annual');
 if(!line)return null;
 const until=Date.parse(line.expiryTime);
 if(!Number.isFinite(until)||until<=now)return null;
 return {expiry:until,autoRenew:line.autoRenewingPlan?.autoRenewEnabled===true};
}
export function issueLease(key,until,kind='purchase',now=Date.now()){
 const enc=x=>Buffer.from(JSON.stringify(x)).toString('base64url');
 const input=enc({alg:'RS256',typ:'JWT'})+'.'+enc({aud:PACKAGE,iat:Math.floor(now/1000),exp:Math.floor(Math.min(until,now+86400000)/1000),kind});
 const signer=createSign('RSA-SHA256');signer.update(input);return input+'.'+signer.sign(key).toString('base64url');
}
export const hash=value=>createHash('sha256').update(value).digest('hex');
