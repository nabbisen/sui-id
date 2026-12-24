// Measures contrast, control borders and target sizes on every page a dev server shows (RFC 144).
// Start `sui-id dev --bind 127.0.0.1:18801`, then: node measure-pages.mjs out.json <the client id it prints>
// Needs Chromium and Node 22 or later. The account below is the public one of dev mode.
import {spawn} from 'node:child_process'; import {createHmac} from 'node:crypto'; import fs from 'node:fs';
const B='http://127.0.0.1:18801', OUT=process.argv[2]||'out.json';
const prof=fs.mkdtempSync(process.cwd()+'/prof-');
const ch=spawn('chromium',['--headless=new','--remote-debugging-port=19222','--user-data-dir='+prof,'--no-first-run','--disable-gpu','--window-size=1280,900','about:blank'],{stdio:'ignore'});
const sleep=ms=>new Promise(r=>setTimeout(r,ms));
let t; for(let i=0;i<60;i++){try{t=await(await fetch('http://127.0.0.1:19222/json')).json();if(t.length)break}catch{}await sleep(250)}
const ws=new WebSocket(t.find(x=>x.type==='page').webSocketDebuggerUrl); await new Promise(r=>ws.onopen=r);
let id=0;const P=new Map();const ev=[];ws.onmessage=m=>{const d=JSON.parse(m.data);if(d.id){P.get(d.id)(d);P.delete(d.id)}else ev.forEach(f=>f(d))};
const c=(method,params={})=>new Promise(r=>{P.set(++id,r);ws.send(JSON.stringify({id,method,params}))});
const js=async e=>{const r=await c('Runtime.evaluate',{expression:e,returnByValue:true,awaitPromise:true});if(r.result.exceptionDetails)throw new Error(JSON.stringify(r.result.exceptionDetails).slice(0,400));return r.result.result.value};
const loaded=()=>new Promise(r=>{const f=d=>{if(d.method==='Page.loadEventFired'){ev.splice(ev.indexOf(f),1);r()}};ev.push(f);setTimeout(r,8000)});
const go=async u=>{const l=loaded();await c('Page.navigate',{url:u});await l;await sleep(60)};
const submit=async e=>{const l=loaded();await js(e);await l;await sleep(80)};
await c('Page.enable');await c('Runtime.enable');
const A='ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
const totp=s=>{let b='';for(const x of s)b+=A.indexOf(x).toString(2).padStart(5,'0');const k=Buffer.from(b.match(/.{8}/g).map(x=>parseInt(x,2)));const m=Buffer.alloc(8);m.writeBigUInt64BE(BigInt(Math.floor(Date.now()/30000)));const h=createHmac('sha1',k).update(m).digest();const o=h[19]&15;return String((h.readUInt32BE(o)&0x7fffffff)%1e6).padStart(6,'0')};
const audit=`(()=>{
document.querySelectorAll('details').forEach(d=>d.open=true);
const pc=s=>{let m=s.match(/^rgba?\\(([^)]+)\\)/);if(m){const v=m[1].split(/[ ,\\/]+/).map(Number);return [v[0],v[1],v[2],v[3]??1]}m=s.match(/^color\\(srgb ([^)]+)\\)/);if(m){const v=m[1].split(/[ \\/]+/).map(Number);return [v[0]*255,v[1]*255,v[2]*255,v[3]??1]}return null};
const over=(a,b)=>[0,1,2].map(i=>a[3]*a[i]+(1-a[3])*b[i]).concat(1);
const L=c=>{const f=v=>{v/=255;return v<=.03928?v/12.92:((v+.055)/1.055)**2.4};return .2126*f(c[0])+.7152*f(c[1])+.0722*f(c[2])};
const R=(a,b)=>{a=L(a);b=L(b);return (Math.max(a,b)+.05)/(Math.min(a,b)+.05)};
const bg=e=>{const st=[];for(let n=e;n;n=n.parentElement){const c=pc(getComputedStyle(n).backgroundColor);if(c&&c[3]>0){st.push(c);if(c[3]>=1)break}}let r=[255,255,255,1];if(st.length&&st[st.length-1][3]>=1)r=st.pop();while(st.length)r=over(st.pop(),r);return r};
const op=e=>{let o=1;for(let n=e;n;n=n.parentElement)o*=+getComputedStyle(n).opacity;return o};
const name=e=>e.tagName.toLowerCase()+(e.type&&e.tagName==='INPUT'?'['+e.type+']':'')+(e.className&&e.className.baseVal===undefined?'.'+String(e.className).trim().split(/\\s+/).join('.'):'');
const vis=e=>{const r=e.getBoundingClientRect(),s=getComputedStyle(e);return r.width>1&&r.height>1&&s.visibility!=='hidden'&&s.display!=='none'};
const T=[],Z=[],K=[];let n=0;
const w=document.createTreeWalker(document.body,NodeFilter.SHOW_TEXT);
while(w.nextNode()){const x=w.currentNode;if(!x.data.trim())continue;const e=x.parentElement;if(['SCRIPT','STYLE','NOSCRIPT','OPTION'].includes(e.tagName)||!vis(e))continue;n++;const s=getComputedStyle(e);const b=bg(e);let f=pc(s.color);f[3]*=op(e);const r=R(over(f,b),b);const px=parseFloat(s.fontSize),big=px>=24||(px>=18.66&&+s.fontWeight>=700);if(r<(big?4.5:7)-.005)T.push([name(e),name(e.parentElement),+r.toFixed(2),px,x.data.trim().slice(0,40)])}
for(const e of document.querySelectorAll('input:not([type=hidden]),textarea,select')){if(!vis(e))continue;n++;const b=bg(e);let f=pc(getComputedStyle(e).color);const r=R(over(f,b),b);if(!e.disabled&&r<6.995)T.push([name(e),'value',+r.toFixed(2)])}
for(const e of document.querySelectorAll('input:not([type=hidden]),textarea,select,button,a[href],summary,label')){if(!vis(e))continue;if(e.tagName==='LABEL'&&!e.querySelector('input'))continue;let r=e.getBoundingClientRect();const s=getComputedStyle(e);let g=e;if(e.matches('input[type=radio],input[type=checkbox]')){const l=e.closest('label')||document.querySelector('label[for="'+e.id+'"]');if(l){const q=l.getBoundingClientRect();r={width:Math.max(r.right,q.right)-Math.min(r.left,q.left),height:Math.max(r.bottom,q.bottom)-Math.min(r.top,q.top)}}}
if(e.tagName==='LABEL')continue;const inl=e.tagName==='A'&&s.display==='inline';if(r.width<43.95||r.height<43.95)Z.push([name(e),(e.closest('nav')?'nav ':'')+(inl?'inline ':'')+name(e.parentElement),+r.width.toFixed(1),+r.height.toFixed(1),(e.textContent||e.name||'').trim().slice(0,30)]);
if(e.matches('input:not([type=radio]):not([type=checkbox]),textarea,select,button')&&!e.disabled){const out=bg(e.parentElement),bc=pc(s.borderTopColor),bw=parseFloat(s.borderTopWidth),own=bg(e);const q=Math.max(bw>0?R(over(bc,out),out):1,R(own,out));if(q<2.995)K.push([name(e),name(e.parentElement),+q.toFixed(2),(e.textContent||e.name||'').trim().slice(0,30)])}}
return {n,T,Z,K,ph:document.querySelectorAll('[placeholder]').length,menu:!!document.querySelector('.user-menu'),nav:document.querySelectorAll('nav').length,h1:(document.querySelector('h1')||{}).textContent,over:document.documentElement.scrollWidth-innerWidth}})()`;
const modes={light:['light','no-preference'],dark:['dark','no-preference'],lightHC:['light','more'],darkHC:['dark','more']};
const res={};
const measure=async(key)=>{for(const[k,[a,b]]of Object.entries(modes)){await c('Emulation.setEmulatedMedia',{features:[{name:'prefers-color-scheme',value:a},{name:'prefers-contrast',value:b}]});await sleep(260);res[key+' @'+k]=await js(audit)}};
const login=async(u,p,s)=>{await go(B+'/admin/login');await submit(`(()=>{document.querySelector('[name=username]').value=${JSON.stringify(u)};document.querySelector('[name=password]').value=${JSON.stringify(p)};document.querySelector('[name=password]').form.requestSubmit()})()`);if(s){await submit(`(()=>{const i=document.querySelector('[name=code]')||document.querySelector('form input:not([type=hidden])');i.value='${totp(s)}';i.form.requestSubmit()})()`)}return js('location.pathname')};
const crawl=async(tag,seeds)=>{const q=[...seeds],seen=new Set();while(q.length&&seen.size<90){const u=q.shift();if(seen.has(u))continue;seen.add(u);await go(B+u);const at=await js('location.pathname');res['path '+tag+u]=at;await measure(tag+u);const l=await js(`[...document.querySelectorAll('a[href]')].map(a=>new URL(a.href)).filter(x=>x.origin===location.origin).map(x=>x.pathname)`);for(const x of l)if(!seen.has(x)&&!/logout|csv|static|oauth2|well-known|\/start$/.test(x)&&!q.includes(x))q.push(x)}return seen.size};
try{
for(const u of ['/admin/login','/forgot-password','/reset-password','/setup','/nope'])await go(B+u).then(()=>measure('anon '+u));
await go(B+'/admin/login');await submit(`(()=>{document.querySelector('[name=username]').value='admin';document.querySelector('[name=password]').value='wrong-wrong-wrong';document.querySelector('[name=password]').form.requestSubmit()})()`);await measure('anon login-error');
res.loginAt=await login('admin','admin-admin-admin','ON2WSLLJMQWWIZLWFVWW6ZDFFV2G65DQ');
res.adminPages=await crawl('admin ',['/admin','/admin/users','/admin/users/retired-names','/admin/clients','/admin/clients/new','/admin/signing-keys','/admin/signing-keys/rotate-confirm','/admin/federation-providers','/admin/audit','/admin/settings/basic','/admin/settings/authentication','/admin/settings/email','/admin/settings/security','/admin/settings/logs','/admin/settings/other','/me/security/overview','/me/security/mfa','/me/security/passkeys','/me/security/sessions','/me/security/password','/me/security/language','/me/security/email/change','/me/apps','/me/security/step-up']);
await c('Network.clearBrowserCookies');
res.aliceAt=await login('alice','alice-alice-alice');
res.alicePages=await crawl('alice ',['/me/security/overview','/me/security/mfa','/me/security/passkeys','/me/security/sessions','/me/apps']);
await go(B+'/oauth2/authorize?response_type=code&client_id='+process.argv[3]+'&redirect_uri=http%3A%2F%2Flocalhost%3A3000%2Fcallback&scope=openid%20profile%20email&state=x&nonce=y&prompt=consent&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256');res.consentAt=await js('location.href.slice(0,60)');await measure('alice consent');
}catch(e){res.error=String(e)}
fs.writeFileSync(OUT,JSON.stringify(res));ws.close();ch.kill();await sleep(500);fs.rmSync(prof,{recursive:true,force:true});
const ag=(k,f)=>{const m={};for(const[p,v]of Object.entries(res))if(v&&v[k])for(const x of v[k]){const key=f(x)+' @'+p.split('@')[1];(m[key]??={c:0,ex:x,p}).c++}return Object.entries(m).sort()};
console.log({err:res.error,login:res.loginAt,admin:res.adminPages,alice:res.aliceAt,ap:res.alicePages,consent:res.consentAt});
console.log('pages x modes',Object.values(res).filter(v=>v&&v.T).length,'text checked',Object.values(res).reduce((a,v)=>a+(v&&v.n||0),0));
console.log('TEXT<7');for(const[k,v]of ag('T',x=>x[0]+' < '+x[1]))console.log(k,v.c,JSON.stringify(v.ex),v.p);
console.log('BOUNDARY<3');for(const[k,v]of ag('K',x=>x[0]+' < '+x[1]))console.log(k,v.c,JSON.stringify(v.ex),v.p);
console.log('SIZE (light)');for(const[k,v]of ag('Z',x=>x[0]+' < '+x[1]))if(k.endsWith('@light'))console.log(k,v.c,JSON.stringify(v.ex),v.p);
console.log('placeholders',Object.entries(res).filter(([p,v])=>v&&v.ph).map(x=>x[0]));
console.log('pages',Object.entries(res).filter(([p,v])=>p.endsWith('@light')).map(([p,v])=>p.replace(' @light','')+' | '+v.h1+' | menu='+v.menu+' nav='+v.nav+(v.over>0?' OVERFLOW '+v.over:'')).join('\n'));
