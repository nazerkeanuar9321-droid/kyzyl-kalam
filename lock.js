/* Қызыл қалам — блокировка, активация и шифрование данных на устройстве */
(()=>{
const ACT={"salt": "u+PBxLVL6R6C/ms50NId1A==", "iter": 300000, "hash": "nKZ7PAfr4T2PNYWt+lcwUCguWy1y1I1LusDfuJNNDt8="};
const V='kk-vault',D='kk-data',PLAIN='proverka-v1',ITER=310000;
const te=new TextEncoder(),td=new TextDecoder();
const b64=u=>btoa(String.fromCharCode(...new Uint8Array(u)));
const ub64=s=>Uint8Array.from(atob(s),c=>c.charCodeAt(0));
const rnd=n=>crypto.getRandomValues(new Uint8Array(n));
let dek=null,saveT=null,pending=null;
window.kkReady=new Promise(r=>window.kkResolve=r);
window.kkData=null;

/* ---- crypto ---- */
async function pwKey(pw,salt){const k=await crypto.subtle.importKey('raw',te.encode(pw),'PBKDF2',false,['deriveKey']);
  return crypto.subtle.deriveKey({name:'PBKDF2',salt,iterations:ITER,hash:'SHA-256'},k,{name:'AES-KW',length:256},false,['wrapKey','unwrapKey'])}
async function checkActivation(code){code=code.toUpperCase().replace(/[^A-Z0-9]/g,'');
  const k=await crypto.subtle.importKey('raw',te.encode(code),'PBKDF2',false,['deriveBits']);
  const bits=await crypto.subtle.deriveBits({name:'PBKDF2',salt:ub64(ACT.salt),iterations:ACT.iter,hash:'SHA-256'},k,256);
  return b64(bits)===ACT.hash}
async function enc(obj){const iv=rnd(12);const ct=await crypto.subtle.encrypt({name:'AES-GCM',iv},dek,te.encode(JSON.stringify(obj)));return{iv:b64(iv),ct:b64(ct)}}
async function dec(o){const pt=await crypto.subtle.decrypt({name:'AES-GCM',iv:ub64(o.iv)},dek,ub64(o.ct));return JSON.parse(td.decode(pt))}
const vault=()=>{try{return JSON.parse(localStorage.getItem(V)||'null')}catch(e){return null}};

/* ---- IndexedDB for biometric key ---- */
const idb=()=>new Promise((res,rej)=>{const r=indexedDB.open('kk',1);r.onupgradeneeded=()=>r.result.createObjectStore('k');r.onsuccess=()=>res(r.result);r.onerror=()=>rej(r.error)});
async function idbPut(v){const db=await idb();return new Promise((res,rej)=>{const t=db.transaction('k','readwrite');t.objectStore('k').put(v,'dek');t.oncomplete=res;t.onerror=()=>rej(t.error)})}
async function idbGet(){const db=await idb();return new Promise((res,rej)=>{const t=db.transaction('k');const q=t.objectStore('k').get('dek');q.onsuccess=()=>res(q.result);q.onerror=()=>rej(q.error)})}
async function idbClear(){try{const db=await idb();await new Promise(res=>{const t=db.transaction('k','readwrite');t.objectStore('k').clear();t.oncomplete=res;t.onerror=res})}catch(e){}}

/* ---- biometrics (WebAuthn, platform authenticator) ---- */
async function bioAvail(){try{return !!(window.PublicKeyCredential&&await PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable())}catch(e){return false}}
async function bioCreate(){
  const c=await navigator.credentials.create({publicKey:{challenge:rnd(32),rp:{name:'Қызыл қалам'},user:{id:rnd(16),name:'teacher',displayName:'Учитель'},
    pubKeyCredParams:[{type:'public-key',alg:-7},{type:'public-key',alg:-257}],authenticatorSelection:{authenticatorAttachment:'platform',userVerification:'required',residentKey:'preferred'},timeout:60000}});
  return b64(c.rawId)}
async function bioCheck(id){await navigator.credentials.get({publicKey:{challenge:rnd(32),allowCredentials:[{type:'public-key',id:ub64(id)}],userVerification:'required',timeout:60000}})}
async function enableBio(){const id=await bioCreate();const bioKey=await crypto.subtle.importKey('raw',await rawDek(),'AES-GCM',false,['encrypt','decrypt']);await idbPut(bioKey);const v=vault();v.bio=id;localStorage.setItem(V,JSON.stringify(v))}
let rawDekCache=null;const rawDek=async()=>rawDekCache;

/* ---- storage API for the app ---- */
window.kkSave=obj=>{pending=obj;clearTimeout(saveT);saveT=setTimeout(flush,300)};
async function flush(){if(!pending||!dek)return;const o=pending;pending=null;try{localStorage.setItem(D,JSON.stringify(await enc(o)))}catch(e){}}
window.kkLock=async()=>{clearTimeout(saveT);await flush();location.reload()};
let hiddenAt=0;
document.addEventListener('visibilitychange',()=>{if(document.hidden){hiddenAt=Date.now();clearTimeout(saveT);flush()}else if(dek&&hiddenAt&&Date.now()-hiddenAt>180000)location.reload()});
addEventListener('pagehide',()=>{clearTimeout(saveT);flush()});

/* ---- UI ---- */
const css=`#kk{position:fixed;inset:0;z-index:99;background:#1f3d99;color:#fff;display:grid;place-items:center;padding:24px;padding-top:max(24px,env(safe-area-inset-top));font:16px/1.5 Rubik,system-ui,sans-serif;overflow:auto}
#kk .bx{width:min(400px,100%);display:grid;gap:12px}#kk img{width:88px;height:88px;border-radius:22px;justify-self:center}
#kk h1{margin:0;text-align:center;font-size:30px}#kk p{margin:0;text-align:center;opacity:.9;font-size:15px}
#kk input{width:100%;min-height:48px;border-radius:12px;border:0;padding:10px 14px;font-size:17px;color:#151a2d;background:#fff}
#kk button{min-height:48px;border-radius:12px;border:0;font:inherit;font-weight:500;cursor:pointer}
#kk .pri{background:#d1242f;color:#fff}#kk .sec{background:#ffffff22;color:#fff}#kk .lnk{background:none;color:#fff;opacity:.8;text-decoration:underline;min-height:40px}
#kk .err{background:#fff;color:#d1242f;border-radius:10px;padding:8px 12px;font-size:14px;text-align:center}#kk label.ck{display:flex;gap:10px;align-items:center;font-size:15px}#kk label.ck input{width:22px;min-height:22px}
#kk .busy{opacity:.6;pointer-events:none}`;
const st=document.createElement('style');st.textContent=css;document.head.appendChild(st);
const box=document.createElement('div');box.id='kk';
const mount=()=>document.body.prepend(box);
if(document.body)mount();else addEventListener('DOMContentLoaded',mount);
const esc=s=>String(s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const head='<img src="icon-192.png" alt=""><h1>Қызыл қалам</h1>';
function show(html){box.innerHTML=`<form class="bx" novalidate>${head}${html}</form>`;const f=box.querySelector('input');if(f)setTimeout(()=>f.focus(),50)}
function err(t){let e=box.querySelector('.err');if(!e){e=document.createElement('div');e.className='err';box.querySelector('form').appendChild(e)}e.textContent=t}
function busy(on){box.querySelector('form')?.classList.toggle('busy',on)}

async function finish(){
  let data=null;const raw=localStorage.getItem(D);
  if(raw){data=await dec(JSON.parse(raw))}
  else{try{const p=JSON.parse(localStorage.getItem(PLAIN)||'null');if(p&&p.classes)data=p}catch(e){}}
  localStorage.removeItem(PLAIN);
  window.kkData=data||{classes:{},works:{}};
  localStorage.setItem(D,JSON.stringify(await enc(window.kkData)));
  box.remove();window.kkResolve();
}

async function screenSetup(){
  const bio=await bioAvail();
  show(`<p>Первый запуск. Введите код активации и придумайте пароль. Все данные на этом устройстве будут зашифрованы.</p>
   <input id="kc" autocomplete="off" autocapitalize="characters" placeholder="Код активации XXXX-XXXX-XXXX-XXXX" aria-label="Код активации">
   <input id="kp1" type="password" autocomplete="new-password" placeholder="Новый пароль (не меньше 6 символов)" aria-label="Новый пароль">
   <input id="kp2" type="password" autocomplete="new-password" placeholder="Повторите пароль" aria-label="Повторите пароль">
   ${bio?'<label class="ck"><input type="checkbox" id="kb" checked> Входить по Face ID / отпечатку пальца</label>':''}
   <button class="pri">Активировать</button>
   <p style="font-size:13px">Если забудете пароль, данные восстановить нельзя — делайте резервные копии.</p>`);
  box.querySelector('form').onsubmit=async e=>{e.preventDefault();
    const c=box.querySelector('#kc').value,p1=box.querySelector('#kp1').value,p2=box.querySelector('#kp2').value;
    if(p1.length<6)return err('Пароль должен быть не короче 6 символов');if(p1!==p2)return err('Пароли не совпадают');
    busy(true);
    try{
      if(!await checkActivation(c)){busy(false);return err('Неверный код активации')}
      const salt=rnd(16);const kek=await pwKey(p1,salt);
      dek=await crypto.subtle.generateKey({name:'AES-GCM',length:256},true,['encrypt','decrypt']);
      rawDekCache=await crypto.subtle.exportKey('raw',dek);
      const wrapped=await crypto.subtle.wrapKey('raw',dek,kek,'AES-KW');
      localStorage.setItem(V,JSON.stringify({v:1,salt:b64(salt),wrapped:b64(wrapped)}));
      dek=await crypto.subtle.importKey('raw',rawDekCache,'AES-GCM',false,['encrypt','decrypt']);
      if(box.querySelector('#kb')?.checked){try{await enableBio()}catch(e){}}
      rawDekCache=null;await finish();
    }catch(e){busy(false);err('Не удалось активировать: '+(e.message||e))}
  };
}
async function unlockPw(p){const v=vault();const kek=await pwKey(p,ub64(v.salt));
  const raw=await crypto.subtle.unwrapKey('raw',ub64(v.wrapped),kek,'AES-KW','AES-GCM',true,['encrypt','decrypt']);
  rawDekCache=await crypto.subtle.exportKey('raw',raw);
  dek=await crypto.subtle.importKey('raw',rawDekCache,'AES-GCM',false,['encrypt','decrypt'])}
async function screenUnlock(){
  const v=vault(),bio=v.bio&&await bioAvail(),canAdd=!v.bio&&await bioAvail();
  show(`<p>Приложение заблокировано</p>
   ${bio?'<button type="button" class="pri" id="kbio">Войти по Face ID / отпечатку</button><p style="font-size:14px">или введите пароль</p>':''}
   <input id="kp" type="password" autocomplete="current-password" placeholder="Пароль" aria-label="Пароль">
   ${canAdd?'<label class="ck"><input type="checkbox" id="kb"> Включить вход по Face ID / отпечатку</label>':''}
   <button class="${bio?'sec':'pri'}">Войти</button>
   <button type="button" class="lnk" id="kreset">Забыли пароль?</button>`);
  const tryBio=async()=>{busy(true);try{await bioCheck(v.bio);const k=await idbGet();if(!k)throw new Error('нет ключа');dek=k;await finish()}catch(e){busy(false);err('Не удалось войти по Face ID / отпечатку. Введите пароль.')}};
  if(bio){box.querySelector('#kbio').onclick=tryBio;}
  box.querySelector('form').onsubmit=async e=>{e.preventDefault();busy(true);
    try{await unlockPw(box.querySelector('#kp').value)}catch(e2){busy(false);return err('Неверный пароль')}
    if(box.querySelector('#kb')?.checked){try{await enableBio()}catch(e3){}}
    rawDekCache=null;try{await finish()}catch(e4){busy(false);err('Данные повреждены')}};
  box.querySelector('#kreset').onclick=screenReset;
}
function screenReset(){
  show(`<p>Без пароля зашифрованные данные восстановить нельзя. Можно стереть их и начать заново — затем загрузите резервную копию (Классы → Резервная копия).</p>
   <input id="kc" autocomplete="off" autocapitalize="characters" placeholder="Код активации" aria-label="Код активации">
   <button class="pri">Стереть данные и начать заново</button><button type="button" class="lnk" id="kback">Назад</button>`);
  box.querySelector('#kback').onclick=screenUnlock;
  box.querySelector('form').onsubmit=async e=>{e.preventDefault();busy(true);
    if(!await checkActivation(box.querySelector('#kc').value)){busy(false);return err('Неверный код активации')}
    localStorage.removeItem(V);localStorage.removeItem(D);await idbClear();location.reload()};
}
(async()=>{if(!window.crypto?.subtle){show('<p>Откройте приложение по адресу https:// в Safari или Chrome.</p>');return}
  try{navigator.storage?.persist?.()}catch(e){}
  vault()?screenUnlock():screenSetup()})();
})();
