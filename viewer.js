'use strict';
const $=id=>document.getElementById(id); const enc=new TextEncoder();
const un64=s=>Uint8Array.from(atob(s),c=>c.charCodeAt(0));
let url=null;
function lock(){const f=$('archive');f.removeAttribute('src');f.hidden=true;if(url)URL.revokeObjectURL(url);url=null;$('lock').hidden=true;$('panel').hidden=false;$('password').value='';$('key').value='';$('status').textContent='';}
$('lock').addEventListener('click',lock);
window.addEventListener('pagehide',lock);
$('unlock').addEventListener('click',async()=>{
  const btn=$('unlock');btn.disabled=true;$('status').textContent='復号中…';
  try{
    if(!window.isSecureContext||!window.crypto?.subtle)throw Error('secure context required');
    const file=$('key').files[0]; if(!file||file.size>20000)throw Error('key missing');
    const k=JSON.parse(await file.text()); if(k.v!==1)throw Error('version');
    const salt=un64(k.salt),iv=un64(k.iv);if(salt.length!==32||iv.length!==12)throw Error('key format');
    let pass=$('password').value;$('password').value='';
    const base=await crypto.subtle.importKey('raw',enc.encode(pass),'PBKDF2',false,['deriveKey']);pass='';
    const wrapping=await crypto.subtle.deriveKey({name:'PBKDF2',hash:'SHA-256',salt,iterations:600000},base,{name:'AES-GCM',length:256},false,['decrypt']);
    const pkcs=await crypto.subtle.decrypt({name:'AES-GCM',iv,additionalData:enc.encode('board-key-v1')},wrapping,un64(k.ciphertext));
    const rsa=await crypto.subtle.importKey('pkcs8',pkcs,{name:'RSA-OAEP',hash:'SHA-256'},false,['decrypt']);new Uint8Array(pkcs).fill(0);
    const response=await fetch('payload.json',{cache:'no-store',credentials:'omit',redirect:'error'});
    if(!response.ok)throw Error('fetch');const p=await response.json();if(p.v!==1)throw Error('version');
    const aesraw=await crypto.subtle.decrypt({name:'RSA-OAEP'},rsa,un64(p.wrapped));
    const aes=await crypto.subtle.importKey('raw',aesraw,'AES-GCM',false,['decrypt']);new Uint8Array(aesraw).fill(0);
    const nonce=un64(p.iv);if(nonce.length!==12)throw Error('nonce');
    const plain=await crypto.subtle.decrypt({name:'AES-GCM',iv:nonce,additionalData:enc.encode('board-payload-v1')},aes,un64(p.ciphertext));
    url=URL.createObjectURL(new Blob([plain],{type:'text/html;charset=utf-8'}));new Uint8Array(plain).fill(0);
    $('archive').src=url;$('archive').hidden=false;$('lock').hidden=false;$('panel').hidden=true;$('key').value='';$('status').textContent='';
  }catch(e){$('password').value='';$('status').textContent='復号できません。閲覧鍵・パスワード・通信状態をご確認ください。';}finally{btn.disabled=false}
});
$('password').addEventListener('keydown',e=>{if(e.key==='Enter')$('unlock').click()});
