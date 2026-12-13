'use strict';
const $=id=>document.getElementById(id); const enc=new TextEncoder();
const un64=s=>Uint8Array.from(atob(s),c=>c.charCodeAt(0));
const STORAGE_KEY='encrypted-archive:encrypted-key:v1:/encrypted-board'; // Preserve the previously remembered, password-encrypted key across the URL rename.
const keyFields=['v','spki','salt','iv','ciphertext'];
function parseKey(raw){
  if(typeof raw!=='string'||raw.length>20000)throw Error('key format');
  const k=JSON.parse(raw);
  if(k.v!==1||!keyFields.slice(1).every(f=>typeof k[f]==='string')||un64(k.salt).length!==32||un64(k.iv).length!==12||un64(k.ciphertext).length<16)throw Error('key format');
  return Object.fromEntries(keyFields.map(f=>[f,k[f]]));
}
function storedKey(){try{const raw=localStorage.getItem(STORAGE_KEY);return raw?parseKey(raw):null;}catch{return null}}
function updateKeyUI(){const saved=Boolean(storedKey());$('savedKey').hidden=!saved;$('keyChooser').hidden=saved;}
function lock(){const f=$('archive');f.removeAttribute('srcdoc');f.removeAttribute('src');f.hidden=true;$('lock').hidden=true;$('panel').hidden=false;$('password').value='';$('key').value='';$('status').textContent='';updateKeyUI();}
$('lock').addEventListener('click',lock);
window.addEventListener('pagehide',lock);
$('forget').addEventListener('click',()=>{
  try{localStorage.removeItem(STORAGE_KEY);$('key').value='';$('password').value='';updateKeyUI();$('status').textContent='このブラウザに保存した閲覧鍵を削除しました。';}
  catch{$('status').textContent='閲覧鍵を削除できませんでした。ブラウザのサイトデータを削除してください。';}
});
updateKeyUI();
$('unlock').addEventListener('click',async()=>{
  const btn=$('unlock');btn.disabled=true;$('status').textContent='復号中…';
  try{
    if(!window.isSecureContext||!window.crypto?.subtle)throw Error('secure context required');
    const file=$('key').files[0]; if(file&&file.size>20000)throw Error('key format');
    const k=file?parseKey(await file.text()):storedKey();if(!k)throw Error('key missing');
    const salt=un64(k.salt),iv=un64(k.iv);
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
    const html=new TextDecoder('utf-8',{fatal:true}).decode(plain);new Uint8Array(plain).fill(0);
    // Remember only the password-encrypted key envelope, after successful decryption.
    // No password, plaintext key, or decrypted archives are stored.
    if(file&&$('remember').checked){try{localStorage.setItem(STORAGE_KEY,JSON.stringify(k));}catch{/* Locked view will request the key again. */}}
    $('archive').srcdoc=html;$('archive').hidden=false;$('lock').hidden=false;$('panel').hidden=true;$('key').value='';$('status').textContent='';
  }catch(e){$('password').value='';$('status').textContent='復号できません。閲覧鍵・パスワード・通信状態をご確認ください。';}finally{btn.disabled=false}
});
$('password').addEventListener('keydown',e=>{if(e.key==='Enter')$('unlock').click()});
