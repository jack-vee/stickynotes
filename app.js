/* Stickynotes: encrypted sticky notes synced through Google Drive's hidden app folder.
 *
 * Layout of this file:
 *   1. Helpers           5. Google Drive adapter     9. Note cards
 *   2. Local storage     6. App state + persistence 10. Editor
 *   3. Encryption        7. Sync                    11. Reminders
 *   4. Markdown          8. Setup / unlock screens  12. Menu + start-up
 */
(() => {
'use strict';

/* ================= 1. Helpers ================= */
const $ = id => document.getElementById(id);
const uid = () => crypto.randomUUID ? crypto.randomUUID() : Date.now().toString(36) + Math.random().toString(36).slice(2);
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const b64 = buf => btoa(String.fromCharCode(...new Uint8Array(buf)));
const unb64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
const debounce = (fn, ms) => { let t; return (...a) => { clearTimeout(t); t = setTimeout(() => fn(...a), ms); }; };
const clone = o => JSON.parse(JSON.stringify(o));
const COLORS = ['default', 'yellow', 'orange', 'red', 'pink', 'purple', 'blue', 'teal', 'green', 'grey'];
const MAX_DEPTH = 4;
const TOMBSTONE_DAYS = 90;

function fmtDue(value) {
  if (!value) return '';
  const d = new Date(value);
  if (isNaN(d)) return '';
  const sameYear = d.getFullYear() === new Date().getFullYear();
  return d.toLocaleString(undefined, { weekday: 'short', day: 'numeric', month: 'short', year: sameYear ? undefined : 'numeric', hour: '2-digit', minute: '2-digit' });
}
function relTime(ms) {
  const rtf = new Intl.RelativeTimeFormat(undefined, { numeric: 'auto' });
  const diff = ms - Date.now(), a = Math.abs(diff);
  if (a < 3600e3) return rtf.format(Math.round(diff / 60e3), 'minute');
  if (a < 86400e3) return rtf.format(Math.round(diff / 3600e3), 'hour');
  return rtf.format(Math.round(diff / 86400e3), 'day');
}
function dueState(item) {
  if (!item.due || item.done) return '';
  const t = new Date(item.due).getTime();
  if (isNaN(t)) return '';
  if (t < Date.now()) return 'overdue';
  if (t - Date.now() < 86400e3) return 'soon';
  return '';
}

let toastTimer;
function toast(msg, actionLabel, action) {
  const el = $('toast');
  el.innerHTML = `<span>${esc(msg)}</span>` + (actionLabel ? `<button>${esc(actionLabel)}</button>` : '');
  el.hidden = false;
  if (actionLabel) el.querySelector('button').onclick = () => { el.hidden = true; action(); };
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { el.hidden = true; }, actionLabel ? 7000 : 3500);
}

/* ================= 2. Local storage (IndexedDB) ================= */
const DB_NAME = 'stickynotes', STORE = 'kv';
let dbp;
function db() {
  return dbp ||= new Promise((res, rej) => {
    const r = indexedDB.open(DB_NAME, 1);
    r.onupgradeneeded = () => r.result.createObjectStore(STORE);
    r.onsuccess = () => res(r.result);
    r.onerror = () => rej(r.error);
  });
}
async function idb(mode, fn) {
  const d = await db();
  return new Promise((res, rej) => {
    const tx = d.transaction(STORE, mode);
    const req = fn(tx.objectStore(STORE));
    tx.oncomplete = () => res(req && req.result);
    tx.onerror = () => rej(tx.error);
  });
}
const idbGet = k => idb('readonly', s => s.get(k));
const idbSet = (k, v) => idb('readwrite', s => s.put(v, k));
const idbDel = k => idb('readwrite', s => s.delete(k));
const idbClear = () => idb('readwrite', s => s.clear());

/* ================= 3. Encryption =================
 * Passphrase -> PBKDF2-SHA256 (600,000 rounds, random 16-byte salt) -> AES-256-GCM key.
 * The key is created non-extractable: even when "stay unlocked" keeps it in IndexedDB,
 * the raw key bytes can't be read back out by script.
 * Every save uses a fresh random 12-byte IV. GCM also detects tampering and wrong passphrases. */
const KDF_ITERATIONS = 600000;

async function deriveKey(passphrase, saltB64, iterations) {
  const base = await crypto.subtle.importKey('raw', new TextEncoder().encode(passphrase.normalize('NFC')), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey(
    { name: 'PBKDF2', hash: 'SHA-256', salt: unb64(saltB64), iterations },
    base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}
function newKdf() {
  return { name: 'PBKDF2', hash: 'SHA-256', iterations: KDF_ITERATIONS, salt: b64(crypto.getRandomValues(new Uint8Array(16))) };
}
async function seal(key, kdf, payload) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, new TextEncoder().encode(JSON.stringify(payload)));
  return { app: 'stickynotes', v: 1, kdf, iv: b64(iv), data: b64(ct) };
}
async function open(key, env) {
  if (!env || env.app !== 'stickynotes' || env.v !== 1) throw new Error('Not a Stickynotes file');
  const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64(env.iv) }, key, unb64(env.data));
  return JSON.parse(new TextDecoder().decode(pt));
}

/* ================= 4. Markdown =================
 * Small, safe renderer: everything is HTML-escaped first, then a fixed set of Markdown
 * patterns is turned into tags. Raw HTML in a note is shown as text, never run. */
const safeUrl = u => /^(https?:|mailto:)/i.test(u);

function mdInline(src) {
  let s = esc(src);
  const codes = [];
  s = s.replace(/`([^`]+)`/g, (_, c) => { codes.push(c); return `\u0000${codes.length - 1}\u0000`; });
  s = s.replace(/\[([^\]]+)\]\(([^)\s]+)\)/g, (m, t, u) => safeUrl(u) ? `<a href="${u}" target="_blank" rel="noopener noreferrer">${t}</a>` : m);
  s = s.replace(/(^|[\s(])(https?:\/\/[^\s<)]+)/g, (_, p, u) => `${p}<a href="${u}" target="_blank" rel="noopener noreferrer">${u}</a>`);
  s = s.replace(/\*\*(.+?)\*\*/g, '<strong>$1</strong>').replace(/__(.+?)__/g, '<strong>$1</strong>');
  s = s.replace(/(^|[^*])\*(?!\s)([^*]+?)\*/g, '$1<em>$2</em>').replace(/(^|[^\w])_(?!\s)([^_]+?)_(?!\w)/g, '$1<em>$2</em>');
  s = s.replace(/~~(.+?)~~/g, '<del>$1</del>');
  return s.replace(/\u0000(\d+)\u0000/g, (_, i) => `<code>${codes[i]}</code>`);
}

function mdList(items) {
  let out = '';
  const stack = [];
  for (const it of items) {
    while (stack.length && it.indent < stack[stack.length - 1].indent) out += `</li></${stack.pop().tag}>`;
    const top = stack[stack.length - 1];
    if (!top || it.indent > top.indent) {
      const tag = it.ordered ? 'ol' : 'ul';
      stack.push({ indent: it.indent, tag });
      out += `<${tag}><li>`;
    } else out += '</li><li>';
    const task = it.text.match(/^\[( |x|X)\]\s+(.*)$/);
    out += task ? `${task[1] === ' ' ? '☐' : '☑'} ${mdInline(task[2])}` : mdInline(it.text);
  }
  while (stack.length) out += `</li></${stack.pop().tag}>`;
  return out;
}

function md(src) {
  const lines = String(src || '').replace(/\r\n?/g, '\n').split('\n');
  let html = '', para = [], i = 0;
  const flush = () => { if (para.length) { html += `<p>${para.map(mdInline).join('<br>')}</p>`; para = []; } };
  const listRe = /^(\s*)([-*+]|\d+[.)])\s+(.*)$/;
  const sepRe = /^\s*\|?\s*:?-{2,}:?\s*(\|\s*:?-{2,}:?\s*)*\|?\s*$/;
  const cells = l => l.trim().replace(/^\||\|$/g, '').split('|').map(c => mdInline(c.trim()));
  while (i < lines.length) {
    const l = lines[i];
    let m;
    if (/^\s*```/.test(l)) {
      flush();
      const code = [];
      i++;
      while (i < lines.length && !/^\s*```/.test(lines[i])) code.push(lines[i++]);
      i++;
      html += `<pre><code>${esc(code.join('\n'))}</code></pre>`;
      continue;
    }
    if (!l.trim()) { flush(); i++; continue; }
    if ((m = l.match(/^(#{1,4})\s+(.*)$/))) { flush(); html += `<h${m[1].length}>${mdInline(m[2])}</h${m[1].length}>`; i++; continue; }
    if (/^\s*([-*_])(\s*\1){2,}\s*$/.test(l)) { flush(); html += '<hr>'; i++; continue; }
    if (/^\s*>/.test(l)) {
      flush();
      const q = [];
      while (i < lines.length && /^\s*>/.test(lines[i])) q.push(lines[i++].replace(/^\s*>\s?/, ''));
      html += `<blockquote>${md(q.join('\n'))}</blockquote>`;
      continue;
    }
    if (l.includes('|') && i + 1 < lines.length && sepRe.test(lines[i + 1])) {
      flush();
      let t = `<table><thead><tr>${cells(l).map(c => `<th>${c}</th>`).join('')}</tr></thead><tbody>`;
      i += 2;
      while (i < lines.length && lines[i].includes('|') && lines[i].trim()) t += `<tr>${cells(lines[i++]).map(c => `<td>${c}</td>`).join('')}</tr>`;
      html += t + '</tbody></table>';
      continue;
    }
    if (listRe.test(l)) {
      flush();
      const items = [];
      while (i < lines.length && (m = lines[i].match(listRe))) {
        items.push({ indent: m[1].replace(/\t/g, '    ').length, ordered: /\d/.test(m[2]), text: m[3] });
        i++;
      }
      html += mdList(items);
      continue;
    }
    para.push(l);
    i++;
  }
  flush();
  return html;
}

/* ================= 5. Google Drive adapter =================
 * Uses Google Identity Services (popup sign-in) for a short-lived access token with the
 * "drive.appdata" scope, which can see ONLY this app's own hidden folder, not your other files.
 * The notebook is one encrypted file: stickynotes-vault.json. */
const VAULT_NAME = 'stickynotes-vault.json';
const DRIVE_SCOPE = 'https://www.googleapis.com/auth/drive.appdata';
const SCOPES = `${DRIVE_SCOPE} openid email`;

class AuthError extends Error {}

const GoogleDrive = {
  needsClientId: true,
  token: null,
  exp: 0,
  gisPromise: null,
  clientId() { return (window.STICKY_CONFIG && window.STICKY_CONFIG.googleClientId) || localStorage.getItem('sn.clientId') || ''; },
  preload() {
    return this.gisPromise ||= new Promise((res, rej) => {
      if (window.google?.accounts?.oauth2) return res();
      const s = document.createElement('script');
      s.src = 'https://accounts.google.com/gsi/client';
      s.async = true;
      s.onload = res;
      s.onerror = () => { this.gisPromise = null; rej(new Error('Could not reach Google. Are you offline?')); };
      document.head.appendChild(s);
    });
  },
  hasToken() { return !!this.token && Date.now() < this.exp - 60e3; },
  async signIn(hint) {
    await this.preload();
    await new Promise((res, rej) => {
      const client = google.accounts.oauth2.initTokenClient({
        client_id: this.clientId(),
        scope: SCOPES,
        hint: hint || undefined,
        callback: r => {
          if (r.error) return rej(new Error(r.error_description || r.error));
          if (!google.accounts.oauth2.hasGrantedAllScopes(r, DRIVE_SCOPE)) return rej(new Error('Please allow access to the app folder in Google Drive. Without it, notes can\'t sync.'));
          this.token = r.access_token;
          this.exp = Date.now() + Number(r.expires_in || 3600) * 1000;
          res();
        },
        error_callback: e => rej(new Error(e.type === 'popup_closed' ? 'Sign-in window was closed.' : e.type === 'popup_failed_to_open' ? 'The sign-in pop-up was blocked. Allow pop-ups for this site and try again.' : (e.message || 'Sign-in failed.')))
      });
      client.requestAccessToken({ prompt: hint ? '' : 'select_account' });
    });
    try {
      const u = await this.api('GET', 'https://www.googleapis.com/oauth2/v3/userinfo');
      if (u.email) localStorage.setItem('sn.email', u.email);
    } catch { /* the email is only a convenience hint */ }
  },
  async signOut() {
    if (this.token && window.google?.accounts?.oauth2) { try { google.accounts.oauth2.revoke(this.token, () => {}); } catch {} }
    this.token = null;
  },
  async api(method, url, body, headers = {}) {
    if (!this.hasToken()) throw new AuthError('Not signed in');
    const res = await fetch(url, { method, body, headers: { Authorization: `Bearer ${this.token}`, ...headers } });
    if (res.status === 401) { this.token = null; throw new AuthError('Google session expired'); }
    if (!res.ok) { const e = new Error(`Google Drive error ${res.status}`); e.status = res.status; throw e; }
    const type = res.headers.get('content-type') || '';
    return type.includes('json') ? res.json() : res.text();
  },
  async findVault() {
    const q = encodeURIComponent(`name='${VAULT_NAME}' and trashed=false`);
    const r = await this.api('GET', `https://www.googleapis.com/drive/v3/files?spaces=appDataFolder&q=${q}&orderBy=modifiedTime%20desc&fields=files(id,modifiedTime)`);
    return r.files && r.files[0] || null;
  },
  async download(id) {
    const r = await this.api('GET', `https://www.googleapis.com/drive/v3/files/${id}?alt=media`);
    return typeof r === 'string' ? JSON.parse(r) : r;
  },
  async create(env) {
    const boundary = 'sn' + uid().replace(/-/g, '');
    const body = `--${boundary}\r\nContent-Type: application/json; charset=UTF-8\r\n\r\n` +
      JSON.stringify({ name: VAULT_NAME, parents: ['appDataFolder'], mimeType: 'application/json' }) +
      `\r\n--${boundary}\r\nContent-Type: application/json\r\n\r\n${JSON.stringify(env)}\r\n--${boundary}--`;
    const r = await this.api('POST', 'https://www.googleapis.com/upload/drive/v3/files?uploadType=multipart&fields=id', body, { 'Content-Type': `multipart/related; boundary=${boundary}` });
    return r.id;
  },
  async update(id, env) {
    await this.api('PATCH', `https://www.googleapis.com/upload/drive/v3/files/${id}?uploadType=media&fields=id`, JSON.stringify(env), { 'Content-Type': 'application/json' });
  }
};
// A test harness can swap in a fake Drive by defining window.__driveAdapter before this script runs.
const drive = window.__driveAdapter || GoogleDrive;

/* ================= 6. App state + persistence ================= */
const S = {
  key: null,       // AES-GCM CryptoKey (never leaves the browser)
  kdf: null,       // { salt, iterations, ... }, stored in clear next to the ciphertext (that's normal)
  notes: [],
  fileId: null,    // Drive file id of the vault
  localRev: 0, syncedRev: 0,
  editingId: null,
  query: ''
};
const isDirty = () => S.localRev !== S.syncedRev;

const persistable = () => S.notes.filter(n => !n._fresh);
async function saveLocalNow() {
  const env = await seal(S.key, S.kdf, { notes: persistable(), savedAt: Date.now() });
  await idbSet('vault', env);
  await idbSet('dirty', isDirty());
}
const saveLocal = debounce(() => saveLocalNow().catch(e => console.error(e)), 300);
const syncSoon = debounce(() => sync(), 2500);
const renderSoon = debounce(() => render(), 120);

function touch(note) {
  note.updated = Date.now();
  S.localRev++;
  saveLocal();
  syncSoon();
  renderSoon();
}

function mergeNotes(local, remote, keepLocalId) {
  const map = new Map(local.map(n => [n.id, n]));
  for (const r of remote || []) {
    const l = map.get(r.id);
    if (!l || (r.updated > l.updated && r.id !== keepLocalId)) map.set(r.id, r);
  }
  const cutoff = Date.now() - TOMBSTONE_DAYS * 86400e3;
  return [...map.values()].filter(n => !(n.deleted && n.updated < cutoff));
}
const fingerprint = list => list.map(n => n.id + ':' + n.updated).sort().join('|');

/* ================= 7. Sync ================= */
let syncing = false, syncAgain = false, lastSyncAt = 0;

function setSync(state, text) {
  const b = $('sync-btn');
  b.className = 'sync ' + ({ ok: 'ok', busy: 'busy', err: 'err' }[state] || '');
  $('sync-text').textContent = text;
  b.title = text;
  const banner = $('banner');
  if (state === 'signin') {
    banner.innerHTML = `<span>Not syncing. Connect Google to back up and sync your notes.</span><button class="btn primary" id="connect-btn">Connect Google</button>`;
    banner.hidden = false;
    $('connect-btn').onclick = () => sync({ interactive: true });
  } else if (state === 'err' && text.startsWith('!')) {
    banner.innerHTML = `<span>${esc(text.slice(1))}</span>`;
    banner.hidden = false;
  } else banner.hidden = true;
}

async function sync({ interactive = false } = {}) {
  if (!S.key) return;
  if (syncing) { syncAgain = true; return; }
  if (!navigator.onLine) { setSync('', isDirty() ? 'Offline (changes saved here)' : 'Offline'); return; }
  syncing = true;
  try {
    if (!drive.hasToken()) {
      if (!interactive) { setSync('signin', 'Not connected'); return; }
      setSync('busy', 'Signing in…');
      await drive.signIn(localStorage.getItem('sn.email'));
    }
    setSync('busy', 'Syncing…');
    const revAtStart = S.localRev;
    let fileId = S.fileId, remote = null;
    if (!fileId) { const f = await drive.findVault(); if (f) fileId = f.id; }
    if (fileId) {
      try { remote = await drive.download(fileId); }
      catch (e) { if (e.status === 404) { fileId = null; } else throw e; }
    }
    let needUpload = true;
    if (remote) {
      if (remote.kdf?.salt !== S.kdf.salt) throw new Error('!The notebook in Google Drive was created with a different passphrase. Use "Sign out of this device" in the menu, then sign in again and unlock with that passphrase.');
      let data;
      try { data = await open(S.key, remote); }
      catch { throw new Error('!Couldn\'t decrypt the notebook in Google Drive with this passphrase.'); }
      const merged = mergeNotes(S.notes, data.notes, S.editingId);
      const changedHere = fingerprint(merged) !== fingerprint(S.notes);
      needUpload = isDirty() || fingerprint(merged.filter(n => !n._fresh)) !== fingerprint(data.notes || []);
      if (changedHere) { S.notes = merged; render(); if (S.editingId) refreshEditorMeta(); }
    }
    if (needUpload) {
      const env = await seal(S.key, S.kdf, { notes: persistable(), savedAt: Date.now() });
      if (fileId) await drive.update(fileId, env);
      else fileId = await drive.create(env);
    }
    S.fileId = fileId;
    await idbSet('fileId', fileId);
    if (S.localRev === revAtStart) S.syncedRev = revAtStart;
    await saveLocalNow();
    lastSyncAt = Date.now();
    setSync('ok', 'Synced ' + new Date().toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit' }));
  } catch (e) {
    console.error(e);
    if (e instanceof AuthError) setSync('signin', 'Not connected');
    else setSync('err', e.message.startsWith('!') ? e.message : 'Sync failed: ' + e.message);
    if (interactive && !(e instanceof AuthError) && !e.message.startsWith('!')) toast(e.message);
  } finally {
    syncing = false;
    if (syncAgain) { syncAgain = false; setTimeout(() => sync(), 200); }
  }
}

/* ================= 8. Setup / unlock screens ================= */
function showGate(step, msg) {
  $('app').hidden = true;
  $('gate').hidden = false;
  for (const s of ['clientid', 'signin', 'create', 'unlock']) $('gate-' + s).hidden = s !== step;
  $('gate-error').hidden = true;
  $('gate-busy').hidden = true;
  if (step === 'clientid') $('origin-text').textContent = location.origin;
  if (step === 'unlock' && msg) $('unlock-msg').textContent = msg;
  const f = $('gate-' + step).querySelector('input');
  if (f) setTimeout(() => f.focus(), 50);
}
function gateError(msg) { $('gate-busy').hidden = true; $('gate-error').textContent = msg; $('gate-error').hidden = false; }
function gateBusy(on, text = 'Working…') { $('gate-busy').textContent = text; $('gate-busy').hidden = !on; if (on) $('gate-error').hidden = true; }

let pendingRemote = null; // vault found in Drive during first-time setup

async function boot() {
  try {
    const [vault, key, fileId, dirty] = await Promise.all([idbGet('vault'), idbGet('key'), idbGet('fileId'), idbGet('dirty')]);
    S.fileId = fileId || null;
    if (dirty) { S.localRev = 1; S.syncedRev = 0; }
    if (vault) {
      S.kdf = vault.kdf;
      if (key) {
        try { return enterApp(key, (await open(key, vault)).notes); }
        catch { await idbDel('key'); }
      }
      return showGate('unlock');
    }
    if (drive.needsClientId && !drive.clientId()) return showGate('clientid');
    drive.preload && drive.preload().catch(() => {});
    showGate('signin');
  } catch (e) {
    console.error(e);
    showGate('signin');
    gateError('This browser blocked local storage (private mode?). Stickynotes needs it to work.');
  }
}

$('clientid-save').onclick = () => {
  const v = $('clientid-input').value.trim();
  if (!/^[\w-]+\.apps\.googleusercontent\.com$/.test(v)) return gateError('That doesn\'t look like a Client ID. It ends in .apps.googleusercontent.com');
  localStorage.setItem('sn.clientId', v);
  GoogleDrive.preload().catch(() => {});
  showGate('signin');
};

$('signin-btn').onclick = async () => {
  try {
    gateBusy(true, 'Waiting for Google…');
    await drive.signIn(localStorage.getItem('sn.email'));
    gateBusy(true, 'Looking for your notebook…');
    const f = await drive.findVault();
    if (f) {
      pendingRemote = { id: f.id, env: await drive.download(f.id) };
      showGate('unlock', 'Found your notebook in Google Drive. Enter your passphrase to unlock it on this device.');
    } else showGate('create');
  } catch (e) { gateError(e.message); }
};

$('gate-create').onsubmit = async e => {
  e.preventDefault();
  const p1 = $('new-pass').value, p2 = $('new-pass2').value;
  if (p1.length < 8) return gateError('Use at least 8 characters. A short sentence works well.');
  if (p1 !== p2) return gateError('The two passphrases don\'t match.');
  gateBusy(true, 'Creating your encrypted notebook…');
  S.kdf = newKdf();
  const key = await deriveKey(p1, S.kdf.salt, S.kdf.iterations);
  if ($('remember-create').checked) await idbSet('key', key);
  $('new-pass').value = $('new-pass2').value = '';
  const welcome = {
    id: uid(), title: 'Welcome to Stickynotes', color: 'yellow', pinned: true, created: Date.now(), updated: Date.now(),
    blocks: [
      { id: uid(), kind: 'text', text: 'Notes are **encrypted on this device** before they sync to your Google Drive.\n\n- Text supports *Markdown*\n- Tick lists can be nested (Tab / ⇥)\n- To-dos have due dates and a **DONE** button' },
      { id: uid(), kind: 'check', items: [
        { id: uid(), text: 'Try a tick list', done: true, depth: 0 },
        { id: uid(), text: 'Nested item', done: false, depth: 1 },
        { id: uid(), text: 'Delete this note when you\'re ready', done: false, depth: 0 }] }
    ]
  };
  S.localRev = 1;
  await enterApp(key, [welcome]);
  await saveLocalNow();
  sync({ interactive: false });
};

$('gate-unlock').onsubmit = async e => {
  e.preventDefault();
  const pass = $('unlock-pass').value;
  gateBusy(true, 'Unlocking…');
  try {
    let notes;
    if (pendingRemote) {
      S.kdf = pendingRemote.env.kdf;
      const key = await deriveKey(pass, S.kdf.salt, S.kdf.iterations);
      try { notes = (await open(key, pendingRemote.env)).notes; } catch { return gateError('Wrong passphrase. Try again.'); }
      S.fileId = pendingRemote.id;
      await idbSet('fileId', S.fileId);
      pendingRemote = null;
      if ($('remember-unlock').checked) await idbSet('key', key);
      S.localRev = S.syncedRev = 0;
      await enterApp(key, notes);
      await saveLocalNow();
    } else {
      const vault = await idbGet('vault');
      const key = await deriveKey(pass, vault.kdf.salt, vault.kdf.iterations);
      try { notes = (await open(key, vault)).notes; } catch { return gateError('Wrong passphrase. Try again.'); }
      if ($('remember-unlock').checked) await idbSet('key', key);
      await enterApp(key, notes);
    }
    $('unlock-pass').value = '';
  } catch (err) { gateError(err.message); }
};

async function enterApp(key, notes) {
  S.key = key;
  S.notes = notes || [];
  $('gate').hidden = true;
  $('app').hidden = false;
  render();
  setSync('', 'Not connected');
  drive.preload && drive.preload().catch(() => {});
  if (drive.hasToken()) sync(); else setSync('signin', 'Not connected');
  startReminders();
}

/* ================= 9. Note cards ================= */
const visibleNotes = () => {
  const q = S.query.trim().toLowerCase();
  return S.notes.filter(n => !n.deleted && !n._fresh).filter(n => !q || noteText(n).toLowerCase().includes(q));
};
function noteText(n) {
  return [n.title, ...n.blocks.map(b => b.kind === 'text' ? b.text : b.items.map(i => i.text).join(' '))].join(' ');
}
const sortTodos = items => [...items].sort((a, b) =>
  (a.done - b.done) || ((a.due ? new Date(a.due) : Infinity) - (b.due ? new Date(b.due) : Infinity)));

function cardBlock(b) {
  if (b.kind === 'text') return b.text.trim() ? `<div class="block md">${md(b.text)}</div>` : '';
  if (b.kind === 'check') {
    if (!b.items.length) return '';
    const shown = b.items.slice(0, 15);
    return `<ul class="block items">${shown.map(it => `
      <li style="margin-left:${it.depth * 18}px">
        <input type="checkbox" data-check="${b.id}:${it.id}" ${it.done ? 'checked' : ''} aria-label="Tick ${esc(it.text)}">
        <span class="${it.done ? 'done-text' : ''}">${esc(it.text) || '&nbsp;'}</span>
      </li>`).join('')}</ul>${b.items.length > 15 ? `<div class="more">+ ${b.items.length - 15} more</div>` : ''}`;
  }
  if (b.kind === 'todo') {
    if (!b.items.length) return '';
    const sorted = sortTodos(b.items), shown = sorted.slice(0, 8);
    return `<ul class="block items">${shown.map(it => {
      const st = dueState(it);
      return `<li class="todo-row">
        <span class="${it.done ? 'done-text' : ''}">${esc(it.text) || '&nbsp;'}</span>
        <button class="done-btn ${it.done ? 'is-done' : ''}" data-done="${b.id}:${it.id}">${it.done ? '✓ DONE' : 'DONE'}</button>
        <span class="due ${st}">${it.due ? (st === 'overdue' ? 'Overdue · ' : '') + esc(fmtDue(it.due)) : 'No due date'}</span>
      </li>`;
    }).join('')}</ul>${sorted.length > 8 ? `<div class="more">+ ${sorted.length - 8} more</div>` : ''}`;
  }
  return '';
}

function cardHTML(n) {
  const body = n.blocks.map(cardBlock).join('');
  return `<article class="card" data-id="${esc(n.id)}" data-color="${esc(n.color || 'default')}" tabindex="0" aria-label="${esc(n.title || 'Note')}">
    ${n.pinned ? '<span class="pin" aria-hidden="true">📌</span>' : ''}
    ${n.title ? `<h3>${esc(n.title)}</h3>` : ''}
    ${body || (n.title ? '' : '<div class="more">Empty note</div>')}
  </article>`;
}

function render() {
  const list = visibleNotes().sort((a, b) => b.updated - a.updated);
  const pinned = list.filter(n => n.pinned), others = list.filter(n => !n.pinned);
  $('pinned').innerHTML = pinned.map(cardHTML).join('');
  $('others').innerHTML = others.map(cardHTML).join('');
  $('pinned-h').hidden = !pinned.length;
  $('others-h').hidden = !pinned.length || !others.length;
  $('empty').hidden = !!list.length;
  $('empty').textContent = S.query ? 'No notes match your search.' : 'No notes yet. Pick a note type above to start one.';
  renderDueStrip();
}

function renderDueStrip() {
  const due = [];
  for (const n of S.notes) if (!n.deleted) for (const b of n.blocks) if (b.kind === 'todo')
    for (const it of b.items) { const st = dueState(it); if (st) due.push({ n, it, st, t: new Date(it.due).getTime() }); }
  due.sort((a, b) => a.t - b.t);
  const el = $('due-strip');
  el.hidden = !due.length;
  el.innerHTML = due.slice(0, 6).map(d =>
    `<button class="chip ${d.st}" data-open="${esc(d.n.id)}">${d.st === 'overdue' ? '⚠ ' : '⏰ '}${esc(d.it.text || 'To-do')} · ${esc(relTime(d.t))}</button>`).join('') +
    (due.length > 6 ? `<span class="chip">+${due.length - 6} more</span>` : '');
}

const findNote = id => S.notes.find(n => n.id === id);
function findItem(ref) {
  const [bid, iid] = ref.split(':');
  for (const n of S.notes) for (const b of n.blocks) if (b.id === bid) {
    const idx = b.items.findIndex(i => i.id === iid);
    if (idx >= 0) return { n, b, it: b.items[idx], idx };
  }
  return null;
}
function setChecked(b, idx, done) {
  const base = b.items[idx];
  base.done = done;
  for (let j = idx + 1; j < b.items.length && b.items[j].depth > base.depth; j++) b.items[j].done = done;
}
function toggleTodo(it) { it.done = !it.done; it.doneAt = it.done ? Date.now() : null; }

function onGridClick(e) {
  const t = e.target;
  if (t.closest('a')) return; // links open normally
  const chk = t.closest('[data-check]');
  if (chk) { const f = findItem(chk.dataset.check); if (f) { setChecked(f.b, f.idx, chk.checked); touch(f.n); render(); } return; }
  const done = t.closest('[data-done]');
  if (done) {
    const f = findItem(done.dataset.done);
    if (f) { toggleTodo(f.it); touch(f.n); render(); if (f.it.done) toast('Marked done', 'Undo', () => { toggleTodo(f.it); touch(f.n); render(); }); }
    return;
  }
  const card = t.closest('.card');
  if (card) openEditor(card.dataset.id);
}
for (const id of ['pinned', 'others']) {
  $(id).addEventListener('click', onGridClick);
  $(id).addEventListener('keydown', e => { if (e.key === 'Enter' && e.target.classList.contains('card')) openEditor(e.target.dataset.id); });
}
$('due-strip').addEventListener('click', e => { const b = e.target.closest('[data-open]'); if (b) openEditor(b.dataset.open); });
$('search').addEventListener('input', e => { S.query = e.target.value; render(); });

/* ================= 10. Editor ================= */
const ed = $('editor');
const textViews = {}; // blockId -> 'edit' | 'preview' (not synced)

function newBlock(kind) {
  if (kind === 'text') return { id: uid(), kind, text: '' };
  if (kind === 'check') return { id: uid(), kind, items: [{ id: uid(), text: '', done: false, depth: 0 }] };
  return { id: uid(), kind: 'todo', items: [{ id: uid(), text: '', due: '', done: false, doneAt: null }] };
}

document.querySelectorAll('[data-new]').forEach(btn => btn.onclick = () => {
  const n = { id: uid(), title: '', color: 'default', pinned: false, created: Date.now(), updated: Date.now(), blocks: [newBlock(btn.dataset.new)] };
  S.notes.push(n);
  n._fresh = true; // not counted as a change until something is typed
  openEditor(n.id);
});

function openEditor(id) {
  const n = findNote(id);
  if (!n) return;
  S.editingId = id;
  ed.dataset.color = n.color || 'default';
  $('ed-title').value = n.title || '';
  renderColors(n);
  $('ed-pin').classList.toggle('ed-pinned', !!n.pinned);
  $('ed-pin').title = n.pinned ? 'Unpin' : 'Pin';
  renderBlocks(n);
  refreshEditorMeta();
  if (!ed.open) ed.showModal();
  const first = ed.querySelector(n._fresh ? '#ed-blocks textarea, #ed-blocks .txt' : '#ed-title');
  if (first && n._fresh) first.focus(); else $('ed-close').focus();
}
function refreshEditorMeta() {
  const n = findNote(S.editingId);
  if (n) $('ed-meta').textContent = 'Edited ' + new Date(n.updated).toLocaleString();
}
function editTouch(n) { delete n._fresh; touch(n); refreshEditorMeta(); }

function renderColors(n) {
  $('ed-colors').innerHTML = COLORS.map(c =>
    `<button class="swatch" data-color="${c}" data-swatch="${c}" role="radio" aria-checked="${(n.color || 'default') === c}" aria-label="${c}" title="${c}"></button>`).join('');
}

function blockHead(b, label, extra = '') {
  return `<div class="ed-block-head"><span>${label}</span><span class="spacer"></span>${extra}
    <button data-bact="up" data-b="${b.id}" title="Move up" aria-label="Move section up">↑</button>
    <button data-bact="down" data-b="${b.id}" title="Move down" aria-label="Move section down">↓</button>
    <button data-bact="remove" data-b="${b.id}" title="Remove section" aria-label="Remove section">✕</button></div>`;
}

function renderBlocks(n, focus) {
  $('ed-blocks').innerHTML = n.blocks.map(b => {
    if (b.kind === 'text') {
      const view = textViews[b.id] || (b.text.trim() && !n._fresh ? 'preview' : 'edit');
      textViews[b.id] = view;
      const head = blockHead(b, 'Text · Markdown',
        `<button data-bact="edit" data-b="${b.id}" aria-pressed="${view === 'edit'}">Edit</button><button data-bact="preview" data-b="${b.id}" aria-pressed="${view === 'preview'}">Preview</button>`);
      return `<div class="ed-block">${head}${view === 'edit'
        ? `<textarea class="ed-text" data-text="${b.id}" placeholder="Write here… **bold**, *italic*, - lists, # headings, [links](https://…)">${esc(b.text)}</textarea>`
        : `<div class="ed-preview md" data-bact="edit" data-b="${b.id}">${md(b.text) || '<span class="more">Empty. Tap to write.</span>'}</div>`}</div>`;
    }
    if (b.kind === 'check') {
      return `<div class="ed-block">${blockHead(b, 'Tick list')}${b.items.map(it => `
        <div class="ed-row" style="padding-left:${it.depth * 22}px">
          <input type="checkbox" data-icheck="${b.id}:${it.id}" ${it.done ? 'checked' : ''} aria-label="Tick">
          <input class="txt ${it.done ? 'done-text' : ''}" data-itext="${b.id}:${it.id}" value="${esc(it.text)}" placeholder="List item" aria-label="List item">
          <button class="mini" data-iact="out" data-i="${b.id}:${it.id}" title="Outdent (Shift+Tab)" aria-label="Outdent">⇤</button>
          <button class="mini" data-iact="in" data-i="${b.id}:${it.id}" title="Indent (Tab)" aria-label="Indent">⇥</button>
          <button class="mini" data-iact="del" data-i="${b.id}:${it.id}" title="Delete item" aria-label="Delete item">✕</button>
        </div>`).join('')}
        <button class="ed-addrow" data-iact="add" data-i="${b.id}:">+ List item</button></div>`;
    }
    return `<div class="ed-block">${blockHead(b, 'To-do list')}${b.items.map(it => `
      <div class="ed-row ed-todo">
        <input class="txt ${it.done ? 'done-text' : ''}" data-itext="${b.id}:${it.id}" value="${esc(it.text)}" placeholder="To-do" aria-label="To-do">
        <input type="datetime-local" data-idue="${b.id}:${it.id}" value="${esc(it.due || '')}" aria-label="Due date and time">
        <button class="done-btn ${it.done ? 'is-done' : ''}" data-iact="done" data-i="${b.id}:${it.id}">${it.done ? '✓ DONE' : 'DONE'}</button>
        <button class="mini" data-iact="del" data-i="${b.id}:${it.id}" title="Delete to-do" aria-label="Delete to-do">✕</button>
      </div>`).join('')}
      <button class="ed-addrow" data-iact="add" data-i="${b.id}:">+ To-do</button></div>`;
  }).join('');
  if (focus) {
    const el = ed.querySelector(`[data-itext="${focus.ref}"], [data-text="${focus.ref}"]`);
    if (el) { el.focus(); const p = focus.caret === 'start' ? 0 : el.value.length; el.setSelectionRange?.(p, p); }
  }
}

function editorItem(ref) {
  const n = findNote(S.editingId);
  const [bid, iid] = ref.split(':');
  const b = n && n.blocks.find(x => x.id === bid);
  const idx = b && iid ? b.items.findIndex(i => i.id === iid) : -1;
  return { n, b, idx, it: idx >= 0 ? b.items[idx] : null };
}
const subtreeEnd = (items, idx) => { let j = idx + 1; while (j < items.length && items[j].depth > items[idx].depth) j++; return j; };

function indent(n, b, idx, delta) {
  const it = b.items[idx];
  const maxD = idx === 0 ? 0 : Math.min(MAX_DEPTH, b.items[idx - 1].depth + 1);
  const nd = Math.max(0, Math.min(maxD, it.depth + delta));
  const d = nd - it.depth;
  if (!d) return;
  const end = subtreeEnd(b.items, idx);
  for (let j = idx; j < end; j++) b.items[j].depth = Math.max(0, Math.min(MAX_DEPTH, b.items[j].depth + d));
  editTouch(n);
  renderBlocks(n, { ref: `${b.id}:${it.id}` });
}
function addItem(n, b, afterIdx, depth) {
  const it = b.kind === 'check' ? { id: uid(), text: '', done: false, depth: depth || 0 } : { id: uid(), text: '', due: '', done: false, doneAt: null };
  b.items.splice(afterIdx + 1, 0, it);
  editTouch(n);
  renderBlocks(n, { ref: `${b.id}:${it.id}` });
}

ed.addEventListener('input', e => {
  const t = e.target, n = findNote(S.editingId);
  if (!n) return;
  if (t.id === 'ed-title') { n.title = t.value; return editTouch(n); }
  if (t.dataset.text) { const b = n.blocks.find(x => x.id === t.dataset.text); b.text = t.value; return editTouch(n); }
  if (t.dataset.itext) { const f = editorItem(t.dataset.itext); f.it.text = t.value; return editTouch(n); }
  if (t.dataset.idue) { const f = editorItem(t.dataset.idue); f.it.due = t.value; return editTouch(n); }
});
ed.addEventListener('change', e => {
  const t = e.target;
  if (!t.dataset.icheck) return;
  const f = editorItem(t.dataset.icheck);
  setChecked(f.b, f.idx, t.checked);
  editTouch(f.n);
  renderBlocks(f.n);
});
ed.addEventListener('keydown', e => {
  const t = e.target;
  if (!t.dataset.itext) return;
  const f = editorItem(t.dataset.itext);
  if (!f.it) return;
  if (e.key === 'Enter') {
    e.preventDefault();
    if (f.b.kind === 'check' && !f.it.text && f.it.depth > 0) return indent(f.n, f.b, f.idx, -1);
    addItem(f.n, f.b, f.idx, f.it.depth);
  } else if (e.key === 'Tab' && f.b.kind === 'check') {
    e.preventDefault();
    indent(f.n, f.b, f.idx, e.shiftKey ? -1 : 1);
  } else if (e.key === 'Backspace' && !t.value && f.b.items.length > 1) {
    e.preventDefault();
    f.b.items.splice(f.idx, 1);
    editTouch(f.n);
    const prev = f.b.items[Math.max(0, f.idx - 1)];
    renderBlocks(f.n, { ref: `${f.b.id}:${prev.id}` });
  }
});
ed.addEventListener('click', e => {
  const t = e.target;
  if (t === ed) return closeEditor(); // backdrop
  if (t.closest('a')) return;         // links in a preview open normally
  const n = findNote(S.editingId);
  if (!n) return;
  const sw = t.closest('[data-swatch]');
  if (sw) { n.color = sw.dataset.swatch; ed.dataset.color = n.color; renderColors(n); return editTouch(n); }
  const add = t.closest('[data-add]');
  if (add) {
    const b = newBlock(add.dataset.add);
    n.blocks.push(b);
    textViews[b.id] = 'edit';
    editTouch(n);
    const ref = b.kind === 'text' ? b.id : `${b.id}:${b.items[0].id}`;
    return renderBlocks(n, { ref });
  }
  const ba = t.closest('[data-bact]');
  if (ba) {
    const i = n.blocks.findIndex(x => x.id === ba.dataset.b), b = n.blocks[i];
    switch (ba.dataset.bact) {
      case 'edit': textViews[b.id] = 'edit'; return renderBlocks(n, { ref: b.id });
      case 'preview': textViews[b.id] = 'preview'; return renderBlocks(n);
      case 'up': if (i > 0) { n.blocks.splice(i - 1, 0, n.blocks.splice(i, 1)[0]); editTouch(n); renderBlocks(n); } return;
      case 'down': if (i < n.blocks.length - 1) { n.blocks.splice(i + 1, 0, n.blocks.splice(i, 1)[0]); editTouch(n); renderBlocks(n); } return;
      case 'remove': {
        const removed = n.blocks.splice(i, 1)[0];
        editTouch(n); renderBlocks(n);
        toast('Section removed', 'Undo', () => { n.blocks.splice(i, 0, removed); editTouch(n); if (S.editingId === n.id) renderBlocks(n); });
        return;
      }
    }
  }
  const ia = t.closest('[data-iact]');
  if (ia) {
    const f = editorItem(ia.dataset.i);
    switch (ia.dataset.iact) {
      case 'add': return addItem(n, f.b, f.b.items.length - 1, f.b.kind === 'check' && f.b.items.length ? f.b.items[f.b.items.length - 1].depth : 0);
      case 'in': return indent(n, f.b, f.idx, 1);
      case 'out': return indent(n, f.b, f.idx, -1);
      case 'done': toggleTodo(f.it); editTouch(n); return renderBlocks(n);
      case 'del': {
        const end = f.b.kind === 'check' ? subtreeEnd(f.b.items, f.idx) : f.idx + 1;
        f.b.items.splice(f.idx, end - f.idx);
        editTouch(n); return renderBlocks(n);
      }
    }
  }
});
$('ed-pin').onclick = () => {
  const n = findNote(S.editingId);
  n.pinned = !n.pinned;
  $('ed-pin').classList.toggle('ed-pinned', n.pinned);
  $('ed-pin').title = n.pinned ? 'Unpin' : 'Pin';
  editTouch(n);
};
$('ed-delete').onclick = () => {
  const n = findNote(S.editingId);
  S.editingId = null;
  ed.close();
  if (n._fresh) { S.notes = S.notes.filter(x => x !== n); render(); }
  else deleteNote(n);
};
$('ed-close').onclick = () => closeEditor();
ed.addEventListener('cancel', e => { e.preventDefault(); closeEditor(); }); // Escape key

// Close synchronously (not in the dialog's async 'close' event) so a note opened right
// afterwards can never be mistaken for the one being closed.
function closeEditor() {
  if (!ed.open) return;
  const n = findNote(S.editingId);
  S.editingId = null;
  ed.close();
  if (n) {
    const empty = !n.title?.trim() && n.blocks.every(b => b.kind === 'text' ? !b.text.trim() : b.items.every(i => !i.text.trim()));
    if (n._fresh) S.notes = S.notes.filter(x => x !== n);          // opened but never typed in: drop quietly
    else if (empty && !n.deleted && Date.now() - n.created < 10 * 60e3) { n.deleted = true; touch(n); } // new note left empty
  }
  render();
}

function deleteNote(n) {
  n.deleted = true;
  touch(n);
  render();
  toast('Note deleted', 'Undo', () => { n.deleted = false; touch(n); render(); });
}

/* ================= 11. Reminders =================
 * While the app is open (or installed and running in the background, where the
 * browser allows), it checks every 30 seconds for to-dos that have just become due. */
let reminderTimer;
function startReminders() {
  clearInterval(reminderTimer);
  checkReminders();
  reminderTimer = setInterval(checkReminders, 30e3);
}
function checkReminders() {
  const now = Date.now();
  const last = Math.max(Number(localStorage.getItem('sn.lastReminderCheck')) || now, now - 86400e3);
  localStorage.setItem('sn.lastReminderCheck', String(now));
  const fired = [];
  for (const n of S.notes) if (!n.deleted) for (const b of n.blocks) if (b.kind === 'todo') for (const it of b.items) {
    if (it.done || !it.due) continue;
    const t = new Date(it.due).getTime();
    if (t > last && t <= now) fired.push({ n, it });
  }
  for (const { n, it } of fired) notify(it.text || 'To-do due', n.title ? `From "${n.title}"` : 'A to-do is due now', n.id);
  renderDueStrip();
}
async function notify(title, body, noteId) {
  toast(`⏰ Due: ${title}`, 'Open', () => openEditor(noteId));
  if (!('Notification' in window) || Notification.permission !== 'granted') return;
  try {
    const reg = navigator.serviceWorker && await navigator.serviceWorker.getRegistration();
    if (reg) reg.showNotification(title, { body, icon: 'icons/icon-192.png', tag: noteId + title });
    else new Notification(title, { body, icon: 'icons/icon-192.png' });
  } catch (e) { console.warn(e); }
}

/* ================= 12. Menu + start-up ================= */
$('menu-btn').onclick = e => { e.stopPropagation(); $('menu').hidden = !$('menu').hidden; };
document.addEventListener('click', () => { $('menu').hidden = true; });
$('menu').addEventListener('click', async e => {
  const act = e.target.dataset.act;
  if (act === 'notify') {
    if (!('Notification' in window)) return toast('This browser doesn\'t support notifications.');
    const p = await Notification.requestPermission();
    toast(p === 'granted' ? 'Reminders are on while Stickynotes is open.' : 'Notifications were not allowed.');
  } else if (act === 'export') {
    const blob = new Blob([JSON.stringify(S.notes.filter(n => !n.deleted), null, 2)], { type: 'application/json' });
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = `stickynotes-export-${new Date().toISOString().slice(0, 10)}.json`;
    a.click();
    setTimeout(() => URL.revokeObjectURL(a.href), 5000);
    toast('Exported. Note: this file is NOT encrypted.');
  } else if (act === 'lock') {
    await saveLocalNow();
    await idbDel('key');
    location.reload();
  } else if (act === 'signout') {
    const warn = isDirty() ? 'Some changes haven\'t synced to Google Drive yet and will be LOST. ' : '';
    if (!confirm(warn + 'Remove your notes and keys from this device? Your synced notes stay in Google Drive.')) return;
    await drive.signOut();
    await idbClear();
    localStorage.removeItem('sn.email');
    location.reload();
  }
});
$('sync-btn').onclick = () => sync({ interactive: true });

// Keep devices in step: sync when the app comes back into view, when the network returns, and every minute.
document.addEventListener('visibilitychange', () => { if (!document.hidden && S.key) { sync(); checkReminders(); } });
addEventListener('online', () => S.key && sync());
addEventListener('offline', () => S.key && setSync('', 'Offline'));
setInterval(() => { if (S.key && !document.hidden && drive.hasToken() && Date.now() - lastSyncAt > 55e3) sync(); }, 60e3);
addEventListener('beforeunload', () => { if (S.key) saveLocalNow(); });

if ('serviceWorker' in navigator && (location.protocol === 'https:' || location.hostname === 'localhost')) {
  navigator.serviceWorker.register('sw.js').catch(e => console.warn('Service worker not registered', e));
}

boot();
})();
