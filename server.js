// دردشة - السيرفر: حسابات باليوزر، أصدقاء، رسائل فورية، وإشارات مكالمات WebRTC
const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { WebSocketServer } = require('ws');

const PORT = process.env.PORT || 3000;
const DB_FILE = path.join(process.env.DATA_DIR || __dirname, 'data.json');

// ---------- قاعدة البيانات (ملف JSON بسيط) ----------
let db = { users: {}, messages: [] };
try { db = JSON.parse(fs.readFileSync(DB_FILE, 'utf8')); } catch (e) { /* أول تشغيل */ }
let dirty = false;
const save = () => { dirty = true; };
setInterval(() => {
  if (!dirty) return;
  dirty = false;
  fs.writeFile(DB_FILE, JSON.stringify(db), () => {});
}, 2000);

// ---------- أدوات ----------
const USER_RE = /^[a-z0-9._]{2,30}$/;
const hashPass = (pass, salt) => crypto.scryptSync(pass, salt, 32).toString('hex');
const newToken = () => crypto.randomBytes(24).toString('hex');

const online = new Map(); // user -> Set<ws>
const isOnline = (u) => online.has(u) && online.get(u).size > 0;

function send(ws, obj) {
  if (ws.readyState === 1) ws.send(JSON.stringify(obj));
}
function sendUser(u, obj) {
  const set = online.get(u);
  if (set) set.forEach((ws) => send(ws, obj));
}
function pub(u) {
  const x = db.users[u];
  return x ? { user: u, name: x.name, online: isOnline(u) } : null;
}
function stateFor(u) {
  const me = db.users[u];
  return {
    t: 'state',
    me: { user: u, name: me.name },
    friends: me.friends.map(pub).filter(Boolean),
    incoming: me.incoming.map(pub).filter(Boolean),
    outgoing: me.outgoing.map(pub).filter(Boolean),
  };
}
function pushState(u) { if (db.users[u]) sendUser(u, stateFor(u)); }
function areFriends(a, b) { return !!db.users[a] && db.users[a].friends.includes(b); }
const pull = (arr, v) => { const i = arr.indexOf(v); if (i >= 0) arr.splice(i, 1); };

function login(ws, u) {
  ws.user = u;
  if (!online.has(u)) online.set(u, new Set());
  online.get(u).add(ws);
  pushState(u);
  db.users[u].friends.forEach(pushState); // يظهرون انك متصل
}

// ---------- معالجة الرسائل ----------
function handle(ws, m) {
  const t = m.t;

  // --- قبل تسجيل الدخول ---
  if (!ws.user) {
    if (t === 'register') {
      const user = String(m.user || '').trim().toLowerCase();
      const name = String(m.name || '').trim().slice(0, 40) || user;
      const pass = String(m.pass || '');
      if (!USER_RE.test(user)) return send(ws, { t: 'error', msg: 'اليوزر من حرفين لثلاثين حرف: حروف إنجليزية وأرقام ونقطة وشرطة سفلية' });
      if (pass.length < 6) return send(ws, { t: 'error', msg: 'كلمة السر لازم 6 احرف على الأقل' });
      if (db.users[user]) return send(ws, { t: 'error', msg: 'هذا اليوزر محجوز، جرب غيره' });
      const salt = crypto.randomBytes(16).toString('hex');
      const token = newToken();
      db.users[user] = { name, salt, hash: hashPass(pass, salt), tokens: [token], friends: [], incoming: [], outgoing: [] };
      save();
      send(ws, { t: 'authed', token });
      return login(ws, user);
    }
    if (t === 'login') {
      const user = String(m.user || '').trim().toLowerCase();
      const x = db.users[user];
      if (!x || hashPass(String(m.pass || ''), x.salt) !== x.hash) return send(ws, { t: 'error', msg: 'اليوزر او كلمة السر غلط' });
      const token = newToken();
      x.tokens = (x.tokens || []).slice(-9).concat(token);
      save();
      send(ws, { t: 'authed', token });
      return login(ws, user);
    }
    if (t === 'resume') {
      const user = String(m.user || '').toLowerCase();
      const x = db.users[user];
      if (!x || !(x.tokens || []).includes(m.token)) return send(ws, { t: 'need_login' });
      send(ws, { t: 'authed', token: m.token });
      return login(ws, user);
    }
    return send(ws, { t: 'need_login' });
  }

  const me = ws.user;
  const meU = db.users[me];

  switch (t) {
    case 'search': {
      const q = String(m.user || '').trim().toLowerCase().replace(/^@/, '');
      const x = db.users[q];
      if (!x || q === me) return send(ws, { t: 'search_result', found: false, q });
      const rel = meU.friends.includes(q) ? 'friend' : meU.outgoing.includes(q) ? 'sent' : meU.incoming.includes(q) ? 'incoming' : 'none';
      return send(ws, { t: 'search_result', found: true, user: q, name: x.name, rel });
    }
    case 'friend_request': {
      const to = String(m.to || '').toLowerCase();
      const x = db.users[to];
      if (!x || to === me || meU.friends.includes(to) || meU.outgoing.includes(to)) return;
      if (meU.incoming.includes(to)) { // هو مرسل لي، نقبله مباشرة
        pull(meU.incoming, to); pull(x.outgoing, me);
        meU.friends.push(to); x.friends.push(me);
      } else {
        meU.outgoing.push(to); x.incoming.push(me);
      }
      save(); pushState(me); pushState(to);
      return;
    }
    case 'accept': {
      const from = String(m.from || '').toLowerCase();
      const x = db.users[from];
      if (!x || !meU.incoming.includes(from)) return;
      pull(meU.incoming, from); pull(x.outgoing, me);
      meU.friends.push(from); x.friends.push(me);
      save(); pushState(me); pushState(from);
      return;
    }
    case 'reject':
    case 'cancel': {
      const other = String(m.user || '').toLowerCase();
      const x = db.users[other];
      if (!x) return;
      pull(meU.incoming, other); pull(x.outgoing, me);
      pull(meU.outgoing, other); pull(x.incoming, me);
      save(); pushState(me); pushState(other);
      return;
    }
    case 'history': {
      const w = String(m.with || '').toLowerCase();
      if (!areFriends(me, w)) return;
      const list = db.messages.filter((x) => (x.from === me && x.to === w) || (x.from === w && x.to === me)).slice(-200);
      return send(ws, { t: 'history', with: w, list });
    }
    case 'msg': {
      const to = String(m.to || '').toLowerCase();
      const text = String(m.text || '').slice(0, 2000);
      if (!text.trim() || !areFriends(me, to)) return;
      const msg = { id: crypto.randomBytes(6).toString('hex'), from: me, to, text, ts: Date.now() };
      db.messages.push(msg);
      if (db.messages.length > 50000) db.messages.splice(0, 5000);
      save();
      sendUser(to, { t: 'msg', msg });
      sendUser(me, { t: 'msg', msg });
      return;
    }
    // --- إشارات المكالمة (WebRTC) ---
    case 'call_offer':
    case 'call_answer':
    case 'call_ice':
    case 'call_reject':
    case 'call_end': {
      const to = String(m.to || '').toLowerCase();
      if (!areFriends(me, to)) return;
      if (t === 'call_offer' && !isOnline(to)) return send(ws, { t: 'call_unavailable', user: to });
      return sendUser(to, { t, from: me, sdp: m.sdp, candidate: m.candidate });
    }
  }
}

// ---------- السيرفر ----------
const server = http.createServer((req, res) => {
  if (req.url === '/healthz') {
    res.writeHead(200, { 'Content-Type': 'text/plain' });
    return res.end('ok');
  }
  if (req.url === '/' || req.url.startsWith('/?')) {
    fs.readFile(path.join(__dirname, 'index.html'), (err, data) => {
      if (err) { res.writeHead(500); return res.end('index.html not found'); }
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end(data);
    });
  } else {
    res.writeHead(404);
    res.end('Not found');
  }
});

const wss = new WebSocketServer({ server, maxPayload: 64 * 1024 });
wss.on('connection', (ws) => {
  ws.isAlive = true;
  ws.on('pong', () => { ws.isAlive = true; });
  ws.on('message', (raw) => {
    let m;
    try { m = JSON.parse(raw); } catch (e) { return; }
    try { handle(ws, m); } catch (e) { console.error(e); }
  });
  ws.on('close', () => {
    const u = ws.user;
    if (!u) return;
    const set = online.get(u);
    if (set) { set.delete(ws); if (set.size === 0) online.delete(u); }
    if (!isOnline(u) && db.users[u]) db.users[u].friends.forEach(pushState);
  });
});
setInterval(() => {
  wss.clients.forEach((ws) => {
    if (!ws.isAlive) return ws.terminate();
    ws.isAlive = false;
    ws.ping();
  });
}, 30000);

server.listen(PORT, () => console.log('دردشة شغالة على المنفذ ' + PORT));
