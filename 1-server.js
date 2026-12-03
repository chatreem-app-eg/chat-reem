// CHAT REEM server: HTTP + WebSocket + SQLite (node:sqlite). Passwords hashed with scrypt.
const http = require('http'), fs = require('fs'), path = require('path'), crypto = require('crypto');
const { DatabaseSync } = require('node:sqlite');
const { WebSocketServer } = require('ws');
const PORT = process.env.PORT || 3000;
const DATA = process.env.DATA_DIR || path.join(__dirname, 'data');
fs.mkdirSync(DATA, { recursive: true });
const db = new DatabaseSync(path.join(DATA, 'chatreem.db'));
db.exec(`
PRAGMA journal_mode=WAL;
CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, name TEXT UNIQUE COLLATE NOCASE, hash TEXT, salt TEXT, age INTEGER, role TEXT DEFAULT 'user', banned INTEGER DEFAULT 0, ban_reason TEXT, muted INTEGER DEFAULT 0, created INTEGER, last_seen INTEGER);
CREATE TABLE IF NOT EXISTS sessions(token TEXT PRIMARY KEY, user_id INTEGER, created INTEGER);
CREATE TABLE IF NOT EXISTS rooms(id TEXT PRIMARY KEY, name_ar TEXT, name_en TEXT, flag TEXT, kind TEXT, sort INTEGER, locked INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS messages(id INTEGER PRIMARY KEY, room TEXT, user_id INTEGER, text TEXT, ts INTEGER, deleted INTEGER DEFAULT 0);
CREATE INDEX IF NOT EXISTS ix_msg_room ON messages(room, id);
CREATE TABLE IF NOT EXISTS reports(id INTEGER PRIMARY KEY, message_id INTEGER, reporter_id INTEGER, reason TEXT, ts INTEGER, status TEXT DEFAULT 'open');
`);
const ROOMS = [['general','الدردشة العامة','General','🌍','public'],
['eg','مصر','Egypt','🇪🇬'],['sa','السعودية','Saudi Arabia','🇸🇦'],['ae','الإمارات','UAE','🇦🇪'],['ma','المغرب','Morocco','🇲🇦'],['dz','الجزائر','Algeria','🇩🇿'],['tn','تونس','Tunisia','🇹🇳'],['kw','الكويت','Kuwait','🇰🇼'],['iq','العراق','Iraq','🇮🇶'],['qa','قطر','Qatar','🇶🇦'],['bh','البحرين','Bahrain','🇧🇭'],['jo','الأردن','Jordan','🇯🇴'],['om','عُمان','Oman','🇴🇲'],['ye','اليمن','Yemen','🇾🇪'],['lb','لبنان','Lebanon','🇱🇧'],['ps','فلسطين','Palestine','🇵🇸']];
ROOMS.forEach((r, i) => db.prepare('INSERT OR IGNORE INTO rooms VALUES(?,?,?,?,?,?,0)').run(r[0], r[1], r[2], r[3], r[4] || 'country', i));
const now = () => Date.now();
function hashPw(pw, salt) { return crypto.scryptSync(pw, salt, 64).toString('hex'); }
function createUser(name, pw, age, role = 'user') {
  const salt = crypto.randomBytes(16).toString('hex');
  return db.prepare('INSERT INTO users(name,hash,salt,age,role,created,last_seen) VALUES(?,?,?,?,?,?,?)').run(name, hashPw(pw, salt), salt, age, role, now(), now()).lastInsertRowid;
}
// seed admin
if (!db.prepare("SELECT 1 FROM users WHERE role='admin'").get()) {
  const pw = process.env.ADMIN_PASSWORD || crypto.randomBytes(9).toString('base64url');
  const aid = createUser(process.env.ADMIN_NAME || 'admin', pw, 30, 'admin');
  if (process.env.ADMIN_CLAIM) { db.prepare("UPDATE users SET hash='' WHERE id=?").run(aid); console.log('Admin password unset: claim it at /admin-setup.html'); }
  else if (!process.env.ADMIN_PASSWORD) { fs.writeFileSync(path.join(DATA, 'admin-password.txt'), pw + '\n', { mode: 0o600 }); console.log('Admin created. Password saved in data/admin-password.txt'); }
}
const send = (res, code, obj) => { res.writeHead(code, { 'Content-Type': 'application/json; charset=utf-8' }); res.end(JSON.stringify(obj)); };
const body = req => new Promise(r => { let b = ''; req.on('data', c => { b += c; if (b.length > 1e5) req.destroy(); }); req.on('end', () => { try { r(JSON.parse(b || '{}')); } catch { r({}); } }); });
function authToken(token) {
  if (!token) return null;
  const u = db.prepare('SELECT u.* FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token=?').get(token);
  return u || null;
}
const pub = u => ({ id: u.id, name: u.name, role: u.role, age: u.age });
const attempts = new Map();
function throttled(ip) { const a = (attempts.get(ip) || []).filter(t => now() - t < 600000); attempts.set(ip, a); return a.length >= 20; }
function roomOk(user, room) {
  if (db.prepare('SELECT 1 FROM rooms WHERE id=?').get(room)) return true;
  const m = /^dm:(\d+):(\d+)$/.exec(room);
  if (m && +m[1] < +m[2]) return user.role === 'admin' || user.id == m[1] || user.id == m[2];
  return false;
}
const MSG_SQL = 'SELECT m.id,m.room,m.text,m.ts,m.deleted,m.user_id,u.name,u.role FROM messages m JOIN users u ON u.id=m.user_id ';
const fmt = m => ({ id: m.id, room: m.room, text: m.deleted ? '' : m.text, deleted: !!m.deleted, ts: m.ts, user: { id: m.user_id, name: m.name, role: m.role } });

const routes = {
  async 'POST /api/register'(req, res, _u, ip) {
    if (throttled(ip)) return send(res, 429, { error: 'محاولات كثيرة، حاول لاحقاً' });
    attempts.get(ip).push(now());
    const b = await body(req); const name = String(b.name || '').trim(), pw = String(b.password || ''), age = parseInt(b.age, 10);
    if (!b.agree) return send(res, 400, { error: 'يجب الموافقة على الشروط' });
    if (name.length < 3 || name.length > 20 || /[<>&"'\n]/.test(name)) return send(res, 400, { error: 'الاسم من 3 إلى 20 حرفاً بدون رموز خاصة' });
    if (pw.length < 6) return send(res, 400, { error: 'كلمة المرور 6 أحرف على الأقل' });
    if (!(age >= 18 && age <= 99)) return send(res, 400, { error: 'التطبيق للعمر 18 سنة فأكثر' });
    if (db.prepare('SELECT 1 FROM users WHERE name=?').get(name)) return send(res, 400, { error: 'الاسم مستخدم بالفعل' });
    const id = createUser(name, pw, age); const token = crypto.randomBytes(24).toString('hex');
    db.prepare('INSERT INTO sessions VALUES(?,?,?)').run(token, id, now());
    send(res, 200, { token, user: pub(db.prepare('SELECT * FROM users WHERE id=?').get(id)) });
  },
  async 'POST /api/admin-setup'(req, res) {
    const b = await body(req); const a = db.prepare("SELECT * FROM users WHERE role='admin' AND hash='' ORDER BY id LIMIT 1").get();
    if (!a) return send(res, 403, { error: 'تم الإعداد بالفعل' });
    const pw = String(b.password || ''); if (pw.length < 8) return send(res, 400, { error: 'كلمة المرور 8 أحرف على الأقل' });
    const salt = crypto.randomBytes(16).toString('hex'); db.prepare('UPDATE users SET hash=?,salt=? WHERE id=?').run(hashPw(pw, salt), salt, a.id); send(res, 200, { ok: true, name: a.name });
  },
  async 'POST /api/login'(req, res, _u, ip) {
    if (throttled(ip)) return send(res, 429, { error: 'محاولات كثيرة، حاول لاحقاً' });
    const b = await body(req); const u = db.prepare('SELECT * FROM users WHERE name=?').get(String(b.name || '').trim());
    const ok = u && u.hash && crypto.timingSafeEqual(Buffer.from(hashPw(String(b.password || ''), u.salt), 'hex'), Buffer.from(u.hash, 'hex'));
    if (!ok) { (attempts.get(ip) || attempts.set(ip, []).get(ip)).push(now()); return send(res, 401, { error: 'الاسم أو كلمة المرور غير صحيحة' }); }
    if (u.banned) return send(res, 403, { error: 'تم حظر حسابك' + (u.ban_reason ? ': ' + u.ban_reason : '') });
    const token = crypto.randomBytes(24).toString('hex');
    db.prepare('INSERT INTO sessions VALUES(?,?,?)').run(token, u.id, now());
    send(res, 200, { token, user: pub(u) });
  },
  'GET /api/me'(req, res, u) { send(res, 200, { user: pub(u) }); },
  async 'POST /api/password'(req, res, u) {
    const b = await body(req); const pw = String(b.password || '');
    if (pw.length < 6) return send(res, 400, { error: 'كلمة المرور 6 أحرف على الأقل' });
    const salt = crypto.randomBytes(16).toString('hex');
    db.prepare('UPDATE users SET hash=?,salt=? WHERE id=?').run(hashPw(pw, salt), salt, u.id); send(res, 200, { ok: true });
  },
  'GET /api/rooms'(req, res) {
    const rows = db.prepare('SELECT r.*, (SELECT count(*) FROM messages WHERE room=r.id) n FROM rooms r ORDER BY sort').all();
    send(res, 200, { rooms: rows.map(r => ({ id: r.id, name: r.name_ar, name_en: r.name_en, flag: r.flag, kind: r.kind, online: [...clients].filter(c => c.rooms.has(r.id)).length, locked: !!r.locked })) });
  },
  'GET /api/messages'(req, res, u, _ip, q) {
    const room = q.get('room'); if (!roomOk(u, room)) return send(res, 403, { error: 'غير مسموح' });
    const rows = db.prepare(MSG_SQL + 'WHERE m.room=? ORDER BY m.id DESC LIMIT 80').all(room).reverse();
    send(res, 200, { messages: rows.map(fmt) });
  },
  'GET /api/users'(req, res, u, _ip, q) {
    const s = '%' + (q.get('q') || '').replace(/[%_]/g, '') + '%';
    const rows = db.prepare('SELECT id,name,role FROM users WHERE name LIKE ? AND banned=0 AND id!=? ORDER BY name LIMIT 30').all(s, u.id);
    send(res, 200, { users: rows.map(r => ({ ...r, online: [...clients].some(c => c.user.id === r.id) })) });
  },
  'GET /api/dms'(req, res, u) {
    const rows = db.prepare("SELECT room, max(id) last FROM messages WHERE room LIKE 'dm:%' AND (room LIKE ? OR room LIKE ?) GROUP BY room ORDER BY last DESC").all('dm:' + u.id + ':%', 'dm:%:' + u.id);
    send(res, 200, { dms: rows.map(r => { const [, a, b] = r.room.split(':'); const other = db.prepare('SELECT id,name FROM users WHERE id=?').get(+a === u.id ? +b : +a); return { room: r.room, user: other }; }) });
  },
  async 'POST /api/report'(req, res, u) {
    const b = await body(req); const m = db.prepare('SELECT * FROM messages WHERE id=?').get(b.message_id);
    if (!m || !roomOk(u, m.room)) return send(res, 404, { error: 'الرسالة غير موجودة' });
    db.prepare('INSERT INTO reports(message_id,reporter_id,reason,ts) VALUES(?,?,?,?)').run(m.id, u.id, String(b.reason || 'غير محدد').slice(0, 200), now());
    send(res, 200, { ok: true });
  },
  // ---- admin ----
  'GET /api/admin/stats'(req, res) {
    const c = s => db.prepare(s).get().n, day = now() - 864e5;
    const perRoom = db.prepare("SELECT r.id,r.name_ar,r.flag,(SELECT count(*) FROM messages WHERE room=r.id) n FROM rooms r ORDER BY sort").all();
    const perDay = db.prepare("SELECT strftime('%m-%d', ts/1000,'unixepoch') d, count(*) n FROM messages WHERE ts>? GROUP BY d ORDER BY d").all(now() - 7 * 864e5);
    send(res, 200, { users: c('SELECT count(*) n FROM users'), online: new Set([...clients].map(x => x.user.id)).size, banned: c('SELECT count(*) n FROM users WHERE banned=1'), messages: c('SELECT count(*) n FROM messages'), messages24h: c('SELECT count(*) n FROM messages WHERE ts>' + day), dms: c("SELECT count(DISTINCT room) n FROM messages WHERE room LIKE 'dm:%'"), openReports: c("SELECT count(*) n FROM reports WHERE status='open'"), newUsers24h: c('SELECT count(*) n FROM users WHERE created>' + day), perRoom, perDay });
  },
  'GET /api/admin/users'(req, res, u, _ip, q) {
    const s = '%' + (q.get('q') || '') + '%';
    const rows = db.prepare('SELECT id,name,age,role,banned,ban_reason,muted,created,last_seen,(SELECT count(*) FROM messages WHERE user_id=users.id) msgs FROM users WHERE name LIKE ? ORDER BY id DESC LIMIT 200').all(s);
    send(res, 200, { users: rows.map(r => ({ ...r, online: [...clients].some(c => c.user.id === r.id) })) });
  },
  async 'POST /api/admin/user'(req, res, u) {
    const b = await body(req); const t = db.prepare('SELECT * FROM users WHERE id=?').get(b.id);
    if (!t) return send(res, 404, { error: 'مستخدم غير موجود' });
    if (t.id === u.id && b.action !== 'role') return send(res, 400, { error: 'لا يمكنك تنفيذ ذلك على نفسك' });
    if (t.role === 'admin' && t.id !== u.id) return send(res, 400, { error: 'لا يمكن التعديل على مدير آخر' });
    const A = { ban: () => { db.prepare('UPDATE users SET banned=1,ban_reason=? WHERE id=?').run(String(b.reason || '').slice(0, 100), t.id); db.prepare('DELETE FROM sessions WHERE user_id=?').run(t.id); [...clients].filter(c => c.user.id === t.id).forEach(c => c.ws.close()); },
      unban: () => db.prepare('UPDATE users SET banned=0,ban_reason=NULL WHERE id=?').run(t.id),
      mute: () => db.prepare('UPDATE users SET muted=1 WHERE id=?').run(t.id), unmute: () => db.prepare('UPDATE users SET muted=0 WHERE id=?').run(t.id),
      mod: () => db.prepare("UPDATE users SET role='mod' WHERE id=?").run(t.id), unmod: () => db.prepare("UPDATE users SET role='user' WHERE id=?").run(t.id),
      delete: () => { db.prepare('DELETE FROM sessions WHERE user_id=?').run(t.id); db.prepare('UPDATE messages SET deleted=1 WHERE user_id=?').run(t.id); db.prepare('DELETE FROM users WHERE id=?').run(t.id); } };
    if (!A[b.action] || (b.action === 'delete' && false)) return send(res, 400, { error: 'إجراء غير معروف' });
    A[b.action](); send(res, 200, { ok: true });
  },
  'GET /api/admin/rooms'(req, res) { send(res, 200, { rooms: db.prepare("SELECT r.*,(SELECT count(*) FROM messages WHERE room=r.id) n FROM rooms r ORDER BY sort").all() }); },
  async 'POST /api/admin/room'(req, res) { const b = await body(req); db.prepare('UPDATE rooms SET locked=? WHERE id=?').run(b.locked ? 1 : 0, b.id); send(res, 200, { ok: true }); },
  'GET /api/admin/dms'(req, res) {
    const rows = db.prepare("SELECT room, count(*) n, max(ts) last FROM messages WHERE room LIKE 'dm:%' GROUP BY room ORDER BY last DESC LIMIT 200").all();
    send(res, 200, { dms: rows.map(r => { const [, a, b] = r.room.split(':'); const n = id => (db.prepare('SELECT name FROM users WHERE id=?').get(+id) || { name: '(محذوف)' }).name; return { ...r, a: n(a), b: n(b) }; }) });
  },
  'GET /api/admin/messages'(req, res, u, _ip, q) {
    const room = q.get('room'), s = '%' + (q.get('q') || '') + '%';
    const rows = room ? db.prepare(MSG_SQL + 'WHERE m.room=? AND m.text LIKE ? ORDER BY m.id DESC LIMIT 200').all(room, s) : db.prepare(MSG_SQL + 'WHERE m.text LIKE ? ORDER BY m.id DESC LIMIT 200').all(s);
    send(res, 200, { messages: rows.map(m => ({ ...fmt(m), text: m.text })) });
  },
  async 'POST /api/admin/delete-message'(req, res) {
    const b = await body(req); db.prepare('UPDATE messages SET deleted=1 WHERE id=?').run(b.id);
    const m = db.prepare('SELECT room FROM messages WHERE id=?').get(b.id); if (m) broadcast(m.room, { type: 'deleted', id: b.id, room: m.room }); send(res, 200, { ok: true });
  },
  'GET /api/admin/reports'(req, res) {
    const rows = db.prepare('SELECT r.id,r.reason,r.ts,r.status,r.message_id,ru.name reporter,m.text,m.room,m.deleted,mu.name author,mu.id author_id FROM reports r JOIN messages m ON m.id=r.message_id JOIN users ru ON ru.id=r.reporter_id JOIN users mu ON mu.id=m.user_id ORDER BY (r.status="open") DESC, r.id DESC LIMIT 200').all();
    send(res, 200, { reports: rows });
  },
  async 'POST /api/admin/report'(req, res) { const b = await body(req); db.prepare("UPDATE reports SET status='closed' WHERE id=?").run(b.id); send(res, 200, { ok: true }); },
};
const adminOnly = k => k.includes('/api/admin/');

const MIME = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript', '.css': 'text/css', '.svg': 'image/svg+xml', '.png': 'image/png', '.json': 'application/json', '.webmanifest': 'application/manifest+json' };
const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, 'http://x'); const key = req.method + ' ' + url.pathname;
  if (url.pathname.startsWith('/api/')) {
    const h = routes[key]; if (!h) return send(res, 404, { error: 'not found' });
    const ip = req.socket.remoteAddress; let u = null;
    if (!/\/api\/(register|login|admin-setup)$/.test(key)) {
      u = authToken((req.headers.authorization || '').replace('Bearer ', ''));
      if (!u) return send(res, 401, { error: 'سجّل الدخول' }); if (u.banned) return send(res, 403, { error: 'محظور' });
      if (adminOnly(key) && u.role !== 'admin') return send(res, 403, { error: 'للمدير فقط' });
      db.prepare('UPDATE users SET last_seen=? WHERE id=?').run(now(), u.id);
    }
    try { return await h(req, res, u, ip, url.searchParams); } catch (e) { console.error(e); return send(res, 500, { error: 'خطأ في الخادم' }); }
  }
  let p = url.pathname === '/' ? '/index.html' : url.pathname === '/admin' ? '/admin.html' : url.pathname;
  const ALLOWED = new Set(['index.html','admin.html','admin-setup.html','style.css','sw.js','manifest.webmanifest','icon.svg','icon-180.png','icon-192.png','icon-512.png']);
  const PUBDIR = fs.existsSync(path.join(__dirname, 'public')) ? path.join(__dirname, 'public') : __dirname;
  const name = p.replace(/^\//, '');
  const f = path.join(PUBDIR, name);
  if (!ALLOWED.has(name) || !fs.existsSync(f)) { res.writeHead(404); return res.end('404'); }
  res.writeHead(200, { 'Content-Type': MIME[path.extname(f)] || 'application/octet-stream', 'X-Content-Type-Options': 'nosniff' }); fs.createReadStream(f).pipe(res);
});
const clients = new Set();
function broadcast(room, obj) {
  const s = JSON.stringify(obj);
  for (const c of clients) if (c.rooms.has(room) || c.watch) c.ws.send(s);
}
const wss = new WebSocketServer({ server, path: '/ws' });
wss.on('connection', (ws, req) => {
  const u = authToken(new URL(req.url, 'http://x').searchParams.get('token'));
  if (!u || u.banned) return ws.close();
  const c = { ws, user: u, rooms: new Set(), watch: false, last: 0 }; clients.add(c);
  ws.on('close', () => clients.delete(c));
  ws.on('message', raw => {
    let m; try { m = JSON.parse(raw); } catch { return; }
    const cur = db.prepare('SELECT * FROM users WHERE id=?').get(u.id); if (!cur || cur.banned) return ws.close();
    if (m.type === 'join' && roomOk(cur, m.room)) c.rooms.add(m.room);
    else if (m.type === 'leave') c.rooms.delete(m.room);
    else if (m.type === 'watch' && cur.role === 'admin') c.watch = true;
    else if (m.type === 'msg') {
      const text = String(m.text || '').trim().slice(0, 1000);
      const r = db.prepare('SELECT * FROM rooms WHERE id=?').get(m.room);
      if (!text || !roomOk(cur, m.room) || now() - c.last < 500) return;
      if (cur.muted) return ws.send(JSON.stringify({ type: 'error', error: 'أنت مكتوم مؤقتاً من الإدارة' }));
      if (r && r.locked && cur.role === 'user') return ws.send(JSON.stringify({ type: 'error', error: 'الغرفة مقفلة من الإدارة' }));
      c.last = now();
      const id = db.prepare('INSERT INTO messages(room,user_id,text,ts) VALUES(?,?,?,?)').run(m.room, cur.id, text, now()).lastInsertRowid;
      const out = { type: 'msg', message: { id: +id, room: m.room, text, ts: now(), deleted: false, user: { id: cur.id, name: cur.name, role: cur.role } } };
      const s = JSON.stringify(out);
      for (const k of clients) if (k.rooms.has(m.room) || k.watch || (m.room.startsWith('dm:') && roomOk(k.user, m.room) && k.user.role !== 'admin' )) k.ws.send(s);
    }
  });
});
server.listen(PORT, () => console.log('CHAT REEM on http://localhost:' + PORT));
