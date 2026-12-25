import express from 'express';
import { createServer } from 'node:http';
import { randomBytes, createHash, createHmac } from 'node:crypto';
import { Server } from 'socket.io';
import { createClient } from '@libsql/client';
import bcrypt from 'bcryptjs';

const E = process.env, PROD = E.NODE_ENV === 'production', WEEK = 6048e5;
const db = createClient({ url: E.DATABASE_URL || 'file:anonchat.db', authToken: E.DATABASE_TOKEN });
const run = (sql, ...args) => db.execute({ sql, args });
const all = async (s, ...a) => (await run(s, ...a)).rows;
const one = async (s, ...a) => (await all(s, ...a))[0];

await db.executeMultiple(`
CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY AUTOINCREMENT, login TEXT UNIQUE COLLATE NOCASE, pass TEXT,
 nick TEXT UNIQUE COLLATE NOCASE, bio TEXT DEFAULT '', role TEXT DEFAULT 'user', banned INTEGER DEFAULT 0, ip TEXT);
CREATE TABLE IF NOT EXISTS sessions(hash TEXT PRIMARY KEY, uid INTEGER, expires INTEGER);
CREATE TABLE IF NOT EXISTS msgs(id INTEGER PRIMARY KEY AUTOINCREMENT, a INTEGER, b INTEGER, text TEXT, ts INTEGER);
CREATE TABLE IF NOT EXISTS blocks(uid INTEGER, target INTEGER, PRIMARY KEY(uid,target));
CREATE TABLE IF NOT EXISTS reports(id INTEGER PRIMARY KEY AUTOINCREMENT, reporter TEXT, target INTEGER, nick TEXT,
 reason TEXT, log TEXT, ts INTEGER, done INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS bans(ip TEXT, until INTEGER);`);

if (E.ADMIN_USER && E.ADMIN_PASS)
  await run("INSERT OR IGNORE INTO users(login,nick,pass,role) VALUES(?,?,?,'admin')", E.ADMIN_USER, E.ADMIN_USER, await bcrypt.hash(E.ADMIN_PASS, 12));

async function cleanup() {
  await run('DELETE FROM msgs WHERE ts<?', Date.now() - WEEK);
  await run('DELETE FROM reports WHERE ts<?', Date.now() - 4 * WEEK);
  await run('DELETE FROM sessions WHERE expires<?', Date.now());
  await run('DELETE FROM bans WHERE until<?', Date.now());
  await run('DELETE FROM users WHERE login IS NULL AND banned=0 AND id NOT IN (SELECT uid FROM sessions)');
}
await cleanup(); setInterval(() => cleanup().catch(console.error), 36e5);

const secret = E.SECRET || randomBytes(32).toString('hex');
const sha = t => createHash('sha256').update(t).digest('hex');
const ipOf = r => createHmac('sha256', secret).update(String((E.TRUST_PROXY && r.headers['x-forwarded-for']?.split(',').pop().trim()) || r.socket.remoteAddress)).digest('hex');
const tokenOf = r => /(?:^|; )sid=([a-f0-9]{64})/.exec(r.headers.cookie || '')?.[1];
const userOf = async r => { const t = tokenOf(r); return t && one('SELECT u.* FROM sessions s JOIN users u ON u.id=s.uid WHERE s.hash=? AND s.expires>? AND u.banned=0', sha(t), Date.now()); };
const pub = u => ({ id: u.id, nick: u.nick, bio: u.bio, role: u.role, guest: !u.login });
const clean = (v, n) => String(v ?? '').trim().slice(0, n);
const hits = new Map();
const limited = (key, max, ms) => { const now = Date.now(), l = (hits.get(key) || []).filter(t => now - t < ms); l.push(now); hits.set(key, l); return l.length > max; };
setInterval(() => hits.clear(), 36e5);
const fail = (msg, code = 400) => { throw Object.assign(new Error(msg), { code }); };
const checkNick = n => { if (!/^[\p{L}\p{N}_ -]{3,20}$/u.test(n) || /admin|moder|rendszer/i.test(n)) fail('A becenév 3–20 betű vagy szám lehet, és nem utalhat személyzetre.'); return n; };

const app = express(), http = createServer(app);
const io = new Server(http, { maxHttpBufferSize: 1e4, allowRequest: (req, cb) => {
  let ok = !req.headers.origin; try { ok ||= new URL(req.headers.origin).host === req.headers.host; } catch {}
  cb(null, ok);
}});
const online = new Map(), partner = new Map(); let queue = [];
const list = () => [...online.values()].map(o => o.user);
const sync = () => io.emit('online', list());
const to = id => io.to('u' + id);
const unqueue = id => queue = queue.filter(x => x !== id);
const endChat = id => { unqueue(id); const p = partner.get(id); if (p) { partner.delete(id); partner.delete(p); to(p).emit('ended'); } };
const kick = id => { to(id).emit('kicked'); io.in('u' + id).disconnectSockets(true); };
const blocked = async (a, b) => !!(await one('SELECT 1 FROM blocks WHERE (uid=? AND target=?) OR (uid=? AND target=?)', a, b, b, a));

app.use((req, res, next) => {
  res.set({ 'Content-Security-Policy': "default-src 'self'; style-src 'self' https://fonts.googleapis.com; font-src https://fonts.gstatic.com; frame-ancestors 'none'", 'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'no-referrer' });
  if (req.method !== 'GET' && !req.is('application/json')) return res.status(415).json({ error: 'Hibás kérés' });
  next();
});
app.use(express.json({ limit: '5kb' }), express.static('public'));

async function login(req, res, id) {
  const t = randomBytes(32).toString('hex');
  await run('INSERT INTO sessions VALUES(?,?,?)', sha(t), id, Date.now() + WEEK);
  res.cookie('sid', t, { httpOnly: true, sameSite: 'strict', secure: PROD, maxAge: WEEK });
  res.json(pub(await one('SELECT * FROM users WHERE id=?', id)));
}
app.get('/api/online', (q, r) => r.json({ n: online.size }));
app.post('/api/auth/:kind', async (req, res) => {
  const ip = ipOf(req), { kind } = req.params, b = req.body;
  if (limited('auth' + ip, 15, 6e5)) fail('Túl sok próbálkozás, várj 10 percet.', 429);
  if (kind === 'login') {
    const u = await one('SELECT * FROM users WHERE login=?', clean(b.login, 20));
    if (!u || !(await bcrypt.compare(String(b.password), u.pass))) fail('Hibás név vagy jelszó.', 401);
    if (u.banned) fail('Ez a fiók ki van tiltva.', 403);
    return login(req, res, u.id);
  }
  if (!b.adult) fail('Az oldal csak 18 éven felülieknek szól.');
  if (await one('SELECT 1 FROM bans WHERE ip=? AND until>?', ip, Date.now())) fail('Erről a hálózatról átmenetileg nem lehet belépni.', 403);
  const guest = kind === 'guest';
  const nick = checkNick(clean(b.login, 20) || (guest ? 'Vendég' + randomBytes(3).toString('hex') : ''));
  const pw = String(b.password ?? '');
  if (!guest && (pw.length < 8 || Buffer.byteLength(pw) > 72)) fail('A jelszó 8–72 karakter legyen.');
  if (!guest && nick.toLowerCase() === E.ADMIN_USER?.toLowerCase()) fail('Ez a név foglalt.');
  const r = await run('INSERT OR IGNORE INTO users(login,nick,pass,ip) VALUES(?,?,?,?)', guest ? null : nick, nick, guest ? null : await bcrypt.hash(pw, 12), ip);
  if (!r.rowsAffected) fail('Ez a név már foglalt.');
  await login(req, res, Number(r.lastInsertRowid));
});
app.use('/api', async (req, res, next) => { req.user = await userOf(req); if (!req.user) fail('Jelentkezz be.', 401); next(); });
app.get('/api/me', (q, r) => r.json(pub(q.user)));
app.post('/api/logout', async (q, r) => { await run('DELETE FROM sessions WHERE hash=?', sha(tokenOf(q))); kick(q.user.id); r.clearCookie('sid').json({}); });
app.post('/api/profile', async (q, r) => {
  const nick = q.body.nick === q.user.nick ? q.user.nick : checkNick(clean(q.body.nick, 20)), bio = clean(q.body.bio, 160);
  const x = await run('UPDATE OR IGNORE users SET nick=?,bio=? WHERE id=?', nick, bio, q.user.id);
  if (!x.rowsAffected) fail('Ez a név már foglalt.');
  const o = online.get(q.user.id); if (o) { o.user = pub({ ...q.user, nick, bio }); sync(); }
  r.json({ ...pub(q.user), nick, bio });
});
app.delete('/api/me', async (q, r) => {
  const id = q.user.id;
  for (const s of ['DELETE FROM sessions WHERE uid=?', 'DELETE FROM msgs WHERE a=? OR b=?', 'DELETE FROM blocks WHERE uid=? OR target=?', 'DELETE FROM users WHERE id=?'])
    await run(s, ...Array(s.split('?').length - 1).fill(id));
  kick(id); r.clearCookie('sid').json({});
});
app.get('/api/messages/:id', async (q, r) => {
  const me = q.user.id, o = Number(q.params.id);
  r.json((await all('SELECT * FROM msgs WHERE (a=? AND b=?) OR (a=? AND b=?) ORDER BY id DESC LIMIT 50', me, o, o, me)).reverse());
});
app.get('/api/chats', async (q, r) => r.json(await all('SELECT id,nick FROM users WHERE id IN (SELECT b FROM msgs WHERE a=? UNION SELECT a FROM msgs WHERE b=?)', q.user.id, q.user.id)));
app.get('/api/blocks', async (q, r) => r.json(await all('SELECT u.id,u.nick FROM blocks b JOIN users u ON u.id=b.target WHERE b.uid=?', q.user.id)));
app.post('/api/block', async (q, r) => {
  const me = q.user.id, t = Number(q.body.id);
  if (!t || t === me) fail('Érvénytelen felhasználó.');
  await run(q.body.undo ? 'DELETE FROM blocks WHERE uid=? AND target=?' : 'INSERT OR IGNORE INTO blocks VALUES(?,?)', me, t);
  if (!q.body.undo && partner.get(me) === t) endChat(me);
  r.json({});
});
app.post('/api/report', async (q, r) => {
  const me = q.user.id, t = await one('SELECT id,nick FROM users WHERE id=?', Number(q.body.id));
  if (!t || t.id === me) fail('Érvénytelen felhasználó.');
  if (limited('rep' + me, 5, 6e5)) fail('Túl sok jelentés, várj egy kicsit.', 429);
  const log = await all('SELECT a,text,ts FROM msgs WHERE (a=? AND b=?) OR (a=? AND b=?) ORDER BY id DESC LIMIT 20', me, t.id, t.id, me);
  const text = log.reverse().map(m => `${m.a === me ? q.user.nick : t.nick}: ${m.text}`).join('\n');
  await run('INSERT INTO reports(reporter,target,nick,reason,log,ts) VALUES(?,?,?,?,?,?)', q.user.nick, t.id, t.nick, clean(q.body.reason, 300), text, Date.now());
  r.json({});
});
const staff = u => u.role === 'admin' || u.role === 'mod';
app.use('/api/admin', (q, r, next) => { if (!staff(q.user)) fail('Nincs jogosultság.', 403); next(); });
app.get('/api/admin', async (q, r) => r.json({
  reports: await all('SELECT * FROM reports WHERE done=0 ORDER BY id DESC LIMIT 50'),
  users: await all('SELECT id,nick,role,banned FROM users ORDER BY id DESC LIMIT 200') }));
app.post('/api/admin', async (q, r) => {
  const { action, id } = q.body;
  if (action === 'done') await run('UPDATE reports SET done=1 WHERE id=?', Number(id));
  else {
    const t = await one('SELECT * FROM users WHERE id=?', Number(id));
    if (!t || t.id === q.user.id || t.role === 'admin' || (staff(t) && q.user.role !== 'admin')) fail('Ezt nem teheted meg.', 403);
    if (action === 'ban') {
      await run('UPDATE users SET banned=1 WHERE id=?', t.id); await run('DELETE FROM sessions WHERE uid=?', t.id);
      if (t.ip) await run('INSERT INTO bans VALUES(?,?)', t.ip, Date.now() + 864e5);
      kick(t.id);
    } else if (action === 'unban') { await run('UPDATE users SET banned=0 WHERE id=?', t.id); await run('DELETE FROM bans WHERE ip=?', t.ip); }
    else if (action === 'role' && q.user.role === 'admin' && t.login) await run('UPDATE users SET role=? WHERE id=?', t.role === 'mod' ? 'user' : 'mod', t.id);
    else fail('Ismeretlen művelet.');
  }
  r.json({});
});
app.use((err, q, res, next) => { if (!err.code) console.error(err); res.status(Number(err.code) || err.status || 500).json({ error: Number(err.code) ? err.message : 'Szerverhiba.' }); });

io.use(async (s, next) => { try { s.data.user = await userOf(s.request); next(s.data.user ? undefined : new Error('auth')); } catch (e) { next(e); } });
io.on('connection', s => {
  const id = s.data.user.id; s.join('u' + id);
  const o = online.get(id) || { n: 0, user: pub(s.data.user) }; o.n++; online.set(id, o); sync();
  const on = (name, fn) => s.on(name, async (d, ack) => {
    const reply = typeof ack === 'function' ? ack : typeof d === 'function' ? d : () => {};
    try { await fn(d, reply); } catch (e) { console.error(e); reply({ error: 'Szerverhiba.' }); }
  });
  on('find', async () => {
    if (limited('find' + id, 20, 6e4)) return;
    endChat(id);
    const no = new Set((await all('SELECT target x FROM blocks WHERE uid=? UNION SELECT uid FROM blocks WHERE target=?', id, id)).map(r => r.x));
    unqueue(id);
    if (partner.has(id) || !online.has(id)) return;
    const p = queue.find(x => x !== id && !no.has(x) && online.has(x));
    if (!p) return void queue.push(id);
    unqueue(p); partner.set(id, p); partner.set(p, id);
    to(id).emit('match', online.get(p).user); to(p).emit('match', online.get(id).user);
  });
  on('stop', () => endChat(id));
  on('msg', async (d, reply) => {
    const b = Number(d?.to), text = clean(d?.text, 1000);
    if (!text || b === id) return;
    if (limited('msg' + id, 8, 1e4)) return reply({ error: 'Lassíts egy kicsit!' });
    if (!online.has(b)) return reply({ error: 'A partner már nincs online.' });
    if (await blocked(id, b)) return reply({ error: 'Nem küldhetsz üzenetet ennek a felhasználónak.' });
    const m = { a: id, b, text, ts: Date.now() };
    await run('INSERT INTO msgs(a,b,text,ts) VALUES(?,?,?,?)', id, b, text, m.ts);
    to(id).to('u' + b).emit('msg', { ...m, nick: online.get(id)?.user.nick }); reply({});
  });
  s.on('disconnect', () => { if (--o.n <= 0) { online.delete(id); endChat(id); sync(); } });
});
http.listen(E.PORT || 3000, () => console.log('AnonChat: http://localhost:' + (E.PORT || 3000)));
