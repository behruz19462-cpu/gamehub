const crypto = require('crypto');
const path = require('path');
const express = require('express');
const multer = require('multer');
const sharp = require('sharp');
const mongoose = require('mongoose');
const { Telegraf, Markup } = require('telegraf');

const { BOT_TOKEN, ADMIN_ID, MONGODB_URI, PORT = 3000, RENDER_EXTERNAL_URL } = process.env;
const WEBAPP_URL = process.env.WEBAPP_URL || RENDER_EXTERNAL_URL;
for (const k of ['BOT_TOKEN', 'ADMIN_ID', 'MONGODB_URI']) {
  if (!process.env[k]) throw new Error(`Missing env variable ${k}`);
}
if (!WEBAPP_URL) throw new Error('Missing env variable WEBAPP_URL');
const CATEGORIES = ['arcade', 'puzzle', 'action', 'racing', 'strategy'];

const Game = mongoose.model('Game', new mongoose.Schema({
  title: { type: String, required: true, trim: true, maxlength: 60 },
  description: { type: String, required: true, trim: true, maxlength: 200 },
  category: { type: String, required: true, enum: CATEGORIES },
  html: { type: String, required: true, select: false },
  cover: { type: Buffer, required: true, select: false },
  coverType: { type: String, required: true, select: false },
  plays: { type: Number, default: 0 }
}, { timestamps: true }));

const Session = mongoose.model('Session', new mongoose.Schema({
  userId: { type: String, required: true, index: true },
  gameId: { type: mongoose.Schema.Types.ObjectId, ref: 'Game', required: true, index: true },
  timestamp: { type: Date, default: Date.now }
}));

const hmac = (key, data) => crypto.createHmac('sha256', key).update(data).digest();
const safeEqual = (a, b) => a.length === b.length && crypto.timingSafeEqual(a, b);
const fail = (status, code) => Object.assign(new Error(code), { status, code });

// Verifies Telegram WebApp initData; the client's user ID is never trusted on its own.
function auth(req, res, next) {
  const [scheme, raw = ''] = (req.get('authorization') || '').split(/ (.*)/s);
  const params = new URLSearchParams(raw);
  const hash = Buffer.from(params.get('hash') || '', 'hex');
  params.delete('hash');
  const check = [...params].map(([k, v]) => `${k}=${v}`).sort().join('\n');
  const expected = hmac(hmac('WebAppData', BOT_TOKEN), check);
  const fresh = Date.now() / 1000 - Number(params.get('auth_date')) < 86400;
  if (scheme !== 'tma' || !safeEqual(hash, expected) || !fresh) throw fail(401, 'auth');
  req.userId = String(JSON.parse(params.get('user') || '{}').id || '');
  if (!req.userId) throw fail(401, 'auth');
  req.isAdmin = req.userId === ADMIN_ID.trim();
  next();
}
const admin = (req, res, next) => { if (!req.isAdmin) throw fail(403, 'forbidden'); next(); };
const validId = (req, res, next) => { if (!mongoose.isValidObjectId(req.params.id)) throw fail(404, 'notFound'); next(); };
const sign = (id, exp) => hmac(BOT_TOKEN, `play.${id}.${exp}`).toString('hex');

const publicGame = g => ({
  id: g._id, title: g.title, description: g.description,
  category: g.category, plays: g.plays, cover: `/api/games/${g._id}/cover`
});

const app = express();
app.disable('x-powered-by');
app.use('/api', express.json({ limit: '10kb' }));

app.get('/', (req, res) => res.sendFile(path.join(__dirname, 'index.html')));
app.get('/health', (req, res) => res.send('ok'));

app.get('/api/games', auth, async (req, res) => {
  const games = await Game.find().sort({ createdAt: -1 }).lean();
  res.json({ isAdmin: req.isAdmin, categories: CATEGORIES, games: games.map(publicGame) });
});

app.get('/api/games/:id/cover', validId, async (req, res) => {
  const g = await Game.findById(req.params.id).select('+cover +coverType');
  if (!g) throw fail(404, 'notFound');
  res.set({ 'Content-Type': g.coverType, 'Cache-Control': 'public, max-age=86400', 'X-Content-Type-Options': 'nosniff' });
  res.send(g.cover);
});

const upload = multer({ storage: multer.memoryStorage(), limits: { fileSize: 5 * 1024 * 1024, files: 2 } })
  .fields([{ name: 'html', maxCount: 1 }, { name: 'cover', maxCount: 1 }]);

app.post('/api/games', auth, admin, upload, async (req, res) => {
  const html = req.files?.html?.[0];
  const cover = req.files?.cover?.[0];
  if (!html || !/\.html?$/i.test(html.originalname)) throw fail(400, 'badHtml');
  if (!cover || !/^image\/(png|jpeg|webp)$/.test(cover.mimetype) || cover.size > 2 * 1024 * 1024) throw fail(400, 'badCover');
  const { title, description, category } = req.body;
  const game = await Game.create({
    title, description, category,
    html: html.buffer.toString('utf8'), cover: cover.buffer, coverType: cover.mimetype
  });
  res.status(201).json(publicGame(game));
});

app.delete('/api/games/:id', auth, admin, validId, async (req, res) => {
  if (!await Game.findByIdAndDelete(req.params.id)) throw fail(404, 'notFound');
  await Session.deleteMany({ gameId: req.params.id });
  res.json({ ok: true });
});

app.post('/api/games/:id/play', auth, validId, async (req, res) => {
  const g = await Game.findById(req.params.id);
  if (!g) throw fail(404, 'notFound');
  // Statistics must never stop a game from opening.
  let plays = g.plays;
  try {
    await Game.updateOne({ _id: g._id }, { $inc: { plays: 1 } }, { timestamps: false });
    plays += 1;
    await Session.create({ userId: req.userId, gameId: g._id });
  } catch (e) { console.error('Stats not saved:', e.message); }
  const exp = Date.now() + 10 * 60 * 1000;
  res.json({ plays, url: `/play/${g._id}?exp=${exp}&sig=${sign(g._id, exp)}` });
});

// Isolated games cannot reach real storage, so this stand-in sends saves to the parent page.
const SHIM = `<script>(()=>{let d={};try{d=JSON.parse(window.name)}catch(e){}
const send=()=>parent.postMessage({save:d},'*');
const s={getItem:k=>Object.hasOwn(d,k)?d[k]:null,setItem:(k,v)=>{d[k]=String(v);send()},
removeItem:k=>{delete d[k];send()},clear:()=>{d={};send()},key:i=>Object.keys(d)[i]??null,
get length(){return Object.keys(d).length}};
Object.defineProperty(window,'localStorage',{value:s});
Object.defineProperty(window,'sessionStorage',{value:s});})()</script>`;

// Games saved by an older version may keep the file under another field name.
async function oldHtml(id) {
  const doc = await Game.collection.findOne({ _id: new mongoose.Types.ObjectId(id) });
  for (const value of Object.values(doc || {})) {
    const text = typeof value === 'string' ? value : value?._bsontype === 'Binary' ? Buffer.from(value.buffer).toString('utf8') : '';
    if (/<(!doctype html|html|head|body|canvas|script)[\s>]/i.test(text)) return text;
  }
  console.error('No HTML in game', String(id), 'fields:', Object.keys(doc || {}).join(', '));
  return null;
}

// Storage contract: every game lives in MongoDB as html (String), cover, coverType.
// Keep these names in future versions. This step only adds missing fields and never deletes data.
async function migrateGames() {
  const missing = [];
  let ready = 0;
  for await (const doc of Game.collection.find({}, { projection: { _id: 1, title: 1, html: 1 } })) {
    if (typeof doc.html === 'string' && doc.html) { ready++; continue; }
    const html = await oldHtml(doc._id);
    if (!html) { missing.push(doc.title || String(doc._id)); continue; }
    await Game.collection.updateOne({ _id: doc._id }, { $set: { html } });
    ready++;
  }
  console.log(`Games ready: ${ready}`);
  if (missing.length) console.log(`Upload again (file is not in the database): ${missing.join(', ')}`);
}

// Game pages open only through a short-lived signed link, inside your frontend.
app.get('/play/:id', validId, async (req, res) => {
  const { exp, sig = '' } = req.query;
  if (!(Number(exp) > Date.now()) || !safeEqual(Buffer.from(String(sig)), Buffer.from(sign(req.params.id, exp)))) {
    throw fail(403, 'expired');
  }
  const g = await Game.findById(req.params.id).select('+html');
  if (!g) throw fail(404, 'notFound');
  res.set({
    'Content-Security-Policy': `sandbox allow-scripts allow-pointer-lock allow-modals allow-forms; frame-ancestors 'self' https://web.telegram.org`,
    'Cache-Control': 'no-store'
  });
  const html = g.html || await oldHtml(g._id);
  if (!html) {
    return res.type('html').send('<meta charset="utf-8"><p style="font:16px sans-serif;padding:20px">O‘yin fayli topilmadi. Admin bu o‘yinni o‘chirib, qayta yuklasin.</p>');
  }
  res.type('html').send(/<head[^>]*>/i.test(html) ? html.replace(/<head[^>]*>/i, m => m + SHIM) : SHIM + html);
});

app.get('/api/me', auth, async (req, res) => {
  const rows = await Session.aggregate([
    { $match: { userId: req.userId } },
    { $group: { _id: '$gameId', n: { $sum: 1 }, last: { $max: '$timestamp' } } },
    { $sort: { last: -1 } }
  ]);
  const top = [...rows].sort((a, b) => b.n - a.n)[0];
  const first = await Session.findOne({ userId: req.userId }).sort({ timestamp: 1 }).lean();
  res.json({
    games: rows.length, launches: rows.reduce((a, r) => a + r.n, 0), recent: rows.slice(0, 5).map(r => r._id),
    top: top?._id ?? null, since: first?.timestamp ?? null, bot: botName
  });
});

// Share cards: bots read the meta tags, people are sent to the Mini App by script (no HTTP redirect).
const esc = s => String(s).replace(/[&<>"']/g, c => `&#${c.charCodeAt(0)};`);
let botName = '';

app.get('/share/:id', validId, async (req, res) => {
  const g = await Game.findById(req.params.id);
  if (!g) throw fail(404, 'notFound');
  const base = RENDER_EXTERNAL_URL || `https://${req.get('host')}`;
  const appName = process.env.APP_NAME ? `/${process.env.APP_NAME}` : '';
  const link = `https://t.me/${botName}${appName}?startapp=${g._id}`;
  const title = esc(g.title), desc = esc(g.description);
  const image = `${base}/share/${g._id}/image`;
  res.type('html').send(`<!doctype html><html><head><meta charset="utf-8"><title>${title}</title>
<meta property="og:type" content="website">
<meta property="og:url" content="${esc(`${base}/share/${g._id}`)}">
<meta property="og:title" content="${title}">
<meta property="og:description" content="${desc}">
<meta property="og:image" content="${esc(image)}">
<meta property="og:image:width" content="1200">
<meta property="og:image:height" content="630">
<meta name="twitter:card" content="summary_large_image">
<meta name="twitter:image" content="${esc(image)}">
</head><body><a href="${esc(link)}">Telegram</a>
<script>location.replace(${JSON.stringify(link)})</script></body></html>`);
});

app.get('/share/:id/image', validId, async (req, res) => {
  const g = await Game.findById(req.params.id).select('+cover');
  if (!g) throw fail(404, 'notFound');
  const background = '#1b1f4b';
  const out = await sharp(g.cover).rotate().resize(1200, 630, { fit: 'contain', background })
    .flatten({ background }).jpeg({ quality: 80 }).toBuffer();
  res.set('Cache-Control', 'public, max-age=86400').type('jpeg').send(out);
});

const bot = new Telegraf(BOT_TOKEN);
const GREETING = {
  en: ['Welcome to GameHub. Tap below to play.', 'Play'],
  ru: ['Добро пожаловать в GameHub. Нажмите, чтобы играть.', 'Играть'],
  uz: ['GameHub’ga xush kelibsiz. O‘ynash uchun bosing.', 'O‘ynash']
};
bot.start(ctx => {
  const [text, label] = GREETING[ctx.from.language_code] || GREETING.en;
  return ctx.reply(text, Markup.inlineKeyboard([Markup.button.webApp(label, WEBAPP_URL)]));
});
bot.catch(err => console.error('Bot error:', err));

async function main() {
  await mongoose.connect(MONGODB_URI);
  // An older version left a unique index that rejects every new session.
  await Session.collection.dropIndex('user_1_game_1')
    .then(() => console.log('Old session index removed'))
    .catch(e => { if (e.codeName !== 'IndexNotFound' && e.codeName !== 'NamespaceNotFound') console.error('Index not removed:', e.message); });
  await migrateGames().catch(e => console.error('Game check failed:', e.message));
  botName = (await bot.telegram.getMe()).username;
  if (RENDER_EXTERNAL_URL) app.use(await bot.createWebhook({ domain: RENDER_EXTERNAL_URL }));

  app.use((err, req, res, next) => {
    const status = err.status || (err.name === 'MulterError' || err.name === 'ValidationError' ? 400 : 500);
    if (status === 500) console.error(err);
    const code = err.code === 'LIMIT_FILE_SIZE' ? 'tooLarge' : status === 500 ? 'server' : err.code || 'invalid';
    res.status(status).json({ error: code });
  });

  app.listen(PORT, () => console.log(`Listening on ${PORT}`));
  bot.telegram.setChatMenuButton({ menuButton: { type: 'web_app', text: 'Play', web_app: { url: WEBAPP_URL } } })
    .catch(err => console.error('Menu button failed:', err.message));
  if (!RENDER_EXTERNAL_URL) bot.launch().catch(err => console.error('Polling failed:', err));
}
main().catch(err => { console.error(err); process.exit(1); });
