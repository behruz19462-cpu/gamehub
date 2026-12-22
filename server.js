const express = require('express'), mongoose = require('mongoose'), multer = require('multer');
const crypto = require('crypto'), path = require('path');
const { BOT_TOKEN, MONGODB_URI, ADMIN_IDS = '', PORT = 3000 } = process.env;
const URL_ = process.env.WEBAPP_URL || process.env.RENDER_EXTERNAL_URL;
const admins = ADMIN_IDS.split(',').map(s => s.trim());
const { Schema, model } = mongoose;

const Game = model('Game', new Schema({ title: String, desc: String, genre: String,
  image: Buffer, imageType: String, plays: { type: Number, default: 0 } }, { timestamps: true }));
const File = model('File', new Schema({ game: { type: Schema.Types.ObjectId, index: true }, name: String, data: Buffer }));
const Session = model('Session', new Schema({ user: String, game: Schema.Types.ObjectId,
  data: { type: String, default: '{}' }, count: { type: Number, default: 0 }, last: Date })
  .index({ user: 1, game: 1 }, { unique: true }));

const app = express();
app.use(express.json({ limit: '300kb' }));
const wrap = f => (req, res, next) => f(req, res, next).catch(next);
const hmac = (key, v) => crypto.createHmac('sha256', key).update(v).digest();

function auth(req, res, next) {
  const p = new URLSearchParams(req.get('x-init-data') || '');
  const hash = p.get('hash'); p.delete('hash');
  const check = [...p].map(([k, v]) => `${k}=${v}`).sort().join('\n');
  if (hmac(hmac('WebAppData', BOT_TOKEN), check).toString('hex') !== hash ||
      Date.now() / 1000 - p.get('auth_date') > 86400) return res.sendStatus(401);
  req.uid = String(JSON.parse(p.get('user')).id);
  req.admin = admins.includes(req.uid);
  next();
}
const admin = (req, res, next) => req.admin ? next() : res.sendStatus(403);

app.get('/api/games', auth, wrap(async (req, res) => {
  const [games, mine] = await Promise.all([
    Game.find({}, '-image').sort('-createdAt').lean(), Session.find({ user: req.uid }).lean()]);
  const map = new Map(mine.map(s => [String(s.game), s]));
  res.json({ admin: req.admin, games: games.map(g => ({ ...g,
    mine: map.get(String(g._id))?.count || 0, last: map.get(String(g._id))?.last })) });
}));

app.post('/api/play/:id', auth, wrap(async (req, res) => {
  if (!await Game.findByIdAndUpdate(req.params.id, { $inc: { plays: 1 } })) return res.sendStatus(404);
  const s = await Session.findOneAndUpdate({ user: req.uid, game: req.params.id },
    { $inc: { count: 1 }, last: new Date() }, { upsert: true, new: true });
  res.json({ data: s.data });
}));

app.put('/api/save/:id', auth, wrap(async (req, res) => {
  const data = String(req.body.data);
  if (data.length > 200000) return res.sendStatus(413);
  await Session.updateOne({ user: req.uid, game: req.params.id }, { data, last: new Date() });
  res.sendStatus(204);
}));

const upload = multer({ storage: multer.memoryStorage(), limits: { fileSize: 8e6, files: 22 } })
  .fields([{ name: 'image', maxCount: 1 }, { name: 'html', maxCount: 1 }, { name: 'js', maxCount: 20 }]);

app.post('/api/games', auth, admin, upload, wrap(async (req, res) => {
  const { image, html, js = [] } = req.files, { title, desc, genre } = req.body;
  if (!title || !image || !html || !image[0].mimetype.startsWith('image/')) return res.sendStatus(400);
  const g = await Game.create({ title, desc, genre, image: image[0].buffer, imageType: image[0].mimetype });
  await File.insertMany([{ game: g._id, name: 'index.html', data: html[0].buffer },
    ...js.map(f => ({ game: g._id, name: Buffer.from(f.originalname, 'latin1').toString(), data: f.buffer }))]);
  res.sendStatus(201);
}));

app.delete('/api/games/:id', auth, admin, wrap(async (req, res) => {
  const { id } = req.params;
  await Promise.all([Game.deleteOne({ _id: id }), File.deleteMany({ game: id }), Session.deleteMany({ game: id })]);
  res.sendStatus(204);
}));

app.get('/img/:id', wrap(async (req, res) => {
  const g = await Game.findById(req.params.id);
  if (!g) return res.sendStatus(404);
  res.set('Cache-Control', 'max-age=86400').type(g.imageType).send(g.image);
}));

// O'yin ichidagi localStorage MongoDB'ga saqlanadi
const shim = `<script>(()=>{let d={};try{d=JSON.parse(window.name)}catch(e){}
const send=()=>parent.postMessage({save:JSON.stringify(d)},'*');
const s={getItem:k=>Object.hasOwn(d,k)?d[k]:null,setItem:(k,v)=>{d[k]=String(v);send()},
removeItem:k=>{delete d[k];send()},clear:()=>{d={};send()},key:i=>Object.keys(d)[i]??null,
get length(){return Object.keys(d).length}};
Object.defineProperty(window,'localStorage',{value:s});
Object.defineProperty(window,'sessionStorage',{value:s});})()</script>`;

app.get('/g/:id/:name', wrap(async (req, res) => {
  const f = await File.findOne({ game: req.params.id, name: req.params.name });
  if (!f) return res.sendStatus(404);
  res.set({ 'Access-Control-Allow-Origin': '*', 'Content-Security-Policy': 'sandbox allow-scripts allow-pointer-lock' });
  if (f.name !== 'index.html') return res.type(path.extname(f.name) || 'js').send(f.data);
  const html = f.data.toString();
  const out = /<head[^>]*>/i.test(html) ? html.replace(/<head[^>]*>/i, m => m + shim) : shim + html;
  res.type('html').send(out);
}));

const secret = crypto.createHash('sha256').update(String(BOT_TOKEN)).digest('hex');
const tg = (method, body) => fetch(`https://api.telegram.org/bot${BOT_TOKEN}/${method}`,
  { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) });

app.post('/bot', wrap(async (req, res) => {
  if (req.get('x-telegram-bot-api-secret-token') !== secret) return res.sendStatus(403);
  const m = req.body.message;
  if (m?.text?.startsWith('/start')) await tg('sendMessage', { chat_id: m.chat.id,
    text: "indecwo o'yinlar platformasi\nИгровая платформа\nGame platform",
    reply_markup: { inline_keyboard: [[{ text: 'indecwo', web_app: { url: URL_ } }]] } });
  res.sendStatus(200);
}));

app.use(express.static(path.join(__dirname, 'public')));
app.use((err, req, res, next) => { console.error(err); res.sendStatus(500); });

mongoose.connect(MONGODB_URI).then(() => app.listen(PORT, async () => {
  if (!URL_) return;
  await tg('setWebhook', { url: URL_ + '/bot', secret_token: secret });
  await tg('setChatMenuButton', { menu_button: { type: 'web_app', text: 'indecwo', web_app: { url: URL_ } } });
}));
