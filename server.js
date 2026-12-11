const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');

const ROOT = __dirname;
const DATA_FILE = path.join(ROOT, 'data.json');
const UPLOAD_DIR = path.join(ROOT, 'uploads');
const PORT = Number(process.env.PORT || 3000);
function loadLocalEnv() {
  const file = path.join(ROOT, '.env.local');
  if (!fs.existsSync(file)) return;
  for (const line of fs.readFileSync(file, 'utf8').split(/\r?\n/)) {
    const match = /^\s*([A-Z0-9_]+)\s*=\s*(.*?)\s*$/.exec(line);
    if (match && process.env[match[1]] === undefined) process.env[match[1]] = match[2].replace(/^['"]|['"]$/g, '');
  }
}
loadLocalEnv();
const OWNER_USERNAME = process.env.OWNER_USERNAME || 'irshad99';
const OWNER_PASSWORD = process.env.OWNER_PASSWORD || '';
const TYPES = { '.html': 'text/html; charset=utf-8', '.css': 'text/css; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.json': 'application/json; charset=utf-8', '.png': 'image/png', '.jpg': 'image/jpeg', '.jpeg': 'image/jpeg', '.webp': 'image/webp', '.svg': 'image/svg+xml', '.ico': 'image/x-icon' };
const sessions = new Map();

function readData() {
  const file = fs.existsSync(DATA_FILE) ? DATA_FILE : path.join(ROOT, 'seed.json');
  const data = JSON.parse(fs.readFileSync(file, 'utf8'));
  if (!data.restaurants) {
    data.restaurants = { main: { id: 'main', slug: '99-china-town', name: data.settings?.hotelName || '99 China Town', settings: { address: '', tableCount: 12, ...data.settings }, items: data.items || [], orders: data.orders || [] } };
    delete data.settings; delete data.items; delete data.orders;
  }
  data.users ||= [];
  return data;
}
function writeData(data) { fs.writeFileSync(DATA_FILE, JSON.stringify(data, null, 2)); }
function safeLink(value) { try { const url = new URL(String(value || '').trim()); return ['http:', 'https:'].includes(url.protocol) ? url.href.slice(0, 500) : ''; } catch { return ''; } }
function send(res, code, data, type = 'application/json; charset=utf-8') { res.writeHead(code, { 'Content-Type': type, 'Cache-Control': 'no-store' }); res.end(type.startsWith('application/json') ? JSON.stringify(data) : data); }
function sessionUser(req) { const raw = req.headers.cookie || ''; const token = raw.split(';').map(x => x.trim()).find(x => x.startsWith('99session='))?.slice(10); return token ? sessions.get(token) : null; }
function tenantFor(data, key) { if (!key) return data.restaurants.main; return Object.values(data.restaurants).find(x => x.id === key || x.slug === key) || data.restaurants.main; }
function hashPassword(password, salt = crypto.randomBytes(16).toString('hex')) { return new Promise((resolve, reject) => crypto.scrypt(password, salt, 64, (err, key) => err ? reject(err) : resolve({ salt, hash: key.toString('hex') }))); }
function checkPassword(password, user) { return new Promise((resolve, reject) => crypto.scrypt(password, user.salt, 64, (err, key) => { if (err) return reject(err); const stored = Buffer.from(user.passwordHash, 'hex'); resolve(stored.length === key.length && crypto.timingSafeEqual(stored, key)); })); }
function slugify(value) { return String(value || '').toLowerCase().normalize('NFKD').replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '').slice(0, 50) || crypto.randomBytes(3).toString('hex'); }
function body(req) {
  return new Promise((resolve, reject) => {
    let raw = ''; req.on('data', chunk => { raw += chunk; if (raw.length > 15_000_000) { reject(new Error('Request too large')); req.destroy(); } });
    req.on('end', () => { try { resolve(raw ? JSON.parse(raw) : {}); } catch { reject(new Error('Invalid JSON')); } }); req.on('error', reject);
  });
}

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
  try {
    if (url.pathname === '/api/auth' && req.method === 'GET') return send(res, 200, { user: sessionUser(req) });
    if (url.pathname === '/api/login' && req.method === 'POST') {
      const input = await body(req); const data = readData(); let user = null;
      if (input.username === OWNER_USERNAME && input.password === OWNER_PASSWORD) user = { username: OWNER_USERNAME, role: 'owner', restaurantId: 'main' };
      else { const candidate = data.users.find(x => x.username.toLowerCase() === String(input.username || '').toLowerCase()); if (candidate && await checkPassword(String(input.password || ''), candidate)) user = { username: candidate.username, role: 'manager', restaurantId: candidate.restaurantId }; }
      if (!user) return send(res, 401, { error: 'Username or password is incorrect.' });
      const token = crypto.randomBytes(32).toString('hex'); sessions.set(token, user); res.setHeader('Set-Cookie', `99session=${token}; HttpOnly; SameSite=Lax; Path=/; Max-Age=43200`); return send(res, 200, { user });
    }
    if (url.pathname === '/api/logout' && req.method === 'POST') { const current = sessionUser(req); const token = (req.headers.cookie || '').split(';').map(x => x.trim()).find(x => x.startsWith('99session='))?.slice(10); if (token) sessions.delete(token); res.setHeader('Set-Cookie', '99session=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0'); return send(res, 200, { ok: true, user: current }); }
    if (url.pathname === '/api/bootstrap' && req.method === 'GET') {
      const data = readData(); const user = sessionUser(req); const restaurant = user ? data.restaurants[user.restaurantId] : tenantFor(data, url.searchParams.get('restaurant'));
      if (!restaurant) return send(res, 404, { error: 'Restaurant not found.' });
      return send(res, 200, { settings: restaurant.settings, items: restaurant.items, orders: restaurant.orders, restaurant: { id: restaurant.id, slug: restaurant.slug, name: restaurant.name } });
    }
    if (url.pathname === '/api/admin/branches' && req.method === 'GET') {
      const user = sessionUser(req); if (!user || user.role !== 'owner') return send(res, 403, { error: 'Owner access required.' }); const data = readData();
      return send(res, 200, { branches: Object.values(data.restaurants).map(r => ({ id:r.id, slug:r.slug, name:r.name, address:r.settings.address || '', manager:data.users.find(u => u.restaurantId === r.id)?.username || '' })) });
    }
    if (url.pathname === '/api/admin/branches' && req.method === 'POST') {
      const user = sessionUser(req); if (!user || user.role !== 'owner') return send(res, 403, { error: 'Owner access required.' }); const input = await body(req); const data = readData();
      const name = String(input.name || '').trim().slice(0, 80); const username = String(input.username || '').trim().slice(0, 50); const password = String(input.password || '');
      if (!name || username.length < 3 || password.length < 8) return send(res, 400, { error: 'Enter a restaurant name, a username of at least 3 characters, and a password of at least 8 characters.' });
      if (data.users.some(x => x.username.toLowerCase() === username.toLowerCase()) || username.toLowerCase() === OWNER_USERNAME) return send(res, 409, { error: 'That username is already in use.' });
      const id = crypto.randomUUID(); let slug = slugify(name); if (Object.values(data.restaurants).some(x => x.slug === slug)) slug += `-${id.slice(0,5)}`;
      const credentials = await hashPassword(password); data.restaurants[id] = { id, slug, name, settings: { hotelName:name, tagline:'', whatsapp:'', currency:'₹', deliveryNote:'Delivery details and charges are confirmed on WhatsApp.', address:'', zomatoUrl:'', swiggyUrl:'', tableCount:12 }, items:[], orders:[] };
      data.users.push({ username, ...credentials, role:'manager', restaurantId:id }); writeData(data); return send(res, 201, { id, slug, name, username });
    }
    if (url.pathname === '/api/settings' && req.method === 'POST') {
      const user = sessionUser(req); if (!user) return send(res, 401, { error: 'Sign in to manage this restaurant.' }); const input = await body(req); const data = readData(); const restaurant=data.restaurants[user.restaurantId];
      restaurant.settings = { ...restaurant.settings, hotelName: String(input.hotelName || '99 China Town').slice(0, 80), tagline: String(input.tagline || '').slice(0, 120), whatsapp: String(input.whatsapp || '').slice(0, 32).replace(/[^\d+\s()-]/g, ''), currency: String(input.currency || '₹').slice(0, 4), deliveryNote: String(input.deliveryNote || '').slice(0, 180), address: String(input.address || '').slice(0, 240), tableCount: Math.max(1, Math.min(100, Number(input.tableCount) || 12)), zomatoUrl: safeLink(input.zomatoUrl), swiggyUrl: safeLink(input.swiggyUrl) };
      restaurant.name = restaurant.settings.hotelName; writeData(data); return send(res, 200, restaurant.settings);
    }
    if (url.pathname === '/api/items' && req.method === 'POST') {
      const user = sessionUser(req); if (!user) return send(res, 401, { error: 'Sign in to manage this restaurant.' }); const input = await body(req); const data = readData(); const restaurant=data.restaurants[user.restaurantId];
      const photos = [...new Set((Array.isArray(input.photos) ? input.photos : [input.photo]).map(x => String(x || '').trim()).filter(x => x.startsWith('/uploads/') || /^https?:\/\//i.test(x)).map(x => x.slice(0, 500)))].slice(0, 8);
      const item = { id: String(input.id || crypto.randomUUID()), name: String(input.name || '').trim().slice(0, 90), description: String(input.description || '').trim().slice(0, 240), price: Math.max(0, Number(input.price) || 0), category: String(input.category || 'Menu').trim().slice(0, 50), photos, photo: photos[0] || '', available: input.available !== false, featured: Boolean(input.featured), hotSeller: Boolean(input.featured) };
      if (!item.name) return send(res, 400, { error: 'Add an item name.' });
      const i = restaurant.items.findIndex(x => x.id === item.id); if (i < 0) restaurant.items.push(item); else restaurant.items[i] = item;
      writeData(data); return send(res, 200, item);
    }
    if (url.pathname.startsWith('/api/items/') && req.method === 'DELETE') {
      const user = sessionUser(req); if (!user) return send(res, 401, { error: 'Sign in to manage this restaurant.' }); const id = decodeURIComponent(url.pathname.split('/').pop()); const data = readData(); const restaurant=data.restaurants[user.restaurantId]; restaurant.items = restaurant.items.filter(x => x.id !== id); writeData(data); return send(res, 200, { ok: true });
    }
    if (url.pathname === '/api/photo' && req.method === 'POST') {
      if (!sessionUser(req)) return send(res, 401, { error: 'Sign in to upload restaurant photos.' });
      const input = await body(req); const match = /^data:image\/(png|jpeg|webp);base64,([A-Za-z0-9+/=]+)$/.exec(input.data || '');
      if (!match) return send(res, 400, { error: 'Choose a PNG, JPG or WebP image.' });
      fs.mkdirSync(UPLOAD_DIR, { recursive: true }); const ext = match[1] === 'jpeg' ? 'jpg' : match[1]; const name = `${crypto.randomUUID()}.${ext}`;
      fs.writeFileSync(path.join(UPLOAD_DIR, name), Buffer.from(match[2], 'base64')); return send(res, 200, { photo: `/uploads/${name}` });
    }
    if (url.pathname === '/api/orders' && req.method === 'POST') {
      const input = await body(req); const data = readData(); const restaurant=tenantFor(data, url.searchParams.get('restaurant')); const selected = Array.isArray(input.items) ? input.items : [];
      const items = selected.map(row => { const item = restaurant.items.find(x => x.id === row.id && x.available); return item ? { id: item.id, name: item.name, price: item.price, quantity: Math.max(1, Math.min(99, Math.floor(Number(row.quantity) || 1))) } : null; }).filter(Boolean);
      if (!items.length) return send(res, 400, { error: 'Your basket is empty. Add an available menu item first.' });
      const mode = input.mode === 'delivery' ? 'delivery' : 'table';
      const order = { id: `99-${Date.now().toString(36).toUpperCase()}-${crypto.randomBytes(2).toString('hex').toUpperCase()}`, mode, table: mode === 'table' ? String(input.table || '').replace(/[^\d]/g, '').slice(0, 4) : '', customerName: String(input.customerName || '').trim().slice(0, 80), customerPhone: String(input.customerPhone || '').trim().slice(0, 32), address: String(input.address || '').trim().slice(0, 300), items, total: items.reduce((sum, item) => sum + item.price * item.quantity, 0), status: 'New', createdAt: new Date().toISOString() };
      if (mode === 'delivery' && (!order.customerName || !order.customerPhone || !order.address)) return send(res, 400, { error: 'Add your name, phone number and delivery address.' });
      restaurant.orders.unshift(order); writeData(data); return send(res, 201, { order, settings: restaurant.settings });
    }
    if (url.pathname.startsWith('/api/orders/') && req.method === 'PATCH') {
      const user = sessionUser(req); if (!user) return send(res, 401, { error: 'Sign in to manage this restaurant.' }); const id = decodeURIComponent(url.pathname.split('/').pop()); const input = await body(req); const data = readData(); const restaurant=data.restaurants[user.restaurantId]; const order = restaurant.orders.find(x => x.id === id);
      if (!order) return send(res, 404, { error: 'Order not found.' }); order.status = ['New', 'Preparing', 'Ready', 'Completed'].includes(input.status) ? input.status : 'New'; writeData(data); return send(res, 200, order);
    }
    if (url.pathname.startsWith('/api/')) return send(res, 404, { error: 'Not found' });

    const relative = decodeURIComponent(url.pathname.replace(/^\/+/, ''));
    const requested = path.resolve(ROOT, relative || 'index.html');
    const safe = requested.startsWith(ROOT + path.sep) || requested === path.join(ROOT, 'index.html');
    const file = relative.startsWith('uploads/') ? requested : (safe && fs.existsSync(requested) && fs.statSync(requested).isFile() ? requested : path.join(ROOT, 'index.html'));
    if (!file.startsWith(ROOT + path.sep) || !fs.existsSync(file) || !fs.statSync(file).isFile()) return send(res, 404, { error: 'Not found' });
    res.writeHead(200, { 'Content-Type': TYPES[path.extname(file).toLowerCase()] || 'application/octet-stream' }); fs.createReadStream(file).pipe(res);
  } catch (error) { send(res, error.message === 'Request too large' ? 413 : 500, { error: error.message || 'Server error' }); }
});

server.listen(PORT, () => console.log(`99 China Town menu running at http://localhost:${PORT}`));
