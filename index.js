const dns = require('dns');
dns.setServers(['1.1.1.1', '1.0.0.1', '8.8.8.8', '8.8.4.4']);
dns.setDefaultResultOrder('ipv4first');
const express = require('express');
const app = express();
const cors = require('cors');
const jwt = require('jsonwebtoken');
const crypto = require('crypto');
const { AsyncLocalStorage } = require('async_hooks');
const tenantStore = new AsyncLocalStorage();
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const { initializeApp, cert } = require('firebase-admin/app');
const { getAuth } = require('firebase-admin/auth');
const { MongoClient, ServerApiVersion, ObjectId, } = require('mongodb');
require('dotenv').config();
const webpush = require('web-push');
webpush.setVapidDetails(process.env.VAPID_SUBJECT, process.env.VAPID_PUBLIC_KEY, process.env.VAPID_PRIVATE_KEY);
const REQUIRED_ENV = [
  'FIREBASE_SERVICE_ACCOUNT',
  'DB_USER',
  'DB_PASS',
  'ACCESS_TOKEN_SECRET',
  'CLIENT_ACCESS_TOKEN_SECRET',
  'GATE_TOKEN_SECRET',
  'ADMIN_ACTION_TOKEN_SECRET',
  'GATE_PASSWORD',
  'ADMIN_ACTION_PASSWORD',
];
const missingEnv = REQUIRED_ENV.filter((k) => !process.env[k]);
if (missingEnv.length > 0) {
  console.error('.env তে এই ভ্যালুগুলো নেই:', missingEnv.join(', '));
  process.exit(1);
}
const secretValues = [
  process.env.ACCESS_TOKEN_SECRET,
  process.env.CLIENT_ACCESS_TOKEN_SECRET,
  process.env.GATE_TOKEN_SECRET,
  process.env.ADMIN_ACTION_TOKEN_SECRET,
];
if (new Set(secretValues).size !== secretValues.length) {
  console.error('চারটা secret (ACCESS, CLIENT_ACCESS, GATE_TOKEN, ADMIN_ACTION_TOKEN) আলাদা আলাদা হতে হবে!');
  process.exit(1);
}
// লাইভ সার্ভারে (NODE_ENV=production) দুর্বল secret/password হলে চালুই হবে না
const IS_PROD = process.env.NODE_ENV === 'production';
const weakSecret = secretValues.some((s) => String(s).length < 48);
const weakPass = [process.env.GATE_PASSWORD, process.env.ADMIN_ACTION_PASSWORD].some((s) => String(s).length < 10);
if (weakSecret || weakPass) {
  if (IS_PROD) {
    console.error('Production এ secret কমপক্ষে ৪৮ অক্ষর এবং GATE_PASSWORD / ADMIN_ACTION_PASSWORD কমপক্ষে ১০ অক্ষর হতে হবে!');
    process.exit(1);
  }
  console.warn('⚠️ দুর্বল secret/password (লোকালে চলবে, কিন্তু লাইভে চলবে না)');
}
initializeApp({
  credential: cert(JSON.parse(process.env.FIREBASE_SERVICE_ACCOUNT)),
});
const port = process.env.PORT || 5000;
process.on('unhandledRejection', (e) => console.error('unhandledRejection:', e));
process.on('uncaughtException', (e) => console.error('uncaughtException:', e));

// middleware
app.set('trust proxy', 1);
// Render এ আসল client IP (Cloudflare header থেকে)
app.use((req, res, next) => {
  const real = String(req.headers['cf-connecting-ip'] || '').trim();
  if (process.env.RENDER && require('net').isIP(real)) {
    Object.defineProperty(req, 'ip', { value: real, configurable: true });
  }
  next();
});
app.set('case sensitive routing', true);

// URL এর শেষের '/' বাদ, যাতে কোনো permission / stock / balance check এড়ানো না যায়
app.use((req, res, next) => {
  const [p, ...q] = req.url.split('?');
  req.url = [p.replace(/\/+$/, '') || '/', ...q].join('?');
  next();
});

// সব route এর async error নিজে ধরবে (ভুল ID দিলে request ঝুলে না থেকে error response যাবে)
['get', 'post', 'put', 'patch', 'delete'].forEach((m) => {
  const orig = app[m].bind(app);
  app[m] = (path, ...handlers) => {
    if (handlers.length === 0) return orig(path); // app.get('setting') এর জন্য
    return orig(
      path,
      ...handlers.map((h) =>
        typeof h === 'function'
          ? (req, res, next) => {
            try {
              const r = h(req, res, next);
              if (r && typeof r.catch === 'function') r.catch(next);
            } catch (e) {
              next(e);
            }
          }
          : h
      )
    );
  };
});
const ORIGIN_PATTERNS = [
  /^https:\/\/([a-z0-9-]+\.)?bashaybazar\.com$/,
];
if (!IS_PROD) {
  ORIGIN_PATTERNS.push(
    /^https?:\/\/([a-z0-9-]+\.)?localhost(:\d+)?$/,
    /^http:\/\/127\.0\.0\.1(:\d+)?$/,
    /^http:\/\/([a-z0-9-]+\.)?\d{1,3}(\.\d{1,3}){3}\.nip\.io(:\d+)?$/,
    /^http:\/\/\d{1,3}(\.\d{1,3}){3}(:\d+)?$/
  );
}
app.use(
  cors({
    origin: (origin, cb) => {
      if (!origin) return cb(null, true);
      const extra = (process.env.CORS_ORIGINS || '').split(',').map((s) => s.trim()).filter(Boolean);
      if (extra.includes(origin) || ORIGIN_PATTERNS.some((r) => r.test(origin))) return cb(null, true);
      cb(null, false);
    },
  })
);
app.use('/support', express.json({ limit: '6mb' }));
app.use(express.json({ limit: '1mb' }));

// body তে '$' দিয়ে শুরু বা '.' যুক্ত key থাকলে বাতিল (NoSQL injection / অন্য field overwrite ঠেকাতে)
const hasBadKey = (v, depth = 0) => {
  if (depth > 12) return true;
  if (Array.isArray(v)) return v.some((x) => hasBadKey(x, depth + 1));
  if (v && typeof v === 'object') {
    return Object.keys(v).some((k) => k.startsWith('$') || k.includes('.') || hasBadKey(v[k], depth + 1));
  }
  return false;
};
app.use((req, res, next) => {
  if (req.body && hasBadKey(req.body)) return res.status(400).send({ message: 'Invalid data' });
  next();
});

// unsetFields থেকে স্পর্শকাতর field বাদ
const BLOCKED_UNSET = ['_id', 'createdAt', 'stockAllocations', 'stockCreated', 'orderSnapshot', 'invoiceNo', 'orderNo'];
const cleanUnset = (list) =>
  Array.isArray(list)
    ? list.filter((f) => typeof f === 'string' && !f.startsWith('$') && !f.includes('.') && !BLOCKED_UNSET.includes(f))
    : list;

// ===== security headers + rate limit =====
app.use(helmet({ crossOriginResourcePolicy: { policy: 'cross-origin' } }));
const mkLimiter = (windowMs, limit, message) =>
  rateLimit({ windowMs, limit, standardHeaders: true, legacyHeaders: false, message: { message } });
app.use(mkLimiter(60 * 1000, 6000, 'Too many requests, please slow down.'));
app.use('/client/login', mkLimiter(15 * 60 * 1000, 30, 'Too many login attempts. Try again later.'));
app.use('/client/change-password', mkLimiter(15 * 60 * 1000, 20, 'Too many attempts. Try again later.'));
app.use('/jwt', mkLimiter(15 * 60 * 1000, 60, 'Too many attempts. Try again later.'));
app.use('/gate', mkLimiter(15 * 60 * 1000, 60, 'Too many attempts. Try again later.'));
app.use('/users/verify-admin-password', mkLimiter(15 * 60 * 1000, 20, 'Too many attempts. Try again later.'));

// data change track (sob device er jonno)
const CI_OPT = { collation: { locale: 'en', strength: 2 } };

// dealer এর staff (SR / Manager / Delivery Man) এর session যাচাই (dealer active + staff active + session মিলতে হবে)
const loadStaff = async (c, d) => {
  if (!c || c.isActive !== true || !c.dbName) return null;
  if (!d?.staffId || !ObjectId.isValid(d.staffId)) return null;
  const s = await client.db(c.dbName).collection('user').findOne({ _id: new ObjectId(d.staffId) });
  if (!s || s.isActive !== true || !sidOk(s, d.sid)) return null;
  return s;
};

// ===== login history + last active (v1.8g) =====
const ipOf = (req) => String(req.ip || req.socket?.remoteAddress || 'unknown').replace(/^::ffff:/, '').replace(/^::1$/, '127.0.0.1');
const parseDevice = (ua = '') => {
  const s = String(ua);
  if (!s) return 'Unknown';
  const os = /Windows/i.test(s) ? 'Windows' : /Android/i.test(s) ? 'Android' : /iPhone|iPad|iOS/i.test(s) ? 'iOS' : /Mac OS/i.test(s) ? 'macOS' : /Linux/i.test(s) ? 'Linux' : 'Other';
  const br = /Edg\//i.test(s) ? 'Edge' : /OPR\/|Opera/i.test(s) ? 'Opera' : /Chrome\//i.test(s) ? 'Chrome' : /Firefox\//i.test(s) ? 'Firefox' : /Safari\//i.test(s) ? 'Safari' : 'Browser';
  return `${br} · ${os}`;
};
// ===== একসাথে সর্বোচ্চ কয়টা device (ডিভাইস) চলবে =====
const MAX_DEVICES = 2; // admin ও client (dealer) — ২টা device
const MAX_STAFF_DEVICES = 1; // client এর staff — ১টা device
const getSess = (d) => {
  if (!d || !d.sessionId) return [];
  const a = Array.isArray(d.sessions) ? d.sessions.filter((x) => x && x.sid) : [];
  if (!a.some((x) => x.sid === d.sessionId)) a.push({ sid: d.sessionId, dev: '' });
  return a;
};
const sidOk = (d, sid) => !!sid && getSess(d).some((x) => x.sid === sid);
// একই ধরনের device (যেমন Chrome · Windows) আবার login করলে আগেরটা বদলায়, তাই refresh এ অন্য device কাটা পড়ে না
const addSess = (d, sid, req, max = MAX_DEVICES) => {
  const dev = parseDevice(req.headers['user-agent']);
  const a = getSess(d).filter((x) => x.dev !== dev);
  a.push({ sid, dev });
  while (a.length > max) a.shift();
  return a;
};
const removeSess = (d, sid) => getSess(d).filter((x) => x.sid !== sid);
const isPushEndpoint = (url) => {
  try {
    const u = new URL(String(url || ''));
    return u.protocol === 'https:' && /(^|\.)(googleapis\.com|google\.com|mozilla\.com|mozaws\.net|windows\.com|apple\.com)$/.test(u.hostname);
  } catch (e) { return false; }
};
const ensuredHist = new Set();
const ensuredAudit = new Set();
const ensureAuditTtl = (dbName) => {
  if (ensuredAudit.has(dbName)) return;
  ensuredAudit.add(dbName);
  client.db(dbName).collection('auditLog')
    .createIndex({ at: 1 }, { expireAfterSeconds: 30 * 24 * 3600 })
    .catch(() => ensuredAudit.delete(dbName));
};
const logLogin = async (dbName, req, data) => {
  try {
    if (!dbName) return;
    const col = client.db(dbName).collection('loginHistory');
    if (!ensuredHist.has(dbName)) {
      ensuredHist.add(dbName);
      const ttl = { expireAfterSeconds: 10 * 24 * 3600 };
await col.createIndex({ at: 1 }, ttl)
  .catch(async () => {
    await col.dropIndex('at_1');
    await col.createIndex({ at: 1 }, ttl);
  })
  .catch(() => { });
    }
    await col.insertOne({ at: new Date(), ip: ipOf(req), device: parseDevice(req.headers['user-agent']), ...data });
  } catch (e) { }
};
const lastTouch = new Map();
const touchActive = (c, s) => {
  const key = s ? `s:${s._id}` : `d:${c._id}`;
  const now = Date.now();
  if (now - (lastTouch.get(key) || 0) < 2 * 60 * 1000) return;
  lastTouch.set(key, now);
  const col = s ? client.db(c.dbName).collection('user') : client.db('squirrelDb').collection('client');
  col.updateOne({ _id: s ? s._id : c._id }, { $set: { lastActiveAt: new Date() } }).catch(() => { });
};
setInterval(() => {
  const n = Date.now();
  for (const [k, t] of lastTouch) if (n - t > 10 * 60 * 1000) lastTouch.delete(k);
}, 5 * 60 * 1000).unref();

// admin "login as" (support) token যাচাই: admin এখনো admin কিনা, client/staff আছে কিনা
const loadImp = async (d) => {
  if (!d?.imp || !d.adminEmail || !d.clientId || !ObjectId.isValid(d.clientId)) return null;
  const control = client.db('squirrelDb');
  const a = await control.collection('users').findOne({ email: d.adminEmail }, CI_OPT);
  if (!a || a.role !== 'admin') return null;
  const c = await control.collection('client').findOne({ _id: new ObjectId(d.clientId) });
  if (!c || !c.dbName) return null;
  let s = null;
  if (d.kind === 'staff') {
    if (!d.staffId || !ObjectId.isValid(d.staffId)) return null;
    s = await client.db(c.dbName).collection('user').findOne({ _id: new ObjectId(d.staffId) });
    if (!s) return null;
  }
  return { c, s };
};

// token দেখে কে এসেছে: client (নিজের database সহ) না admin
const resolveCaller = async (req) => {
  const token = (req.headers.authorization || '').split(' ')[1];
  if (!token) return null;
  const control = client.db("squirrelDb");
  try {
    const d = jwt.verify(token, process.env.CLIENT_ACCESS_TOKEN_SECRET, { algorithms: ['HS256'] });
    if (d?.imp) {
      const im = await loadImp(d);
      return im ? { type: 'client', client: im.c, dbName: im.c.dbName, staff: im.s || undefined, imp: d.adminEmail } : null;
    }
    if (d?.clientId && ObjectId.isValid(d.clientId)) {
      const c = await control.collection('client').findOne({ _id: new ObjectId(d.clientId) });
      if (d.kind === 'staff') {
        const s = await loadStaff(c, d);
        if (s) { touchActive(c, s); return { type: 'client', client: c, dbName: c.dbName, staff: s }; }
        return null;
      }
      if (c && c.isActive === true && c.login === 'yes' && sidOk(c, d.sid) && c.dbName && !d.staffId) {
        touchActive(c, null); return { type: 'client', client: c, dbName: c.dbName };
      }
    }
  } catch (e) { }
  try {
    const d = jwt.verify(token, process.env.ACCESS_TOKEN_SECRET, { algorithms: ['HS256'] });
    const u = await control.collection('users').findOne({ email: d.email }, CI_OPT);
    if (u?.role === 'admin' && d.sid && sidOk(u, d.sid)) return { type: 'admin', decoded: d };
  } catch (e) { }
  return null;
};
app.use((req, res, next) => {
  if (req.method === 'GET') res.set('Cache-Control', 'no-store');
  if (req.method !== 'GET' && req.method !== 'OPTIONS' && req.path !== '/jwt' && req.path !== '/client/login' && req.path !== '/client/logout' && !req.path.startsWith('/client/impersonate') && req.path !== '/users/verify-admin-password' && !req.path.startsWith('/gate')) {
    res.on('finish', () => {
      if (res.statusCode < 400) {
        if (req.versionDb) client.db(req.versionDb).collection('auditLog').insertOne({ at: new Date(), by: req.imp ? { type: 'admin-impersonation', email: req.imp, as: req.staff ? String(req.staff._id) : 'dealer' } : req.staff ? { type: 'staff', id: String(req.staff._id), name: req.staff.name, role: req.staff.role } : { type: 'dealer', id: String(req.client?._id || '') }, method: req.method, path: String(req.originalUrl || '').split('?')[0], ip: req.ip }).catch(() => { });
        if (req.versionDb) ensureAuditTtl(req.versionDb);
        client.db(req.versionDb || "squirrelDb").collection("meta")
          .updateOne({ _id: 'dataVersion' }, { $inc: { version: 1 } }, { upsert: true })
          .catch(() => { });
      }
    });
  }
  next();
});
app.get('/data-version', async (req, res) => {
  res.set('Cache-Control', 'no-store');
  try {
    const who = await resolveCaller(req);
    if (!who) return res.send({ version: 0 });
    const dbName = who.type === 'client' ? who.dbName : 'squirrelDb';
    const doc = await client.db(dbName).collection('meta').findOne({ _id: 'dataVersion' });
    res.send({ version: doc?.version || 0 });
  } catch (e) {
    res.status(500).send({ error: 'version failed' });
  }
});


const uri = process.env.MONGO_URI || `mongodb+srv://${encodeURIComponent(process.env.DB_USER)}:${encodeURIComponent(process.env.DB_PASS)}@cluster0.3wtib.mongodb.net/?retryWrites=true&w=majority&appName=Cluster0`;

// Create a MongoClient with a MongoClientOptions object to set the Stable API version
const client = new MongoClient(uri, {
  serverApi: {
    version: ServerApiVersion.v1,
    strict: true,
    deprecationErrors: true,
  }
});

async function run() {
  try {
    // Connect the client to the server	(optional starting in v4.7)
    await client.connect();
    // Send a ping to confirm a successful connection

    // ===== control database (শুধু তোমার): admin, client তালিকা, website contact =====
    const controlDb = client.db("squirrelDb");
    const usersCollection = controlDb.collection("users");
    const clientCollection = controlDb.collection("client");
    const contactCollection = controlDb.collection("contact");

    // ===== client এর business data: প্রতি request এ token অনুযায়ী নিজের আলাদা database =====
    // tenant না পেলে error দেয় (কখনো অন্যের data খোলে না)
    // কোন method এ options কত নম্বর argument (transaction session ঢোকানোর জন্য)
    const SESSION_ARG = {
      find: 1, findOne: 1, countDocuments: 1, aggregate: 1,
      insertOne: 1, insertMany: 1, deleteOne: 1, deleteMany: 1, findOneAndDelete: 1,
      updateOne: 2, updateMany: 2, replaceOne: 2, findOneAndUpdate: 2, findOneAndReplace: 2, distinct: 2,
    };
    const tenantCol = (name) =>
      new Proxy({}, {
        get(_t, prop) {
          if (typeof prop === 'symbol' || prop === 'then') return undefined;
          const store = tenantStore.getStore();
          if (!store || !store.dbName) throw new Error('TENANT_NOT_SET');
          const col = client.db(store.dbName).collection(name);
          const v = col[prop];
          if (typeof v !== 'function') return v;
          const idx = SESSION_ARG[prop];
          if (idx === undefined) return v.bind(col);
          return (...args) => {
            if (store.session) args[idx] = { ...(args[idx] || {}), session: store.session };
            return v.apply(col, args);
          };
        },
      });

    const productCollection = tenantCol("product");
    const unitCollection = tenantCol("unit");
    const categoryCollection = tenantCol("category");
    const companyCollection = tenantCol("company");
    const customerCollection = tenantCol("customer");
    const routeCollection = tenantCol("route");
    const userCollection = tenantCol("user");
    const userRoleCollection = tenantCol("userRole");
    const investmentCollection = tenantCol("investment");
    const adjustmentCollection = tenantCol("adjustment");
    const incomeCollection = tenantCol("income");
    const expenseCollection = tenantCol("expense");
    const routeExpenseCollection = tenantCol("routeExpense");
    const transferCollection = tenantCol("transfer");
    const purchaseCollection = tenantCol("purchase");
    const stockPurchaseCollection = tenantCol("stock-purchase");
    const stockAdjustmentCollection = tenantCol("stockAdjustment");
    const salesCollection = tenantCol("sales");
    const featureCollection = tenantCol("feature");
    const purchaseBulkReturnCollection = tenantCol("purchaseBulkReturn");
    const salesBulkReturnCollection = tenantCol("salesBulkReturn");
    const salesDamageCollection = tenantCol("salesDamage");
    const damageReturnCollection = tenantCol("damageReturn");
    const PurchaseDuePaymentCollection = tenantCol("purchaseDuePayment");
    const SalesDuePaymentCollection = tenantCol("salesDuePayment");
    const SalesSrTargetCollection = tenantCol("salesSrTarget");


    // ===== secret gate (burger -> burger-sos -> password -> login) =====
    const GATE_SECRET = process.env.GATE_TOKEN_SECRET;
    const gateStep1 = new Map(); // ip -> time
    const gateStep2 = new Map(); // ip -> time
    const gateFails = new Map(); // ip -> { count, lockUntil }
    const GATE_STEP_WINDOW = 10 * 60 * 1000;
    const GATE_MODAL_WINDOW = 5 * 60 * 1000;
    const GATE_MAX_FAILS = 5;
    const GATE_LOCK_TIME = 15 * 60 * 1000;

    const getIp = (req) => {
      const raw = req.ip || req.socket.remoteAddress || 'unknown';
      return String(raw).replace(/^::ffff:/, '').replace(/^::1$/, '127.0.0.1');
    };
    const safeEqual = (a, b) => {
      const ha = crypto.createHash('sha256').update(String(a)).digest();
      const hb = crypto.createHash('sha256').update(String(b)).digest();
      return crypto.timingSafeEqual(ha, hb);
    };

    setInterval(() => {
      const now = Date.now();
      for (const [k, t] of gateStep1) if (now - t > GATE_STEP_WINDOW) gateStep1.delete(k);
      for (const [k, t] of gateStep2) if (now - t > GATE_MODAL_WINDOW) gateStep2.delete(k);
      for (const [k, v] of gateFails) if (v.lockUntil && now > v.lockUntil) gateFails.delete(k);
    }, 60 * 1000).unref();

    app.post('/gate/step1', (req, res) => {
      gateStep1.set(getIp(req), Date.now());
      res.send({ ok: true });
    });

    app.post('/gate/step2', (req, res) => {
      const ip = getIp(req);
      const t = gateStep1.get(ip);
      if (!t || Date.now() - t > GATE_STEP_WINDOW) {
        return res.status(403).send({ ok: false });
      }
      gateStep1.delete(ip);
      gateStep2.set(ip, Date.now());
      res.send({ ok: true });
    });

    app.post('/gate/verify', (req, res) => {
      const ip = getIp(req);
      const fail = gateFails.get(ip);
      if (fail && fail.lockUntil && Date.now() < fail.lockUntil) {
        return res.status(429).send({ ok: false });
      }

      const t = gateStep2.get(ip);
      if (!t || Date.now() - t > GATE_MODAL_WINDOW) {
        return res.status(403).send({ ok: false });
      }
      gateStep2.delete(ip);

      const secretPass = process.env.GATE_PASSWORD;
      const input = req.body?.password;
      if (!secretPass || typeof input !== 'string' || !safeEqual(input, secretPass)) {
        const cur = gateFails.get(ip) || { count: 0, lockUntil: 0 };
        cur.count += 1;
        if (cur.count >= GATE_MAX_FAILS) {
          cur.lockUntil = Date.now() + GATE_LOCK_TIME;
          cur.count = 0;
        }
        gateFails.set(ip, cur);
        return res.status(403).send({ ok: false });
      }

      gateFails.delete(ip);
      const token = jwt.sign({ gate: true }, GATE_SECRET, { expiresIn: '30m' });
      res.send({ ok: true, token });
    });

    app.post('/gate/check', (req, res) => {
      const token = req.body?.token;
      if (!token || typeof token !== 'string') return res.status(403).send({ ok: false });
      jwt.verify(token, GATE_SECRET, { algorithms: ['HS256'] }, (err, decoded) => {
        if (err || !decoded?.gate) return res.status(403).send({ ok: false });
        res.send({ ok: true });
      });
    });

    // jwt related api

    app.post('/jwt', async (req, res) => {
      try {
        const idToken = req.body?.idToken;
        if (!idToken || typeof idToken !== 'string') {
          return res.status(401).send({ message: 'unauthorized access' });
        }
        const decodedFirebase = await getAuth().verifyIdToken(idToken);
        if (!decodedFirebase.email) {
          return res.status(401).send({ message: 'unauthorized access' });
        }
        const sid = crypto.randomUUID();
        await usersCollection.updateOne(
          { email: decodedFirebase.email },
          { $set: { sessionId: sid, sessions: addSess(await usersCollection.findOne({ email: decodedFirebase.email }, { collation: { locale: 'en', strength: 2 } }) || {}, sid, req) } },
          { collation: { locale: 'en', strength: 2 } }
        );
        const token = jwt.sign({ email: decodedFirebase.email, sid }, process.env.ACCESS_TOKEN_SECRET, { expiresIn: '12h' });
        res.send({ token });
      } catch (error) {
        console.error('JWT ERROR:', error.code, error.message);
        res.status(401).send({ message: 'unauthorized access' });
      }
    })

    // middlewares 
    const verifyToken = (req, res, next) => {
      // console.log('inside verify token', req.headers.authorization);
      if (!req.headers.authorization) {
        return res.status(401).send({ message: 'unauthorized access' });
      }
      const token = req.headers.authorization.split(' ')[1];
      jwt.verify(token, process.env.ACCESS_TOKEN_SECRET, { algorithms: ['HS256'] }, (err, decoded) => {
        if (err) {
          return res.status(401).send({ message: 'unauthorized access' })
        }
        usersCollection
          .findOne({ email: decoded.email }, { collation: { locale: 'en', strength: 2 } })
          .then((u) => {
            if (!decoded.sid || !u || !sidOk(u, decoded.sid)) {
              return res.status(401).send({ message: 'unauthorized access' });
            }
            req.decoded = decoded;
            next();
          })
          .catch(() => res.status(401).send({ message: 'unauthorized access' }));
        return;
        next();
      })
    }

    // use verify admin after verifyToken
    const verifyAdmin = async (req, res, next) => {
      const email = req.decoded.email;
      const user = await usersCollection.findOne(
        { email },
        { collation: { locale: 'en', strength: 2 } }
      );
      const isAdmin = user?.role === 'admin';
      if (!isAdmin) {
        return res.status(403).send({ message: 'forbidden access' });
      }
      next();
    }


    // // ক্লায়েন্ট ভেরিফিকেশন মিডলওয়্যার
    // const verifyClientToken = (req, res, next) => {
    //   const authHeader = req.headers.authorization;
    //   if (!authHeader) {
    //     return res.status(401).send({ message: 'unauthorized access' });
    //   }

    //   const token = authHeader.split(' ')[1];
    //   jwt.verify(token, process.env.CLIENT_ACCESS_TOKEN_SECRET || 'client_secret_key_here', (err, decoded) => {
    //     if (err) {
    //       return res.status(401).send({ message: 'token expired or invalid' });
    //     }
    //     req.client = decoded; // এখানে এখন decoded ইনফোর ভেতরে clientId আছে
    //     next();
    //   });
    // };



    // ------------------------------------------



    // users related api

    app.get('/users', verifyToken, verifyAdmin, async (req, res) => {
      const result = await usersCollection.find({}, { projection: { sessionId: 0, sessions: 0 } }).toArray();
      res.send(result);
    });

    app.get('/users/admin/:email', verifyToken, async (req, res) => {
      const email = req.params.email;

      if (String(email).toLowerCase() !== String(req.decoded.email).toLowerCase()) {
        return res.status(403).send({ message: 'forbidden access' })
      }

      const user = await usersCollection.findOne(
        { email: req.decoded.email },
        { collation: { locale: 'en', strength: 2 } }
      );
      let admin = false;
      if (user) {
        admin = user?.role === 'admin';
      }
      res.send({ admin });
    })

    app.post('/users', async (req, res) => {
      try {
        const idToken = (req.headers.authorization || '').split(' ')[1];
        try {
          const g = jwt.verify(String(req.headers['x-gate-token'] || ''), GATE_SECRET, { algorithms: ['HS256'] });
          if (!g?.gate) throw new Error('no gate');
        } catch (e) {
          return res.status(403).send({ message: 'forbidden access' });
        }
        const decoded = await getAuth().verifyIdToken(idToken);
        const email = decoded.email;
        if (!email) return res.status(401).send({ message: 'unauthorized access' });
        const existingUser = await usersCollection.findOne({ email });
        if (existingUser) {
          return res.send({ message: 'user already exists', insertedId: null })
        }
        const result = await usersCollection.insertOne({ name: String(req.body?.name || '').slice(0, 100), email, role: 'user' });
        res.send(result);
      } catch (e) {
        res.status(401).send({ message: 'unauthorized access' });
      }
    });

    const adminPassFails = new Map();
    const checkAdminPassword = (req, res) => {
      const key = req.decoded.email;
      const f = adminPassFails.get(key);
      if (f && f.lockUntil && Date.now() < f.lockUntil) {
        res.status(429).send({ message: 'Too many attempts' });
        return false;
      }
      const input = req.body?.password;
      const real = process.env.ADMIN_ACTION_PASSWORD;
      if (!real || typeof input !== 'string' || !safeEqual(input, real)) {
        const cur = f || { count: 0, lockUntil: 0 };
        cur.count += 1;
        if (cur.count >= 5) {
          cur.lockUntil = Date.now() + 15 * 60 * 1000;
          cur.count = 0;
        }
        adminPassFails.set(key, cur);
        res.status(400).send({ message: 'Incorrect password' });
        return false;
      }
      adminPassFails.delete(key);
      return true;
    };

    // ===== admin action token (password verify korar por 2 min er single-use token) =====
    const ACTION_SECRET = process.env.ADMIN_ACTION_TOKEN_SECRET;
    const usedActionTokens = new Map(); // jti -> expiry(ms)
    setInterval(() => {
      const now = Date.now();
      for (const [k, exp] of usedActionTokens) if (now > exp) usedActionTokens.delete(k);
    }, 60 * 1000).unref();

    // Step 1: password verify -> action token
    app.post('/users/verify-admin-password', verifyToken, verifyAdmin, (req, res) => {
      if (!checkAdminPassword(req, res)) return;
      const jti = crypto.randomUUID();
      const actionToken = jwt.sign(
        { email: req.decoded.email, purpose: 'admin-action', jti },
        ACTION_SECRET,
        { expiresIn: '2m' }
      );
      res.send({ ok: true, actionToken });
    });

    // Step 2: action korar somoy token check (ekbar e use hobe)
    const requireActionToken = (req, res) => {
      const t = req.headers['x-action-token'];
      if (!t || typeof t !== 'string') {
        res.status(403).send({ message: 'Password verification required' });
        return false;
      }
      try {
        const d = jwt.verify(t, ACTION_SECRET, { algorithms: ['HS256'] });
        if (d.purpose !== 'admin-action' || d.email !== req.decoded.email || usedActionTokens.has(d.jti)) {
          throw new Error('invalid');
        }
        usedActionTokens.set(d.jti, d.exp * 1000);
        return true;
      } catch (e) {
        res.status(403).send({ message: 'Verification expired, try again' });
        return false;
      }
    };

    app.delete('/users/:id', verifyToken, verifyAdmin, async (req, res) => {
      const query = { _id: new ObjectId(req.params.id) };
      const target = await usersCollection.findOne(query);
      if (!target) return res.status(404).send({ message: 'User not found' });
      if (target.role === 'admin') return res.status(400).send({ message: 'আগে Remove Admin করুন, তারপর delete করুন।' });
      const result = await usersCollection.deleteOne(query);
      res.send(result);
    });

    const MAX_ADMINS = 3;
    app.patch('/users/admin/:id', verifyToken, verifyAdmin, async (req, res) => {
      const id = req.params.id;
      const otherAdmins = await usersCollection.countDocuments({ role: 'admin', _id: { $ne: new ObjectId(id) } });
      if (otherAdmins >= MAX_ADMINS) {
        return res.status(400).send({ message: `সর্বোচ্চ ${MAX_ADMINS} জন admin রাখা যাবে! আগে একজনকে remove করুন।` });
      }
      if (!requireActionToken(req, res)) return;
      const filter = { _id: new ObjectId(id) };
      const updatedDoc = {
        $set: {
          role: 'admin'
        }
      }
      const result = await usersCollection.updateOne(filter, updatedDoc);
      res.send(result);
    })

    app.patch('/users/remove-admin/:id', verifyToken, verifyAdmin, async (req, res) => {
      if ((await usersCollection.countDocuments({ role: 'admin' })) <= 1) {
        return res.status(400).send({ message: 'কমপক্ষে ১ জন admin থাকতে হবে!' });
      }
      if (!requireActionToken(req, res)) return;
      const id = req.params.id;
      const filter = { _id: new ObjectId(id) };
      const updatedDoc = {
        $set: {
          role: 'user'
        }
      };
      const result = await usersCollection.updateOne(filter, updatedDoc);
      res.send(result);
    });




    // client related api

    // ===== client password security (scrypt hash, plain password kothao save hobe na) =====
    const scryptAsync = require('util').promisify(crypto.scrypt);
    const CI = { collation: { locale: 'en', strength: 2 } };

    const hashPassword = async (plain) => {
      const salt = crypto.randomBytes(16);
      const hash = await scryptAsync(String(plain), salt, 64);
      return `scrypt$${salt.toString('hex')}$${hash.toString('hex')}`;
    };

    const verifyPasswordHash = async (plain, stored) => {
      try {
        const [algo, saltHex, hashHex] = String(stored).split('$');
        if (algo !== 'scrypt' || !saltHex || !hashHex) return false;
        const expected = Buffer.from(hashHex, 'hex');
        const actual = await scryptAsync(String(plain), Buffer.from(saltHex, 'hex'), expected.length);
        return crypto.timingSafeEqual(expected, actual);
      } catch (e) {
        return false;
      }
    };

    const PASSWORD_RULE = /^(?=.*[A-Za-z])(?=.*\d).{8,128}$/;
    const PASSWORD_MESSAGE = 'Password must be 8-128 characters and include letters and numbers';

    // ===== subdomain (slug) =====
    const SLUG_RULE = /^[a-z0-9][a-z0-9-]{1,28}[a-z0-9]$/;
    const SLUG_MESSAGE = 'Subdomain must be 3-30 characters: small letters, numbers and hyphen only';
    const RESERVED_SLUGS = ['www', 'api', 'admin', 'app', 'mail', 'ftp', 'smtp', 'static', 'assets', 'cdn', 'staging', 'dev', 'login', 'dashboard', 'panel', 'burger', 'support', 'help', 'blog', 'shop'];
    const isValidSlug = (s) => SLUG_RULE.test(s) && !RESERVED_SLUGS.includes(s);
    // database নাম unique (delete করা client এর slug নতুন কেউ নিলেও পুরোনো data পাবে না)
    const makeDbName = (slug) => `tenant_${slug}_${crypto.randomBytes(3).toString('hex')}`;

    // frontend e kokhono password / hash pathano hobe na
    const parseUserLimit = (v) => {
      const n = Number(v);
      return Number.isInteger(n) && n >= 1 && n <= 1000 ? n : null;
    };
    const cleanWhatsapp = (v) => String(v || '').replace(/\D/g, '').slice(0, 20);
    const cleanBiz = (v) => String(v || '').trim().slice(0, 100);
    // undefined = পাঠানো হয়নি, '' = মুছে ফেলা, null = ভুল/বড় ছবি
    const cleanLogo = (v) => {
      if (v === undefined) return undefined;
      if (v === '' || v === null) return '';
      if (typeof v !== 'string' || v.length > 300000 || !/^data:image\/(png|jpeg|webp);base64,[A-Za-z0-9+/=]+$/.test(v)) return null;
      return v;
    };
    const SUB_PLAN_IDS = ['smart', 'growth', 'visionary'];
    const DATE_RULE = /^\d{4}-\d{2}-\d{2}$/;
    const parseSubInfo = (b) => {
      const planId = String(b.planId || '').trim();
      const startDate = String(b.startDate || '').trim();
      const endDate = String(b.endDate || '').trim();
      if (!planId && !startDate && !endDate) return { empty: true };
      if (!SUB_PLAN_IDS.includes(planId)) return { error: 'Please select a valid package!' };
      if (!DATE_RULE.test(startDate) || !DATE_RULE.test(endDate)) return { error: 'Start date and end date are required!' };
      if (endDate < startDate) return { error: 'End date must be after start date!' };
      const gd = Number(b.graceDays === undefined || b.graceDays === '' ? 7 : b.graceDays);
      if (!Number.isInteger(gd) || gd < 0 || gd > 60) return { error: 'Grace days must be between 0 and 60!' };
      return { planId, startDate, endDate, graceDays: gd };
    };
    // staff সংখ্যা + dealer ১ জন > userLimit হলে limitExceeded
    const getLimitInfo = async (c) => {
      const limit = Number.isInteger(c.userLimit) && c.userLimit >= 1 ? c.userLimit : 10;
      const staffCount = await client.db(c.dbName).collection('user').countDocuments({});
      const excess = Math.max(staffCount + 1 - limit, 0);
      return { userLimit: limit, staffCount, excess, limitExceeded: excess > 0 };
    };
    // expire time = endDate এর দিন শেষ (Dhaka রাত ১২টা) + graceDays দিন
    const subExpireMs = (c) => {
      if (!c || !DATE_RULE.test(String(c.endDate || ''))) return null;
      const g = Number.isInteger(c.graceDays) && c.graceDays >= 0 ? c.graceDays : 7;
      return new Date(`${c.endDate}T00:00:00+06:00`).getTime() + (1 + g) * 86400000;
    };
    // expire হলে client নিজে নিজে inactive + logout
    const expireDueClients = async () => {
      try {
        const list = await clientCollection
          .find({ isActive: true, endDate: { $type: 'string' } }, { projection: { endDate: 1, graceDays: 1 } })
          .toArray();
        const now = Date.now();
        for (const c of list) {
          const t = subExpireMs(c);
          if (t === null || t > now) continue;
          await clientCollection.updateOne(
            { _id: c._id, isActive: true },
            {
              $set: { isActive: false, login: 'no', statusChangedAt: new Date(), statusChangedBy: 'system:expired', lastLogoutAt: new Date(), lastLogoutReason: 'expired' },
              $unset: { sessionId: '', sessions: '' },
            }
          );
        }
      } catch (e) {
        console.error('expireDueClients failed:', e.message);
      }
    };
    expireDueClients();
    setInterval(expireDueClients, 20 * 1000).unref();

    const publicClient = (c) => {
      const { password, passwordHash, sessionId, sessions, dbName, ...rest } = c;
      return { ...rest, login: rest.login || 'no', userLimit: Number.isInteger(rest.userLimit) && rest.userLimit >= 1 ? rest.userLimit : 10 };
    };

    app.get('/client', verifyToken, verifyAdmin, async (req, res) => {
      const clients = await clientCollection.find().toArray();
      const withCount = await Promise.all(
        clients.map(async (c) => {
          let staffCount = 0;
          if (c.dbName) {
            try {
              staffCount = await client.db(c.dbName).collection('user').countDocuments({});
            } catch (e) { }
          }
          const pc = publicClient(c);
          const hasLogo = !!pc.logo;
          delete pc.logo;
          return { ...pc, staffCount, hasLogo };
        })
      );
      res.send(withCount);
    });

    // নতুন ক্লায়েন্ট যোগ করার রাউট
    app.post('/client', verifyToken, verifyAdmin, async (req, res) => {
      try {
        const body = req.body || {};
        const name = String(body.name || '').trim().slice(0, 100);
        const phone = String(body.phone || '').replace(/\D/g, '').slice(0, 20);
        const email = String(body.email || '').trim().toLowerCase().slice(0, 150);
        const address = String(body.address || '').trim().slice(0, 300);
        const password = String(body.password || '');

        if (!name || !phone || !email || !address) {
          return res.status(400).json({ message: 'All fields are required!' });
        }
        if (parseUserLimit(body.userLimit) === null) {
          return res.status(400).json({ error: true, field: 'userLimit', message: 'User limit must be a whole number (minimum 1)' });
        }
        const sub = parseSubInfo(body);
        if (sub.error) {
          return res.status(400).json({ error: true, field: 'subscription', message: sub.error });
        }
        if (!PASSWORD_RULE.test(password)) {
          return res.status(400).json({ message: PASSWORD_MESSAGE });
        }
        const clientCode = String(body.clientCode || '').toUpperCase().replace(/[^A-Z0-9-]/g, '').slice(0, 30);
        if (!clientCode) {
          return res.status(400).json({ error: true, field: 'clientCode', message: 'Client ID is required (capital letters, numbers and hyphen only)!' });
        }
        const slug = String(body.slug || '').trim().toLowerCase();
        if (!isValidSlug(slug)) {
          return res.status(400).json({ error: true, field: 'slug', message: SLUG_MESSAGE });
        }

        if (cleanLogo(body.logo) === null) {
          return res.status(400).json({ error: true, field: 'logo', message: 'Logo is invalid or too large!' });
        }
        if (cleanLogo(body.avatar) === null) {
          return res.status(400).json({ error: true, field: 'avatar', message: 'Photo is invalid or too large!' });
        }

        const waNum = cleanWhatsapp(body.whatsapp);
        const existingClient = await clientCollection.findOne(
          { $or: [{ phone }, { email }, { slug }, { clientCode }, ...(waNum ? [{ whatsapp: waNum }] : [])] },
          CI
        );
        if (existingClient) {
          const field = existingClient.phone === phone ? 'phone' : existingClient.email === email ? 'email' : existingClient.slug === slug ? 'slug' : existingClient.clientCode === clientCode ? 'clientCode' : 'whatsapp';
          return res.status(400).json({
            error: true,
            field,
            message: `This ${field} is already registered!`
          });
        }

        const result = await clientCollection.insertOne({
          name,
          phone,
          email,
          address,
          isActive: body.isActive === true,
          slug,
          dbName: makeDbName(slug),
          businessName: cleanBiz(body.businessName),
          logo: cleanLogo(body.logo) || '',
          avatar: cleanLogo(body.avatar) || '',
          clientCode,
          whatsapp: cleanWhatsapp(body.whatsapp),
          userLimit: parseUserLimit(body.userLimit),
          ...(sub.empty ? {} : { planId: sub.planId, startDate: sub.startDate, endDate: sub.endDate, graceDays: sub.graceDays }),
          passwordHash: await hashPassword(password),
          login: 'no',
          createdAt: new Date()
        });
        res.send({ acknowledged: true, insertedId: result.insertedId });
      } catch (error) {
        console.error('Error adding client:', error);
        res.status(500).json({ message: 'Failed to add client' });
      }
    });

    // ক্লায়েন্ট আপডেট করার রাউট
    app.put('/client/:id', verifyToken, verifyAdmin, async (req, res) => {
      try {
        const id = req.params.id;
        if (!ObjectId.isValid(id)) return res.status(404).json({ message: 'Client not found' });

        const body = req.body || {};
        const name = String(body.name || '').trim().slice(0, 100);
        const phone = String(body.phone || '').replace(/\D/g, '').slice(0, 20);
        const email = String(body.email || '').trim().toLowerCase().slice(0, 150);
        const address = String(body.address || '').trim().slice(0, 300);
        const password = String(body.password || '');

        if (!name || !phone || !email || !address) {
          return res.status(400).json({ message: 'All fields are required!' });
        }
        if (parseUserLimit(body.userLimit) === null) {
          return res.status(400).json({ error: true, field: 'userLimit', message: 'User limit must be a whole number (minimum 1)' });
        }
        if (password && !PASSWORD_RULE.test(password)) {
          return res.status(400).json({ message: PASSWORD_MESSAGE });
        }
        const clientCode = String(body.clientCode || '').toUpperCase().replace(/[^A-Z0-9-]/g, '').slice(0, 30);
        if (!clientCode) {
          return res.status(400).json({ error: true, field: 'clientCode', message: 'Client ID is required (capital letters, numbers and hyphen only)!' });
        }

        const waNum = cleanWhatsapp(body.whatsapp);
        const existingClient = await clientCollection.findOne(
          { _id: { $ne: new ObjectId(id) }, $or: [{ phone }, { email }, { clientCode }, ...(waNum ? [{ whatsapp: waNum }] : [])] },
          CI
        );
        if (existingClient) {
          const field = existingClient.phone === phone ? 'phone' : existingClient.email === email ? 'email' : existingClient.clientCode === clientCode ? 'clientCode' : 'whatsapp';
          return res.status(400).json({
            error: true,
            field,
            message: `This ${field} is already used by another client!`
          });
        }

        const current = await clientCollection.findOne({ _id: new ObjectId(id) });
        if (!current) return res.status(404).json({ message: 'Client not found' });

        const setDoc = { name, phone, email, address, isActive: body.isActive === true, whatsapp: cleanWhatsapp(body.whatsapp), userLimit: parseUserLimit(body.userLimit) };
        setDoc.businessName = cleanBiz(body.businessName);
        setDoc.clientCode = clientCode;
        const newLogo = cleanLogo(body.logo);
        if (newLogo === null) {
          return res.status(400).json({ error: true, field: 'logo', message: 'Logo is invalid or too large!' });
        }
        if (newLogo !== undefined) setDoc.logo = newLogo;
        const newAvatar = cleanLogo(body.avatar);
        if (newAvatar === null) {
          return res.status(400).json({ error: true, field: 'avatar', message: 'Photo is invalid or too large!' });
        }
        if (newAvatar !== undefined) setDoc.avatar = newAvatar;
        const sub = parseSubInfo(body);
        if (sub.error) {
          return res.status(400).json({ error: true, field: 'subscription', message: sub.error });
        }
        if (!sub.empty) {
          setDoc.planId = sub.planId;
          setDoc.startDate = sub.startDate;
          setDoc.endDate = sub.endDate;
          setDoc.graceDays = sub.graceDays;
          // আগের মেয়াদের চেয়ে date বাড়ালে notification এর জন্য record রাখা
          if (current.endDate && sub.endDate > current.endDate) {
            setDoc.planExtend = { from: current.endDate, to: sub.endDate, planId: sub.planId, at: new Date() };
          }
        }
        if (current.isActive !== setDoc.isActive) { setDoc.statusChangedAt = new Date(); setDoc.statusChangedBy = req.decoded.email; }

        // slug/database একবার ঠিক হলে আর বদলানো যাবে না (data হারানো ঠেকাতে)
        if (!current.slug) {
          const slug = String(body.slug || '').trim().toLowerCase();
          if (!isValidSlug(slug)) {
            return res.status(400).json({ error: true, field: 'slug', message: SLUG_MESSAGE });
          }
          const slugTaken = await clientCollection.findOne({ slug, _id: { $ne: current._id } });
          if (slugTaken) {
            return res.status(400).json({ error: true, field: 'slug', message: 'This subdomain is already taken!' });
          }
          setDoc.slug = slug;
          setDoc.dbName = makeDbName(slug);
        }
        const updateDoc = { $set: setDoc };

        // password blank thakle purano password ei thakbe; notun dile hash hobe ar client force logout hobe
        const unsetDoc = {};
        if (password) {
          setDoc.passwordHash = await hashPassword(password);
          setDoc.passwordChangedAt = new Date();
          setDoc.lastLogoutAt = new Date();
          setDoc.lastLogoutReason = 'password_reset';
          setDoc.login = 'no';
          unsetDoc.password = '';
          unsetDoc.sessionId = '';
        }
        if (!setDoc.isActive && current.sessionId) { setDoc.lastLogoutAt = new Date(); setDoc.lastLogoutReason = 'inactive'; }
        if (sub.empty) { unsetDoc.planId = ''; unsetDoc.startDate = ''; unsetDoc.endDate = ''; unsetDoc.graceDays = ''; unsetDoc.planExtend = ''; }
        else if (current.endDate && sub.endDate < current.endDate) unsetDoc.planExtend = '';
        {
          const exp = sub.empty ? null : subExpireMs({ endDate: sub.endDate, graceDays: sub.graceDays });
          if (setDoc.isActive && exp !== null && exp <= Date.now()) {
            return res.status(400).json({ error: true, field: 'subscription', message: 'Package expired! Extend the end date first to activate.' });
          }
        }
        // inactive korle sathe sathe logout
        if (!setDoc.isActive) {
          setDoc.login = 'no';
          unsetDoc.sessionId = '';
        }
        if (Object.keys(unsetDoc).length > 0) updateDoc.$unset = unsetDoc;

        const result = await clientCollection.updateOne({ _id: new ObjectId(id) }, updateDoc);
        res.send(result);
      } catch (error) {
        console.error('Error updating client:', error);
        res.status(500).json({ message: 'Failed to update client' });
      }
    });

    // ৪. ক্লায়েন্ট ডিলিট করার জন্য
    app.delete('/client/:id', verifyToken, verifyAdmin, async (req, res) => {
      try {
        const id = req.params.id;
        if (!ObjectId.isValid(id)) return res.status(404).json({ message: 'Client not found' });
        if (!requireActionToken(req, res)) return;
        const result = await clientCollection.deleteOne({ _id: new ObjectId(id) });
        res.send(result);
      } catch (error) {
        console.error('Error deleting client:', error);
        res.status(500).json({ message: 'Failed to delete client' });
      }
    });

    // ক্লায়েন্টের লগইন স্ট্যাটাস আপডেট বা ফোর্সড লগআউট করার জন্য PATCH রুট
    app.patch('/client/login-status/:id', verifyToken, verifyAdmin, async (req, res) => {
      try {
        const { id } = req.params;
        const { login } = req.body; // 'yes' বা 'no'
        const tgt = await clientCollection.findOne({ _id: new ObjectId(id) });
        if (tgt) {
          await clientCollection.updateOne({ _id: tgt._id }, { $set: { lastLogoutAt: new Date(), lastLogoutReason: 'force_admin' } });
          if (tgt.sessionId) logLogin(tgt.dbName, req, { userType: 'dealer', userKey: 'dealer', userId: String(tgt._id), name: tgt.name, email: tgt.email, event: 'logout', reason: 'force_admin', by: req.decoded.email });
        }

        const result = await clientCollection.updateOne(
          { _id: new ObjectId(id) },
          { $set: { login: 'no' }, $unset: { sessionId: '', sessions: '' } }
        );

        res.send(result);
      } catch (error) {
        res.status(500).send({ message: "Failed to update login status" });
      }
    });

    // ==========================================
    // নতুন যোগ করা: ক্লায়েন্ট লগইন এপিআই
    // ==========================================
    // ----- client login brute force protection -----
    const clientLoginFails = new Map(); // ip|email -> { count, lockUntil }
    const CLIENT_MAX_FAILS = 5;
    const CLIENT_LOCK_TIME = 15 * 60 * 1000;
    setInterval(() => {
      const now = Date.now();
      for (const [k, v] of clientLoginFails) if (v.lockUntil && now > v.lockUntil) clientLoginFails.delete(k);
    }, 60 * 1000).unref();
    const dummyHashPromise = hashPassword(crypto.randomBytes(8).toString('hex'));

    // ----- client token verify (inactive / force logout hole token sathe sathe bondho) -----
    const verifyClientToken = async (req, res, next) => {
      try {
        const token = (req.headers.authorization || '').split(' ')[1];
        if (!token) return res.status(401).send({ message: 'unauthorized access' });
        const decoded = jwt.verify(token, process.env.CLIENT_ACCESS_TOKEN_SECRET, { algorithms: ['HS256'] });
        if (decoded.imp) {
          const im = await loadImp(decoded);
          if (!im) return res.status(401).send({ message: 'unauthorized access' });
          req.client = im.c;
          req.staff = im.s;
          req.imp = decoded.adminEmail;
          return next();
        }
        if (!decoded?.clientId || !ObjectId.isValid(decoded.clientId)) {
          return res.status(401).send({ message: 'unauthorized access' });
        }
        const c = await clientCollection.findOne({ _id: new ObjectId(decoded.clientId) });
        if (decoded.kind === 'staff') {
          const s = await loadStaff(c, decoded);
          if (!s) return res.status(401).send({ message: 'unauthorized access' });
          req.client = c;
          req.staff = s;
          return next();
        }
        if (decoded.staffId) return res.status(401).send({ message: 'unauthorized access' });
        if (!c || c.isActive !== true || c.login !== 'yes' || !sidOk(c, decoded.sid)) {
          return res.status(401).send({ message: 'unauthorized access' });
        }
        req.client = c;
        next();
      } catch (e) {
        console.error('verifyClientToken failed:', req.method, req.originalUrl, e.message);
        res.status(401).send({ message: 'unauthorized access' });
      }
    };

    // ===== admin "login as" (support): password ছাড়া client / staff এর account এ ঢোকা =====
    const impCodes = new Map(); // code -> { clientId, staffId, adminEmail, exp }
    setInterval(() => {
      const now = Date.now();
      for (const [k, v] of impCodes) if (now > v.exp) impCodes.delete(k);
    }, 60 * 1000).unref();
    app.use('/client/impersonate', mkLimiter(15 * 60 * 1000, 60, 'Too many attempts. Try again later.'));

    // admin: client এর সব user এর তালিকা (password/hash/session/permission ছাড়া)
    app.get('/client/:id/users', verifyToken, verifyAdmin, async (req, res) => {
      const id = req.params.id;
      if (!ObjectId.isValid(id)) return res.status(404).send({ message: 'Client not found' });
      const c = await clientCollection.findOne({ _id: new ObjectId(id) });
      if (!c) return res.status(404).send({ message: 'Client not found' });
      let users = [];
      if (c.dbName) {
        users = await client.db(c.dbName).collection('user')
          .find({}, { projection: { password: 0, passwordHash: 0, sessionId: 0, sessions: 0, permissions: 0 } })
          .toArray();
      }
      res.send(users);
    });

    // admin: dealer + staff এর login / session তথ্য (v1.8g)
    app.get('/client/:id/login-info', verifyToken, verifyAdmin, async (req, res) => {
      const id = req.params.id;
      if (!ObjectId.isValid(id)) return res.status(404).send({ message: 'Client not found' });
      const c = await clientCollection.findOne({ _id: new ObjectId(id) });
      if (!c) return res.status(404).send({ message: 'Client not found' });
      const now = new Date();
      if (!c.dbName) return res.send({ now, users: [], history: [], failed24h: 0 });
      const db = client.db(c.dbName);
      const hcol = db.collection('loginHistory');
      const staff = await db.collection('user').find({}, { projection: { password: 0, passwordHash: 0, permissions: 0 } }).toArray();
      const history = await hcol.find({}).sort({ at: -1 }).limit(300).toArray();
      const lastLogins = await hcol.aggregate([
        { $match: { event: 'login' } },
        { $sort: { at: -1 } },
        { $group: { _id: '$userKey', ip: { $first: '$ip' }, device: { $first: '$device' } } },
      ]).toArray();
      const lm = new Map(lastLogins.map((x) => [x._id, x]));
      const failed24h = await hcol.countDocuments({ event: 'failed', at: { $gte: new Date(Date.now() - 24 * 3600 * 1000) } });
      const mk = (u, isDealer) => {
        const key = isDealer ? 'dealer' : String(u._id);
        const l = lm.get(key) || {};
        return {
          _id: String(u._id), userKey: key, isDealer,
          name: u.name, email: u.email, phone: u.phone || '',
          role: isDealer ? 'Super Admin' : u.role,
          isActive: u.isActive === true,
          login: u.sessionId ? 'yes' : 'no',
          lastLoginAt: u.lastLoginAt || null,
          lastActiveAt: u.lastActiveAt || null,
          sessionStartedAt: u.sessionStartedAt || null,
          lastLogoutAt: u.lastLogoutAt || null,
          lastLogoutReason: u.lastLogoutReason || '',
          loginCount: u.loginCount || 0,
          passwordChangedAt: u.passwordChangedAt || null,
          statusChangedAt: u.statusChangedAt || null,
          statusChangedBy: u.statusChangedBy || '',
          lastLoginIp: l.ip || '',
          lastLoginDevice: l.device || '',
        };
      };
      const users = [mk(c, true), ...staff.map((s) => mk(s, false))];
      const nm = new Map(users.map((u) => [u.userKey, u]));
      res.send({
        now,
        users,
        failed24h,
        history: history.map((h) => ({
          ...h,
          _id: String(h._id),
          name: h.name || nm.get(h.userKey)?.name || '',
          email: h.email || nm.get(h.userKey)?.email || '',
        })),
      });
    });

    // admin: একবার-ব্যবহারযোগ্য code বানায় (৬০ সেকেন্ড)    // admin: dealer + staff এর login / session তথ্য (v1.8g)
    app.get('/client/:id/login-info', verifyToken, verifyAdmin, async (req, res) => {
      const id = req.params.id;
      if (!ObjectId.isValid(id)) return res.status(404).send({ message: 'Client not found' });
      const c = await clientCollection.findOne({ _id: new ObjectId(id) });
      if (!c) return res.status(404).send({ message: 'Client not found' });
      const now = new Date();
      if (!c.dbName) return res.send({ now, users: [], history: [], failed24h: 0 });
      const db = client.db(c.dbName);
      const hcol = db.collection('loginHistory');
      const staff = await db.collection('user').find({}, { projection: { password: 0, passwordHash: 0, permissions: 0 } }).toArray();
      const history = await hcol.find({}).sort({ at: -1 }).limit(300).toArray();
      const lastLogins = await hcol.aggregate([
        { $match: { event: 'login' } },
        { $sort: { at: -1 } },
        { $group: { _id: '$userKey', ip: { $first: '$ip' }, device: { $first: '$device' } } },
      ]).toArray();
      const lm = new Map(lastLogins.map((x) => [x._id, x]));
      const failed24h = await hcol.countDocuments({ event: 'failed', at: { $gte: new Date(Date.now() - 24 * 3600 * 1000) } });
      const mk = (u, isDealer) => {
        const key = isDealer ? 'dealer' : String(u._id);
        const l = lm.get(key) || {};
        return {
          _id: String(u._id), userKey: key, isDealer,
          name: u.name, email: u.email, phone: u.phone || '',
          role: isDealer ? 'Super Admin' : u.role,
          isActive: u.isActive === true,
          login: u.sessionId ? 'yes' : 'no',
          lastLoginAt: u.lastLoginAt || null,
          lastActiveAt: u.lastActiveAt || null,
          sessionStartedAt: u.sessionStartedAt || null,
          lastLogoutAt: u.lastLogoutAt || null,
          lastLogoutReason: u.lastLogoutReason || '',
          loginCount: u.loginCount || 0,
          passwordChangedAt: u.passwordChangedAt || null,
          statusChangedAt: u.statusChangedAt || null,
          statusChangedBy: u.statusChangedBy || '',
          lastLoginIp: l.ip || '',
          lastLoginDevice: l.device || '',
        };
      };
      const users = [mk(c, true), ...staff.map((s) => mk(s, false))];
      const nm = new Map(users.map((u) => [u.userKey, u]));
      res.send({
        now,
        users,
        failed24h,
        history: history.map((h) => ({
          ...h,
          _id: String(h._id),
          name: h.name || nm.get(h.userKey)?.name || '',
          email: h.email || nm.get(h.userKey)?.email || '',
        })),
      });
    });

    // admin: একবার-ব্যবহারযোগ্য code বানায় (৬০ সেকেন্ড)
    app.post('/client/impersonate', verifyToken, verifyAdmin, async (req, res) => {
      const clientId = String(req.body?.clientId || '');
      const staffId = req.body?.staffId ? String(req.body.staffId) : '';
      if (!ObjectId.isValid(clientId)) return res.status(404).send({ message: 'Client not found' });
      const c = await clientCollection.findOne({ _id: new ObjectId(clientId) });
      if (!c || !c.slug || !c.dbName) return res.status(400).send({ message: 'This client has no subdomain yet' });
      if (staffId) {
        if (!ObjectId.isValid(staffId)) return res.status(404).send({ message: 'User not found' });
        const t = await client.db(c.dbName).collection('user').findOne({ _id: new ObjectId(staffId) }, { projection: { _id: 1 } });
        if (!t) return res.status(404).send({ message: 'User not found' });
      }
      const code = crypto.randomBytes(32).toString('hex');
      impCodes.set(code, { clientId, staffId, adminEmail: req.decoded.email, exp: Date.now() + 60 * 1000 });
      controlDb.collection('impersonationLog').insertOne({
        at: new Date(), adminEmail: req.decoded.email, clientId, staffId: staffId || null, as: staffId ? 'staff' : 'dealer', ip: getIp(req),
      }).catch(() => { });
      client.db(c.dbName).collection('auditLog').insertOne({
        at: new Date(), by: { type: 'admin-impersonation', email: req.decoded.email }, method: 'IMPERSONATE', path: staffId ? `/staff/${staffId}` : '/dealer', ip: getIp(req),
      }).catch(() => { });
      logLogin(c.dbName, req, { userType: staffId ? 'staff' : 'dealer', userKey: staffId || 'dealer', userId: staffId || String(c._id), name: '', email: '', event: 'impersonation', reason: 'admin_login_as', by: req.decoded.email });
      res.send({ code, slug: c.slug });
    });

    // client এর subdomain থেকে: code দিয়ে token নেওয়া (code একবারই চলে, শুধু ওই client এর slug এ)
    app.post('/client/impersonate/exchange', async (req, res) => {
      const code = String(req.body?.code || '');
      const slug = String(req.body?.slug || '').trim().toLowerCase();
      const rec = impCodes.get(code);
      impCodes.delete(code);
      if (!rec || Date.now() > rec.exp) return res.status(400).send({ message: 'Link expired. Try again from the admin panel.' });
      const c = await clientCollection.findOne({ _id: new ObjectId(rec.clientId) });
      if (!c || !c.slug || !c.dbName || c.slug !== slug) return res.status(400).send({ message: 'Invalid link' });
      let staff = null;
      if (rec.staffId) {
        staff = await client.db(c.dbName).collection('user').findOne({ _id: new ObjectId(rec.staffId) });
        if (!staff) return res.status(400).send({ message: 'User not found' });
      }
      const token = jwt.sign(
        {
          clientId: String(c._id),
          kind: staff ? 'staff' : 'dealer',
          staffId: staff ? String(staff._id) : undefined,
          email: staff ? staff.email : c.email,
          imp: true,
          adminEmail: rec.adminEmail,
        },
        process.env.CLIENT_ACCESS_TOKEN_SECRET,
        { expiresIn: '2h', algorithm: 'HS256' }
      );
      const who = staff || c;
      res.send({
        token,
        client: {
          _id: who._id,
          name: who.name,
          email: who.email,
          phone: who.phone || '',
          address: who.address || '',
          role: staff ? staff.role : undefined,
          isActive: true,
          login: 'yes',
          isStaff: !!staff,
          permissions: staff ? staff.permissions || {} : undefined,
          impersonated: true,
        },
      });
    });

    // ===== notification seen (account অনুযায়ী, সব device এ একই) =====
    const notifSeenCollection = controlDb.collection('notifSeen');
    const notifKey = (req) => (req.staff ? `s:${req.staff._id}` : `d:${req.client._id}`);

    app.get('/client/notif-seen', verifyClientToken, async (req, res) => {
      const doc = await notifSeenCollection.findOne({ _id: notifKey(req) });
      res.send({ ts: doc?.ts || 0, ids: doc?.ids || [] });
    });

    app.post('/client/notif-seen', verifyClientToken, async (req, res) => {
      if (req.imp) return res.send({ success: true });
      const ts = Math.min(Math.max(Number(req.body?.ts) || 0, 0), Date.now());
      const ids = (Array.isArray(req.body?.ids) ? req.body.ids : [])
        .filter((x) => typeof x === 'string' && x.length <= 120)
        .slice(-300);
      const _id = notifKey(req);
      const doc = await notifSeenCollection.findOne({ _id });
      const merged = [...new Set([...(doc?.ids || []), ...ids])].slice(-300);
      await notifSeenCollection.updateOne(
        { _id },
        { $max: { ts }, $set: { ids: merged, updatedAt: new Date() } },
        { upsert: true }
      );
      res.send({ success: true });
    });

    // ===== Phone push notification =====
    const pushCollection = controlDb.collection('pushSub');

    app.get('/client/push/key', verifyClientToken, (req, res) => res.send({ key: process.env.VAPID_PUBLIC_KEY }));

    app.post('/client/push/subscribe', verifyClientToken, async (req, res) => {
      if (req.imp) return res.send({ success: true });
      const sub = req.body?.subscription;
      if (!isPushEndpoint(sub?.endpoint) || !sub?.keys?.auth) {
        return res.status(400).send({ message: 'Invalid subscription' });
      }
      const sid = jwt.decode(req.headers.authorization.split(' ')[1])?.sid;
      await pushCollection.updateOne(
        { _id: sub.endpoint },
        { $set: { sub, sid, clientId: String(req.client._id), staffId: req.staff ? String(req.staff._id) : null } },
        { upsert: true }
      );
      res.send({ success: true });
    });

    // module না দিলে শুধু dealer পাবে
    const sendPush = async (clientId, data, { module, email, staffIds, dealer = true } = {}) => {
      try {
        const c = await clientCollection.findOne({ _id: new ObjectId(String(clientId)) });
        if (!c || c.isActive !== true) return;
        const list = await pushCollection.find({ clientId: String(c._id) }).toArray();
        await Promise.all(list.map(async (d) => {
          if (d.staffId) {
            const s = module ? await loadStaff(c, d) : null;
            if (!s || !(s.permissions?.[module] || []).includes('get')) return;
            if (email && s.email !== email) return;
            if (staffIds && !staffIds.includes(d.staffId)) return;
          } else if (!dealer || c.login !== 'yes' || !sidOk(c, d.sid)) return;
          try {
            await webpush.sendNotification(d.sub, JSON.stringify(data), { TTL: 24 * 3600, urgency: 'high' });
          } catch (e) {
            if (e.statusCode === 404 || e.statusCode === 410) await pushCollection.deleteOne({ _id: d._id });
            else console.error('push failed:', e.statusCode, e.message);
          }
        }));
      } catch (e) {
        console.error('sendPush failed:', e.message);
      }
    };

    // ===== Admin push notification =====
    const adminPushCollection = controlDb.collection('adminPush');
        const ADMIN_MSG_URL = '/client-panel?tab=message';

    app.get('/admin/push/key', verifyToken, verifyAdmin, (req, res) => res.send({ key: process.env.VAPID_PUBLIC_KEY }));

    app.post('/admin/push/subscribe', verifyToken, verifyAdmin, async (req, res) => {
      const sub = req.body?.subscription;
      if (!isPushEndpoint(sub?.endpoint) || !sub?.keys?.auth) {
        return res.status(400).send({ message: 'Invalid subscription' });
      }
      await adminPushCollection.updateOne({ _id: sub.endpoint }, { $set: { sub, email: req.decoded.email } }, { upsert: true });
      res.send({ success: true });
    });

    const sendAdminPush = async (data) => {
      try {
        const list = await adminPushCollection.find().toArray();
        await Promise.all(list.map(async (d) => {
          const u = await usersCollection.findOne({ email: d.email }, CI_OPT);
          if (u?.role !== 'admin') return;
          try {
            await webpush.sendNotification(d.sub, JSON.stringify(data), { TTL: 24 * 3600, urgency: 'high' });
          } catch (e) {
            if (e.statusCode === 404 || e.statusCode === 410) await adminPushCollection.deleteOne({ _id: d._id });
            else console.error('admin push failed:', e.statusCode, e.message);
          }
        }));
      } catch (e) {
        console.error('sendAdminPush failed:', e.message);
      }
    };

    // client nijer live status (password chhara)
    app.get('/client/me', verifyClientToken, async (req, res) => {
      const limitInfo = await getLimitInfo(req.client);
      if (req.staff) {
        const s = req.staff;
        return res.send({
          _id: s._id,
          name: s.name,
          email: s.email,
          phone: s.phone || '',
          address: s.address || '',
          role: s.role,
          isActive: true,
          login: 'yes',
          impersonated: !!req.imp,
          isStaff: true,
          slug: req.client.slug,
          dealerName: req.client.name,
          dealerAddress: req.client.address || '',
          dealerPhone: req.client.phone || '',
          dealerEmail: req.client.email || '',
          businessName: req.client.businessName || '',
          logo: req.client.logo || '',
          assignedCompanies: s.assignedCompanies || [],
          permissions: s.permissions || {},
          limitExceeded: limitInfo.limitExceeded,
          userLimit: limitInfo.userLimit,
          excess: limitInfo.excess,
        });
      }
      res.send({
        ...publicClient(req.client),
        ...limitInfo,
        ...(req.imp ? { isActive: true, login: 'yes', impersonated: true } : {}),
      });
    });

    // dealer nijer sob device theke logout
    app.post('/client/logout-all', verifyClientToken, async (req, res) => {
      try {
        if (req.staff || req.imp) return res.status(403).send({ message: 'forbidden access' });
        logLogin(req.client.dbName, req, { userType: 'dealer', userKey: 'dealer', userId: String(req.client._id), name: req.client.name, email: req.client.email, event: 'logout', reason: 'self_all' });
        await clientCollection.updateOne(
          { _id: req.client._id },
          { $set: { login: 'no', lastLogoutAt: new Date(), lastLogoutReason: 'self_all' }, $unset: { sessions: '', sessionId: '' } }
        );
        res.send({ success: true });
      } catch (error) {
        res.status(500).send({ message: 'Failed to logout' });
      }
    });

    // dealer er login activity: dealer + staff (admin impersonation ekhane dekhay na)
    app.get('/client/login-activity', verifyClientToken, async (req, res) => {
      try {
        if (req.staff) return res.status(403).send({ message: 'forbidden access' });
        const c = req.client;
        if (!c || !c.dbName) return res.send([]);
        const db = client.db(c.dbName);
        const staff = await db.collection('user')
          .find({}, { projection: { name: 1, email: 1, phone: 1, role: 1, sessionId: 1, sessions: 1 } })
          .toArray();
        const lastLogins = await db.collection('loginHistory').aggregate([
          { $match: { event: 'login' } },
          { $sort: { at: -1 } },
          { $group: { _id: '$userKey', ip: { $first: '$ip' } } },
        ]).toArray();
        const ipMap = new Map(lastLogins.map((x) => [x._id, x.ip]));
        const mk = (u, isDealer) => {
          const key = isDealer ? 'dealer' : String(u._id);
          const sess = getSess(u);
          return {
            _id: String(u._id),
            name: u.name || '',
            email: u.email || '',
            phone: u.phone || '',
            role: isDealer ? 'Super Admin' : (u.role || ''),
            ip: ipMap.get(key) || '',
            devices: sess.map((x) => x.dev || 'Unknown'),
            deviceCount: sess.length,
            active: sess.length > 0,
            isDealer,
          };
        };
        res.send([mk(c, true), ...staff.map((s) => mk(s, false))]);
      } catch (error) {
        res.status(500).send({ message: 'Failed to load login activity' });
      }
    });

    // admin ek client er details (password/hash/session kokhono jabe na)
    app.get('/client/:id', verifyToken, verifyAdmin, async (req, res) => {
      try {
        const id = req.params.id;
        if (!ObjectId.isValid(id)) return res.status(404).json({ message: 'Client not found' });
        const c = await clientCollection.findOne({ _id: new ObjectId(id) });
        if (!c) return res.status(404).json({ message: 'Client not found' });
        let staffCount = 0;
        if (c.dbName) {
          try {
            staffCount = await client.db(c.dbName).collection('user').countDocuments({});
          } catch (e) { }
        }
        res.send({ ...publicClient(c), staffCount });
      } catch (error) {
        res.status(500).json({ message: 'Failed to fetch client' });
      }
    });

    // client nijer password change (shudhu nijer, token theke id ashe; body theke kono id newa hoy na)
    const changePassFails = new Map(); // clientId -> { count, lockUntil }
    setInterval(() => {
      const now = Date.now();
      for (const [k, v] of changePassFails) if (v.lockUntil && now > v.lockUntil) changePassFails.delete(k);
    }, 60 * 1000).unref();

    app.post('/client/change-password', verifyClientToken, async (req, res) => {
      try {
        if (req.staff || req.imp) return res.status(403).json({ message: 'Only the dealer can change the password.' });
        const key = String(req.client._id);
        const fail = changePassFails.get(key);
        if (fail && fail.lockUntil && Date.now() < fail.lockUntil) {
          return res.status(429).json({ message: 'Too many attempts. Try again later.' });
        }

        const body = req.body || {};
        const currentPassword = typeof body.currentPassword === 'string' ? body.currentPassword : '';
        const newPassword = typeof body.newPassword === 'string' ? body.newPassword : '';
        const confirmPassword = typeof body.confirmPassword === 'string' ? body.confirmPassword : '';

        if (!currentPassword || !newPassword || !confirmPassword) {
          return res.status(400).json({ message: 'All fields are required!' });
        }
        if (currentPassword.length > 128) {
          return res.status(400).json({ message: 'Current password is incorrect!' });
        }
        if (newPassword !== confirmPassword) {
          return res.status(400).json({ message: 'New password and confirm password do not match!' });
        }
        if (!PASSWORD_RULE.test(newPassword)) {
          return res.status(400).json({ message: PASSWORD_MESSAGE });
        }

        let ok = false;
        if (req.client.passwordHash) {
          ok = await verifyPasswordHash(currentPassword, req.client.passwordHash);
        } else if (typeof req.client.password === 'string') {
          ok = safeEqual(currentPassword, req.client.password);
        }

        if (!ok) {
          const cur = fail || { count: 0, lockUntil: 0 };
          cur.count += 1;
          if (cur.count >= 5) {
            cur.lockUntil = Date.now() + 15 * 60 * 1000;
            cur.count = 0;
          }
          changePassFails.set(key, cur);
          return res.status(400).json({ message: 'Current password is incorrect!' });
        }
        changePassFails.delete(key);

        if (currentPassword === newPassword) {
          return res.status(400).json({ message: 'New password must be different from current password!' });
        }

        // notun hash save + session bondho (force logout)
        await clientCollection.updateOne(
          { _id: req.client._id },
          {
            $set: { passwordHash: await hashPassword(newPassword), login: 'no', passwordChangedAt: new Date(), lastLogoutAt: new Date(), lastLogoutReason: 'password_changed' },
            $unset: { password: '', sessionId: '' },
          }
        );

        res.send({ success: true });
      } catch (error) {
        console.error('Change password error:', error);
        res.status(500).json({ message: 'Failed to update password' });
      }
    });

    // dealer nijer profile photo change
    app.post('/client/change-avatar', mkLimiter(15 * 60 * 1000, 30, 'Too many attempts. Try again later.'), verifyClientToken, async (req, res) => {
      try {
        if (req.staff || req.imp) return res.status(403).json({ message: 'Only the dealer can change the photo.' });
        const avatar = cleanLogo(req.body?.avatar);
        if (avatar === undefined || avatar === null) return res.status(400).json({ message: 'Photo is invalid or too large!' });
        await clientCollection.updateOne({ _id: req.client._id }, { $set: { avatar } });
        res.send({ success: true });
      } catch (error) {
        res.status(500).json({ message: 'Failed to update photo' });
      }
    });

    // dealer nijer profile edit (subdomain, client ID, package, status bodlano jay na)
    app.post('/client/update-profile', mkLimiter(15 * 60 * 1000, 30, 'Too many attempts. Try again later.'), verifyClientToken, async (req, res) => {
      try {
        if (req.staff || req.imp) return res.status(403).json({ message: 'Only the dealer can edit the profile.' });

        const body = req.body || {};
        const name = String(body.name || '').trim().slice(0, 100);
        const businessName = cleanBiz(body.businessName);
        const email = String(body.email || '').trim().toLowerCase().slice(0, 150);
        const phone = String(body.phone || '').replace(/\D/g, '').slice(0, 20);
        const whatsapp = cleanWhatsapp(body.whatsapp);
        const address = String(body.address || '').trim().slice(0, 300);

        if (!name || !phone || !email || !address) {
          return res.status(400).json({ message: 'Name, email, phone and address are required!' });
        }
        if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
          return res.status(400).json({ message: 'A valid email is required!' });
        }

        const existing = await clientCollection.findOne(
          { _id: { $ne: req.client._id }, $or: [{ phone }, { email }, ...(whatsapp ? [{ whatsapp }] : [])] },
          CI
        );
        if (existing) {
          const field = existing.phone === phone ? 'phone' : existing.email === email ? 'email' : 'whatsapp';
          return res.status(400).json({ message: `This ${field} is already used by another account!` });
        }

        if (email !== String(req.client.email || '').toLowerCase()) {
          const key = String(req.client._id);
          const fail = changePassFails.get(key);
          if (fail && fail.lockUntil && Date.now() < fail.lockUntil) {
            return res.status(429).json({ message: 'Too many attempts. Try again later.' });
          }

          const currentPassword = typeof body.currentPassword === 'string' ? body.currentPassword : '';
          let ok = false;
          if (currentPassword && currentPassword.length <= 128) {
            if (req.client.passwordHash) ok = await verifyPasswordHash(currentPassword, req.client.passwordHash);
            else if (typeof req.client.password === 'string') ok = safeEqual(currentPassword, req.client.password);
          }
          if (!ok) {
            const cur = fail || { count: 0, lockUntil: 0 };
            cur.count += 1;
            if (cur.count >= 5) {
              cur.lockUntil = Date.now() + 15 * 60 * 1000;
              cur.count = 0;
            }
            changePassFails.set(key, cur);
            return res.status(400).json({ message: 'Current password is incorrect!' });
          }
          changePassFails.delete(key);

          if (req.client.dbName) {
            const staffDup = await client.db(req.client.dbName).collection('user').findOne({ email }, CI);
            if (staffDup) return res.status(400).json({ message: 'This email is already used by one of your users!' });
          }
        }

        const profile = { name, businessName, email, phone, whatsapp, address };
        await clientCollection.updateOne({ _id: req.client._id }, { $set: profile });
        res.send({ success: true, profile });
      } catch (error) {
        console.error('Update profile error:', error);
        res.status(500).json({ message: 'Failed to update profile' });
      }
    });

    // dealer nijer logo change
    app.post('/client/change-logo', mkLimiter(15 * 60 * 1000, 30, 'Too many attempts. Try again later.'), verifyClientToken, async (req, res) => {
      try {
        if (req.staff || req.imp) return res.status(403).json({ message: 'Only the dealer can change the logo.' });
        const logo = cleanLogo(req.body?.logo);
        if (logo === undefined || logo === null) return res.status(400).json({ message: 'Logo is invalid or too large!' });
        await clientCollection.updateOne({ _id: req.client._id }, { $set: { logo } });
        res.send({ success: true });
      } catch (error) {
        res.status(500).json({ message: 'Failed to update logo' });
      }
    });

    // client nijer logout
    app.post('/client/logout', verifyClientToken, async (req, res) => {
      if (req.imp) return res.send({ success: true });
      const lo = new Date();
      const who = req.staff || req.client;
      logLogin(req.client.dbName, req, { userType: req.staff ? 'staff' : 'dealer', userKey: req.staff ? String(req.staff._id) : 'dealer', userId: String(who._id), name: who.name, email: who.email, event: 'logout', reason: 'self' });
      if (req.staff) await client.db(req.client.dbName).collection('user').updateOne({ _id: req.staff._id }, { $set: { lastLogoutAt: lo, lastLogoutReason: 'self' } });
      else await clientCollection.updateOne({ _id: req.client._id }, { $set: { lastLogoutAt: lo, lastLogoutReason: 'self' } });
      if (req.staff) {
        const remS = removeSess(req.staff, jwt.decode((req.headers.authorization || '').split(' ')[1])?.sid);
        await client.db(req.client.dbName).collection('user').updateOne({ _id: req.staff._id }, remS.length ? { $set: { sessions: remS, sessionId: remS[remS.length - 1].sid } } : { $unset: { sessions: '', sessionId: '' } });
        return res.send({ success: true });
      }
      const remD = removeSess(req.client, jwt.decode((req.headers.authorization || '').split(' ')[1])?.sid);
      await clientCollection.updateOne({ _id: req.client._id }, remD.length ? { $set: { sessions: remD, sessionId: remD[remD.length - 1].sid } } : { $set: { login: 'no' }, $unset: { sessions: '', sessionId: '' } });
      res.send({ success: true });
    });

    // ===== dealer এর staff login (একই /client/login endpoint থেকে ডাকা হয়) =====
    const staffLogin = async (req, res, { email, password, slug, key, fail }) => {
      const invalid = () => res.status(400).json({ message: 'Invalid email or password!' });
      const tenant = slug ? await clientCollection.findOne({ slug }) : null;
      res.on('finish', () => {
        if (tenant && (res.statusCode === 400 || res.statusCode === 403)) {
          logLogin(tenant.dbName, req, { userType: staff ? 'staff' : 'unknown', userKey: staff ? String(staff._id) : 'unknown', userId: staff ? String(staff._id) : null, name: staff?.name || '', email, event: 'failed', reason: res.statusCode === 403 ? 'inactive' : 'wrong_password' });
        }
      });
      let staff = null;
      if (tenant && tenant.dbName) {
        staff = await client.db(tenant.dbName).collection('user').findOne({ email }, CI);
      }

      let ok = false;
      if (staff && staff.passwordHash) {
        ok = await verifyPasswordHash(password, staff.passwordHash);
      } else {
        await verifyPasswordHash(password, await dummyHashPromise); // timing same রাখার জন্য
      }

      if (!ok) {
        const cur = fail || { count: 0, lockUntil: 0 };
        cur.count += 1;
        if (cur.count >= CLIENT_MAX_FAILS) {
          cur.lockUntil = Date.now() + CLIENT_LOCK_TIME;
          cur.count = 0;
        }
        clientLoginFails.set(key, cur);
        return invalid();
      }
      clientLoginFails.delete(key);

      if (tenant.isActive !== true) return res.status(403).json({ message: 'Your company account is inactive!' });
      if (staff.isActive !== true) return res.status(403).json({ message: 'Your account is inactive! Contact your dealer.' });
      if (getSess(staff).length >= MAX_STAFF_DEVICES) logLogin(tenant.dbName, req, { userType: 'staff', userKey: String(staff._id), userId: String(staff._id), name: staff.name, email: staff.email, event: 'logout', reason: 'new_login' });
      logLogin(tenant.dbName, req, { userType: 'staff', userKey: String(staff._id), userId: String(staff._id), name: staff.name, email: staff.email, event: 'login' });

      const sid = crypto.randomUUID();
      await client.db(tenant.dbName).collection('user').updateOne(
        { _id: staff._id },
        { $set: { sessionId: sid, sessions: addSess(staff, sid, req, MAX_STAFF_DEVICES), lastLoginAt: new Date(), lastActiveAt: new Date(), sessionStartedAt: new Date() }, $inc: { loginCount: 1 } }
      );
      const token = jwt.sign(
        { clientId: String(tenant._id), staffId: String(staff._id), email: staff.email, sid, kind: 'staff' },
        process.env.CLIENT_ACCESS_TOKEN_SECRET,
        { expiresIn: '12h', algorithm: 'HS256' }
      );
      res.send({
        success: true,
        token,
        client: {
          _id: staff._id,
          name: staff.name,
          email: staff.email,
          phone: staff.phone || '',
          address: staff.address || '',
          role: staff.role,
          isActive: true,
          isStaff: true,
          permissions: staff.permissions || {},
        },
      });
    };

    app.post('/client/login', async (req, res) => {
      try {
        const email = String(req.body?.email || '').trim().toLowerCase();
        const password = String(req.body?.password || '');
        const invalid = () => res.status(400).json({ message: 'Invalid email or password!' });

        if (!email || email.length > 150 || !password || password.length > 128) return invalid();

        const key = `${getIp(req)}|${email}`;
        const fail = clientLoginFails.get(key);
        if (fail && fail.lockUntil && Date.now() < fail.lockUntil) {
          return res.status(429).json({ message: 'Too many attempts. Try again later.' });
        }

        const reqSlugEarly = String(req.body?.slug || '').trim().toLowerCase();
        const client = await clientCollection.findOne({ email }, CI);
        if (client && client.slug === reqSlugEarly) {
          res.on('finish', () => {
            if (res.statusCode === 400 || res.statusCode === 403) {
              logLogin(client.dbName, req, { userType: 'dealer', userKey: 'dealer', userId: String(client._id), name: client.name, email, event: 'failed', reason: res.statusCode === 403 ? 'inactive' : 'wrong_password' });
            }
          });
        }

        // dealer না হলে (বা অন্য subdomain এর হলে) এই company এর staff হিসেবে চেষ্টা
        if (!client || client.slug !== reqSlugEarly) {
          return staffLogin(req, res, { email, password, slug: reqSlugEarly, key, fail });
        }

        let ok = false;
        if (client) {
          if (client.passwordHash) {
            ok = await verifyPasswordHash(password, client.passwordHash);
          } else if (typeof client.password === 'string') {
            // purano plain password: match korle sathe sathe hash e upgrade
            ok = safeEqual(password, client.password);
            if (ok) {
              await clientCollection.updateOne(
                { _id: client._id },
                { $set: { passwordHash: await hashPassword(password) }, $unset: { password: '' } }
              );
            }
          }
        } else {
          await verifyPasswordHash(password, await dummyHashPromise); // timing same rakhar jonno
        }

        if (!ok) {
          const cur = fail || { count: 0, lockUntil: 0 };
          cur.count += 1;
          if (cur.count >= CLIENT_MAX_FAILS) {
            cur.lockUntil = Date.now() + CLIENT_LOCK_TIME;
            cur.count = 0;
          }
          clientLoginFails.set(key, cur);
          return invalid();
        }

        clientLoginFails.delete(key);

        if (!client.slug || !client.dbName) {
          return res.status(403).json({ message: 'This account has no subdomain yet. Contact admin.' });
        }
        const reqSlug = String(req.body?.slug || '').trim().toLowerCase();
        if (client.slug !== reqSlug) return invalid();

        if (client.isActive !== true) {
          return res.status(403).json({ message: 'Your account is inactive!' });
        }

        const sid = crypto.randomUUID();
        await clientCollection.updateOne(
          { _id: client._id },
          { $set: { login: 'yes', sessionId: sid, sessions: addSess(client, sid, req), lastLoginAt: new Date(), lastActiveAt: new Date(), sessionStartedAt: new Date() }, $inc: { loginCount: 1 } }
        );

        if (getSess(client).length >= MAX_DEVICES) logLogin(client.dbName, req, { userType: 'dealer', userKey: 'dealer', userId: String(client._id), name: client.name, email: client.email, event: 'logout', reason: 'new_login' });
        logLogin(client.dbName, req, { userType: 'dealer', userKey: 'dealer', userId: String(client._id), name: client.name, email: client.email, event: 'login' });
        const tokenPayload = { clientId: String(client._id), email: client.email, sid };
        const token = jwt.sign(
          tokenPayload,
          process.env.CLIENT_ACCESS_TOKEN_SECRET,
          { expiresIn: '12h', algorithm: 'HS256' }
        );

        // ৫. সফলভাবে রেসপন্স পাঠানো
        res.send({
          success: true,
          token,
          client: {
            _id: client._id,
            name: client.name,
            email: client.email,
            phone: client.phone,
            address: client.address,
            isActive: client.isActive
          }
        });

      } catch (error) {
        console.error('Login error:', error);
        res.status(500).json({ message: 'Internal server error' });
      }
    });



    // ===== Support messages (control database এ save হয়) =====
    const supportCollection = controlDb.collection('support');
    // ৩০ দিনের পুরোনো support message database থেকে নিজে নিজে delete হবে
    supportCollection.createIndex({ createdAt: 1 }, { expireAfterSeconds: 30 * 24 * 3600 }).catch(() => { });

    // client / staff: support message পাঠানো
    app.post('/support', mkLimiter(15 * 60 * 1000, 10, 'Too many messages. Try again later.'), verifyClientToken, async (req, res) => {
      if (req.staff && !((req.staff.permissions || {}).support || []).includes('post')) {
        return res.status(403).send({ message: 'You do not have permission for this action' });
      }
      if (req.imp) return res.status(403).send({ message: 'forbidden access' });
      const b = req.body || {};
      const str = (v, max) => (typeof v === 'string' ? v.trim().slice(0, max) : '');
      const message = str(b.message, 1000);
      if (!message) return res.status(400).send({ message: 'Please write your message!' });
      const attachments = [];
      if (Array.isArray(b.attachments)) {
        for (const a of b.attachments.slice(0, 3)) {
          const data = typeof a?.data === 'string' ? a.data : '';
          if (!/^data:[\w.+\-\/]+;base64,/.test(data) || data.length > 1500000) {
            return res.status(400).send({ message: 'Invalid attachment!' });
          }
          attachments.push({
            name: str(a.name, 120) || 'file',
            type: str(a.type, 100) || 'application/octet-stream',
            size: Math.round(data.length * 0.75),
            data,
          });
        }
      }
      const who = req.staff || req.client;
      const result = await supportCollection.insertOne({
        clientId: String(req.client._id),
        dealerName: req.client.name || '',
        status: 'Request',
        name: str(b.name, 100) || who.name || '',
        role: req.staff ? req.staff.role || 'Staff' : 'Super Admin',
        phone: str(b.phone, 20) || who.phone || '',
        email: str(b.email, 150) || who.email || '',
        message,
        attachments,
        createdAt: new Date(),
      });
      sendAdminPush({ title: 'নতুন support message 💬', body: `${req.client.name || ''}: ${message.slice(0, 100)}`, url: ADMIN_MSG_URL });
      res.send({ success: true, insertedId: result.insertedId });
    });

    // client / staff: নিজের last 30 দিনের support history
    app.get('/support/my', verifyClientToken, async (req, res) => {
      if (req.staff && !((req.staff.permissions || {}).support || []).includes('get')) {
        return res.status(403).send({ message: 'You do not have permission for this action' });
      }
      const since = new Date(Date.now() - 30 * 24 * 60 * 60 * 1000);
      const q = { clientId: String(req.client._id), createdAt: { $gte: since } };
      if (req.staff) q.email = req.staff.email;
      const result = await supportCollection
        .find(q, { projection: { name: 1, role: 1, phone: 1, email: 1, message: 1, status: 1, createdAt: 1, 'attachments.name': 1, 'attachments.type': 1, 'attachments.size': 1, 'reply.message': 1, 'reply.repliedAt': 1, 'reply.editedAt': 1, 'reply.attachments.name': 1, 'reply.attachments.type': 1, 'reply.attachments.size': 1 } })
        .sort({ createdAt: -1 })
        .toArray();
      res.send(result);
    });

    // admin: সব support message
    app.get('/support', verifyToken, verifyAdmin, async (req, res) => {
      const result = await supportCollection.find({}, { projection: { 'attachments.data': 0, 'reply.attachments.data': 0 } }).sort({ createdAt: -1 }).toArray();
      res.send(result);
    });

    // client / staff: নিজের message এর একটা attachment (data সহ)
    app.get('/support/my/:id/attachment/:idx', verifyClientToken, async (req, res) => {
      if (req.staff && !((req.staff.permissions || {}).support || []).includes('get')) {
        return res.status(403).send({ message: 'You do not have permission for this action' });
      }
      if (!ObjectId.isValid(req.params.id)) return res.status(404).send({ message: 'Message not found' });
      const q = { _id: new ObjectId(req.params.id), clientId: String(req.client._id) };
      if (req.staff) q.email = req.staff.email;
      const doc = await supportCollection.findOne(q, { projection: { attachments: 1 } });
      const a = doc?.attachments?.[Number(req.params.idx)];
      if (!a) return res.status(404).send({ message: 'File not found' });
      res.send(a);
    });

    // client / staff: নিজের message এর reply এর একটা attachment (data সহ)
    app.get('/support/my/:id/reply-attachment/:idx', verifyClientToken, async (req, res) => {
      if (req.staff && !((req.staff.permissions || {}).support || []).includes('get')) {
        return res.status(403).send({ message: 'You do not have permission for this action' });
      }
      if (!ObjectId.isValid(req.params.id)) return res.status(404).send({ message: 'Message not found' });
      const q = { _id: new ObjectId(req.params.id), clientId: String(req.client._id) };
      if (req.staff) q.email = req.staff.email;
      const doc = await supportCollection.findOne(q, { projection: { 'reply.attachments': 1 } });
      const a = doc?.reply?.attachments?.[Number(req.params.idx)];
      if (!a) return res.status(404).send({ message: 'File not found' });
      res.send(a);
    });

    // admin: একটা support message এর একটা attachment (data সহ)
    app.get('/support/:id/attachment/:idx', verifyToken, verifyAdmin, async (req, res) => {
      if (!ObjectId.isValid(req.params.id)) return res.status(404).send({ message: 'Message not found' });
      const doc = await supportCollection.findOne({ _id: new ObjectId(req.params.id) }, { projection: { attachments: 1 } });
      const a = doc?.attachments?.[Number(req.params.idx)];
      if (!a) return res.status(404).send({ message: 'File not found' });
      res.send(a);
    });

    // admin: support request solved করা
    app.patch('/support/:id/solve', verifyToken, verifyAdmin, async (req, res) => {
      if (!ObjectId.isValid(req.params.id)) return res.status(404).send({ message: 'Message not found' });
      const admin = await usersCollection.findOne({ email: req.decoded.email }, CI_OPT);
      const item = {
        status: 'Solved',
        solvedAt: new Date(),
        solvedBy: { name: admin?.name || '', email: req.decoded.email },
      };
      const result = await supportCollection.updateOne({ _id: new ObjectId(req.params.id) }, { $set: item });
      if (!result.matchedCount) return res.status(404).send({ message: 'Message not found' });
      res.send({ success: true, item });
    });

    // ===== admin: support reply (একবার reply, তারপর যতবার খুশি edit) =====
    const cleanReplyFiles = (arr) => {
      const out = [];
      if (!Array.isArray(arr)) return out;
      for (const a of arr.slice(0, 3)) {
        const data = typeof a?.data === 'string' ? a.data : '';
        if (!/^data:[\w.+\-\/]+;base64,/.test(data) || data.length > 1500000) return null;
        out.push({
          name: (typeof a.name === 'string' ? a.name.trim().slice(0, 120) : '') || 'file',
          type: (typeof a.type === 'string' ? a.type.trim().slice(0, 100) : '') || 'application/octet-stream',
          size: Math.round(data.length * 0.75),
          data,
        });
      }
      return out;
    };
    const publicReply = (r) => (r ? { ...r, attachments: (r.attachments || []).map(({ data, ...x }) => x) } : null);

    // admin: reply এর একটা attachment (data সহ)
    app.get('/support/:id/reply-attachment/:idx', verifyToken, verifyAdmin, async (req, res) => {
      if (!ObjectId.isValid(req.params.id)) return res.status(404).send({ message: 'Message not found' });
      const doc = await supportCollection.findOne({ _id: new ObjectId(req.params.id) }, { projection: { reply: 1 } });
      const a = doc?.reply?.attachments?.[Number(req.params.idx)];
      if (!a) return res.status(404).send({ message: 'File not found' });
      res.send(a);
    });

    // admin: প্রথমবার reply
    app.post('/support/:id/reply', verifyToken, verifyAdmin, async (req, res) => {
      if (!ObjectId.isValid(req.params.id)) return res.status(404).send({ message: 'Message not found' });
      const b = req.body || {};
      const message = typeof b.message === 'string' ? b.message.trim().slice(0, 1000) : '';
      if (!message) return res.status(400).send({ message: 'Please write your reply!' });
      const attachments = cleanReplyFiles(b.attachments);
      if (!attachments) return res.status(400).send({ message: 'Invalid attachment!' });
      const admin = await usersCollection.findOne({ email: req.decoded.email }, CI_OPT);
      const reply = {
        message,
        attachments,
        repliedAt: new Date(),
        repliedBy: { name: admin?.name || '', email: req.decoded.email },
      };
      const result = await supportCollection.updateOne(
        { _id: new ObjectId(req.params.id), reply: { $exists: false } },
        { $set: { reply } }
      );
      if (!result.matchedCount) {
        const ex = await supportCollection.findOne({ _id: new ObjectId(req.params.id) }, { projection: { _id: 1 } });
        return res.status(ex ? 409 : 404).send({ message: ex ? 'Already replied!' : 'Message not found' });
      }
      const msgDoc = await supportCollection.findOne({ _id: new ObjectId(req.params.id) }, { projection: { clientId: 1, email: 1 } });
      sendPush(msgDoc.clientId, { title: 'Support থেকে reply এসেছে', body: message.slice(0, 120), url: '/support' }, { module: 'support', email: msgDoc.email });
      res.send({ success: true, reply: publicReply(reply) });
    });

    // admin: reply edit
    app.put('/support/:id/reply', verifyToken, verifyAdmin, async (req, res) => {
      if (!ObjectId.isValid(req.params.id)) return res.status(404).send({ message: 'Message not found' });
      const b = req.body || {};
      const message = typeof b.message === 'string' ? b.message.trim().slice(0, 1000) : '';
      if (!message) return res.status(400).send({ message: 'Please write your reply!' });
      const attachments = cleanReplyFiles(b.attachments);
      if (!attachments) return res.status(400).send({ message: 'Invalid attachment!' });
      const admin = await usersCollection.findOne({ email: req.decoded.email }, CI_OPT);
      const result = await supportCollection.updateOne(
        { _id: new ObjectId(req.params.id), reply: { $exists: true } },
        {
          $set: {
            'reply.message': message,
            'reply.attachments': attachments,
            'reply.editedAt': new Date(),
            'reply.editedBy': { name: admin?.name || '', email: req.decoded.email },
          },
        }
      );
      if (!result.matchedCount) return res.status(404).send({ message: 'Reply not found' });
      const doc = await supportCollection.findOne({ _id: new ObjectId(req.params.id) }, { projection: { reply: 1 } });
      res.send({ success: true, reply: publicReply(doc.reply) });
    });

    // admin: support message delete
    app.delete('/support/:id', verifyToken, verifyAdmin, async (req, res) => {
      if (!ObjectId.isValid(req.params.id)) return res.status(404).send({ message: 'Message not found' });
      const result = await supportCollection.deleteOne({ _id: new ObjectId(req.params.id) });
      res.send(result);
    });

    // ===== Client Meet (control database এ save হয়) =====
    const meetCollection = controlDb.collection('clientMeet');
    const MEET_LINK_RULE = /^https?:\/\/\S+$/i;

    const getMeetAdmin = async (req) => {
      const a = await usersCollection.findOne({ email: req.decoded.email }, CI_OPT);
      return { name: a?.name || '', email: req.decoded.email };
    };

    // client id + staff id থেকে নাম/ফোন/ইমেইল সহ snapshot বানানো
    const buildMeetClients = async (items) => {
      if (!Array.isArray(items)) return [];
      const picked = items.slice(0, 2000).filter((i) => i && ObjectId.isValid(String(i.clientId)));
      const ids = [...new Set(picked.map((i) => String(i.clientId)))].map((i) => new ObjectId(i));
      const dbClients = await clientCollection.find({ _id: { $in: ids } }).toArray();
      const byId = new Map(dbClients.map((c) => [String(c._id), c]));
      const seen = new Set();
      const out = [];
      for (const it of picked) {
        const cid = String(it.clientId);
        if (seen.has(cid)) continue;
        seen.add(cid);
        const c = byId.get(cid);
        if (!c) continue;
        const want = (Array.isArray(it.staffIds) ? it.staffIds : [])
          .map(String)
          .filter((x) => ObjectId.isValid(x))
          .map((x) => new ObjectId(x));
        let staffs = [];
        if (c.dbName && want.length) {
          staffs = await client.db(c.dbName).collection('user')
            .find({ _id: { $in: want } }, { projection: { name: 1, email: 1, phone: 1, role: 1 } })
            .toArray();
        }
        out.push({
          clientId: cid,
          name: c.name || '',
          email: c.email || '',
          phone: c.phone || '',
          staffs: staffs.map((s) => ({
            staffId: String(s._id),
            name: s.name || '',
            email: s.email || '',
            phone: s.phone || '',
            role: s.role || '',
          })),
        });
      }
      return out;
    };

    // যারা এখন Continue meet এ আছে, তাদের আবার meet দেওয়া যাবে না
    const meetConflict = async (clients, exceptId) => {
      const q = { status: 'Continue' };
      if (exceptId) q._id = { $ne: new ObjectId(exceptId) };
      const active = await meetCollection.find(q, { projection: { clients: 1 } }).toArray();
      const bc = new Set();
      const bs = new Set();
      active.forEach((m) =>
        (m.clients || []).forEach((c) => {
          bc.add(String(c.clientId));
          (c.staffs || []).forEach((s) => bs.add(String(s.staffId)));
        })
      );
      for (const c of clients) {
        if (bc.has(String(c.clientId))) return `${c.name} এখন আরেকটা meet এ আছে!`;
        for (const s of c.staffs || []) {
          if (bs.has(String(s.staffId))) return `${s.name} এখন আরেকটা meet এ আছে!`;
        }
      }
      return '';
    };

    // client / staff: নিজের জন্য চালু (Continue) meet আছে কিনা
    app.get('/meet/my', verifyClientToken, async (req, res) => {
      if (req.staff && !((req.staff.permissions || {}).support || []).includes('get')) {
        return res.send({ active: false, history: [] });
      }
      const clientId = String(req.client._id);
      const base = req.staff
        ? { clients: { $elemMatch: { clientId, 'staffs.staffId': String(req.staff._id) } } }
        : { 'clients.clientId': clientId };
      const since = new Date(Date.now() - 7 * 24 * 60 * 60 * 1000);
      const [m, history] = await Promise.all([
        meetCollection.findOne({ ...base, status: 'Continue' }, { sort: { createdAt: -1 }, projection: { link: 1, createdAt: 1 } }),
        // Close হলেও থাকবে, শুধু delete করলে চলে যাবে
        meetCollection.find({ ...base, createdAt: { $gte: since } }, { projection: { status: 1, createdAt: 1 } }).sort({ createdAt: -1 }).toArray(),
      ]);
      res.send({ active: !!m, link: m?.link || '', createdAt: m?.createdAt || null, history });
    });

    // admin: সব client + তাদের staff
    app.get('/meet/clients', verifyToken, verifyAdmin, async (req, res) => {
      const list = await clientCollection
        .find({}, { projection: { name: 1, email: 1, phone: 1, dbName: 1 } })
        .sort({ name: 1 })
        .toArray();
      const out = await Promise.all(
        list.map(async (c) => {
          let staffs = [];
          if (c.dbName) {
            staffs = await client.db(c.dbName).collection('user')
              .find({}, { projection: { name: 1, email: 1, phone: 1, role: 1 } })
              .sort({ name: 1 })
              .toArray();
          }
          return {
            _id: String(c._id),
            name: c.name || '',
            email: c.email || '',
            phone: c.phone || '',
            staffs: staffs.map((s) => ({
              _id: String(s._id),
              name: s.name || '',
              email: s.email || '',
              phone: s.phone || '',
              role: s.role || '',
            })),
          };
        })
      );
      res.send(out);
    });

    // admin: meet list
    app.get('/meet', verifyToken, verifyAdmin, async (req, res) => {
      const result = await meetCollection.find({}).sort({ createdAt: -1 }).toArray();
      res.send(result);
    });

    // admin: নতুন meet set করা
    app.post('/meet', verifyToken, verifyAdmin, async (req, res) => {
      const link = typeof req.body?.link === 'string' ? req.body.link.trim().slice(0, 500) : '';
      if (!MEET_LINK_RULE.test(link)) return res.status(400).send({ message: 'Invalid meet link!' });
      const clients = await buildMeetClients(req.body?.clients);
      if (!clients.length) return res.status(400).send({ message: 'Select at least one client!' });
      const conflictMsg = await meetConflict(clients, null);
      if (conflictMsg) return res.status(400).send({ message: conflictMsg });
      const doc = { link, clients, status: 'Continue', setBy: await getMeetAdmin(req), createdAt: new Date() };
      const r = await meetCollection.insertOne(doc);
      clients.forEach((c) => sendPush(c.clientId, { title: 'Online Meeting সেট করা হয়েছে', body: 'যোগ দিতে open করুন।', url: '/support' }, { module: 'support', staffIds: c.staffs.map((s) => s.staffId) }));
      res.send({ success: true, item: { ...doc, _id: r.insertedId } });
    });

    // admin: meet edit (link + client/staff)
    app.put('/meet/:id', verifyToken, verifyAdmin, async (req, res) => {
      if (!ObjectId.isValid(req.params.id)) return res.status(404).send({ message: 'Meet not found' });
      const link = typeof req.body?.link === 'string' ? req.body.link.trim().slice(0, 500) : '';
      if (!MEET_LINK_RULE.test(link)) return res.status(400).send({ message: 'Invalid meet link!' });
      const clients = await buildMeetClients(req.body?.clients);
      if (!clients.length) return res.status(400).send({ message: 'Select at least one client!' });
      const curMeet = await meetCollection.findOne({ _id: new ObjectId(req.params.id) }, { projection: { status: 1 } });
      if (!curMeet) return res.status(404).send({ message: 'Meet not found' });
      if (curMeet.status === 'Close') return res.status(400).send({ message: 'Close করা meet edit করা যাবে না!' });
      if (curMeet && curMeet.status !== 'Close') {
        const conflictMsg = await meetConflict(clients, req.params.id);
        if (conflictMsg) return res.status(400).send({ message: conflictMsg });
      }
      const r = await meetCollection.updateOne(
        { _id: new ObjectId(req.params.id) },
        { $set: { link, clients, editedBy: await getMeetAdmin(req), editedAt: new Date() } }
      );
      if (!r.matchedCount) return res.status(404).send({ message: 'Meet not found' });
      const item = await meetCollection.findOne({ _id: new ObjectId(req.params.id) });
      res.send({ success: true, item });
    });

    // admin: meet close
    app.patch('/meet/:id/close', verifyToken, verifyAdmin, async (req, res) => {
      if (!ObjectId.isValid(req.params.id)) return res.status(404).send({ message: 'Meet not found' });
      const cur = await meetCollection.findOne({ _id: new ObjectId(req.params.id) });
      if (!cur) return res.status(404).send({ message: 'Meet not found' });
      if (cur.status === 'Close') return res.send({ success: true, item: cur });
      const closedAt = new Date();
      const durationMs = Math.max(closedAt.getTime() - new Date(cur.createdAt).getTime(), 0);
      const r = await meetCollection.updateOne(
        { _id: new ObjectId(req.params.id) },
        { $set: { status: 'Close', closedBy: await getMeetAdmin(req), closedAt, durationMs } }
      );
      if (!r.matchedCount) return res.status(404).send({ message: 'Meet not found' });
      const item = await meetCollection.findOne({ _id: new ObjectId(req.params.id) });
      res.send({ success: true, item });
    });

    // admin: meet delete
    app.delete('/meet/:id', verifyToken, verifyAdmin, async (req, res) => {
      if (!ObjectId.isValid(req.params.id)) return res.status(404).send({ message: 'Meet not found' });
      const r = await meetCollection.deleteOne({ _id: new ObjectId(req.params.id) });
      res.send(r);
    });

    // server সময় (সব device এ একই timer দেখানোর জন্য)
    app.get('/server-time', (req, res) => {
      res.set('Cache-Control', 'no-store');
      res.send({ now: Date.now() });
    });

    // ===== Client Offer (control database এ save হয়) =====
    const offerCollection = controlDb.collection('clientOffer');
    offerCollection.createIndex({ createdAt: -1 }).catch(() => { });
    // End date পার হয়ে গেলে offer নিজে নিজে inactive হবে (Dhaka date)
    const offerToday = () => new Date(Date.now() + 6 * 3600 * 1000).toISOString().slice(0, 10);
    const expireOffers = async () => {
      try {
        await offerCollection.updateMany(
          { isActive: true, endDate: { $lt: offerToday() } },
          { $set: { isActive: false, statusChangedAt: new Date(), statusChangedBy: 'system:expired' } }
        );
      } catch (e) {
        console.error('expireOffers failed:', e.message);
      }
    };
    expireOffers();
    setInterval(expireOffers, 60 * 1000).unref();
    offerCollection.createIndex({ coupon: 1 }, { unique: true, partialFilterExpression: { coupon: { $type: 'string' } } }).catch(() => { });
    const OFFER_PLAN_IDS = ['smart', 'growth', 'visionary'];
    const OFFER_DATE_RULE = /^\d{4}-\d{2}-\d{2}$/;

    const buildOffer = async (b, excludeId = null) => {
      const name = typeof b?.name === 'string' ? b.name.trim().slice(0, 100) : '';
      if (!name) return { error: 'Offer name is required!' };

      const coupon = String(b?.coupon || '').toUpperCase().replace(/[^A-Z0-9]/g, '').slice(0, 20);
      if (coupon.length < 3) return { error: 'Coupon name is required (minimum 3 letters or numbers)!' };
      const dup = await offerCollection.findOne(
        { coupon, ...(excludeId && ObjectId.isValid(excludeId) ? { _id: { $ne: new ObjectId(excludeId) } } : {}) },
        { projection: { _id: 1 } }
      );
      if (dup) return { error: 'This coupon name already exists!' };

      const startDate = String(b?.startDate || '').trim();
      const endDate = String(b?.endDate || '').trim();
      if (!OFFER_DATE_RULE.test(startDate) || !OFFER_DATE_RULE.test(endDate)) return { error: 'Start date and end date are required!' };
      if (endDate < startDate) return { error: 'End date must be after start date!' };

      const ids = [...new Set((Array.isArray(b?.clientIds) ? b.clientIds : []).map(String).filter((id) => ObjectId.isValid(id)))].slice(0, 5000);
      if (!ids.length) return { error: 'Select at least one client!' };
      const found = await clientCollection
        .find({ _id: { $in: ids.map((id) => new ObjectId(id)) } }, { projection: { name: 1, email: 1, phone: 1 } })
        .toArray();
      if (!found.length) return { error: 'Select at least one valid client!' };
      const clients = found.map((c) => ({ clientId: String(c._id), name: c.name || '', email: c.email || '', phone: c.phone || '' }));

      const discountType = b?.discountType === 'percent' ? 'percent' : 'amount';
      const discountValue = Number(b?.discountValue);
      if (!Number.isFinite(discountValue) || discountValue <= 0) return { error: 'Enter a valid discount!' };
      if (discountType === 'percent' && discountValue > 100) return { error: 'Percent cannot be more than 100!' };
      if (discountValue > 10000000) return { error: 'Discount is too large!' };

      const plans = OFFER_PLAN_IDS.filter((p) => Array.isArray(b?.plans) && b.plans.includes(p));
      if (!plans.length) return { error: 'Select at least one package!' };

      const months = [...new Set((Array.isArray(b?.months) ? b.months : []).map(Number).filter((n) => Number.isInteger(n) && n >= 1 && n <= 12))].sort((a, c) => a - c);
      if (!months.length) return { error: 'Select at least one month!' };

      let limit = null;
      if (b?.limitType === 'limited') {
        const n = Number(b?.limit);
        if (!Number.isInteger(n) || n < 1 || n > 1000000) return { error: 'Enter a valid limit!' };
        limit = n;
      }

      const wantActive = b?.isActive !== false;
      if (wantActive && endDate < offerToday()) {
        return { error: 'Offer ended! Extend the end date first to activate.' };
      }
      if (wantActive && limit && excludeId && ObjectId.isValid(excludeId)) {
        const cur = await offerCollection.findOne({ _id: new ObjectId(excludeId) }, { projection: { used: 1 } });
        if ((cur?.used || 0) >= limit) {
          return { error: 'Limit already reached! Increase the limit to activate.' };
        }
      }

      return { data: { name, coupon, startDate, endDate, clients, discountType, discountValue, plans, months, limit, isActive: wantActive } };
    };

    // client: নিজের জন্য চালু offer (active + তারিখের মধ্যে + limit শেষ হয়নি)
    app.get('/offer/my', verifyClientToken, async (req, res) => {
      if (req.staff) return res.send([]);
      const clientId = String(req.client._id);
      const today = new Date(Date.now() + 6 * 3600 * 1000).toISOString().slice(0, 10); // Dhaka date
      const list = await offerCollection
        .find(
          { isActive: true, 'clients.clientId': clientId, 'takenBy.clientId': { $ne: clientId }, startDate: { $lte: today }, endDate: { $gte: today } },
          { projection: { name: 1, coupon: 1, months: 1, discountType: 1, discountValue: 1, plans: 1, limit: 1, used: 1, startDate: 1, endDate: 1, createdAt: 1 } }
        )
        .sort({ createdAt: -1 })
        .toArray();

      // client এর বর্তমান package (startDate → endDate) যে মাসগুলো কভার করে
      const covered = new Set();
      const cs = String(req.client.startDate || '');
      const ce = String(req.client.endDate || '');
      if (OFFER_DATE_RULE.test(cs) && OFFER_DATE_RULE.test(ce) && ce >= cs) {
        let y = Number(cs.slice(0, 4));
        let m = Number(cs.slice(5, 7));
        const ey = Number(ce.slice(0, 4));
        const em = Number(ce.slice(5, 7));
        let guard = 0;
        while ((y < ey || (y === ey && m <= em)) && guard++ < 24) {
          covered.add(m);
          m += 1;
          if (m > 12) { m = 1; y += 1; }
        }
      }

      res.send(
        list.filter((o) => {
          if (o.limit && (o.used || 0) >= o.limit) return false;
          // offer এর সব month আগে থেকেই client এর package এ থাকলে offer দেখাবে না
          const ms = Array.isArray(o.months) ? o.months : [];
          if (ms.length && ms.every((x) => covered.has(x))) return false;
          return true;
        })
      );
    });

    // admin: offer list
    app.get('/offer', verifyToken, verifyAdmin, async (req, res) => {
      await expireOffers();
      const result = await offerCollection.find({}).sort({ createdAt: -1 }).toArray();
      res.send(result);
    });

    // admin: নতুন offer তৈরি
    app.post('/offer', verifyToken, verifyAdmin, async (req, res) => {
      const built = await buildOffer(req.body);
      if (built.error) return res.status(400).send({ message: built.error });
      const doc = { ...built.data, used: 0, createdBy: await getMeetAdmin(req), createdAt: new Date() };
      const r = await offerCollection.insertOne(doc);
      if (doc.isActive && doc.startDate <= offerToday()) {
        doc.clients.forEach((c) => sendPush(c.clientId, { title: 'নতুন অফার এসেছে 🎁', body: doc.name, url: '/subscription' }));
      }
      res.send({ success: true, item: { ...doc, _id: r.insertedId } });
    });

    // admin: offer edit
    app.put('/offer/:id', verifyToken, verifyAdmin, async (req, res) => {
      if (!ObjectId.isValid(req.params.id)) return res.status(404).send({ message: 'Offer not found' });
      const built = await buildOffer(req.body, req.params.id);
      if (built.error) return res.status(400).send({ message: built.error });
      const r = await offerCollection.updateOne(
        { _id: new ObjectId(req.params.id) },
        { $set: { ...built.data, editedBy: await getMeetAdmin(req), editedAt: new Date() } }
      );
      if (!r.matchedCount) return res.status(404).send({ message: 'Offer not found' });
      const item = await offerCollection.findOne({ _id: new ObjectId(req.params.id) });
      res.send({ success: true, item });
    });

    // admin: offer delete
    app.delete('/offer/:id', verifyToken, verifyAdmin, async (req, res) => {
      if (!ObjectId.isValid(req.params.id)) return res.status(404).send({ message: 'Offer not found' });
      const r = await offerCollection.deleteOne({ _id: new ObjectId(req.params.id) });
      res.send(r);
    });

    // ===== Subscription requests (control database এ save হয়) =====
    const subCollection = controlDb.collection('subscription');
    subCollection.createIndex({ createdAt: -1 }).catch(() => { });
    subCollection.createIndex({ invoiceNo: 1 }, { unique: true, partialFilterExpression: { invoiceNo: { $type: 'string' } } }).catch(() => { });
    const makeSubInvoiceNo = async () => {
      for (let i = 0; i < 10; i++) {
        const no = `SUB-${Date.now().toString(36).toUpperCase()}-${crypto.randomBytes(3).toString('hex').toUpperCase()}`;
        if (!(await subCollection.findOne({ invoiceNo: no }, { projection: { _id: 1 } }))) return no;
      }
      throw new Error('Invoice generate failed');
    };
    const SUB_PLANS = {
      smart: { name: 'Smart Start', months: 1, price: 1000 },
      growth: { name: 'Growth Pro', months: 3, price: 2700 },
      visionary: { name: 'Visionary', months: 6, price: 5000 },
    };
    const SUB_METHODS = { bkash: 'bKash', nagad: 'Nagad', rocket: 'Rocket' };
    const hasOwn = (o, k) => Object.prototype.hasOwnProperty.call(o, k);

    // ===== coupon যাচাই (client, তারিখ, package, একবার ব্যবহার, limit) =====
    const checkCoupon = async (cl, couponRaw, planId) => {
      const coupon = String(couponRaw || '').toUpperCase().replace(/[^A-Z0-9]/g, '').slice(0, 20);
      if (coupon.length < 3) return { error: 'সঠিক কুপন দিন!' };
      if (!hasOwn(SUB_PLANS, planId)) return { error: 'Invalid package!' };
      const pl = SUB_PLANS[planId];
      const cid = String(cl._id);
      const o = await offerCollection.findOne({ coupon });
      if (!o || !(o.clients || []).some((c) => String(c.clientId) === cid)) return { error: 'এই কুপনটি আপনার জন্য প্রযোজ্য নয়!' };
      const today = offerToday();
      if (!o.isActive || o.startDate > today || o.endDate < today) return { error: 'এই কুপনের মেয়াদ নেই!' };
      if (!(o.plans || []).includes(planId)) return { error: 'এই প্যাকেজে কুপনটি প্রযোজ্য নয়!' };
      if ((o.takenBy || []).some((t) => String(t.clientId) === cid)) return { error: 'আপনি এই অফারটি আগেই নিয়েছেন!' };
      if (await subCollection.findOne({ clientId: cid, couponCode: coupon, status: 'Request' }, { projection: { _id: 1 } })) {
        return { error: 'এই কুপন দিয়ে আপনার একটি request আগে থেকেই আছে!' };
      }
      if (o.limit) {
        const pending = await subCollection.countDocuments({ couponCode: coupon, status: 'Request' });
        if ((o.used || 0) + pending >= o.limit) return { error: 'এই অফারের limit শেষ হয়ে গেছে!' };
      }
      const val = Number(o.discountValue) || 0;
      const raw = o.discountType === 'percent' ? Math.round((pl.price * val) / 100) : val;
      const discount = Math.min(Math.max(raw, 0), pl.price);
      return { offer: o, coupon, original: pl.price, discount, final: pl.price - discount };
    };

    app.post('/subscription/coupon', mkLimiter(15 * 60 * 1000, 60, 'Too many attempts. Try again later.'), verifyClientToken, async (req, res) => {
      if (req.staff || req.imp) return res.status(403).send({ message: 'forbidden access' });
      const r = await checkCoupon(req.client, req.body?.coupon, String(req.body?.planId || ''));
      if (r.error) return res.status(400).send({ message: r.error });
      res.send({ coupon: r.coupon, name: r.offer.name, original: r.original, discount: r.discount, final: r.final });
    });

    // package এর End Date এর পরের মাস থেকে, End Date না থাকলে চলতি মাস থেকে count টা মাস ("YYYY-MM")
    const subMonthList = (count, endDate) => {
      let y;
      let m; // 0 based month index
      if (DATE_RULE.test(String(endDate || ''))) {
        const [ey, em] = String(endDate).split('-').map(Number);
        y = ey;
        m = em; // em মানে End Date এর পরের মাস
      } else {
        const parts = new Intl.DateTimeFormat('en-GB', { timeZone: 'Asia/Dhaka', year: 'numeric', month: '2-digit' }).formatToParts(new Date());
        y = Number(parts.find((p) => p.type === 'year').value);
        m = Number(parts.find((p) => p.type === 'month').value) - 1;
      }
      return Array.from({ length: count }, (_, i) => {
        const d = new Date(Date.UTC(y, m + i, 1));
        return `${d.getUTCFullYear()}-${String(d.getUTCMonth() + 1).padStart(2, '0')}`;
      });
    };

    // dealer: payment process শেষ হলে request পাঠানো
    app.post('/subscription', mkLimiter(15 * 60 * 1000, 10, 'Too many requests. Try again later.'), verifyClientToken, async (req, res) => {
      if (req.staff || req.imp) return res.status(403).send({ message: 'forbidden access' });
      const b = req.body || {};
      const planId = String(b.planId || '');
      const methodId = String(b.method || '');
      if (!hasOwn(SUB_PLANS, planId)) return res.status(400).send({ message: 'Invalid package!' });
      if (!hasOwn(SUB_METHODS, methodId)) return res.status(400).send({ message: 'Invalid payment method!' });
      const senderNumber = String(b.senderNumber || '').replace(/\D/g, '');
      if (!/^01\d{9,10}$/.test(senderNumber)) return res.status(400).send({ message: 'Invalid sender number!' });
      const trxId = String(b.trxId || '').trim().toUpperCase();
      if (!/^[A-Z0-9]{6,20}$/.test(trxId)) return res.status(400).send({ message: 'Invalid transaction ID!' });
      if (await subCollection.findOne({ trxId }, { projection: { _id: 1 } })) {
        return res.status(400).send({ message: 'This transaction ID is already used!' });
      }

      const clientId = String(req.client._id);
      const dup = await subCollection.findOne({
        clientId, planId, senderNumber, status: 'Request',
        createdAt: { $gte: new Date(Date.now() - 10 * 60 * 1000) },
      }, { projection: { _id: 1 } });
      if (dup) return res.send({ success: true, duplicate: true });

      const plan = SUB_PLANS[planId];
      const couponRaw = String(b.coupon || '').trim();
      let couponRes = null;
      if (couponRaw) {
        couponRes = await checkCoupon(req.client, couponRaw, planId);
        if (couponRes.error) return res.status(400).send({ message: couponRes.error });
      }
      const invoiceNo = await makeSubInvoiceNo();
      const attemptId = String(b.attemptId || '');
      if (/^[A-Za-z0-9-]{8,60}$/.test(attemptId)) {
        await procCollection.updateOne(
          { clientId, 'attempts.attemptId': attemptId },
          { $set: { 'attempts.$.done': true, 'attempts.$.doneAt': new Date() } }
        ).catch(() => { });
      }
      const result = await subCollection.insertOne({
        invoiceNo,
        clientId,
        dealerName: req.client.name || '',
        status: 'Request',
        name: req.client.name || '',
        role: 'Super Admin',
        phone: req.client.phone || '',
        email: req.client.email || '',
        planId,
        planName: plan.name,
        monthCount: plan.months,
        monthList: subMonthList(plan.months, req.client.endDate),
        amount: couponRes ? couponRes.final : plan.price,
        ...(couponRes
          ? {
            originalAmount: plan.price,
            couponCode: couponRes.coupon,
            couponName: couponRes.offer.name,
            discountAmount: couponRes.discount,
            discountType: couponRes.offer.discountType,
            discountValue: couponRes.offer.discountValue,
          }
          : {}),
        method: SUB_METHODS[methodId],
        senderNumber,
        trxId,
        note: String(b.note || '').trim().slice(0, 500),
        createdAt: new Date(),
      });
      sendAdminPush({ title: 'নতুন subscription request 💰', body: `${req.client.name || ''} • ${plan.name} • ৳${couponRes ? couponRes.final : plan.price}`, url: '/client-panel?tab=subscription' });
      res.send({ success: true, insertedId: result.insertedId });
    });

    // dealer: নিজের payment history (শুধু নিজের clientId এর data)
    app.get('/subscription/my', verifyClientToken, async (req, res) => {
      if (req.staff || req.imp) return res.status(403).send({ message: 'forbidden access' });
      const list = await subCollection
        .find(
          { clientId: String(req.client._id) },
          { projection: { originalAmount: 1, couponCode: 1, discountAmount: 1, invoiceNo: 1, planName: 1, monthCount: 1, amount: 1, method: 1, senderNumber: 1, trxId: 1, status: 1, createdAt: 1, approvedAt: 1, rejectedAt: 1 } }
        )
        .sort({ createdAt: -1 })
        .toArray();
      res.send(list);
    });

    // ===== Subscription process (অসম্পূর্ণ step track, control database এ save হয়) =====
    const procCollection = controlDb.collection('subscriptionProcess');
    procCollection.dropIndex('clientId_1_day_1').catch(() => { }).then(() => procCollection.createIndex({ clientId: 1, day: 1, planId: 1 }, { unique: true })).catch(() => { });
    procCollection.createIndex({ lastAt: 1 }, { expireAfterSeconds: 60 * 24 * 3600 }).catch(() => { });
    const dhakaDay = () => new Intl.DateTimeFormat('en-CA', { timeZone: 'Asia/Dhaka' }).format(new Date());

    // dealer: step 1 / 2 / 3 complete হলে track করা
    app.post('/subscription/process', mkLimiter(15 * 60 * 1000, 120, 'Too many requests. Try again later.'), verifyClientToken, async (req, res) => {
      if (req.staff || req.imp) return res.status(403).send({ message: 'forbidden access' });
      const b = req.body || {};
      const planId = String(b.planId || '');
      if (!hasOwn(SUB_PLANS, planId)) return res.status(400).send({ message: 'Invalid package!' });
      const attemptId = String(b.attemptId || '');
      if (!/^[A-Za-z0-9-]{8,60}$/.test(attemptId)) return res.status(400).send({ message: 'Invalid attempt!' });
      const step = Number(b.step);
      if (![1, 2, 3].includes(step)) return res.status(400).send({ message: 'Invalid step!' });
      const methodId = String(b.method || '');
      const method = hasOwn(SUB_METHODS, methodId) ? SUB_METHODS[methodId] : '';
      const clientId = String(req.client._id);
      const day = dhakaDay();
      const now = new Date();

      const r = await procCollection.updateOne(
        { clientId, day, planId, attempts: { $elemMatch: { attemptId, done: { $ne: true } } } },
        { $max: { 'attempts.$.step': step }, $set: { 'attempts.$.planId': planId, 'attempts.$.method': method, 'attempts.$.updatedAt': now, lastAt: now } }
      );
      if (r.matchedCount) return res.send({ success: true });

      const exists = await procCollection.findOne({ clientId, day, planId, 'attempts.attemptId': attemptId }, { projection: { _id: 1 } });
      if (exists) return res.send({ success: true });

      await procCollection.updateOne(
        { clientId, day, planId },
        {
          $push: { attempts: { attemptId, step, planId, method, done: false, startedAt: now, updatedAt: now } },
          $set: {
            lastAt: now,
            status: 'New',
            dealerName: req.client.name || '',
            name: req.client.name || '',
            role: 'Super Admin',
            phone: req.client.phone || '',
            email: req.client.email || '',
          },
          $unset: { checkedAt: '', checkedBy: '' },
          $setOnInsert: { createdAt: now },
        },
        { upsert: true }
      );
      res.send({ success: true });
    });

    // admin: অসম্পূর্ণ process list (প্রতি client + প্রতি দিনে একটা row)
    app.get('/subscription/process', verifyToken, verifyAdmin, async (req, res) => {
      const docs = await procCollection.find({}).sort({ lastAt: -1 }).limit(1000).toArray();
      const out = [];
      docs.forEach((d) => {
        const open = (d.attempts || []).filter((a) => !a.done);
        if (!open.length) return;
        const counts = { 1: 0, 2: 0, 3: 0 };
        open.forEach((a) => { counts[a.step] = (counts[a.step] || 0) + 1; });
        const maxStep = Math.max(...open.map((a) => a.step));
        const last = open.reduce((x, y) => (new Date(y.updatedAt) > new Date(x.updatedAt) ? y : x));
        const plan = SUB_PLANS[d.planId || last.planId] || {};
        out.push({
          _id: String(d._id),
          day: d.day,
          clientId: d.clientId,
          name: d.name || '',
          role: d.role || '',
          phone: d.phone || '',
          email: d.email || '',
          status: d.status || 'New',
          lastAt: d.lastAt,
          counts,
          maxStep,
          planName: plan.name || '',
          amount: plan.price || 0,
          monthCount: plan.months || 0,
          method: last.method || '',
          checkedAt: d.checkedAt || null,
          checkedBy: d.checkedBy || null,
        });
      });
      res.send(out);
    });

    // admin: checked করা
    app.patch('/subscription/process/:id/check', verifyToken, verifyAdmin, async (req, res) => {
      if (!ObjectId.isValid(req.params.id)) return res.status(404).send({ message: 'Record not found' });
      const admin = await usersCollection.findOne({ email: req.decoded.email }, CI_OPT);
      const item = {
        status: 'Checked',
        checkedAt: new Date(),
        checkedBy: { name: admin?.name || '', email: req.decoded.email },
      };
      const r = await procCollection.updateOne({ _id: new ObjectId(req.params.id), status: { $ne: 'Checked' } }, { $set: item });
      if (!r.matchedCount) {
        const ex = await procCollection.findOne({ _id: new ObjectId(req.params.id) }, { projection: { _id: 1 } });
        return res.status(ex ? 409 : 404).send({ message: ex ? 'Already checked!' : 'Record not found' });
      }
      res.send({ success: true, item });
    });

    // admin: delete
    app.delete('/subscription/process/:id', verifyToken, verifyAdmin, async (req, res) => {
      if (!ObjectId.isValid(req.params.id)) return res.status(404).send({ message: 'Record not found' });
      const result = await procCollection.deleteOne({ _id: new ObjectId(req.params.id) });
      res.send(result);
    });

    // admin: সব subscription request
    app.get('/subscription', verifyToken, verifyAdmin, async (req, res) => {
      const result = await subCollection.find({}).sort({ createdAt: -1 }).toArray();
      res.send(result);
    });

    // admin: approve
    app.post('/subscription/manual-coupon', verifyToken, verifyAdmin, async (req, res) => {
      const cid = String(req.body?.clientId || '');
      if (!ObjectId.isValid(cid)) return res.status(404).send({ message: 'Client not found' });
      const cl = await clientCollection.findOne({ _id: new ObjectId(cid) });
      if (!cl) return res.status(404).send({ message: 'Client not found' });
      const r = await checkCoupon(cl, req.body?.coupon, String(req.body?.planId || ''));
      if (r.error) return res.status(400).send({ message: r.error });
      res.send({ coupon: r.coupon, name: r.offer.name, original: r.original, discount: r.discount, final: r.final });
    });

    app.post('/subscription/manual', verifyToken, verifyAdmin, async (req, res) => {
      const b = req.body || {};
      const cid = String(b.clientId || '');
      if (!ObjectId.isValid(cid)) return res.status(404).send({ message: 'Client not found' });
      const cl = await clientCollection.findOne({ _id: new ObjectId(cid) });
      if (!cl) return res.status(404).send({ message: 'Client not found' });

      const planId = String(b.planId || '');
      if (!hasOwn(SUB_PLANS, planId)) return res.status(400).send({ message: 'Invalid package!' });
      const plan = SUB_PLANS[planId];

      const months = [...new Set((Array.isArray(b.months) ? b.months : []).map(String).filter((x) => /^\d{4}-(0[1-9]|1[0-2])$/.test(x)))].sort();
      if (!months.length || months.length > 12) return res.status(400).send({ message: 'Select at least one month!' });

      const methodId = String(b.method || '');
      let methodName = '';
      let senderNumber = '';
      let trxId = '';
      if (hasOwn(SUB_METHODS, methodId)) {
        methodName = SUB_METHODS[methodId];
        senderNumber = String(b.senderNumber || '').replace(/\D/g, '');
        if (!/^01\d{9,10}$/.test(senderNumber)) return res.status(400).send({ message: 'Invalid sender number!' });
        trxId = String(b.trxId || '').trim().toUpperCase();
        if (!/^[A-Z0-9]{6,20}$/.test(trxId)) return res.status(400).send({ message: 'Invalid transaction ID!' });
        if (await subCollection.findOne({ trxId }, { projection: { _id: 1 } })) {
          return res.status(400).send({ message: 'This transaction ID is already used!' });
        }
      } else if (methodId === 'cash') {
        methodName = 'Cash';
      } else if (methodId === 'others') {
        methodName = String(b.otherMethod || '').trim().slice(0, 50);
        if (!methodName) return res.status(400).send({ message: 'Enter the payment method!' });
      } else {
        return res.status(400).send({ message: 'Invalid payment method!' });
      }

      const couponRaw = String(b.coupon || '').trim();
      let couponRes = null;
      if (couponRaw) {
        couponRes = await checkCoupon(cl, couponRaw, planId);
        if (couponRes.error) return res.status(400).send({ message: couponRes.error });
      }

      const admin = await usersCollection.findOne({ email: req.decoded.email }, CI_OPT);
      const adminInfo = { name: admin?.name || '', email: req.decoded.email };
      const now = new Date();
      const invoiceNo = await makeSubInvoiceNo();
      const doc = {
        invoiceNo,
        clientId: String(cl._id),
        dealerName: cl.name || '',
        status: 'Approved',
        manual: true,
        name: cl.name || '',
        role: 'Super Admin',
        phone: cl.phone || '',
        email: cl.email || '',
        planId,
        planName: plan.name,
        monthCount: months.length,
        monthList: months,
        amount: couponRes ? couponRes.final : plan.price,
        ...(couponRes
          ? {
            originalAmount: plan.price,
            couponCode: couponRes.coupon,
            couponName: couponRes.offer.name,
            discountAmount: couponRes.discount,
            discountType: couponRes.offer.discountType,
            discountValue: couponRes.offer.discountValue,
          }
          : {}),
        method: methodName,
        senderNumber,
        trxId,
        note: '',
        createdAt: now,
        approvedAt: now,
        approvedBy: adminInfo,
        createdBy: adminInfo,
      };
      const result = await subCollection.insertOne(doc);

      if (couponRes) {
        await offerCollection.updateOne(
          { coupon: couponRes.coupon, 'takenBy.clientId': { $ne: doc.clientId } },
          { $inc: { used: 1 }, $push: { takenBy: { clientId: doc.clientId, subId: String(result.insertedId), discount: couponRes.discount || 0, at: new Date() } } }
        );
        await offerCollection.updateOne(
          { coupon: couponRes.coupon, isActive: true, limit: { $type: 'number' }, $expr: { $gte: ['$used', '$limit'] } },
          { $set: { isActive: false, statusChangedAt: new Date(), statusChangedBy: 'system:limit' } }
        );
      }
      res.send({ success: true, item: { ...doc, _id: result.insertedId } });
    });

    app.patch('/subscription/:id/approve', verifyToken, verifyAdmin, async (req, res) => {
      if (!ObjectId.isValid(req.params.id)) return res.status(404).send({ message: 'Request not found' });
      const admin = await usersCollection.findOne({ email: req.decoded.email }, CI_OPT);
      const item = {
        status: 'Approved',
        approvedAt: new Date(),
        approvedBy: { name: admin?.name || '', email: req.decoded.email },
      };
      const r = await subCollection.updateOne({ _id: new ObjectId(req.params.id), status: 'Request' }, { $set: item });
      if (r.matchedCount) {
        const paid = await subCollection.findOne({ _id: new ObjectId(req.params.id) });
        sendPush(paid.clientId, { title: 'পেমেন্ট অ্যাপ্রুভ হয়েছে 🎉', body: `${paid.planName} • ৳${paid.amount}`, url: '/subscription' });
        const sd = await subCollection.findOne({ _id: new ObjectId(req.params.id) }, { projection: { couponCode: 1, clientId: 1, discountAmount: 1 } });
        if (sd?.couponCode) {
          await offerCollection.updateOne(
            { coupon: sd.couponCode, 'takenBy.clientId': { $ne: sd.clientId } },
            { $inc: { used: 1 }, $push: { takenBy: { clientId: sd.clientId, subId: String(sd._id), discount: sd.discountAmount || 0, at: new Date() } } }
          );
          // limit পূর্ণ হলে offer নিজে নিজে inactive
          await offerCollection.updateOne(
            { coupon: sd.couponCode, isActive: true, limit: { $type: 'number' }, $expr: { $gte: ['$used', '$limit'] } },
            { $set: { isActive: false, statusChangedAt: new Date(), statusChangedBy: 'system:limit' } }
          );
        }
      }
      if (!r.matchedCount) {
        const ex = await subCollection.findOne({ _id: new ObjectId(req.params.id) }, { projection: { _id: 1 } });
        return res.status(ex ? 409 : 404).send({ message: ex ? 'Already processed!' : 'Request not found' });
      }
      res.send({ success: true, item });
    });

    // admin: delete
    app.patch('/subscription/:id/reject', verifyToken, verifyAdmin, async (req, res) => {
      if (!ObjectId.isValid(req.params.id)) return res.status(404).send({ message: 'Request not found' });
      const admin = await usersCollection.findOne({ email: req.decoded.email }, CI_OPT);
      const item = {
        status: 'Rejected',
        rejectedAt: new Date(),
        rejectedBy: { name: admin?.name || '', email: req.decoded.email },
      };
      const r = await subCollection.updateOne({ _id: new ObjectId(req.params.id), status: 'Request' }, { $set: item });
      if (!r.matchedCount) {
        const ex = await subCollection.findOne({ _id: new ObjectId(req.params.id) }, { projection: { _id: 1 } });
        return res.status(ex ? 409 : 404).send({ message: ex ? 'Already processed!' : 'Request not found' });
      }
      const rej = await subCollection.findOne({ _id: new ObjectId(req.params.id) });
      sendPush(rej.clientId, { title: 'পেমেন্ট রিজেক্ট হয়েছে ❌', body: `${rej.planName} • ৳${rej.amount}`, url: '/subscription' });
      res.send({ success: true, item });
    });

    app.delete('/subscription/:id', verifyToken, verifyAdmin, async (req, res) => {
      if (!ObjectId.isValid(req.params.id)) return res.status(404).send({ message: 'Request not found' });
      const subDoc = await subCollection.findOne({ _id: new ObjectId(req.params.id) }, { projection: { couponCode: 1, status: 1 } });
      const result = await subCollection.deleteOne({ _id: new ObjectId(req.params.id) });
      if (result.deletedCount && subDoc?.status === 'Approved' && subDoc.couponCode) {
        await offerCollection.updateOne(
          { coupon: subDoc.couponCode, 'takenBy.subId': req.params.id },
          { $inc: { used: -1 }, $pull: { takenBy: { subId: req.params.id } } }
        );
        // limit এর কারণে বন্ধ হওয়া offer, জায়গা খালি হলে আবার চালু
        await offerCollection.updateOne(
          { coupon: subDoc.couponCode, isActive: false, statusChangedBy: 'system:limit', endDate: { $gte: offerToday() }, limit: { $type: 'number' }, $expr: { $lt: ['$used', '$limit'] } },
          { $set: { isActive: true, statusChangedAt: new Date(), statusChangedBy: 'system:limit-restore' } }
        );
      }
      res.send(result);
    });

    // ===== বাকি সব API সুরক্ষিত (PROTECT_API=true হলে চালু হবে) =====
    const requireApiAuth = async (req, res, next) => {
      if (req.method === 'OPTIONS') return next();
      if (req.method === 'POST' && req.path === '/contact') return next();

      const isFeatureRead = req.method === 'GET' && (req.path === '/feature' || req.path.startsWith('/feature/'));
      const who = await resolveCaller(req);

      // client: শুধু নিজের database এ ঢুকবে
      if (who?.type === 'client') {
        req.client = who.client;
        req.staff = who.staff || null;
        req.imp = who.imp || null;
        req.versionDb = who.dbName;
        return tenantStore.run({ dbName: who.dbName }, () => next());
      }

      // login এর আগে (বা admin) feature চাইলে ডিফল্ট (কোনো data যায় না)
      if (isFeatureRead) {
        return res.send(
          req.path === '/feature'
            ? {}
            : { key: req.path.slice('/feature/'.length), enabled: false, value: null }
        );
      }

      // admin: শুধু নিজের control route (contact); client এর business data নয়
      if (who?.type === 'admin') {
        req.decoded = who.decoded;
        if (req.path === '/contact' || req.path.startsWith('/contact/')) return next();
        return res.status(403).send({ message: 'forbidden access' });
      }

      return res.status(401).send({ message: 'unauthorized access' });
    };
    app.use(requireApiAuth);

    // ===== user limit ছাড়িয়ে গেলে dealer ও staff এর সব কাজ বন্ধ =====
    // চলবে শুধু: GET /user, DELETE /user/:id, GET /feature
    const isReservedRole = (n) => String(n || '').toLowerCase().replace(/[\s_-]+/g, '') === 'superadmin';

    // প্রতিটা dealer এর জন্য fixed role: SR, Delivery Man (delete / edit / নতুন করে add করা যাবে না)
    const FIXED_ROLES = ['SR', 'Delivery Man'];
    const isFixedRole = (n) => FIXED_ROLES.some((r) => r.toLowerCase() === String(n || '').trim().toLowerCase());
    const ensureFixedRoles = async () => {
      for (const r of FIXED_ROLES) {
        const ex = await userRoleCollection.findOne({ role: r }, CI);
        if (!ex) {
          await userRoleCollection.insertOne({ role: r, fixed: true, createdAt: new Date().toISOString() });
        } else if (ex.role !== r || ex.fixed !== true) {
          await userRoleCollection.updateOne({ _id: ex._id }, { $set: { role: r, fixed: true } });
          if (ex.role !== r) await userCollection.updateMany({ role: ex.role }, { $set: { role: r } });
        }
      }
    };
    app.use(async (req, res, next) => {
      if (!req.client || req.method === 'OPTIONS') return next();
      const info = await getLimitInfo(req.client);
      if (!info.limitExceeded) return next();
      const ok =
        (req.method === 'GET' && (req.path === '/user' || req.path === '/feature' || req.path.startsWith('/feature/'))) ||
        (req.method === 'DELETE' && /^\/user\/[^/]+$/.test(req.path));
      if (ok) return next();
      return res.status(403).send({
        limitExceeded: true,
        message: req.staff
          ? 'ডিলারের user limit পূর্ণ হয়েছে। ডিলারকে জানান।'
          : `User limit পূর্ণ! আগে ${info.excess} জন user delete করুন।`,
      });
    });

    // ===== /user ও /userRole শুধু dealer (client token) এর জন্য =====
    const dealerOnly = (req, res, next) => {
      if (!req.client) return res.status(403).send({ message: 'forbidden access' });
      // staff শুধু তালিকা পড়তে (GET) পারবে, কিছু বদলাতে পারবে না
      // (v1.7q) staff এখন module permission (user_list / user_assign / user_role) দিয়ে চলে, নিচের guard middleware দেখুন
      next();
    };
    app.use('/user', dealerOnly);
    app.use('/userRole', dealerOnly);

    // ===== শুধু dealer নিজে (staff কখনোই নয়) =====
    const dealerStrict = (req, res, next) => {
      if (!req.client || req.staff) return res.status(403).send({ message: 'forbidden access' });
      next();
    };
    app.use('/user-permission', dealerOnly);

    // ===== Permission system: কোন module এর জন্য কোন API =====
    // apis  = permission অনুযায়ী (get/post/put/delete) ব্যবহার করা যাবে
    // reads = module এর View permission থাকলে শুধু GET করা যাবে (পেজ দেখানোর জন্য দরকারি ডাটা)
    // কোনো পেজে 403 আসলে ওই module এর apis/reads এ প্রয়োজনীয় path যোগ করুন
    const PERM_ACTIONS = ['get', 'post', 'put', 'delete'];
    const METHOD_ACTION = { GET: 'get', POST: 'post', PUT: 'put', PATCH: 'put', DELETE: 'delete' };
    const pathMatch = (path, list = []) => list.some((p) => path === p || path.startsWith(p + '/'));

    const FREE_READ = ['/feature'];

    // staff শুধু এই "Save ..." feature গুলো PUT করতে পারবে (সংশ্লিষ্ট module এ Add বা Edit থাকলে)
    const STAFF_FEATURE_KEYS = {
      orderSaveRoute: ['create_order', 'wholesale'],
      orderSaveDsr: ['create_order', 'wholesale'],
      orderDirectSales: ['create_order', 'wholesale'],
      orderPaymentMethod: ['create_order', 'wholesale', 'sales_delivery'],
      purchasePaymentMethod: ['purchase_add', 'purchase_all', 'purchase_receive'],
      bulkReturnSaveCollectedBy: ['sales_bulk_return'],
      damageSaveCollectedBy: ['damage_stock_invoice'],
      salesReturnSaveCollectedBy: ['sales_return'],
    };
    const LOOKUP_READ = ['/product', '/category', '/unit', '/company', '/customer', '/route', '/user', '/userRole'];
    const FIN_READ = [
      '/income', '/expense', '/investment', '/adjustment', '/transfer', '/routeExpense',
      '/sales', '/purchase', '/sales-due-payment', '/purchase-due-payment',
      '/sales-bulk-return', '/purchase-bulk-return', '/sales-damage', '/damage-return',
      '/stock-purchase', '/stock-adjustment',
    ];

    // Purchase form পেজগুলোর (balance / stock হিসাব) জন্য দরকারি GET
    const PURCHASE_FORM_READ = [...FIN_READ, '/bulk-return-stock'];

    // Sales form পেজগুলোর (balance / credit limit / stock হিসাব) জন্য দরকারি GET
    const SALES_FORM_READ = [...FIN_READ, '/bulk-return-stock'];

    const PERMISSION_MODULES = {
      dashboard: { reads: [...FIN_READ, '/bulk-return-stock'] },
      wholesale: { apis: ['/sales'], reads: [...SALES_FORM_READ, '/sales-sr-target'] },
      create_order: { apis: ['/sales'], reads: SALES_FORM_READ },
      sales_return: { apis: ['/sales'], reads: SALES_FORM_READ },
      sales_delivery: { apis: ['/sales'], reads: SALES_FORM_READ },
      sales_bulk_return: { apis: ['/sales-bulk-return', '/sales-bulk-return-resync'], reads: SALES_FORM_READ },
      sales_due_payment: { apis: ['/sales-due-payment'], reads: SALES_FORM_READ },
      sales_sr_target: { apis: ['/sales-sr-target'], reads: ['/sales'] },
      purchase_add: { apis: ['/purchase'], reads: PURCHASE_FORM_READ },
      purchase_all: { apis: ['/purchase'], reads: PURCHASE_FORM_READ },
      purchase_return: { apis: ['/purchase'], reads: PURCHASE_FORM_READ },
      purchase_receive: { apis: ['/purchase'], reads: PURCHASE_FORM_READ },
      purchase_bulk_return: { apis: ['/purchase-bulk-return', '/bulk-return-stock'], reads: PURCHASE_FORM_READ },
      purchase_due_payment: { apis: ['/purchase-due-payment'], reads: FIN_READ },
      product: { apis: ['/product'], reads: ['/stock-purchase'] },
      category: { apis: ['/category'] },
      units: { apis: ['/unit'] },
      customers: { apis: ['/customer'], reads: ['/sales', '/sales-due-payment', '/sales-bulk-return', '/sales-damage'] },
      company: { apis: ['/company'], reads: ['/purchase', '/purchase-due-payment', '/purchase-bulk-return', '/damage-return'] },
      company_account: { reads: ['/purchase', '/purchase-due-payment', '/purchase-bulk-return', '/damage-return'] },
      customer_account: { reads: ['/sales', '/sales-due-payment', '/sales-bulk-return', '/sales-damage'] },
      routes: { apis: ['/route'] },
      stock_purchase: { apis: ['/stock-purchase'], reads: FIN_READ },
      stock_products: { reads: FIN_READ },
      stock_alert: { reads: [...FIN_READ, '/stock-alert'] },
      stock_adjustment: {
        apis: ['/stock-adjustment', '/adjustment-stock'],
        reads: FIN_READ,
      },
      damage_stock_invoice: { apis: ['/sales-damage'], reads: SALES_FORM_READ },
      damage_single_invoice: { reads: SALES_FORM_READ },
      damage_stock_products: { reads: SALES_FORM_READ },
      damage_return_products: { reads: SALES_FORM_READ },
      damage_return_invoice: {
        apis: ['/damage-return'],
        reads: SALES_FORM_READ,
      },
      account_balance: { reads: FIN_READ },
      account_investment: { apis: ['/investment', '/adjustment'], reads: FIN_READ },
      account_income: { apis: ['/income'], reads: FIN_READ },
      account_expense: { apis: ['/expense'], reads: FIN_READ },
      account_route_expense: { apis: ['/routeExpense'], reads: FIN_READ },
      account_transfer: { apis: ['/transfer'], reads: FIN_READ },
      account_sales: { reads: FIN_READ },
      account_sales_return: { reads: FIN_READ },
      account_sales_bulk_return: { reads: FIN_READ },
      account_sales_damage_return: { reads: FIN_READ },
      account_sales_due: { reads: FIN_READ },
      account_purchase: { reads: FIN_READ },
      account_purchase_return: { reads: FIN_READ },
      account_purchase_bulk_return: { reads: FIN_READ },
      account_purchase_damage_return: { reads: FIN_READ },
      account_purchase_due: { reads: FIN_READ },
      profit_sales_wise: { reads: FIN_READ },
      profit_income: { reads: FIN_READ },
      profit_expense: { reads: FIN_READ },
      profit_route_expense: { reads: FIN_READ },
      profit_bulk_return: { reads: FIN_READ },
      profit_damage_return: { reads: FIN_READ },
      profit_others: { reads: FIN_READ },
      ...Object.fromEntries(
        [
          'sales_report_wholesales', 'sales_report_todays', 'sales_report_customer_invoice',
          'sales_report_product_wise', 'sales_report_date_top', 'sales_report_net_delivery',
          'sales_report_top_sheet', 'sales_report_customer_ledger', 'sales_report_customer_due',
          'sales_report_sr_dsr_due', 'sales_report_return',
        ].map((k) => [k, { reads: FIN_READ }])
      ),
      ...Object.fromEntries(
        [
          'purchase_report_invoice', 'purchase_report_product', 'purchase_report_vs_rec_date',
          'purchase_report_vs_rec_sum', 'purchase_report_top_chart', 'purchase_report_ledger',
          'purchase_report_due', 'purchase_report_return',
        ].map((k) => [k, { reads: FIN_READ }])
      ),
      ...Object.fromEntries(
        [
          'stock_report_current', 'stock_report_damage_daily', 'stock_report_damage_summery',
          'stock_report_dam_return', 'stock_report_dam_return_summery', 'stock_report_alert',
        ].map((k) => [k, { reads: FIN_READ }])
      ),
      ...Object.fromEntries(
        [
          'account_report_daybook', 'account_report_cashbook', 'account_report_mobile', 'account_report_bank',
          'account_report_income', 'account_report_expense', 'account_report_route_expense', 'account_report_transfer',
          'account_report_top_buy', 'account_report_top_sell', 'account_report_sales_profit',
          'account_report_over_under', 'account_report_daily_statement', 'account_report_income_statement',
        ].map((k) => [k, { reads: FIN_READ }])
      ),
      user_list: { apis: ['/user'], reads: ['/userRole'] },
      user_assign: { apis: ['/user-permission'], reads: ['/user'] },
      user_role: { apis: ['/userRole'] },
      features: { apis: ['/feature'] },
      subscription: { apis: ['/subscription'] },
      support: { apis: ['/support'] },
    };

    // শুধু জানা module key ও জানা action গ্রহণ করে; Add/Edit/Delete থাকলে View নিজে থেকে যোগ হয়
    const sanitizePermissions = (input) => {
      const out = {};
      if (!input || typeof input !== 'object' || Array.isArray(input)) return out;
      for (const key of Object.keys(PERMISSION_MODULES)) {
        const raw = input[key];
        if (!Array.isArray(raw)) continue;
        const acts = PERM_ACTIONS.filter((a) => raw.includes(a));
        if (acts.length === 0) continue;
        if (!acts.includes('get')) acts.unshift('get');
        out[key] = acts;
      }
      return out;
    };

    // staff এর প্রতিটা request এ permission চেক (default: বন্ধ)
    app.use((req, res, next) => {
      if (!req.staff) return next(); // dealer এর সব access
      const deny = () => res.status(403).send({ message: 'You do not have permission for this action' });
      const action = METHOD_ACTION[req.method];
      if (!action) return deny();
      if (action === 'get' && pathMatch(req.path, FREE_READ)) return next();

      // order / purchase এর "Save ..." feature: সংশ্লিষ্ট module এ Add বা Edit থাকলে staff পারবে
      if (req.method === 'PUT') {
        const fm = req.path.match(/^\/feature\/([^/]+)$/);
        const need = fm && STAFF_FEATURE_KEYS[fm[1]];
        if (need) {
          const sp = req.staff.permissions || {};
          const okFeature = need.some((k) => Array.isArray(sp[k]) && (sp[k].includes('post') || sp[k].includes('put')));
          if (okFeature) return next();
        }
      }

      // পুরো purchase delete শুধু purchase_all এর Delete permission দিয়ে
      if (action === 'delete' && /^\/purchase\/[^/]+$/.test(req.path)) {
        const pa = (req.staff.permissions || {}).purchase_all;
        return Array.isArray(pa) && pa.includes('delete') ? next() : deny();
      }

      // পুরো order delete শুধু wholesale এর Delete permission দিয়ে
      if (action === 'delete' && /^\/sales\/[^/]+$/.test(req.path)) {
        const w = (req.staff.permissions || {}).wholesale;
        return Array.isArray(w) && w.includes('delete') ? next() : deny();
      }

      const sperm = req.staff.permissions || {};
      const hasP = (k, a) => Array.isArray(sperm[k]) && sperm[k].includes(a);

      // একটা return entry approve / delete: purchase_return বা sales_return permission
      const rm = req.path.match(/^\/(purchase|sales)\/[^/]+\/return\/[^/]+(\/approve)?$/);
      if (rm) {
        const modKey = rm[1] === 'purchase' ? 'purchase_return' : 'sales_return';
        return hasP(modKey, rm[2] ? 'put' : 'delete') ? next() : deny();
      }

      // নতুন purchase তৈরি: শুধু purchase_add এর Add দিয়ে
      if (action === 'post' && /^\/purchase\/?$/.test(req.path)) {
        return hasP('purchase_add', 'post') ? next() : deny();
      }
      // নতুন order তৈরি: শুধু create_order এর Add দিয়ে
      if (action === 'post' && /^\/sales\/?$/.test(req.path)) {
        return hasP('create_order', 'post') ? next() : deny();
      }
      // purchase edit: পুরো body শুধু purchase_all Edit দিয়ে.
      // শুধু purchase_return Edit থাকলে body কেটে শুধু returnHistory রাখা হয়
      if (action === 'put' && req.method === 'PUT' && /^\/purchase\/[^/]+$/.test(req.path)) {
        if (hasP('purchase_all', 'put')) return next();
        if (hasP('purchase_receive', 'put') && req.body?.receiveStatus === 'Received') return next();
        if ((hasP('purchase_return', 'put') || hasP('purchase_return', 'post')) && Array.isArray(req.body?.returnHistory)) {
          req.body = { returnHistory: req.body.returnHistory };
          return next();
        }
        return deny();
      }
      // order edit: পুরো body শুধু wholesale Edit দিয়ে.
      // শুধু sales_return Edit থাকলে body কেটে শুধু returnHistory রাখা হয়
      if (action === 'put' && req.method === 'PUT' && /^\/sales\/[^/]+$/.test(req.path)) {
        if (hasP('wholesale', 'put')) return next();
        if (hasP('sales_delivery', 'put') && req.body?.status === 'Delivered') return next();
        if ((hasP('sales_return', 'put') || hasP('sales_return', 'post')) && Array.isArray(req.body?.returnHistory)) {
          req.body = { returnHistory: req.body.returnHistory };
          return next();
        }
        return deny();
      }

      const perms = req.staff.permissions || {};
      let granted = false;
      let hasAny = false;
      for (const key of Object.keys(perms)) {
        const mod = PERMISSION_MODULES[key];
        const acts = Array.isArray(perms[key]) ? perms[key] : [];
        if (!mod || !acts.includes('get')) continue;
        hasAny = true;
        if (acts.includes(action) && pathMatch(req.path, mod.apis)) { granted = true; break; }
        const isSrDash = key === 'dashboard' && String(req.staff.role || '').trim().toLowerCase() === 'sr';
        const reads = isSrDash ? ['/sales', '/sr-dashboard'] : mod.reads;
        if (action === 'get' && pathMatch(req.path, reads)) { granted = true; break; }
      }
      if (!granted && hasAny && action === 'get' && pathMatch(req.path, LOOKUP_READ)) granted = true;
      return granted ? next() : deny();
    });

    // ===== Users module guard (v1.7q): staff নিজের চেয়ে সমান / বেশি permission এর user বদলাতে পারবে না =====
    // permSubset(a, b): a এর সব module + action b তেও আছে?
    const permSubset = (a, b) => {
      const pa = sanitizePermissions(a);
      const pb = sanitizePermissions(b);
      return Object.keys(pa).every((k) => pa[k].every((x) => (pb[k] || []).includes(x)));
    };
    // target শুধু তখনই বদলানো যাবে যখন actor এর permission তার চেয়ে কঠোরভাবে বেশি
    const permStrictlyLess = (target, actor) => permSubset(target, actor) && !permSubset(actor, target);

    app.use(async (req, res, next) => {
      if (!req.staff) return next(); // dealer (Super Admin) এর সব access
      if (req.method !== 'PUT' && req.method !== 'DELETE' && req.method !== 'PATCH') return next();
      const m = req.path.match(/^\/(user|user-permission)\/([^/]+)(?:\/(?:logout|companies))?$/);
      if (!m) return next();
      const kind = m[1];
      const targetId = m[2];
      const deny = (message) => res.status(403).send({ message });

      if (!ObjectId.isValid(targetId)) return res.status(404).send({ message: 'User not found' });
      // নিজেকে delete / inactive / edit / permission বদল করা যাবে না
      if (String(req.staff._id) === String(targetId)) {
        return deny('নিজের user নিজে বদলানো বা delete করা যাবে না!');
      }
      const target = await userCollection.findOne({ _id: new ObjectId(targetId) }, { projection: { permissions: 1 } });
      if (!target) return res.status(404).send({ message: 'User not found' });
      // নিজের সমান বা বেশি permission এর user কে বদলানো যাবে না
      if (!permStrictlyLess(target.permissions, req.staff.permissions)) {
        return deny('আপনার সমান বা বেশি permission এর user কে বদলানো যাবে না!');
      }
      // যে permission নিজের নেই তা অন্যকে দেওয়া যাবে না (privilege escalation বন্ধ)
      if (kind === 'user-permission') {
        const clean = sanitizePermissions(req.body?.permissions);
        if (!permSubset(clean, req.staff.permissions)) {
          return deny('যে permission আপনার নিজের নেই তা অন্যকে দেওয়া যাবে না!');
        }
      }
      next();
    });

    // ===== user permission API (শুধু dealer) =====
    app.get('/user-permission/:userId', async (req, res) => {
      const { userId } = req.params;
      if (!ObjectId.isValid(userId)) return res.status(404).send({ message: 'User not found' });
      const u = await userCollection.findOne(
        { _id: new ObjectId(userId) },
        { projection: { name: 1, email: 1, role: 1, isActive: 1, permissions: 1 } }
      );
      if (!u) return res.status(404).send({ message: 'User not found' });
      res.send({
        _id: u._id,
        name: u.name,
        email: u.email,
        role: u.role,
        isActive: u.isActive,
        permissions: sanitizePermissions(u.permissions),
      });
    });

    app.put('/user-permission/:userId', async (req, res) => {
      const { userId } = req.params;
      if (!ObjectId.isValid(userId)) return res.status(404).send({ message: 'User not found' });
      const target = await userCollection.findOne({ _id: new ObjectId(userId) }, { projection: { _id: 1 } });
      if (!target) return res.status(404).send({ message: 'User not found' });
      const clean = sanitizePermissions(req.body?.permissions);
      await userCollection.updateOne(
        { _id: target._id },
        { $set: { permissions: clean, permissionsUpdatedAt: new Date() } }
      );
      res.send({ success: true, permissions: clean });
    });

    // ===== dealer এর user (SR / Manager / Delivery Man) validate + password hash =====
    const EMAIL_RULE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
    const PHONE_RULE = /^[0-9+\-\s()]{6,20}$/;
    const cleanStr = (v, max) => (typeof v === 'string' ? v.trim().slice(0, max) : '');

    const buildUserDoc = async (body, { requirePassword = false, excludeId = null } = {}) => {
      const b = body || {};
      const name = cleanStr(b.name, 100);
      const email = cleanStr(b.email, 150).toLowerCase();
      const phone = cleanStr(b.phone, 20);
      const address = cleanStr(b.address, 300);
      const roleInput = cleanStr(b.role, 50);
      const password = typeof b.password === 'string' ? b.password : '';

      if (!name) return { error: 'Name is required!' };
      if (!email || !EMAIL_RULE.test(email)) return { error: 'A valid email is required!' };
      if (phone && !PHONE_RULE.test(phone)) return { error: 'Invalid phone number!' };
      if (!roleInput) return { error: 'Role is required!' };

      // role অবশ্যই এই dealer এর নিজের role list এ থাকতে হবে
      await ensureFixedRoles();
      const roleDoc = await userRoleCollection.findOne({ role: roleInput }, CI);
      if (!roleDoc) return { error: 'Invalid role selected!' };

      const notSelf = excludeId ? { _id: { $ne: excludeId } } : {};
      const emailDup = await userCollection.findOne({ email, ...notSelf }, CI);
      if (emailDup) return { error: 'This email already exists!' };
      if (phone) {
        const phoneDup = await userCollection.findOne({ phone, ...notSelf });
        if (phoneDup) return { error: 'This phone number already exists!' };
      } else if (await userCollection.findOne({ name, ...notSelf }, CI)) {
        return { error: 'একই নামের user আগে থেকেই আছে, তাই Phone number দিতে হবে!' };
      }

      let passwordHash = null;
      if (password) {
        if (!PASSWORD_RULE.test(password)) return { error: PASSWORD_MESSAGE };
        passwordHash = await hashPassword(password);
      } else if (requirePassword) {
        return { error: 'Password is required!' };
      }

      return {
        doc: { name, email, phone, address, role: roleDoc.role, isActive: b.isActive === true },
        passwordHash,
      };
    };

    // ===== Stock / টাকার কাজ: হয় সব হবে, নাহলে কিছুই হবে না (transaction) =====
    // একই client এর এই ধরনের কাজ লাইন ধরে একটার পর একটা চলবে (দুজন একসাথে একই স্টক বেচতে পারবে না)
    const tenantLocks = new Map();
    const acquireTenantLock = async (key) => {
      const prev = tenantLocks.get(key) || Promise.resolve();
      let release;
      const gate = new Promise((r) => (release = r));
      const tail = prev.then(() => gate);
      tenantLocks.set(key, tail);
      await prev;
      return () => {
        release();
        if (tenantLocks.get(key) === tail) tenantLocks.delete(key);
      };
    };

    const stockTx = async (req, res, next) => {
      const store = tenantStore.getStore();
      if (!store || !store.dbName) return next();

      const release = await acquireTenantLock(store.dbName);
      const session = client.startSession();
      let done = false;
      let sending = false;
      let timer = null;

      const finish = async (commit) => {
        if (done) return true;
        done = true;
        clearTimeout(timer);
        let ok = true;
        try {
          if (commit) await session.commitTransaction();
          else await session.abortTransaction();
        } catch (e) {
          ok = false;
          console.error('Transaction end failed:', e.message);
          try { await session.abortTransaction(); } catch (e2) { }
        }
        try { await session.endSession(); } catch (e) { }
        release();
        return ok;
      };

      try {
        session.startTransaction({ writeConcern: { w: 'majority' } });
      } catch (e) {
        await finish(false);
        return res.status(500).send({ message: 'Server error' });
      }
      store.session = session;

      // response পাঠানোর ঠিক আগে: সফল হলে commit, error হলে সব বাতিল (rollback)
      const origSend = res.send.bind(res);
      res.send = function (body) {
        if (sending) return origSend(body);
        sending = true;
        const commit = res.statusCode < 400;
        finish(commit).then((ok) => {
          if (commit && !ok) {
            res.status(500);
            return origSend({ message: 'Save failed, nothing was changed. Please try again.' });
          }
          return origSend(body);
        });
        return res;
      };

      timer = setTimeout(() => {
        if (!sending) res.status(500).send({ message: 'Request timed out, nothing was changed.' });
      }, 55 * 1000);
      res.on('close', () => { finish(false); });

      next();
    };

    // কোন কোন route এ transaction লাগবে
    const STOCK_TX_RULES = [
      { methods: ['POST'], re: /^\/(stock-adjustment|sales-damage|sales-bulk-return|sales-bulk-return-resync|purchase-bulk-return|sales)$/ },
      { methods: ['POST'], re: /^\/damage-return$/ },
      { methods: ['PUT'], re: /^\/damage-return\/[^/]+$/ },
      { methods: ['PUT', 'DELETE'], re: /^\/(stock-adjustment|purchase|sales)\/[^/]+$/ },
      { methods: ['PUT'], re: /^\/(sales-damage|sales-bulk-return|purchase-bulk-return)\/[^/]+$/ },
      { methods: ['DELETE'], re: /^\/(sales-bulk-return|purchase-bulk-return)\/[^/]+$/ },
      { methods: ['DELETE'], re: /^\/(sales|purchase)\/[^/]+\/return\/[^/]+$/ },
      { methods: ['PATCH'], re: /^\/stock-purchase\/[^/]+\/sell-price$/ },
    ];
    app.use((req, res, next) => {
      const hit = STOCK_TX_RULES.some((r) => r.methods.includes(req.method) && r.re.test(req.path));
      return hit ? stockTx(req, res, next) : next();
    });

    // ===== SR শুধু নিজের record দেখবে / বদলাবে =====
    app.use(async (req, res, next) => {
      const sid = srOnlyId(req);
      if (!sid || req.method === 'OPTIONS') return next();
      const m = req.path.match(/^\/(sales|sales-bulk-return|sales-damage|sales-due-payment|sales-sr-target)\/([a-f0-9]{24})(?:\/return\/[^/]+)?\/?$/i);
      if (!m) return next();
      const kind = m[1].toLowerCase();
      const cols = {
        'sales': salesCollection,
        'sales-bulk-return': salesBulkReturnCollection,
        'sales-damage': salesDamageCollection,
        'sales-due-payment': SalesDuePaymentCollection,
        'sales-sr-target': SalesSrTargetCollection,
      };
      try {
        const doc = await cols[kind].findOne({ _id: new ObjectId(m[2]) });
        if (!doc) return next();
        let own = String(doc.createdById || '') === sid;
        if (kind === 'sales-due-payment') own = own || String(doc.srId || '') === sid;
        if (kind === 'sales-sr-target') {
          own = String(doc.srId || '') === sid && (req.method !== 'PUT' || String(req.body?.srId) === sid);
        }
        if (!own && kind === 'sales-bulk-return' && ObjectId.isValid(String(doc.saleId || ''))) {
          own = !!(await salesCollection.findOne({ _id: new ObjectId(String(doc.saleId)), createdById: sid }, { projection: { _id: 1 } }));
        }
        if (!own) return res.status(403).send({ message: 'এটা অন্য SR এর data, আপনার অনুমতি নেই!' });
        if (req.method === 'PUT' && req.body) delete req.body.createdById;
        next();
      } catch (e) {
        next(e);
      }
    });

    // contact related api


    app.get('/contact', verifyToken, verifyAdmin, async (req, res) => {
      const result = await contactCollection.find().toArray();
      res.send(result);
    });

    app.post('/contact', mkLimiter(15 * 60 * 1000, 10, 'Too many messages. Try again later.'), async (req, res) => {
      const clean = {};
      Object.entries(req.body || {}).slice(0, 12).forEach(([k, v]) => {
        if ((typeof v === 'string' || typeof v === 'number') && !k.startsWith('$') && !k.includes('.')) {
          clean[k] = typeof v === 'string' ? v.slice(0, 2000) : v;
        }
      });
      if (Object.keys(clean).length === 0) return res.status(400).send({ message: 'Invalid data' });
      req.body = clean;
      const item = req.body;
      const result = await contactCollection.insertOne(item);
      res.send(result);
    });

    app.delete('/contact/:id', verifyToken, verifyAdmin, async (req, res) => {
      const id = req.params.id;
      const query = { _id: new ObjectId(id) };
      const result = await contactCollection.deleteOne(query);
      res.send(result);
    });


    // feature (software settings) related api

    // সব feature এর অবস্থা একসাথে: { saveDraft: true, ... }
    app.get('/feature', async (req, res) => {
      try {
        const list = await featureCollection.find().toArray();
        const result = {};
        list.forEach((f) => {
          result[f.key] = f.enabled === true;
        });
        res.send(result);
      } catch (error) {
        res.status(500).send({ error: 'Failed to fetch features' });
      }
    });

    // একটা feature এর enabled + value (যেমন saved route / delivery man)
    app.get('/feature/:key', async (req, res) => {
      try {
        const doc = await featureCollection.findOne({ key: req.params.key });
        res.send({
          key: req.params.key,
          enabled: doc ? doc.enabled === true : false,
          value: doc && doc.value !== undefined ? doc.value : null,
        });
      } catch (error) {
        res.status(500).send({ error: 'Failed to fetch feature' });
      }
    });

    // যেকোনো feature ON/OFF করা (নতুন feature এর জন্য নতুন key দিলেই হবে)    

    app.put('/feature/:key', async (req, res) => {
      try {
        const key = req.params.key;
        if (key === 'orderNotification' && req.staff) {
          return res.status(403).send({ message: 'forbidden access' });
        }
        const enabled = req.body.enabled === true;
        const setFields = { key: key, enabled: enabled, updatedAt: new Date() };
        // value পাঠালে সেটাও save হবে (যেমন route / delivery man)
        if (req.body.value !== undefined) setFields.value = req.body.value;
        const result = await featureCollection.updateOne(
          { key: key },
          { $set: setFields },
          { upsert: true }
        );
        res.send(result);
      } catch (error) {
        res.status(500).send({ error: 'Failed to update feature' });
      }
    });

    // একটা feature এর key database থেকে মুছে ফেলা
    app.delete('/feature/:key', async (req, res) => {
      try {
        const result = await featureCollection.deleteOne({ key: req.params.key });
        res.send(result);
      } catch (error) {
        res.status(500).send({ error: 'Failed to delete feature' });
      }
    });


    // ===== v1.13al: amount validation + delete usage check =====
    // income / expense / routeExpense / transfer / adjustment / investment এর amount ঠিক না হলে আটকায়
    app.use((req, res, next) => {
      if (req.method !== 'POST' && req.method !== 'PUT') return next();
      const m = req.path.match(/^\/(income|expense|routeExpense|transfer|adjustment|investment)(?:\/[^/]+)?$/);
      if (!m) return next();
      const raw = req.body?.amount;
      if (raw === undefined && req.method === 'PUT') return next();
      const n = typeof raw === 'number' ? raw : (typeof raw === 'string' && raw.trim() !== '' ? Number(raw) : NaN);
      const bad = !Number.isFinite(n) || n > 1e12 || (m[1] === 'investment' ? n < 0 : n <= 0);
      if (bad) return res.status(400).send({ message: 'Amount সঠিক নয়! শূন্যের বেশি একটা সংখ্যা দিন।' });
      next();
    });

    const hasAny = async (col, q) => !!(await col.findOne(q, { projection: { _id: 1 } }));
    const nameUsed = async (checks) => {
      for (const [col, q] of checks) if (await hasAny(col, q)) return true;
      return false;
    };
    const blockedMsg = (what) => `এই ${what} আগে ব্যবহার হয়েছে, তাই delete করা যাবে না!`;
    const escRe = (s) => String(s).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const phoneCond = (f, ph) => (ph ? { $or: [{ [f]: ph }, { [f]: { $in: ['', null] } }] } : {});

    // ===== v1.13am: server-side duplicate check =====
    const trimS = (v) => String(v ?? '').trim();
    const dupMsg = (what) => `এই ${what} আগে থেকেই আছে!`;
    const notId = (exceptId) => (exceptId && ObjectId.isValid(String(exceptId)) ? { _id: { $ne: new ObjectId(String(exceptId)) } } : {});

    const nameDup = async (col, name, exceptId) => {
      const n = trimS(name);
      if (!n) return false;
      return !!(await col.findOne({ name: n, ...notId(exceptId) }, { ...CI, projection: { _id: 1 } }));
    };

    const productDup = async (item, exceptId) => {
      const pn = trimS(item.productName);
      if (!pn) return false;
      const list = await productCollection.find({ productName: pn, company: trimS(item.company), ...notId(exceptId) }, CI).toArray();
      const cc = trimS(item.companyContact);
      return list.some((p) => !cc || !trimS(p.companyContact) || trimS(p.companyContact) === cc);
    };

    // company / customer: contactNumber ও businessNumber unique (খালি হলে চেক নয়)
    const partyDup = async (col, item, exceptId) => {
      const cn = trimS(item.contactNumber);
      const bn = trimS(item.businessNumber);
      if (cn && (await hasAny(col, { contactNumber: cn, ...notId(exceptId) }))) return 'contact number';
      if (bn && (await hasAny(col, { businessNumber: bn, ...notId(exceptId) }))) return 'business number';
      return '';
    };

    // (v1.13bd) একই নামের company / customer / user আগে থাকলে ফোন দেওয়া বাধ্যতামূলক (আলাদা করার জন্য)
    const PHONE_NEED_MSG = 'একই নামের আগে থেকেই আছে, তাই আলাদা করতে Phone number দিতে হবে!';
    const needPhone = async (col, nameField, phoneField, item, exceptId) => {
      const n = trimS(item[nameField]);
      if (!n || trimS(item[phoneField])) return false;
      return !!(await col.findOne({ [nameField]: n, ...notId(exceptId) }, { ...CI, projection: { _id: 1 } }));
    };

    const investmentDup = async (item) => {
      const t = item.accountType;
      if (t === 'Cash') return hasAny(investmentCollection, { accountType: 'Cash' });
      if (t === 'Bank') return hasAny(investmentCollection, { accountType: 'Bank', bankName: trimS(item.bankName), accountNumber: trimS(item.accountNumber) });
      if (t === 'Mobile Banking') return hasAny(investmentCollection, { accountType: 'Mobile Banking', accountName: trimS(item.accountName), accountNumber: trimS(item.accountNumber) });
      return false;
    };

    const productUsed = async (p) => {
      const name = p.productName;
      const company = p.company;
      const idStr = String(p._id);
      if (await hasAny(stockPurchaseCollection, { productName: name, company })) return true;
      if (await hasAny(purchaseCollection, { company, $or: [{ 'items.productName': name }, { 'freeItems.productName': name }] })) return true;
      const el = { $elemMatch: { productName: name, company } };
      if (await hasAny(salesCollection, { $or: [{ 'items.productId': idStr }, { 'freeItems.productId': idStr }, { items: el }, { freeItems: el }, { damageItems: el }, { returnItems: el }] })) return true;
      for (const col of [salesBulkReturnCollection, salesDamageCollection, damageReturnCollection, purchaseBulkReturnCollection, stockAdjustmentCollection]) {
        if (await hasAny(col, { 'items.productId': idStr })) return true;
      }
      return false;
    };

    const companyUsed = async (c) => {
      const name = c.businessName;
      const ph = c.contactNumber || '';
      const idStr = String(c._id);
      for (const [col, f] of [[purchaseCollection, 'phone'], [purchaseBulkReturnCollection, 'phone'], [damageReturnCollection, 'phone'], [stockAdjustmentCollection, 'phone'], [productCollection, 'companyContact']]) {
        if (await hasAny(col, { company: name, ...phoneCond(f, ph) })) return true;
      }
      return hasAny(PurchaseDuePaymentCollection, { $or: [{ companyId: idStr }, { company: name, ...phoneCond('companyContact', ph) }] });
    };

    const customerUsed = async (c) => {
      const name = c.businessName;
      const ph = c.contactNumber || '';
      const idStr = String(c._id);
      for (const [col, f] of [[salesCollection, 'phone'], [salesBulkReturnCollection, 'phone'], [salesDamageCollection, 'phone'], [SalesDuePaymentCollection, 'customerContact']]) {
        if (await hasAny(col, { $or: [{ customerId: idStr }, { customer: name, ...phoneCond(f, ph) }] })) return true;
      }
      return false;
    };

    const investmentUsed = async (inv) => {
      const t = inv.accountType;
      const q = { accountType: t };
      if (t === 'Bank') {
        if (inv.bankName) q.bankName = inv.bankName;
        if (inv.accountNumber) q.accountNumber = inv.accountNumber;
      } else if (t === 'Mobile Banking') {
        if (inv.accountName) q.accountName = inv.accountName;
        if (inv.accountNumber) q.accountNumber = inv.accountNumber;
      }
      for (const col of [incomeCollection, expenseCollection, routeExpenseCollection]) {
        if (await hasAny(col, q)) return true;
      }
      const tq = t === 'Cash'
        ? { $or: [{ transferFrom: 'Cash' }, { transferTo: 'Cash' }] }
        : inv.accountNumber
          ? { $or: [{ fromAccount: { $regex: escRe(inv.accountNumber) } }, { toAccount: { $regex: escRe(inv.accountNumber) } }] }
          : null;
      return tq ? hasAny(transferCollection, tq) : false;
    };

    // purchase এর পণ্য বিক্রি / return / damage / adjustment এ গেলে delete বন্ধ
    const purchaseLocked = async (p) => {
      if (Array.isArray(p.returnHistory) && p.returnHistory.length > 0) return 'return';
      const ids = (await stockPurchaseCollection.find({ purchaseId: String(p._id) }, { projection: { _id: 1 } }).toArray()).map((b) => String(b._id));
      if (!ids.length) return '';
      const q = { 'stockAllocations.batchId': { $in: ids } };
      if (await hasAny(salesCollection, q)) return 'sold';
      for (const col of [salesBulkReturnCollection, salesDamageCollection, stockAdjustmentCollection]) {
        if (await hasAny(col, q)) return 'used';
      }
      if (await hasAny(purchaseBulkReturnCollection, { ...q, purchaseId: { $ne: String(p._id) } })) return 'used';
      return '';
    };

    // ===== v1.13at: account balance guard (R7 #52), same rules as frontend fetchAccountBalance =====
    const abR2 = (n) => Math.round((Number(n) || 0) * 100) / 100;
    const abN = (v) => Number(v) || 0;
    const abKey = (i = {}) => `${i.accountName || i.bankName || 'Cash'}||${i.accountNumber || ''}||${i.accountBranch || ''}`;
    const abCat = (t = '') => {
      const s = String(t).toLowerCase();
      return s.includes('cash') ? 'cash' : s.includes('mobile') ? 'mobile' : s.includes('bank') ? 'bank' : 'others';
    };
    const abLabel = (a) => {
      if (a.accountType === 'Cash') return 'Cash';
      if (a.accountType === 'Mobile Banking') return `${a.accountName} (${a.accountNumber})`;
      if (a.accountType === 'Bank') return `${a.bankName} - ${a.accountNumber} (${a.accountBranch || 'Main'})`;
      return a.accountNumber || a.accountType;
    };
    const abResolve = (inv, type, label) => {
      if (label === 'Cash') {
        const c = inv.find((x) => abCat(x.accountType) === 'cash');
        return c ? abKey(c) : 'Cash||||';
      }
      const a = inv.find((x) => x.accountType === type && abLabel(x) === label);
      return a ? abKey(a) : null;
    };

    // target = account key (string) অথবা function(inv) যা key ফেরত দেয়
    const accountBalanceOf = async (target, excl = {}) => {
      const [inv, adj, inc, exp, rexp, tr, pur, bulk, stk, dmgRet, dueP, sales, sBulk, sDmg, sDue] = await Promise.all([
        investmentCollection.find().toArray(),
        adjustmentCollection.find().toArray(),
        incomeCollection.find().toArray(),
        expenseCollection.find().toArray(),
        routeExpenseCollection.find().toArray(),
        transferCollection.find().toArray(),
        purchaseCollection.find().toArray(),
        purchaseBulkReturnCollection.find().toArray(),
        stockPurchaseCollection.find().toArray(),
        damageReturnCollection.find().toArray(),
        PurchaseDuePaymentCollection.find().toArray(),
        salesCollection.find().toArray(),
        salesBulkReturnCollection.find().toArray(),
        salesDamageCollection.find().toArray(),
        SalesDuePaymentCollection.find().toArray(),
      ]);
      const key = typeof target === 'function' ? target(inv) : target;
      if (!key) return null;
      let bal = 0;
      const payOk = (p) => p && abN(p.amount) > 0 && p.method;

      inv.forEach((i) => {
        if (abKey(i) !== key) return;
        const rel = adj.filter((a) => String(a.adjustmentID) === String(i._id));
        const dep = rel.filter((a) => a.mode === 'Deposit').reduce((s, a) => s + abN(a.amount), 0);
        const wd = rel.filter((a) => a.mode === 'Withdraw').reduce((s, a) => s + abN(a.amount), 0);
        bal += abN(i.amount) + dep - wd;
      });
      inc.forEach((i) => { if (abKey(i) === key) bal += abN(i.amount); });
      exp.forEach((i) => { if (excl.expenseId && String(i._id) === String(excl.expenseId)) return; if (abKey(i) === key) bal -= abN(i.amount); });
      rexp.forEach((i) => { if (excl.routeExpenseId && String(i._id) === String(excl.routeExpenseId)) return; if (abKey(i) === key) bal -= abN(i.amount); });
      tr.forEach((t) => {
        if (excl.transferId && String(t._id) === String(excl.transferId)) return;
        const amt = abN(t.amount);
        if (abResolve(inv, t.transferFrom, t.fromAccount) === key) bal -= amt;
        if (abResolve(inv, t.transferTo, t.toAccount) === key) bal += amt;
      });

      pur.forEach((p) => {
        (p.returnHistory || []).forEach((r) => {
          const rp = r.payment;
          if (payOk(rp) && abKey(rp.account || {}) === key) bal += abN(rp.amount);
        });
        const paid = abN(p.paidAmount);
        if (!(paid > 0) || !p.paymentMethod) return;
        if (abKey(p.paymentAccount || {}) !== key) return;
        bal += abN(p.payableAmount) < 0 ? paid : -paid;
      });

      [...bulk, ...dmgRet].forEach((r) => {
        if (payOk(r.payment) && abKey(r.payment.account || {}) === key) bal += abR2(abN(r.payment.amount));
      });

      dueP.forEach((p) => {
        const amt = abN(p.amount);
        if (!(amt > 0) || !p.paymentMethod || abKey(p.paymentAccount || {}) !== key) return;
        const isGet = p.type === 'Get' || p.status === 'Get' || p.paymentAccount?.dueType === 'Get';
        bal += isGet ? amt : -amt;
      });

      sales.forEach((s) => {
        (s.returnHistory || []).forEach((r) => {
          if (payOk(r.payment) && abKey(r.payment.account || {}) === key) bal -= abN(r.payment.amount);
        });
        if (s.status !== 'Delivered') return;
        const paid = abN(s.paidAmount);
        if (!(paid > 0) || !s.paymentMethod || abKey(s.paymentAccount || {}) !== key) return;
        bal += abN(s.payableAmount) < 0 ? -paid : paid;
      });
      sBulk.forEach((r) => { if (payOk(r.payment) && abKey(r.payment.account || {}) === key) bal -= abN(r.payment.amount); });
      sDmg.forEach((d) => { if (d.customerId && payOk(d.payment) && abKey(d.payment.account || {}) === key) bal -= abN(d.payment.amount); });
      sDue.forEach((p) => {
        const amt = abN(p.amount);
        if (!(amt > 0) || !p.paymentMethod || abKey(p.paymentAccount || {}) !== key) return;
        const isPay = p.type === 'Pay' || p.status === 'Pay' || p.paymentAccount?.dueType === 'Pay';
        bal += isPay ? -amt : amt;
      });

      return abR2(bal);
    };

    app.use(async (req, res, next) => {
      if (req.method !== 'POST' && req.method !== 'PUT') return next();
      const m = req.path.match(/^\/(expense|routeExpense|transfer)(?:\/([^/]+))?$/);
      if (!m) return next();
      if (req.method === 'PUT' && !m[2]) return next();
      const b = req.body || {};
      const amount = Number(b.amount);
      if (!Number.isFinite(amount) || amount <= 0) return next(); // amount check আগের middleware এ আছে
      const db = tenantStore.getStore()?.dbName;
      if (!db) return next();

      const release0 = await acquireTenantLock(`acc:${db}`);
      let released = false;
      const release = () => { if (!released) { released = true; release0(); } };
      res.on('finish', release);
      res.on('close', release);
      try {
        const excl = {};
        let target;
        if (m[1] === 'transfer') {
          if (!b.transferFrom || !b.fromAccount) { release(); return res.status(400).send({ message: 'From account দিন!' }); }
          if (m[2]) excl.transferId = m[2];
          target = (inv) => abResolve(inv, b.transferFrom, b.fromAccount);
        } else {
          if (m[2]) excl[m[1] === 'expense' ? 'expenseId' : 'routeExpenseId'] = m[2];
          target = abKey(b);
        }
        const bal = await accountBalanceOf(target, excl);
        if (bal === null) { release(); return res.status(400).send({ message: 'Account পাওয়া যায়নি!' }); }
        if (amount > bal) {
          release();
          return res.status(400).send({ message: `এই account এ পর্যাপ্ত balance নেই! (আছে ৳${bal})` });
        }
        next();
      } catch (e) {
        release();
        next(e);
      }
    });

    // ===== v1.13au: account balance guard step 3 (adjustment, income, transfer: edit / delete) =====
    app.use(async (req, res, next) => {
      const m = req.path.match(/^\/(adjustment|income|transfer)(?:\/([^/]+))?$/);
      if (!m) return next();
      const kind = m[1];
      const id = m[2];
      if (req.method !== 'POST' && req.method !== 'PUT' && req.method !== 'DELETE') return next();
      if (req.method === 'POST' && kind !== 'adjustment') return next();
      if (req.method !== 'POST' && !(id && ObjectId.isValid(id))) return next();
      const db = tenantStore.getStore()?.dbName;
      if (!db) return next();

      // PUT /transfer এ আগের guard আগেই lock ধরে রেখেছে, তাই আবার lock নয় (নাহলে আটকে যাবে)
      const alreadyLocked = kind === 'transfer' && req.method === 'PUT';
      let release = () => { };
      if (!alreadyLocked) {
        const release0 = await acquireTenantLock(`acc:${db}`);
        let released = false;
        release = () => { if (!released) { released = true; release0(); } };
        res.on('finish', release);
        res.on('close', release);
      }
      const stop = (bal) => {
        release();
        return res.status(400).send({ message: `এটা করলে account এর balance মাইনাস হয়ে যাবে (এখন আছে ৳${bal}), তাই করা যাবে না!` });
      };
      try {
        const b = req.body || {};
        const eff = (mode, a) => (mode === 'Withdraw' ? -abN(a) : abN(a));

        if (kind === 'adjustment') {
          const old = id ? await adjustmentCollection.findOne({ _id: new ObjectId(id) }) : null;
          if (id && !old) return next();
          const invId = old ? old.adjustmentID : b.adjustmentID;
          if (!invId || !ObjectId.isValid(String(invId))) return next();
          const inv = await investmentCollection.findOne({ _id: new ObjectId(String(invId)) });
          if (!inv) return next();
          const bal = await accountBalanceOf(abKey(inv));
          const oldEff = old ? eff(old.mode, old.amount) : 0;
          let newEff = 0;
          if (req.method !== 'DELETE') {
            const mg = { ...(old || {}), ...b };
            newEff = eff(mg.mode, mg.amount);
          }
          if (newEff < oldEff && abR2(bal - oldEff + newEff) < 0) return stop(bal);
          return next();
        }

        if (kind === 'income') {
          const old = await incomeCollection.findOne({ _id: new ObjectId(id) });
          if (!old) return next();
          const oldKey = abKey(old);
          const oldAmt = abN(old.amount);
          let stays = 0;
          if (req.method === 'PUT') {
            const newKey = abKey({ ...old, ...b });
            if (newKey === oldKey) stays = abN(b.amount !== undefined ? b.amount : old.amount);
          }
          if (stays < oldAmt) {
            const bal = await accountBalanceOf(oldKey);
            if (abR2(bal - oldAmt + stays) < 0) return stop(bal);
          }
          return next();
        }

        // transfer: টাকা যে account এ এসেছিল (To) সেটা মাইনাস হবে কিনা (From side আগের guard এ আছে)
        const old = await transferCollection.findOne({ _id: new ObjectId(id) });
        if (!old) return next();
        const inv = await investmentCollection.find().toArray();
        const oldTo = abResolve(inv, old.transferTo, old.toAccount);
        if (!oldTo) return next();
        const oldAmt = abN(old.amount);
        let stays = 0;
        if (req.method === 'PUT') {
          const nTo = abResolve(inv, b.transferTo !== undefined ? b.transferTo : old.transferTo, b.toAccount !== undefined ? b.toAccount : old.toAccount);
          if (nTo === oldTo) stays = abN(b.amount !== undefined ? b.amount : old.amount);
        }
        if (stays < oldAmt) {
          const bal = await accountBalanceOf(oldTo);
          if (abR2(bal - oldAmt + stays) < 0) return stop(bal);
        }
        return next();
      } catch (e) {
        release();
        next(e);
      }
    });

    // transfer related api

    app.get('/transfer', async (req, res) => {
      const result = await transferCollection.find().toArray();
      res.send(result);
    });

    app.post('/transfer', async (req, res) => {
      const item = req.body;
      const result = await transferCollection.insertOne(item);
      res.send(result);
    });

    app.put('/transfer/:id', async (req, res) => {
      try {
        const { id } = req.params;
        const { _id: _ignoreId, createdAt: _ignoreCreated, ...updatedData } = req.body;

        const result = await transferCollection.updateOne(
          { _id: new ObjectId(id) },
          { $set: updatedData }
        );

        if (result.matchedCount === 0) {
          return res.status(404).json({ error: 'Transfer record not found' });
        }

        res.status(200).json({ message: 'Transfer updated successfully' });
      } catch (error) {
        console.error('Error updating transfer:', error);
        res.status(500).json({ error: 'Internal Server Error' });
      }
    });

    app.delete('/transfer/:id', async (req, res) => {
      const id = req.params.id;
      const query = { _id: new ObjectId(id) };
      const result = await transferCollection.deleteOne(query);
      res.send(result);
    });




    // route expense related api


    app.get('/routeExpense', async (req, res) => {
      const result = await routeExpenseCollection.find().toArray();
      res.send(result);
    });

    app.post('/routeExpense', async (req, res) => {
      const item = req.body;
      const result = await routeExpenseCollection.insertOne(item);
      res.send(result);
    });

    app.delete('/routeExpense/:id', async (req, res) => {
      const id = req.params.id;
      const query = { _id: new ObjectId(id) };
      const result = await routeExpenseCollection.deleteOne(query);
      res.send(result);
    });

    app.put('/routeExpense/:id', async (req, res) => {
      try {
        const { id } = req.params;
        const updatedData = req.body;

        const result = await routeExpenseCollection.updateOne(
          { _id: new ObjectId(id) },
          { $set: updatedData }
        );

        if (result.matchedCount === 0) {
          return res.status(404).json({ error: 'Route Expense record not found' });
        }

        res.status(200).json({ message: 'Route Expense updated successfully' });
      } catch (error) {
        console.error('Error updating route expense:', error);
        res.status(500).json({ error: 'Internal Server Error' });
      }
    });




    // income related api

    app.get('/income', async (req, res) => {
      const result = await incomeCollection.find().toArray();
      res.send(result);
    });

    app.post('/income', async (req, res) => {
      const item = req.body;
      const result = await incomeCollection.insertOne(item);
      res.send(result);
    });

    app.delete('/income/:id', async (req, res) => {
      const id = req.params.id;
      const query = { _id: new ObjectId(id) };
      const result = await incomeCollection.deleteOne(query);
      res.send(result);
    });

    app.put('/income/:id', async (req, res) => {
      try {
        const { id } = req.params;
        const updatedData = req.body;

        const result = await incomeCollection.updateOne(
          { _id: new ObjectId(id) },
          { $set: updatedData }
        );

        if (result.matchedCount === 0) {
          return res.status(404).json({ error: 'Income record not found' });
        }

        res.status(200).json({ message: 'Income updated successfully' });
      } catch (error) {
        console.error('Error updating income:', error);
        res.status(500).json({ error: 'Internal Server Error' });
      }
    })



    // expense related api


    app.get('/expense', async (req, res) => {
      const result = await expenseCollection.find().toArray();
      res.send(result);
    });

    app.post('/expense', async (req, res) => {
      const item = req.body;
      const result = await expenseCollection.insertOne(item);
      res.send(result);
    });

    app.delete('/expense/:id', async (req, res) => {
      const id = req.params.id;
      const query = { _id: new ObjectId(id) };
      const result = await expenseCollection.deleteOne(query);
      res.send(result);
    });

    app.put('/expense/:id', async (req, res) => {
      try {
        const { id } = req.params;
        const updatedData = req.body;

        const result = await expenseCollection.updateOne(
          { _id: new ObjectId(id) },
          { $set: updatedData }
        );

        if (result.matchedCount === 0) {
          return res.status(404).json({ error: 'Expense record not found' });
        }

        res.status(200).json({ message: 'Expense updated successfully' });
      } catch (error) {
        console.error('Error updating expense:', error);
        res.status(500).json({ error: 'Internal Server Error' });
      }
    });






    // Investment related APIs

    app.get('/investment', async (req, res) => {
      try {
        const result = await investmentCollection.find().toArray();
        res.send(result);
      } catch (error) {
        res.status(500).send({ error: 'Failed to fetch investments' });
      }
    });


    app.post('/investment', async (req, res) => {
      try {
        const item = req.body;
        if (await investmentDup(item)) {
          return res.status(400).send({ message: item.accountType === 'Cash' ? 'Cash account আগে থেকেই আছে!' : 'এই account আগে থেকেই আছে!' });
        }
        const result = await investmentCollection.insertOne(item);
        res.send(result);
      } catch (error) {
        res.status(500).send({ error: 'Failed to add investment' });
      }
    });


    app.put('/investment/:id', async (req, res) => {
      res.status(403).json({ message: 'Investment edit kora jabe na. Shudhu delete kora jabe.' });
    });


    // ===== v1.13av: P1-6 master data validation (company / customer / product) =====
    const vNumBad = (v) => {
      if (v === undefined || v === null || v === '') return false;
      const n = typeof v === 'number' ? v : typeof v === 'string' ? Number(v) : NaN;
      return !Number.isFinite(n) || n < 0 || n > 1e12;
    };
    const vStrBad = (v, max) => v !== undefined && v !== null && (typeof v !== 'string' || v.length > max);
    app.use((req, res, next) => {
      if (req.method !== 'POST' && req.method !== 'PUT') return next();
      const m = req.path.match(/^\/(company|customer|product)(?:\/[^/]+)?$/);
      if (!m) return next();
      const k = m[1];
      const b = req.body || {};
      const bad = (message) => res.status(400).send({ message });
      const nameF = k === 'product' ? 'productName' : 'businessName';
      if (req.method === 'POST' || b[nameF] !== undefined) {
        if (typeof b[nameF] !== 'string' || !b[nameF].trim() || b[nameF].length > 200) {
          return bad('নাম দিন (সর্বোচ্চ ২০০ অক্ষর)!');
        }
      }
      const S = k === 'product'
        ? { company: 150, companyContact: 30, sku: 100, category: 100, note: 1000, unit: 50, parentUnit: 50, subUnit: 50 }
        : { contactNumber: 30, email: 150, contactName: 100, businessNumber: 50, address: 300, note: 1000, route: 150, openingBalanceType: 10 };
      for (const f of Object.keys(S)) {
        if (vStrBad(b[f], S[f])) return bad(`${f} সঠিক নয় বা অনেক বড়!`);
      }
      const N = k === 'product'
        ? ['alertQuantity', 'purchasePrice', 'sellingPrice', 'mrp', 'pcsOfUnit', 'parentQty', 'subUnitQty', 'freeProductPcsQty', 'freeProductSubQty']
        : k === 'customer' ? ['openingBalance', 'creditLimit'] : ['openingBalance'];
      for (const f of N) {
        if (vNumBad(b[f])) return bad(`${f} সঠিক নয়! শূন্য বা তার বেশি একটা সংখ্যা দিন।`);
      }
      next();
    });

    // ===== v1.13av: P1-8 investment account এ টাকার লেনদেন আছে কিনা =====
    const investmentPaymentUsed = async (inv) => {
      const key = abKey(inv);
      const hit = (acc) => !!acc && abKey(acc) === key;
      const pj = { paymentAccount: 1, paidAmount: 1, 'returnHistory.payment': 1 };
      for (const col of [purchaseCollection, salesCollection]) {
        const list = await col.find({}, { projection: pj }).toArray();
        for (const d of list) {
          if (abN(d.paidAmount) > 0 && hit(d.paymentAccount)) return true;
          if ((d.returnHistory || []).some((r) => abN(r.payment?.amount) > 0 && hit(r.payment?.account))) return true;
        }
      }
      for (const col of [purchaseBulkReturnCollection, damageReturnCollection, salesBulkReturnCollection, salesDamageCollection]) {
        const list = await col.find({ 'payment.amount': { $exists: true } }, { projection: { payment: 1 } }).toArray();
        if (list.some((d) => abN(d.payment?.amount) > 0 && hit(d.payment?.account))) return true;
      }
      for (const col of [PurchaseDuePaymentCollection, SalesDuePaymentCollection]) {
        const list = await col.find({}, { projection: { paymentAccount: 1 } }).toArray();
        if (list.some((d) => hit(d.paymentAccount))) return true;
      }
      return false;
    };

    app.delete('/investment/:id', async (req, res) => {
      try {
        const id = req.params.id;
        const query = { _id: new ObjectId(id) };
        const delInv = await investmentCollection.findOne(query);
        if (delInv && (await investmentPaymentUsed(delInv))) {
          return res.status(400).send({ message: 'এই account দিয়ে purchase / sales / due payment / return এর টাকা লেনদেন হয়েছে, তাই delete করা যাবে না!' });
        }
        if (delInv && (await investmentUsed(delInv))) {
          return res.status(400).send({ message: 'এই account এ income / expense / transfer আছে, তাই delete করা যাবে না!' });
        }
        const result = await investmentCollection.deleteOne(query);
        await adjustmentCollection.deleteMany({ adjustmentID: id });
        res.send(result);
      } catch (error) {
        res.status(500).send({ error: 'Failed to delete investment' });
      }
    });



    // adjustment related api

    app.get('/adjustment', async (req, res) => {
      try {
        const result = await adjustmentCollection.find().toArray();
        res.send(result);
      } catch (error) {
        res.status(500).send({ error: 'Failed to fetch adjustments' });
      }
    });

    // নির্দিষ্ট investment-এর adjustment history আনার জন্য (investmentId দিয়ে filter)
    app.get('/adjustment/:investmentId', async (req, res) => {
      try {
        const investmentId = req.params.investmentId;
        const result = await adjustmentCollection
          .find({ adjustmentID: investmentId })
          .toArray();
        res.send(result);
      } catch (error) {
        res.status(500).send({ error: 'Failed to fetch adjustment history' });
      }
    });

    app.post('/adjustment', async (req, res) => {
      try {
        const item = req.body;
        const result = await adjustmentCollection.insertOne(item);
        res.send(result);
      } catch (error) {
        res.status(500).send({ error: 'Failed to add adjustment' });
      }
    });

    app.put('/adjustment/:id', async (req, res) => {
      try {
        const { id } = req.params;
        const { _id: _ignoreId, createdAt: _ignoreCreated, ...updatedData } = req.body;

        const result = await adjustmentCollection.updateOne(
          { _id: new ObjectId(id) },
          { $set: updatedData }
        );

        if (result.matchedCount === 0) {
          return res.status(404).json({ error: 'Adjustment record not found' });
        }

        res.status(200).json({ message: 'Adjustment updated successfully' });
      } catch (error) {
        console.error('Error updating adjustment:', error);
        res.status(500).json({ error: 'Internal Server Error' });
      }
    });

    app.delete('/adjustment/:id', async (req, res) => {
      try {
        const id = req.params.id;
        const query = { _id: new ObjectId(id) };
        const result = await adjustmentCollection.deleteOne(query);
        res.send(result);
      } catch (error) {
        res.status(500).send({ error: 'Failed to delete adjustment' });
      }
    });


    // user related api

    // --- User Routes (Node.js & Express) ---

    // Get all users
    app.get('/user', async (req, res) => {
      try {
        const hidePerm = req.staff && !(req.staff.permissions?.user_assign || []).includes('get');
        const list = await userCollection
          .find({}, { projection: hidePerm ? { password: 0, passwordHash: 0, permissions: 0 } : { password: 0, passwordHash: 0 } })
          .toArray();
        // sessionId কখনো পাঠানো হয় না, শুধু login yes / no
        const result = list.map(({ sessionId, sessions, ...u }) => ({ ...u, login: sessionId ? 'yes' : 'no' }));
        res.send(result);
      } catch (error) {
        res.status(500).send({ error: 'Failed to fetch users' });
      }
    });

    // Add new user (POST)
    app.post('/user', async (req, res) => {
      try {
        const user = req.body;
        const limit = Number.isInteger(req.client?.userLimit) && req.client.userLimit >= 1 ? req.client.userLimit : 10;
        const staffCount = await userCollection.countDocuments({});
        if (staffCount + 1 >= limit) {
          return res.status(400).send({ message: `User limit reached (${limit} including you). Delete a user or ask admin to increase the limit.` });
        }
        // আপনি চাইলে এখানে পাসওয়ার্ড হাশ করে নিতে পারেন
        const built = await buildUserDoc(user, { requirePassword: true });
        if (built.error) return res.status(400).send({ message: built.error });
        const result = await userCollection.insertOne({
          ...built.doc,
          passwordHash: built.passwordHash,
          createdAt: new Date().toLocaleString('en-GB', { timeZone: 'Asia/Dhaka', hour12: true }),
        });
        res.send(result);
      } catch (error) {
        res.status(500).send({ error: 'Failed to create user' });
      }
    });

    // Update a user (PUT)
    app.put('/user/:id', async (req, res) => {
      try {
        const { id } = req.params;
        const { _id: _ignoreId, createdAt: _ignoreCreated, ...updatedData } = req.body;

        if (!ObjectId.isValid(id)) return res.status(404).json({ error: 'User record not found' });
        const existing = await userCollection.findOne({ _id: new ObjectId(id) });
        if (!existing) return res.status(404).json({ error: 'User record not found' });

        const built = await buildUserDoc(updatedData, { requirePassword: false, excludeId: existing._id });
        if (built.error) return res.status(400).json({ message: built.error });

        const setDoc = { ...built.doc };
        const unsetDoc = {};
        if (built.passwordHash) {
          // dealer নতুন password দিলে: নতুন hash + পুরোনো session বন্ধ
          setDoc.passwordHash = built.passwordHash;
          setDoc.passwordChangedAt = new Date();
          unsetDoc.password = '';
          unsetDoc.sessionId = '';
        } else if (!existing.passwordHash && typeof existing.password === 'string' && existing.password) {
          // আগের plain password থাকলে edit এর সময়ই hash এ রূপান্তর
          setDoc.passwordHash = await hashPassword(existing.password);
          unsetDoc.password = '';
        }
        if (existing.isActive !== setDoc.isActive) { setDoc.statusChangedAt = new Date(); setDoc.statusChangedBy = req.staff ? req.staff.name : (req.imp ? `admin:${req.imp}` : 'dealer'); }
        if ((!setDoc.isActive || built.passwordHash) && existing.sessionId) {
          setDoc.lastLogoutAt = new Date();
          setDoc.lastLogoutReason = !setDoc.isActive ? 'inactive' : 'password_reset';
          logLogin(req.client.dbName, req, { userType: 'staff', userKey: String(existing._id), userId: String(existing._id), name: existing.name, email: existing.email, event: 'logout', reason: setDoc.lastLogoutReason, by: req.staff ? req.staff.name : (req.imp ? `admin:${req.imp}` : 'dealer') });
        }
        if (!setDoc.isActive) unsetDoc.sessionId = '';

        const updateDoc = { $set: setDoc };
        if (Object.keys(unsetDoc).length > 0) updateDoc.$unset = unsetDoc;
        const result = await userCollection.updateOne({ _id: existing._id }, updateDoc);
        await syncUserRename(existing, setDoc);

        if (result.matchedCount === 0) {
          return res.status(404).json({ error: 'User record not found' });
        }

        res.status(200).json({ message: 'User updated successfully' });
      } catch (error) {
        console.error('Error updating user:', error);
        res.status(500).json({ error: 'Internal Server Error' });
      }
    });

    // user (staff) কে force logout
    app.patch('/user/:id/logout', async (req, res) => {
      try {
        const { id } = req.params;
        if (!ObjectId.isValid(id)) return res.status(404).send({ message: 'User not found' });
        const tgt = await userCollection.findOne({ _id: new ObjectId(id) }, { projection: { name: 1, email: 1, sessionId: 1 } });
        const r = await userCollection.updateOne({ _id: new ObjectId(id) }, { $unset: { sessionId: '' }, $set: { lastLogoutAt: new Date(), lastLogoutReason: 'force_dealer' } });
        if (tgt && tgt.sessionId) logLogin(req.client.dbName, req, { userType: 'staff', userKey: String(tgt._id), userId: String(tgt._id), name: tgt.name, email: tgt.email, event: 'logout', reason: 'force_dealer', by: req.staff ? req.staff.name : (req.imp ? `admin:${req.imp}` : 'dealer') });
        if (!r.matchedCount) return res.status(404).send({ message: 'User not found' });
        res.send({ success: true });
      } catch (error) {
        res.status(500).send({ message: 'Failed to logout user' });
      }
    });

    // Delete user
    // SR কে company assign (শুধু role SR)
    app.patch('/user/:id/companies', async (req, res) => {
      try {
        const { id } = req.params;
        if (!ObjectId.isValid(id)) return res.status(404).send({ message: 'User not found' });
        const u = await userCollection.findOne({ _id: new ObjectId(id) }, { projection: { role: 1 } });
        if (!u) return res.status(404).send({ message: 'User not found' });
        if (String(u.role || '').trim().toLowerCase() !== 'sr') {
          return res.status(400).send({ message: 'শুধু SR এর জন্য company assign করা যায়!' });
        }
        const raw = Array.isArray(req.body?.assignedCompanies) ? req.body.assignedCompanies.slice(0, 3000) : [];
        const allCompanies = await companyCollection.find().toArray();
        const keyOfC = (n, p) => `${String(n || '').trim().toLowerCase()}|${String(p || '').trim()}`;
        const real = new Map(allCompanies.map((c) => [keyOfC(c.businessName, c.contactNumber), c]));
        const seen = new Set();
        const list = [];
        for (const c of raw) {
          const k = keyOfC(c?.businessName, c?.contactNumber);
          const found = real.get(k);
          if (!found || seen.has(k)) continue;
          seen.add(k);
          list.push({
            companyId: String(found._id),
            businessName: found.businessName,
            contactNumber: found.contactNumber || '',
          });
        }
        await userCollection.updateOne(
          { _id: u._id },
          { $set: { assignedCompanies: list, assignedCompaniesAt: new Date() } }
        );
        res.send({ success: true, assignedCompanies: list });
      } catch (error) {
        res.status(500).send({ message: 'Failed to assign company' });
      }
    });

    app.delete('/user/:id', async (req, res) => {
      try {
        const id = req.params.id;
        const query = { _id: new ObjectId(id) };
        const result = await userCollection.deleteOne(query);
        res.send(result);
      } catch (error) {
        res.status(500).send({ error: 'Failed to delete user' });
      }
    });




    // userRole related api

    // ১. সকল ইউজার রোল ফেচ করা (GET)
    app.get('/userRole', async (req, res) => {
      await ensureFixedRoles();
      const list = await userRoleCollection.find().toArray();
      const result = list.map((r) => ({ ...r, fixed: isFixedRole(r.role) }));
      res.send(result);
    });

    // ২. নতুন ইউজার রোল যোগ করা (POST)
    app.post('/userRole', async (req, res) => {
      const item = req.body;
      const roleName = typeof item.role === 'string' ? item.role.trim() : '';
      if (roleName.length < 2 || roleName.length > 50) {
        return res.status(400).send({ message: 'Role name must be 2-50 characters!' });
      }
      if (isReservedRole(roleName)) return res.status(400).send({ message: '"Super Admin" নামে role বানানো যাবে না!' });
      await ensureFixedRoles();
      const roleDup = await userRoleCollection.findOne({ role: roleName }, CI);
      if (roleDup) return res.status(400).send({ message: 'This role already exists!' });
      const result = await userRoleCollection.insertOne({ role: roleName, createdAt: new Date().toISOString() });
      res.send(result);
    });

    app.put('/userRole/:id', async (req, res) => {
      try {
        const { id } = req.params;
        const { _id: _ignoreId, createdAt: _ignoreCreated, ...updatedData } = req.body;

        const roleName = typeof updatedData.role === 'string' ? updatedData.role.trim() : '';
        if (roleName.length < 2 || roleName.length > 50) {
          return res.status(400).json({ message: 'Role name must be 2-50 characters!' });
        }
        if (!ObjectId.isValid(id)) return res.status(404).json({ error: 'Role record not found' });
        const existingRole = await userRoleCollection.findOne({ _id: new ObjectId(id) });
        if (!existingRole) return res.status(404).json({ error: 'Role record not found' });

        if (isFixedRole(existingRole.role)) return res.status(403).json({ message: 'SR ও Delivery Man fixed role, edit করা যাবে না!' });
        if (isFixedRole(roleName)) return res.status(400).json({ message: 'This role already exists!' });
        if (isReservedRole(roleName)) return res.status(400).json({ message: '"Super Admin" নামে role বানানো যাবে না!' });
        const roleDup = await userRoleCollection.findOne({ role: roleName, _id: { $ne: existingRole._id } }, CI);
        if (roleDup) return res.status(400).json({ message: 'This role already exists!' });

        const result = await userRoleCollection.updateOne(
          { _id: existingRole._id },
          { $set: { role: roleName } }
        );
        // role এর নাম বদলালে ওই role এর সব user এর role ও বদলে যাবে
        if (existingRole.role && existingRole.role !== roleName) {
          await userCollection.updateMany({ role: existingRole.role }, { $set: { role: roleName } });
          await syncSafe('sales.createdByRole', () => salesCollection.updateMany({ createdByRole: existingRole.role }, { $set: { createdByRole: roleName } }));
          await syncSafe('sales.collectedByRole', () =>
            salesCollection.updateMany(
              { 'returnHistory.collectedByRole': existingRole.role },
              { $set: { 'returnHistory.$[r].collectedByRole': roleName } },
              { arrayFilters: [{ 'r.collectedByRole': existingRole.role }] }
            )
          );
        }

        if (result.matchedCount === 0) {
          return res.status(404).json({ error: 'Role record not found' });
        }

        res.status(200).json({ message: 'Role updated successfully' });
      } catch (error) {
        console.error('Error updating role:', error);
        res.status(500).json({ error: 'Internal Server Error' });
      }
    });

    // ৪. ইউজার রোল ডিলিট করা (DELETE)
    app.delete('/userRole/:id', async (req, res) => {
      const id = req.params.id;
      const query = { _id: new ObjectId(id) };
      const roleToDelete = await userRoleCollection.findOne(query);
      if (roleToDelete && isFixedRole(roleToDelete.role)) {
        return res.status(403).send({ message: 'SR ও Delivery Man fixed role, delete করা যাবে না!' });
      }
      if (roleToDelete?.role) {
        const inUse = await userCollection.countDocuments({ role: roleToDelete.role });
        if (inUse > 0) {
          return res.status(400).send({ message: `This role is used by ${inUse} user(s). Change or delete those users first.` });
        }
      }
      const result = await userRoleCollection.deleteOne(query);
      res.send(result);
    });






    // ===== Rename Sync (v1.13a): company / customer / product এর নাম বা ফোন বদলালে পুরনো সব record এও বদলে যাবে =====
    const syncSafe = async (label, fn) => {
      try { await fn(); } catch (e) { console.error('renameSync failed:', label, e.message); }
    };
    const phoneOr = (field, phone) => ({ $or: [{ [field]: phone }, { [field]: { $in: ['', null] } }] });
    // array এর ভেতরের element এর field বদলায় (arrQ = খোঁজার path, arrU = বদলানোর path)
    const arrSet = (label, col, arrQ, arrU, qField, qVal, setField, setVal, extra, elemCond) =>
      syncSafe(label, () => col.updateMany(
        { [`${arrQ}.${qField}`]: qVal, ...(extra || {}) },
        { $set: { [`${arrU}.$[e].${setField}`]: setVal } },
        { arrayFilters: [elemCond || { [`e.${qField}`]: qVal }] }
      ));
    const SIMPLE_ITEMS = [['items', 'items']];
    const PUR_ARRS = [
      ['items', 'items'], ['freeItems', 'freeItems'], ['returnItems', 'returnItems'], ['damageItems', 'damageItems'],
      ['orderSnapshot.items', 'orderSnapshot.items'], ['orderSnapshot.freeItems', 'orderSnapshot.freeItems'],
      ['returnHistory.items', 'returnHistory.$[].items'], ['returnHistory.freeItems', 'returnHistory.$[].freeItems'],
    ];
    const SALE_ARRS = [
      ['items', 'items'], ['freeItems', 'freeItems'], ['damageItems', 'damageItems'], ['returnItems', 'returnItems'],
      ['orderSnapshot.items', 'orderSnapshot.items'], ['orderSnapshot.freeItems', 'orderSnapshot.freeItems'],
      ['orderSnapshot.damageItems', 'orderSnapshot.damageItems'], ['orderSnapshot.returnItems', 'orderSnapshot.returnItems'],
      ['returnHistory.items', 'returnHistory.$[].items'], ['returnHistory.freeItems', 'returnHistory.$[].freeItems'],
    ];

    const syncCompanyRename = async (cid, oldC, body) => {
      const oldName = oldC.businessName;
      const oldPhone = oldC.contactNumber || '';
      const newName = body.businessName !== undefined ? body.businessName : oldName;
      const newPhone = body.contactNumber !== undefined ? body.contactNumber : oldPhone;
      if (oldName === newName && oldPhone === newPhone) return;
      const idStr = String(cid);
      const sameNameOther = (await companyCollection.countDocuments({ _id: { $ne: oldC._id }, businessName: oldName })) > 0;

      // নাম + ফোন দুটোই থাকে এমন collection
      const T = [
        ['purchase', purchaseCollection, 'company', 'phone', null],
        ['purchaseBulkReturn', purchaseBulkReturnCollection, 'company', 'phone', null],
        ['damageReturn', damageReturnCollection, 'company', 'phone', null],
        ['stockAdjustment', stockAdjustmentCollection, 'company', 'phone', null],
        ['purchaseDue', PurchaseDuePaymentCollection, 'company', 'companyContact', 'companyId'],
        ['product', productCollection, 'company', 'companyContact', null],
        ['stockBatch', stockPurchaseCollection, 'company', 'companyContact', null],
      ];
      for (const [label, col, nf, pf, idf] of T) {
        const byName = { [nf]: oldName, ...phoneOr(pf, oldPhone) };
        await syncSafe(label, () =>
          col.updateMany(idf ? { $or: [{ [idf]: idStr }, byName] } : byName, { $set: { [nf]: newName, [pf]: newPhone } })
        );
      }

      // SR এর assigned company
      await syncSafe('assignedCompanies', () =>
        userCollection.updateMany(
          { 'assignedCompanies.companyId': idStr },
          { $set: { 'assignedCompanies.$[c].businessName': newName, 'assignedCompanies.$[c].contactNumber': newPhone } },
          { arrayFilters: [{ 'c.companyId': idStr }] }
        )
      );

      // item array এর company + companyContact (নাম ও ফোন দুটোই মিললে, তাই একই নামের অন্য company ছোঁয়া হয় না)
      if (oldPhone) {
        const ITEMCOMP = [
          ['purchase', purchaseCollection, [['freeItems', 'freeItems'], ['returnItems', 'returnItems'], ['damageItems', 'damageItems'], ['orderSnapshot.freeItems', 'orderSnapshot.freeItems']]],
          ['purchaseBulkReturn', purchaseBulkReturnCollection, SIMPLE_ITEMS],
          ['damageReturn', damageReturnCollection, SIMPLE_ITEMS],
          ['stockAdjustment', stockAdjustmentCollection, SIMPLE_ITEMS],
          ['salesBulkReturn', salesBulkReturnCollection, SIMPLE_ITEMS],
          ['salesDamage', salesDamageCollection, SIMPLE_ITEMS],
          ['sales', salesCollection, SALE_ARRS.filter(([q]) => !q.startsWith('returnHistory'))],
        ];
        for (const [label, col, arrs] of ITEMCOMP) {
          for (const [q, u] of arrs) {
            await syncSafe(`${label}.${q}.companyContact`, () =>
              col.updateMany(
                { [`${q}.company`]: oldName, [`${q}.companyContact`]: oldPhone },
                { $set: { [`${u}.$[e].company`]: newName, [`${u}.$[e].companyContact`]: newPhone } },
                { arrayFilters: [{ 'e.company': oldName, 'e.companyContact': oldPhone }] }
              )
            );
          }
        }
      }

      // শুধু নাম থাকে এমন জায়গা (একই নামের অন্য company থাকলে ভুল হওয়ার ভয়ে বাদ)
      if (!sameNameOther && oldName !== newName) {
        for (const [label, col] of [['stockBatch', stockPurchaseCollection], ['salesDamage', salesDamageCollection]]) {
          await syncSafe(label, () => col.updateMany({ company: oldName }, { $set: { company: newName } }));
        }
        const COMP = [
          ['sales', salesCollection, SALE_ARRS.filter(([q]) => !q.startsWith('returnHistory'))],
          ['purchase', purchaseCollection, [['freeItems', 'freeItems'], ['returnItems', 'returnItems'], ['damageItems', 'damageItems'], ['orderSnapshot.freeItems', 'orderSnapshot.freeItems']]],
          ['salesBulkReturn', salesBulkReturnCollection, SIMPLE_ITEMS],
          ['salesDamage', salesDamageCollection, SIMPLE_ITEMS],
          ['damageReturn', damageReturnCollection, SIMPLE_ITEMS],
        ];
        for (const [label, col, arrs] of COMP) {
          for (const [q, u] of arrs) await arrSet(`${label}.${q}.company`, col, q, u, 'company', oldName, 'company', newName);
        }
      }
    };

    const syncCustomerRename = async (cid, oldC, body) => {
      const oldName = oldC.businessName;
      const oldPhone = oldC.contactNumber || '';
      const newName = body.businessName !== undefined ? body.businessName : oldName;
      const newPhone = body.contactNumber !== undefined ? body.contactNumber : oldPhone;
      if (oldName === newName && oldPhone === newPhone) return;
      const idStr = String(cid);
      const T = [
        ['sales', salesCollection, 'phone'],
        ['salesBulkReturn', salesBulkReturnCollection, 'phone'],
        ['salesDamage', salesDamageCollection, 'phone'],
        ['salesDue', SalesDuePaymentCollection, 'customerContact'],
      ];
      for (const [label, col, pf] of T) {
        const byName = { customer: oldName, ...phoneOr(pf, oldPhone) };
        await syncSafe(label, () =>
          col.updateMany({ $or: [{ customerId: idStr }, byName] }, { $set: { customer: newName, [pf]: newPhone } })
        );
      }
    };

    const syncProductRename = async (pid, oldP, body) => {
      const oldName = oldP.productName;
      const newName = body.productName !== undefined ? body.productName : oldName;
      if (!oldName || oldName === newName) return;
      const company = oldP.company;
      const idStr = String(pid);

      await syncSafe('stockBatch', () =>
        stockPurchaseCollection.updateMany({ productName: oldName, company }, { $set: { productName: newName } })
      );

      // purchase দিকের docs: company দিয়ে আলাদা করা
      const PURSIDE = [
        ['purchase', purchaseCollection, PUR_ARRS],
        ['purchaseBulkReturn', purchaseBulkReturnCollection, SIMPLE_ITEMS],
        ['damageReturn', damageReturnCollection, SIMPLE_ITEMS],
        ['stockAdjustment', stockAdjustmentCollection, SIMPLE_ITEMS],
      ];
      for (const [label, col, arrs] of PURSIDE) {
        for (const [q, u] of arrs) await arrSet(`${label}.${q}.productName`, col, q, u, 'productName', oldName, 'productName', newName, { company });
      }

      // sales দিকের docs: productId অথবা company মিললে
      const elemCond = { 'e.productName': oldName, $or: [{ 'e.productId': idStr }, { 'e.company': company }] };
      const SALESIDE = [
        ['sales', salesCollection, SALE_ARRS],
        ['salesBulkReturn', salesBulkReturnCollection, SIMPLE_ITEMS],
        ['salesDamage', salesDamageCollection, SIMPLE_ITEMS],
      ];
      for (const [label, col, arrs] of SALESIDE) {
        for (const [q, u] of arrs) await arrSet(`${label}.${q}.productName`, col, q, u, 'productName', oldName, 'productName', newName, null, elemCond);
      }
    };

    // ===== User Rename Sync (v1.13b): staff এর নাম / role বদলালে পুরনো record এও বদলে যায় =====
    const syncUserRename = async (oldU, newDoc) => {
      const oldName = oldU.name;
      const newName = newDoc.name !== undefined ? newDoc.name : oldName;
      const oldRole = oldU.role;
      const newRole = newDoc.role !== undefined ? newDoc.role : oldRole;
      if (oldName === newName && oldRole === newRole && (newDoc.phone === undefined || String(newDoc.phone || '') === String(oldU.phone || ''))) return;
      const id = String(oldU._id);

      // sales: SR / Delivered By / Created By
      await syncSafe('sales.sr', () => salesCollection.updateMany({ srId: id }, { $set: { sr: newName } }));
      await syncSafe('sales.deliveredBy', () => salesCollection.updateMany({ deliveredById: id }, { $set: { deliveredBy: newName } }));
      await syncSafe('sales.createdBy', () =>
        salesCollection.updateMany({ createdById: id }, { $set: { createdBy: newName, createdByRole: newRole } })
      );
      // sales return এর Collected By
      await syncSafe('sales.returnHistory.collectedBy', () =>
        salesCollection.updateMany(
          { 'returnHistory.collectedById': id },
          { $set: { 'returnHistory.$[r].collectedBy': newName, 'returnHistory.$[r].collectedByRole': newRole } },
          { arrayFilters: [{ 'r.collectedById': id }] }
        )
      );
      // bulk return / damage এর Collected By
      for (const [label, col] of [['salesBulkReturn', salesBulkReturnCollection], ['salesDamage', salesDamageCollection]]) {
        await syncSafe(`${label}.collectedBy`, () => col.updateMany({ collectedById: id }, { $set: { collectedBy: newName } }));
      }
      // sales due payment
      await syncSafe('salesDue.sr', () => SalesDuePaymentCollection.updateMany({ srId: id }, { $set: { sr: newName } }));
      await syncSafe('salesDue.deliveredBy', () => SalesDuePaymentCollection.updateMany({ deliveredById: id }, { $set: { deliveredBy: newName } }));
      await syncSafe('salesDue.collectedBy', () => SalesDuePaymentCollection.updateMany({ collectedById: id }, { $set: { collectedBy: newName, collectedByRole: newRole } }));
      // SR target
      await syncSafe('srTarget', () => SalesSrTargetCollection.updateMany({ srId: id }, { $set: { sr: newName } }));

      await syncSafe('routeExpense.deliveredById', () =>
        routeExpenseCollection.updateMany({ deliveredById: id }, { $set: { deliveredBy: newName, deliveredByPhone: newDoc.phone !== undefined ? newDoc.phone : (oldU.phone || '') } })
      );
      // route expense (এখানে id নেই, শুধু নাম; একই নামের অন্য user থাকলে বাদ)
      if (oldName !== newName) {
        const sameNameOther = (await userCollection.countDocuments({ _id: { $ne: oldU._id }, name: oldName })) > 0;
        if (!sameNameOther) {
          await syncSafe('routeExpense.deliveredBy', () =>
            routeExpenseCollection.updateMany({ deliveredBy: oldName }, { $set: { deliveredBy: newName } })
          );
        }
      }
    };

    // ===== Master Rename Sync (v1.13cf): route / category / unit / role / address / sku বদলালে পুরনো record এও বদলে যায় =====
    const syncRouteRename = async (oldName, newName) => {
      if (!oldName || oldName === newName) return;
      await syncSafe('customer.route', () => customerCollection.updateMany({ route: oldName }, { $set: { route: newName } }));
      await syncSafe('sales.route', () => salesCollection.updateMany({ route: oldName }, { $set: { route: newName } }));
      await syncSafe('routeExpense.routeName', () => routeExpenseCollection.updateMany({ routeName: oldName }, { $set: { routeName: newName } }));
      await syncSafe('feature.orderSaveRoute', () => featureCollection.updateMany({ key: 'orderSaveRoute', value: oldName }, { $set: { value: newName } }));
    };

    const syncCategoryRename = async (oldName, newName) => {
      if (!oldName || oldName === newName) return;
      const cols = [
        ['product', productCollection], ['purchase', purchaseCollection], ['purchaseBulkReturn', purchaseBulkReturnCollection],
        ['damageReturn', damageReturnCollection], ['stockAdjustment', stockAdjustmentCollection],
        ['sales', salesCollection], ['salesBulkReturn', salesBulkReturnCollection], ['salesDamage', salesDamageCollection],
      ];
      for (const [label, col] of cols) {
        await syncSafe(`${label}.category`, () => col.updateMany({ category: oldName }, { $set: { category: newName } }));
      }
    };

    const syncUnitRename = async (oldName, newName) => {
      if (!oldName || oldName === newName) return;
      for (const f of ['unit', 'parentUnit', 'subUnit']) {
        await syncSafe(`product.${f}`, () => productCollection.updateMany({ [f]: oldName }, { $set: { [f]: newName } }));
      }
      for (const f of ['unit', 'subUnit']) {
        await syncSafe(`stockBatch.${f}`, () => stockPurchaseCollection.updateMany({ [f]: oldName }, { $set: { [f]: newName } }));
      }
      const cols = [
        ['purchase', purchaseCollection, PUR_ARRS], ['sales', salesCollection, SALE_ARRS],
        ['purchaseBulkReturn', purchaseBulkReturnCollection, SIMPLE_ITEMS], ['damageReturn', damageReturnCollection, SIMPLE_ITEMS],
        ['stockAdjustment', stockAdjustmentCollection, SIMPLE_ITEMS], ['salesBulkReturn', salesBulkReturnCollection, SIMPLE_ITEMS],
        ['salesDamage', salesDamageCollection, SIMPLE_ITEMS],
      ];
      for (const [label, col, arrs] of cols) {
        for (const [q, u] of arrs) {
          for (const f of ['unit', 'subUnit']) {
            await arrSet(`${label}.${q}.${f}`, col, q, u, f, oldName, f, newName);
          }
        }
      }
    };

    // company এর address বদলালে (rename এর পরে চলে, তাই নতুন নাম + ফোন দিয়ে মেলে)
    const syncCompanyAddress = async (oldC, body) => {
      if (body.address === undefined || String(body.address || '') === String(oldC.address || '')) return;
      const name = body.businessName !== undefined ? body.businessName : oldC.businessName;
      const phone = body.contactNumber !== undefined ? body.contactNumber : (oldC.contactNumber || '');
      const cols = [
        ['purchase', purchaseCollection], ['purchaseBulkReturn', purchaseBulkReturnCollection],
        ['damageReturn', damageReturnCollection], ['stockAdjustment', stockAdjustmentCollection],
      ];
      for (const [label, col] of cols) {
        await syncSafe(`${label}.address`, () => col.updateMany({ company: name, ...phoneOr('phone', phone) }, { $set: { address: body.address } }));
      }
    };

    // customer এর address বদলালে (customerId অথবা নাম + ফোন দিয়ে মেলে)
    const syncCustomerAddress = async (cid, oldC, body) => {
      if (body.address === undefined || String(body.address || '') === String(oldC.address || '')) return;
      const idStr = String(cid);
      const name = body.businessName !== undefined ? body.businessName : oldC.businessName;
      const phone = body.contactNumber !== undefined ? body.contactNumber : (oldC.contactNumber || '');
      const cols = [['sales', salesCollection], ['salesBulkReturn', salesBulkReturnCollection], ['salesDamage', salesDamageCollection]];
      for (const [label, col] of cols) {
        await syncSafe(`${label}.address`, () =>
          col.updateMany({ $or: [{ customerId: idStr }, { customer: name, ...phoneOr('phone', phone) }] }, { $set: { address: body.address } })
        );
      }
    };

    // product এর SKU বদলালে item এ SKU থাকলে (productId মিলিয়ে)
    const syncProductSku = async (pid, oldP, body) => {
      if (body.sku === undefined || String(body.sku || '') === String(oldP.sku || '')) return;
      const idStr = String(pid);
      const cols = [
        ['purchase', purchaseCollection, PUR_ARRS], ['sales', salesCollection, SALE_ARRS],
        ['purchaseBulkReturn', purchaseBulkReturnCollection, SIMPLE_ITEMS], ['damageReturn', damageReturnCollection, SIMPLE_ITEMS],
        ['stockAdjustment', stockAdjustmentCollection, SIMPLE_ITEMS], ['salesBulkReturn', salesBulkReturnCollection, SIMPLE_ITEMS],
        ['salesDamage', salesDamageCollection, SIMPLE_ITEMS],
      ];
      for (const [label, col, arrs] of cols) {
        for (const [q, u] of arrs) {
          await arrSet(`${label}.${q}.sku`, col, q, u, 'productId', idStr, 'sku', body.sku, null, { 'e.productId': idStr, 'e.sku': { $exists: true } });
        }
      }
    };

    // Company related APIs

    // Get all companies
    app.get('/company', async (req, res) => {
      const result = await companyCollection.find().toArray();
      res.send(result);
    });

    // Post a new company
    app.post('/company', async (req, res) => {
      const item = req.body;
      const dupC = await partyDup(companyCollection, item, null);
      if (dupC) return res.status(400).send({ message: dupMsg(dupC) });
      if (await needPhone(companyCollection, 'businessName', 'contactNumber', item, null)) return res.status(400).send({ message: PHONE_NEED_MSG });
      const result = await companyCollection.insertOne(item);
      res.send(result);
    });

    // Update a company (PUT)
    app.put('/company/:id', async (req, res) => {
      try {
        const { id } = req.params;
        const { _id: _ignoreId, createdAt: _ignoreCreated, ...updatedData } = req.body;

        const oldCompany = await companyCollection.findOne({ _id: new ObjectId(id) });
        if (oldCompany) {
          const dupC2 = await partyDup(companyCollection, { ...oldCompany, ...updatedData }, id);
          if (dupC2) return res.status(400).json({ message: dupMsg(dupC2) });
          if (await needPhone(companyCollection, 'businessName', 'contactNumber', { ...oldCompany, ...updatedData }, id)) return res.status(400).json({ message: PHONE_NEED_MSG });
        }
        const result = await companyCollection.updateOne(
          { _id: new ObjectId(id) },
          { $set: updatedData }
        );

        if (result.matchedCount === 0) {
          return res.status(404).json({ error: 'Company record not found' });
        }

        if (oldCompany) await syncCompanyRename(id, oldCompany, updatedData);
        if (oldCompany) await syncCompanyAddress(oldCompany, updatedData);
        res.status(200).json({ message: 'Company updated successfully' });
      } catch (error) {
        console.error('Error updating company:', error);
        res.status(500).json({ error: 'Internal Server Error' });
      }
    });

    // Delete a company
    app.delete('/company/:id', async (req, res) => {
      const id = req.params.id;
      const query = { _id: new ObjectId(id) };
      const delCo = await companyCollection.findOne(query);
      // (v1.13ax) owner: ব্যবহার হলেও company delete করা যাবে
      const result = await companyCollection.deleteOne(query);
      res.send(result);
    });




    // Purchase Due Payment related APIs

    // Fallback invoice no (YYMMDDHHMMSS, Asia/Dhaka time)
    const generateInvoiceNo = () => {
      const parts = new Intl.DateTimeFormat('en-GB', {
        timeZone: 'Asia/Dhaka',
        year: '2-digit',
        month: '2-digit',
        day: '2-digit',
        hour: '2-digit',
        minute: '2-digit',
        second: '2-digit',
        hourCycle: 'h23',
      }).formatToParts(new Date());
      const get = (t) => parts.find((p) => p.type === t).value;
      return `${get('year')}${get('month')}${get('day')}${get('hour')}${get('minute')}${get('second')}`;
    };

    // Get all due payments (newest first)
    app.get('/purchase-due-payment', async (req, res) => {
      const list = await PurchaseDuePaymentCollection.find().sort({ _id: -1 }).toArray();
      // invoiceNo na thakle _id er timestamp theke generate
      const result = list.map((p) => {
        if (p.invoiceNo) return p;
        const parts = new Intl.DateTimeFormat('en-GB', {
          timeZone: 'Asia/Dhaka',
          year: '2-digit',
          month: '2-digit',
          day: '2-digit',
          hour: '2-digit',
          minute: '2-digit',
          second: '2-digit',
          hourCycle: 'h23',
        }).formatToParts(new ObjectId(p._id).getTimestamp());
        const get = (t) => parts.find((x) => x.type === t).value;
        return { ...p, invoiceNo: `${get('year')}${get('month')}${get('day')}${get('hour')}${get('minute')}${get('second')}` };
      });
      res.send(result);
    });

    // Post a new due payment
    app.post('/purchase-due-payment', async (req, res) => {
      const item = req.body;
      const amount = Math.round((Number(item.amount) || 0) * 100) / 100;

      if (!item.company || !item.date || !item.paymentMethod || !item.paymentAccount || amount <= 0) {
        return res.status(400).send({ message: 'Company, date, payment method, account and amount are required' });
      }

      const doc = {
        company: item.company,
        companyId: item.companyId || '',
        companyContact: item.companyContact || '',
        date: item.date, // YYYY-MM-DD
        paymentMethod: item.paymentMethod,
        paymentAccount: item.paymentAccount,
        amount,
        note: item.note || '',
        type: item.type === 'Get' || item.status === 'Get' ? 'Get' : 'Pay',
        status: item.type === 'Get' || item.status === 'Get' ? 'Get' : 'Pay',
        invoiceNo: item.invoiceNo || generateInvoiceNo(),
      };

      const result = await PurchaseDuePaymentCollection.insertOne(doc);
      res.send(result);
    });

    // Delete a due payment
    app.delete('/purchase-due-payment/:id', async (req, res) => {
      const id = req.params.id;
      const query = { _id: new ObjectId(id) };
      const result = await PurchaseDuePaymentCollection.deleteOne(query);
      res.send(result);
    });




    // Sales Due Payment related APIs

    // Get all sales due payments (newest first)
    app.get('/sales-due-payment', async (req, res) => {
      const sid = srOnlyId(req);
      const list = await SalesDuePaymentCollection.find(sid ? { $or: [{ createdById: sid }, { srId: sid }] } : {}).sort({ _id: -1 }).toArray();
      const result = list.map((p) => {
        if (p.invoiceNo) return p;
        const parts = new Intl.DateTimeFormat('en-GB', {
          timeZone: 'Asia/Dhaka',
          year: '2-digit',
          month: '2-digit',
          day: '2-digit',
          hour: '2-digit',
          minute: '2-digit',
          second: '2-digit',
          hourCycle: 'h23',
        }).formatToParts(new ObjectId(p._id).getTimestamp());
        const get = (t) => parts.find((x) => x.type === t).value;
        return { ...p, invoiceNo: `${get('year')}${get('month')}${get('day')}${get('hour')}${get('minute')}${get('second')}` };
      });
      res.send(result);
    });

    // Post a new sales due payment
    app.post('/sales-due-payment', async (req, res) => {
      const item = req.body;
      const amount = Math.round((Number(item.amount) || 0) * 100) / 100;

      if (!item.customer || !item.date || !item.paymentMethod || !item.paymentAccount || amount <= 0) {
        return res.status(400).send({ message: 'Customer, date, payment method, account and amount are required' });
      }

      const doc = {
        customer: item.customer,
        customerId: item.customerId || '',
        customerContact: item.customerContact || '',
        srId: item.srId || '',
        sr: item.sr || '',
        deliveredById: item.deliveredById || '',
        deliveredBy: item.deliveredBy || '',
        collectedByRole: String(item.collectedByRole || '').slice(0, 50),
        collectedById: String(item.collectedById || ''),
        collectedBy: String(item.collectedBy || '').slice(0, 100),
        date: item.date, // YYYY-MM-DD
        paymentMethod: item.paymentMethod,
        paymentAccount: item.paymentAccount,
        amount,
        note: item.note || '',
        type: item.type === 'Pay' || item.status === 'Pay' ? 'Pay' : 'Get',
        status: item.type === 'Pay' || item.status === 'Pay' ? 'Pay' : 'Get',
        invoiceNo: item.invoiceNo || generateInvoiceNo(),
      };

      if (req.staff) doc.createdById = String(req.staff._id);
      const result = await SalesDuePaymentCollection.insertOne(doc);
      res.send(result);
    });

    // Delete a sales due payment
    app.delete('/sales-due-payment/:id', async (req, res) => {
      const id = req.params.id;
      const query = { _id: new ObjectId(id) };
      const result = await SalesDuePaymentCollection.deleteOne(query);
      res.send(result);
    });




    // Sales SR Target related APIs

    // SR dashboard: নিজের চলতি মাসের target ও progress
    app.get('/sr-dashboard/target', async (req, res) => {
      const sid = srOnlyId(req);
      if (!sid) return res.send({ target: null });

      const today = new Intl.DateTimeFormat('en-CA', { timeZone: 'Asia/Dhaka' }).format(new Date());
      const q = String(req.query.month || '');
      const month = /^\d{4}-(0[1-9]|1[0-2])$/.test(q) ? q : today.slice(0, 7);
      const target = await SalesSrTargetCollection.findOne({ srId: sid, targetMonth: month });
      if (!target) return res.send({ target: null });

      const [y, m] = month.split('-').map(Number);
      const daysInMonth = new Date(Date.UTC(y, m, 0)).getUTCDate();
      const names = { jan: 1, feb: 2, mar: 3, apr: 4, may: 5, jun: 6, jul: 7, aug: 8, sep: 9, oct: 10, nov: 11, dec: 12 };
      const dateParts = (value) => {
        const part = String(value || '').split(',')[0].trim();
        let yy, mm, dd;
        if (part.includes('/')) [dd, mm, yy] = part.split('/').map(Number);
        else if (/^\d{4}-\d{2}-\d{2}/.test(part)) [yy, mm, dd] = part.slice(0, 10).split('-').map(Number);
        else {
          const bits = part.split(/\s+/);
          if (bits.length < 3) return null;
          dd = Number(bits[0]);
          mm = names[bits[1].slice(0, 3).toLowerCase()];
          yy = Number(bits[2]);
        }
        return yy && mm && dd ? { month: `${yy}-${String(mm).padStart(2, '0')}`, day: dd } : null;
      };
      const grandOf = (o) => {
        const after = toNum(o.subTotal) - toNum(o.productWiseDiscount);
        const overall = o.overallDiscountValue !== undefined && o.overallDiscountValue !== null
          ? toNum(o.overallDiscountValue)
          : o.overallDiscountType === 'percent' ? (after * toNum(o.overallDiscount)) / 100 : toNum(o.overallDiscount);
        const adj = toNum(o.adjustment?.amount);
        return after - overall + (o.adjustment?.type === '-' ? -adj : adj);
      };

      const orders = await salesCollection.find({ srId: sid, status: 'Delivered' }).toArray();
      const daily = Array(daysInMonth).fill(0);
      let orderCount = 0;
      orders.forEach((o) => {
        const d = dateParts(o.orderDate);
        if (!d || d.month !== month || d.day > daysInMonth) return;
        daily[d.day - 1] += grandOf(o);
        orderCount += 1;
      });

      res.send({
        target: { amount: toNum(target.targetAmount), note: target.note || '' },
        month,
        today: Number(today.slice(8, 10)),
        daysInMonth,
        daily,
        orderCount,
      });
    });

    // Get all SR targets (newest first)
    app.get('/sales-sr-target', async (req, res) => {
      try {
        const sid = srOnlyId(req);
        const result = await SalesSrTargetCollection.find(sid ? { srId: sid } : {}).sort({ _id: -1 }).toArray();
        res.send(result);
      } catch (error) {
        res.status(500).send({ message: 'Failed to fetch SR targets' });
      }
    });

    // Post a new SR target
    app.post('/sales-sr-target', async (req, res) => {
      try {
        const item = req.body;
        const amount = Math.round((Number(item.targetAmount) || 0) * 100) / 100;

        if (!item.srId || !item.sr || !item.targetMonth || amount <= 0) {
          return res.status(400).send({ message: 'SR, target month and target amount are required' });
        }

        const duplicate = await SalesSrTargetCollection.findOne({
          srId: item.srId,
          targetMonth: item.targetMonth,
        });
        if (duplicate) {
          return res.status(400).send({ message: 'This SR already has a target for this month!' });
        }

        const doc = {
          srId: item.srId,
          sr: item.sr,
          targetMonth: item.targetMonth, // YYYY-MM
          targetAmount: amount,
          note: item.note || '',
          createdAt: item.createdAt || new Date().toLocaleString('en-GB', { timeZone: 'Asia/Dhaka' }),
        };

        const result = await SalesSrTargetCollection.insertOne(doc);
        res.send(result);
      } catch (error) {
        console.error('Error adding SR target:', error);
        res.status(500).send({ message: 'Failed to add SR target' });
      }
    });

    // Update an SR target
    app.put('/sales-sr-target/:id', async (req, res) => {
      try {
        const { id } = req.params;
        const { _id: _ignoreId, createdAt: _ignoreCreated, ...updatedData } = req.body;

        const amount = Math.round((Number(updatedData.targetAmount) || 0) * 100) / 100;
        if (!updatedData.srId || !updatedData.sr || !updatedData.targetMonth || amount <= 0) {
          return res.status(400).send({ message: 'SR, target month and target amount are required' });
        }

        const duplicate = await SalesSrTargetCollection.findOne({
          srId: updatedData.srId,
          targetMonth: updatedData.targetMonth,
          _id: { $ne: new ObjectId(id) },
        });
        if (duplicate) {
          return res.status(400).send({ message: 'This SR already has a target for this month!' });
        }

        updatedData.targetAmount = amount;
        updatedData.note = updatedData.note || '';

        const result = await SalesSrTargetCollection.updateOne(
          { _id: new ObjectId(id) },
          { $set: updatedData }
        );

        if (result.matchedCount === 0) {
          return res.status(404).send({ message: 'SR target not found' });
        }

        res.status(200).send({ message: 'SR target updated successfully' });
      } catch (error) {
        console.error('Error updating SR target:', error);
        res.status(500).send({ message: 'Internal Server Error' });
      }
    });

    // Delete an SR target
    app.delete('/sales-sr-target/:id', async (req, res) => {
      try {
        const id = req.params.id;
        const query = { _id: new ObjectId(id) };
        const result = await SalesSrTargetCollection.deleteOne(query);
        res.send(result);
      } catch (error) {
        res.status(500).send({ message: 'Failed to delete SR target' });
      }
    });




    // ===== Stock alert notification =====
    const stockAlertStateCollection = tenantCol('stockAlertState');

    const checkStockAlert = async (clientId) => {
      const release = await acquireTenantLock(`alert:${tenantStore.getStore().dbName}`);
      try {
        const [pools, products, purchases] = await Promise.all([
          loadStockPools(),
          productCollection.find().toArray(),
          purchaseCollection.find({}, { projection: { phone: 1, companyContact: 1 } }).toArray(),
        ]);
        const phoneMap = new Map(purchases.map((p) => [String(p._id), p.phone || p.companyContact || '']));
        const low = (v) => String(v || '').trim().toLowerCase();
        const keyOfP = (n, c, p) => `${low(n)}|${low(c)}|${low(p)}`;
        const byId = new Map(products.map((p) => [String(p._id), p]));
        const byKey = new Map(products.map((p) => [keyOfP(p.productName, p.company, p.companyContact), p]));

        const groups = new Map();
        pools.forEach(({ b, paid, free }) => {
          const key = keyOfP(b.productName, b.company, b.companyContact || phoneMap.get(String(b.purchaseId)));
          if (!groups.has(key)) {
            groups.set(key, { key, productName: String(b.productName || '').trim() || 'N/A', company: String(b.company || '').trim() || 'N/A', total: 0, ids: new Set() });
          }
          const g = groups.get(key);
          g.total += paid + free;
          if (b.productId) g.ids.add(String(b.productId));
        });

        const alerts = [];
        groups.forEach(({ ids, ...g }) => {
          const id = [...ids].find((i) => byId.has(i));
          const master = id ? byId.get(id) : byKey.get(g.key);
          if (!master || master.isActive === false) return;
          const alertQty = toNum(master.alertQuantity);
          if (alertQty <= 0 || g.total > alertQty) return;
          const status = g.total <= 0 ? 'out' : g.total === alertQty ? 'level' : 'low';
          alerts.push({ ...g, alertQty, status });
        });

        const old = await stockAlertStateCollection.find().toArray();
        const oldMap = new Map(old.map((s) => [s._id, s]));
        for (const a of alerts) {
          const prev = oldMap.get(a.key);
          if (prev?.status === a.status) {
            a.since = prev.since;
            continue;
          }
          a.since = Date.now();
          await stockAlertStateCollection.updateOne({ _id: a.key }, { $set: { status: a.status, since: a.since } }, { upsert: true });
          sendPush(clientId, { title: a.status === 'out' ? 'স্টক শেষ ⛔' : 'Stock Alert ⚠️', body: `${a.productName}: ${a.total} pcs`, url: '/stock-alert' }, { module: 'stock_alert' });
        }
        await stockAlertStateCollection.deleteMany({ _id: { $nin: alerts.map((a) => a.key) } });
        return alerts;
      } finally {
        release();
      }
    };

    // data বদলালেই stock check (app বন্ধ থাকলেও)
    app.use((req, res, next) => {
      if (req.method !== 'GET' && req.client) {
        res.on('finish', () => {
          if (res.statusCode >= 400) return;
          tenantStore.run({ dbName: req.client.dbName }, () => checkStockAlert(req.client._id))
            .catch((e) => console.error('stock check failed:', e.message));
        });
      }
      next();
    });

    app.get('/stock-alert', async (req, res) => {
      res.send(await checkStockAlert(req.client._id));
    });

    // Product Related APIs


    // Get all products
    app.get('/product', async (req, res) => {
      const result = await productCollection.find().toArray();
      res.send(result);
    });

    // Add a product
    app.post('/product', async (req, res) => {
      const item = req.body;
      const dupKey = `pr:${tenantStore.getStore()?.dbName}:${String(item.productName || '').trim().toLowerCase()}|${String(item.company || '').trim().toLowerCase()}`;
      if (await productDup(item, null)) return res.status(400).send({ message: dupMsg('product (একই নাম ও company)') });
      if (recentKeys.has(dupKey)) return res.send({ acknowledged: true, duplicate: true });
      recentKeys.add(dupKey);
      setTimeout(() => recentKeys.delete(dupKey), 5000);
      res.on('finish', () => { if (res.statusCode >= 400) recentKeys.delete(dupKey); });
      const result = await productCollection.insertOne(item);
      res.send(result);
    });

    // Delete a product
    app.delete('/product/:id', async (req, res) => {
      const id = req.params.id;
      const query = { _id: new ObjectId(id) };
      const delP = await productCollection.findOne(query);
      // (v1.13ax) owner: ব্যবহার হলেও product delete করা যাবে
      const result = await productCollection.deleteOne(query);
      res.send(result);
    });

    // Update/Edit a product
    app.put('/product/:id', async (req, res) => {
      const id = req.params.id;
      const updatedProduct = req.body;

      // যদি _id রিকোয়েস্ট বডিতে চলে আসে, তবে সেটি বাদ দেওয়া ভালো যাতে MongoDB তে _id আপডেট করার সময় Immutable ফিল্ডের এরর না আসে
      delete updatedProduct._id;

      // createdAt যেন Edit এ কখনো না বদলায়
      delete updatedProduct.createdAt;

      const filter = { _id: new ObjectId(id) };
      const updateDoc = { $set: updatedProduct };
      if (updatedProduct.parentUnitUse === false) {
        updateDoc.$unset = { parentUnit: '', parentQty: '', subUnit: '', subUnitQty: '', freeProductSubQty: '' };
      } else if (updatedProduct.parentUnitUse === true) {
        updateDoc.$unset = { unit: '' };
      }

      try {
        const oldProduct = await productCollection.findOne(filter);
        if (oldProduct && (await productDup({ ...oldProduct, ...updatedProduct }, id))) {
          return res.status(400).send({ message: dupMsg('product (একই নাম ও company)') });
        }
        const result = await productCollection.updateOne(filter, updateDoc);
        if (oldProduct) await syncProductRename(id, oldProduct, updatedProduct);
        if (oldProduct) await syncProductSku(id, oldProduct, updatedProduct);
        res.send(result);
      } catch (error) {
        console.error('Error updating product:', error);
        res.status(500).send({ error: 'Failed to update product' });
      }
    });







    // Customer related APIs

    // Get all customers
    app.get('/customer', async (req, res) => {
      const result = await customerCollection.find().toArray();
      res.send(result);
    });

    // Post a new customer
    app.post('/customer', async (req, res) => {
      const item = req.body;
      const dupCu = await partyDup(customerCollection, item, null);
      if (dupCu) return res.status(400).send({ message: dupMsg(dupCu) });
      if (await needPhone(customerCollection, 'businessName', 'contactNumber', item, null)) return res.status(400).send({ message: PHONE_NEED_MSG });
      const result = await customerCollection.insertOne(item);
      res.send(result);
    });

    // Update a customer (PUT)
    app.put('/customer/:id', async (req, res) => {
      try {
        const { id } = req.params;
        const { _id: _ignoreId, createdAt: _ignoreCreated, ...updatedData } = req.body;

        const oldCustomer = await customerCollection.findOne({ _id: new ObjectId(id) });
        if (oldCustomer) {
          const dupCu2 = await partyDup(customerCollection, { ...oldCustomer, ...updatedData }, id);
          if (dupCu2) return res.status(400).json({ message: dupMsg(dupCu2) });
          if (await needPhone(customerCollection, 'businessName', 'contactNumber', { ...oldCustomer, ...updatedData }, id)) return res.status(400).json({ message: PHONE_NEED_MSG });
        }
        const result = await customerCollection.updateOne(
          { _id: new ObjectId(id) },
          { $set: updatedData }
        );

        if (result.matchedCount === 0) {
          return res.status(404).json({ error: 'Customer record not found' });
        }

        if (oldCustomer) await syncCustomerRename(id, oldCustomer, updatedData);
        if (oldCustomer) await syncCustomerAddress(id, oldCustomer, updatedData);
        res.status(200).json({ message: 'Customer updated successfully' });
      } catch (error) {
        console.error('Error updating customer:', error);
        res.status(500).json({ error: 'Internal Server Error' });
      }
    });

    // Delete a customer
    app.delete('/customer/:id', async (req, res) => {
      const id = req.params.id;
      const query = { _id: new ObjectId(id) };
      const delCu = await customerCollection.findOne(query);
      // (v1.13ax) owner: ব্যবহার হলেও customer delete করা যাবে
      const result = await customerCollection.deleteOne(query);
      res.send(result);
    });




    // Unit related API 

    // ১. সব ইউনিট একসাথে রিভার্স অর্ডারে পাওয়ার জন্য (পেজিনেশন ছাড়া)
    app.get('/unit', async (req, res) => {
      try {
        const result = await unitCollection.find()
          .sort({ order: -1 }) // নতুনগুলো আগে দেখাবে
          .toArray();

        res.send(result);
      } catch (error) {
        res.status(500).send({ message: "Error fetching units" });
      }
    });

    // ২. নতুন ইউনিট যোগ করার সময় (সর্বোচ্চ অর্ডার হিসাব করে যুক্ত করা)
    app.post('/unit', async (req, res) => {
      try {
        const item = req.body;

        // সবচেয়ে বড় order ভ্যালু বের করে তার সাথে ১ যোগ করা, যাতে নতুনটি সবার উপরে থাকে
        if (await nameDup(unitCollection, item.name, null)) return res.status(400).send({ message: dupMsg('unit') });
        const lastUnit = await unitCollection.findOne({}, { sort: { order: -1 } });
        const nextOrder = lastUnit ? (lastUnit.order + 1) : 1;

        const newUnit = {
          name: item.name,
          isActive: item.isActive !== undefined ? item.isActive : true,
          order: nextOrder,
          createdAt: new Date().toLocaleString("en-GB", {
            day: "2-digit",
            month: "2-digit",
            year: "numeric",
            hour: "2-digit",
            minute: "2-digit",
            second: "2-digit",
            hour12: true
          }).replace(',', '')
        };

        const result = await unitCollection.insertOne(newUnit);
        res.send(result);
      } catch (error) {
        res.status(500).send({ message: "Error adding unit" });
      }
    });

    // ৩. নির্দিষ্ট ইউনিট আপডেট করার জন্য
    app.put('/unit/:id', async (req, res) => {
      try {
        const { id } = req.params;
        const { _id: _ignoreId, createdAt: _ignoreCreated, order: _ignoreOrder, ...updatedData } = req.body;

        if (updatedData.name !== undefined && (await nameDup(unitCollection, updatedData.name, id))) {
          return res.status(400).json({ message: dupMsg('unit') });
        }
        const oldUnit = await unitCollection.findOne({ _id: new ObjectId(id) });
        const result = await unitCollection.updateOne(
          { _id: new ObjectId(id) },
          { $set: updatedData }
        );

        if (result.matchedCount === 0) {
          return res.status(404).json({ error: 'Unit record not found' });
        }

        if (oldUnit && updatedData.name !== undefined) await syncUnitRename(oldUnit.name, updatedData.name);
        res.status(200).json({ message: 'Unit updated successfully' });
      } catch (error) {
        console.error('Error updating unit:', error);
        res.status(500).json({ error: 'Internal Server Error' });
      }
    });

    // ৪. নির্দিষ্ট ইউনিট ডিলিট করার জন্য
    app.delete('/unit/:id', async (req, res) => {
      try {
        const id = req.params.id;
        const query = { _id: new ObjectId(id) };
        const delU = await unitCollection.findOne(query);
        // (v1.13ay) owner: ব্যবহার হলেও unit delete করা যাবে
        const result = await unitCollection.deleteOne(query);
        res.send(result);
      } catch (error) {
        res.status(500).send({ message: "Error deleting unit" });
      }
    });





    // Route related API 

    // ১. সব রাউট একসাথে রিভার্স অর্ডারে পাওয়ার জন্য (পেজিনেশন ছাড়া)
    app.get('/route', async (req, res) => {
      try {
        const result = await routeCollection.find()
          .sort({ order: -1 }) // নতুনগুলো আগে দেখাবে
          .toArray();

        res.send(result);
      } catch (error) {
        res.status(500).send({ message: "Error fetching routes" });
      }
    });

    // ২. নতুন রাউট যোগ করার সময়
    app.post('/route', async (req, res) => {
      try {
        const item = req.body;

        // সবচেয়ে বড় order ভ্যালু বের করে তার সাথে ১ যোগ করা
        const duplicate = await routeCollection.findOne(
          { name: String(item.name || '').trim() },
          { collation: { locale: 'en', strength: 2 } }
        );
        if (duplicate) {
          return res.status(400).send({ message: 'This route name already exists!' });
        }

        const lastroute = await routeCollection.findOne({}, { sort: { order: -1 } });
        const nextOrder = lastroute ? (lastroute.order + 1) : 1;

        const newroute = {
          name: item.name,
          isActive: item.isActive !== undefined ? item.isActive : true,
          order: nextOrder,
          createdAt: new Date().toLocaleString("en-GB", {
            day: "2-digit",
            month: "2-digit",
            year: "numeric",
            hour: "2-digit",
            minute: "2-digit",
            second: "2-digit",
            hour12: true
          }).replace(',', '')
        };

        const result = await routeCollection.insertOne(newroute);
        res.send(result);
      } catch (error) {
        res.status(500).send({ message: "Error adding route" });
      }
    });

    // ৩. নির্দিষ্ট রাউট আপডেট করার জন্য
    app.put('/route/:id', async (req, res) => {
      try {
        const { id } = req.params;
        const { _id: _ignoreId, createdAt: _ignoreCreated, order: _ignoreOrder, ...updatedData } = req.body;

        if (updatedData.name !== undefined) {
          updatedData.name = String(updatedData.name || '').trim();

          const duplicate = await routeCollection.findOne(
            { name: updatedData.name, _id: { $ne: new ObjectId(id) } },
            { collation: { locale: 'en', strength: 2 } }
          );
          if (duplicate) {
            return res.status(400).json({ message: 'This route name already exists!' });
          }
        }

        const oldRoute = await routeCollection.findOne({ _id: new ObjectId(id) });
        const result = await routeCollection.updateOne(
          { _id: new ObjectId(id) },
          { $set: updatedData, $unset: { code: "" } }
        );

        if (result.matchedCount === 0) {
          return res.status(404).json({ error: 'Route record not found' });
        }

        if (oldRoute && updatedData.name !== undefined) await syncRouteRename(oldRoute.name, updatedData.name);
        res.status(200).json({ message: 'Route updated successfully' });
      } catch (error) {
        console.error('Error updating route:', error);
        res.status(500).json({ error: 'Internal Server Error' });
      }
    });

    // ৪. নির্দিষ্ট রাউট ডিলিট করার জন্য
    app.delete('/route/:id', async (req, res) => {
      try {
        const id = req.params.id;
        const query = { _id: new ObjectId(id) };
        const delR = await routeCollection.findOne(query);
        // (v1.13ay) owner: ব্যবহার হলেও route delete করা যাবে
        const result = await routeCollection.deleteOne(query);
        res.send(result);
      } catch (error) {
        res.status(500).send({ message: "Error deleting route" });
      }
    });




    // Category related API 

    // ১. সব ক্যাটাগরি একসাথে রিভার্স অর্ডারে পাওয়ার জন্য (পেজিনেশন ছাড়া)
    app.get('/category', async (req, res) => {
      try {
        const result = await categoryCollection.find()
          .sort({ order: -1 }) // নতুনগুলো আগে দেখাবে
          .toArray();

        res.send(result);
      } catch (error) {
        res.status(500).send({ message: "Error fetching categories" });
      }
    });

    // ২. নতুন ক্যাটাগরি যোগ করার সময় (সর্বোচ্চ অর্ডার হিসাব করে যুক্ত করা)
    app.post('/category', async (req, res) => {
      try {
        const item = req.body;

        // সবচেয়ে বড় order ভ্যালু বের করে তার সাথে ১ যোগ করা, যাতে নতুনটি সবার উপরে থাকে
        if (await nameDup(categoryCollection, item.name, null)) return res.status(400).send({ message: dupMsg('category') });
        const lastCategory = await categoryCollection.findOne({}, { sort: { order: -1 } });
        const nextOrder = lastCategory ? (lastCategory.order + 1) : 1;

        const options = { timeZone: 'Asia/Dhaka', hour12: true };
        const now = new Date();
        const formattedDate = now.toLocaleDateString('en-GB', options) + ' ' + now.toLocaleTimeString('en-US', options).toLowerCase();

        const newCategory = {
          name: item.name,
          isActive: item.isActive !== undefined ? item.isActive : true,
          order: nextOrder,
          createdAt: formattedDate
        };

        const result = await categoryCollection.insertOne(newCategory);
        res.send(result);
      } catch (error) {
        res.status(500).send({ message: "Error adding category" });
      }
    });

    // ৩. নির্দিষ্ট ক্যাটাগরি আপডেট করার জন্য
    app.put('/category/:id', async (req, res) => {
      try {
        const { id } = req.params;
        const { _id: _ignoreId, createdAt: _ignoreCreated, order: _ignoreOrder, ...updatedData } = req.body;

        if (updatedData.name !== undefined && (await nameDup(categoryCollection, updatedData.name, id))) {
          return res.status(400).json({ message: dupMsg('category') });
        }
        const oldCat = await categoryCollection.findOne({ _id: new ObjectId(id) });
        const result = await categoryCollection.updateOne(
          { _id: new ObjectId(id) },
          { $set: updatedData }
        );

        if (result.matchedCount === 0) {
          return res.status(404).json({ error: 'Category record not found' });
        }

        if (oldCat && updatedData.name !== undefined) await syncCategoryRename(oldCat.name, updatedData.name);
        res.status(200).json({ message: 'Category updated successfully' });
      } catch (error) {
        console.error('Error updating category:', error);
        res.status(500).json({ error: 'Internal Server Error' });
      }
    });

    // ৪. নির্দিষ্ট ক্যাটাগরি ডিলিট করার জন্য
    app.delete('/category/:id', async (req, res) => {
      try {
        const id = req.params.id;
        const query = { _id: new ObjectId(id) };
        const delCat = await categoryCollection.findOne(query);
        // (v1.13ay) owner: ব্যবহার হলেও category delete করা যাবে
        const result = await categoryCollection.deleteOne(query);
        res.send(result);
      } catch (error) {
        res.status(500).send({ message: "Error deleting category" });
      }
    });


















































    // stock adjustment related api

    app.get('/damage-return', async (req, res) => {
      const result = await damageReturnCollection.find().toArray();
      res.send(result);
    });

    app.get('/damage-return/:id', async (req, res) => {
      const result = await damageReturnCollection.findOne({ _id: new ObjectId(req.params.id) });
      res.send(result);
    });

    // damage stock = damage IN (Delivered sales damageItems + sales-damage) - OUT (received purchase damageItems + damage-return), name|company, invoice FIFO
    const damageReturnShort = async (items = [], excludeId = null) => {
      const num = (v) => Number(v) || 0;
      const key = (n, c, p) => `${String(n || '').trim().toLowerCase()}|${String(c || '').trim().toLowerCase()}|${String(p || '').trim().toLowerCase()}`;
      const sales = await salesCollection.find({ status: 'Delivered', 'damageItems.0': { $exists: true } }).toArray();
      const dmg = await salesDamageCollection.find().toArray();
      const purchases = await purchaseCollection.find({ 'damageItems.0': { $exists: true } }).toArray();
      const rets = await damageReturnCollection.find().toArray();
      const invs = [];
      sales.forEach((s) => invs.push({ ts: Date.parse(s.damageAt || s.createdAt) || 0, items: s.damageItems || [] }));
      dmg.forEach((d) => invs.push({ ts: Date.parse(d.createdAt) || 0, items: d.items || [] }));
      invs.sort((a, b) => a.ts - b.ts);
      const lineMap = new Map();
      invs.forEach((inv) => {
        const m = new Map();
        inv.items.forEach((it) => {
          const k = key(it.productName, it.company, it.companyContact);
          if (!m.has(k)) m.set(k, { ts: inv.ts, main: 0, free: 0, retMain: 0, retFree: 0 });
          const l = m.get(k);
          l.main += num(it.totalQty);
          l.free += num(it.freeQty);
        });
        m.forEach((l, k) => {
          if (!lineMap.has(k)) lineMap.set(k, []);
          lineMap.get(k).push(l);
        });
      });
      const evs = [];
      purchases.forEach((p) => {
        if (!(p.receiveStatus === 'Received' || p.receiveStatus === 'Yes')) return;
        evs.push({ ts: Date.parse(p.damageAt || p.createdAt) || 0, items: p.damageItems || [] });
      });
      rets.forEach((r) => {
        if (excludeId && String(r._id) === String(excludeId)) return;
        evs.push({ ts: Date.parse(r.createdAt) || 0, items: r.items || [] });
      });
      evs.sort((a, b) => a.ts - b.ts);
      evs.forEach((ev) =>
        ev.items.forEach((it) => {
          let m = num(it.totalQty) - num(it.mainFromFree) + num(it.freeFromMain);
          let f = num(it.freeQty) - num(it.freeFromMain) + num(it.mainFromFree);
          for (const l of lineMap.get(key(it.productName, it.company, it.companyContact)) || []) {
            if (m <= 0 && f <= 0) break;
            if (ev.ts && l.ts > ev.ts) continue;
            const tm = Math.max(Math.min(m, l.main - l.retMain), 0);
            const tf = Math.max(Math.min(f, l.free - l.retFree), 0);
            l.retMain += tm;
            l.retFree += tf;
            m -= tm;
            f -= tf;
          }
        })
      );
      const need = new Map();
      (items || []).forEach((it) => {
        const k = key(it.productName, it.company, it.companyContact);
        const n = need.get(k) || { name: it.productName, main: 0, free: 0, bm: false, bf: false };
        n.main += num(it.totalQty);
        n.free += num(it.freeQty);
        if (it.borrowMain === true) n.bm = true;
        if (it.borrowFree === true) n.bf = true;
        need.set(k, n);
      });
      const shortages = [];
      for (const [k, n] of need) {
        let paid = 0;
        let free = 0;
        (lineMap.get(k) || []).forEach((l) => {
          paid += Math.max(l.main - l.retMain, 0);
          free += Math.max(l.free - l.retFree, 0);
        });
        const mainShort = Math.max(n.main - paid, 0);
        const freeShort = Math.max(n.free - free, 0);
        if (mainShort > 0 && (!n.bm || Math.max(free - n.free, 0) < mainShort)) {
          shortages.push({ productName: `${n.name} (Main)`, need: n.main, available: paid });
        }
        if (freeShort > 0 && (!n.bf || Math.max(paid - n.main, 0) < freeShort)) {
          shortages.push({ productName: `${n.name} (Free)`, need: n.free, available: free });
        }
      }
      return shortages;
    };

    app.post('/damage-return', async (req, res) => {
      const dShort = await damageReturnShort(req.body?.items, null);
      if (dShort.length > 0) return res.status(400).send({ message: 'Damage stock এ পণ্য নেই!', shortages: dShort });
      const item = req.body;
      item.createdAt = new Date().toISOString();
      if (item.payment && Number(item.payment.amount) > 0) {
        item.status = 'Approved';
        item.approvedAt = item.createdAt;
      } else {
        item.status = 'Pending';
      }
      const result = await damageReturnCollection.insertOne(item);
      res.send(result);
    });

    app.put('/damage-return/:id', async (req, res) => {
      const dShort = await damageReturnShort(req.body?.items, req.params.id);
      if (dShort.length > 0) return res.status(400).send({ message: 'Damage stock এ পণ্য নেই!', shortages: dShort });
      const { _id: _ignoreId, ...updatedData } = req.body;
      if (updatedData.payment && Number(updatedData.payment.amount) > 0) {
        updatedData.status = 'Approved';
        updatedData.approvedAt = new Date().toISOString();
      }
      const result = await damageReturnCollection.updateOne(
        { _id: new ObjectId(req.params.id) },
        { $set: updatedData }
      );
      res.send(result);
    });

    app.delete('/damage-return/:id', async (req, res) => {
      const result = await damageReturnCollection.deleteOne({ _id: new ObjectId(req.params.id) });
      res.send(result);
    });

    // ===== Stock adjustment (In = stock PLUS, Out = stock MINUS) =====
    const applyAdjustmentsToUsed = async (used, excludeId = null) => {
      const list = await stockAdjustmentCollection.find({ 'stockAllocations.0': { $exists: true } }).toArray();
      list.forEach((r) => {
        if (excludeId && String(r._id) === String(excludeId)) return;
        (r.stockAllocations || []).forEach((a) => {
          const k = String(a.batchId);
          const cur = used.get(k) || { paid: 0, free: 0 };
          cur[a.pool === 'paid' ? 'paid' : 'free'] += a.direction === 'out' ? toNum(a.qty) : -toNum(a.qty);
          used.set(k, cur);
        });
      });
    };

    const buildAdjustmentPlan = async (items = [], excludeId = null) => {
      const pools = await loadStockPools({ excludeAdjustmentId: excludeId });
      const map = new Map(pools.map((x) => [String(x.b._id), x]));
      const shortages = [];
      const allocations = [];
      items.forEach((it) => {
        const x = map.get(String(it.batchId));
        if (!x) {
          shortages.push({ productName: it.productName, need: 0, available: 0 });
          return;
        }
        [['paid', 'Main', it.mainType, it.totalQty], ['free', 'Free', it.freeType, it.freeQty]].forEach(([pool, label, type, qtyRaw]) => {
          const q = toNum(qtyRaw);
          if (q <= 0) return;
          const dir = type === 'out' ? 'out' : 'in';
          if (pool === 'paid' && x.b.isFreeProduct) {
            shortages.push({ productName: `${it.productName} (Main)`, need: q, available: 0 });
            return;
          }
          if (dir === 'out') {
            if (x[pool] < q) {
              shortages.push({ productName: `${it.productName} (${label})`, need: q, available: x[pool] });
              return;
            }
            x[pool] -= q;
          }
          allocations.push({
            batchId: String(x.b._id),
            batchNo: x.b.batchNo,
            invoiceNo: x.b.invoiceNo,
            productId: it.productId,
            pool,
            direction: dir,
            qty: q,
          });
        });
      });
      return { ok: shortages.length === 0, shortages, allocations };
    };

    // purano allocation soriye notun boshale kono batch minus hoye jabe kina
    const adjustmentBreaksStock = async (oldAllocs = [], newAllocs = []) => {
      const pools = await loadStockPools();
      const batchToProduct = new Map(pools.map((x) => [String(x.b._id), String(x.b.productId)]));
      const totals = new Map();
      pools.forEach((x) => {
        const pid = String(x.b.productId);
        const cur = totals.get(pid) || { paid: 0, free: 0 };
        cur.paid += x.paid;
        cur.free += x.free;
        totals.set(pid, cur);
      });
      const delta = new Map();
      const add = (a, sign) => {
        const pid = batchToProduct.get(String(a.batchId)) || String(a.productId);
        const k = `${pid}|${a.pool === 'paid' ? 'paid' : 'free'}`;
        delta.set(k, (delta.get(k) || 0) + sign * (a.direction === 'out' ? -1 : 1) * toNum(a.qty));
      };
      oldAllocs.forEach((a) => add(a, -1));
      newAllocs.forEach((a) => add(a, 1));
      for (const [k, d] of delta) {
        if (d >= 0) continue;
        const sep = k.lastIndexOf('|');
        const pid = k.slice(0, sep);
        const pool = k.slice(sep + 1);
        const cur = totals.get(pid);
        if (cur && cur[pool] + d < 0) return true;
      }
      return false;
    };

    // stock adjustment related api

    app.get('/adjustment-stock', async (req, res) => {
      try {
        const pools = await loadStockPools({ excludeAdjustmentId: req.query.excludeId || null });
        res.send(
          pools.map((x) => {
            const paidQ = toNum(x.b.paidQty);
            return {
              batchId: String(x.b._id),
              batchNo: x.b.batchNo,
              invoiceNo: x.b.invoiceNo,
              productId: x.b.productId,
              productName: x.b.productName,
              company: x.b.company,
              isFreeProduct: x.b.isFreeProduct === true,
              cost: x.b.isFreeProduct || paidQ <= 0 ? 0 : Math.round((toNum(x.b.netCost) / paidQ) * 100) / 100,
              paid: x.paid,
              free: x.free,
              date: x.b.receiveDate || x.b.purchaseDate || '',
            };
          })
        );
      } catch (err) {
        res.status(500).send({ message: 'Stock load failed' });
      }
    });

    app.get('/stock-adjustment', async (req, res) => {
      const result = await stockAdjustmentCollection.find().toArray();
      res.send(result);
    });

    app.get('/stock-adjustment/:id', async (req, res) => {
      if (!ObjectId.isValid(req.params.id)) return res.status(404).send({ message: 'Not found' });
      const result = await stockAdjustmentCollection.findOne({ _id: new ObjectId(req.params.id) });
      res.send(result);
    });

    app.post('/stock-adjustment', async (req, res) => {
      const { stockAllocations: _ignore, ...item } = req.body;
      item.createdAt = new Date().toISOString();
      const plan = await buildAdjustmentPlan(item.items || []);
      if (!plan.ok) return res.status(400).send({ message: 'স্টকে পণ্য নেই!', shortages: plan.shortages });
      item.stockAllocations = plan.allocations;
      const result = await stockAdjustmentCollection.insertOne(item);
      res.send(result);
    });

    app.put('/stock-adjustment/:id', async (req, res) => {
      try {
        const id = req.params.id;
        const { _id: _ignoreId, stockAllocations: _ignoreAlloc, createdAt: _ignoreCreated, ...updatedData } = req.body;
        const old = await stockAdjustmentCollection.findOne({ _id: new ObjectId(id) });
        if (!old) return res.status(404).send({ message: 'Adjustment not found!' });
        const plan = await buildAdjustmentPlan(updatedData.items || [], id);
        if (!plan.ok) return res.status(400).send({ message: 'স্টকে পণ্য নেই!', shortages: plan.shortages });
        if (await adjustmentBreaksStock(old.stockAllocations || [], plan.allocations)) {
          return res.status(400).send({ message: 'এই পরিবর্তনে স্টক মাইনাস হয়ে যাবে!', shortages: [] });
        }
        updatedData.stockAllocations = plan.allocations;
        const result = await stockAdjustmentCollection.updateOne({ _id: new ObjectId(id) }, { $set: updatedData });
        res.send(result);
      } catch (err) {
        console.error(err);
        res.status(500).send({ message: 'Update failed' });
      }
    });

    app.delete('/stock-adjustment/:id', async (req, res) => {
      try {
        const id = req.params.id;
        const old = await stockAdjustmentCollection.findOne({ _id: new ObjectId(id) });
        if (!old) return res.status(404).send({ message: 'Adjustment not found!' });
        if (await adjustmentBreaksStock(old.stockAllocations || [], [])) {
          return res.status(400).send({ message: 'Delete korle stock minus hoye jabe!', shortages: [] });
        }
        const result = await stockAdjustmentCollection.deleteOne({ _id: new ObjectId(id) });
        res.send(result);
      } catch (err) {
        console.error(err);
        res.status(500).send({ message: 'Delete failed' });
      }
    });

    // sales damage (standalone damage form) related api

    app.get('/sales-damage', async (req, res) => {
      const sid = srOnlyId(req);
      const result = await salesDamageCollection.find(sid ? { createdById: sid } : {}).toArray();
      res.send(result);
    });

    app.get('/sales-damage/:id', async (req, res) => {
      const result = await salesDamageCollection.findOne({ _id: new ObjectId(req.params.id) });
      res.send(result);
    });

    app.post('/sales-damage', async (req, res) => {
      const { stockAllocations: _ignore, ...item } = req.body;
      item.createdAt = new Date().toISOString();
      item.stockAllocations = [];
      if (!item.customerId) {
        const plan = await buildDamagePlan(item.items || []);
        if (!plan.ok) return res.status(400).send({ message: 'স্টকে পণ্য নেই!', shortages: plan.shortages });
        item.stockAllocations = plan.allocations;
      }
      if (req.staff) item.createdById = String(req.staff._id);
      const result = await salesDamageCollection.insertOne(item);
      res.send(result);
    });

    app.put('/sales-damage/:id', async (req, res) => {
      const { _id: _ignoreId, stockAllocations: _ignoreAlloc, ...updatedData } = req.body;
      updatedData.editedAt = new Date().toISOString();
      if (!updatedData.customerId) {
        const plan = await buildDamagePlan(updatedData.items || [], req.params.id);
        if (!plan.ok) return res.status(400).send({ message: 'স্টকে পণ্য নেই!', shortages: plan.shortages });
        updatedData.stockAllocations = plan.allocations;
      }
      const result = await salesDamageCollection.updateOne(
        { _id: new ObjectId(req.params.id) },
        { $set: updatedData }
      );
      res.send(result);
    });

    app.delete('/sales-damage/:id', async (req, res) => {
      const result = await salesDamageCollection.deleteOne({ _id: new ObjectId(req.params.id) });
      res.send(result);
    });

    // sales bulk related api

    app.get('/sales-bulk-return', async (req, res) => {
      const sid = srOnlyId(req);
      let bq = {};
      if (sid) {
        const ids = (await salesCollection.find({ createdById: sid }, { projection: { _id: 1 } }).toArray()).map((s) => String(s._id));
        bq = { $or: [{ createdById: sid }, { saleId: { $in: ids } }] };
      }
      const result = await salesBulkReturnCollection.find(bq).toArray();
      res.send(result);
    });

    app.get('/sales-bulk-return/:id', async (req, res) => {
      const id = req.params.id;
      const query = { _id: new ObjectId(id) };
      const result = await salesBulkReturnCollection.findOne(query);
      res.send(result);
    });

    app.post('/sales-bulk-return', async (req, res) => {
      const { stockAllocations: _ignore, ...item } = req.body;
      item.createdAt = new Date().toISOString();
      const plan = await buildSalesBulkReturnPlan(item.items || []);
      item.stockAllocations = plan.allocations;
      if (req.staff) item.createdById = String(req.staff._id);
      const result = await salesBulkReturnCollection.insertOne(item);
      res.send(result);
    });

    app.post('/sales-bulk-return-resync', async (req, res) => {
      const all = await salesBulkReturnCollection.find().toArray();
      for (const r of all) {
        const plan = await buildSalesBulkReturnPlan(r.items || [], r._id);
        await salesBulkReturnCollection.updateOne({ _id: r._id }, { $set: { stockAllocations: plan.allocations } });
      }
      res.send({ ok: true, count: all.length });
    });

    app.put('/sales-bulk-return/:id', async (req, res) => {
      const id = req.params.id;
      const query = { _id: new ObjectId(id) };
      const { _id: _ignoreId, stockAllocations: _ignoreAlloc, ...updatedData } = req.body;
      const plan = await buildSalesBulkReturnPlan(updatedData.items || [], id);
      updatedData.stockAllocations = plan.allocations;
      const result = await salesBulkReturnCollection.updateOne(query, { $set: updatedData });
      res.send(result);
    });

    app.delete('/sales-bulk-return/:id', async (req, res) => {
      const id = req.params.id;
      const query = { _id: new ObjectId(id) };
      const oldBulk = await salesBulkReturnCollection.findOne(query);
      if (oldBulk && oldBulk.fromSales && oldBulk.saleId && ObjectId.isValid(oldBulk.saleId)) {
        const sq = { _id: new ObjectId(oldBulk.saleId) };
        const sl = await salesCollection.findOne(sq);
        if (sl) {
          const retAdj = toNum(sl.returnAdjustmentAmount);
          await salesCollection.updateOne(sq, {
            $set: { returnItems: [], payableAmount: Math.round((toNum(sl.payableAmount) + retAdj) * 100) / 100 },
            $unset: { returnAdjustmentAmount: '' },
          });
        }
      }
      const result = await salesBulkReturnCollection.deleteOne(query);
      res.send(result);
    });


    // ===== Sales bulk return (customer return) => stock PLUS =====
    const applySalesBulkReturnsToUsed = async (used, excludeBulkId = null) => {
      const list = await salesBulkReturnCollection.find({ 'stockAllocations.0': { $exists: true } }).toArray();
      list.forEach((r) => {
        if (excludeBulkId && String(r._id) === String(excludeBulkId)) return;
        (r.stockAllocations || []).forEach((a) => {
          const k = String(a.batchId);
          const cur = used.get(k) || { paid: 0, free: 0 };
          cur[a.pool === 'paid' ? 'paid' : 'free'] -= toNum(a.qty); // used theke minus = stock plus
          used.set(k, cur);
        });
      });
    };

    // Return qty ke notun batch theke shuru kore (jekhane sold ache sekhane) ferot dey
    const buildSalesBulkReturnPlan = async (items = [], excludeId = null) => {
      const pools = await loadStockPools({ excludeSalesBulkId: excludeId });
      const need = new Map();
      items.forEach((it) => {
        const k = String(it.productId);
        if (!need.has(k)) need.set(k, { name: it.productName, paid: 0, free: 0 });
        const n = need.get(k);
        n.paid += toNum(it.totalQty);
        n.free += toNum(it.freeQty);
      });

      const allocations = [];
      for (const [pid, n] of need) {
        let list = pools.filter((x) => String(x.b.productId) === pid);
        // same-name product মেশা এড়াতে শুধু productId দিয়ে খোঁজা হয় (নামের fallback বন্ধ)
        list = list.slice().reverse(); // notun batch age
        if (!list.length) continue;

        const push = (x, pool, qty) =>
          allocations.push({
            batchId: String(x.b._id),
            batchNo: x.b.batchNo,
            invoiceNo: x.b.invoiceNo,
            productId: pid,
            pool,
            qty,
          });

        for (const [pool, want] of [['paid', n.paid], ['free', n.free]]) {
          let remaining = want;
          const capKey = pool === 'paid' ? 'paidCap' : 'freeCap';
          for (const x of list) {
            if (remaining <= 0) break;
            const t = Math.min(x[capKey], remaining);
            if (t <= 0) continue;
            x[capKey] -= t;
            push(x, pool, t);
            remaining -= t;
          }
          if (remaining > 0) {
            const target = pool === 'paid' ? list.find((x) => !x.b.isFreeProduct) : list[0];
            if (target) push(target, pool, remaining);
            else push(list[0], 'free', remaining);
          }
        }
      }
      return { ok: true, allocations };
    };

    // ===== Bulk return stock helpers =====
    // ===== Damage (customer chhara) => stock MINUS =====
    const applyDamageToUsed = async (used, excludeDamageId = null) => {
      const list = await salesDamageCollection.find({ 'stockAllocations.0': { $exists: true } }).toArray();
      list.forEach((r) => {
        if (excludeDamageId && String(r._id) === String(excludeDamageId)) return;
        (r.stockAllocations || []).forEach((a) => {
          const k = String(a.batchId);
          const cur = used.get(k) || { paid: 0, free: 0 };
          cur[a.pool === 'paid' ? 'paid' : 'free'] += toNum(a.qty);
          used.set(k, cur);
        });
      });
    };

    const buildDamagePlan = async (items = [], excludeDamageId = null) => {
      const pools = await loadStockPools({ excludeDamageId });
      const need = new Map();
      items.forEach((it) => {
        const k = String(it.productId);
        if (!need.has(k)) need.set(k, { name: it.productName, paid: 0, free: 0 });
        const n = need.get(k);
        n.paid += toNum(it.totalQty);
        n.free += toNum(it.freeQty);
      });

      const shortages = [];
      const allocations = [];

      for (const [pid, n] of need) {
        let list = pools.filter((x) => String(x.b.productId) === pid);
        // same-name product মেশা এড়াতে শুধু productId দিয়ে খোঁজা হয় (নামের fallback বন্ধ)
        const totalPaid = list.reduce((s, x) => s + x.paid, 0);
        const totalFree = list.reduce((s, x) => s + x.free, 0);

        let short = false;
        if (totalPaid < n.paid) {
          shortages.push({ productName: `${n.name} (Main)`, need: n.paid, available: totalPaid });
          short = true;
        }
        if (totalFree < n.free) {
          shortages.push({ productName: `${n.name} (Free)`, need: n.free, available: totalFree });
          short = true;
        }
        if (short) continue;

        for (const [poolKey, want] of [['paid', n.paid], ['free', n.free]]) {
          let remaining = want;
          for (const x of list) {
            if (remaining <= 0) break;
            const t = Math.min(x[poolKey], remaining);
            if (t <= 0) continue;
            x[poolKey] -= t;
            allocations.push({
              batchId: String(x.b._id),
              batchNo: x.b.batchNo,
              invoiceNo: x.b.invoiceNo,
              productId: pid,
              pool: poolKey,
              qty: t,
            });
            remaining -= t;
          }
        }
      }
      return { ok: shortages.length === 0, shortages, allocations };
    };

    const loadStockPools = async ({ excludeBulkId = null, excludeSalesBulkId = null, excludeDamageId = null, excludeAdjustmentId = null } = {}) => {
      const batches = await stockPurchaseCollection.find().toArray();
      batches.sort((a, b) => {
        const diff = batchTime(a) - batchTime(b);
        if (diff !== 0) return diff;
        return new Date(a.createdAt).getTime() - new Date(b.createdAt).getTime();
      });

      const purchaseIds = [...new Set(batches.map((b) => b.purchaseId).filter(Boolean))]
        .map((i) => { try { return new ObjectId(i); } catch (e) { return null; } })
        .filter(Boolean);
      const purchases = purchaseIds.length
        ? await purchaseCollection.find({ _id: { $in: purchaseIds } }).toArray()
        : [];
      const pMap = new Map(purchases.map((p) => [String(p._id), p]));

      const poolOf = (a) => a.pool || ((a.kind || 'main') === 'main' ? 'paid' : 'free');
      const used = new Map();
      const addUsed = (batchId, pool, qty) => {
        const k = String(batchId);
        const cur = used.get(k) || { paid: 0, free: 0 };
        cur[pool] += qty;
        used.set(k, cur);
      };

      const usedSales = await salesCollection.find({ 'stockAllocations.0': { $exists: true } }).toArray();
      usedSales.forEach((s) => {
        (s.stockAllocations || []).forEach((a) => {
          addUsed(a.batchId, poolOf(a), Math.max(toNum(a.qty) - toNum(a.returned), 0));
        });
      });

      const usedBulk = await purchaseBulkReturnCollection.find({ 'stockAllocations.0': { $exists: true } }).toArray();
      usedBulk.forEach((r) => {
        if (excludeBulkId && String(r._id) === String(excludeBulkId)) return;
        (r.stockAllocations || []).forEach((a) => addUsed(a.batchId, a.pool === 'paid' ? 'paid' : 'free', toNum(a.qty)));
      });

      await applySalesBulkReturnsToUsed(used, excludeSalesBulkId);
      await applyDamageToUsed(used, excludeDamageId);
      await applyAdjustmentsToUsed(used, excludeAdjustmentId);

      return batches.map((b) => {
        const ret = getBatchReturnedSplit(b, pMap.get(String(b.purchaseId)));
        const u = used.get(String(b._id)) || { paid: 0, free: 0 };
        if (b.isFreeProduct) {
          const free = Math.max(toNum(b.freeQty) - ret.free - (u.paid + u.free), 0);
          return { b, paid: 0, free, paidCap: 0, freeCap: Math.max(toNum(b.freeQty) - ret.free - free, 0) };
        }
        const paid = Math.max(toNum(b.paidQty) - ret.paid - u.paid, 0);
        const free = Math.max(toNum(b.freeQty) - ret.free - u.free, 0);
        return {
          b,
          paid,
          free,
          paidCap: Math.max(toNum(b.paidQty) - ret.paid - paid, 0),
          freeCap: Math.max(toNum(b.freeQty) - ret.free - free, 0),
        };
      });
    };

    const buildBulkReturnPlan = async (items = [], excludeBulkId = null) => {
      const pools = await loadStockPools({ excludeBulkId });
      const need = new Map();
      items.forEach((it) => {
        const k = String(it.productId);
        if (!need.has(k)) need.set(k, { name: it.productName, paid: 0, free: 0, bm: false, bf: false });
        const n = need.get(k);
        n.paid += toNum(it.totalPcs);
        n.free += toNum(it.freeTotalQty);
        if (it.borrowMain === true) n.bm = true;
        if (it.borrowFree === true) n.bf = true;
      });

      const shortages = [];
      const allocations = [];

      const take = (list, poolKey, kind, pid, want) => {
        let remaining = want;
        for (const x of list) {
          if (remaining <= 0) break;
          const t = Math.min(x[poolKey], remaining);
          if (t <= 0) continue;
          x[poolKey] -= t;
          allocations.push({
            batchId: String(x.b._id),
            batchNo: x.b.batchNo,
            invoiceNo: x.b.invoiceNo,
            productId: pid,
            pool: poolKey,
            kind,
            qty: t,
          });
          remaining -= t;
        }
      };

      for (const [pid, n] of need) {
        let list = pools.filter((x) => String(x.b.productId) === pid);
        // same-name product মেশা এড়াতে শুধু productId দিয়ে খোঁজা হয় (নামের fallback বন্ধ)
        const totalPaid = list.reduce((s, x) => s + x.paid, 0);
        const totalFree = list.reduce((s, x) => s + x.free, 0);

        const mainShort = Math.max(n.paid - totalPaid, 0);
        const freeShort = Math.max(n.free - totalFree, 0);
        const surplusFree = Math.max(totalFree - n.free, 0);
        const surplusPaid = Math.max(totalPaid - n.paid, 0);

        let mainFromFree = 0;
        let freeFromMain = 0;
        let short = false;

        if (mainShort > 0) {
          if (surplusFree >= mainShort) mainFromFree = mainShort;
          else {
            shortages.push({ productName: `${n.name} (Main)`, need: n.paid, available: totalPaid });
            short = true;
          }
        }
        if (freeShort > 0) {
          if (surplusPaid >= freeShort) freeFromMain = freeShort;
          else {
            shortages.push({ productName: `${n.name} (Free)`, need: n.free, available: totalFree });
            short = true;
          }
        }
        if (short) continue;

        take(list, 'paid', 'main', pid, n.paid - mainFromFree);
        take(list, 'free', 'free', pid, n.free - freeFromMain);
        if (mainFromFree > 0) take(list, 'free', 'main', pid, mainFromFree);
        if (freeFromMain > 0) take(list, 'paid', 'free', pid, freeFromMain);
      }
      return { ok: shortages.length === 0, shortages, allocations };
    };

    // (purano version, ar use hocche na)
    const buildBulkReturnPlanOld = async (items = [], excludeBulkId = null) => {
      const pools = await loadStockPools({ excludeBulkId });
      const need = new Map();
      items.forEach((it) => {
        const k = String(it.productId);
        if (!need.has(k)) need.set(k, { name: it.productName, paid: 0, free: 0 });
        const n = need.get(k);
        n.paid += toNum(it.totalPcs);
        n.free += toNum(it.freeTotalQty);
      });

      const shortages = [];
      const allocations = [];

      for (const [pid, n] of need) {
        let list = pools.filter((x) => String(x.b.productId) === pid);
        // same-name product মেশা এড়াতে শুধু productId দিয়ে খোঁজা হয় (নামের fallback বন্ধ)
        const totalPaid = list.reduce((s, x) => s + x.paid, 0);
        const totalFree = list.reduce((s, x) => s + x.free, 0);

        let short = false;
        if (totalPaid < n.paid) {
          shortages.push({ productName: `${n.name} (Main)`, need: n.paid, available: totalPaid });
          short = true;
        }
        if (totalFree < n.free) {
          shortages.push({ productName: `${n.name} (Free)`, need: n.free, available: totalFree });
          short = true;
        }
        if (short) continue;

        for (const [poolKey, want] of [['paid', n.paid], ['free', n.free]]) {
          let remaining = want;
          for (const x of list) {
            if (remaining <= 0) break;
            const t = Math.min(x[poolKey], remaining);
            if (t <= 0) continue;
            x[poolKey] -= t;
            allocations.push({
              batchId: String(x.b._id),
              batchNo: x.b.batchNo,
              invoiceNo: x.b.invoiceNo,
              productId: pid,
              pool: poolKey,
              qty: t,
            });
            remaining -= t;
          }
        }
      }
      return { ok: shortages.length === 0, shortages, allocations };
    };




    // purchase bulk return related api

    app.get('/bulk-return-stock', async (req, res) => {
      try {
        const pools = await loadStockPools({
          excludeBulkId: req.query.excludeId || null,
          excludeDamageId: req.query.excludeDamageId || null,
        });
        const map = {};
        pools.forEach((x) => {
          const paidQ = toNum(x.b.paidQty);
          const cost = x.b.isFreeProduct || paidQ <= 0 ? 0 : Math.round((toNum(x.b.netCost) / paidQ) * 100) / 100;
          const batch = {
            batchId: String(x.b._id),
            batchNo: x.b.batchNo,
            invoiceNo: x.b.invoiceNo,
            cost,
            paid: x.paid,
            free: x.free,
          };
          [String(x.b.productId), `name:${x.b.productName}`].forEach((k) => {
            if (!map[k]) map[k] = { paid: 0, free: 0, batches: [] };
            map[k].paid += x.paid;
            map[k].free += x.free;
            map[k].batches.push(batch);
          });
        });
        res.send(map);
      } catch (err) {
        res.status(500).send({ message: 'Stock load failed' });
      }
    });

    app.get('/purchase-bulk-return', async (req, res) => {
      const result = await purchaseBulkReturnCollection.find().toArray();
      res.send(result);
    });

    app.post('/purchase-bulk-return', async (req, res) => {
      const { stockAllocations: _ignore, ...item } = req.body;
      item.createdAt = new Date().toISOString();
      const plan = await buildBulkReturnPlan(item.items || []);
      if (!plan.ok) return res.status(400).send({ message: 'স্টকে পণ্য নেই!', shortages: plan.shortages });
      item.stockAllocations = plan.allocations;
      if (item.payment && Number(item.payment.amount) > 0) {
        item.status = 'Approved';
        item.approvedAt = item.createdAt;
      } else {
        item.status = 'Pending';
      }
      const result = await purchaseBulkReturnCollection.insertOne(item);
      res.send(result);
    });

    app.get('/purchase-bulk-return/:id', async (req, res) => {
      const id = req.params.id;
      const query = { _id: new ObjectId(id) };
      const result = await purchaseBulkReturnCollection.findOne(query);
      res.send(result);
    });

    app.put('/purchase-bulk-return/:id', async (req, res) => {
      const id = req.params.id;
      const query = { _id: new ObjectId(id) };
      const { _id: _ignoreId, stockAllocations: _ignoreAlloc, ...updatedData } = req.body;
      updatedData.editedAt = new Date().toISOString();
      if (updatedData.payment && Number(updatedData.payment.amount) > 0) {
        updatedData.status = 'Approved';
        updatedData.approvedAt = new Date().toISOString();
      } else {
        delete updatedData.status;
        delete updatedData.approvedAt;
      }
      const plan = await buildBulkReturnPlan(updatedData.items || [], id);
      if (!plan.ok) return res.status(400).send({ message: 'স্টকে পণ্য নেই!', shortages: plan.shortages });
      updatedData.stockAllocations = plan.allocations;
      const result = await purchaseBulkReturnCollection.updateOne(query, { $set: updatedData });
      res.send(result);
    });

    app.patch('/purchase-bulk-return/:id/approve', async (req, res) => {
      try {
        const result = await purchaseBulkReturnCollection.updateOne(
          { _id: new ObjectId(req.params.id) },
          { $set: { status: 'Approved', approvedAt: new Date().toISOString() } }
        );
        res.send(result);
      } catch (err) {
        res.status(500).send({ message: 'Approve failed' });
      }
    });

    app.delete('/purchase-bulk-return/:id', async (req, res) => {
      const id = req.params.id;
      const query = { _id: new ObjectId(id) };
      const oldBulk = await purchaseBulkReturnCollection.findOne(query);
      if (oldBulk && oldBulk.fromPurchase && oldBulk.purchaseId && ObjectId.isValid(oldBulk.purchaseId)) {
        const pq = { _id: new ObjectId(oldBulk.purchaseId) };
        const pur = await purchaseCollection.findOne(pq);
        if (pur) {
          const retAdj = toNum(pur.returnAdjustmentAmount);
          await purchaseCollection.updateOne(pq, {
            $set: { returnItems: [], payableAmount: Math.round((toNum(pur.payableAmount) + retAdj) * 100) / 100 },
            $unset: { returnAdjustmentAmount: '' },
          });
        }
      }
      const result = await purchaseBulkReturnCollection.deleteOne(query);
      res.send(result);
    });

    // purchase related api

    // return entry te exact time (createdAt) boshiye dey, age thakle sheta e rakhe
    const stampReturns = (newList = [], oldList = [], withStatus = false) => {
      const oldMap = new Map((oldList || []).map((r) => [String(r.returnId), r]));
      const sig = (r) =>
        JSON.stringify([r.items, r.freeItems, r.totalReturnPcs, r.totalReturnFreeQty, r.totalReturnFreeItemsQty, r.totalReturnAmount]);
      const now = new Date().toISOString();
      return (newList || []).map((r) => {
        const old = oldMap.get(String(r.returnId));
        const out = { ...r, createdAt: r.createdAt || old?.createdAt || now };
        if (withStatus) {
          const hasPay = r.payment && Number(r.payment.amount) > 0;
          const wasApproved = old ? (old.status || 'Approved') === 'Approved' : false;
          const nowApproved = wasApproved || hasPay || r.status === 'Approved';
          out.status = nowApproved ? 'Approved' : 'Pending';
          if (nowApproved && !wasApproved) out.approvedAt = now;
          else if (old?.approvedAt) out.approvedAt = old.approvedAt;
        }
        if (old) {
          if (sig(old) !== sig(r)) out.editedAt = now;
          else if (old.editedAt) out.editedAt = old.editedAt;
        }
        return out;
      });
    };

    // stock-purchase related api
    app.get('/stock-purchase', async (req, res) => {
      const result = await stockPurchaseCollection.find().toArray();
      res.send(result);
    });

    app.get('/stock-purchase/:id', async (req, res) => {
      const id = req.params.id;
      const query = { _id: new ObjectId(id) };
      const result = await stockPurchaseCollection.findOne(query);
      res.send(result);
    });

    // batch er sell price update (shudhu sellPrice)
    app.patch('/stock-purchase/:id/sell-price', async (req, res) => {
      try {
        const id = req.params.id;
        const price = Number(req.body.sellPrice);
        if (isNaN(price) || price < 0) {
          return res.status(400).send({ message: 'Invalid sell price' });
        }
        const rounded = Math.round(price * 100) / 100;
        const batch = await stockPurchaseCollection.findOne({ _id: new ObjectId(id) });
        if (!batch) return res.status(404).send({ message: 'Batch not found' });

        const result = await stockPurchaseCollection.updateOne(
          { _id: new ObjectId(id) },
          { $set: { sellPrice: rounded } }
        );

        // Purchase er item er sellPrice o update, jate purchase edit korle ei price ashe
        if (batch.purchaseId) {
          if (batch.isFreeProduct) {
            await purchaseCollection.updateOne(
              { _id: new ObjectId(batch.purchaseId), 'freeItems.productId': batch.productId },
              { $set: { 'freeItems.$.sellPricePcs': rounded } }
            );
          } else {
            await purchaseCollection.updateOne(
              { _id: new ObjectId(batch.purchaseId), 'items.productId': batch.productId },
              { $set: { 'items.$.sellPrice': rounded } }
            );
          }
        }
        res.send(result);
      } catch (err) {
        res.status(500).send({ message: 'Update failed' });
      }
    });



    app.get('/purchase', async (req, res) => {
      const result = await purchaseCollection.find().toArray();
      res.send(result);
    });

    app.get('/purchase/:id', async (req, res) => {
      const id = req.params.id;
      const query = { _id: new ObjectId(id) };
      const result = await purchaseCollection.findOne(query);
      res.send(result);
    });

    // একটা purchase return Approve (শুধু ওই entry, অন্যগুলো ছোঁয়া হয় না)
    app.patch('/purchase/:id/return/:returnId/approve', async (req, res) => {
      const { id, returnId } = req.params;
      if (!ObjectId.isValid(id)) return res.status(404).send({ message: 'Purchase not found' });
      const result = await purchaseCollection.updateOne(
        { _id: new ObjectId(id), returnHistory: { $elemMatch: { returnId, status: 'Pending' } } },
        { $set: { 'returnHistory.$.status': 'Approved', 'returnHistory.$.approvedAt': new Date().toISOString() } }
      );
      res.send(result);
    });

    // একটা purchase return delete (শুধু ওই entry)
    app.delete('/purchase/:id/return/:returnId', async (req, res) => {
      const { id, returnId } = req.params;
      if (!ObjectId.isValid(id)) return res.status(404).send({ message: 'Purchase not found' });
      const result = await purchaseCollection.updateOne(
        { _id: new ObjectId(id), 'returnHistory.returnId': returnId },
        { $pull: { returnHistory: { returnId } } }
      );
      if (result.modifiedCount === 0) return res.status(404).send({ message: 'Return not found' });
      res.send(result);
    });

    // একটা sales return delete (stock ঠিক করে, শুধু ওই entry)
    app.delete('/sales/:id/return/:returnId', async (req, res) => {
      const { id, returnId } = req.params;
      if (!ObjectId.isValid(id)) return res.status(404).send({ message: 'Order not found' });
      const existing = await salesCollection.findOne({ _id: new ObjectId(id) });
      if (!existing) return res.status(404).send({ message: 'Order not found' });
      const hist = existing.returnHistory || [];
      if (!hist.some((r) => String(r.returnId) === String(returnId))) {
        return res.status(404).send({ message: 'Return not found' });
      }
      const newHist = hist.filter((r) => String(r.returnId) !== String(returnId));
      const setDoc = { returnHistory: newHist };
      if ((existing.stockAllocations || []).length > 0) {
        setDoc.stockAllocations = await adjustReturnStock(existing, newHist);
      }
      const result = await salesCollection.updateOne({ _id: existing._id }, { $set: setDoc });
      res.send(result);
    });

    const recentKeys = new Set();
    app.post('/purchase', async (req, res) => {
      const item = req.body;
      if (toNum(item.paidAmount) > 0 && item.paymentMethod) {
        item.paymentDate = new Date().toISOString();
      }
      if (item.invoiceNo) {
        const key = `p:${tenantStore.getStore()?.dbName}:${item.invoiceNo}`;
        if (recentKeys.has(key)) return res.send({ acknowledged: true, duplicate: true });
        recentKeys.add(key);
        setTimeout(() => recentKeys.delete(key), 15000);
        res.on('finish', () => { if (res.statusCode >= 400) recentKeys.delete(key); });
      }
      const result = await purchaseCollection.insertOne(item);
      res.send(result);
    });

    app.delete('/purchase/:id', async (req, res) => {
      const id = req.params.id;
      const query = { _id: new ObjectId(id) };
      const delPur = await purchaseCollection.findOne(query);
      if (delPur) {
        const why = await purchaseLocked(delPur);
        if (why) {
          return res.status(400).send({
            message: why === 'return'
              ? 'এই purchase এ return আছে, তাই delete করা যাবে না!'
              : 'এই purchase এর পণ্য বিক্রি / return / damage / adjustment এ গেছে, তাই delete করা যাবে না!',
          });
        }
      }
      const result = await purchaseCollection.deleteOne(query);

      // purchase delete hole tar stock-purchase batch gulo o delete hobe
      await stockPurchaseCollection.deleteMany({ purchaseId: id });
      await purchaseBulkReturnCollection.deleteMany({ purchaseId: id });
      res.send(result);
    });

    app.put('/purchase/:id', async (req, res) => {
      const id = req.params.id;
      const query = { _id: new ObjectId(id) };
      const { unsetFields: unsetFieldsRaw, returnOnly, stockCreated: _ignoreStockCreated, _id: _ignoreId, createdAt: _ignoreCreated, ...updatedData } = req.body;
      const unsetFields = cleanUnset(unsetFieldsRaw);

      const updateDoc = {
        $set: updatedData,
      };

      if (Array.isArray(unsetFields) && unsetFields.length > 0) {
        updateDoc.$unset = {};
        unsetFields.forEach((field) => {
          updateDoc.$unset[field] = "";
        });
      }

      // Already Received purchase edit hole purana batch muche notun kore banano hobe
      const oldPurchase = await purchaseCollection.findOne(query);
      if (Array.isArray(updatedData.returnHistory)) {
        updatedData.returnHistory = stampReturns(updatedData.returnHistory, oldPurchase?.returnHistory, true);
      }
      const wasReceived = oldPurchase?.receiveStatus === 'Received' || oldPurchase?.receiveStatus === 'Yes';

      // purchase return এ বাড়তি qty ফেরত দেওয়া যাবে না (server এ stock যাচাই)
      if (oldPurchase && Array.isArray(updatedData.returnHistory)) {
        const pools = await loadStockPools();
        const newP = { returnHistory: updatedData.returnHistory };
        const shortages = [];
        pools.forEach((x) => {
          if (String(x.b.purchaseId) !== String(id)) return;
          const o = getBatchReturnedSplit(x.b, oldPurchase);
          const n = getBatchReturnedSplit(x.b, newP);
          if (n.paid > o.paid && x.paid + o.paid - n.paid < 0) {
            shortages.push({ productName: `${x.b.productName} (Main)`, need: n.paid - o.paid, available: x.paid });
          }
          if (n.free > o.free && x.free + o.free - n.free < 0) {
            shortages.push({ productName: `${x.b.productName} (Free)`, need: n.free - o.free, available: x.free });
          }
        });
        if (shortages.length > 0) return res.status(400).send({ message: 'স্টকে পণ্য নেই! (বাড়তি return দেওয়া যাবে না)', shortages });
      }

      // damageItems notun add/change hole exact time (damageAt) boshiye dey
      if (Array.isArray(updatedData.damageItems) && updatedData.damageItems.length > 0) {
        const dSig = (list) =>
          JSON.stringify(
            (list || []).map((i) => [String(i.productId), toNum(i.totalQty), toNum(i.freeQty), toNum(i.buyPrice)])
          );
        if (!oldPurchase?.damageAt || dSig(oldPurchase?.damageItems) !== dSig(updatedData.damageItems)) {
          updatedData.damageAt = new Date().toISOString();
        }
      }

      // Payment date / payment edit date track kora (Company Ledger er jonno)
      const hadPaid =
        oldPurchase &&
        oldPurchase.paidAmount !== undefined &&
        oldPurchase.paidAmount !== null &&
        oldPurchase.paidAmount !== '';
      const hasNewPaid =
        updatedData.paidAmount !== undefined &&
        updatedData.paidAmount !== null &&
        updatedData.paidAmount !== '';
      if (hasNewPaid && toNum(updatedData.paidAmount) > 0 && returnOnly !== true) {
        if (!hadPaid) {
          updatedData.paymentDate = new Date().toISOString();
        } else if (
          Number(oldPurchase.paidAmount) !== Number(updatedData.paidAmount) ||
          (oldPurchase.paymentMethod || '') !== (updatedData.paymentMethod || '') ||
          JSON.stringify(oldPurchase.paymentAccount || {}) !== JSON.stringify(updatedData.paymentAccount || {})
        ) {
          updatedData.paymentEditedAt = new Date().toISOString();
        }
      }
      if (Array.isArray(unsetFields) && unsetFields.includes('paidAmount')) {
        updateDoc.$unset.paymentDate = "";
        updateDoc.$unset.paymentEditedAt = "";
      }

      // Prothom bar receive hole, original ORDER data orderSnapshot e save thakbe (items = receive data)
      if (oldPurchase && !wasReceived && updatedData.receiveStatus === 'Received' && !oldPurchase.orderSnapshot) {
        updatedData.orderSnapshot = {
          items: oldPurchase.items || [],
          freeItems: oldPurchase.freeItems || [],
          subTotal: oldPurchase.subTotal ?? oldPurchase.grandTotal,
          productWiseDiscount: oldPurchase.productWiseDiscount,
          productWiseDiscountPercent: oldPurchase.productWiseDiscountPercent,
          overallDiscount: oldPurchase.overallDiscount,
          overallDiscountType: oldPurchase.overallDiscountType,
          overallDiscountValue: oldPurchase.overallDiscountValue,
          adjustment: oldPurchase.adjustment,
          payableAmount: oldPurchase.payableAmount,
        };
      }
      if (wasReceived && updatedData.receiveStatus === 'Received' && !Array.isArray(updatedData.returnHistory) && returnOnly !== true) {
        await stockPurchaseCollection.deleteMany({ purchaseId: id });
        await purchaseCollection.updateOne(query, { $unset: { stockCreated: "" } });
      }

      const result = await purchaseCollection.updateOne(query, updateDoc);


      // Receive hole purchase theke stock-purchase a batch toiri hobe (purchase thakbei)
      if (updatedData.receiveStatus === 'Received') {
        // atomic lock: ek shathe 2ta request ashleo shudhu ekta e pass korbe
        const claim = await purchaseCollection.updateOne(
          { _id: new ObjectId(id), stockCreated: { $ne: true } },
          { $set: { stockCreated: true } }
        );
        const alreadyInStock = await stockPurchaseCollection.findOne({ purchaseId: id });

        if (claim.modifiedCount === 1 && !alreadyInStock) {
          const purchase = await purchaseCollection.findOne(query);

          if (purchase) {
            const round2 = (n) => Math.round((Number(n) || 0) * 100) / 100;
            const round4 = (n) => Math.round((Number(n) || 0) * 10000) / 10000;

            const items = purchase.items || [];
            const freeItems = purchase.freeItems || [];
            const itemsSubtotalSum = items.reduce((s, it) => s + (Number(it.itemTotal ?? it.subtotal) || 0), 0);
            // Return Adjustment ও Damage Adjustment cost হিসাব থেকে বাদ (আবার যোগ করে আগের payable বের করা হলো)
            // Cost shudhu product subtotal - overall discount +/- adjustment theke hisab hobe
            // (Return / Damage / Previous Due / Get adjustment ar payable clamp er kono effect nai)
            const overallVal =
              purchase.overallDiscountValue !== undefined && purchase.overallDiscountValue !== null
                ? toNum(purchase.overallDiscountValue)
                : purchase.overallDiscountType === 'percent'
                  ? (itemsSubtotalSum * toNum(purchase.overallDiscount)) / 100
                  : toNum(purchase.overallDiscount);
            const adjAmt = toNum(purchase.adjustment?.amount);
            const payable = Math.max(
              itemsSubtotalSum - overallVal + (purchase.adjustment?.type === '-' ? -adjAmt : adjAmt),
              0
            );

            // Common info (protita batch a thakbe)
            const common = {
              purchaseId: id,
              invoiceNo: purchase.invoiceNo,
              company: purchase.company,
              companyContact: purchase.phone || '',
              purchaseDate: purchase.purchaseDate,
              receiveDate: purchase.receiveDate,
              createdAt: new Date(),
            };

            // Main product batch
            const mainBatches = items.map((it, idx) => {
              const paidQty = Number(it.totalPcs) || 0;
              const freeQty = Number(it.freeTotalQty) || 0;
              const stockQty = paidQty + freeQty;
              const buyPrice = Number(it.buyPrice) || 0;
              const grossAmount = round2(buyPrice * paidQty);
              const itemSubtotal = Number(it.itemTotal ?? it.subtotal) || 0;
              const itemDiscount = round2(grossAmount - itemSubtotal);

              // Overall discount + adjustment, subtotal onujayi bhag kore nilam
              const netCost = itemsSubtotalSum > 0
                ? round2((payable * itemSubtotal) / itemsSubtotalSum)
                : 0;

              return {
                ...common,
                batchNo: `${purchase.invoiceNo}-${idx + 1}`,
                isFreeProduct: false,
                parentMode: it.parentMode === true,
                subUnit: it.subUnit || '',
                pcsPerUnit: Number(it.pcsPerUnit) || 1,
                pcsPerSub: Number(it.pcsPerSub) || 0,
                subQty: Number(it.subQty) || 0,
                freeSubQty: Number(it.freeSubQty) || 0,
                productId: it.productId,
                productName: it.productName,
                unit: it.unit,
                unitQty: Number(it.unitQty) || 0,
                pcsQty: Number(it.pcsQty) || 0,
                buyPrice,                       // list buy price (per pcs)
                sellPrice: Number(it.sellPrice) || 0, // sell price (per pcs)
                grossAmount,                    // discount er age
                itemDiscount,                   // product wise discount
                netCost,                        // sob discount/adjustment er por total kotho porse
                paidQty,                        // kena qty
                freeQty,                        // free pawa qty
                freeUnitQty: Number(it.freeUnitQty) || 0,
                freePcsQty: Number(it.freePcsQty) || 0,
                stockQty,                       // ei batch a mot qty
                availableQty: stockQty,         // ekhon stock a koto ase
                costPerPcs: paidQty > 0 ? round4(netCost / paidQty) : 0, // per pcs cost (free qty hisabe dhora hoy na)
              };
            });

            // Others Free product batch (cost 0)
            const freeBatches = freeItems.map((it, idx) => {
              const qty = Number(it.totalQty) || 0;
              return {
                ...common,
                batchNo: `${purchase.invoiceNo}-F${idx + 1}`,
                isFreeProduct: true,
                parentMode: it.parentMode === true,
                subUnit: it.subUnit || '',
                pcsPerUnit: Number(it.pcsPerUnit) || 1,
                pcsPerSub: Number(it.pcsPerSub) || 0,
                subQty: Number(it.subQty) || 0,
                productId: it.productId,
                productName: it.productName,
                unit: it.unit,
                unitQty: Number(it.unitQty) || 0,
                pcsQty: Number(it.pcsQty) || 0,
                buyPrice: 0,
                sellPrice: Number(it.sellPricePcs) || 0,
                grossAmount: 0,
                itemDiscount: 0,
                netCost: 0,
                paidQty: 0,
                freeQty: qty,
                stockQty: qty,
                availableQty: qty,
                costPerPcs: 0,
              };
            });

            const allBatches = [...mainBatches, ...freeBatches];
            if (allBatches.length > 0) {
              await stockPurchaseCollection.insertMany(allBatches);
            }
          }
        }
      }

      // Purchase theke return product thakle purchase-bulk-return e sync hobe
      if (updatedData.receiveStatus === 'Received') {
        const p = await purchaseCollection.findOne(query);
        const retItems = (p?.returnItems || []).filter(
          (it) => toNum(it.totalQty) > 0 || toNum(it.freeQty) > 0
        );
        if (retItems.length > 0) {
          const bulkItems = retItems.map((it) => ({
            productId: it.productId,
            productName: it.productName,
            company: it.company || p.company,
            companyContact: it.companyContact || p.phone || '',
            buyPrice: toNum(it.buyPrice),
            sellPrice: 0,
            unit: it.unit,
            parentMode: it.parentMode === true,
            subUnit: it.subUnit || '',
            pcsPerUnit: toNum(it.pcsPerUnit) || 1,
            pcsPerSub: toNum(it.pcsPerSub),
            unitQty: toNum(it.unitQty),
            subQty: toNum(it.subQty),
            pcsQty: toNum(it.pcsQty),
            totalPcs: toNum(it.totalQty),
            freeUnitQty: toNum(it.freeUnitQty),
            freeSubQty: toNum(it.freeSubQty),
            freePcsQty: toNum(it.freePcsQty),
            freeTotalQty: toNum(it.freeQty),
            itemTotal: toNum(it.itemTotal ?? it.subtotal),
          }));
          const total = Math.round(bulkItems.reduce((s, i) => s + i.itemTotal, 0) * 100) / 100;
          const existingBulk = await purchaseBulkReturnCollection.findOne({ purchaseId: id });
          const bulkPlan = await buildBulkReturnPlan(bulkItems, existingBulk?._id || null);
          await purchaseBulkReturnCollection.updateOne(
            { purchaseId: id },
            {
              $set: {
                fromPurchase: true,
                purchaseId: id,
                invoiceNo: p.invoiceNo,
                company: p.company,
                phone: p.phone,
                address: p.address,
                category: p.category,
                returnDate: p.receiveDate || p.purchaseDate,
                items: bulkItems,
                returnAmount: total,
                note: p.orderNote || '',
                stockAllocations: bulkPlan.ok ? bulkPlan.allocations : [],
                ...(existingBulk && JSON.stringify(existingBulk.items || []) !== JSON.stringify(bulkItems)
                  ? { editedAt: new Date().toISOString() }
                  : {}),
              },
              $setOnInsert: { createdAt: new Date().toISOString() },
            },
            { upsert: true }
          );
        } else {
          await purchaseBulkReturnCollection.deleteOne({ purchaseId: id });
        }
      }

      res.send(result);
    });



    // ===== Sales stock helpers =====
    const toNum = (v) => Number(v) || 0;

    // purchase return বাদ দিয়ে batch এর return qty
    const getBatchReturned = (batch, purchase) => {
      let ret = 0;
      (purchase?.returnHistory || []).forEach((r) => {
        if (batch.isFreeProduct) {
          (r.freeItems || []).forEach((it) => {
            if (it.productId === batch.productId) ret += toNum(it.returnTotalQty);
          });
        } else {
          (r.items || []).forEach((it) => {
            if (it.productId === batch.productId) {
              ret += toNum(it.returnTotalQty) + toNum(it.returnFreeTotalQty ?? it.returnFreeQty);
            }
          });
        }
      });
      return ret;
    };

    // batch er date (receiveDate -> purchaseDate -> createdAt) theke time ber kora
    const batchTime = (b) => {
      const s = String(b.receiveDate || b.purchaseDate || '').split(',')[0].trim();
      let t = NaN;
      if (s.includes('/')) {
        const [d, m, y] = s.split('/').map(Number);
        t = new Date(y, m - 1, d).getTime();
      } else if (s) {
        t = new Date(s).getTime();
      }
      return isNaN(t) ? new Date(b.createdAt).getTime() : t;
    };

    // stock check + FIFO (purane batch age) allocation
    // purchase return (paid / free alada)
    const getBatchReturnedSplit = (batch, purchase) => {
      let paid = 0;
      let free = 0;
      (purchase?.returnHistory || []).forEach((r) => {
        if (batch.isFreeProduct) {
          (r.freeItems || []).forEach((it) => {
            if (it.productId === batch.productId) free += toNum(it.returnTotalQty);
          });
        } else {
          (r.items || []).forEach((it) => {
            if (it.productId === batch.productId) {
              paid += toNum(it.returnTotalQty);
              free += toNum(it.returnFreeTotalQty ?? it.returnFreeQty);
            }
          });
        }
      });
      return { paid, free };
    };

    // Main -> shudhu main(paid) stock theke, Free/Others -> shudhu free stock theke (FIFO)
    const buildStockPlan = async (items = [], freeItems = [], excludeSaleId = null, opts = {}) => {
      const allowBorrow = opts.allowBorrow === true;
      const borrowFeatures = await featureCollection
        .find({ key: { $in: ['mainFromFreeStock', 'freeFromMainStock'] } })
        .toArray();
      const allowMainFromFree = borrowFeatures.some((f) => f.key === 'mainFromFreeStock' && f.enabled === true);
      const allowFreeFromMain = borrowFeatures.some((f) => f.key === 'freeFromMainStock' && f.enabled === true);
      const need = new Map();
      const add = (pid, name, main, free, others) => {
        const total = main + free + others;
        if (!pid || total <= 0) return;
        const key = String(pid);
        if (!need.has(key)) need.set(key, { productName: name, qty: 0, main: 0, free: 0, others: 0 });
        const n = need.get(key);
        n.main += main;
        n.free += free;
        n.others += others;
        n.qty += total;
      };
      items.forEach((it) => add(it.productId, it.productName, toNum(it.totalPcs), toNum(it.freeQty), 0));
      freeItems.forEach((it) => add(it.productId, it.productName, 0, 0, toNum(it.totalQty)));

      if (need.size === 0) return { ok: true, shortages: [], borrows: [], allocations: [] };

      const batches = await stockPurchaseCollection
        .find({
          $or: [
            { productId: { $in: [...need.keys()] } },
            { productName: { $in: [...need.values()].map((n) => n.productName) } },
          ],
        })
        .toArray();

      batches.sort((a, b) => {
        const diff = batchTime(a) - batchTime(b);
        if (diff !== 0) return diff;
        return new Date(a.createdAt).getTime() - new Date(b.createdAt).getTime();
      });

      const purchaseIds = [...new Set(batches.map((b) => b.purchaseId).filter(Boolean))]
        .map((i) => { try { return new ObjectId(i); } catch (e) { return null; } })
        .filter(Boolean);
      const purchases = purchaseIds.length
        ? await purchaseCollection.find({ _id: { $in: purchaseIds } }).toArray()
        : [];
      const pMap = new Map(purchases.map((p) => [String(p._id), p]));

      const poolOf = (a) => a.pool || ((a.kind || 'main') === 'main' ? 'paid' : 'free');

      const usedSales = await salesCollection
        .find({ 'stockAllocations.0': { $exists: true } })
        .toArray();
      const used = new Map();
      usedSales.forEach((s) => {
        if (excludeSaleId && String(s._id) === String(excludeSaleId)) return;
        (s.stockAllocations || []).forEach((a) => {
          const k = String(a.batchId);
          const cur = used.get(k) || { paid: 0, free: 0 };
          cur[poolOf(a)] += Math.max(toNum(a.qty) - toNum(a.returned), 0);
          used.set(k, cur);
        });
      });

      const usedBulkRets = await purchaseBulkReturnCollection
        .find({ 'stockAllocations.0': { $exists: true } })
        .toArray();
      usedBulkRets.forEach((r) => {
        (r.stockAllocations || []).forEach((a) => {
          const k = String(a.batchId);
          const cur = used.get(k) || { paid: 0, free: 0 };
          cur[a.pool === 'paid' ? 'paid' : 'free'] += toNum(a.qty);
          used.set(k, cur);
        });
      });
      await applySalesBulkReturnsToUsed(used);
      await applyDamageToUsed(used);
      await applyAdjustmentsToUsed(used);

      const pools = batches.map((b) => {
        const ret = getBatchReturnedSplit(b, pMap.get(String(b.purchaseId)));
        const u = used.get(String(b._id)) || { paid: 0, free: 0 };
        if (b.isFreeProduct) {
          return { b, paid: 0, free: Math.max(toNum(b.freeQty) - ret.free - (u.paid + u.free), 0) };
        }
        return {
          b,
          paid: Math.max(toNum(b.paidQty) - ret.paid - u.paid, 0),
          free: Math.max(toNum(b.freeQty) - ret.free - u.free, 0),
        };
      });

      const shortages = [];
      const borrows = [];
      const allocations = [];

      const takeFrom = (list, poolKey, kind, pid, want) => {
        let remaining = want;
        for (const x of list) {
          if (remaining <= 0) break;
          const t = Math.min(x[poolKey], remaining);
          if (t <= 0) continue;
          x[poolKey] -= t;
          allocations.push({
            batchId: String(x.b._id),
            batchNo: x.b.batchNo,
            productId: pid,
            kind,
            pool: poolKey,
            qty: t,
            returned: 0,
          });
          remaining -= t;
        }
        return remaining;
      };

      for (const [pid, n] of need) {
        const list = pools.filter(
          (x) => String(x.b.productId) === pid
        );
        const totalPaid = list.reduce((s, x) => s + x.paid, 0);
        const totalFree = list.reduce((s, x) => s + x.free, 0);

        const needMain = n.main;
        const needFree = n.free + n.others;
        const mainShort = Math.max(needMain - totalPaid, 0);
        const freeShort = Math.max(needFree - totalFree, 0);
        const surplusPaid = Math.max(totalPaid - needMain, 0);
        const surplusFree = Math.max(totalFree - needFree, 0);

        let mainFromFree = 0;
        let freeFromMain = 0;
        let hardShort = false;

        if (mainShort > 0) {
          if (allowMainFromFree && surplusFree >= mainShort) mainFromFree = mainShort;
          else {
            shortages.push({ productName: `${n.productName} (Main)`, need: needMain, available: totalPaid });
            hardShort = true;
          }
        }
        if (freeShort > 0) {
          if (allowFreeFromMain && surplusPaid >= freeShort) freeFromMain = freeShort;
          else {
            shortages.push({ productName: `${n.productName} (Free)`, need: needFree, available: totalFree });
            hardShort = true;
          }
        }
        if (hardShort) continue;

        if ((mainFromFree > 0 || freeFromMain > 0) && !allowBorrow) {
          borrows.push(
            mainFromFree > 0
              ? { productName: n.productName, direction: 'free_to_main', need: needMain, have: totalPaid, borrowQty: mainFromFree, otherAvailable: totalFree, otherNeed: needFree }
              : { productName: n.productName, direction: 'main_to_free', need: needFree, have: totalFree, borrowQty: freeFromMain, otherAvailable: totalPaid, otherNeed: needMain }
          );
          continue;
        }

        takeFrom(list, 'paid', 'main', pid, needMain - mainFromFree);
        const ownFreeTotal = needFree - freeFromMain;
        const ownFree = Math.min(n.free, ownFreeTotal);
        const ownOthers = ownFreeTotal - ownFree;
        takeFrom(list, 'free', 'free', pid, ownFree);
        takeFrom(list, 'free', 'others', pid, ownOthers);

        if (mainFromFree > 0) takeFrom(list, 'free', 'main', pid, mainFromFree);
        if (freeFromMain > 0) {
          takeFrom(list, 'paid', 'free', pid, n.free - ownFree);
          takeFrom(list, 'paid', 'others', pid, n.others - ownOthers);
        }
      }

      return { ok: shortages.length === 0 && borrows.length === 0, shortages, borrows, allocations };
    };

    // (purano buildStockPlan, ar use hocche na)
    const buildStockPlanUnused = async (items = [], freeItems = [], excludeSaleId = null) => {
      const need = new Map();
      const add = (pid, name, main, free, others) => {
        const total = main + free + others;
        if (!pid || total <= 0) return;
        const key = String(pid);
        if (!need.has(key)) need.set(key, { productName: name, qty: 0, main: 0, free: 0, others: 0 });
        const n = need.get(key);
        n.main += main;
        n.free += free;
        n.others += others;
        n.qty += total;
      };
      items.forEach((it) => add(it.productId, it.productName, toNum(it.totalPcs), toNum(it.freeQty), 0));
      freeItems.forEach((it) => add(it.productId, it.productName, 0, 0, toNum(it.totalQty)));

      if (need.size === 0) return { ok: true, shortages: [], allocations: [] };

      const batches = await stockPurchaseCollection
        .find({
          $or: [
            { productId: { $in: [...need.keys()] } },
            { productName: { $in: [...need.values()].map((n) => n.productName) } },
          ],
        })
        .toArray();

      batches.sort((a, b) => {
        const diff = batchTime(a) - batchTime(b);
        if (diff !== 0) return diff;
        return new Date(a.createdAt).getTime() - new Date(b.createdAt).getTime();
      });

      const purchaseIds = [...new Set(batches.map((b) => b.purchaseId).filter(Boolean))]
        .map((i) => { try { return new ObjectId(i); } catch (e) { return null; } })
        .filter(Boolean);
      const purchases = purchaseIds.length
        ? await purchaseCollection.find({ _id: { $in: purchaseIds } }).toArray()
        : [];
      const pMap = new Map(purchases.map((p) => [String(p._id), p]));

      // ager sales theke batch wise main/free/others koto gese
      const usedSales = await salesCollection
        .find({ 'stockAllocations.0': { $exists: true } })
        .toArray();
      const used = new Map();
      usedSales.forEach((s) => {
        if (excludeSaleId && String(s._id) === String(excludeSaleId)) return;
        (s.stockAllocations || []).forEach((a) => {
          const k = String(a.batchId);
          const cur = used.get(k) || { main: 0, free: 0, others: 0 };
          const kind = a.kind || 'main';
          cur[kind] = (cur[kind] || 0) + Math.max(toNum(a.qty) - toNum(a.returned), 0);
          used.set(k, cur);
        });
      });

      // protita batch er alada paid pool & free pool
      const pools = batches.map((b) => {
        const ret = getBatchReturnedSplit(b, pMap.get(String(b.purchaseId)));
        const u = used.get(String(b._id)) || { main: 0, free: 0, others: 0 };
        if (b.isFreeProduct) {
          return {
            b,
            paid: 0,
            free: Math.max(toNum(b.freeQty) - ret.free - (u.main + u.free + u.others), 0),
          };
        }
        return {
          b,
          paid: Math.max(toNum(b.paidQty) - ret.paid - u.main, 0),
          free: Math.max(toNum(b.freeQty) - ret.free - u.free - u.others, 0),
        };
      });

      const shortages = [];
      const allocations = [];

      for (const [pid, n] of need) {
        const list = pools.filter(
          (x) => String(x.b.productId) === pid
        );
        const totalPaid = list.reduce((s, x) => s + x.paid, 0);
        const totalFree = list.reduce((s, x) => s + x.free, 0);

        let short = false;
        if (totalPaid < n.main) {
          shortages.push({ productName: `${n.productName} (Main)`, need: n.main, available: totalPaid });
          short = true;
        }
        if (totalFree < n.free + n.others) {
          shortages.push({ productName: `${n.productName} (Free)`, need: n.free + n.others, available: totalFree });
          short = true;
        }
        if (short) continue;

        for (const [kind, want] of [['main', n.main], ['free', n.free], ['others', n.others]]) {
          let remaining = want;
          const poolKey = kind === 'main' ? 'paid' : 'free';
          for (const x of list) {
            if (remaining <= 0) break;
            const take = Math.min(x[poolKey], remaining);
            if (take <= 0) continue;
            x[poolKey] -= take;
            allocations.push({ batchId: String(x.b._id), batchNo: x.b.batchNo, productId: pid, kind, qty: take, returned: 0 });
            remaining -= take;
          }
        }
      }

      return { ok: shortages.length === 0, shortages, allocations };
    };

    // (purano version, ar use hocche na)
    const buildStockPlanOld = async (items = [], freeItems = []) => {
      const need = new Map();
      const add = (pid, name, main, free, others) => {
        const total = main + free + others;
        if (!pid || total <= 0) return;
        const key = String(pid);
        if (!need.has(key)) need.set(key, { productName: name, qty: 0, main: 0, free: 0, others: 0 });
        const n = need.get(key);
        n.main += main;
        n.free += free;
        n.others += others;
        n.qty += total;
      };
      items.forEach((it) => add(it.productId, it.productName, toNum(it.totalPcs), toNum(it.freeQty), 0));
      freeItems.forEach((it) => add(it.productId, it.productName, 0, 0, toNum(it.totalQty)));

      if (need.size === 0) return { ok: true, shortages: [], allocations: [] };

      const batches = await stockPurchaseCollection
        .find({
          $or: [
            { productId: { $in: [...need.keys()] } },
            { productName: { $in: [...need.values()].map((n) => n.productName) } },
          ],
        })
        .toArray();

      // FIFO: age je purchase/receive hoyeche sheta age use hobe
      batches.sort((a, b) => {
        const diff = batchTime(a) - batchTime(b);
        if (diff !== 0) return diff;
        return new Date(a.createdAt).getTime() - new Date(b.createdAt).getTime();
      });

      const purchaseIds = [...new Set(batches.map((b) => b.purchaseId).filter(Boolean))]
        .map((i) => { try { return new ObjectId(i); } catch (e) { return null; } })
        .filter(Boolean);
      const purchases = purchaseIds.length
        ? await purchaseCollection.find({ _id: { $in: purchaseIds } }).toArray()
        : [];
      const pMap = new Map(purchases.map((p) => [String(p._id), p]));

      const shortages = [];
      const allocations = [];

      for (const [pid, n] of need) {
        const list = batches
          .filter((b) => String(b.productId) === pid || b.productName === n.productName)
          .map((b) => ({
            b,
            avail: Math.max(toNum(b.availableQty) - getBatchReturned(b, pMap.get(String(b.purchaseId))), 0),
          }));
        const totalAvail = list.reduce((s, x) => s + x.avail, 0);

        if (totalAvail < n.qty) {
          shortages.push({ productName: n.productName, need: n.qty, available: totalAvail });
          continue;
        }

        for (const [kind, want] of [['main', n.main], ['free', n.free], ['others', n.others]]) {
          let remaining = want;
          for (const x of list) {
            if (remaining <= 0) break;
            const take = Math.min(x.avail, remaining);
            if (take <= 0) continue;
            x.avail -= take;
            allocations.push({ batchId: String(x.b._id), batchNo: x.b.batchNo, productId: pid, kind, qty: take, returned: 0 });
            remaining -= take;
          }
        }
      }

      return { ok: shortages.length === 0, shortages, allocations };
    };

    const applyAllocations = async (allocations = []) => {
      for (const a of allocations) {
        await stockPurchaseCollection.updateOne(
          { _id: new ObjectId(a.batchId) },
          { $inc: { availableQty: -toNum(a.qty) } }
        );
      }
    };

    // sales return history theke product wise total return qty
    const sumReturns = (history = []) => {
      const map = new Map();
      const add = (pid, kind, qty) => {
        const k = `${pid}|${kind}`;
        map.set(k, (map.get(k) || 0) + qty);
      };
      (history || []).forEach((r) => {
        (r.items || []).forEach((it) => {
          add(it.productId, 'main', toNum(it.returnTotalQty));
          add(it.productId, 'free', toNum(it.returnFreeTotalQty ?? it.returnFreeQty));
        });
        (r.freeItems || []).forEach((it) => add(it.productId, 'others', toNum(it.returnTotalQty)));
      });
      return map;
    };

    // customer return korle stock e ferot, return edit/delete korle abar kome
    const adjustReturnStock = async (existing, newHistory) => {
      const allocs = (existing.stockAllocations || []).map((a) => ({ ...a, returned: toNum(a.returned) }));
      const oldMap = sumReturns(existing.returnHistory);
      const newMap = sumReturns(newHistory);
      const pids = new Set([...oldMap.keys(), ...newMap.keys()]);

      for (const key of pids) {
        const sep = key.lastIndexOf('|');
        const pid = key.slice(0, sep);
        const kind = key.slice(sep + 1);
        let delta = (newMap.get(key) || 0) - (oldMap.get(key) || 0);
        const list = allocs
          .filter((a) => String(a.productId) === pid && (a.kind || 'main') === kind)
          .reverse();

        if (delta > 0) {
          for (const a of list) {
            if (delta <= 0) break;
            const take = Math.min(toNum(a.qty) - a.returned, delta);
            if (take <= 0) continue;
            a.returned += take;
            delta -= take;
            await stockPurchaseCollection.updateOne({ _id: new ObjectId(a.batchId) }, { $inc: { availableQty: take } });
          }
        } else if (delta < 0) {
          delta = -delta;
          for (const a of list) {
            if (delta <= 0) break;
            const take = Math.min(a.returned, delta);
            if (take <= 0) continue;
            a.returned -= take;
            delta -= take;
            await stockPurchaseCollection.updateOne({ _id: new ObjectId(a.batchId) }, { $inc: { availableQty: -take } });
          }
        }
      }
      return allocs;
    };

    const stockErrorBody = (shortages) => ({
      message: 'স্টকে পণ্য নেই!',
      shortages,
    });

    const sendPlanError = (res, plan) => {
      if (plan.shortages.length > 0) return res.status(400).send(stockErrorBody(plan.shortages));
      return res.status(409).send({
        needsConfirm: true,
        message: 'স্টক সমন্বয় করতে নিশ্চিত করুন',
        borrows: plan.borrows,
      });
    };

    // OrderAdd er bulk return (returnItems) ke sales-bulk-return e sync kora
    const syncSalesBulkFromOrder = async (id) => {
      const s = await salesCollection.findOne({ _id: new ObjectId(id) });
      if (!s || s.status !== 'Delivered') return;
      const retItems = (s.returnItems || []).filter(
        (it) => toNum(it.totalQty) > 0 || toNum(it.freeQty) > 0
      );
      if (retItems.length === 0) {
        await salesBulkReturnCollection.deleteOne({ saleId: id });
        return;
      }
      const total = Math.round(retItems.reduce((a, i) => a + toNum(i.itemTotal ?? i.subtotal), 0) * 100) / 100;
      const hasCost = retItems.some((i) => i.itemCostTotal !== undefined && i.itemCostTotal !== null);
      const costTotal = Math.round(retItems.reduce((a, i) => a + toNum(i.itemCostTotal), 0) * 100) / 100;
      const existingBulk = await salesBulkReturnCollection.findOne({ saleId: id });
      const bulkPlan = await buildSalesBulkReturnPlan(retItems, existingBulk?._id || null);
      await salesBulkReturnCollection.updateOne(
        { saleId: id },
        {
          $set: {
            fromSales: true,
            saleId: id,
            invoiceNo: s.invoiceNo || s.orderNo,
            customerId: s.customerId,
            customer: s.customer,
            phone: s.phone,
            address: s.address,
            returnDate: s.deliveryDate || s.orderDate,
            items: retItems,
            returnAmount: total,
            note: s.orderNote || '',
            returnCostAmount: hasCost ? costTotal : null,
            ...(existingBulk && JSON.stringify(existingBulk.items || []) !== JSON.stringify(retItems)
              ? { editedAt: new Date().toISOString() }
              : {}),
            stockAllocations: bulkPlan.allocations,
          },
          $setOnInsert: { createdAt: new Date().toISOString() },
        },
        { upsert: true }
      );
    };

    // notun order notification (2 din)
    app.get('/order-notif', async (req, res) => {
      if (req.staff) return res.status(403).send({ message: 'forbidden access' });
      const since = new Date(Date.now() - 2 * 24 * 60 * 60 * 1000).toISOString();
      const list = await salesCollection
        .find(
          { createdAt: { $gte: since }, notifyDealer: true },
          { projection: { customer: 1, orderNo: 1, invoiceNo: 1, payableAmount: 1, createdBy: 1, createdAt: 1 } }
        )
        .sort({ createdAt: -1 })
        .toArray();
      res.send(list);
    });

    // sales related api

    // SR এর assign করা company ছাড়া অন্য company এর product দিয়ে order কাটা যাবে না
    const normTxt = (v) => String(v || '').trim().toLowerCase();
    const checkSrCompanies = async (srId, items = [], oldItems = []) => {
      if (!srId || !ObjectId.isValid(String(srId))) return null;
      const sr = await userCollection.findOne({ _id: new ObjectId(String(srId)) }, { projection: { assignedCompanies: 1, name: 1 } });
      if (!sr) return null;
      const oldNames = new Set((oldItems || []).map((i) => normTxt(i.productName)));
      const check = (items || []).filter((i) => !oldNames.has(normTxt(i.productName)));
      if (check.length === 0) return null;
      const list = Array.isArray(sr.assignedCompanies) ? sr.assignedCompanies : [];
      if (list.length === 0) {
        return `${sr.name} এর কোনো company assign করা নেই! আগে Users > Assign Company করুন।`;
      }
      for (const it of check) {
        let company = it.company;
        let phone = '';
        if (it.productId && ObjectId.isValid(String(it.productId))) {
          const p = await productCollection.findOne({ _id: new ObjectId(String(it.productId)) }, { projection: { company: 1, companyContact: 1 } });
          if (p) { company = p.company; phone = p.companyContact || ''; }
        }
        const ok = list.some(
          (c) => normTxt(c.businessName) === normTxt(company) && (!phone || !c.contactNumber || String(c.contactNumber).trim() === String(phone).trim())
        );
        if (!ok) return `${sr.name} এর জন্য "${company}" company assign করা নেই! (${it.productName})`;
      }
      return null;
    };

    // SR role এর staff হলে তার id (নাহলে null = সব দেখবে)
    const srOnlyId = (req) =>
      req.staff && String(req.staff.role || '').trim().toLowerCase() === 'sr' ? String(req.staff._id) : null;

    // customer এর সবচেয়ে বেশি নেওয়া product (শুধু Delivered order, return বাদ দিয়ে)
    // এই route অবশ্যই '/sales/:id' এর আগে থাকতে হবে
    // protita product er shesh order er dor (ei route o '/sales/:id' er age thakbe)
    app.get('/sales/last-prices', async (req, res) => {
      const ids = String(req.query.productIds || '').split(',').filter(Boolean).slice(0, 100);
      const excludeId = String(req.query.excludeId || '');
      const result = {};
      await Promise.all(
        ids.map(async (pid) => {
          // shudhu ei customer er last dor chaile query te customerId o jog korte hobe
          const q = { 'items.productId': pid };
          if (srOnlyId(req)) q.createdById = srOnlyId(req);
          if (ObjectId.isValid(excludeId)) q._id = { $ne: new ObjectId(excludeId) };
          const sale = await salesCollection.findOne(q, { sort: { createdAt: -1 }, projection: { items: 1 } });
          const it = (sale?.items || []).find((i) => String(i.productId) === pid);
          if (!it) return;
          result[pid] = {
            unit: it.unit,
            subUnit: it.subUnit,
            parentMode: it.parentMode === true,
            pcsPerUnit: toNum(it.pcsPerUnit),
            sellPriceUnit: toNum(it.sellPriceUnit),
            sellPriceSub: toNum(it.sellPriceSub),
            sellPricePcs: toNum(it.sellPricePcs),
          };
        })
      );
      res.send(result);
    });

    app.get('/sales/top-products', async (req, res) => {
      const customerId = String(req.query.customerId || '');
      if (!customerId) return res.send([]);

      const list = await salesCollection
        .find({ customerId, status: 'Delivered', ...(srOnlyId(req) ? { createdById: srOnlyId(req) } : {}) }, { projection: { items: 1, returnHistory: 1 } })
        .toArray();

      const map = new Map();
      const get = (id) => {
        const key = String(id);
        if (!map.has(key)) map.set(key, { productId: key, qty: 0, times: 0 });
        return map.get(key);
      };

      list.forEach((s) => {
        const seen = new Set();
        (s.items || []).forEach((it) => {
          const qty = toNum(it.totalPcs);
          if (!it.productId || qty <= 0) return;
          const row = get(it.productId);
          row.qty += qty;
          if (!seen.has(row.productId)) {
            row.times += 1;
            seen.add(row.productId);
          }
        });
        (s.returnHistory || []).forEach((r) => {
          (r.items || []).forEach((it) => {
            if (it.productId) get(it.productId).qty -= toNum(it.returnTotalQty);
          });
        });
      });

      res.send(
        [...map.values()]
          .filter((x) => x.qty > 0)
          .sort((a, b) => b.qty - a.qty || b.times - a.times)
      );
    });

    app.get('/sales', async (req, res) => {
      const sid = srOnlyId(req);
      const result = await salesCollection.find(sid ? { createdById: sid } : {}).toArray();
      res.send(result);
    });

    app.get('/sales/:id', async (req, res) => {
      const id = req.params.id;
      const query = { _id: new ObjectId(id) };
      const sid = srOnlyId(req);
      const result = await salesCollection.findOne(sid ? { ...query, createdById: sid } : query);
      res.send(result);
    });

    app.post('/sales', async (req, res) => {
      const { stockBorrowConfirmed, stockAllocations: _ignoreAlloc, _id: _ignoreId, ...item } = req.body;
      if (item.orderNo) {
        const key = `s:${tenantStore.getStore()?.dbName}:${item.orderNo}`;
        if (recentKeys.has(key)) return res.send({ acknowledged: true, duplicate: true });
        recentKeys.add(key);
        setTimeout(() => recentKeys.delete(key), 10000);
        res.on('finish', () => { if (res.statusCode >= 400) recentKeys.delete(key); });
      }
      item.createdAt = new Date().toISOString();
      {
        const cu = req.staff || req.client;
        if (cu) {
          item.createdBy = cu.name || '';
          item.createdByRole = req.staff ? (req.staff.role || 'Staff') : 'Super Admin';
          item.createdById = String(cu._id);
        }
      }
      if (!item.directSales) {
        const srErr = await checkSrCompanies(item.srId, item.items || [], []);
        if (srErr) return res.status(400).send({ message: srErr });
      }
      if (req.staff && String(req.staff.role || '').trim().toLowerCase() === 'sr') {
        item.srId = String(req.staff._id);
        item.sr = req.staff.name;
        const srErr2 = await checkSrCompanies(
          item.srId,
          [...(item.items || []), ...(item.freeItems || []), ...(item.damageItems || []), ...(item.returnItems || [])],
          []
        );
        if (srErr2) return res.status(400).send({ message: srErr2 });
      }
      if (item.status === 'Delivered') item.deliveredAt = item.createdAt;
      // shudhu staff order katle, ar toggle OFF na thakle dealer notification pabe
      const notifOff = await featureCollection.findOne({ key: 'orderNotification', enabled: false });
      item.notifyDealer = !!req.staff && !notifOff;
      if ((item.damageItems || []).length > 0) item.damageAt = item.createdAt;
      let allocations = [];
      if (item.status === 'Delivered') {
        const plan = await buildStockPlan(item.items || [], item.freeItems || [], null, {
          allowBorrow: stockBorrowConfirmed === true,
        });
        if (!plan.ok) return sendPlanError(res, plan);
        allocations = plan.allocations;
        item.stockAllocations = allocations;
      }
      const result = await salesCollection.insertOne(item);
      if (allocations.length > 0) await applyAllocations(allocations);
      if (item.notifyDealer) {
        res.on('finish', () => {
          if (res.statusCode < 400) sendPush(req.client._id, { title: 'নতুন order এসেছে 🛒', body: `${item.customer || ''} • ${item.createdBy || ''}`, url: `/wholesale?order=${result.insertedId}` });
        });
      }
      if (result.insertedId) await syncSalesBulkFromOrder(String(result.insertedId));
      res.send(result);
    });

    app.delete('/sales/:id', async (req, res) => {
      const id = req.params.id;
      const query = { _id: new ObjectId(id) };
      const existingSale = await salesCollection.findOne(query);
      const result = await salesCollection.deleteOne(query);
      await salesBulkReturnCollection.deleteMany({ saleId: id });

      // delivered order delete hole stock ferot jabe
      for (const a of existingSale?.stockAllocations || []) {
        const back = toNum(a.qty) - toNum(a.returned);
        if (back > 0) {
          await stockPurchaseCollection.updateOne(
            { _id: new ObjectId(a.batchId) },
            { $inc: { availableQty: back } }
          );
        }
      }
      res.send(result);
    });

    app.put('/sales/:id', async (req, res) => {
      const id = req.params.id;
      const query = { _id: new ObjectId(id) };
      const { unsetFields: unsetFieldsRaw, stockBorrowConfirmed, stockAllocations: _ignoreAlloc, _id: _ignoreId, createdAt: _ignoreCreated, createdBy: _cb1, createdByRole: _cb2, createdById: _cb3, ...updatedData } = req.body;
      const unsetFields = cleanUnset(unsetFieldsRaw);
      const allowBorrow = stockBorrowConfirmed === true;

      const updateDoc = {
        $set: updatedData,
      };

      if (Array.isArray(unsetFields) && unsetFields.length > 0) {
        updateDoc.$unset = {};
        unsetFields.forEach((field) => {
          updateDoc.$unset[field] = "";
        });
      }

      const existingSale = await salesCollection.findOne(query);
      let allocationsToApply = null;

      // return থাকা delivered order এ পণ্য / পরিমাণ বদলানো যাবে না (stock মিলবে না)
      if (existingSale && existingSale.status === 'Delivered' && (existingSale.returnHistory || []).length > 0) {
        const qtySig = (items, freeItems) => {
          const m = new Map();
          const add = (k, q) => { if (q) m.set(k, (m.get(k) || 0) + q); };
          (items || []).forEach((i) => {
            add(`${i.productId}|main`, toNum(i.totalPcs));
            add(`${i.productId}|free`, toNum(i.freeQty));
          });
          (freeItems || []).forEach((i) => add(`${i.productId}|others`, toNum(i.totalQty)));
          return JSON.stringify([...m].sort());
        };
        const unset = unsetFields || [];
        const newItems = unset.includes('items') ? [] : updatedData.items ?? existingSale.items;
        const newFree = unset.includes('freeItems') ? [] : updatedData.freeItems ?? existingSale.freeItems;
        if (qtySig(existingSale.items, existingSale.freeItems) !== qtySig(newItems, newFree)) {
          return res.status(400).send({ message: 'এই order এ return আছে, তাই পণ্য বা পরিমাণ বদলানো যাবে না! আগে return delete করুন।' });
        }
      }

      if (existingSale && !existingSale.directSales && Array.isArray(updatedData.items)) {
        const srErr = await checkSrCompanies(updatedData.srId || existingSale.srId, updatedData.items, existingSale.items || []);
        if (srErr) return res.status(400).send({ message: srErr });
      }

      // damageItems notun add/change hole time track kora (Sales Return Report er jonno)
      if (existingSale && Array.isArray(updatedData.damageItems) && updatedData.damageItems.length > 0) {
        const dSig = (list) =>
          JSON.stringify(
            (list || []).map((i) => [String(i.productId), toNum(i.totalQty), toNum(i.freeQty), toNum(i.sellPricePcs)])
          );
        if (!existingSale.damageAt || (existingSale.damageItems || []).length === 0) {
          updatedData.damageAt = new Date().toISOString();
        } else if (dSig(existingSale.damageItems) !== dSig(updatedData.damageItems)) {
          updatedData.damageEditedAt = new Date().toISOString();
        }
      }

      if (existingSale && updatedData.status === 'Delivered' && existingSale.status !== 'Delivered') {
        updatedData.deliveredAt = new Date().toISOString();
        // Prothom bar delivery hole original ORDER data orderSnapshot e save thakbe
        if (!existingSale.orderSnapshot) {
          updatedData.orderSnapshot = {
            items: existingSale.items || [],
            freeItems: existingSale.freeItems || [],
            damageItems: existingSale.damageItems || [],
            returnItems: existingSale.returnItems || [],
            subTotal: existingSale.subTotal ?? existingSale.grandTotal,
            productWiseDiscount: existingSale.productWiseDiscount,
            productWiseDiscountPercent: existingSale.productWiseDiscountPercent,
            overallDiscount: existingSale.overallDiscount,
            overallDiscountType: existingSale.overallDiscountType,
            overallDiscountValue: existingSale.overallDiscountValue,
            adjustment: existingSale.adjustment,
            damageAdjustmentAmount: existingSale.damageAdjustmentAmount,
            returnAdjustmentAmount: existingSale.returnAdjustmentAmount,
            payableAmount: existingSale.payableAmount,
          };
        }
      }
      if (existingSale && Array.isArray(updatedData.returnHistory)) {
        updatedData.returnHistory = stampReturns(updatedData.returnHistory, existingSale.returnHistory);
      }

      if (existingSale && updatedData.status === 'Delivered' && existingSale.status !== 'Delivered') {
        // Delivery: age stock check
        const plan = await buildStockPlan(
          updatedData.items ?? existingSale.items ?? [],
          updatedData.freeItems ?? existingSale.freeItems ?? [],
          id,
          { allowBorrow }
        );
        if (!plan.ok) return sendPlanError(res, plan);
        allocationsToApply = plan.allocations;
        updatedData.stockAllocations = plan.allocations;
      } else if (
        existingSale &&
        Array.isArray(updatedData.returnHistory) &&
        (existingSale.stockAllocations || []).length > 0
      ) {
        // Sales return: stock adjust
        updatedData.stockAllocations = await adjustReturnStock(existingSale, updatedData.returnHistory);
      } else if (
        existingSale &&
        existingSale.status === 'Delivered' &&
        Array.isArray(updatedData.items) &&
        !Array.isArray(updatedData.returnHistory) &&
        (existingSale.returnHistory || []).length === 0
      ) {
        // Delivered order edit: purano stock ferot diye notun kore allocate
        const restoreOld = async (sign) => {
          for (const a of existingSale.stockAllocations || []) {
            const back = toNum(a.qty) - toNum(a.returned);
            if (back > 0) {
              await stockPurchaseCollection.updateOne(
                { _id: new ObjectId(a.batchId) },
                { $inc: { availableQty: sign * back } }
              );
            }
          }
        };
        await restoreOld(1);
        const plan = await buildStockPlan(
          updatedData.items,
          updatedData.freeItems ?? existingSale.freeItems ?? [],
          id,
          { allowBorrow }
        );
        if (!plan.ok) {
          await restoreOld(-1);
          return sendPlanError(res, plan);
        }
        allocationsToApply = plan.allocations;
        updatedData.stockAllocations = plan.allocations;
      }

      const result = await salesCollection.updateOne(query, updateDoc);
      if (allocationsToApply) await applyAllocations(allocationsToApply);
      await syncSalesBulkFromOrder(id);
      res.send(result);
    });



    // কোনো route এ error হলে সুন্দর response (request ঝুলে থাকবে না)
    app.use((err, req, res, next) => {
      console.error('Route error:', req.method, req.path, err?.message);
      if (res.headersSent) return next(err);
      const msg = String(err?.message || '');
      if (msg === 'TENANT_NOT_SET') return res.status(401).send({ message: 'unauthorized access' });
      if (/^BSON/.test(String(err?.name)) || /ObjectId|24 character hex/i.test(msg)) {
        return res.status(400).send({ message: 'Invalid ID' });
      }
      if (err?.type === 'entity.parse.failed') return res.status(400).send({ message: 'Invalid JSON' });
      if (err?.type === 'entity.too.large') return res.status(413).send({ message: 'Data too large' });
      res.status(500).send({ message: 'Server error' });
    });

    await client.db("admin").command({ ping: 1 });
    console.log("Pinged your deployment. You successfully connected to MongoDB!");
  } finally {
    // Ensures that the client will close when you finish/error
    // await client.close();
  }
}
run().catch(console.dir);


app.get('/', (req, res) => {
  res.send('Squirrel Peace is running')
})

// keep-alive route
app.get('/ping', (req, res) => {
  res.send('pong');
});

app.listen(port, () => {
  console.log(`Bashay Bazar is sitting on port ${port}`);
})