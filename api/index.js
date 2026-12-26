// Tavern Forge Mongo middleman — Vercel serverless (Agnaistic Mode-1 shape).
// One Mongo document per character, one per chat (meta+world), one per chat
// message, one per library entry. Pictures stay in Cloudflare R2 (Worker);
// only text records live here. Scene/picture base64 never enters Mongo.
//
// Env (set in Vercel, never in code):
//   MONGODB_URI    mongodb+srv://... connection string from Atlas
//   ALLOWED_UIDS   comma-separated Firebase UIDs allowed to call (just his)
//   TF_DB_NAME     optional, default "tavernforge"
//
// Deploy: repo root = this file at api/index.js + package.json + vercel.json.
const { MongoClient } = require("mongodb");
const crypto = require("crypto");

const DB_NAME = process.env.TF_DB_NAME || "tavernforge";
const DROP_KEYS = new Set(["photoBlob", "image", "img", "sceneImage", "imageData", "dataUrl", "thumb", "thumbWebp"]);

let clientPromise = null;
function getDb() {
  if (!clientPromise) {
    const uri = process.env.MONGODB_URI;
    if (!uri) throw new Error("MONGODB_URI missing");
    const client = new MongoClient(uri, { maxPoolSize: 5, serverSelectionTimeoutMS: 8000, connectTimeoutMS: 8000, family: 4 });
    clientPromise = client.connect().then(() => client.db(DB_NAME));
  }
  return clientPromise;
}

function cors(res) {
  res.setHeader("Access-Control-Allow-Origin", "*");
  res.setHeader("Access-Control-Allow-Methods", "GET, POST, DELETE, OPTIONS");
  res.setHeader("Access-Control-Allow-Headers", "Authorization, Content-Type");
  res.setHeader("Access-Control-Max-Age", "86400");
}
function send(res, status, obj) {
  cors(res);
  res.statusCode = status;
  res.setHeader("Content-Type", "application/json; charset=utf-8");
  res.end(JSON.stringify(obj));
}
function readBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    req.on("data", (c) => {
      size += c.length;
      if (size > 4.4 * 1024 * 1024) { reject(new Error("body_too_big")); req.destroy(); return; }
      chunks.push(c);
    });
    req.on("end", () => {
      const text = Buffer.concat(chunks).toString("utf8");
      if (!text) return resolve(null);
      try { resolve(JSON.parse(text)); } catch (e) { reject(e); }
    });
    req.on("error", reject);
  });
}

// Strip picture payloads: blob keys always; any huge base64 image string anywhere.
function stripImages(v) {
  if (Array.isArray(v)) return v.map(stripImages);
  if (v && typeof v === "object") {
    const o = {};
    for (const k of Object.keys(v)) {
      if (DROP_KEYS.has(k)) continue;
      const val = v[k];
      if (typeof val === "string" && val.length > 4000 && val.indexOf("data:image/") === 0) continue;
      o[k] = stripImages(val);
    }
    return o;
  }
  return v;
}

let certsCache = null;
async function verifyFirebaseToken(token) {
  const parts = token.split(".");
  if (parts.length !== 3) return null;
  let header, payload;
  try {
    header = JSON.parse(Buffer.from(parts[0], "base64url").toString("utf8"));
    payload = JSON.parse(Buffer.from(parts[1], "base64url").toString("utf8"));
  } catch (e) { return null; }
  if (header.alg !== "RS256" || !header.kid) return null;
  const now = Math.floor(Date.now() / 1000);
  if (!payload.exp || payload.exp <= now) return null;
  if (payload.iat && payload.iat > now + 300) return null;
  if (!/^https:\/\/securetoken\.google\.com\/.+/.test(payload.iss || "")) return null;
  if (!certsCache || certsCache.expiresAt < Date.now()) {
    const r = await fetch("https://www.googleapis.com/robot/v1/metadata/x509/securetoken.google.com");
    if (!r.ok) return null;
    const j = await r.json();
    const map = new Map();
    for (const kid of Object.keys(j)) { try { map.set(kid, new crypto.X509Certificate(j[kid]).publicKey); } catch (e) {} }
    const cc = r.headers.get("cache-control") || "";
    const m = cc.match(/max-age=(\d+)/);
    certsCache = { keys: map, expiresAt: Date.now() + (m ? parseInt(m[1], 10) * 1000 : 3600e3) };
  }
  const key = certsCache.keys.get(header.kid);
  if (!key) return null;
  const verifier = crypto.createVerify("RSA-SHA256");
  verifier.update(parts[0] + "." + parts[1]);
  verifier.end();
  if (!verifier.verify(key, Buffer.from(parts[2], "base64url"))) return null;
  return payload.sub || null;
}

async function authUid(req) {
  const h = req.headers.authorization || "";
  const token = h.indexOf("Bearer ") === 0 ? h.slice(7) : "";
  if (!token) return null;
  try {
    const sub = await verifyFirebaseToken(token);
    if (!sub) return null;
    const allowed = (process.env.ALLOWED_UIDS || "").split(",").map((s) => s.trim()).filter(Boolean);
    return allowed.indexOf(sub) !== -1 ? sub : null;
  } catch (e) {
    return null;
  }
}

async function upsertMany(coll, docs) {
  if (!docs.length) return 0;
  const ops = docs.map((d) => ({ updateOne: { filter: { _id: d._id }, update: { $set: d }, upsert: true } }));
  const r = await coll.bulkWrite(ops, { ordered: false });
  return (r.upsertedCount || 0) + (r.modifiedCount || 0) + (r.matchedCount || 0);
}

function uriDiag(u) {
  if (!u) return { present: false };
  const m = u.match(/^([a-z0-9+]+):\/\/([^@]*)@(.*)$/i);
  let username = "", passwordLength = 0, host = "", hasDbPath = false;
  if (m) {
    const ui = m[2];
    const ci = ui.indexOf(":");
    username = ci >= 0 ? ui.slice(0, ci) : ui;
    passwordLength = ci >= 0 ? ui.length - ci - 1 : 0;
    const rest = m[3];
    const slash = rest.indexOf("/");
    host = slash >= 0 ? rest.slice(0, slash) : rest;
    hasDbPath = slash > 0;
  }
  return { present: true, length: u.length, startsSrv: /^mongodb\+srv:\/\//i.test(u), hasCredentials: !!m, username, passwordLength, host, hasDbPath, hasNewline: /[\r\n]/.test(u), hasSpace: /\s/.test(u) };
}

async function handler(req, res) {
  try {
    if (req.method === "OPTIONS") { cors(res); res.statusCode = 204; res.end(); return; }
    const url = new URL(req.url || "/", "http://localhost");
    const parts = url.pathname.split("/").filter(Boolean); // ["api", ...rest]
    const rest = parts[0] === "api" ? parts.slice(1) : parts;
    const route = rest[0] || "";

    if (route === "health" && req.method === "GET") {
      const db = await getDb();
      await db.command({ ping: 1 });
      return send(res, 200, { ok: true, db: "connected", service: "tavern-forge-mongo", ts: Date.now() });
    }

    if (route === "envcheck" && req.method === "GET") {
      const uri = process.env.MONGODB_URI || "";
      const allowed = (process.env.ALLOWED_UIDS || "").split(",").map((s) => s.trim()).filter(Boolean);
      const out = { ok: true, uri: uriDiag(uri), allowed: { count: allowed.length, items: allowed.map((x) => ({ length: x.length, prefix6: x.slice(0, 6) })) } };
      const h = req.headers.authorization || "";
      const tok = h.indexOf("Bearer ") === 0 ? h.slice(7) : "";
      if (tok) {
        try {
          const sub = await verifyFirebaseToken(tok);
          out.authCheck = { verified: !!sub, subLength: sub ? sub.length : 0, subPrefix6: sub ? sub.slice(0, 6) : "", inAllowed: sub ? allowed.indexOf(sub) !== -1 : false };
        } catch (e) { out.authCheck = { error: String((e && e.message) || e) }; }
      }
      return send(res, 200, out);
    }

    const uid = await authUid(req);
    if (!uid) return send(res, 401, { ok: false, error: "unauthorized" });
    const db = await getDb();
    const now = Date.now();

    if (route === "stats" && req.method === "GET") {
      const counts = {};
      for (const name of ["characters", "chats", "chatmessages", "library"])
        counts[name] = await db.collection(name).countDocuments();
      return send(res, 200, { ok: true, counts });
    }

    // ---- characters: one doc per character ----
    if (route === "characters") {
      const coll = db.collection("characters");
      const id = rest[1] ? decodeURIComponent(rest[1]) : "";
      if (req.method === "GET" && !id) {
        const docs = await coll.find({}, { projection: { _id: 1, updatedAt: 1, name: 1 } }).toArray();
        return send(res, 200, { ok: true, items: docs.map((d) => ({ id: d._id, updatedAt: d.updatedAt || 0, name: d.name || "", picCode: d.picCode || "" })) });
      }
      if (req.method === "GET" && id) {
        const d = await coll.findOne({ _id: id });
        if (!d) return send(res, 404, { ok: false, error: "not_found" });
        return send(res, 200, { ok: true, id: d._id, updatedAt: d.updatedAt || 0, data: d.data || {} });
      }
      if (req.method === "DELETE" && id) {
        await coll.deleteOne({ _id: id });
        return send(res, 200, { ok: true, deleted: id });
      }
      if (req.method === "POST" && rest[1] === "bulk") {
        const body = await readBody(req);
        const list = (body && Array.isArray(body.docs)) ? body.docs : [];
        const docs = [];
        for (const it of list) {
          if (!it || !it.id) continue;
          const data = stripImages(it.data || {});
          docs.push({ _id: String(it.id), name: data.name || it.name || "", picCode: data.picCode || "", updatedAt: it.updatedAt || now, data });
        }
        const n = await upsertMany(coll, docs);
        return send(res, 200, { ok: true, upserted: n, total: docs.length });
      }
      if (req.method === "POST" && rest[1] === "upsert") {
        const body = await readBody(req);
        if (!body || !body.id) return send(res, 400, { ok: false, error: "missing_id" });
        const data = stripImages(body.data || {});
        await coll.updateOne({ _id: String(body.id) }, { $set: { _id: String(body.id), name: data.name || "", picCode: data.picCode || "", updatedAt: body.updatedAt || now, data } }, { upsert: true });
        return send(res, 200, { ok: true, id: String(body.id) });
      }
      return send(res, 404, { ok: false, error: "no_route" });
    }

    // ---- chats: one doc (meta+world) + one doc per message ----
    if (route === "chats") {
      const chats = db.collection("chats");
      const msgs = db.collection("chatmessages");
      const id = rest[1] ? decodeURIComponent(rest[1]) : "";
      if (req.method === "GET" && !id) {
        const docs = await chats.find({}, { projection: { _id: 1, updatedAt: 1, messageCount: 1 } }).toArray();
        return send(res, 200, { ok: true, items: docs.map((d) => ({ id: d._id, updatedAt: d.updatedAt || 0, messageCount: d.messageCount || 0 })) });
      }
      if (req.method === "GET" && id) {
        const d = await chats.findOne({ _id: id });
        if (!d) return send(res, 404, { ok: false, error: "not_found" });
        const list = await msgs.find({ chatId: id }).sort({ seq: 1 }).toArray();
        return send(res, 200, { ok: true, id: d._id, updatedAt: d.updatedAt || 0, meta: d.meta || {}, world: d.world || null, messages: list.map((m) => m.msg) });
      }
      if (req.method === "DELETE" && id) {
        await chats.deleteOne({ _id: id });
        await msgs.deleteMany({ chatId: id });
        return send(res, 200, { ok: true, deleted: id });
      }
      if (req.method === "POST" && rest[1] === "upsert") {
        const body = await readBody(req);
        if (!body || !body.id) return send(res, 400, { ok: false, error: "missing_id" });
        const chatId = String(body.id);
        const list = Array.isArray(body.messages) ? body.messages : [];
        await chats.updateOne({ _id: chatId }, { $set: { _id: chatId, updatedAt: body.updatedAt || now, messageCount: list.length, meta: body.meta || {}, world: stripImages(body.world || null) } }, { upsert: true });
        await msgs.deleteMany({ chatId });
        if (list.length) {
          const docs = list.map((m, i) => ({ _id: chatId + ":" + i + ":" + ((m && m.ts) || i), chatId, seq: i, ts: (m && m.ts) || 0, msg: stripImages(m) }));
          for (let i = 0; i < docs.length; i += 500)
            await msgs.insertMany(docs.slice(i, i + 500), { ordered: false });
        }
        return send(res, 200, { ok: true, id: chatId, messages: list.length });
      }
      return send(res, 404, { ok: false, error: "no_route" });
    }

    // ---- library: one doc per entry ----
    if (route === "library") {
      const coll = db.collection("library");
      const id = rest[1] ? decodeURIComponent(rest[1]) : "";
      if (req.method === "GET" && !id) {
        const docs = await coll.find({}, { projection: { _id: 1, updatedAt: 1, name: 1 } }).toArray();
        return send(res, 200, { ok: true, items: docs.map((d) => ({ id: d._id, updatedAt: d.updatedAt || 0, name: d.name || "" })) });
      }
      if (req.method === "GET" && id) {
        const d = await coll.findOne({ _id: id });
        if (!d) return send(res, 404, { ok: false, error: "not_found" });
        return send(res, 200, { ok: true, id: d._id, updatedAt: d.updatedAt || 0, data: d.data || {} });
      }
      if (req.method === "DELETE" && id) {
        await coll.deleteOne({ _id: id });
        return send(res, 200, { ok: true, deleted: id });
      }
      if (req.method === "POST" && rest[1] === "bulk") {
        const body = await readBody(req);
        const list = (body && Array.isArray(body.docs)) ? body.docs : [];
        const docs = [];
        for (const it of list) {
          if (!it || !it.id) continue;
          const data = stripImages(it.data || {});
          docs.push({ _id: String(it.id), name: data.name || it.name || "", updatedAt: it.updatedAt || now, data });
        }
        const n = await upsertMany(coll, docs);
        return send(res, 200, { ok: true, upserted: n, total: docs.length });
      }
      if (req.method === "POST" && rest[1] === "upsert") {
        const body = await readBody(req);
        if (!body || !body.id) return send(res, 400, { ok: false, error: "missing_id" });
        const data = stripImages(body.data || {});
        await coll.updateOne({ _id: String(body.id) }, { $set: { _id: String(body.id), name: data.name || "", updatedAt: body.updatedAt || now, data } }, { upsert: true });
        return send(res, 200, { ok: true, id: String(body.id) });
      }
      return send(res, 404, { ok: false, error: "no_route" });
    }

    return send(res, 404, { ok: false, error: "no_route" });
  } catch (e) {
    const msg = (e && e.message) || "server_error";
    return send(res, msg === "body_too_big" ? 413 : 500, { ok: false, error: msg });
  }
}

module.exports = handler;
