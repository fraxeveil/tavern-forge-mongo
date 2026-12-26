// Tavern Forge Mongo middleman — Vercel serverless (Agnaistic Mode-1 shape).
// One Mongo document per character, one per chat (meta+world), one per chat
// message, one per library entry. Pictures stay in Cloudflare R2 (Worker);
// only text records live here. Scene/picture base64 never enters Mongo.
//
// Env (set in Vercel, never in code):
//   MONGODB_URI    mongodb+srv://... connection string from Atlas
//   ALLOWED_UIDS   comma-separated Firebase UIDs allowed to call (just his)
//   FIREBASE_API_KEY  optional override for the embedded public web key
//   TF_DB_NAME     optional, default "tavernforge"
//
// Deploy: repo root = this file at api/index.js + package.json + vercel.json.
const { MongoClient } = require("mongodb");
const dnsP = require("dns").promises;
const tls = require("tls");

const DB_NAME = process.env.TF_DB_NAME || "tavernforge";
const DROP_KEYS = new Set(["photoBlob", "image", "img", "sceneImage", "imageData", "dataUrl", "thumb", "thumbWebp"]);

let clientPromise = null;
function getDb() {
  if (!clientPromise) {
    const uri = process.env.MONGODB_URI;
    if (!uri) throw new Error("MONGODB_URI missing");
    const client = new MongoClient(uri, { maxPoolSize: 5, serverSelectionTimeoutMS: 8000, connectTimeoutMS: 8000, family: 4 });
    clientPromise = client.connect().then(() => client.db(DB_NAME)).catch((e) => { clientPromise = null; throw e; });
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

// Firebase Auth REST verification (accounts:lookup). Google's public cert
// lists + tokeninfo do not validate this project's tokens (proven ct372),
// so the hosted service is the reliable path. The web API key is a public
// project identifier (same one shipped in the app); real security =
// token validity + UID allowlist.
async function verifyFirebaseToken(token) {
  const apiKey = process.env.FIREBASE_API_KEY || "AIzaSyD5hdZhmDrEqjYFogZ2PgWbniELhsw3unQ";
  try {
    const r = await fetch("https://identitytoolkit.googleapis.com/v1/accounts:lookup?key=" + encodeURIComponent(apiKey), { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ idToken: token }) });
    if (!r.ok) return null;
    const j = await r.json();
    return (j && j.users && j.users[0] && j.users[0].localId) || null;
  } catch (e) { return null; }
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

async function probeAttempt(label, opts) {
  return await new Promise((resolve) => {
    let done = false;
    const finish = (o) => { if (!done) { done = true; resolve(Object.assign({ variant: label }, o)); } };
    const sock = tls.connect(Object.assign({ timeout: 8000 }, opts), () => {
      try {
        const cert = sock.getPeerCertificate();
        finish({ stage: "tls-ok", authorized: sock.authorized, protocol: sock.getProtocol(), certCN: cert && cert.subject && cert.subject.CN });
      } catch (e) { finish({ stage: "tls-ok-nocert" }); }
      try { sock.end(); } catch (e) {}
    });
    sock.on("error", (e) => finish({ stage: "tls-error", code: e.code, message: String(e.message).slice(0, 160) }));
    sock.on("timeout", () => { try { sock.destroy(); } catch (e) {} finish({ stage: "timeout" }); });
  });
}

async function mongoProbe() {
  const uri = process.env.MONGODB_URI || "";
  const m = uri.match(/^mongodb\+srv:\/\/([^@]*)@([^/?]+)/i);
  if (!m) return { stage: "no-uri-match" };
  const host = m[2];
  let srvs;
  try { srvs = await dnsP.resolveSrv("_mongodb._tcp." + host); } catch (e) { return { stage: "srv-dns-failed", host, error: String((e && e.code) || (e && e.message) || e) }; }
  if (!srvs || !srvs.length) return { stage: "srv-empty", host };
  const target = srvs[0];
  const attempts = [];
  attempts.push(await probeAttempt("sni-host", { host: target.name, port: target.port || 27017, servername: host }));
  attempts.push(await probeAttempt("sni-target", { host: target.name, port: target.port || 27017, servername: target.name }));
  attempts.push(await probeAttempt("tls12-host", { host: target.name, port: target.port || 27017, servername: host, minVersion: "TLSv1.2", maxVersion: "TLSv1.2" }));
  return { stage: "done", host, target: target.name, attempts };
}

async function replaceMessages(msgsColl, chatId, list) {
  await msgsColl.deleteMany({ chatId });
  if (list.length) {
    const docs = list.map((m, i) => ({ _id: chatId + ":" + i + ":" + ((m && m.ts) || i), chatId, seq: i, ts: (m && m.ts) || 0, msg: stripImages(m) }));
    for (let i = 0; i < docs.length; i += 500)
      await msgsColl.insertMany(docs.slice(i, i + 500), { ordered: false });
  }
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
      out.mongoProbe = await mongoProbe().catch((e) => ({ stage: "probe-threw", error: String((e && e.message) || e) }));
      return send(res, 200, out);
    }

    const uid = await authUid(req);
    if (!uid) return send(res, 401, { ok: false, error: "unauthorized" });
    const db = await getDb();
    const now = Date.now();

    if (route === "stats" && req.method === "GET") {
      const counts = {};
      for (const name of ["characters", "chats", "chatmessages", "library", "kvmeta"])
        counts[name] = await db.collection(name).countDocuments();
      return send(res, 200, { ok: true, counts });
    }

    // ---- meta kv: tiny JSON documents by key (bots index, legacy _all) ----
    if (route === "meta") {
      const coll = db.collection("kvmeta");
      const key = rest[1] ? decodeURIComponent(rest[1]) : "";
      if (!key) return send(res, 400, { ok: false, error: "missing_key" });
      if (req.method === "GET") {
        const d = await coll.findOne({ _id: key });
        if (!d) return send(res, 404, { ok: false, error: "not_found" });
        return send(res, 200, { ok: true, key: d._id, updatedAt: d.updatedAt || 0, data: d.data || {} });
      }
      if (req.method === "DELETE") {
        await coll.deleteOne({ _id: key });
        return send(res, 200, { ok: true, deleted: key });
      }
      if (req.method === "POST") {
        const body = await readBody(req);
        if (!body || body.data === undefined) return send(res, 400, { ok: false, error: "missing_data" });
        await coll.updateOne({ _id: key }, { $set: { _id: key, updatedAt: body.updatedAt || now, data: stripImages(body.data) } }, { upsert: true });
        return send(res, 200, { ok: true, key });
      }
      return send(res, 404, { ok: false, error: "no_route" });
    }

    // ---- characters: one doc per character ----
    if (route === "characters") {
      const coll = db.collection("characters");
      const id = rest[1] ? decodeURIComponent(rest[1]) : "";
      const isList = !rest[1] || rest[1] === "list";
      if (req.method === "GET" && isList) {
        const docs = await coll.find({}, { projection: { _id: 1, updatedAt: 1, name: 1 } }).toArray();
        return send(res, 200, { ok: true, items: docs.map((d) => ({ id: d._id, updatedAt: d.updatedAt || 0, name: d.name || "", picCode: d.picCode || "" })) });
      }
      if (req.method === "GET" && id && !isList) {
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
      // v10 (ct411): bulk character delete — ONE request deletes many docs.
      // Safety: only the exact ids sent by the app (its own tombstones) can
      // match; picCodes are read back from THOSE docs only, so the app can
      // delete exactly those R2 pictures and nothing else.
      if (req.method === "POST" && rest[1] === "bulk-delete") {
        const body = await readBody(req);
        const rawIds = body && Array.isArray(body.ids) ? body.ids : [];
        const ids = [...new Set(rawIds.filter((x) => typeof x === "string" && x).map(String))].slice(0, 500);
        if (!ids.length) return send(res, 400, { ok: false, error: "missing_ids" });
        const found = await coll.find({ _id: { $in: ids } }, { projection: { _id: 1, picCode: 1 } }).toArray();
        const picCodes = [...new Set(found.map((d) => d.picCode).filter((pc) => typeof pc === "string" && /^[a-f0-9]{32}$/.test(pc)))];
        const del = await coll.deleteMany({ _id: { $in: ids } });
        return send(res, 200, { ok: true, deletedCount: del.deletedCount || 0, foundIds: found.map((d) => d._id), picCodes });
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

    // ---- chats: one doc (meta+world, shape single|split) + one doc per message ----
    if (route === "chats") {
      const chats = db.collection("chats");
      const msgs = db.collection("chatmessages");
      const id = rest[1] ? decodeURIComponent(rest[1]) : "";
      if (req.method === "GET" && rest[1] === "bundle") {
        const docs = await chats.find({}).toArray();
        const entries = [];
        for (const d of docs) {
          const list = await msgs.find({ chatId: d._id }).sort({ seq: 1 }).toArray();
          const messages = list.map((m) => m.msg);
          const lastTs = messages.reduce((mx, m) => Math.max(mx, Number((m && m.ts) || 0)), 0);
          const base = Object.assign({}, d.meta || {}, { world: d.world || null, worldUpdatedAt: Number(d.worldUpdatedAt || 0) });
          if (d.shape === "single") {
            entries.push(Object.assign({}, base, { messages, _tfSync: { kind: "chat-all", version: 3, syncedAt: d.updatedAt || now } }));
          } else {
            entries.push(Object.assign({}, base, { _tfSync: { kind: "chat-meta", version: 1, syncedAt: d.updatedAt || now } }));
            entries.push({ charId: d._id, updatedAt: d.updatedAt || 0, messageCount: messages.length, lastTs, messages, _tfSync: { kind: "chat-body", version: 1, syncedAt: d.updatedAt || now } });
          }
        }
        return send(res, 200, { ok: true, entries, hasMore: false });
      }
      const isList = !rest[1] || rest[1] === "list";
      if (req.method === "GET" && isList) {
        const docs = await chats.find({}, { projection: { _id: 1, updatedAt: 1, messageCount: 1, shape: 1 } }).toArray();
        return send(res, 200, { ok: true, items: docs.map((d) => ({ id: d._id, updatedAt: d.updatedAt || 0, messageCount: d.messageCount || 0, shape: d.shape || "split" })) });
      }
      if (req.method === "GET" && id && !isList) {
        const d = await chats.findOne({ _id: id });
        if (!d) return send(res, 404, { ok: false, error: "not_found" });
        const list = await msgs.find({ chatId: id }).sort({ seq: 1 }).toArray();
        return send(res, 200, { ok: true, id: d._id, updatedAt: d.updatedAt || 0, shape: d.shape || "split", meta: d.meta || {}, world: d.world || null, worldUpdatedAt: Number(d.worldUpdatedAt || 0), messages: list.map((m) => m.msg) });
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
        const list = Array.isArray(body.messages) ? body.messages : null;
        if (body.messagesOnly) {
          const msgsOnly = list || [];
          await replaceMessages(msgs, chatId, msgsOnly);
          await chats.updateOne({ _id: chatId }, { $set: { _id: chatId, updatedAt: body.updatedAt || now, messageCount: msgsOnly.length, shape: "split" } }, { upsert: true });
          return send(res, 200, { ok: true, id: chatId, messages: msgsOnly.length, shape: "split" });
        }
        const upd = body.updatedAt || now;
        if (list) {
          await chats.updateOne({ _id: chatId }, { $set: { _id: chatId, updatedAt: upd, messageCount: list.length, shape: "single", meta: body.meta || {}, world: stripImages(body.world || null), worldUpdatedAt: Number(body.worldUpdatedAt || 0) } }, { upsert: true });
          await replaceMessages(msgs, chatId, list);
          return send(res, 200, { ok: true, id: chatId, messages: list.length, shape: "single" });
        }
        const setDoc = { _id: chatId, updatedAt: upd, shape: "split", meta: body.meta || {}, world: stripImages(body.world || null), worldUpdatedAt: Number(body.worldUpdatedAt || 0) };
        if (body.meta && body.meta.messageCount !== undefined) setDoc.messageCount = Number(body.meta.messageCount || 0);
        else if (body.messageCount !== undefined) setDoc.messageCount = Number(body.messageCount || 0);
        await chats.updateOne({ _id: chatId }, { $set: setDoc }, { upsert: true });
        return send(res, 200, { ok: true, id: chatId, shape: "split" });
      }
      return send(res, 404, { ok: false, error: "no_route" });
    }

    // ---- library: one doc per entry (+ a "_meta" doc for hidden/overrides) ----
    if (route === "library") {
      const coll = db.collection("library");
      const id = rest[1] ? decodeURIComponent(rest[1]) : "";
      const isList = !rest[1] || rest[1] === "list";
      if (req.method === "GET" && isList) {
        const docs = await coll.find({}, { projection: { _id: 1, updatedAt: 1, name: 1 } }).toArray();
        return send(res, 200, { ok: true, items: docs.map((d) => ({ id: d._id, updatedAt: d.updatedAt || 0, name: d.name || "" })) });
      }
      if (req.method === "GET" && id && !isList) {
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
      if ({ ok: true, key: d._id, updatedAt: d.updatedAt || 0, data: d.data || {} });
      }
      if (req.method === "DELETE") {
        await coll.deleteOne({ _id: key });
        return send(res, 200, { ok: true, deleted: key });
      }
      if (req.method === "POST") {
        const body = await readBody(req);
        if (!body || body.data === undefined) return send(res, 400, { ok: false, error: "missing_data" });
        await coll.updateOne({ _id: key }, { $set: { _id: key, updatedAt: body.updatedAt || now, data: stripImages(body.data) } }, { upsert: true });
        return send(res, 200, { ok: true, key });
      }
      return send(res, 404, { ok: false, error: "no_route" });
    }

    // ---- characters: one doc per character ----
    if (route === "characters") {
      const coll = db.collection("characters");
      const id = rest[1] ? decodeURIComponent(rest[1]) : "";
      const isList = !rest[1] || rest[1] === "list";
      if (req.method === "GET" && isList) {
        const docs = await coll.find({}, { projection: { _id: 1, updatedAt: 1, name: 1 } }).toArray();
        return send(res, 200, { ok: true, items: docs.map((d) => ({ id: d._id, updatedAt: d.updatedAt || 0, name: d.name || "", picCode: d.picCode || "" })) });
      }
      if (req.method === "GET" && id && !isList) {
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

    // ---- chats: one doc (meta+world, shape single|split) + one doc per message ----
    if (route === "chats") {
      const chats = db.collection("chats");
      const msgs = db.collection("chatmessages");
      const id = rest[1] ? decodeURIComponent(rest[1]) : "";
      if (req.method === "GET" && rest[1] === "bundle") {
        const docs = await chats.find({}).toArray();
        const entries = [];
        for (const d of docs) {
          const list = await msgs.find({ chatId: d._id }).sort({ seq: 1 }).toArray();
          const messages = list.map((m) => m.msg);
          const lastTs = messages.reduce((mx, m) => Math.max(mx, Number((m && m.ts) || 0)), 0);
          const base = Object.assign({}, d.meta || {}, { world: d.world || null, worldUpdatedAt: Number(d.worldUpdatedAt || 0) });
          if (d.shape === "single") {
            entries.push(Object.assign({}, base, { messages, _tfSync: { kind: "chat-all", version: 3, syncedAt: d.updatedAt || now } }));
          } else {
            entries.push(Object.assign({}, base, { _tfSync: { kind: "chat-meta", version: 1, syncedAt: d.updatedAt || now } }));
            entries.push({ charId: d._id, updatedAt: d.updatedAt || 0, messageCount: messages.length, lastTs, messages, _tfSync: { kind: "chat-body", version: 1, syncedAt: d.updatedAt || now } });
          }
        }
        return send(res, 200, { ok: true, entries, hasMore: false });
      }
      const isList = !rest[1] || rest[1] === "list";
      if (req.method === "GET" && isList) {
        const docs = await chats.find({}, { projection: { _id: 1, updatedAt: 1, messageCount: 1, shape: 1 } }).toArray();
        return send(res, 200, { ok: true, items: docs.map((d) => ({ id: d._id, updatedAt: d.updatedAt || 0, messageCount: d.messageCount || 0, shape: d.shape || "split" })) });
      }
      if (req.method === "GET" && id && !isList) {
        const d = await chats.findOne({ _id: id });
        if (!d) return send(res, 404, { ok: false, error: "not_found" });
        const list = await msgs.find({ chatId: id }).sort({ seq: 1 }).toArray();
        return send(res, 200, { ok: true, id: d._id, updatedAt: d.updatedAt || 0, shape: d.shape || "split", meta: d.meta || {}, world: d.world || null, worldUpdatedAt: Number(d.worldUpdatedAt || 0), messages: list.map((m) => m.msg) });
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
        const list = Array.isArray(body.messages) ? body.messages : null;
        if (body.messagesOnly) {
          const msgsOnly = list || [];
          await replaceMessages(msgs, chatId, msgsOnly);
          await chats.updateOne({ _id: chatId }, { $set: { _id: chatId, updatedAt: body.updatedAt || now, messageCount: msgsOnly.length, shape: "split" } }, { upsert: true });
          return send(res, 200, { ok: true, id: chatId, messages: msgsOnly.length, shape: "split" });
        }
        const upd = body.updatedAt || now;
        if (list) {
          await chats.updateOne({ _id: chatId }, { $set: { _id: chatId, updatedAt: upd, messageCount: list.length, shape: "single", meta: body.meta || {}, world: stripImages(body.world || null), worldUpdatedAt: Number(body.worldUpdatedAt || 0) } }, { upsert: true });
          await replaceMessages(msgs, chatId, list);
          return send(res, 200, { ok: true, id: chatId, messages: list.length, shape: "single" });
        }
        const setDoc = { _id: chatId, updatedAt: upd, shape: "split", meta: body.meta || {}, world: stripImages(body.world || null), worldUpdatedAt: Number(body.worldUpdatedAt || 0) };
        if (body.meta && body.meta.messageCount !== undefined) setDoc.messageCount = Number(body.meta.messageCount || 0);
        else if (body.messageCount !== undefined) setDoc.messageCount = Number(body.messageCount || 0);
        await chats.updateOne({ _id: chatId }, { $set: setDoc }, { upsert: true });
        return send(res, 200, { ok: true, id: chatId, shape: "split" });
      }
      return send(res, 404, { ok: false, error: "no_route" });
    }

    // ---- library: one doc per entry (+ a "_meta" doc for hidden/overrides) ----
    if (route === "library") {
      const coll = db.collection("library");
      const id = rest[1] ? decodeURIComponent(rest[1]) : "";
      const isList = !rest[1] || rest[1] === "list";
      if (req.method === "GET" && isList) {
        const docs = await coll.find({}, { projection: { _id: 1, updatedAt: 1, name: 1 } }).toArray();
        return send(res, 200, { ok: true, items: docs.map((d) => ({ id: d._id, updatedAt: d.updatedAt || 0, name: d.name || "" })) });
      }
      if (req.method === "GET" && id && !isList) {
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
