require('dotenv').config();
const path = require('path');
const crypto = require('crypto');
const express = require('express');
const multer = require('multer');
const fs = require('fs');
const { MongoClient, ObjectId } = require('mongodb');

const app = express();
app.use(express.json());
app.use(express.text({ type: ['text/*', 'application/xml', 'text/xml', 'application/octet-stream'] }));
app.use(express.static(path.join(__dirname, '..', 'web')));

const PORT = Number(process.env.PORT || 3400);
const MONGO_URL = process.env.MONGO_URL || 'mongodb://127.0.0.1:27017';
const DB_NAME = process.env.DB_NAME || 'customer_service';
const ADMIN_USER = process.env.ADMIN_USER || 'admin';
const ADMIN_PASS = process.env.ADMIN_PASS || 'admin123';
const DEFAULT_AGENT = process.env.DEFAULT_AGENT || '客服A';
const ADMIN_TOKEN_SECRET = process.env.ADMIN_TOKEN_SECRET || 'customer-service-demo-secret';
const TOKEN_EXPIRE_MS = Number(process.env.TOKEN_EXPIRE_MS || 7 * 24 * 60 * 60 * 1000);

const uploadsDir = path.join(__dirname, '..', 'uploads');
fs.mkdirSync(uploadsDir, { recursive: true });
const upload = multer({
  dest: uploadsDir,
  limits: { fileSize: 5 * 1024 * 1024 }
});
const PASSWORD_HASH_ITERATIONS = 120000;
const PASSWORD_HASH_KEYLEN = 64;
const PASSWORD_HASH_DIGEST = 'sha512';
const LOGIN_WINDOW_MS = Number(process.env.LOGIN_WINDOW_MS || 10 * 60 * 1000);
const LOGIN_MAX_ATTEMPTS = Number(process.env.LOGIN_MAX_ATTEMPTS || 8);
const LOGIN_LOCK_MS = Number(process.env.LOGIN_LOCK_MS || 15 * 60 * 1000);
const loginAttemptStore = new Map();

const client = new MongoClient(MONGO_URL);
let db;

function hashPassword(password, salt = crypto.randomBytes(16).toString('hex')) {
  const normalized = String(password || '');
  const derived = crypto.pbkdf2Sync(normalized, salt, PASSWORD_HASH_ITERATIONS, PASSWORD_HASH_KEYLEN, PASSWORD_HASH_DIGEST).toString('hex');
  return `pbkdf2$${PASSWORD_HASH_DIGEST}$${PASSWORD_HASH_ITERATIONS}$${salt}$${derived}`;
}

function verifyPassword(password, storedValue) {
  const raw = String(storedValue || '');
  if (!raw.startsWith('pbkdf2$')) return String(password || '') === raw;
  const parts = raw.split('$');
  if (parts.length !== 5) return false;
  const [, digest, iterationsText, salt, hashed] = parts;
  const iterations = Number(iterationsText || PASSWORD_HASH_ITERATIONS);
  if (!salt || !hashed || !iterations) return false;
  const derived = crypto.pbkdf2Sync(String(password || ''), salt, iterations, Buffer.from(hashed, 'hex').length, digest).toString('hex');
  return crypto.timingSafeEqual(Buffer.from(derived, 'hex'), Buffer.from(hashed, 'hex'));
}

function issueAdminToken(username, role = 'admin') {
  const payload = {
    username,
    role,
    exp: Date.now() + TOKEN_EXPIRE_MS,
    nonce: crypto.randomBytes(8).toString('hex')
  };
  const encoded = Buffer.from(JSON.stringify(payload)).toString('base64url');
  const sig = crypto.createHmac('sha256', ADMIN_TOKEN_SECRET).update(encoded).digest('hex');
  return `${encoded}.${sig}`;
}

function verifyAdminToken(token) {
  if (!token || !token.includes('.')) return null;
  const [encoded, sig] = token.split('.');
  const expected = crypto.createHmac('sha256', ADMIN_TOKEN_SECRET).update(encoded).digest('hex');
  if (sig !== expected) return null;
  try {
    const payload = JSON.parse(Buffer.from(encoded, 'base64url').toString('utf8'));
    if (!payload.exp || payload.exp < Date.now()) return null;
    return payload;
  } catch {
    return null;
  }
}

function formatAuditTimelineText(log) {
  const detail = log?.detail || {};
  const pairs = [];
  if (detail.queue_id) pairs.push(`队列 ${detail.queue_id}`);
  if (detail.group_id) pairs.push(`客服组 ${detail.group_id}`);
  if (detail.agent_id) pairs.push(`客服 ${detail.agent_id}`);
  if (detail.target_agent_id) pairs.push(`目标客服 ${detail.target_agent_id}`);
  if (detail.reason) pairs.push(`原因 ${detail.reason}`);
  if (detail.mode) pairs.push(`模式 ${detail.mode}`);
  const suffix = pairs.length ? ` · ${pairs.join(' · ')}` : '';
  switch (String(log?.action || '')) {
    case 'assign_self': return `指派给自己${suffix}`;
    case 'claim_conversation': return `认领会话${suffix}`;
    case 'transfer_conversation': return `转交会话${suffix}`;
    case 'transfer_queue': return `转入队列${suffix}`;
    case 'assign_agent': return `手动指派${suffix}`;
    case 'auto_assign_agent': return `自动分配${suffix}`;
    case 'queue_auto_assign_agent': return `按队列自动分配${suffix}`;
    case 'queue_batch_auto_assign_agent': return `队列批量自动分配${suffix}`;
    case 'group_queue_auto_assign_agent': return `客服组队列自动分配${suffix}`;
    case 'group_auto_assign_agent': return `客服组批量自动分配${suffix}`;
    default: return `${log.action || 'audit'}${suffix}`;
  }
}

function getLoginAttemptState(key) {
  const now = Date.now();
  const existing = loginAttemptStore.get(key);
  if (!existing || (existing.windowStart + LOGIN_WINDOW_MS < now && (!existing.lockUntil || existing.lockUntil < now))) {
    const fresh = { count: 0, windowStart: now, lockUntil: 0 };
    loginAttemptStore.set(key, fresh);
    return fresh;
  }
  return existing;
}


function getLoginAttemptKey(req, username) {
  const ip = String(req.headers['x-forwarded-for'] || req.socket?.remoteAddress || '').split(',')[0].trim();
  return `${ip || 'unknown'}:${String(username || '').toLowerCase()}`;
}

function requireAdmin(req, res, next) {
  const auth = req.headers.authorization || '';
  const bearerToken = auth.replace(/^Bearer\s+/i, '');
  const queryToken = String(req.query.token || '').trim();
  const token = bearerToken || queryToken;
  const payload = verifyAdminToken(token);
  if (!payload) {
    return res.status(401).json({ ok: false, error: 'unauthorized' });
  }
  req.admin = payload;
  next();
}

function requireRole(roles = []) {
  const allowed = Array.isArray(roles) ? roles : [roles];
  return (req, res, next) => {
    if (!req.admin) return res.status(401).json({ ok: false, error: 'unauthorized' });
    if (!allowed.length || allowed.includes(req.admin.role)) return next();
    return res.status(403).json({ ok: false, error: 'forbidden', need_roles: allowed });
  };
}

async function connectDb() {
  if (db) return db;
  await client.connect();
  db = client.db(DB_NAME);
  await db.collection('visitors').createIndex({ visitor_id: 1 }, { unique: true });
  await db.collection('conversations').createIndex({ visitor_id: 1, created_at: -1 });
  await db.collection('conversations').createIndex({ queue_id: 1, status: 1, updated_at: -1 });
  await db.collection('messages').createIndex({ conversation_id: 1, created_at: 1 });
  await db.collection('admin_users').createIndex({ username: 1 }, { unique: true });
  await db.collection('admin_users').updateOne(
    { username: ADMIN_USER },
    {
      $setOnInsert: {
        username: ADMIN_USER,
        password: hashPassword(ADMIN_PASS),
        role: 'admin',
        display_name: ADMIN_USER,
        enabled: true,
        created_at: new Date()
      }
    },
    { upsert: true }
  );
  return db;
}

async function writeAuditLog(database, action, detail = {}) {
  try {
    await database.collection('audit_logs').insertOne({ action, detail, created_at: new Date() });
  } catch {}
}

async function getConversationWithVisitor(database, conversationId) {
  const items = await database.collection('conversations').aggregate([
    { $match: { _id: new ObjectId(conversationId) } },
    {
      $lookup: {
        from: 'visitors',
        localField: 'visitor_id',
        foreignField: 'visitor_id',
        as: 'visitor'
      }
    },
    { $unwind: { path: '$visitor', preserveNullAndEmptyArrays: true } }
  ]).toArray();
  return items[0] || null;
}

async function getQueueDefinitions(database) {
  const doc = await database.collection('settings').findOne({ _id: 'queue_definitions' });
  const items = Array.isArray(doc?.items) && doc.items.length
    ? doc.items
    : [
        { queue_id: 'default', name: '默认队列', description: '通用咨询入口', priority: 1, enabled: true },
        { queue_id: 'sales', name: '售前队列', description: '新客咨询 / 转化跟进', priority: 2, enabled: true },
        { queue_id: 'support', name: '售后队列', description: '问题处理 / 技术支持', priority: 3, enabled: true }
      ];
  return items.map((item, index) => ({
    queue_id: String(item.queue_id || `queue_${index + 1}`).trim() || `queue_${index + 1}`,
    name: String(item.name || item.queue_id || `队列${index + 1}`).trim() || `队列${index + 1}`,
    description: String(item.description || '').trim(),
    priority: Number(item.priority || index + 1) || index + 1,
    enabled: item.enabled !== false
  }));
}

async function getAgentGroupDefinitions(database) {
  const doc = await database.collection('settings').findOne({ _id: 'agent_group_definitions' });
  const items = Array.isArray(doc?.items) && doc.items.length
    ? doc.items
    : [
        { group_id: 'general', name: '综合组', description: '默认客服协作组', priority: 1, enabled: true, queue_ids: ['default'] },
        { group_id: 'sales-team', name: '售前组', description: '负责售前咨询与转化', priority: 2, enabled: true, queue_ids: ['sales'] },
        { group_id: 'support-team', name: '售后组', description: '负责售后与技术支持', priority: 3, enabled: true, queue_ids: ['support'] }
      ];
  return items.map((item, index) => ({
    group_id: String(item.group_id || `group_${index + 1}`).trim() || `group_${index + 1}`,
    name: String(item.name || item.group_id || `客服组${index + 1}`).trim() || `客服组${index + 1}`,
    description: String(item.description || '').trim(),
    priority: Number(item.priority || index + 1) || index + 1,
    enabled: item.enabled !== false,
    queue_ids: Array.from(new Set((Array.isArray(item.queue_ids) ? item.queue_ids : String(item.queue_ids || '').split(',')).map(x => String(x || '').trim()).filter(Boolean)))
  }));
}

async function getRuntimeSettings(database) {
  const doc = await database.collection('settings').findOne({ _id: 'runtime_settings' });
  return {
    waiting_sla_ms: Number(doc?.waiting_sla_ms || process.env.WAITING_SLA_MS || 10 * 60 * 1000),
    default_agent: String(doc?.default_agent || process.env.DEFAULT_AGENT || DEFAULT_AGENT),
    default_queue_id: String(doc?.default_queue_id || process.env.DEFAULT_QUEUE_ID || 'default'),
    auto_refresh_ms: Number(doc?.auto_refresh_ms || 5000),
    conversation_refresh_ms: Number(doc?.conversation_refresh_ms || 2000),
    realtime_poll_ms: Number(doc?.realtime_poll_ms || 3000),
    offline_mode: Boolean(doc?.offline_mode),
    offline_message: String(doc?.offline_message || '当前客服暂时不在线，你可以先留言，我们稍后联系你。'),
    csat_enabled: doc?.csat_enabled !== false
  };
}


// ===== FAQ + AI + WeCom KF integration =====
const WECOM_CORP_ID = process.env.WECOM_CORP_ID || '';
const WECOM_KF_SECRET = process.env.WECOM_KF_SECRET || '';
const WECOM_KF_TOKEN = process.env.WECOM_KF_TOKEN || '';
const WECOM_KF_ENCODING_AES_KEY = process.env.WECOM_KF_ENCODING_AES_KEY || '';
const WECOM_KF_OPEN_KFID = process.env.WECOM_KF_OPEN_KFID || '';
const AI_BASE_URL = process.env.AI_BASE_URL || '';
const AI_API_KEY = process.env.AI_API_KEY || '';
const AI_MODEL = process.env.AI_MODEL || 'deepseek-chat';
const AI_AUTO_REPLY_ENABLED = String(process.env.AI_AUTO_REPLY_ENABLED || 'true') !== 'false';
const AI_CONFIDENCE_THRESHOLD = Number(process.env.AI_CONFIDENCE_THRESHOLD || 0.75);
const AI_FALLBACK_MESSAGE = process.env.AI_FALLBACK_MESSAGE || '这个问题我需要帮您转人工确认，请稍等。';
const AI_RISK_KEYWORDS = String(process.env.AI_RISK_KEYWORDS || '退款,投诉,报警,律师,发票,合同,验证码,密码,冻结,封号,赔偿,价格,优惠,账单,财务')
  .split(',').map(x => x.trim()).filter(Boolean);

const wecomTokenCache = { accessToken: '', expiresAt: 0, cursor: '' };

function escapeRegExp(text) {
  return String(text || '').replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function normalizeText(text) {
  return String(text || '').toLowerCase().replace(/\s+/g, '').replace(/[，。！？、,.!?;；:："'“”‘’()（）【】\[\]{}<>《》]/g, '');
}

function xmlGet(xml, tag) {
  const re = new RegExp(`<${escapeRegExp(tag)}><!\\[CDATA\\[([\\s\\S]*?)\\]\\]><\\/${escapeRegExp(tag)}>|<${escapeRegExp(tag)}>([\\s\\S]*?)<\\/${escapeRegExp(tag)}>`, 'i');
  const m = String(xml || '').match(re);
  return m ? String(m[1] ?? m[2] ?? '').trim() : '';
}

function buildXml(obj) {
  const body = Object.entries(obj).map(([k, v]) => `<${k}><![CDATA[${String(v ?? '')}]]></${k}>`).join('');
  return `<xml>${body}</xml>`;
}

function sha1Sorted(parts) {
  return crypto.createHash('sha1').update(parts.map(x => String(x || '')).sort().join('')).digest('hex');
}

function getWecomAesKey() {
  const raw = String(WECOM_KF_ENCODING_AES_KEY || '').trim();
  if (!raw) return null;
  return Buffer.from(raw + '=', 'base64');
}

function decryptWecomXml(encrypted) {
  const key = getWecomAesKey();
  if (!key || key.length !== 32) throw new Error('invalid_wecom_encoding_aes_key');
  const iv = key.subarray(0, 16);
  const decipher = crypto.createDecipheriv('aes-256-cbc', key, iv);
  decipher.setAutoPadding(false);
  let decrypted = Buffer.concat([decipher.update(Buffer.from(String(encrypted || ''), 'base64')), decipher.final()]);
  const pad = decrypted[decrypted.length - 1];
  if (pad > 0 && pad <= 32) decrypted = decrypted.subarray(0, decrypted.length - pad);
  const msgLen = decrypted.readUInt32BE(16);
  return decrypted.subarray(20, 20 + msgLen).toString('utf8');
}

function encryptWecomEcho(plainText) {
  const key = getWecomAesKey();
  if (!key || key.length !== 32) throw new Error('invalid_wecom_encoding_aes_key');
  const random = crypto.randomBytes(16);
  const msg = Buffer.from(String(plainText || ''), 'utf8');
  const len = Buffer.alloc(4);
  len.writeUInt32BE(msg.length, 0);
  const corp = Buffer.from(WECOM_CORP_ID || '', 'utf8');
  let raw = Buffer.concat([random, len, msg, corp]);
  const block = 32;
  const padLen = block - (raw.length % block) || block;
  raw = Buffer.concat([raw, Buffer.alloc(padLen, padLen)]);
  const cipher = crypto.createCipheriv('aes-256-cbc', key, key.subarray(0, 16));
  cipher.setAutoPadding(false);
  return Buffer.concat([cipher.update(raw), cipher.final()]).toString('base64');
}

function verifyWecomSignature(signature, timestamp, nonce, encrypted) {
  if (!WECOM_KF_TOKEN || !signature) return false;
  return sha1Sorted([WECOM_KF_TOKEN, timestamp, nonce, encrypted]) === String(signature);
}

async function getWecomAccessToken() {
  if (!WECOM_CORP_ID || !WECOM_KF_SECRET) throw new Error('missing_wecom_credentials');
  if (wecomTokenCache.accessToken && wecomTokenCache.expiresAt > Date.now() + 60000) return wecomTokenCache.accessToken;
  const url = `https://qyapi.weixin.qq.com/cgi-bin/gettoken?corpid=${encodeURIComponent(WECOM_CORP_ID)}&corpsecret=${encodeURIComponent(WECOM_KF_SECRET)}`;
  const resp = await fetch(url);
  const data = await resp.json();
  if (data.errcode) throw new Error(`wecom_gettoken_failed:${data.errcode}:${data.errmsg || ''}`);
  wecomTokenCache.accessToken = data.access_token;
  wecomTokenCache.expiresAt = Date.now() + Number(data.expires_in || 7200) * 1000;
  return wecomTokenCache.accessToken;
}

async function wecomApi(pathname, body) {
  const token = await getWecomAccessToken();
  const resp = await fetch(`https://qyapi.weixin.qq.com${pathname}?access_token=${encodeURIComponent(token)}`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(body || {})
  });
  const data = await resp.json();
  if (data.errcode) throw new Error(`wecom_api_failed:${pathname}:${data.errcode}:${data.errmsg || ''}`);
  return data;
}

async function sendWecomText(externalUserId, openKfid, content) {
  if (!externalUserId || !content) return { skipped: true, reason: 'missing_target_or_content' };
  if (!WECOM_CORP_ID || !WECOM_KF_SECRET) return { skipped: true, reason: 'missing_wecom_credentials' };
  return wecomApi('/cgi-bin/kf/send_msg', {
    touser: externalUserId,
    open_kfid: openKfid || WECOM_KF_OPEN_KFID,
    msgtype: 'text',
    text: { content: String(content).slice(0, 2000) }
  });
}

async function syncWecomKfMessages(tokenFromEvent) {
  const body = { limit: 1000 };
  if (tokenFromEvent) body.token = tokenFromEvent;
  else if (wecomTokenCache.cursor) body.cursor = wecomTokenCache.cursor;
  const data = await wecomApi('/cgi-bin/kf/sync_msg', body);
  if (data.next_cursor) wecomTokenCache.cursor = data.next_cursor;
  return Array.isArray(data.msg_list) ? data.msg_list : [];
}

function scoreFaq(question, faq) {
  const q = normalizeText(question);
  const candidates = [faq.question, ...(Array.isArray(faq.aliases) ? faq.aliases : []), ...(Array.isArray(faq.tags) ? faq.tags : [])].map(normalizeText).filter(Boolean);
  if (!q || !candidates.length) return 0;
  let best = 0;
  for (const c of candidates) {
    if (!c) continue;
    if (q === c) best = Math.max(best, 1);
    else if (q.includes(c) || c.includes(q)) best = Math.max(best, Math.min(q.length, c.length) / Math.max(q.length, c.length));
    const grams = new Set();
    for (let i = 0; i < q.length - 1; i++) grams.add(q.slice(i, i + 2));
    let overlap = 0;
    for (let i = 0; i < c.length - 1; i++) if (grams.has(c.slice(i, i + 2))) overlap += 1;
    best = Math.max(best, overlap / Math.max(1, Math.max(q.length, c.length) - 1));
  }
  return Math.max(0, Math.min(1, best));
}

async function searchFaqs(database, question, limit = 5) {
  const items = await database.collection('faq_items').find({ enabled: { $ne: false } }).sort({ updated_at: -1 }).limit(1000).toArray();
  return items.map(item => ({ ...item, score: scoreFaq(question, item) })).filter(x => x.score > 0.05).sort((a, b) => b.score - a.score).slice(0, limit);
}

async function getAiSettings(database) {
  const doc = await database.collection('settings').findOne({ _id: 'ai_settings' });
  return {
    auto_reply_enabled: doc?.auto_reply_enabled ?? AI_AUTO_REPLY_ENABLED,
    confidence_threshold: Number(doc?.confidence_threshold || AI_CONFIDENCE_THRESHOLD),
    fallback_message: String(doc?.fallback_message || AI_FALLBACK_MESSAGE),
    model: String(doc?.model || AI_MODEL),
    max_tokens: Number(doc?.max_tokens || 500),
    risk_keywords: Array.isArray(doc?.risk_keywords) ? doc.risk_keywords : AI_RISK_KEYWORDS
  };
}

async function callAiForFaq(question, matches, settings) {
  const top = matches.slice(0, 5).map((m, i) => `FAQ${i + 1}\n问题：${m.question}\n答案：${m.answer}`).join('\n\n');
  if (!AI_BASE_URL || !AI_API_KEY) {
    return String(matches[0]?.answer || settings.fallback_message || AI_FALLBACK_MESSAGE);
  }
  const resp = await fetch(`${AI_BASE_URL.replace(/\/$/, '')}/chat/completions`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', authorization: `Bearer ${AI_API_KEY}` },
    body: JSON.stringify({
      model: settings.model || AI_MODEL,
      messages: [
        { role: 'system', content: '你是企业微信客服助手。只能根据提供的FAQ回答，不能编造。若FAQ没有明确答案，回复需要转人工确认。回答要简短、礼貌、清楚。' },
        { role: 'user', content: `客户问题：${question}\n\n可用FAQ：\n${top}\n\n请给出客服回复。` }
      ],
      temperature: 0.2,
      max_tokens: settings.max_tokens || 500
    })
  });
  const data = await resp.json();
  return String(data?.choices?.[0]?.message?.content || '').trim() || String(matches[0]?.answer || settings.fallback_message || AI_FALLBACK_MESSAGE);
}

async function answerWithFaqAi(database, question, context = {}) {
  const settings = await getAiSettings(database);
  const riskHit = (settings.risk_keywords || []).find(k => k && String(question).includes(k));
  const matches = await searchFaqs(database, question, 5);
  const score = Number(matches[0]?.score || 0);
  let fallbackToHuman = Boolean(riskHit) || score < settings.confidence_threshold;
  let answer = settings.fallback_message;
  let autoReplied = false;
  if (!fallbackToHuman) {
    answer = await callAiForFaq(question, matches, settings);
    autoReplied = Boolean(settings.auto_reply_enabled);
  }
  const log = {
    question,
    matched_faq_ids: matches.map(m => m._id),
    matched_faqs: matches.map(m => ({ _id: m._id, question: m.question, score: m.score })),
    score,
    answer,
    auto_replied: autoReplied,
    fallback_to_human: fallbackToHuman,
    risk_keyword: riskHit || '',
    channel: context.channel || 'api',
    external_userid: context.external_userid || '',
    conversation_id: context.conversation_id || null,
    created_at: new Date()
  };
  await database.collection('ai_reply_logs').insertOne(log);
  return { answer, score, matches, fallback_to_human: fallbackToHuman, auto_replied: autoReplied, risk_keyword: riskHit || '' };
}

async function ensureWecomConversation(database, externalUserId, openKfid) {
  const visitorId = `wecom_${externalUserId}`;
  const now = new Date();
  await database.collection('wecom_users').updateOne(
    { external_userid: externalUserId },
    { $set: { external_userid: externalUserId, open_kfid: openKfid || WECOM_KF_OPEN_KFID, last_seen_at: now, updated_at: now }, $setOnInsert: { created_at: now } },
    { upsert: true }
  );
  await database.collection('visitors').updateOne(
    { visitor_id: visitorId },
    { $set: { visitor_id: visitorId, name: `企业微信客户 ${externalUserId.slice(-6)}`, source: 'wecom_kf', updated_at: now }, $setOnInsert: { created_at: now } },
    { upsert: true }
  );
  let conversation = await database.collection('conversations').findOne({ visitor_id: visitorId, status: { $ne: 'closed' }, channel: 'wecom_kf' });
  if (!conversation) {
    const result = await database.collection('conversations').insertOne({
      visitor_id: visitorId,
      status: 'open',
      channel: 'wecom_kf',
      external_userid: externalUserId,
      open_kfid: openKfid || WECOM_KF_OPEN_KFID,
      agent_id: DEFAULT_AGENT,
      queue_id: 'default',
      queue_entered_at: now,
      unread_count: 0,
      pinned: false,
      priority: 'normal',
      tags: ['企业微信'],
      note: '',
      created_at: now,
      updated_at: now,
      last_message_at: now,
      last_message_preview: '企业微信会话已创建'
    });
    conversation = await database.collection('conversations').findOne({ _id: result.insertedId });
  }
  return conversation;
}

async function handleWecomTextMessage(database, msg) {
  const externalUserId = String(msg.external_userid || msg.from_userid || msg.userid || '').trim();
  const openKfid = String(msg.open_kfid || WECOM_KF_OPEN_KFID || '').trim();
  const content = String(msg.text?.content || msg.content || '').trim();
  if (!externalUserId || !content) return { skipped: true };
  const conversation = await ensureWecomConversation(database, externalUserId, openKfid);
  const now = new Date();
  await database.collection('messages').insertOne({ conversation_id: conversation._id, sender_type: 'visitor', content, kind: 'text', channel: 'wecom_kf', external_userid: externalUserId, created_at: now });
  await database.collection('conversations').updateOne(
    { _id: conversation._id },
    { $set: { updated_at: now, last_message_at: now, last_message_preview: content, status: 'open' }, $inc: { unread_count: 1 } }
  );
  const ai = await answerWithFaqAi(database, content, { channel: 'wecom_kf', external_userid: externalUserId, conversation_id: conversation._id });
  if (ai.auto_replied && !ai.fallback_to_human) {
    await sendWecomText(externalUserId, openKfid, ai.answer);
    await database.collection('messages').insertOne({ conversation_id: conversation._id, sender_type: 'agent', content: ai.answer, kind: 'text', channel: 'wecom_kf', via_ai: true, created_at: new Date() });
    await database.collection('conversations').updateOne({ _id: conversation._id }, { $set: { updated_at: new Date(), last_message_at: new Date(), last_message_preview: ai.answer, unread_count: 0, ai_last_replied_at: new Date() } });
  } else {
    await database.collection('conversations').updateOne({ _id: conversation._id }, { $set: { need_human: true, ai_fallback_reason: ai.risk_keyword ? `risk:${ai.risk_keyword}` : 'low_confidence', updated_at: new Date() } });
  }
  return { ok: true, conversation_id: String(conversation._id), ai };
}

app.use('/uploads', express.static(uploadsDir));

app.get('/api/health', async (req, res) => {
  try {
    const database = await connectDb();
    await database.command({ ping: 1 });
    res.json({ ok: true, service: 'customer-service', db: 'up' });
  } catch (error) {
    res.status(500).json({ ok: false, service: 'customer-service', db: 'down', error: error.message });
  }
});

app.get('/api/visitor/settings', async (req, res) => {
  const database = await connectDb();
  const settings = await getRuntimeSettings(database);
  res.json({ ok: true, offline_mode: settings.offline_mode, offline_message: settings.offline_message, csat_enabled: settings.csat_enabled });
});

app.post('/api/visitor/start', async (req, res) => {
  const database = await connectDb();
  const settings = await getRuntimeSettings(database);
  const queueDefinitions = await getQueueDefinitions(database);
  const requestedQueueId = String(req.body.queue_id || '').trim();
  const defaultQueueId = queueDefinitions.find(q => q.queue_id === requestedQueueId && q.enabled)?.queue_id || settings.default_queue_id || queueDefinitions[0]?.queue_id || 'default';
  const visitorId = String(req.body.visitor_id || `v_${Date.now()}`);
  const name = String(req.body.name || '访客').trim() || '访客';
  const phone = String(req.body.phone || '').trim();
  const email = String(req.body.email || '').trim();
  const source = String(req.body.source || req.headers.origin || req.headers.referer || 'direct').trim();
  const referrer = String(req.body.referrer || req.headers.referer || '').trim();
  const campaign = String(req.body.campaign || '').trim();
  const landingPage = String(req.body.landing_page || req.headers.referer || '').trim();
  const orderNo = String(req.body.order_no || '').trim();
  const businessType = String(req.body.business_type || '').trim();
  const note = String(req.body.visitor_note || '').trim();
  const userAgent = String(req.headers['user-agent'] || '').trim();
  const device = /mobile|android|iphone|ipad/i.test(userAgent) ? 'mobile' : 'desktop';
  const ip = String(req.headers['x-forwarded-for'] || req.socket?.remoteAddress || '').split(',')[0].trim();
  await database.collection('visitors').updateOne(
    { visitor_id: visitorId },
    {
      $set: { visitor_id: visitorId, name, phone, email, source, referrer, campaign, landing_page: landingPage, order_no: orderNo, business_type: businessType, note, device, ip, user_agent: userAgent, updated_at: new Date() },
      $setOnInsert: { created_at: new Date() }
    },
    { upsert: true }
  );
  let conversation = await database.collection('conversations').findOne({ visitor_id: visitorId, status: 'open' });
  if (!conversation) {
    const now = new Date();
    const result = await database.collection('conversations').insertOne({
      visitor_id: visitorId,
      status: settings.offline_mode ? 'pending' : 'open',
      agent_id: DEFAULT_AGENT,
      queue_id: defaultQueueId,
      queue_entered_at: new Date(),
      unread_count: 0,
      offline_message_only: Boolean(settings.offline_mode),
      pinned: false,
      priority: 'normal',
      tags: [],
      note: '',
      created_at: now,
      updated_at: now,
      last_message_at: now,
      last_message_preview: '会话已创建'
    });
    conversation = await database.collection('conversations').findOne({ _id: result.insertedId });
  }
  res.json({ ok: true, visitor_id: visitorId, conversation_id: String(conversation._id), queue_id: conversation.queue_id || defaultQueueId, offline_mode: settings.offline_mode, offline_message: settings.offline_message });
});

app.post('/api/visitor/rating', async (req, res) => {
  const database = await connectDb();
  const conversationId = String(req.body.conversation_id || '').trim();
  const score = Math.max(1, Math.min(5, Number(req.body.score || 0) || 0));
  const comment = String(req.body.comment || '').trim();
  if (!conversationId || !score) return res.status(400).json({ ok: false, error: 'missing_params' });
  await database.collection('conversations').updateOne(
    { _id: new ObjectId(conversationId) },
    { $set: { rating_score: score, rating_comment: comment, rating_at: new Date(), updated_at: new Date() } }
  );
  await writeAuditLog(database, 'visitor_rating', { conversation_id: conversationId, score });
  res.json({ ok: true, score, comment });
});

app.post('/api/visitor/message', async (req, res) => {
  const database = await connectDb();
  const conversationId = String(req.body.conversation_id || '');
  const content = String(req.body.content || '').trim();
  if (!conversationId || !content) return res.status(400).json({ ok: false, error: 'missing_params' });
  const now = new Date();
  const message = {
    conversation_id: new ObjectId(conversationId),
    sender_type: 'visitor',
    content,
    kind: 'text',
    created_at: now
  };
  await database.collection('messages').insertOne(message);
  await database.collection('conversations').updateOne(
    { _id: new ObjectId(conversationId) },
    {
      $set: { updated_at: now, last_message_at: now, last_message_preview: content, status: 'open' },
      $inc: { unread_count: 1 }
    }
  );
  res.json({ ok: true });
});

app.post('/api/visitor/upload', upload.single('file'), async (req, res) => {
  const database = await connectDb();
  const conversationId = String(req.body.conversation_id || '');
  if (!conversationId || !req.file) return res.status(400).json({ ok: false, error: 'missing_params' });
  const now = new Date();
  const fileUrl = `/uploads/${req.file.filename}`;
  const content = `[文件] ${req.file.originalname}`;
  await database.collection('messages').insertOne({
    conversation_id: new ObjectId(conversationId),
    sender_type: 'visitor',
    content,
    kind: 'file',
    file: {
      originalname: req.file.originalname,
      mimetype: req.file.mimetype,
      size: req.file.size,
      url: fileUrl
    },
    created_at: now
  });
  await database.collection('conversations').updateOne(
    { _id: new ObjectId(conversationId) },
    {
      $set: { updated_at: now, last_message_at: now, last_message_preview: content, status: 'open' },
      $inc: { unread_count: 1 }
    }
  );
  res.json({ ok: true, url: fileUrl, name: req.file.originalname });
});

app.get('/api/visitor/messages/:conversationId', async (req, res) => {
  const database = await connectDb();
  const conversationId = String(req.params.conversationId);
  const conversationObjectId = new ObjectId(conversationId);
  const now = new Date();
  await database.collection('messages').updateMany(
    { conversation_id: conversationObjectId, sender_type: 'agent', delivered_at: { $exists: false } },
    { $set: { delivered_at: now } }
  );
  await database.collection('messages').updateMany(
    { conversation_id: conversationObjectId, sender_type: 'agent', read_at: { $exists: false } },
    { $set: { read_at: now } }
  );
  const items = await database.collection('messages').find({ conversation_id: conversationObjectId }).sort({ created_at: 1 }).toArray();
  res.json({ ok: true, items, visitor_read_at: now });
});


app.get('/api/admin/faqs', requireAdmin, async (req, res) => {
  const database = await connectDb();
  const q = String(req.query.q || '').trim();
  const filter = q ? { $or: [
    { question: { $regex: escapeRegExp(q), $options: 'i' } },
    { answer: { $regex: escapeRegExp(q), $options: 'i' } },
    { category: { $regex: escapeRegExp(q), $options: 'i' } },
    { tags: { $regex: escapeRegExp(q), $options: 'i' } }
  ] } : {};
  const items = await database.collection('faq_items').find(filter).sort({ updated_at: -1, created_at: -1 }).limit(500).toArray();
  res.json({ ok: true, items });
});

app.post('/api/admin/faqs', requireAdmin, requireRole(['admin', 'manager', 'agent']), async (req, res) => {
  const database = await connectDb();
  const id = String(req.body._id || req.body.id || '').trim();
  const question = String(req.body.question || '').trim();
  const answer = String(req.body.answer || '').trim();
  if (!question || !answer) return res.status(400).json({ ok: false, error: 'missing_question_or_answer' });
  const doc = {
    question,
    answer,
    aliases: Array.isArray(req.body.aliases) ? req.body.aliases.map(x => String(x).trim()).filter(Boolean) : String(req.body.aliases || '').split('\n').map(x => x.trim()).filter(Boolean),
    category: String(req.body.category || '').trim(),
    tags: Array.isArray(req.body.tags) ? req.body.tags.map(x => String(x).trim()).filter(Boolean) : String(req.body.tags || '').split(',').map(x => x.trim()).filter(Boolean),
    enabled: req.body.enabled !== false,
    updated_at: new Date()
  };
  let resultId = id;
  if (id) {
    await database.collection('faq_items').updateOne({ _id: new ObjectId(id) }, { $set: doc });
  } else {
    doc.created_at = new Date();
    const result = await database.collection('faq_items').insertOne(doc);
    resultId = String(result.insertedId);
  }
  await writeAuditLog(database, 'save_faq', { id: resultId, question, username: req.admin.username });
  res.json({ ok: true, id: resultId });
});


app.post('/api/admin/faqs/import', requireAdmin, requireRole(['admin', 'manager', 'agent']), async (req, res) => {
  const database = await connectDb();
  const mode = ['upsert', 'insert'].includes(String(req.body.mode || 'upsert')) ? String(req.body.mode || 'upsert') : 'upsert';
  let rows = Array.isArray(req.body.items) ? req.body.items : [];
  if (!rows.length && typeof req.body.text === 'string') {
    const text = String(req.body.text || '').trim();
    try {
      const parsed = JSON.parse(text);
      rows = Array.isArray(parsed) ? parsed : (Array.isArray(parsed.items) ? parsed.items : []);
    } catch {
      rows = text.split(/\r?\n/).map(line => {
        const cols = line.split(/\t|,/).map(x => x.trim());
        return { question: cols[0], answer: cols[1], category: cols[2], tags: cols[3] };
      });
    }
  }
  const normalized = rows.map(row => ({
    question: String(row.question || row.q || row.title || '').trim(),
    answer: String(row.answer || row.a || row.content || '').trim(),
    aliases: Array.isArray(row.aliases) ? row.aliases.map(x => String(x).trim()).filter(Boolean) : String(row.aliases || '').split(/\n|;/).map(x => x.trim()).filter(Boolean),
    category: String(row.category || '').trim(),
    tags: Array.isArray(row.tags) ? row.tags.map(x => String(x).trim()).filter(Boolean) : String(row.tags || '').split(/,|，/).map(x => x.trim()).filter(Boolean),
    enabled: row.enabled !== false
  })).filter(x => x.question && x.answer).slice(0, 1000);
  let inserted = 0;
  let updated = 0;
  const now = new Date();
  for (const item of normalized) {
    if (mode === 'upsert') {
      const result = await database.collection('faq_items').updateOne(
        { question: item.question },
        { $set: { ...item, updated_at: now }, $setOnInsert: { created_at: now } },
        { upsert: true }
      );
      if (result.upsertedCount) inserted += 1;
      else if (result.modifiedCount || result.matchedCount) updated += 1;
    } else {
      await database.collection('faq_items').insertOne({ ...item, created_at: now, updated_at: now });
      inserted += 1;
    }
  }
  await writeAuditLog(database, 'import_faqs', { inserted, updated, total: normalized.length, mode, username: req.admin.username });
  res.json({ ok: true, total: normalized.length, inserted, updated, skipped: rows.length - normalized.length });
});

app.delete('/api/admin/faqs/:id', requireAdmin, requireRole(['admin', 'manager']), async (req, res) => {
  const database = await connectDb();
  await database.collection('faq_items').deleteOne({ _id: new ObjectId(String(req.params.id)) });
  await writeAuditLog(database, 'delete_faq', { id: String(req.params.id), username: req.admin.username });
  res.json({ ok: true });
});

app.post('/api/admin/faqs/search', requireAdmin, async (req, res) => {
  const database = await connectDb();
  const question = String(req.body.question || '').trim();
  if (!question) return res.status(400).json({ ok: false, error: 'missing_question' });
  const matches = await searchFaqs(database, question, Number(req.body.limit || 5));
  res.json({ ok: true, items: matches });
});

app.get('/api/admin/ai/settings', requireAdmin, requireRole(['admin', 'manager']), async (req, res) => {
  const database = await connectDb();
  res.json({ ok: true, settings: await getAiSettings(database) });
});

app.post('/api/admin/ai/settings', requireAdmin, requireRole(['admin', 'manager']), async (req, res) => {
  const database = await connectDb();
  const settings = {
    auto_reply_enabled: req.body.auto_reply_enabled !== false,
    confidence_threshold: Number(req.body.confidence_threshold || AI_CONFIDENCE_THRESHOLD),
    fallback_message: String(req.body.fallback_message || AI_FALLBACK_MESSAGE),
    model: String(req.body.model || AI_MODEL),
    max_tokens: Number(req.body.max_tokens || 500),
    risk_keywords: Array.isArray(req.body.risk_keywords) ? req.body.risk_keywords.map(x => String(x).trim()).filter(Boolean) : String(req.body.risk_keywords || '').split(',').map(x => x.trim()).filter(Boolean),
    updated_at: new Date()
  };
  await database.collection('settings').updateOne({ _id: 'ai_settings' }, { $set: settings }, { upsert: true });
  await writeAuditLog(database, 'save_ai_settings', { username: req.admin.username });
  res.json({ ok: true, settings });
});

app.post('/api/admin/ai/answer', requireAdmin, async (req, res) => {
  const database = await connectDb();
  const question = String(req.body.question || '').trim();
  if (!question) return res.status(400).json({ ok: false, error: 'missing_question' });
  const result = await answerWithFaqAi(database, question, { channel: 'admin_test' });
  res.json({ ok: true, ...result });
});


app.get('/api/admin/wecom/status', requireAdmin, requireRole(['admin', 'manager']), async (req, res) => {
  const aesKey = getWecomAesKey();
  const checks = {
    public_base_url: Boolean(process.env.PUBLIC_BASE_URL),
    corp_id: Boolean(WECOM_CORP_ID),
    kf_secret: Boolean(WECOM_KF_SECRET),
    token: Boolean(WECOM_KF_TOKEN),
    encoding_aes_key: Boolean(WECOM_KF_ENCODING_AES_KEY),
    encoding_aes_key_valid: Boolean(aesKey && aesKey.length === 32),
    open_kfid: Boolean(WECOM_KF_OPEN_KFID),
    ai_base_url: Boolean(AI_BASE_URL),
    ai_api_key: Boolean(AI_API_KEY),
    ai_model: Boolean(AI_MODEL)
  };
  const callback_url = `${String(process.env.PUBLIC_BASE_URL || '').replace(/\/$/, '')}/api/wecom/kf/callback`;
  res.json({
    ok: true,
    ready: Object.values(checks).every(Boolean),
    callback_url,
    checks,
    notes: [
      '企业微信后台 URL 填 callback_url',
      'Token 填 WECOM_KF_TOKEN',
      'EncodingAESKey 填 WECOM_KF_ENCODING_AES_KEY',
      '参数未填写时系统可运行，但企业微信/AI外部调用会跳过或失败'
    ]
  });
});

app.get('/api/admin/ai/stats', requireAdmin, async (req, res) => {
  const database = await connectDb();
  const days = Math.max(1, Math.min(90, Number(req.query.days || 7)));
  const since = new Date(Date.now() - days * 24 * 60 * 60 * 1000);
  const logs = database.collection('ai_reply_logs');
  const [summary] = await logs.aggregate([
    { $match: { created_at: { $gte: since } } },
    { $group: {
      _id: null,
      total: { $sum: 1 },
      auto_replied: { $sum: { $cond: ['$auto_replied', 1, 0] } },
      fallback_to_human: { $sum: { $cond: ['$fallback_to_human', 1, 0] } },
      avg_score: { $avg: '$score' }
    } }
  ]).toArray();
  const topQuestions = await logs.aggregate([
    { $match: { created_at: { $gte: since } } },
    { $group: { _id: '$question', count: { $sum: 1 }, avg_score: { $avg: '$score' }, fallback_count: { $sum: { $cond: ['$fallback_to_human', 1, 0] } } } },
    { $sort: { count: -1 } },
    { $limit: 20 }
  ]).toArray();
  const fallbackQuestions = await logs.aggregate([
    { $match: { created_at: { $gte: since }, fallback_to_human: true } },
    { $group: { _id: '$question', count: { $sum: 1 }, avg_score: { $avg: '$score' }, risk_keywords: { $addToSet: '$risk_keyword' } } },
    { $sort: { count: -1 } },
    { $limit: 20 }
  ]).toArray();
  const faqHits = await logs.aggregate([
    { $match: { created_at: { $gte: since } } },
    { $unwind: '$matched_faqs' },
    { $group: { _id: '$matched_faqs.question', count: { $sum: 1 }, avg_score: { $avg: '$matched_faqs.score' } } },
    { $sort: { count: -1 } },
    { $limit: 20 }
  ]).toArray();
  res.json({ ok: true, days, summary: summary || { total: 0, auto_replied: 0, fallback_to_human: 0, avg_score: 0 }, top_questions: topQuestions, fallback_questions: fallbackQuestions, faq_hits: faqHits });
});

app.post('/api/admin/wecom/send-test', requireAdmin, requireRole(['admin', 'manager']), async (req, res) => {
  const externalUserId = String(req.body.external_userid || '').trim();
  const openKfid = String(req.body.open_kfid || WECOM_KF_OPEN_KFID || '').trim();
  const content = String(req.body.content || '企业微信客服测试消息').trim();
  if (!externalUserId) return res.status(400).json({ ok: false, error: 'missing_external_userid' });
  try {
    const result = await sendWecomText(externalUserId, openKfid, content);
    res.json({ ok: true, result });
  } catch (error) {
    res.status(500).json({ ok: false, error: error.message });
  }
});

app.get('/api/admin/ai/logs', requireAdmin, async (req, res) => {
  const database = await connectDb();
  const items = await database.collection('ai_reply_logs').find({}).sort({ created_at: -1 }).limit(Number(req.query.limit || 100)).toArray();
  res.json({ ok: true, items });
});

app.get('/api/wecom/kf/callback', async (req, res) => {
  try {
    const { msg_signature, timestamp, nonce, echostr } = req.query;
    if (!verifyWecomSignature(msg_signature, timestamp, nonce, echostr)) return res.status(403).send('invalid signature');
    res.send(decryptWecomXml(echostr));
  } catch (error) {
    res.status(500).send(error.message);
  }
});

app.post('/api/wecom/kf/callback', async (req, res) => {
  try {
    const database = await connectDb();
    const { msg_signature, timestamp, nonce } = req.query;
    const raw = typeof req.body === 'string' ? req.body : '';
    const encrypted = xmlGet(raw, 'Encrypt');
    if (!verifyWecomSignature(msg_signature, timestamp, nonce, encrypted)) return res.status(403).send('invalid signature');
    const plain = decryptWecomXml(encrypted);
    await database.collection('wecom_callback_logs').insertOne({ raw: plain, created_at: new Date() });
    const eventToken = xmlGet(plain, 'Token');
    const syncMessages = await syncWecomKfMessages(eventToken).catch(async error => {
      await database.collection('wecom_callback_logs').insertOne({ error: error.message, stage: 'sync_msg', created_at: new Date() });
      return [];
    });
    const results = [];
    for (const msg of syncMessages) {
      const msgType = String(msg.msgtype || msg.msg_type || '').toLowerCase();
      if (msgType === 'text' || msg.text?.content || msg.content) results.push(await handleWecomTextMessage(database, msg));
    }
    await writeAuditLog(database, 'wecom_callback', { count: syncMessages.length, results: results.length });
    res.send('success');
  } catch (error) {
    res.status(500).send(error.message);
  }
});

app.post('/api/admin/login', async (req, res) => {
  const database = await connectDb();
  const username = String(req.body.username || '').trim();
  const password = String(req.body.password || '').trim();
  const attemptKey = getLoginAttemptKey(req, username);
  const attemptState = getLoginAttemptState(attemptKey);
  const now = Date.now();
  if (attemptState.lockUntil && attemptState.lockUntil > now) {
    return res.status(429).json({ ok: false, error: 'too_many_attempts', retry_after_ms: attemptState.lockUntil - now });
  }
  const user = await database.collection('admin_users').findOne({ username, enabled: { $ne: false } });
  if (user && verifyPassword(password, user.password)) {
    const updates = { last_login_at: new Date() };
    if (!String(user.password || '').startsWith('pbkdf2$')) {
      updates.password = hashPassword(password);
    }
    await database.collection('admin_users').updateOne({ username }, { $set: updates });
    loginAttemptStore.delete(attemptKey);
    writeAuditLog(database, 'admin_login', { username, role: user.role || 'admin' }).catch(() => {});
    return res.json({ ok: true, token: issueAdminToken(username, user.role || 'admin'), username, role: user.role || 'admin', display_name: user.display_name || username });
  }
  if (attemptState.windowStart + LOGIN_WINDOW_MS < now) {
    attemptState.count = 0;
    attemptState.windowStart = now;
    attemptState.lockUntil = 0;
  }
  attemptState.count += 1;
  if (attemptState.count >= LOGIN_MAX_ATTEMPTS) {
    attemptState.lockUntil = now + LOGIN_LOCK_MS;
  }
  loginAttemptStore.set(attemptKey, attemptState);
  res.status(attemptState.lockUntil && attemptState.lockUntil > now ? 429 : 401).json({ ok: false, error: attemptState.lockUntil && attemptState.lockUntil > now ? 'too_many_attempts' : 'invalid_credentials', retry_after_ms: attemptState.lockUntil && attemptState.lockUntil > now ? attemptState.lockUntil - now : 0 });
});

app.get('/api/admin/me', requireAdmin, async (req, res) => {
  const database = await connectDb();
  const user = await database.collection('admin_users').findOne({ username: req.admin.username }, { projection: { password: 0 } });
  res.json({ ok: true, username: req.admin.username, role: req.admin.role || user?.role || 'admin', display_name: user?.display_name || req.admin.username, expires_at: req.admin.exp });
});

app.post('/api/admin/change-password', requireAdmin, async (req, res) => {
  const database = await connectDb();
  const currentPassword = String(req.body.current_password || '').trim();
  const newPassword = String(req.body.new_password || '').trim();
  if (!currentPassword || !newPassword) return res.status(400).json({ ok: false, error: 'missing_params' });
  if (newPassword.length < 6) return res.status(400).json({ ok: false, error: 'password_too_short' });
  const user = await database.collection('admin_users').findOne({ username: req.admin.username, enabled: { $ne: false } });
  if (!user || !verifyPassword(currentPassword, user.password)) {
    return res.status(400).json({ ok: false, error: 'invalid_current_password' });
  }
  await database.collection('admin_users').updateOne(
    { username: req.admin.username },
    { $set: { password: hashPassword(newPassword), updated_at: new Date(), password_changed_at: new Date() } }
  );
  await writeAuditLog(database, 'change_admin_password', { username: req.admin.username });
  res.json({ ok: true });
});

app.get('/api/admin/users', requireAdmin, requireRole(['admin']), async (req, res) => {
  const database = await connectDb();
  const items = await database.collection('admin_users').find({}, { projection: { password: 0 } }).sort({ created_at: 1, username: 1 }).toArray();
  res.json({ ok: true, items });
});

app.post('/api/admin/users/:username/toggle', requireAdmin, requireRole(['admin']), async (req, res) => {
  const database = await connectDb();
  const username = String(req.params.username || '').trim();
  if (!username) return res.status(400).json({ ok: false, error: 'missing_username' });
  if (username === req.admin.username && req.body?.enabled === false) {
    return res.status(400).json({ ok: false, error: 'cannot_disable_self' });
  }
  const user = await database.collection('admin_users').findOne({ username });
  if (!user) return res.status(404).json({ ok: false, error: 'user_not_found' });
  const enabled = req.body?.enabled !== false;
  await database.collection('admin_users').updateOne(
    { username },
    { $set: { enabled, updated_at: new Date() } }
  );
  await writeAuditLog(database, 'toggle_admin_user', { username, enabled });
  res.json({ ok: true, username, enabled });
});

app.post('/api/admin/users', requireAdmin, requireRole(['admin']), async (req, res) => {
  const database = await connectDb();
  const username = String(req.body.username || '').trim();
  const password = String(req.body.password || '').trim();
  const role = ['admin','manager','agent','viewer'].includes(String(req.body.role || '').trim()) ? String(req.body.role || '').trim() : 'agent';
  const displayName = String(req.body.display_name || username).trim() || username;
  const enabled = req.body.enabled !== false;
  if (!username || !password) return res.status(400).json({ ok: false, error: 'missing_params' });
  await database.collection('admin_users').updateOne(
    { username },
    {
      $set: { username, password: hashPassword(password), role, display_name: displayName, enabled, updated_at: new Date() },
      $setOnInsert: { created_at: new Date() }
    },
    { upsert: true }
  );
  await writeAuditLog(database, 'save_admin_user', { username, role, enabled });
  res.json({ ok: true, username, role, display_name: displayName, enabled });
});

app.get('/api/admin/quick-replies', requireAdmin, async (req, res) => {
  const database = await connectDb();
  const doc = await database.collection('settings').findOne({ _id: 'quick_replies' });
  const favoritesDoc = await database.collection('settings').findOne({ _id: 'quick_reply_favorites' });
  res.json({ ok: true, items: doc?.items || [
    '您好，已经收到您的消息，我们会尽快处理。',
    '请稍等，我这边正在为您核实。',
    '问题已处理完成，如还有需要可继续留言。',
    '已帮您记录，稍后给您回复。',
    '请补充一下相关截图或订单信息。'
  ], favorites: favoritesDoc?.items || [] });
});

app.post('/api/admin/quick-replies/save', requireAdmin, requireRole(['admin', 'manager']), async (req, res) => {
  const database = await connectDb();
  const items = Array.isArray(req.body.items) ? req.body.items.map(x => String(x).trim()).filter(Boolean).slice(0, 50) : [];
  await database.collection('settings').updateOne({ _id: 'quick_replies' }, { $set: { items, updated_at: new Date() } }, { upsert: true });
  await writeAuditLog(database, 'save_quick_replies', { count: items.length });
  res.json({ ok: true, items });
});

app.post('/api/admin/quick-replies/favorites', requireAdmin, async (req, res) => {
  const database = await connectDb();
  const items = Array.isArray(req.body.items) ? req.body.items.map(x => String(x).trim()).filter(Boolean).slice(0, 20) : [];
  await database.collection('settings').updateOne({ _id: 'quick_reply_favorites' }, { $set: { items, updated_at: new Date() } }, { upsert: true });
  await writeAuditLog(database, 'save_quick_reply_favorites', { count: items.length });
  res.json({ ok: true, items });
});

app.get('/api/admin/audit-log', requireAdmin, async (req, res) => {
  const database = await connectDb();
  const items = await database.collection('audit_logs').find({}).sort({ created_at: -1 }).limit(50).toArray();
  res.json({ ok: true, items });
});

app.get('/api/admin/conversations/:conversationId/timeline', requireAdmin, async (req, res) => {
  const database = await connectDb();
  const conversationId = String(req.params.conversationId);
  const conversationObjectId = new ObjectId(conversationId);
  const [messages, auditLogs, conversation] = await Promise.all([
    database.collection('messages').find({ conversation_id: conversationObjectId }).sort({ created_at: -1 }).limit(50).toArray(),
    database.collection('audit_logs').find({
      $or: [
        { 'detail.conversation_id': conversationId },
        { 'detail.ids': conversationId }
      ]
    }).sort({ created_at: -1 }).limit(50).toArray(),
    getConversationWithVisitor(database, conversationId)
  ]);

  const timeline = [];
  if (conversation?.created_at) {
    timeline.push({
      type: 'conversation_created',
      at: conversation.created_at,
      text: `会话创建 · 状态 ${conversation.status || 'open'} · 客服 ${conversation.agent_id || '-'}`
    });
  }

  for (const msg of messages) {
    timeline.push({
      type: msg.kind === 'file' ? 'message_file' : 'message_text',
      at: msg.created_at,
      text: msg.kind === 'internal_note'
        ? `内部备注：${msg.content}`
        : `${msg.sender_type === 'agent' ? '客服' : msg.sender_type === 'system' ? '系统' : '访客'}${msg.kind === 'file' ? '发送文件' : '发送消息'}：${msg.content}`
    });
  }

  for (const log of auditLogs) {
    timeline.push({
      type: 'audit',
      at: log.created_at,
      text: formatAuditTimelineText(log)
    });
  }

  timeline.sort((a, b) => new Date(b.at).getTime() - new Date(a.at).getTime());
  res.json({ ok: true, items: timeline.slice(0, 100) });
});

app.get('/api/admin/metrics/today', requireAdmin, async (req, res) => {
  const database = await connectDb();
  const start = new Date();
  start.setUTCHours(0,0,0,0);
  const [newConversations, visitorMessages, agentMessages, agentWorkload, queueWorkload] = await Promise.all([
    database.collection('conversations').countDocuments({ created_at: { $gte: start } }),
    database.collection('messages').countDocuments({ sender_type: 'visitor', created_at: { $gte: start } }),
    database.collection('messages').countDocuments({ sender_type: 'agent', created_at: { $gte: start } }),
    database.collection('conversations').aggregate([
      { $match: { updated_at: { $gte: start } } },
      { $group: { _id: '$agent_id', conversationCount: { $sum: 1 }, unreadTotal: { $sum: '$unread_count' } } },
      { $sort: { conversationCount: -1, unreadTotal: -1, _id: 1 } },
      { $limit: 10 }
    ]).toArray(),
    database.collection('conversations').aggregate([
      { $match: { updated_at: { $gte: start } } },
      { $group: { _id: '$queue_id', conversationCount: { $sum: 1 }, unreadTotal: { $sum: '$unread_count' } } },
      { $sort: { conversationCount: -1, unreadTotal: -1, _id: 1 } },
      { $limit: 10 }
    ]).toArray()
  ]);
  res.json({ ok: true, newConversations, visitorMessages, agentMessages, agentWorkload, queueWorkload });
});

app.get('/api/admin/metrics/queues', requireAdmin, async (req, res) => {
  const database = await connectDb();
  const start = new Date();
  start.setUTCHours(0,0,0,0);
  const items = await database.collection('conversations').aggregate([
    {
      $group: {
        _id: '$queue_id',
        total: { $sum: 1 },
        open_count: { $sum: { $cond: [{ $in: ['$status', ['open', 'pending']] }, 1, 0] } },
        resolved_count: { $sum: { $cond: [{ $eq: ['$status', 'resolved'] }, 1, 0] } },
        unread_total: { $sum: '$unread_count' },
        today_count: { $sum: { $cond: [{ $gte: ['$created_at', start] }, 1, 0] } }
      }
    },
    { $sort: { open_count: -1, unread_total: -1, _id: 1 } }
  ]).toArray();
  res.json({ ok: true, items });
});

app.get('/api/admin/metrics/csat', requireAdmin, async (req, res) => {
  const database = await connectDb();
  const start = new Date();
  start.setUTCHours(0,0,0,0);
  const [summary, byQueue, recent] = await Promise.all([
    database.collection('conversations').aggregate([
      { $match: { csat_score: { $exists: true, $ne: null } } },
      {
        $group: {
          _id: null,
          total: { $sum: 1 },
          avg_score: { $avg: '$csat_score' },
          positive_count: { $sum: { $cond: [{ $gte: ['$csat_score', 4] }, 1, 0] } },
          today_count: { $sum: { $cond: [{ $gte: ['$csat_at', start] }, 1, 0] } }
        }
      }
    ]).toArray(),
    database.collection('conversations').aggregate([
      { $match: { csat_score: { $exists: true, $ne: null } } },
      {
        $group: {
          _id: '$queue_id',
          total: { $sum: 1 },
          avg_score: { $avg: '$csat_score' },
          positive_count: { $sum: { $cond: [{ $gte: ['$csat_score', 4] }, 1, 0] } }
        }
      },
      { $sort: { total: -1, avg_score: -1, _id: 1 } }
    ]).toArray(),
    database.collection('conversations').find({ csat_score: { $exists: true, $ne: null } }, {
      projection: { visitor_id: 1, queue_id: 1, csat_score: 1, csat_comment: 1, csat_at: 1 }
    }).sort({ csat_at: -1 }).limit(10).toArray()
  ]);
  res.json({ ok: true, summary: summary[0] || { total: 0, avg_score: 0, positive_count: 0, today_count: 0 }, byQueue, recent });
});

app.get('/api/admin/metrics/sources', requireAdmin, async (req, res) => {
  const database = await connectDb();
  const start = new Date();
  start.setUTCHours(0,0,0,0);
  const items = await database.collection('conversations').aggregate([
    { $lookup: { from: 'visitors', localField: 'visitor_id', foreignField: 'visitor_id', as: 'visitor' } },
    { $unwind: { path: '$visitor', preserveNullAndEmptyArrays: true } },
    {
      $group: {
        _id: '$visitor.source',
        total: { $sum: 1 },
        today_count: { $sum: { $cond: [{ $gte: ['$created_at', start] }, 1, 0] } },
        unread_total: { $sum: '$unread_count' },
        mobile_count: { $sum: { $cond: [{ $eq: ['$visitor.device', 'mobile'] }, 1, 0] } },
        desktop_count: { $sum: { $cond: [{ $eq: ['$visitor.device', 'desktop'] }, 1, 0] } }
      }
    },
    { $sort: { total: -1, today_count: -1, _id: 1 } },
    { $limit: 20 }
  ]).toArray();
  res.json({ ok: true, items });
});

app.get('/api/admin/metrics/lifecycle', requireAdmin, async (req, res) => {
  const database = await connectDb();
  const items = await database.collection('conversations').aggregate([
    {
      $project: {
        queue_id: 1,
        first_response_ms: {
          $cond: [
            { $and: ['$created_at', '$first_agent_reply_at'] },
            { $subtract: ['$first_agent_reply_at', '$created_at'] },
            null
          ]
        },
        resolved_ms: {
          $cond: [
            { $and: ['$created_at', '$resolved_at'] },
            { $subtract: ['$resolved_at', '$created_at'] },
            null
          ]
        },
        resolved_flag: { $cond: [{ $eq: ['$status', 'resolved'] }, 1, 0] }
      }
    },
    {
      $group: {
        _id: '$queue_id',
        avg_first_response_ms: { $avg: '$first_response_ms' },
        avg_resolved_ms: { $avg: '$resolved_ms' },
        resolved_count: { $sum: '$resolved_flag' },
        sample_count: { $sum: 1 }
      }
    },
    { $sort: { sample_count: -1, _id: 1 } }
  ]).toArray();
  res.json({ ok: true, items });
});

app.get('/api/admin/metrics/waiting-pool', requireAdmin, async (req, res) => {
  const database = await connectDb();
  const items = await database.collection('conversations').aggregate([
    {
      $match: {
        $or: [
          { agent_id: { $exists: false } },
          { agent_id: '' },
          { agent_id: DEFAULT_AGENT }
        ],
        status: { $in: ['open', 'pending'] }
      }
    },
    {
      $group: {
        _id: '$queue_id',
        waiting_count: { $sum: 1 },
        unread_total: { $sum: '$unread_count' },
        oldest_waiting_at: { $min: '$updated_at' }
      }
    },
    { $sort: { waiting_count: -1, unread_total: -1, _id: 1 } }
  ]).toArray();
  res.json({ ok: true, items });
});

app.get('/api/admin/tags/popular', requireAdmin, async (req, res) => {
  const database = await connectDb();
  const items = await database.collection('conversations').aggregate([
    { $unwind: { path: '$tags', preserveNullAndEmptyArrays: false } },
    { $group: { _id: '$tags', count: { $sum: 1 } } },
    { $sort: { count: -1, _id: 1 } },
    { $limit: 20 }
  ]).toArray();
  res.json({ ok: true, items });
});

app.get('/api/admin/files/recent', requireAdmin, async (req, res) => {
  const database = await connectDb();
  const items = await database.collection('messages').find({ kind: 'file' }).sort({ created_at: -1 }).limit(20).toArray();
  res.json({ ok: true, items });
});

app.get('/api/admin/summary', requireAdmin, async (req, res) => {
  const database = await connectDb();
  const now = Date.now();
  const runtimeSettings = await getRuntimeSettings(database);
  const waitingSlaMs = runtimeSettings.waiting_sla_ms;
  const [byStatus, byPriority, conversations, agentSummary] = await Promise.all([
    database.collection('conversations').aggregate([{ $group: { _id: '$status', count: { $sum: 1 } } }]).toArray(),
    database.collection('conversations').aggregate([{ $group: { _id: '$priority', count: { $sum: 1 } } }]).toArray(),
    database.collection('conversations').find({}, { projection: { _id: 1 } }).limit(200).toArray(),
    database.collection('conversations').aggregate([
      { $group: { _id: '$agent_id', conversationCount: { $sum: 1 }, unreadTotal: { $sum: '$unread_count' } } },
      { $sort: { conversationCount: -1, unreadTotal: -1, _id: 1 } },
      { $limit: 10 }
    ]).toArray()
  ]);

  let waitingCount = 0;
  let timedOutWaitingCount = 0;
  let firstResponseSamples = 0;
  let firstResponseTotalMs = 0;

  for (const conversation of conversations) {
    const conversationId = conversation._id;
    const [firstVisitorMessage, firstAgentMessage, lastVisitorMessage, lastAgentReply] = await Promise.all([
      database.collection('messages').findOne({ conversation_id: conversationId, sender_type: 'visitor' }, { sort: { created_at: 1 } }),
      database.collection('messages').findOne({ conversation_id: conversationId, sender_type: 'agent' }, { sort: { created_at: 1 } }),
      database.collection('messages').findOne({ conversation_id: conversationId, sender_type: 'visitor' }, { sort: { created_at: -1 } }),
      database.collection('messages').findOne({ conversation_id: conversationId, sender_type: 'agent' }, { sort: { created_at: -1 } })
    ]);
    if (firstVisitorMessage?.created_at && firstAgentMessage?.created_at) {
      firstResponseTotalMs += Math.max(0, new Date(firstAgentMessage.created_at).getTime() - new Date(firstVisitorMessage.created_at).getTime());
      firstResponseSamples += 1;
    }
    const lastVisitorAt = lastVisitorMessage?.created_at ? new Date(lastVisitorMessage.created_at).getTime() : null;
    const lastAgentAt = lastAgentReply?.created_at ? new Date(lastAgentReply.created_at).getTime() : null;
    if (lastVisitorAt && (!lastAgentAt || lastVisitorAt > lastAgentAt)) {
      waitingCount += 1;
      if (now - lastVisitorAt >= waitingSlaMs) timedOutWaitingCount += 1;
    }
  }

  const resolvedCount = byStatus.find(x => x._id === 'resolved')?.count || 0;
  const avgFirstResponseMs = firstResponseSamples ? Math.round(firstResponseTotalMs / firstResponseSamples) : null;
  const waitingRate = conversations.length ? Math.round((waitingCount / conversations.length) * 100) : 0;
  const resolvedRate = conversations.length ? Math.round((resolvedCount / conversations.length) * 100) : 0;
  res.json({ ok: true, byStatus, byPriority, waitingCount, timedOutWaitingCount, waitingRate, resolvedCount, resolvedRate, avgFirstResponseMs, waitingSlaMs, sampledConversationCount: conversations.length, agentSummary });
});

app.get('/api/admin/export/conversations', requireAdmin, requireRole(['admin', 'manager']), async (req, res) => {
  const database = await connectDb();
  const items = await database.collection('conversations').aggregate([
    { $lookup: { from: 'visitors', localField: 'visitor_id', foreignField: 'visitor_id', as: 'visitor' } },
    { $unwind: { path: '$visitor', preserveNullAndEmptyArrays: true } },
    { $sort: { pinned: -1, updated_at: -1 } },
    { $limit: 500 }
  ]).toArray();
  const header = ['visitor_id','visitor_name','status','priority','agent_id','unread_count','tags','note','last_message_preview','updated_at'];
  const csvEscape = (value) => {
    const s = String(value ?? '').replace(/"/g, '""').replace(/\r?\n/g, ' ');
    return `"${s}"`;
  };
  const lines = [header.join(',')].concat(items.map((x) => [
    x.visitor_id || '',
    x.visitor?.name || '',
    x.status || '',
    x.priority || 'normal',
    x.agent_id || '',
    x.unread_count || 0,
    (x.tags || []).join('|'),
    x.note || '',
    x.last_message_preview || '',
    x.updated_at ? new Date(x.updated_at).toISOString() : ''
  ].map(csvEscape).join(',')));
  res.setHeader('Content-Type', 'text/csv; charset=utf-8');
  res.setHeader('Content-Disposition', 'attachment; filename="customer-service-conversations.csv"');
  res.send(lines.join('\n'));
});

app.get('/api/admin/runtime-settings', requireAdmin, requireRole(['admin', 'manager']), async (req, res) => {
  const database = await connectDb();
  const settings = await getRuntimeSettings(database);
  res.json({ ok: true, settings });
});

app.get('/api/admin/queues', requireAdmin, async (req, res) => {
  const database = await connectDb();
  const [definitions, workload] = await Promise.all([
    getQueueDefinitions(database),
    database.collection('conversations').aggregate([
      { $group: { _id: '$queue_id', total: { $sum: 1 }, open_count: { $sum: { $cond: [{ $in: ['$status', ['open', 'pending']] }, 1, 0] } }, unread_total: { $sum: '$unread_count' } } }
    ]).toArray()
  ]);
  const byQueue = new Map(workload.map(item => [String(item._id || 'default'), item]));
  res.json({ ok: true, items: definitions.map(item => ({
    ...item,
    total: byQueue.get(item.queue_id)?.total || 0,
    open_count: byQueue.get(item.queue_id)?.open_count || 0,
    unread_total: byQueue.get(item.queue_id)?.unread_total || 0
  })) });
});

app.post('/api/admin/queues/save', requireAdmin, requireRole(['admin', 'manager']), async (req, res) => {
  const database = await connectDb();
  const items = Array.isArray(req.body.items) ? req.body.items : [];
  const normalized = items.map((item, index) => ({
    queue_id: String(item.queue_id || `queue_${index + 1}`).trim() || `queue_${index + 1}`,
    name: String(item.name || item.queue_id || `队列${index + 1}`).trim() || `队列${index + 1}`,
    description: String(item.description || '').trim(),
    priority: Number(item.priority || index + 1) || index + 1,
    enabled: item.enabled !== false
  })).slice(0, 20);
  await database.collection('settings').updateOne({ _id: 'queue_definitions' }, { $set: { items: normalized, updated_at: new Date() } }, { upsert: true });
  await writeAuditLog(database, 'save_queue_definitions', { count: normalized.length, by: req.admin.username });
  res.json({ ok: true, items: normalized });
});

app.post('/api/admin/conversations/:conversationId/queue', requireAdmin, requireRole(['admin', 'manager', 'agent']), async (req, res) => {
  const database = await connectDb();
  const conversationId = String(req.params.conversationId);
  const queueId = String(req.body.queue_id || '').trim();
  if (!queueId) return res.status(400).json({ ok: false, error: 'missing_queue_id' });
  await database.collection('conversations').updateOne(
    { _id: new ObjectId(conversationId) },
    { $set: { queue_id: queueId, queue_entered_at: new Date(), updated_at: new Date() } }
  );
  await writeAuditLog(database, 'change_queue', { conversation_id: conversationId, queue_id: queueId, by: req.admin.username });
  res.json({ ok: true, queue_id: queueId });
});

app.post('/api/admin/conversations/:conversationId/queue-auto-assign', requireAdmin, requireRole(['admin', 'manager']), async (req, res) => {
  const database = await connectDb();
  const conversationId = String(req.params.conversationId);
  const queueId = String(req.body.queue_id || '').trim();
  const groupId = String(req.body.group_id || '').trim();
  if (!queueId) return res.status(400).json({ ok: false, error: 'missing_queue_id' });
  await database.collection('conversations').updateOne(
    { _id: new ObjectId(conversationId) },
    { $set: { queue_id: queueId, queue_entered_at: new Date(), updated_at: new Date(), ...(groupId ? { pending_group_id: groupId } : {}) } }
  );
  await writeAuditLog(database, 'change_queue', { conversation_id: conversationId, queue_id: queueId, group_id: groupId || null, by: req.admin.username, mode: 'queue_auto_assign' });

  const onlineThreshold = new Date(Date.now() - 5 * 60 * 1000);
  let scopedQueueId = queueId;
  if (groupId) {
    const groupDefs = await getAgentGroupDefinitions(database);
    const groupDef = groupDefs.find(item => item.group_id === groupId);
    if (groupDef?.queue_ids?.length && !groupDef.queue_ids.includes(queueId)) {
      return res.status(409).json({ ok: false, error: 'group_queue_mismatch', queue_id: queueId, group_id: groupId, group_queue_ids: groupDef.queue_ids });
    }
  }
  const match = groupId
    ? { group_ids: groupId, online: true, last_seen_at: { $gte: onlineThreshold }, $or: [ { queue_ids: queueId }, { queue_ids: { $exists: false } }, { queue_ids: { $size: 0 } } ] }
    : { online: true, last_seen_at: { $gte: onlineThreshold }, $or: [ { queue_ids: queueId }, { queue_ids: { $exists: false } }, { queue_ids: { $size: 0 } } ] };
  const candidates = await database.collection('agent_profiles').aggregate([
    { $match: match },
    {
      $lookup: {
        from: 'conversations',
        localField: 'agent_id',
        foreignField: 'agent_id',
        as: 'conversations'
      }
    },
    {
      $addFields: {
        open_conversation_count: {
          $size: {
            $filter: {
              input: '$conversations',
              as: 'conv',
              cond: { $in: ['$$conv.status', ['open', 'pending']] }
            }
          }
        },
        unread_total: { $sum: '$conversations.unread_count' }
      }
    },
    { $project: { conversations: 0 } },
    { $sort: { open_conversation_count: 1, unread_total: 1, last_seen_at: -1, agent_id: 1 } },
    { $limit: 1 }
  ]).toArray();
  const picked = candidates[0];
  if (!picked?.agent_id) return res.status(409).json({ ok: false, error: groupId ? 'no_online_agent_in_group_queue' : 'no_online_agent_in_queue', queue_id: queueId, group_id: groupId || null, holding_mode: groupId ? 'waiting_for_group' : 'waiting_for_queue' });

  await database.collection('conversations').updateOne(
    { _id: new ObjectId(conversationId) },
    { $set: { agent_id: picked.agent_id, updated_at: new Date(), assigned_at: new Date(), assign_mode: groupId ? 'group_queue_auto' : 'queue_auto', pending_group_id: null } }
  );
  await writeAuditLog(database, groupId ? 'group_queue_auto_assign_agent' : 'queue_auto_assign_agent', { conversation_id: conversationId, queue_id: queueId, group_id: groupId || null, agent_id: picked.agent_id, by: req.admin.username });
  res.json({ ok: true, queue_id: queueId, group_id: groupId || null, agent_id: picked.agent_id, mode: groupId ? 'group_queue_auto' : 'queue_auto' });
});

app.post('/api/admin/queues/:queueId/auto-assign', requireAdmin, requireRole(['admin', 'manager']), async (req, res) => {
  const database = await connectDb();
  const queueId = String(req.params.queueId || '').trim();
  if (!queueId) return res.status(400).json({ ok: false, error: 'missing_queue_id' });

  const conversation = await database.collection('conversations').findOne(
    {
      queue_id: queueId,
      $or: [
        { agent_id: { $exists: false } },
        { agent_id: '' },
        { agent_id: DEFAULT_AGENT }
      ],
      status: { $in: ['open', 'pending'] }
    },
    { sort: { unread_count: -1, updated_at: 1 } }
  );
  if (!conversation?._id) return res.status(404).json({ ok: false, error: 'no_waiting_conversation_in_queue', queue_id: queueId });

  const onlineThreshold = new Date(Date.now() - 5 * 60 * 1000);
  const candidates = await database.collection('agent_profiles').aggregate([
    { $match: { online: true, last_seen_at: { $gte: onlineThreshold }, $or: [ { queue_ids: queueId }, { queue_ids: { $exists: false } }, { queue_ids: { $size: 0 } } ] } },
    {
      $lookup: {
        from: 'conversations',
        localField: 'agent_id',
        foreignField: 'agent_id',
        as: 'conversations'
      }
    },
    {
      $addFields: {
        open_conversation_count: {
          $size: {
            $filter: {
              input: '$conversations',
              as: 'conv',
              cond: { $in: ['$$conv.status', ['open', 'pending']] }
            }
          }
        },
        unread_total: { $sum: '$conversations.unread_count' }
      }
    },
    { $project: { conversations: 0 } },
    { $sort: { open_conversation_count: 1, unread_total: 1, last_seen_at: -1, agent_id: 1 } },
    { $limit: 1 }
  ]).toArray();
  const picked = candidates[0];
  if (!picked?.agent_id) return res.status(409).json({ ok: false, error: 'no_online_agent_in_queue', queue_id: queueId });

  await database.collection('conversations').updateOne(
    { _id: conversation._id },
    { $set: { agent_id: picked.agent_id, updated_at: new Date(), assigned_at: new Date(), assign_mode: 'queue_auto_batch', pending_group_id: null } }
  );
  await writeAuditLog(database, 'queue_batch_auto_assign_agent', { conversation_id: String(conversation._id), queue_id: queueId, agent_id: picked.agent_id, by: req.admin.username });
  res.json({ ok: true, queue_id: queueId, conversation_id: String(conversation._id), agent_id: picked.agent_id, mode: 'queue_auto_batch' });
});

app.get('/api/admin/agent-groups', requireAdmin, async (req, res) => {
  const database = await connectDb();
  const defs = await getAgentGroupDefinitions(database);
  const members = await database.collection('agent_profiles').aggregate([
    { $project: { agent_id: 1, display_name: 1, group_ids: 1, queue_ids: 1 } },
    { $unwind: { path: '$group_ids', preserveNullAndEmptyArrays: false } },
    {
      $group: {
        _id: '$group_ids',
        member_count: { $sum: 1 },
        members: { $push: { agent_id: '$agent_id', display_name: '$display_name', queue_ids: { $ifNull: ['$queue_ids', []] } } },
        queue_sets: { $push: { $ifNull: ['$queue_ids', []] } }
      }
    }
  ]).toArray();
  const memberMap = new Map(members.map(item => [String(item._id || ''), item]));
  res.json({ ok: true, items: defs.map(group => ({
    ...group,
    member_count: memberMap.get(group.group_id)?.member_count || 0,
    members: memberMap.get(group.group_id)?.members || [],
    queue_ids: group.queue_ids?.length ? group.queue_ids : Array.from(new Set((memberMap.get(group.group_id)?.queue_sets || []).flat().map(x => String(x || '').trim()).filter(Boolean)))
  })) });
});

app.post('/api/admin/agent-groups/save', requireAdmin, requireRole(['admin', 'manager']), async (req, res) => {
  const database = await connectDb();
  const items = Array.isArray(req.body.items) ? req.body.items : [];
  const normalized = items.map((item, index) => ({
    group_id: String(item.group_id || `group_${index + 1}`).trim() || `group_${index + 1}`,
    name: String(item.name || item.group_id || `客服组${index + 1}`).trim() || `客服组${index + 1}`,
    description: String(item.description || '').trim(),
    priority: Number(item.priority || index + 1) || index + 1,
    enabled: item.enabled !== false,
    queue_ids: Array.from(new Set((Array.isArray(item.queue_ids) ? item.queue_ids : String(item.queue_ids || '').split(',')).map(x => String(x || '').trim()).filter(Boolean)))
  })).filter(item => item.group_id);
  await database.collection('settings').updateOne(
    { _id: 'agent_group_definitions' },
    { $set: { items: normalized, updated_at: new Date(), updated_by: req.admin.username } },
    { upsert: true }
  );
  await writeAuditLog(database, 'save_agent_groups', { count: normalized.length, by: req.admin.username });
  res.json({ ok: true, items: normalized });
});

app.get('/api/admin/waiting-pool/by-group', requireAdmin, async (req, res) => {
  const database = await connectDb();
  const groups = await getAgentGroupDefinitions(database);
  const agentProfiles = await database.collection('agent_profiles').find({}, { projection: { agent_id: 1, queue_ids: 1, group_ids: 1, online: 1, last_seen_at: 1 } }).toArray();
  const now = Date.now();
  const activeProfiles = agentProfiles.map(item => ({
    ...item,
    group_ids: Array.isArray(item.group_ids) ? item.group_ids : [],
    queue_ids: Array.isArray(item.queue_ids) ? item.queue_ids : [],
    online: Boolean(item.online && item.last_seen_at && now - new Date(item.last_seen_at).getTime() <= 5 * 60 * 1000)
  }));
  const waiting = await database.collection('conversations').find(
    { status: { $in: ['open', 'pending'] }, $or: [ { agent_id: { $exists: false } }, { agent_id: null }, { agent_id: '' }, { agent_id: DEFAULT_AGENT } ] },
    { projection: { _id: 1, queue_id: 1, pending_group_id: 1, last_message_preview: 1, last_message_at: 1, visitor_id: 1, unread_count: 1, priority: 1, agent_id: 1, assign_mode: 1, claim_mode: 1, assigned_at: 1, claimed_at: 1, transferred_at: 1 } }
  ).sort({ last_message_at: -1 }).toArray();

  const items = groups.map(group => {
    const profiles = activeProfiles.filter(profile => profile.group_ids.includes(group.group_id));
    const configuredQueueIds = Array.isArray(group.queue_ids) ? group.queue_ids.map(x => String(x || '').trim()).filter(Boolean) : [];
    const profileQueueIds = profiles.flatMap(profile => profile.queue_ids || []).map(x => String(x || '').trim()).filter(Boolean);
    const queueIds = Array.from(new Set([ ...configuredQueueIds, ...profileQueueIds ]));
    const waitingItems = waiting.filter(item => {
      const itemQueueId = String(item.queue_id || 'default');
      const pendingGroupId = String(item.pending_group_id || '').trim();
      if (pendingGroupId) return pendingGroupId === group.group_id;
      return queueIds.length ? queueIds.includes(itemQueueId) : false;
    });
    const heldItems = waitingItems.filter(item => String(item.pending_group_id || '').trim() === group.group_id);
    const readyItems = waitingItems.filter(item => !String(item.pending_group_id || '').trim());
    const normalizeWaiting = (item) => ({
      ...item,
      _id: String(item._id),
      queue_id: String(item.queue_id || 'default'),
      pending_group_id: String(item.pending_group_id || ''),
      agent_id: String(item.agent_id || ''),
      assign_mode: String(item.assign_mode || ''),
      claim_mode: String(item.claim_mode || ''),
      assigned_at: item.assigned_at || null,
      claimed_at: item.claimed_at || null,
      transferred_at: item.transferred_at || null
    });
    return {
      ...group,
      queue_ids: queueIds,
      online_member_count: profiles.filter(profile => profile.online).length,
      member_count: profiles.length,
      waiting_count: waitingItems.length,
      held_count: heldItems.length,
      ready_count: readyItems.length,
      waiting_items: waitingItems.slice(0, 10).map(normalizeWaiting),
      held_items: heldItems.slice(0, 10).map(normalizeWaiting),
      ready_items: readyItems.slice(0, 10).map(normalizeWaiting)
    };
  });
  res.json({ ok: true, items });
});

app.post('/api/admin/agent-groups/:groupId/auto-assign', requireAdmin, requireRole(['admin', 'manager']), async (req, res) => {
  const database = await connectDb();
  const groupId = String(req.params.groupId || '').trim();
  if (!groupId) return res.status(400).json({ ok: false, error: 'missing_group_id' });

  const groupProfiles = await database.collection('agent_profiles').find(
    { group_ids: groupId },
    { projection: { agent_id: 1, queue_ids: 1, online: 1, last_seen_at: 1 } }
  ).toArray();
  const groupDefs = await getAgentGroupDefinitions(database);
  const groupDef = groupDefs.find(item => item.group_id === groupId);
  const onlineThreshold = new Date(Date.now() - 5 * 60 * 1000);
  const onlineProfiles = groupProfiles.filter(item => item.online && item.last_seen_at && new Date(item.last_seen_at) >= onlineThreshold);
  const queueIds = (groupDef?.queue_ids?.length ? groupDef.queue_ids : Array.from(new Set(groupProfiles.flatMap(item => Array.isArray(item.queue_ids) ? item.queue_ids : []).map(x => String(x || '').trim()).filter(Boolean))));
  if (!queueIds.length) return res.status(409).json({ ok: false, error: 'group_has_no_queues', group_id: groupId });
  if (!onlineProfiles.length) return res.status(409).json({ ok: false, error: 'group_has_no_online_agents', group_id: groupId, queue_ids: queueIds, holding_mode: 'waiting_for_group' });

  const conversation = await database.collection('conversations').findOne(
    {
      queue_id: { $in: queueIds },
      $or: [
        { agent_id: { $exists: false } },
        { agent_id: '' },
        { agent_id: null },
        { agent_id: DEFAULT_AGENT }
      ],
      status: { $in: ['open', 'pending'] }
    },
    { sort: { unread_count: -1, updated_at: 1 } }
  );
  if (!conversation?._id) return res.status(404).json({ ok: false, error: 'no_waiting_conversation_in_group', group_id: groupId, queue_ids: queueIds });

  const candidates = await database.collection('agent_profiles').aggregate([
    {
      $match: {
        group_ids: groupId,
        online: true,
        last_seen_at: { $gte: onlineThreshold },
        $or: [
          { queue_ids: conversation.queue_id },
          { queue_ids: { $exists: false } },
          { queue_ids: { $size: 0 } }
        ]
      }
    },
    {
      $lookup: {
        from: 'conversations',
        localField: 'agent_id',
        foreignField: 'agent_id',
        as: 'conversations'
      }
    },
    {
      $addFields: {
        open_conversation_count: {
          $size: {
            $filter: {
              input: '$conversations',
              as: 'conv',
              cond: { $in: ['$$conv.status', ['open', 'pending']] }
            }
          }
        },
        unread_total: { $sum: '$conversations.unread_count' }
      }
    },
    { $project: { conversations: 0 } },
    { $sort: { open_conversation_count: 1, unread_total: 1, last_seen_at: -1, agent_id: 1 } },
    { $limit: 1 }
  ]).toArray();
  const picked = candidates[0];
  if (!picked?.agent_id) return res.status(409).json({ ok: false, error: 'no_online_agent_for_group_queue', group_id: groupId, queue_id: conversation.queue_id });

  await database.collection('conversations').updateOne(
    { _id: conversation._id },
    { $set: { agent_id: picked.agent_id, updated_at: new Date(), assigned_at: new Date(), assign_mode: 'group_auto_batch', pending_group_id: null } }
  );
  await writeAuditLog(database, 'group_auto_assign_agent', { conversation_id: String(conversation._id), queue_id: String(conversation.queue_id || 'default'), group_id: groupId, agent_id: picked.agent_id, by: req.admin.username });
  res.json({ ok: true, group_id: groupId, queue_id: String(conversation.queue_id || 'default'), conversation_id: String(conversation._id), agent_id: picked.agent_id, mode: 'group_auto_batch' });
});

app.get('/api/admin/agents', requireAdmin, async (req, res) => {
  const database = await connectDb();
  const now = Date.now();
  const groupDefinitions = await getAgentGroupDefinitions(database);
  const groupNameMap = new Map(groupDefinitions.map(item => [item.group_id, item.name]));
  const items = await database.collection('agent_profiles').aggregate([
    {
      $lookup: {
        from: 'conversations',
        localField: 'agent_id',
        foreignField: 'agent_id',
        as: 'conversations'
      }
    },
    {
      $addFields: {
        conversation_count: { $size: '$conversations' },
        open_conversation_count: {
          $size: {
            $filter: {
              input: '$conversations',
              as: 'conv',
              cond: { $in: ['$$conv.status', ['open', 'pending']] }
            }
          }
        },
        unread_total: { $sum: '$conversations.unread_count' }
      }
    },
    { $project: { conversations: 0 } },
    { $sort: { online: -1, open_conversation_count: -1, unread_total: -1, agent_id: 1 } }
  ]).toArray();

  const normalized = items.map((item) => ({
    ...item,
    online: Boolean(item.online && item.last_seen_at && now - new Date(item.last_seen_at).getTime() <= 5 * 60 * 1000),
    queue_ids: Array.isArray(item.queue_ids) ? item.queue_ids : [],
    group_ids: Array.isArray(item.group_ids) ? item.group_ids : [],
    group_names: (Array.isArray(item.group_ids) ? item.group_ids : []).map(id => groupNameMap.get(id) || id)
  }));
  res.json({ ok: true, items: normalized });
});

app.post('/api/admin/agents/profile', requireAdmin, async (req, res) => {
  const database = await connectDb();
  const agentId = String(req.body.agent_id || req.admin?.username || ADMIN_USER).trim() || ADMIN_USER;
  const profile = {
    agent_id: agentId,
    display_name: String(req.body.display_name || agentId).trim() || agentId,
    title: String(req.body.title || '').trim(),
    note: String(req.body.note || '').trim(),
    queue_ids: Array.from(new Set((Array.isArray(req.body.queue_ids) ? req.body.queue_ids : String(req.body.queue_ids || '').split(',')).map(x => String(x || '').trim()).filter(Boolean))),
    group_ids: Array.from(new Set((Array.isArray(req.body.group_ids) ? req.body.group_ids : String(req.body.group_ids || '').split(',')).map(x => String(x || '').trim()).filter(Boolean))),
    online: Boolean(req.body.online),
    last_seen_at: new Date(),
    updated_at: new Date()
  };
  await database.collection('agent_profiles').updateOne({ agent_id: agentId }, { $set: profile }, { upsert: true });
  await writeAuditLog(database, 'save_agent_profile', { agent_id: agentId, online: profile.online });
  res.json({ ok: true, profile });
});

app.post('/api/admin/agents/heartbeat', requireAdmin, async (req, res) => {
  const database = await connectDb();
  const agentId = String(req.body.agent_id || req.admin?.username || ADMIN_USER).trim() || ADMIN_USER;
  const online = req.body.online !== false;
  await database.collection('agent_profiles').updateOne(
    { agent_id: agentId },
    {
      $set: { agent_id: agentId, online, last_seen_at: new Date(), updated_at: new Date() },
      $setOnInsert: { display_name: agentId, title: '', note: '', queue_ids: [], group_ids: [] }
    },
    { upsert: true }
  );
  res.json({ ok: true, agent_id: agentId, online });
});

app.get('/api/admin/preferences', requireAdmin, async (req, res) => {
  const database = await connectDb();
  const doc = await database.collection('settings').findOne({ _id: `admin_preferences:${req.admin.username}` });
  res.json({ ok: true, preferences: doc?.preferences || {} });
});

app.post('/api/admin/preferences', requireAdmin, async (req, res) => {
  const database = await connectDb();
  const preferences = req.body && typeof req.body === 'object' ? req.body : {};
  await database.collection('settings').updateOne(
    { _id: `admin_preferences:${req.admin.username}` },
    { $set: { preferences, updated_at: new Date() } },
    { upsert: true }
  );
  await writeAuditLog(database, 'save_admin_preferences', { username: req.admin.username });
  res.json({ ok: true, preferences });
});

app.post('/api/admin/runtime-settings', requireAdmin, requireRole(['admin', 'manager']), async (req, res) => {
  const database = await connectDb();
  const current = await getRuntimeSettings(database);
  const waitingSlaMs = Math.max(60 * 1000, Number(req.body.waiting_sla_ms || current.waiting_sla_ms) || current.waiting_sla_ms);
  const autoRefreshMs = Math.max(2000, Number(req.body.auto_refresh_ms || current.auto_refresh_ms) || current.auto_refresh_ms);
  const conversationRefreshMs = Math.max(1000, Number(req.body.conversation_refresh_ms || current.conversation_refresh_ms) || current.conversation_refresh_ms);
  const realtimePollMs = Math.max(1000, Number(req.body.realtime_poll_ms || current.realtime_poll_ms) || current.realtime_poll_ms);
  const defaultAgent = String(req.body.default_agent || current.default_agent || DEFAULT_AGENT).trim() || DEFAULT_AGENT;
  const defaultQueueId = String(req.body.default_queue_id || current.default_queue_id || 'default').trim() || 'default';
  const offlineMode = req.body.offline_mode === undefined ? current.offline_mode : Boolean(req.body.offline_mode);
  const offlineMessage = String(req.body.offline_message || current.offline_message || '当前客服暂时不在线，你可以先留言，我们稍后联系你。').trim() || '当前客服暂时不在线，你可以先留言，我们稍后联系你。';
  const csatEnabled = req.body.csat_enabled === undefined ? current.csat_enabled : Boolean(req.body.csat_enabled);
  const settings = {
    waiting_sla_ms: waitingSlaMs,
    auto_refresh_ms: autoRefreshMs,
    conversation_refresh_ms: conversationRefreshMs,
    realtime_poll_ms: realtimePollMs,
    default_agent: defaultAgent,
    default_queue_id: defaultQueueId,
    offline_mode: offlineMode,
    offline_message: offlineMessage,
    csat_enabled: csatEnabled,
    updated_at: new Date()
  };
  await database.collection('settings').updateOne({ _id: 'runtime_settings' }, { $set: settings }, { upsert: true });
  await writeAuditLog(database, 'save_runtime_settings', settings);
  res.json({ ok: true, settings });
});

app.get('/api/admin/events', requireAdmin, async (req, res) => {
  const database = await connectDb();
  const runtimeSettings = await getRuntimeSettings(database);
  res.setHeader('Content-Type', 'text/event-stream');
  res.setHeader('Cache-Control', 'no-cache');
  res.setHeader('Connection', 'keep-alive');
  if (res.flushHeaders) res.flushHeaders();

  let closed = false;
  req.on('close', () => {
    closed = true;
    clearInterval(timer);
  });

  const send = async () => {
    if (closed) return;
    const [stats, latest, latestVisitorMessage, queueStats, waitingPool, latestAssignmentAudit] = await Promise.all([
      database.collection('conversations').aggregate([
        { $group: { _id: null, total: { $sum: 1 }, unread: { $sum: '$unread_count' } } }
      ]).toArray(),
      database.collection('conversations').find({}).sort({ updated_at: -1 }).limit(1).toArray(),
      database.collection('messages').find({ sender_type: 'visitor' }).sort({ created_at: -1 }).limit(1).toArray(),
      database.collection('conversations').aggregate([
        { $group: { _id: '$queue_id', total: { $sum: 1 }, unread_total: { $sum: '$unread_count' }, open_count: { $sum: { $cond: [{ $in: ['$status', ['open', 'pending']] }, 1, 0] } } } },
        { $sort: { open_count: -1, unread_total: -1, _id: 1 } }
      ]).toArray(),
      database.collection('conversations').aggregate([
        {
          $match: {
            $or: [
              { agent_id: { $exists: false } },
              { agent_id: '' },
              { agent_id: DEFAULT_AGENT }
            ],
            status: { $in: ['open', 'pending'] }
          }
        },
        { $sort: { updated_at: -1 } },
        { $limit: 5 },
        { $project: { _id: 1, visitor_id: 1, queue_id: 1, pending_group_id: 1, last_message_preview: 1, updated_at: 1, unread_count: 1 } }
      ]).toArray(),
      database.collection('audit_logs').find({ action: { $in: ['assign_agent', 'auto_assign_agent', 'queue_auto_assign_agent', 'queue_batch_auto_assign_agent', 'group_queue_auto_assign_agent', 'group_auto_assign_agent', 'transfer_conversation', 'change_queue'] } }).sort({ created_at: -1 }).limit(1).toArray()
    ]);
    const payload = {
      ts: new Date().toISOString(),
      total: stats[0]?.total || 0,
      unread: stats[0]?.unread || 0,
      latest_updated_at: latest[0]?.updated_at || null,
      latest_conversation_id: latest[0]?._id ? String(latest[0]._id) : null,
      latest_visitor_message_at: latestVisitorMessage[0]?.created_at || null,
      latest_visitor_message_conversation_id: latestVisitorMessage[0]?.conversation_id ? String(latestVisitorMessage[0].conversation_id) : null,
      latest_visitor_message_preview: latestVisitorMessage[0]?.content || '',
      queues: queueStats.map(item => ({ queue_id: item._id || 'default', total: item.total || 0, open_count: item.open_count || 0, unread_total: item.unread_total || 0 })),
      waiting_pool_count: waitingPool.length,
      waiting_pool_items: waitingPool.map(item => ({ ...item, _id: String(item._id) })),
      latest_assignment_event: latestAssignmentAudit[0] ? {
        action: latestAssignmentAudit[0].action || '',
        conversation_id: latestAssignmentAudit[0].conversation_id || '',
        queue_id: latestAssignmentAudit[0].queue_id || '',
        group_id: latestAssignmentAudit[0].group_id || '',
        mode: latestAssignmentAudit[0].mode || '',
        agent_id: latestAssignmentAudit[0].agent_id || latestAssignmentAudit[0].target_agent_id || '',
        by: latestAssignmentAudit[0].by || latestAssignmentAudit[0].username || '',
        created_at: latestAssignmentAudit[0].created_at || null
      } : null
    };
    res.write(`event: summary\ndata: ${JSON.stringify(payload)}\n\n`);
  };

  await send();
  const timer = setInterval(() => {
    send().catch(() => {});
  }, runtimeSettings.realtime_poll_ms);
});

app.get('/api/admin/stats', requireAdmin, async (req, res) => {
  const database = await connectDb();
  const [total, openCount, closedCount, unreadAgg] = await Promise.all([
    database.collection('conversations').countDocuments({}),
    database.collection('conversations').countDocuments({ status: 'open' }),
    database.collection('conversations').countDocuments({ status: 'closed' }),
    database.collection('conversations').aggregate([{ $group: { _id: null, unread: { $sum: '$unread_count' } } }]).toArray()
  ]);
  res.json({ ok: true, total, open: openCount, closed: closedCount, unread: unreadAgg[0]?.unread || 0 });
});

app.post('/api/admin/conversations/mark-all-read', requireAdmin, async (req, res) => {
  const database = await connectDb();
  const result = await database.collection('conversations').updateMany({ unread_count: { $gt: 0 } }, { $set: { unread_count: 0, updated_at: new Date() } });
  await writeAuditLog(database, 'mark_all_read', { modified: result.modifiedCount });
  res.json({ ok: true, modified: result.modifiedCount });
});

app.get('/api/admin/conversations', requireAdmin, async (req, res) => {
  const database = await connectDb();
  const now = Date.now();
  const runtimeSettings = await getRuntimeSettings(database);
  const waitingSlaMs = runtimeSettings.waiting_sla_ms;
  const status = String(req.query.status || 'all').trim();
  const keyword = String(req.query.keyword || '').trim();
  const searchMode = String(req.query.search_mode || 'all').trim();
  const priority = String(req.query.priority || 'all').trim();
  const agentId = String(req.query.agent_id || '').trim();
  const tag = String(req.query.tag || '').trim();
  const queueId = String(req.query.queue_id || '').trim();
  const unassignedOnly = ['1', 'true', 'yes'].includes(String(req.query.unassigned_only || '').toLowerCase());
  const pendingGroupOnly = ['1', 'true', 'yes'].includes(String(req.query.pending_group_only || '').toLowerCase());
  const sort = String(req.query.sort || 'updated_desc').trim();
  const unreadOnly = ['1', 'true', 'yes'].includes(String(req.query.unread_only || '').toLowerCase());
  const slaOnly = ['1', 'true', 'yes'].includes(String(req.query.sla_only || '').toLowerCase());
  const watchedOnly = ['1', 'true', 'yes'].includes(String(req.query.watched_only || '').toLowerCase());
  const limit = Math.min(200, Math.max(1, Number(req.query.limit || 100) || 100));
  const offset = Math.max(0, Number(req.query.offset || 0) || 0);

  const match = {};
  if (status !== 'all') match.status = status;
  if (priority !== 'all') match.priority = priority;
  if (agentId) match.agent_id = { $regex: agentId, $options: 'i' };
  if (queueId && queueId !== 'all') match.queue_id = queueId;
  if (tag) match.tags = tag;
   if (unassignedOnly) {
    match.$or = [
      { agent_id: { $exists: false } },
      { agent_id: '' },
      { agent_id: DEFAULT_AGENT }
    ];
  }
  if (pendingGroupOnly) match.pending_group_id = { $exists: true, $nin: [null, ''] };
  if (unreadOnly) match.unread_count = { $gt: 0 };
  if (watchedOnly) match.watched = true;

  const sortMap = {
    smart: { pinned: -1, waiting_flag: -1, unread_flag: -1, priority_weight: -1, waiting_since_at: 1, unread_count: -1, updated_at: -1 },
    updated_desc: { pinned: -1, updated_at: -1 },
    updated_asc: { pinned: -1, updated_at: 1 },
    unread_desc: { pinned: -1, unread_count: -1, updated_at: -1 },
    priority_desc: { pinned: -1, priority_weight: -1, updated_at: -1 },
    created_desc: { pinned: -1, created_at: -1 }
  };

  const pipeline = [
    { $match: match },
    { $lookup: { from: 'visitors', localField: 'visitor_id', foreignField: 'visitor_id', as: 'visitor' } },
    { $unwind: { path: '$visitor', preserveNullAndEmptyArrays: true } },
    {
      $lookup: {
        from: 'messages',
        let: { conversationId: '$_id' },
        pipeline: [
          { $match: { $expr: { $eq: ['$conversation_id', '$$conversationId'] } } },
          {
            $group: {
              _id: null,
              last_visitor_message_at: { $max: { $cond: [{ $eq: ['$sender_type', 'visitor'] }, '$created_at', null] } },
              last_agent_reply_at: { $max: { $cond: [{ $eq: ['$sender_type', 'agent'] }, '$created_at', null] } },
              first_visitor_message_at: { $min: { $cond: [{ $eq: ['$sender_type', 'visitor'] }, '$created_at', null] } },
              first_agent_reply_at: { $min: { $cond: [{ $eq: ['$sender_type', 'agent'] }, '$created_at', null] } },
              visitor_message_count: { $sum: { $cond: [{ $eq: ['$sender_type', 'visitor'] }, 1, 0] } },
              agent_message_count: { $sum: { $cond: [{ $eq: ['$sender_type', 'agent'] }, 1, 0] } },
              last_message_at_any: { $max: '$created_at' }
            }
          }
        ],
        as: 'message_meta'
      }
    },
    {
      $lookup: {
        from: 'messages',
        let: { conversationId: '$_id' },
        pipeline: [
          { $match: { $expr: { $eq: ['$conversation_id', '$$conversationId'] } } },
          { $sort: { created_at: -1 } },
          { $limit: 1 },
          { $project: { _id: 0, sender_type: 1, kind: 1, created_at: 1, content: 1 } }
        ],
        as: 'last_message_meta'
      }
    },
    ...(keyword && ['all', 'message'].includes(searchMode) ? [{
      $lookup: {
        from: 'messages',
        let: { conversationId: '$_id' },
        pipeline: [
          {
            $match: {
              $expr: { $eq: ['$conversation_id', '$$conversationId'] },
              content: { $regex: keyword, $options: 'i' }
            }
          },
          { $sort: { created_at: -1 } },
          { $limit: 1 },
          { $project: { _id: 0, content: 1, created_at: 1, sender_type: 1 } }
        ],
        as: 'message_search_hit'
      }
    }] : []),
    { $unwind: { path: '$message_meta', preserveNullAndEmptyArrays: true } },
    {
      $addFields: {
        last_visitor_message_at: '$message_meta.last_visitor_message_at',
        last_agent_reply_at: '$message_meta.last_agent_reply_at',
        first_visitor_message_at: '$message_meta.first_visitor_message_at',
        first_agent_reply_at: '$message_meta.first_agent_reply_at',
        visitor_message_count: '$message_meta.visitor_message_count',
        agent_message_count: '$message_meta.agent_message_count',
        unread_flag: { $cond: [{ $gt: ['$unread_count', 0] }, 1, 0] },
        waiting_flag: {
          $cond: [
            {
              $and: [
                {
                  $or: [
                    { $eq: ['$snoozed_until', null] },
                    { $lt: ['$snoozed_until', '$$NOW'] }
                  ]
                },
                { $ifNull: ['$message_meta.last_visitor_message_at', false] },
                {
                  $or: [
                    { $not: ['$message_meta.last_agent_reply_at'] },
                    { $gt: ['$message_meta.last_visitor_message_at', '$message_meta.last_agent_reply_at'] }
                  ]
                }
              ]
            },
            1,
            0
          ]
        },
        waiting_since_at: '$message_meta.last_visitor_message_at',
        sla_timeout_flag: {
          $cond: [
            {
              $and: [
                {
                  $or: [
                    { $eq: ['$snoozed_until', null] },
                    { $lt: ['$snoozed_until', '$$NOW'] }
                  ]
                },
                { $ifNull: ['$message_meta.last_visitor_message_at', false] },
                {
                  $or: [
                    { $not: ['$message_meta.last_agent_reply_at'] },
                    { $gt: ['$message_meta.last_visitor_message_at', '$message_meta.last_agent_reply_at'] }
                  ]
                },
                {
                  $lte: [
                    '$message_meta.last_visitor_message_at',
                    new Date(now - waitingSlaMs)
                  ]
                }
              ]
            },
            1,
            0
          ]
        },
        priority_weight: {
          $switch: {
            branches: [
              { case: { $eq: ['$priority', 'urgent'] }, then: 4 },
              { case: { $eq: ['$priority', 'high'] }, then: 3 },
              { case: { $eq: ['$priority', 'normal'] }, then: 2 },
              { case: { $eq: ['$priority', 'low'] }, then: 1 }
            ],
            default: 0
          }
        }
      }
    },
    {
      $addFields: {
        message_search_hit: { $arrayElemAt: ['$message_search_hit', 0] },
        last_message_meta: { $arrayElemAt: ['$last_message_meta', 0] }
      }
    },
    { $project: { _id: 1, visitor_id: 1, status: 1, updated_at: 1, created_at: 1, last_message_at: 1, last_message_preview: 1, unread_count: 1, pinned: 1, watched: 1, watched_by: 1, watched_at: 1, agent_id: 1, queue_id: 1, pending_group_id: 1, assign_mode: 1, claim_mode: 1, assigned_at: 1, claimed_at: 1, transferred_at: 1, transfer_reason: 1, queue_entered_at: 1, priority: 1, tags: 1, note: 1, snoozed_until: 1, snooze_note: 1, visitor_name: '$visitor.name', visitor_source: '$visitor.source', visitor_device: '$visitor.device', visitor_phone: '$visitor.phone', visitor_email: '$visitor.email', last_visitor_message_at: 1, last_agent_reply_at: 1, first_visitor_message_at: 1, first_agent_reply_at: 1, visitor_message_count: 1, agent_message_count: 1, unread_flag: 1, waiting_flag: 1, waiting_since_at: 1, sla_timeout_flag: 1, priority_weight: 1, message_search_hit: 1, last_message_meta: 1 } },
    ...(keyword ? [{ $match: searchMode === 'message' ? { message_search_hit: { $ne: null } } : { $or: [ { visitor_id: { $regex: keyword, $options: 'i' } }, { visitor_name: { $regex: keyword, $options: 'i' } }, { last_message_preview: { $regex: keyword, $options: 'i' } }, { agent_id: { $regex: keyword, $options: 'i' } }, { note: { $regex: keyword, $options: 'i' } }, { tags: { $elemMatch: { $regex: keyword, $options: 'i' } } }, { 'message_search_hit.content': { $regex: keyword, $options: 'i' } } ] } }] : []),
    ...(slaOnly ? [{ $match: { sla_timeout_flag: 1 } }] : []),
    { $sort: sortMap[sort] || sortMap.updated_desc }
  ];

  const [items, totalRows] = await Promise.all([
    database.collection('conversations').aggregate([
      ...pipeline,
      { $skip: offset },
      { $limit: limit }
    ]).toArray(),
    database.collection('conversations').aggregate([
      ...pipeline,
      { $count: 'total' }
    ]).toArray()
  ]);
  const total = totalRows[0]?.total || 0;
  const meta = items.reduce((acc, item) => {
    const unread = Number(item?.unread_count || 0);
    const lastVisitor = item?.last_visitor_message_at ? new Date(item.last_visitor_message_at).getTime() : null;
    const lastAgent = item?.last_agent_reply_at ? new Date(item.last_agent_reply_at).getTime() : null;
    const waiting = !!lastVisitor && (!lastAgent || lastVisitor > lastAgent);
    if (unread > 0) acc.unread_count += 1;
    if (waiting) acc.waiting_count += 1;
    if (Number(item?.sla_timeout_flag || 0) > 0) acc.sla_timeout_count += 1;
    return acc;
  }, { unread_count: 0, waiting_count: 0, sla_timeout_count: 0, total_page_items: items.length, waiting_sla_ms: waitingSlaMs, offset, limit, total, has_more: offset + items.length < total });
  res.json({ ok: true, items, meta });
});

app.get('/api/admin/visitors/:visitorId/history', requireAdmin, async (req, res) => {
  const database = await connectDb();
  const visitorId = String(req.params.visitorId);
  const items = await database.collection('conversations').find({ visitor_id: visitorId }).sort({ updated_at: -1 }).limit(20).toArray();
  res.json({ ok: true, items });
});

app.post('/api/admin/visitors/:visitorId/profile', requireAdmin, async (req, res) => {
  const database = await connectDb();
  const visitorId = String(req.params.visitorId);
  const name = String(req.body.name || '访客').trim() || '访客';
  const phone = String(req.body.phone || '').trim();
  const email = String(req.body.email || '').trim();
  const source = String(req.body.source || '').trim();
  const referrer = String(req.body.referrer || '').trim();
  const campaign = String(req.body.campaign || '').trim();
  const landingPage = String(req.body.landing_page || '').trim();
  const orderNo = String(req.body.order_no || '').trim();
  const businessType = String(req.body.business_type || '').trim();
  const ip = String(req.body.ip || '').trim();
  const userAgent = String(req.body.user_agent || '').trim();
  const note = String(req.body.note || '').trim();
  await database.collection('visitors').updateOne(
    { visitor_id: visitorId },
    {
      $set: { visitor_id: visitorId, name, phone, email, source, referrer, campaign, landing_page: landingPage, order_no: orderNo, business_type: businessType, ip, user_agent: userAgent, note, updated_at: new Date() },
      $setOnInsert: { created_at: new Date() }
    },
    { upsert: true }
  );
  await writeAuditLog(database, 'save_visitor_profile', { visitor_id: visitorId, has_phone: Boolean(phone), has_email: Boolean(email), has_order_no: Boolean(orderNo), business_type: businessType || '' });
  res.json({ ok: true, visitor_id: visitorId, name, phone, email, source, referrer, campaign, landing_page: landingPage, order_no: orderNo, business_type: businessType, ip, user_agent: userAgent, note });
});

app.get('/api/admin/conversations/:conversationId/summary', requireAdmin, async (req, res) => {
  const database = await connectDb();
  const conversationId = String(req.params.conversationId);
  const conversationObjectId = new ObjectId(conversationId);
  const conversation = await getConversationWithVisitor(database, conversationId);
  const [messages, firstVisitorMessage, firstAgentMessage, lastVisitorMessage, lastAgentMessage, messageStats] = await Promise.all([
    database.collection('messages').find({ conversation_id: conversationObjectId }).sort({ created_at: -1 }).limit(5).toArray(),
    database.collection('messages').findOne({ conversation_id: conversationObjectId, sender_type: 'visitor' }, { sort: { created_at: 1 } }),
    database.collection('messages').findOne({ conversation_id: conversationObjectId, sender_type: 'agent' }, { sort: { created_at: 1 } }),
    database.collection('messages').findOne({ conversation_id: conversationObjectId, sender_type: 'visitor' }, { sort: { created_at: -1 } }),
    database.collection('messages').findOne({ conversation_id: conversationObjectId, sender_type: 'agent' }, { sort: { created_at: -1 } }),
    database.collection('messages').aggregate([
      { $match: { conversation_id: conversationObjectId } },
      {
        $group: {
          _id: '$sender_type',
          total: { $sum: 1 },
          delivered: { $sum: { $cond: [{ $ifNull: ['$delivered_at', false] }, 1, 0] } },
          read: { $sum: { $cond: [{ $ifNull: ['$read_at', false] }, 1, 0] } }
        }
      }
    ]).toArray()
  ]);

  const statsMap = Object.fromEntries((messageStats || []).map(item => [item._id, item]));
  const firstResponseMs = firstVisitorMessage?.created_at && firstAgentMessage?.created_at
    ? Math.max(0, new Date(firstAgentMessage.created_at).getTime() - new Date(firstVisitorMessage.created_at).getTime())
    : null;

  const summary = {
    visitor_id: conversation?.visitor_id || '',
    visitor_name: conversation?.visitor?.name || '',
    status: conversation?.status || 'open',
    priority: conversation?.priority || 'normal',
    agent_id: conversation?.agent_id || '',
    created_at: conversation?.created_at || null,
    updated_at: conversation?.updated_at || null,
    first_visitor_message_at: firstVisitorMessage?.created_at || null,
    first_agent_reply_at: firstAgentMessage?.created_at || null,
    last_visitor_message_at: lastVisitorMessage?.created_at || null,
    last_agent_reply_at: lastAgentMessage?.created_at || null,
    last_visitor_message_content: lastVisitorMessage?.content || '',
    last_agent_reply_content: lastAgentMessage?.content || '',
    first_response_ms: firstResponseMs,
    agent_message_total: statsMap.agent?.total || 0,
    agent_message_delivered: statsMap.agent?.delivered || 0,
    agent_message_read: statsMap.agent?.read || 0,
    visitor_message_total: statsMap.visitor?.total || 0,
    visitor_message_delivered: statsMap.visitor?.delivered || 0,
    visitor_message_read: statsMap.visitor?.read || 0,
    last_messages: messages.reverse().map(m => ({ sender_type: m.sender_type, content: m.content, created_at: m.created_at }))
  };
  res.json({ ok: true, summary });
});

app.get('/api/admin/messages/:conversationId', requireAdmin, async (req, res) => {
  const database = await connectDb();
  const conversationId = String(req.params.conversationId);
  const conversation = await getConversationWithVisitor(database, conversationId);
  const conversationObjectId = new ObjectId(conversationId);
  const now = new Date();
  await database.collection('messages').updateMany(
    { conversation_id: conversationObjectId, sender_type: 'visitor', delivered_at: { $exists: false } },
    { $set: { delivered_at: now } }
  );
  await database.collection('messages').updateMany(
    { conversation_id: conversationObjectId, sender_type: 'visitor', read_at: { $exists: false } },
    { $set: { read_at: now } }
  );
  const items = await database.collection('messages').find({ conversation_id: conversationObjectId }).sort({ created_at: 1 }).toArray();
  await database.collection('conversations').updateOne({ _id: conversationObjectId }, { $set: { unread_count: 0 } });
  await writeAuditLog(database, 'view_conversation', { conversation_id: conversationId, visitor_id: conversation?.visitor_id || '' });
  res.json({ ok: true, conversation: { ...conversation, unread_count: 0, admin_read_at: now }, items });
});

app.post('/api/admin/message', requireAdmin, async (req, res) => {
  const database = await connectDb();
  const conversationId = String(req.body.conversation_id || '');
  const content = String(req.body.content || '').trim();
  if (!conversationId || !content) return res.status(400).json({ ok: false, error: 'missing_params' });
  const now = new Date();
  const conversation = await database.collection('conversations').findOne({ _id: new ObjectId(conversationId) });
  await database.collection('messages').insertOne({ conversation_id: new ObjectId(conversationId), sender_type: 'agent', content, kind: 'text', channel: conversation?.channel || 'web', created_at: now });
  await database.collection('conversations').updateOne({ _id: new ObjectId(conversationId) }, { $set: { updated_at: now, last_message_at: now, last_message_preview: content, unread_count: 0, need_human: false } });
  let wecomSend = null;
  if (conversation?.channel === 'wecom_kf' && conversation.external_userid) {
    try {
      wecomSend = await sendWecomText(conversation.external_userid, conversation.open_kfid, content);
    } catch (error) {
      wecomSend = { ok: false, error: error.message };
    }
  }
  await writeAuditLog(database, 'send_reply', { conversation_id: conversationId, content, wecom_send: wecomSend });
  res.json({ ok: true, wecom_send: wecomSend });
});

app.post('/api/admin/internal-note', requireAdmin, async (req, res) => {
  const database = await connectDb();
  const conversationId = String(req.body.conversation_id || '');
  const content = String(req.body.content || '').trim();
  if (!conversationId || !content) return res.status(400).json({ ok: false, error: 'missing_params' });
  const now = new Date();
  await database.collection('messages').insertOne({
    conversation_id: new ObjectId(conversationId),
    sender_type: 'system',
    content,
    kind: 'internal_note',
    admin_user: req.admin.username,
    created_at: now
  });
  await database.collection('conversations').updateOne(
    { _id: new ObjectId(conversationId) },
    { $set: { updated_at: now, internal_last_note_at: now, internal_last_note_preview: content } }
  );
  await writeAuditLog(database, 'save_internal_note', { conversation_id: conversationId, content, username: req.admin.username });
  res.json({ ok: true });
});

app.post('/api/admin/upload', requireAdmin, upload.single('file'), async (req, res) => {
  const database = await connectDb();
  const conversationId = String(req.body.conversation_id || '');
  if (!conversationId || !req.file) return res.status(400).json({ ok: false, error: 'missing_params' });
  const now = new Date();
  const fileUrl = `/uploads/${req.file.filename}`;
  const content = `[客服文件] ${req.file.originalname}`;
  await database.collection('messages').insertOne({
    conversation_id: new ObjectId(conversationId),
    sender_type: 'agent',
    content,
    kind: 'file',
    file: {
      originalname: req.file.originalname,
      mimetype: req.file.mimetype,
      size: req.file.size,
      url: fileUrl
    },
    created_at: now
  });
  await database.collection('conversations').updateOne({ _id: new ObjectId(conversationId) }, { $set: { updated_at: now, last_message_at: now, last_message_preview: content, unread_count: 0 } });
  await writeAuditLog(database, 'admin_upload_file', { conversation_id: conversationId, name: req.file.originalname, size: req.file.size });
  res.json({ ok: true, url: fileUrl, name: req.file.originalname });
});

app.post('/api/admin/conversations/:conversationId/close', requireAdmin, async (req, res) => {
  const database = await connectDb();
  const conversationId = String(req.params.conversationId);
  await database.collection('conversations').updateOne({ _id: new ObjectId(conversationId) }, { $set: { status: 'closed', updated_at: new Date() } });
  await writeAuditLog(database, 'close_conversation', { conversation_id: conversationId });
  res.json({ ok: true });
});

app.post('/api/admin/conversations/:conversationId/open', requireAdmin, async (req, res) => {
  const database = await connectDb();
  const conversationId = String(req.params.conversationId);
  await database.collection('conversations').updateOne({ _id: new ObjectId(conversationId) }, { $set: { status: 'open', updated_at: new Date() } });
  await writeAuditLog(database, 'reopen_conversation', { conversation_id: conversationId });
  res.json({ ok: true });
});

app.post('/api/admin/conversations/:conversationId/assign-self', requireAdmin, async (req, res) => {
  const database = await connectDb();
  const conversationId = String(req.params.conversationId);
  const agentId = String(req.admin?.username || ADMIN_USER);
  await database.collection('conversations').updateOne(
    { _id: new ObjectId(conversationId) },
    { $set: { agent_id: agentId, updated_at: new Date(), claimed_at: new Date(), claim_mode: 'self', assign_mode: 'self', pending_group_id: null } }
  );
  await writeAuditLog(database, 'assign_self', { conversation_id: conversationId, agent_id: agentId });
  res.json({ ok: true, agent_id: agentId });
});

app.post('/api/admin/conversations/:conversationId/claim', requireAdmin, requireRole(['admin', 'manager', 'agent']), async (req, res) => {
  const database = await connectDb();
  const conversationId = String(req.params.conversationId);
  const agentId = String(req.admin?.username || ADMIN_USER);
  const conversation = await database.collection('conversations').findOne({ _id: new ObjectId(conversationId) }, { projection: { agent_id: 1 } });
  if (conversation?.agent_id && !['', DEFAULT_AGENT].includes(String(conversation.agent_id))) {
    return res.status(409).json({ ok: false, error: 'already_assigned', agent_id: conversation.agent_id });
  }
  await database.collection('conversations').updateOne(
    { _id: new ObjectId(conversationId) },
    { $set: { agent_id: agentId, updated_at: new Date(), claimed_at: new Date(), claim_mode: 'claim', assign_mode: 'claim', pending_group_id: null } }
  );
  await writeAuditLog(database, 'claim_conversation', { conversation_id: conversationId, agent_id: agentId });
  res.json({ ok: true, agent_id: agentId });
});

app.post('/api/admin/conversations/:conversationId/transfer', requireAdmin, requireRole(['admin', 'manager']), async (req, res) => {
  const database = await connectDb();
  const conversationId = String(req.params.conversationId);
  const targetAgentId = String(req.body.target_agent_id || '').trim();
  const reason = String(req.body.reason || '').trim();
  if (!targetAgentId) return res.status(400).json({ ok: false, error: 'missing_target_agent_id' });
  await database.collection('conversations').updateOne(
    { _id: new ObjectId(conversationId) },
    { $set: { agent_id: targetAgentId, updated_at: new Date(), transferred_at: new Date(), transfer_reason: reason, assign_mode: 'transfer', pending_group_id: null } }
  );
  await writeAuditLog(database, 'transfer_conversation', { conversation_id: conversationId, target_agent_id: targetAgentId, reason, by: req.admin.username });
  res.json({ ok: true, agent_id: targetAgentId, reason });
});

app.post('/api/admin/conversations/:conversationId/transfer-queue', requireAdmin, requireRole(['admin', 'manager']), async (req, res) => {
  const database = await connectDb();
  const conversationId = String(req.params.conversationId);
  const targetQueueId = String(req.body.target_queue_id || '').trim();
  const targetGroupId = String(req.body.target_group_id || '').trim();
  const reason = String(req.body.reason || '').trim();
  if (!targetQueueId) return res.status(400).json({ ok: false, error: 'missing_target_queue_id' });

  if (targetGroupId) {
    const groupDefs = await getAgentGroupDefinitions(database);
    const groupDef = groupDefs.find(item => item.group_id === targetGroupId);
    if (!groupDef) return res.status(404).json({ ok: false, error: 'group_not_found', group_id: targetGroupId });
    if (groupDef.queue_ids?.length && !groupDef.queue_ids.includes(targetQueueId)) {
      return res.status(409).json({ ok: false, error: 'group_queue_mismatch', queue_id: targetQueueId, group_id: targetGroupId, group_queue_ids: groupDef.queue_ids });
    }
  }

  await database.collection('conversations').updateOne(
    { _id: new ObjectId(conversationId) },
    { $set: { queue_id: targetQueueId, pending_group_id: targetGroupId || null, queue_entered_at: new Date(), updated_at: new Date(), transferred_at: new Date(), transfer_reason: reason } }
  );
  await writeAuditLog(database, 'transfer_queue', { conversation_id: conversationId, queue_id: targetQueueId, group_id: targetGroupId || null, reason, by: req.admin.username, mode: targetGroupId ? 'transfer_group_queue' : 'transfer_queue' });
  res.json({ ok: true, queue_id: targetQueueId, group_id: targetGroupId || null, reason, mode: targetGroupId ? 'transfer_group_queue' : 'transfer_queue' });
});

app.post('/api/admin/conversations/:conversationId/assign', requireAdmin, requireRole(['admin', 'manager']), async (req, res) => {
  const database = await connectDb();
  const conversationId = String(req.params.conversationId);
  const agentId = String(req.body.agent_id || '').trim() || DEFAULT_AGENT;
  await database.collection('conversations').updateOne({ _id: new ObjectId(conversationId) }, { $set: { agent_id: agentId, updated_at: new Date(), assigned_at: new Date(), assign_mode: 'manual', pending_group_id: null } });
  await writeAuditLog(database, 'assign_agent', { conversation_id: conversationId, agent_id: agentId });
  res.json({ ok: true, agent_id: agentId });
});

app.post('/api/admin/conversations/:conversationId/auto-assign', requireAdmin, requireRole(['admin', 'manager']), async (req, res) => {
  const database = await connectDb();
  const conversationId = String(req.params.conversationId);
  const onlineThreshold = new Date(Date.now() - 5 * 60 * 1000);
  const conversation = await database.collection('conversations').findOne({ _id: new ObjectId(conversationId) }, { projection: { queue_id: 1 } });
  const targetQueueId = String(req.body.queue_id || conversation?.queue_id || '').trim();
  const queueMatch = targetQueueId
    ? { $or: [ { queue_ids: targetQueueId }, { queue_ids: { $exists: false } }, { queue_ids: { $size: 0 } } ] }
    : {};
  const candidates = await database.collection('agent_profiles').aggregate([
    { $match: { online: true, last_seen_at: { $gte: onlineThreshold }, ...queueMatch } },
    {
      $lookup: {
        from: 'conversations',
        localField: 'agent_id',
        foreignField: 'agent_id',
        as: 'conversations'
      }
    },
    {
      $addFields: {
        open_conversation_count: {
          $size: {
            $filter: {
              input: '$conversations',
              as: 'conv',
              cond: { $in: ['$$conv.status', ['open', 'pending']] }
            }
          }
        },
        unread_total: { $sum: '$conversations.unread_count' }
      }
    },
    { $project: { conversations: 0 } },
    { $sort: { open_conversation_count: 1, unread_total: 1, last_seen_at: -1, agent_id: 1 } },
    { $limit: 1 }
  ]).toArray();
  const picked = candidates[0];
  if (!picked?.agent_id) return res.status(409).json({ ok: false, error: targetQueueId ? 'no_online_agent_in_queue' : 'no_online_agent', queue_id: targetQueueId || null });
  await database.collection('conversations').updateOne(
    { _id: new ObjectId(conversationId) },
    { $set: { agent_id: picked.agent_id, updated_at: new Date(), assigned_at: new Date(), assign_mode: 'auto', pending_group_id: null } }
  );
  await writeAuditLog(database, 'auto_assign_agent', { conversation_id: conversationId, agent_id: picked.agent_id });
  res.json({ ok: true, agent_id: picked.agent_id, mode: 'auto' });
});

app.post('/api/admin/conversations/:conversationId/pin', requireAdmin, async (req, res) => {
  const database = await connectDb();
  const conversationId = String(req.params.conversationId);
  const pinned = Boolean(req.body.pinned);
  await database.collection('conversations').updateOne({ _id: new ObjectId(conversationId) }, { $set: { pinned, updated_at: new Date() } });
  await writeAuditLog(database, 'toggle_pin', { conversation_id: conversationId, pinned });
  res.json({ ok: true, pinned });
});

app.post('/api/admin/conversations/:conversationId/watch', requireAdmin, async (req, res) => {
  const database = await connectDb();
  const conversationId = String(req.params.conversationId);
  const watched = Boolean(req.body.watched);
  await database.collection('conversations').updateOne(
    { _id: new ObjectId(conversationId) },
    { $set: { watched, watched_by: req.admin.username, watched_at: watched ? new Date() : null, updated_at: new Date() } }
  );
  await writeAuditLog(database, 'toggle_watch', { conversation_id: conversationId, watched, username: req.admin.username });
  res.json({ ok: true, watched, watched_by: watched ? req.admin.username : null });
});

app.post('/api/admin/conversations/:conversationId/snooze', requireAdmin, async (req, res) => {
  const database = await connectDb();
  const conversationId = String(req.params.conversationId);
  const until = req.body.until ? new Date(req.body.until) : null;
  const note = String(req.body.note || '').trim();
  const clear = !until || Number.isNaN(until.getTime());
  const update = clear
    ? { $set: { snoozed_until: null, snooze_note: '', updated_at: new Date() } }
    : { $set: { snoozed_until: until, snooze_note: note, updated_at: new Date() } };
  await database.collection('conversations').updateOne({ _id: new ObjectId(conversationId) }, update);
  await writeAuditLog(database, clear ? 'clear_snooze' : 'save_snooze', { conversation_id: conversationId, until, note });
  res.json({ ok: true, snoozed_until: clear ? null : until, snooze_note: clear ? '' : note });
});

app.post('/api/admin/conversations/:conversationId/status', requireAdmin, async (req, res) => {
  const database = await connectDb();
  const conversationId = String(req.params.conversationId);
  const status = ['open', 'pending', 'resolved', 'closed'].includes(String(req.body.status || '').trim())
    ? String(req.body.status || '').trim()
    : 'open';
  const now = new Date();
  const statusPatch = { status, updated_at: now };
  if (status === 'resolved') statusPatch.resolved_at = now;
  if (status === 'open' || status === 'pending') statusPatch.reopened_at = now;
  await database.collection('conversations').updateOne(
    { _id: new ObjectId(conversationId) },
    { $set: statusPatch }
  );
  await writeAuditLog(database, 'save_status', { conversation_id: conversationId, status });
  res.json({ ok: true, status });
});

app.post('/api/admin/conversations/:conversationId/priority', requireAdmin, async (req, res) => {
  const database = await connectDb();
  const conversationId = String(req.params.conversationId);
  const priority = ['low','normal','high','urgent'].includes(String(req.body.priority || '').trim()) ? String(req.body.priority || '').trim() : 'normal';
  await database.collection('conversations').updateOne({ _id: new ObjectId(conversationId) }, { $set: { priority, updated_at: new Date() } });
  await writeAuditLog(database, 'save_priority', { conversation_id: conversationId, priority });
  res.json({ ok: true, priority });
});

app.post('/api/admin/conversations/:conversationId/merge-tags', requireAdmin, async (req, res) => {
  const database = await connectDb();
  const conversationId = String(req.params.conversationId);
  const conversation = await database.collection('conversations').findOne({ _id: new ObjectId(conversationId) });
  const incoming = Array.isArray(req.body.tags) ? req.body.tags.map(x => String(x).trim()).filter(Boolean) : String(req.body.tags || '').split(',').map(x => x.trim()).filter(Boolean);
  const tags = Array.from(new Set([...(conversation?.tags || []), ...incoming]));
  await database.collection('conversations').updateOne({ _id: new ObjectId(conversationId) }, { $set: { tags, updated_at: new Date() } });
  await writeAuditLog(database, 'merge_tags', { conversation_id: conversationId, count: tags.length });
  res.json({ ok: true, tags });
});

app.post('/api/admin/conversations/:conversationId/meta', requireAdmin, async (req, res) => {
  const database = await connectDb();
  const conversationId = String(req.params.conversationId);
  const note = String(req.body.note || '').trim();
  const tags = Array.isArray(req.body.tags) ? req.body.tags.map((x) => String(x).trim()).filter(Boolean) : String(req.body.tags || '').split(',').map((x) => x.trim()).filter(Boolean);
  await database.collection('conversations').updateOne({ _id: new ObjectId(conversationId) }, { $set: { note, tags, updated_at: new Date() } });
  await writeAuditLog(database, 'save_meta', { conversation_id: conversationId, tags_count: tags.length, has_note: Boolean(note) });
  res.json({ ok: true, note, tags });
});

app.post('/api/admin/conversations/bulk', requireAdmin, async (req, res) => {
  const database = await connectDb();
  const ids = Array.isArray(req.body.ids)
    ? req.body.ids.map((id) => String(id || '').trim()).filter(Boolean)
    : [];
  const action = String(req.body.action || '').trim();
  if (!ids.length) return res.status(400).json({ ok: false, error: 'missing_ids' });
  if (!['status', 'priority', 'assign', 'pin', 'unpin', 'merge_tags'].includes(action)) {
    return res.status(400).json({ ok: false, error: 'invalid_action' });
  }

  const objectIds = ids.map((id) => new ObjectId(id));
  const now = new Date();
  let update = null;
  let extra = {};

  if (action === 'status') {
    const status = ['open', 'pending', 'resolved', 'closed'].includes(String(req.body.status || '').trim())
      ? String(req.body.status || '').trim()
      : 'open';
    update = { $set: { status, updated_at: now } };
    extra = { status };
  }

  if (action === 'priority') {
    const priority = ['low', 'normal', 'high', 'urgent'].includes(String(req.body.priority || '').trim())
      ? String(req.body.priority || '').trim()
      : 'normal';
    update = { $set: { priority, updated_at: now } };
    extra = { priority };
  }

  if (action === 'assign') {
    const agentId = String(req.body.agent_id || '').trim() || DEFAULT_AGENT;
    update = { $set: { agent_id: agentId, updated_at: now } };
    extra = { agent_id: agentId };
  }

  if (action === 'pin') {
    update = { $set: { pinned: true, updated_at: now } };
  }

  if (action === 'unpin') {
    update = { $set: { pinned: false, updated_at: now } };
  }

  if (action === 'merge_tags') {
    const conversations = await database.collection('conversations').find({ _id: { $in: objectIds } }, { projection: { _id: 1, tags: 1 } }).toArray();
    const incoming = Array.isArray(req.body.tags)
      ? req.body.tags.map((x) => String(x).trim()).filter(Boolean)
      : String(req.body.tags || '').split(',').map((x) => x.trim()).filter(Boolean);
    for (const conversation of conversations) {
      const tags = Array.from(new Set([...(conversation?.tags || []), ...incoming]));
      await database.collection('conversations').updateOne({ _id: conversation._id }, { $set: { tags, updated_at: now } });
    }
    await writeAuditLog(database, 'bulk_merge_tags', { ids, tags: incoming, count: conversations.length });
    return res.json({ ok: true, modified: conversations.length, action, tags: incoming });
  }

  const result = await database.collection('conversations').updateMany({ _id: { $in: objectIds } }, update);
  await writeAuditLog(database, 'bulk_update_conversations', { ids, action, modified: result.modifiedCount, ...extra });
  res.json({ ok: true, modified: result.modifiedCount, action, ...extra });
});

app.listen(PORT, () => {
  console.log(`customer-service listening on :${PORT}`);
});
