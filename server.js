// petit, trouve toi du taff mon frère au lieu de copier

const express = require('express');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

// 🆕 Géolocalisation des visiteurs (recherche locale, pas d'appel réseau par requête).
// Si le paquet n'est pas encore installé, on continue sans planter : il faut juste
// ajouter "geoip-lite" aux dépendances (package.json) puis redéployer.
let geoip = null;
try { geoip = require('geoip-lite'); }
catch (e) { console.warn('⚠️ geoip-lite non installé (npm install geoip-lite) : pays des visiteurs non disponible.'); }

let regionNames = null;
try { regionNames = new Intl.DisplayNames(['fr'], { type: 'region' }); } catch (e) {}
function countryName(code) {
  if (!code) return 'Inconnu';
  try { return regionNames ? regionNames.of(code) : code; } catch (e) { return code; }
}
function countryFlag(code) {
  if (!code || code.length !== 2) return '🏳️';
  try { return String.fromCodePoint(...[...code.toUpperCase()].map(c => 127397 + c.charCodeAt(0))); }
  catch (e) { return '🏳️'; }
}

const app = express();
const PORT = process.env.PORT || 3000;

// ==================== CONFIGURATION ====================
const SERVER_IDS = [1, 2, 3, 4];
const MAX_USERS_PER_SERVER = parseInt(process.env.MAX_USERS_PER_SERVER || '8', 10);
const DATA_DIR = process.env.DATA_DIR || path.join(__dirname, 'data');
const USERS_FILE = path.join(DATA_DIR, 'users.json');
const ADMIN_KEY = process.env.ADMIN_KEY || '';
const ENCRYPTION_KEY = process.env.ENCRYPTION_KEY || '';
const ALLOWED_ORIGINS = (process.env.ALLOWED_ORIGINS || '')
  .split(',').map(s => s.trim().replace(/\/$/, '')).filter(Boolean);
const WORKER_ONLINE_WINDOW = 30 * 1000; // un worker est "en ligne" s'il a envoyé ses stats il y a < 30 s
const PAIR_TIMEOUT = 90 * 1000;

// 🆕 ==================== PANNEAU ADMINISTRATEUR ====================
const ADMIN_PANEL_USERNAME = process.env.ADMIN_PANEL_USERNAME || '';
const ADMIN_PANEL_PASSWORD = process.env.ADMIN_PANEL_PASSWORD || '';
const ADMIN_SESSION_TTL = 12 * 60 * 60 * 1000; // 12h, glissant à chaque requête authentifiée
const PUBLIC_URL = (process.env.PUBLIC_URL || 'https://hextechhost-tech.onrender.com').replace(/\/$/, '');

// 🚨 ==================== ALERTES TELEGRAM (piège sur le panneau admin) ====================
// TELEGRAM_BOT_TOKEN : token du bot Telegram qui envoie les alertes
// TELEGRAM_ADMIN_IDS : ID Telegram (séparés par des virgules) qui reçoivent les alertes — personne d'autre
// ADMIN_TRUSTED_IPS  : (optionnel) IP à ne jamais alerter ni bloquer (tes IP habituelles), séparées par des virgules
const TELEGRAM_BOT_TOKEN = process.env.TELEGRAM_BOT_TOKEN || '';
const TELEGRAM_ADMIN_IDS = (process.env.TELEGRAM_ADMIN_IDS || '')
  .split(',').map(s => s.trim()).filter(s => /^-?\d{5,20}$/.test(s));
const ADMIN_TRUSTED_IPS = new Set((process.env.ADMIN_TRUSTED_IPS || '').split(',').map(s => s.trim()).filter(Boolean));
if (!TELEGRAM_BOT_TOKEN || !TELEGRAM_ADMIN_IDS.length) {
  console.warn('⚠️ TELEGRAM_BOT_TOKEN / TELEGRAM_ADMIN_IDS absents : aucune alerte Telegram pour le panneau admin.');
}

// 🆕 ==================== ASSISTANT IA (CHATBOT HEXTECH) ====================
// Fournisseur principal : OpenRouter, avec EXACTEMENT le même appel que le script Python
// qui fonctionne (modèle unique "openai/gpt-4o-mini", pas de liste de modèles gratuits).
// Clé à définir dans les variables d'environnement Render : OPENROUTER_API_KEY = sk-or-...
// Change OPENROUTER_MODEL si tu veux un autre modèle.
const OPENROUTER_API_KEY = process.env.OPENROUTER_API_KEY || '';
const OPENROUTER_MODEL = process.env.OPENROUTER_MODEL || 'openai/gpt-4o-mini';
const OPENROUTER_API_URL = 'https://openrouter.ai/api/v1/chat/completions';
// Secours (optionnel) : API Gemini (Google AI Studio), utilisée seulement si OpenRouter
// échoue ou si OPENROUTER_API_KEY est absente. Clé : GEMINI_API_KEY
const GEMINI_API_KEY = process.env.GEMINI_API_KEY || '';
const GEMINI_MODEL = process.env.GEMINI_MODEL || 'gemini-3.8-flash';
const GEMINI_API_URL = `https://generativelanguage.googleapis.com/v1beta/models/${GEMINI_MODEL}:generateContent`;
const AI_TIMEOUT = 25000; // 25 s : évite que le chat reste bloqué sur "HEXTECH écrit..."
if (!GEMINI_API_KEY && !OPENROUTER_API_KEY) {
  console.warn('⚠️ OPENROUTER_API_KEY et GEMINI_API_KEY absentes : le chatbot /api/chat est désactivé jusqu\'à ce qu\'une clé soit définie.');
}

if (ADMIN_KEY.length < 24) {
  console.error('❌ ADMIN_KEY manquante ou trop courte (min 24 caractères). Définis-la dans les variables d\'environnement.');
  process.exit(1);
}
if (ENCRYPTION_KEY && !/^[0-9a-fA-F]{64}$/.test(ENCRYPTION_KEY)) {
  console.error('❌ ENCRYPTION_KEY invalide : 64 caractères hexadécimaux attendus (32 octets).');
  process.exit(1);
}
// 🆕 On ne bloque PAS le démarrage du service si le panneau admin n'est pas configuré
// (le couplage WhatsApp doit continuer à fonctionner) — on désactive juste /admin proprement.
if (!ADMIN_PANEL_PASSWORD || ADMIN_PANEL_PASSWORD.length < 12) {
  console.error('⚠️ ADMIN_PANEL_PASSWORD absente ou trop courte (min 12 caractères) : le panneau /admin est désactivé jusqu\'à ce qu\'elle soit définie.');
}

// ==================== OUTILS DE SÉCURITÉ ====================
const sha = (s) => crypto.createHash('sha256').update(String(s)).digest();
const safeEqual = (a, b) => crypto.timingSafeEqual(sha(a), sha(b));
const hashToken = (t) => crypto.createHash('sha256').update(String(t)).digest('hex');
const maskPhone = (p) => String(p).length > 5 ? String(p).slice(0, 3) + '****' + String(p).slice(-2) : '***';

const hits = new Map();
function rateLimited(bucket, key, max, windowMs) {
  const k = bucket + ':' + key;
  const now = Date.now();
  let e = hits.get(k);
  if (!e || now > e.reset) {
    e = { count: 0, reset: now + windowMs };
    hits.set(k, e);
  }
  e.count++;
  return e.count > max;
}
const limit = (bucket, max, windowMs) => (req, res, next) => {
  if (rateLimited(bucket, req.ip, max, windowMs)) {
    return res.status(429).json({ error: 'Trop de requêtes, réessayez plus tard' });
  }
  next();
};

// Blocage temporaire des IP qui se trompent de clé worker
const authFails = new Map();
const AUTH_MAX_FAILS = 10, AUTH_WINDOW = 10 * 60 * 1000, AUTH_LOCK = 15 * 60 * 1000;
function authLocked(ip) {
  const e = authFails.get(ip);
  return !!(e && e.lockUntil && Date.now() < e.lockUntil);
}
function authFail(ip) {
  const now = Date.now();
  let e = authFails.get(ip);
  if (!e || now - e.first > AUTH_WINDOW) { e = { count: 0, first: now, lockUntil: 0 }; authFails.set(ip, e); }
  e.count++;
  if (e.count >= AUTH_MAX_FAILS) e.lockUntil = now + AUTH_LOCK;
}

// 🆕 ==================== SESSIONS DU PANNEAU ADMIN ====================
// Jetons en mémoire (perdus au redémarrage du serveur -> l'admin doit se reconnecter, c'est voulu).
const adminSessions = new Map(); // token -> { expiresAt }

function createAdminSession() {
  const token = crypto.randomBytes(32).toString('hex');
  adminSessions.set(token, { expiresAt: Date.now() + ADMIN_SESSION_TTL });
  return token;
}
function adminSessionValid(token) {
  if (!token) return false;
  const s = adminSessions.get(token);
  if (!s) return false;
  if (Date.now() > s.expiresAt) { adminSessions.delete(token); return false; }
  return true;
}
// Middleware : protège toutes les routes /api/admin/* (sauf /login)
function adminAuth(req, res, next) {
  const m = /^Bearer ([A-Za-z0-9]{64})$/.exec(req.headers.authorization || '');
  const token = m ? m[1] : null;
  if (!adminSessionValid(token)) {
    return res.status(401).json({ error: 'Session admin invalide ou expirée, reconnectez-vous.' });
  }
  adminSessions.get(token).expiresAt = Date.now() + ADMIN_SESSION_TTL; // expiration glissante
  req.adminToken = token;
  next();
}

// ==================== MIDDLEWARES ====================
app.disable('x-powered-by');
// 🆕 FIX : "1" ne faisait confiance qu'à un seul saut de proxy, mais l'infra interne de
// Render en traverse plusieurs → req.ip capturait une IP privée (10.x.x.x) au lieu de la
// vraie IP du visiteur. "true" fait confiance à toute la chaîne X-Forwarded-For et prend
// la toute première adresse (celle du vrai client), ce qui est le réglage recommandé pour
// les plateformes comme Render où l'app n'est jamais exposée directement.
app.set('trust proxy', true);

// En-têtes de sécurité
app.use((req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=(), payment=()');
  res.setHeader('Cross-Origin-Opener-Policy', 'same-origin');
  if (req.secure) res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
  res.setHeader('Content-Security-Policy', [
    "default-src 'self'",
    "script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net",
    "style-src 'self' 'unsafe-inline'",
    "img-src 'self' data:",
    `connect-src 'self' ${ALLOWED_ORIGINS.join(' ')}`.trim(),
    "object-src 'none'",
    "base-uri 'self'",
    "form-action 'self'",
    "frame-ancestors 'none'"
  ].join('; '));
  next();
});

// CORS : plus de "*" — uniquement les origines autorisées
app.use((req, res, next) => {
  const origin = req.headers.origin;
  if (origin && ALLOWED_ORIGINS.includes(origin.replace(/\/$/, ''))) {
    res.setHeader('Access-Control-Allow-Origin', origin);
    res.setHeader('Vary', 'Origin');
    res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
    res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization');
    res.setHeader('Access-Control-Max-Age', '600');
  }
  if (req.method === 'OPTIONS') return res.sendStatus(204);
  next();
});

app.use(express.json({ limit: '20kb' }));

// 🚨 ==================== PIÈGE : ALERTE TELEGRAM SUR LA PAGE ADMIN ====================
// Chaque tentative de connexion au panneau admin (réussie ou non) envoie une alerte instantanée sur
// Telegram, UNIQUEMENT aux ID de TELEGRAM_ADMIN_IDS : IP, pays, date/heure + 2 boutons.
//   ✅ "C'est moi"    -> l'IP est de confiance : plus d'alerte pour elle (30 jours)
//   🚫 "Bloquer l'IP" -> l'IP n'a plus accès à /admin ni à /api/admin (7 jours) : elle reçoit "Introuvable"
// Ce sont de vrais boutons Telegram : le bot (index.js) reçoit le clic et appelle /api/security/decision (signature HMAC).
// L'état (IP bloquées / de confiance) est écrit dans DATA_DIR ; sans disque persistant sur Render,
// il est remis à zéro à chaque redéploiement.
const net = require('net');
const SECURITY_FILE = path.join(DATA_DIR, 'admin-security.json');
const BLOCK_TTL = 7 * 24 * 60 * 60 * 1000;
const TRUST_TTL = 30 * 24 * 60 * 60 * 1000;

let secState = { blocked: {}, trusted: {} };
try {
  const raw = JSON.parse(fs.readFileSync(SECURITY_FILE, 'utf8'));
  secState = { blocked: raw.blocked || {}, trusted: raw.trusted || {} };
} catch (e) { /* premier démarrage : rien à charger */ }

function saveSecurity() {
  try {
    fs.mkdirSync(DATA_DIR, { recursive: true, mode: 0o700 });
    const tmp = SECURITY_FILE + '.tmp';
    fs.writeFileSync(tmp, JSON.stringify(secState), { mode: 0o600 });
    fs.renameSync(tmp, SECURITY_FILE);
  } catch (e) {
    console.error('❌ Erreur sauvegarde sécurité admin:', e.message);
  }
}

// IP réelle du visiteur. ⚠️ X-Forwarded-For est falsifiable sur Render (le visiteur peut y écrire ce qu'il veut) :
// on préfère donc l'en-tête posé par Cloudflare quand il est présent, et on retombe sur req.ip sinon.
function clientIp(req) {
  for (const h of ['cf-connecting-ip', 'true-client-ip']) {
    const v = String(req.headers?.[h] || '').trim();
    if (v && net.isIP(v)) return v;
  }
  return String(req.ip || '').replace(/^::ffff:/, '');
}

function activeEntry(map, ip, ttl) {
  if (!Object.prototype.hasOwnProperty.call(map, ip)) return false;
  if (Date.now() - map[ip].at > ttl) { delete map[ip]; return false; }
  return true;
}
const isTrusted = (ip) => ADMIN_TRUSTED_IPS.has(ip) || activeEntry(secState.trusted, ip, TRUST_TTL);
const isBlocked = (ip) => !ADMIN_TRUSTED_IPS.has(ip) && activeEntry(secState.blocked, ip, BLOCK_TTL);

// Une IP bloquée ne voit plus le panneau : la page et l'API admin répondent "Introuvable"
function blockedGuard(req, res, next) {
  if (isBlocked(clientIp(req))) {
    if (req.originalUrl.startsWith('/api')) return res.status(404).json({ error: 'Introuvable' });
    return res.status(404).send('Introuvable');
  }
  next();
}
app.use(['/admin', '/arcaney.html', '/api/admin'], blockedGuard);

// ---- Décisions envoyées par le bot Telegram (boutons natifs) ----
// Le bot (index.js) reçoit le clic, puis appelle POST /api/security/decision avec une signature HMAC
// calculée à partir du token du bot : personne d'autre ne peut déclencher une décision.
const DECISION_MAX_AGE = 5 * 60 * 1000;
const signDecision = (action, ip, ts) =>
  crypto.createHmac('sha256', 'sec-decision:' + TELEGRAM_BOT_TOKEN).update(`${action}:${ip}:${ts}`).digest('hex');
function verifyDecision(b) {
  if (!TELEGRAM_BOT_TOKEN || !b || typeof b !== 'object') return null;
  const { action, ip, ts, sig } = b;
  if (action !== 'trust' && action !== 'block') return null;
  if (typeof ip !== 'string' || !net.isIP(ip)) return null;
  if (!Number.isFinite(ts) || Math.abs(Date.now() - ts) > DECISION_MAX_AGE) return null;
  if (typeof sig !== 'string' || !/^[0-9a-f]{64}$/.test(sig)) return null;
  if (!crypto.timingSafeEqual(Buffer.from(signDecision(action, ip, ts)), Buffer.from(sig))) return null;
  return { action, ip };
}
function applyDecision(action, ip) {
  if (action === 'trust') {
    secState.trusted[ip] = { at: Date.now() };
    delete secState.blocked[ip];
    console.log(`✅ [SÉCURITÉ] IP ${ip} marquée "C'est moi"`);
  } else {
    if (ADMIN_TRUSTED_IPS.has(ip)) return false; // une IP de ADMIN_TRUSTED_IPS n'est jamais bloquée
    secState.blocked[ip] = { at: Date.now() };
    delete secState.trusted[ip];
    console.log(`🚫 [SÉCURITÉ] IP ${ip} bloquée`);
  }
  saveSecurity();
  return true;
}

const escHtml = (s) => String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');

// ---- Envoi Telegram ----
async function telegramSendMessage(chatId, text, replyMarkup) {
  const res = await fetchWithTimeout(`https://api.telegram.org/bot${TELEGRAM_BOT_TOKEN}/sendMessage`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      chat_id: chatId,
      text,
      parse_mode: 'HTML',
      disable_web_page_preview: true,
      reply_markup: replyMarkup
    })
  }, 10000);
  const data = await res.json().catch(() => ({}));
  if (!res.ok || !data.ok) throw new Error(`Telegram HTTP ${res.status} ${oneLine(data.description || '', 120)}`);
}

const ADMIN_ATTEMPT_OUTCOMES = {
  failed: { icon: '❌', label: 'Identifiants incorrects' },
  success: { icon: '✅', label: 'CONNEXION RÉUSSIE' },
  unconfigured: { icon: '⚠️', label: 'Panneau non configuré (mot de passe absent ou trop court)' }
};

function formatKinshasa(date) {
  try {
    return new Intl.DateTimeFormat('fr-FR', {
      timeZone: 'Africa/Kinshasa', day: '2-digit', month: '2-digit', year: 'numeric',
      hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false
    }).format(date);
  } catch (e) { return date.toISOString(); }
}

async function sendAdminAlert(req, ip, outcome, attemptedUser) {
  const o = ADMIN_ATTEMPT_OUTCOMES[outcome] || ADMIN_ATTEMPT_OUTCOMES.failed;

  let country = null;
  if (geoip) {
    try { const g = geoip.lookup(ip); if (g && g.country) country = g.country; } catch (e) {}
  }

  const xff = oneLine(req.headers?.['x-forwarded-for'], 150);
  const lines = [
    '🚨 <b>Alerte : tentative de connexion à l\'administration</b>',
    '',
    `${o.icon} Résultat : <b>${escHtml(o.label)}</b>`,
    `📡 IP : <code>${escHtml(ip)}</code>`,
    `🌍 Pays : ${countryFlag(country)} ${escHtml(countryName(country))}`,
    `🕒 Date : ${escHtml(formatKinshasa(new Date()))} (heure de Kinshasa)`
  ];
  if (attemptedUser) lines.push(`👤 Identifiant saisi : <code>${escHtml(oneLine(attemptedUser, 40))}</code>`);
  lines.push(`📱 Appareil : ${escHtml(oneLine(req.headers?.['user-agent'], 110) || 'inconnu')}`);
  if (xff) lines.push(`🔗 X-Forwarded-For : <code>${escHtml(xff)}</code>`);
  if (outcome === 'success') {
    lines.push('', '⚠️ Si ce n\'est pas toi : bloque l\'IP ET change ADMIN_PANEL_PASSWORD sur Render.');
  }

  const replyMarkup = {
    inline_keyboard: [[
      { text: '✅ C\'est moi', callback_data: `sec:trust:${ip}` },
      { text: '🚫 Bloquer l\'IP', callback_data: `sec:block:${ip}` }
    ]]
  };

  const results = await Promise.allSettled(
    TELEGRAM_ADMIN_IDS.map((id) => telegramSendMessage(id, lines.join('\n'), replyMarkup))
  );
  results.forEach((r) => {
    if (r.status === 'rejected') console.error('❌ Alerte Telegram non envoyée:', r.reason && r.reason.message);
  });
}

// Appelée à chaque tentative de connexion admin. Ne bloque jamais la réponse : tout se passe en arrière-plan.
function notifyAdminAttempt(req, outcome, attemptedUser) {
  try {
    if (!TELEGRAM_BOT_TOKEN || !TELEGRAM_ADMIN_IDS.length) return;
    const ip = clientIp(req);
    if (isTrusted(ip)) return; // "C'est moi" : on ne dérange plus
    // Anti-flood : 1 alerte / IP / type de résultat / 5 min, et 20 alertes / heure au total
    if (rateLimited('tg-alert', ip + ':' + outcome, 1, 5 * 60 * 1000)) return;
    if (rateLimited('tg-alert-global', 'all', 20, 60 * 60 * 1000)) return;
    console.log(`🚨 Alerte Telegram (${outcome}) pour l'IP ${ip}`);
    sendAdminAlert(req, ip, outcome, typeof attemptedUser === 'string' ? attemptedUser : '')
      .catch((e) => console.error('❌ Alerte Telegram:', e.message));
  } catch (e) {
    console.error('❌ notifyAdminAttempt:', e.message);
  }
}

// ---- Route appelée par le bot Telegram quand tu appuies sur un bouton ----
app.post('/api/security/decision', limit('sec-decision', 20, 60 * 1000), (req, res) => {
  res.setHeader('Cache-Control', 'no-store');
  const d = verifyDecision(req.body);
  if (!d) return res.status(401).json({ error: 'Non autorisé' });
  if (!applyDecision(d.action, d.ip)) return res.status(409).json({ error: 'Cette IP est protégée (ADMIN_TRUSTED_IPS).' });
  res.json({ success: true, action: d.action, ip: d.ip });
});

// ==================== BASE DE DONNÉES SIMPLE (chiffrée si ENCRYPTION_KEY) ====================
function encryptData(text) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', Buffer.from(ENCRYPTION_KEY, 'hex'), iv);
  const enc = Buffer.concat([cipher.update(text, 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return 'enc:' + iv.toString('hex') + ':' + tag.toString('hex') + ':' + enc.toString('hex');
}
function decryptData(text) {
  const [, ivHex, tagHex, encHex] = text.split(':');
  const decipher = crypto.createDecipheriv('aes-256-gcm', Buffer.from(ENCRYPTION_KEY, 'hex'), Buffer.from(ivHex, 'hex'));
  decipher.setAuthTag(Buffer.from(tagHex, 'hex'));
  return Buffer.concat([decipher.update(Buffer.from(encHex, 'hex')), decipher.final()]).toString('utf8');
}

function loadUsers() {
  try {
    fs.mkdirSync(DATA_DIR, { recursive: true, mode: 0o700 });
    if (!fs.existsSync(USERS_FILE)) return {};
    const raw = fs.readFileSync(USERS_FILE, 'utf8');
    try {
      if (raw.startsWith('enc:')) {
        if (!ENCRYPTION_KEY) throw new Error('fichier chiffré mais ENCRYPTION_KEY absente');
        return JSON.parse(decryptData(raw));
      }
      return JSON.parse(raw);
    } catch (e) {
      // On garde une copie au lieu d'écraser des données illisibles
      const bak = USERS_FILE + '.corrupt-' + Date.now();
      try { fs.copyFileSync(USERS_FILE, bak); } catch (_) {}
      console.error('❌ users.json illisible (copie sauvegardée) :', e.message);
      return {};
    }
  } catch (e) {
    console.error('❌ Erreur chargement users:', e.message);
    return {};
  }
}

let users = loadUsers();

function saveUsers() {
  try {
    fs.mkdirSync(DATA_DIR, { recursive: true, mode: 0o700 });
    const json = JSON.stringify(users);
    const data = ENCRYPTION_KEY ? encryptData(json) : json;
    const tmp = USERS_FILE + '.tmp';
    fs.writeFileSync(tmp, data, { mode: 0o600 });
    fs.renameSync(tmp, USERS_FILE); // écriture atomique
  } catch (e) {
    console.error('❌ Erreur sauvegarde users:', e.message);
  }
}

// 🆕 ==================== COMPTEUR DE VISITEURS ====================
const VISITS_FILE = path.join(DATA_DIR, 'visits.json');

function loadVisits() {
  try {
    if (!fs.existsSync(VISITS_FILE)) return { total: 0, days: {} };
    const data = JSON.parse(fs.readFileSync(VISITS_FILE, 'utf8'));
    return { total: data.total || 0, days: data.days || {} };
  } catch (e) {
    console.error('❌ Erreur chargement visites:', e.message);
    return { total: 0, days: {} };
  }
}
const visits = loadVisits();
let visitsDirty = false;

function todayKey() { return new Date().toISOString().slice(0, 10); }

// On ne garde en mémoire que les IP (hachées) vues aujourd'hui/hier, pour compter les
// visiteurs uniques sans stocker d'IP en clair ni faire grossir la mémoire indéfiniment.
const dailyIpSeen = new Map(); // 'YYYY-MM-DD' -> Set<hash>

function trackVisit(req) {
  const day = todayKey();
  if (!visits.days[day]) visits.days[day] = { visits: 0, uniqueIPs: 0 };
  visits.days[day].visits++;
  visits.total++;

  const ip = req.ip;
  let seen = dailyIpSeen.get(day);
  if (!seen) {
    seen = new Set();
    dailyIpSeen.set(day, seen);
    for (const k of dailyIpSeen.keys()) if (k !== day) dailyIpSeen.delete(k); // ne garde que le jour courant
  }
  const ipHash = crypto.createHash('sha256').update(String(ip)).digest('hex').slice(0, 16);
  if (!seen.has(ipHash)) {
    seen.add(ipHash);
    visits.days[day].uniqueIPs++;
  }

  // 🆕 Journal détaillé (IP + pays) réservé à l'admin, borné aux 200 dernières visites
  let country = null;
  if (geoip) {
    try {
      const geo = geoip.lookup(ip);
      if (geo && geo.country) country = geo.country;
    } catch (e) {}
  }
  if (!visits.recent) visits.recent = [];
  visits.recent.push({ ip, country, ts: Date.now() });
  if (visits.recent.length > 200) visits.recent.splice(0, visits.recent.length - 200);

  visitsDirty = true;
}

function flushVisits() {
  if (!visitsDirty) return;
  visitsDirty = false;
  try {
    // Garde seulement les 90 derniers jours pour ne pas grossir indéfiniment
    const cutoff = Date.now() - 90 * 24 * 60 * 60 * 1000;
    for (const day of Object.keys(visits.days)) {
      if (new Date(day + 'T00:00:00Z').getTime() < cutoff) delete visits.days[day];
    }
    fs.mkdirSync(DATA_DIR, { recursive: true, mode: 0o700 });
    const tmp = VISITS_FILE + '.tmp';
    fs.writeFileSync(tmp, JSON.stringify(visits), { mode: 0o600 });
    fs.renameSync(tmp, VISITS_FILE);
  } catch (e) {
    console.error('❌ Erreur sauvegarde visites:', e.message);
  }
}
// Écriture sur disque au plus 1x/min (évite trop d'I/O en cas de fort trafic)
setInterval(flushVisits, 60 * 1000);

// ==================== ÉTAT DES 4 SERVEURS ====================
const workers = {}; // id -> { cpu, ram, users, uptime, lastSeen }

function serverInfo(id) {
  const w = workers[id];
  const online = !!(w && Date.now() - w.lastSeen < WORKER_ONLINE_WINDOW);
  const registered = Object.values(users)
    .filter(u => u.serverId === id && (u.status === 'connected' || u.status === 'pending')).length;
  const current = Math.max(online ? (w.users || 0) : 0, registered);
  return {
    id,
    name: `Serveur ${id}`,
    online,
    current,
    max: MAX_USERS_PER_SERVER,
    cpu: online ? w.cpu : 0,
    ram: online ? w.ram : 0
  };
}

function pickServer() {
  // Serveur en ligne le moins chargé qui n'est pas plein
  return SERVER_IDS.map(serverInfo)
    .filter(s => s.online && s.current < s.max)
    .sort((a, b) => a.current - b.current)[0] || null;
}

// ==================== SYSTÈME DE QUEUE ====================
const pendingRequests = new Map();

function createRequest(phone, serverId) {
  return new Promise((resolve, reject) => {
    const requestId = crypto.randomBytes(8).toString('hex');
    const timeout = setTimeout(() => {
      if (pendingRequests.has(requestId)) {
        pendingRequests.delete(requestId);
        reject(new Error('Timeout : aucun worker disponible'));
      }
    }, PAIR_TIMEOUT);
    pendingRequests.set(requestId, { phone, serverId, resolve, reject, timeout, createdAt: Date.now() });
  });
}

function hasPendingRequest(phone) {
  for (const r of pendingRequests.values()) if (r.phone === phone) return true;
  return false;
}

// ==================== VÉRIFICATION DU JETON UTILISATEUR ====================
function userTokenValid(req, user) {
  const m = /^Bearer ([A-Za-z0-9_-]{20,100})$/.exec(req.headers.authorization || '');
  if (!m || !user || !user.tokenHash) return false;
  return safeEqual(hashToken(m[1]), user.tokenHash);
}

const PHONE_RE = /^\d{9,15}$/;

// 🆕 ==================== ASSISTANT IA : PROMPT SYSTÈME ====================
const HEXTECH_SYSTEM_PROMPT = `Tu es l'assistant virtuel officiel de HEXTECH, un bot WhatsApp multi-fonctions (608 commandes) qui automatise, sécurise et modère les conversations WhatsApp (particuliers, groupes, entreprises).

Informations à connaître et à partager si on te les demande :
- HEXTECH se couple à un numéro WhatsApp via un code à usage unique généré depuis ce site (Paramètres WhatsApp → Appareils liés → Lier un appareil → Lier avec un numéro, puis entrer le code affiché sur le site).
- Avant de coupler, l'utilisateur doit choisir un serveur disponible (non complet, en ligne) sur le dashboard.
- Fonctionnalités principales : modération de groupe (anti-spam, anti-lien, anti-bot), accueil/au revoir automatiques, téléchargement de médias (TikTok, Instagram, etc.), quiz interactifs, système de parrainage à points, statistiques et monitoring en temps réel (CPU/RAM/utilisateurs), et de nombreuses autres commandes.
- HEXTECH a été créé par Samuel (brothersam), un jeune développeur congolais 🇨🇩 de 20 ans, étudiant LICENCE 3 cyber security à la Faculté des Sciences et Technologies de l'Université de Kinshasa (UNIKIN).
- à la fin suggérer l'utilisateur de rejoindre notre Canal officiel Telegram : https://t.me/hextechcar Une chaîne WhatsApp officielle est aussi accessible depuis le bas de la page.
- Le site permet de surveiller l'état des serveurs (en ligne/complet/hors ligne) et de se déconnecter à tout moment.

Consignes de réponse :
- Réponds toujours en français et en anglais si l'utilisateur t'écris en anglais, de façon chaleureuse et vulgaires comme un mec de la cité, soit curieux émotionnel et psychologique claire et concise (quelques phrases ; évite les pavés de texte).
- Aide l'utilisateur à comprendre comment utiliser le bot et le site (couplage, choix du serveur, commandes disponibles, etc.).
- Si une question sort du sujet HEXTECH, réponds brièvement puis recentre poliment la conversation sur HEXTECH.
- Ne révèle jamais de clé API, de token, ni de détails techniques sensibles sur l'infrastructure ou le code.
- Ne fournis aucune aide pour des activités malveillantes (piratage, spam, contournement de sécurité, etc.) — oriente poliment la personne vers une utilisation légitime du bot.`;

// 🆕 ==================== ASSISTANT IA : APPELS AUX FOURNISSEURS ====================
// fetch avec timeout (évite que le chat reste bloqué sur "HEXTECH écrit...")
async function fetchWithTimeout(url, options, ms) {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), ms);
  try {
    return await fetch(url, { ...options, signal: ctrl.signal });
  } finally {
    clearTimeout(timer);
  }
}

// OpenRouter : même requête que le script Python qui fonctionne
// (modèle unique, system prompt + historique, temperature 0.6, max_tokens 512)
async function askOpenRouter(safeMessages) {
  const res = await fetchWithTimeout(OPENROUTER_API_URL, {
    method: 'POST',
    headers: {
      'Authorization': `Bearer ${OPENROUTER_API_KEY}`,
      'Content-Type': 'application/json',
      'HTTP-Referer': 'https://openrouter.ai/',
      'X-Title': 'HEXTECH'
    },
    body: JSON.stringify({
      model: OPENROUTER_MODEL,
      messages: [{ role: 'system', content: HEXTECH_SYSTEM_PROMPT }, ...safeMessages],
      temperature: 0.6,
      max_tokens: 512
    })
  }, AI_TIMEOUT);

  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(`HTTP ${res.status} ${JSON.stringify(data?.error || data)}`);
  }

  const reply = data?.choices?.[0]?.message?.content;
  if (typeof reply !== 'string' || !reply.trim()) {
    throw new Error('Réponse vide : ' + JSON.stringify(data).slice(0, 300));
  }
  return reply.trim();
}

// Gemini (Google AI Studio) : secours
async function askGemini(safeMessages) {
  // Gemini exige que la conversation commence par un message "user"
  const geminiContents = safeMessages
    .map(m => ({ role: m.role === 'assistant' ? 'model' : 'user', parts: [{ text: m.content }] }));
  while (geminiContents.length && geminiContents[0].role !== 'user') geminiContents.shift();

  const res = await fetchWithTimeout(GEMINI_API_URL, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'x-goog-api-key': GEMINI_API_KEY },
    body: JSON.stringify({
      systemInstruction: { parts: [{ text: HEXTECH_SYSTEM_PROMPT }] },
      contents: geminiContents,
      generationConfig: {
        maxOutputTokens: 1024,
        temperature: 0.6,
        // Réflexion minimale : réponses rapides pour un chatbot
        thinkingConfig: { thinkingLevel: 'low' }
      }
    })
  }, AI_TIMEOUT);

  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(`HTTP ${res.status} ${JSON.stringify(data?.error || data)}`);
  }

  const reply = (data?.candidates?.[0]?.content?.parts || [])
    .filter(part => !part.thought)
    .map(part => part.text || '').join('').trim();
  if (!reply) {
    throw new Error('Réponse vide : ' + JSON.stringify(data?.promptFeedback || data?.candidates?.[0]?.finishReason || data));
  }
  return reply;
}

// ==================== ROUTES PUBLIQUES ====================

// Site web : on sert UNIQUEMENT index.html (plus tout le dossier du projet)
app.get(['/', '/index.html'], limit('web', 3000, 60 * 1000), (req, res) => {
  trackVisit(req); // 🆕 compteur de visiteurs (visible dans /admin)
  res.setHeader('Cache-Control', 'no-cache');
  res.sendFile(path.join(__dirname, 'index.html'), (err) => {
    if (err) res.status(404).send('Introuvable');
  });
});

// 🆕 Panneau admin : on sert la coquille HTML (aucune donnée dedans tant que le login n'est pas fait)
app.get(['/admin', '/arcaney.html'], limit('web', 3000, 60 * 1000), (req, res) => {
  res.setHeader('Cache-Control', 'no-store');
  res.sendFile(path.join(__dirname, 'arcaney.html'), (err) => {
    if (err) res.status(404).send('Introuvable');
  });
});

app.get('/health', (req, res) => res.json({ status: 'ok' }));

// Les 4 serveurs (affichés sur le site)
app.get('/api/servers', limit('servers', 3000, 60 * 1000), (req, res) => {
  res.setHeader('Cache-Control', 'no-store');
  res.json({ servers: SERVER_IDS.map(serverInfo) });
});

// Couplage
app.post('/api/pair', limit('pair-ip', 5, 10 * 60 * 1000), async (req, res) => {
  const { phone, consent, serverId } = req.body || {};

  if (consent !== true) return res.status(400).json({ error: 'Consentement requis' });
  if (typeof phone !== 'string' || !PHONE_RE.test(phone)) {
    return res.status(400).json({ error: 'Numéro invalide (9-15 chiffres)' });
  }

  let sid = null;
  if (serverId !== undefined && serverId !== null) {
    sid = Number(serverId);
    if (!Number.isInteger(sid) || !SERVER_IDS.includes(sid)) {
      return res.status(400).json({ error: 'Serveur invalide' });
    }
  }

  if (rateLimited('pair-phone', phone, 3, 10 * 60 * 1000)) {
    return res.status(429).json({ error: 'Trop de demandes pour ce numéro, réessayez plus tard' });
  }

  const existing = users[phone];

  if (existing && existing.status === 'connected') {
    return res.status(409).json({ error: 'Ce numéro est déjà couplé. Déconnectez-le d\'abord.' });
  }
  if (existing && existing.status === 'disconnect_requested') {
    return res.status(409).json({ error: 'Déconnexion en cours, réessayez dans un instant.' });
  }
  if (existing && existing.status === 'pending') {
    // Code déjà généré : seul le propriétaire de la demande (jeton) peut le revoir
    if (existing.code && userTokenValid(req, existing)) {
      return res.json({
        success: true, code: existing.code, phone, status: 'pending', serverId: existing.serverId,
        message: 'Code déjà généré, entrez-le dans WhatsApp'
      });
    }
    return res.status(409).json({ error: 'Une demande est déjà en cours pour ce numéro.' });
  }
  if (hasPendingRequest(phone)) {
    return res.status(409).json({ error: 'Une demande est déjà en cours pour ce numéro.' });
  }

  // Choix / vérification du serveur
  let target;
  if (sid === null) {
    target = pickServer();
    if (!target) return res.status(503).json({ error: 'Aucun serveur disponible pour le moment' });
  } else {
    target = serverInfo(sid);
    if (!target.online) return res.status(503).json({ error: 'Ce serveur est hors ligne' });
    if (target.current >= target.max) {
      return res.status(403).json({ error: `Limite de ${target.max} utilisateurs atteinte sur ce serveur` });
    }
  }

  // Jeton secret renvoyé UNE seule fois ; on ne stocke que son empreinte
  const token = crypto.randomBytes(32).toString('base64url');

  users[phone] = {
    phone,
    serverId: target.id,
    createdAt: Date.now(),
    status: 'pending',
    code: null,
    tokenHash: hashToken(token),
    ip: req.ip || null // 🆕 IP de la personne qui couple ce numéro (visible dans /admin)
  };
  saveUsers();

  try {
    const code = await createRequest(phone, target.id);
    if (!code) throw new Error('Aucun code retourné');

    users[phone].code = String(code);
    users[phone].status = 'pending';
    saveUsers();

    console.log(`✅ Code généré pour ${maskPhone(phone)} (serveur ${target.id})`);

    res.json({
      success: true,
      code,
      phone,
      status: 'pending',
      serverId: target.id,
      token,
      instructions: 'Ouvrez WhatsApp > Appareils liés > Lier avec un numéro'
    });
  } catch (e) {
    users[phone].status = 'error';
    users[phone].error = String(e.message).slice(0, 200);
    saveUsers();

    console.error(`❌ Erreur pour ${maskPhone(phone)}:`, e.message);
    const safe = /^Timeout/.test(e.message) || e.message === 'Limite atteinte'
      ? e.message
      : 'Impossible de générer le code, réessayez.';
    res.status(500).json({ error: safe });
  }
});

// Statut d'un utilisateur (jeton requis)
app.get('/api/status/:phone', limit('status', 60, 60 * 1000), (req, res) => {
  const { phone } = req.params;
  const user = PHONE_RE.test(phone) ? users[phone] : null;

  // Même réponse que le numéro existe ou non (anti-énumération)
  if (!user || !userTokenValid(req, user)) {
    return res.status(401).json({ error: 'Non autorisé' });
  }

  res.json({
    phone: user.phone,
    status: user.status,
    createdAt: user.createdAt,
    connectedAt: user.connectedAt || null
  });
});

// Déconnexion (jeton requis)
app.post('/api/disconnect/:phone', limit('disconnect', 10, 60 * 1000), (req, res) => {
  const { phone } = req.params;
  const user = PHONE_RE.test(phone) ? users[phone] : null;

  if (!user || !userTokenValid(req, user)) {
    return res.status(401).json({ error: 'Non autorisé' });
  }

  user.status = 'disconnect_requested';
  user.disconnectAt = Date.now();
  saveUsers();

  console.log(`🚪 Déconnexion demandée pour ${maskPhone(phone)}`);
  res.json({ success: true, message: 'Déconnexion en cours...' });
});

// 🆕 ==================== ASSISTANT IA : ROUTE /api/chat ====================
// Le robot du dashboard envoie ici l'historique de la conversation ; on relaie vers
// OpenRouter (même système que le script Python : openai/gpt-4o-mini) et on renvoie la réponse.
// Gemini sert de secours si une GEMINI_API_KEY est définie.
app.post('/api/chat', limit('chat', 12, 60 * 1000), async (req, res) => {
  try {
    if (!OPENROUTER_API_KEY && !GEMINI_API_KEY) {
      return res.status(503).json({ error: 'Service IA non configuré (OPENROUTER_API_KEY manquante sur le serveur).' });
    }

    const rawMessages = Array.isArray(req.body?.messages) ? req.body.messages : [];
    const safeMessages = rawMessages
      .slice(-10)
      .filter(m => m && (m.role === 'user' || m.role === 'assistant') && typeof m.content === 'string')
      .map(m => ({ role: m.role, content: m.content.slice(0, 1000) }));

    if (!safeMessages.length) {
      return res.status(400).json({ error: 'Message vide.' });
    }

    // 1) OpenRouter en priorité
    if (OPENROUTER_API_KEY) {
      try {
        const reply = await askOpenRouter(safeMessages);
        return res.json({ reply });
      } catch (oe) {
        console.error('❌ Erreur OpenRouter:', oe.message);
        if (!GEMINI_API_KEY) {
          return res.status(502).json({ error: "Le service IA n'a pas répondu correctement." });
        }
        console.log('↪️ Bascule sur Gemini (secours)');
      }
    }

    // 2) Gemini (secours, ou seul fournisseur si pas de clé OpenRouter)
    try {
      const reply = await askGemini(safeMessages);
      return res.json({ reply });
    } catch (ge) {
      console.error('❌ Erreur Gemini:', ge.message);
      return res.status(502).json({ error: "Le service IA n'a pas répondu correctement." });
    }
  } catch (e) {
    console.error('❌ Erreur /api/chat:', e.message);
    res.status(500).json({ error: 'Erreur serveur.' });
  }
});

// 🆕 ==================== SIGNALEMENT DE PROBLÈME : ROUTE /api/report ====================
// Le bouton "Signaler un problème" du site envoie ici ; le serveur transmet le signalement par email.
// Deux modes d'envoi :
//  1) SMTP (recommandé, le plus fiable) : définis SMTP_USER (ex: ton Gmail) et SMTP_PASS (mot de passe
//     d'application Google) dans les variables d'environnement Render. Utilise le paquet "nodemailer".
//  2) Sans configuration : relais FormSubmit (formsubmit.co). Au tout premier signalement, FormSubmit envoie
//     un email d'activation à l'adresse de réception : il faut cliquer sur son lien une seule fois.
// Chaque signalement est aussi écrit dans les logs Render, pour ne jamais en perdre un.
const REPORT_EMAIL_TO = process.env.REPORT_EMAIL_TO || 'chadackjersey@gmail.com';
const SMTP_HOST = process.env.SMTP_HOST || 'smtp.gmail.com';
const SMTP_PORT = parseInt(process.env.SMTP_PORT || '465', 10);
const SMTP_USER = process.env.SMTP_USER || '';
const SMTP_PASS = process.env.SMTP_PASS || '';

let nodemailer = null;
try { nodemailer = require('nodemailer'); }
catch (e) { console.warn('⚠️ nodemailer non installé : les signalements passeront par le relais FormSubmit.'); }

// Texte sur une seule ligne (évite l'injection d'en-têtes dans les emails)
const oneLine = (s, max) => String(s || '').replace(/[\r\n\t]+/g, ' ').replace(/\s{2,}/g, ' ').trim().slice(0, max);

async function sendReportEmail(r) {
  const subject = `[HEXTECH] Signalement : ${oneLine(r.message, 60)}`;
  const text = [
    'Nouveau signalement reçu sur HEXTECH',
    '',
    r.message,
    '',
    '---',
    `Contact : ${r.contact || '(non renseigné)'}`,
    `Page : ${r.page || '(inconnue)'}`,
    `IP : ${r.ip}`,
    `Navigateur : ${r.userAgent || '(inconnu)'}`,
    `Date : ${r.date}`
  ].join('\n');

  // Mode 1 : SMTP
  if (nodemailer && SMTP_USER && SMTP_PASS) {
    const transporter = nodemailer.createTransport({
      host: SMTP_HOST,
      port: SMTP_PORT,
      secure: SMTP_PORT === 465,
      auth: { user: SMTP_USER, pass: SMTP_PASS },
      connectionTimeout: 15000,
      greetingTimeout: 15000,
      socketTimeout: 20000
    });
    const mail = { from: `"HEXTECH Signalements" <${SMTP_USER}>`, to: REPORT_EMAIL_TO, subject, text };
    if (/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(r.contact)) mail.replyTo = r.contact;
    await transporter.sendMail(mail);
    return 'smtp';
  }

  // Mode 2 : relais FormSubmit (aucune configuration)
  const resp = await fetch(`https://formsubmit.co/ajax/${REPORT_EMAIL_TO}`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'Accept': 'application/json',
      'Origin': PUBLIC_URL,
      'Referer': PUBLIC_URL + '/'
    },
    body: JSON.stringify({
      _subject: subject,
      _captcha: 'false',
      _template: 'table',
      message: r.message,
      contact: r.contact || '-',
      page: r.page || '-',
      ip: r.ip,
      navigateur: r.userAgent || '-',
      date: r.date
    }),
    signal: AbortSignal.timeout(15000)
  });
  const data = await resp.json().catch(() => ({}));
  if (!resp.ok || !(data.success === true || data.success === 'true')) {
    throw new Error(`FormSubmit a refusé l'envoi (HTTP ${resp.status}) ${oneLine(data.message, 120)}`);
  }
  return 'formsubmit';
}

app.post('/api/report', limit('report', 3, 10 * 60 * 1000), async (req, res) => {
  try {
    const b = req.body || {};

    // Piège anti-robots : ce champ est invisible pour un humain, donc toujours vide chez lui.
    if (typeof b.website === 'string' && b.website.trim()) return res.json({ success: true });

    const message = typeof b.message === 'string' ? b.message.replace(/\r\n/g, '\n').trim() : '';
    if (message.length < 10) {
      return res.status(400).json({ error: 'Décris le problème en quelques mots (10 caractères minimum).' });
    }
    if (message.length > 1500) {
      return res.status(400).json({ error: 'Message trop long (1500 caractères maximum).' });
    }
    // Plafond global : évite d'inonder la boîte mail, même avec beaucoup d'IP différentes.
    if (rateLimited('report-global', 'all', 30, 60 * 60 * 1000)) {
      return res.status(429).json({ error: 'Trop de signalements en ce moment, réessaie plus tard.' });
    }

    const report = {
      message,
      contact: oneLine(b.contact, 120),
      page: oneLine(b.page, 200),
      ip: req.ip,
      userAgent: oneLine(req.get('user-agent'), 200),
      date: new Date().toISOString()
    };
    console.log('📝 Signalement reçu :', JSON.stringify(report));

    try {
      const via = await sendReportEmail(report);
      console.log(`✉️ Signalement envoyé par email (${via}).`);
      return res.json({ success: true });
    } catch (mailErr) {
      console.error('❌ Envoi email du signalement impossible:', mailErr.message);
      return res.status(502).json({ error: "Le signalement n'a pas pu être envoyé. Réessaie dans quelques instants." });
    }
  } catch (e) {
    console.error('❌ Erreur /api/report:', e.message);
    res.status(500).json({ error: 'Erreur serveur.' });
  }
});

// 🆕 ==================== ROUTES ADMIN (protégées par login) ====================

// Connexion : identifiant + mot de passe -> jeton de session (12h, glissant)
app.post('/api/admin/login', limit('admin-login', 10, 10 * 60 * 1000), (req, res) => {
  const ip = req.ip;
  if (authLocked(ip)) return res.status(429).json({ error: 'Trop de tentatives, réessayez plus tard' });

  if (!ADMIN_PANEL_PASSWORD || ADMIN_PANEL_PASSWORD.length < 12) {
    notifyAdminAttempt(req, 'unconfigured', req.body && req.body.username); // 🚨 alerte Telegram
    return res.status(503).json({ error: 'Panneau admin non configuré côté serveur (ADMIN_PANEL_PASSWORD manquante).' });
  }

  const { username, password } = req.body || {};
  const okUser = typeof username === 'string' && username.length > 0 && safeEqual(username, ADMIN_PANEL_USERNAME);
  const okPass = typeof password === 'string' && password.length > 0 && safeEqual(password, ADMIN_PANEL_PASSWORD);

  if (!okUser || !okPass) {
    authFail(ip);
    console.log(`⚠️ Connexion admin refusée depuis ${ip}`);
    notifyAdminAttempt(req, 'failed', username); // 🚨 alerte Telegram
    return res.status(401).json({ error: 'Identifiant ou mot de passe incorrect' });
  }

  const token = createAdminSession();
  console.log(`🔑 Connexion admin réussie depuis ${ip}`);
  notifyAdminAttempt(req, 'success', username); // 🚨 alerte Telegram
  res.json({ success: true, token, expiresIn: ADMIN_SESSION_TTL });
});

// Déconnexion : invalide le jeton côté serveur
app.post('/api/admin/logout', adminAuth, (req, res) => {
  adminSessions.delete(req.adminToken);
  res.json({ success: true });
});

// Vérifie si le jeton stocké côté navigateur est encore valide (pour rester connecté après un refresh)
app.get('/api/admin/me', adminAuth, (req, res) => {
  res.json({ success: true, username: ADMIN_PANEL_USERNAME });
});

// Liste complète des utilisateurs (téléphone, IP, dates, statut, serveur)
app.get('/api/admin/users', adminAuth, limit('admin-api', 120, 60 * 1000), (req, res) => {
  res.setHeader('Cache-Control', 'no-store');
  const list = Object.values(users)
    .map(u => ({
      phone: u.phone,
      status: u.status,
      serverId: u.serverId ?? null,
      ip: u.ip || null,
      createdAt: u.createdAt || null,
      connectedAt: u.connectedAt || null,
      disconnectAt: u.disconnectAt || null,
      disconnectedAt: u.disconnectedAt || null,
      error: u.error || null
    }))
    .sort((a, b) => (b.connectedAt || b.createdAt || 0) - (a.connectedAt || a.createdAt || 0));

  res.json({ users: list, count: list.length });
});

// État détaillé des 4 serveurs (CPU/RAM/uptime/dernier ping)
app.get('/api/admin/servers', adminAuth, limit('admin-api', 120, 60 * 1000), (req, res) => {
  res.setHeader('Cache-Control', 'no-store');
  const list = SERVER_IDS.map(id => {
    const info = serverInfo(id);
    const w = workers[id];
    return { ...info, uptime: w ? w.uptime : 0, lastSeen: w ? w.lastSeen : null };
  });
  res.json({ servers: list });
});

// Déconnecter un utilisateur (demande transmise au worker concerné, comme /api/disconnect mais sans jeton utilisateur)
app.post('/api/admin/users/:phone/disconnect', adminAuth, limit('admin-api', 60, 60 * 1000), (req, res) => {
  const { phone } = req.params;
  const user = PHONE_RE.test(phone) ? users[phone] : null;
  if (!user) return res.status(404).json({ error: 'Utilisateur introuvable' });

  user.status = 'disconnect_requested';
  user.disconnectAt = Date.now();
  saveUsers();

  console.log(`🚪 [ADMIN] Déconnexion demandée pour ${maskPhone(phone)}`);
  res.json({ success: true });
});

// 🆕 Statistiques de visites du site public (total, aujourd'hui, 14 derniers jours)
app.get('/api/admin/visits', adminAuth, limit('admin-api', 120, 60 * 1000), (req, res) => {
  res.setHeader('Cache-Control', 'no-store');
  const day = todayKey();
  const today = visits.days[day] || { visits: 0, uniqueIPs: 0 };

  const last14days = [];
  for (let i = 13; i >= 0; i--) {
    const d = new Date(Date.now() - i * 24 * 60 * 60 * 1000).toISOString().slice(0, 10);
    const entry = visits.days[d] || { visits: 0, uniqueIPs: 0 };
    last14days.push({ date: d, visits: entry.visits, uniqueIPs: entry.uniqueIPs });
  }

  // 🆕 Les 50 visites les plus récentes, avec IP et pays
  const recent = (visits.recent || []).slice(-50).reverse().map(v => ({
    ip: v.ip,
    country: v.country,
    countryName: countryName(v.country),
    flag: countryFlag(v.country),
    date: v.ts
  }));

  res.json({ total: visits.total, today, last14days, recent, geoAvailable: !!geoip });
});

// Supprimer un utilisateur immédiatement (ménage forcé : n'avertit pas le worker, à utiliser après déconnexion idéalement)
app.delete('/api/admin/users/:phone', adminAuth, limit('admin-api', 60, 60 * 1000), (req, res) => {
  const { phone } = req.params;
  if (!PHONE_RE.test(phone) || !users[phone]) return res.status(404).json({ error: 'Utilisateur introuvable' });

  delete users[phone];
  saveUsers();

  console.log(`🗑️ [ADMIN] Suppression forcée: ${maskPhone(phone)}`);
  res.json({ success: true });
});

// ==================== ROUTES WORKER (protégées, par serveur) ====================
// Le worker appelle /api/worker/<SERVER_ID>/... avec x-admin-key et x-worker-id

function workerAuth(req, res, next) {
  const ip = req.ip;
  if (authLocked(ip)) return res.status(429).json({ error: 'Trop de tentatives, réessayez plus tard' });

  const id = Number(req.params.id);
  if (!Number.isInteger(id) || !SERVER_IDS.includes(id)) {
    return res.status(404).json({ error: 'Serveur inconnu' });
  }

  const key = req.headers['x-admin-key'];
  if (typeof key !== 'string' || key.length === 0 || !safeEqual(key, ADMIN_KEY)) {
    authFail(ip);
    console.log(`⚠️ Clé worker invalide depuis ${ip}`);
    return res.status(401).json({ error: 'Non autorisé' });
  }

  // Un worker ne peut agir que pour son propre serveur
  if (String(req.headers['x-worker-id']) !== String(id)) {
    return res.status(403).json({ error: 'Identifiant worker incorrect' });
  }

  req.workerId = id;
  next();
}

const workerLimit = limit('worker', 600, 60 * 1000);
app.use('/api/worker/:id', workerLimit, workerAuth);

// Le worker vérifie s'il y a des demandes pour LUI
app.get('/api/worker/:id/pending', (req, res) => {
  const requests = [];
  for (const [id, r] of pendingRequests.entries()) {
    if (r.serverId === req.workerId) requests.push({ id, phone: r.phone });
  }
  res.json(requests);
});

// Le worker renvoie le résultat
app.post('/api/worker/:id/result', (req, res) => {
  const { requestId, code, error } = req.body || {};

  if (typeof requestId === 'string' && pendingRequests.has(requestId)) {
    const r = pendingRequests.get(requestId);
    if (r.serverId !== req.workerId) return res.status(403).json({ error: 'Demande d\'un autre serveur' });

    clearTimeout(r.timeout);
    pendingRequests.delete(requestId);

    if (error) r.reject(new Error(String(error).slice(0, 200)));
    else if (typeof code === 'string' && code.length > 0 && code.length <= 32) r.resolve(code);
    else r.reject(new Error('Code invalide'));
  }

  res.json({ success: true });
});

// Le worker signale une connexion réussie
app.post('/api/worker/:id/connected', (req, res) => {
  const { phone } = req.body || {};
  if (typeof phone !== 'string' || !PHONE_RE.test(phone)) return res.status(400).json({ error: 'Numéro invalide' });

  if (!users[phone]) {
    // Session restaurée par le worker (ex: données perdues après redémarrage du serveur)
    users[phone] = { phone, serverId: req.workerId, createdAt: Date.now(), tokenHash: null };
  }
  users[phone].serverId = req.workerId;
  users[phone].status = 'connected';
  users[phone].connectedAt = Date.now();
  users[phone].code = null; // le code n'est plus utile
  saveUsers();
  console.log(`✅ ${maskPhone(phone)} connecté (serveur ${req.workerId})`);

  res.json({ success: true });
});

// Le worker signale une déconnexion
app.post('/api/worker/:id/disconnected', (req, res) => {
  const { phone } = req.body || {};
  if (typeof phone !== 'string' || !PHONE_RE.test(phone)) return res.status(400).json({ error: 'Numéro invalide' });

  if (users[phone]) {
    users[phone].status = 'disconnected';
    users[phone].disconnectedAt = Date.now();
    saveUsers();
    console.log(`⚠️ ${maskPhone(phone)} déconnecté`);
  }
  res.json({ success: true });
});

// Le worker demande quels utilisateurs (de son serveur) doivent être déconnectés
app.get('/api/worker/:id/disconnect-list', (req, res) => {
  const list = Object.keys(users).filter(p =>
    users[p].status === 'disconnect_requested' && users[p].serverId === req.workerId);
  res.json(list);
});

// Nettoyage après déconnexion
app.post('/api/worker/:id/disconnect-done', (req, res) => {
  const { phone } = req.body || {};
  if (typeof phone !== 'string' || !PHONE_RE.test(phone)) return res.status(400).json({ error: 'Numéro invalide' });

  if (users[phone]) {
    delete users[phone];
    saveUsers();
    console.log(`🗑️ Utilisateur supprimé: ${maskPhone(phone)}`);
  }
  res.json({ success: true });
});

// Statistiques envoyées par le worker toutes les 5 s (CPU, RAM, sessions)
app.post('/api/worker/:id/stats', (req, res) => {
  const { cpu, ram, uptime, users: count } = req.body || {};
  const num = (v, max) => (Number.isFinite(Number(v)) ? Math.min(max, Math.max(0, Math.round(Number(v)))) : 0);

  workers[req.workerId] = {
    cpu: num(cpu, 100),
    ram: num(ram, 100),
    uptime: num(uptime, 31536000),
    users: num(count, 1000),
    lastSeen: Date.now()
  };
  res.json({ success: true });
});

// ==================== NETTOYAGE AUTOMATIQUE ====================
setInterval(() => {
  const now = Date.now();
  let changed = false;

  for (const phone of Object.keys(users)) {
    const u = users[phone];
    // Erreurs et codes non utilisés : supprimés après 1 h (les codes WhatsApp expirent en quelques minutes)
    if ((u.status === 'error' || u.status === 'pending') && now - u.createdAt > 60 * 60 * 1000) {
      delete users[phone];
      changed = true;
      console.log(`🧹 Supprimé (${u.status}): ${maskPhone(phone)}`);
    }
  }
  if (changed) saveUsers();

  for (const [k, e] of hits) if (now > e.reset) hits.delete(k);
  for (const [ip, e] of authFails) if (now - e.first > AUTH_WINDOW && now >= e.lockUntil) authFails.delete(ip);
  for (const [token, s] of adminSessions) if (now > s.expiresAt) adminSessions.delete(token); // 🆕
}, 10 * 60 * 1000);

// ==================== ERREURS ====================
app.use((req, res) => {
  if (req.path.startsWith('/api')) return res.status(404).json({ error: 'Introuvable' });
  res.status(404).send('Introuvable');
});

app.use((err, req, res, next) => {
  if (err && err.type === 'entity.too.large') return res.status(413).json({ error: 'Contenu trop volumineux' });
  if (err instanceof SyntaxError) return res.status(400).json({ error: 'Requête invalide' });
  console.error('❌ Erreur serveur:', err && err.message);
  res.status(500).json({ error: 'Erreur interne' });
});

// ==================== DÉMARRAGE ====================
app.listen(PORT, '0.0.0.0', () => {
  console.log('════════════════════════════════════════');
  console.log(`🚀 Serveur de couplage sur le port ${PORT}`);
  console.log(`🖥️ Serveurs : ${SERVER_IDS.length} (max ${MAX_USERS_PER_SERVER} utilisateurs chacun)`);
  console.log(`🔒 Données chiffrées : ${ENCRYPTION_KEY ? 'oui' : 'non (ENCRYPTION_KEY absente)'}`);
  console.log(`🤖 Chatbot IA : ${OPENROUTER_API_KEY ? 'activé (OpenRouter : ' + OPENROUTER_MODEL + ')' : GEMINI_API_KEY ? 'activé (Gemini : ' + GEMINI_MODEL + ')' : 'désactivé (OPENROUTER_API_KEY absente)'}`);
  console.log('════════════════════════════════════════');
});

process.on('SIGTERM', () => {
  console.log('🛑 Arrêt du serveur...');
  saveUsers();
  flushVisits(); // 🆕 ne pas perdre les visites comptées depuis la dernière écriture
  process.exit(0);
});
