'use strict';

const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const { URL, URLSearchParams } = require('node:url');
const { isIP } = require('node:net');

const ROOT = __dirname;
const PUBLIC_DIR = path.join(ROOT, 'public');

// Load .env without an extra dependency. Environment variables already set by
// the host take precedence over values in the local .env file.
function loadEnvFile() {
  const envPath = path.join(ROOT, '.env');
  if (!fs.existsSync(envPath)) return;

  for (const line of fs.readFileSync(envPath, 'utf8').split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    const separator = trimmed.indexOf('=');
    if (separator < 1) continue;

    const key = trimmed.slice(0, separator).trim();
    let value = trimmed.slice(separator + 1).trim();
    if ((value.startsWith('"') && value.endsWith('"')) ||
        (value.startsWith("'") && value.endsWith("'"))) {
      value = value.slice(1, -1);
    }
    if (!(key in process.env)) process.env[key] = value;
  }
}
loadEnvFile();

const PORT = Number(process.env.PORT || 3000);
const VT_API_KEY = process.env.VT_API_KEY || '';
const VT_BASE = 'https://www.virustotal.com/api/v3';
const API_CALL_TIMES = [];
const API_CALL_LIMIT = 4;
const API_CALL_WINDOW_MS = 60_000;

// Basic per-client abuse protection. This is in-memory, so use a shared
// rate-limit store (for example Redis) when running multiple server instances.
const CLIENT_LIMITS = new Map();
const CLIENT_SCAN_LIMIT = 3;
const CLIENT_SCAN_WINDOW_MS = 10 * 60_000;
const CLIENT_STATUS_LIMIT = 15;
const CLIENT_STATUS_WINDOW_MS = 10 * 60_000;

class AppError extends Error {
  constructor(message, statusCode = 500, extra = {}) {
    super(message);
    this.statusCode = statusCode;
    this.extra = extra;
  }
}

function sendJson(res, statusCode, payload) {
  const body = JSON.stringify(payload);
  res.writeHead(statusCode, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(body),
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff'
  });
  res.end(body);
}

function getClientError(status) {
  if (status === 401 || status === 403) {
    return new AppError('API key VirusTotal tidak valid atau tidak memiliki izin untuk permintaan ini. Periksa konfigurasi .env.', 502);
  }
  if (status === 429) {
    return new AppError('Batas permintaan VirusTotal tercapai. Tunggu sebentar sebelum mencoba lagi.', 429);
  }
  if (status === 400) {
    return new AppError('VirusTotal tidak dapat memproses URL tersebut. Pastikan tautannya benar.', 400);
  }
  return new AppError(`Layanan VirusTotal mengembalikan respons HTTP ${status}. Silakan coba lagi nanti.`, 502);
}

function getClientKey(req) {
  // Do not trust X-Forwarded-For by default; clients can spoof it unless a
  // trusted reverse proxy is explicitly configured.
  return req.socket.remoteAddress || 'unknown-client';
}

function reserveClientSlot(req, type) {
  const now = Date.now();
  const key = `${getClientKey(req)}:${type}`;
  const isScan = type === 'scan';
  const limit = isScan ? CLIENT_SCAN_LIMIT : CLIENT_STATUS_LIMIT;
  const windowMs = isScan ? CLIENT_SCAN_WINDOW_MS : CLIENT_STATUS_WINDOW_MS;
  const events = (CLIENT_LIMITS.get(key) || []).filter((time) => time > now - windowMs);
  if (events.length >= limit) {
    const retryAfterSeconds = Math.max(1, Math.ceil((events[0] + windowMs - now) / 1000));
    throw new AppError(`Batas permintaan tercapai. Coba lagi dalam ${retryAfterSeconds} detik.`, 429, { retryAfterSeconds });
  }
  events.push(now);
  CLIENT_LIMITS.set(key, events);

  // Opportunistically remove old entries to prevent unbounded map growth.
  if (CLIENT_LIMITS.size > 5000) {
    for (const [entryKey, timestamps] of CLIENT_LIMITS) {
      const filtered = timestamps.filter((time) => time > now - 15 * 60_000);
      if (filtered.length) CLIENT_LIMITS.set(entryKey, filtered);
      else CLIENT_LIMITS.delete(entryKey);
    }
  }
}

function reserveApiSlot() {
  const now = Date.now();
  while (API_CALL_TIMES.length && API_CALL_TIMES[0] <= now - API_CALL_WINDOW_MS) {
    API_CALL_TIMES.shift();
  }

  if (API_CALL_TIMES.length >= API_CALL_LIMIT) {
    const retryAfterSeconds = Math.max(1, Math.ceil((API_CALL_TIMES[0] + API_CALL_WINDOW_MS - now) / 1000));
    throw new AppError(`Batas lokal tercapai agar kuota API tidak cepat habis. Coba lagi dalam ${retryAfterSeconds} detik.`, 429, { retryAfterSeconds });
  }
  API_CALL_TIMES.push(now);
}

async function virusTotalRequest(endpoint, options = {}) {
  if (!VT_API_KEY || VT_API_KEY === 'MASUKKAN_API_KEY_VIRUSTOTAL') {
    throw new AppError('API key belum dipasang. Salin .env.example menjadi .env lalu isi VT_API_KEY.', 503);
  }

  reserveApiSlot();
  let response;
  try {
    response = await fetch(`${VT_BASE}${endpoint}`, {
      ...options,
      headers: {
        'x-apikey': VT_API_KEY,
        'accept': 'application/json',
        ...(options.headers || {})
      },
      signal: AbortSignal.timeout(15_000)
    });
  } catch (error) {
    if (error.name === 'TimeoutError' || error.name === 'AbortError') {
      throw new AppError('Permintaan ke VirusTotal melewati batas waktu. Coba lagi.', 504);
    }
    throw new AppError('Tidak dapat terhubung ke layanan VirusTotal. Periksa koneksi server.', 502);
  }

  const raw = await response.text();
  let data = {};
  try { data = raw ? JSON.parse(raw) : {}; } catch { /* handled as a generic upstream error */ }

  if (!response.ok) throw getClientError(response.status);
  return data;
}

function isPrivateIPv4(hostname) {
  const parts = hostname.split('.').map(Number);
  if (parts.length !== 4 || parts.some((part) => !Number.isInteger(part) || part < 0 || part > 255)) return false;
  const [a, b] = parts;
  return a === 0 || a === 10 || a === 127 ||
    (a === 169 && b === 254) ||
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 168) ||
    (a === 100 && b >= 64 && b <= 127) ||
    a >= 224;
}

function isPrivateIPv6(hostname) {
  const host = hostname.toLowerCase().replace(/^\[|\]$/g, '');
  return host === '::' || host === '::1' || host.startsWith('fc') ||
    host.startsWith('fd') || host.startsWith('fe8') ||
    host.startsWith('fe9') || host.startsWith('fea') ||
    host.startsWith('feb') || host.startsWith('::ffff:127.') ||
    host.startsWith('::ffff:10.') || host.startsWith('::ffff:192.168.');
}

function normalizeAndValidateUrl(input) {
  if (typeof input !== 'string' || !input.trim()) {
    throw new AppError('Masukkan tautan yang ingin diperiksa.', 400);
  }
  if (input.length > 2048) throw new AppError('URL terlalu panjang. Maksimal 2.048 karakter.', 400);

  let parsed;
  try {
    parsed = new URL(input.trim());
  } catch {
    throw new AppError('Format URL tidak valid. Sertakan alamat lengkap, misalnya https://contoh.com.', 400);
  }

  if (!['http:', 'https:'].includes(parsed.protocol)) {
    throw new AppError('Hanya tautan HTTP atau HTTPS yang dapat diperiksa.', 400);
  }
  if (!parsed.hostname || parsed.username || parsed.password) {
    throw new AppError('Alamat tautan tidak valid atau berisi kredensial.', 400);
  }

  const hostname = parsed.hostname.toLowerCase();
  if (hostname === 'localhost' || hostname.endsWith('.localhost') ||
      hostname.endsWith('.local') || hostname.endsWith('.internal')) {
    throw new AppError('Tautan jaringan lokal tidak dikirim untuk diperiksa. Gunakan URL situs publik.', 400);
  }

  const ipVersion = isIP(hostname.replace(/^\[|\]$/g, ''));
  if ((ipVersion === 4 && isPrivateIPv4(hostname)) ||
      (ipVersion === 6 && isPrivateIPv6(hostname))) {
    throw new AppError('Alamat IP privat/lokal tidak didukung. Gunakan URL situs publik.', 400);
  }

  parsed.hash = '';
  return parsed.toString();
}

async function readJsonBody(req, maxBytes = 12 * 1024) {
  const contentType = req.headers['content-type'] || '';
  if (!contentType.toLowerCase().includes('application/json')) {
    throw new AppError('Tipe konten permintaan harus application/json.', 415);
  }

  let size = 0;
  const chunks = [];
  for await (const chunk of req) {
    size += chunk.length;
    if (size > maxBytes) throw new AppError('Data permintaan terlalu besar.', 413);
    chunks.push(chunk);
  }

  try {
    return JSON.parse(Buffer.concat(chunks).toString('utf8'));
  } catch {
    throw new AppError('Format JSON permintaan tidak valid.', 400);
  }
}

function formatAnalysis(data, analysisId) {
  const attributes = data?.data?.attributes || {};
  const stats = attributes.stats || {};
  const results = attributes.results || {};
  const status = attributes.status || 'queued';
  const malicious = Number(stats.malicious || 0);
  const suspicious = Number(stats.suspicious || 0);

  const detections = Object.values(results)
    .filter((item) => item && ['malicious', 'suspicious'].includes(item.category))
    .map((item) => ({
      engine: String(item.engine_name || 'Mesin tidak diketahui').slice(0, 100),
      category: item.category,
      result: String(item.result || 'Deteksi tanpa keterangan').slice(0, 180)
    }))
    .slice(0, 100);

  const finished = status === 'completed';
  let verdict = 'pending';
  if (finished && malicious > 0) verdict = 'malicious';
  else if (finished && suspicious > 0) verdict = 'suspicious';
  else if (finished) verdict = 'clean';

  return {
    status,
    verdict,
    analysisId,
    stats: {
      malicious,
      suspicious,
      harmless: Number(stats.harmless || 0),
      undetected: Number(stats.undetected || 0),
      timeout: Number(stats.timeout || 0),
      total: Object.values(stats).reduce((sum, count) => sum + (Number(count) || 0), 0)
    },
    detections,
    message: finished ? '' : 'Analisis masih diproses oleh VirusTotal.'
  };
}

function safePathFromUrl(pathname) {
  let decoded;
  try { decoded = decodeURIComponent(pathname); }
  catch { return null; }

  const relative = decoded === '/' ? 'index.html' : decoded.replace(/^\/+/, '');
  const resolved = path.resolve(PUBLIC_DIR, relative);
  if (resolved !== PUBLIC_DIR && !resolved.startsWith(PUBLIC_DIR + path.sep)) return null;
  return resolved;
}

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.ico': 'image/x-icon'
};

function serveStatic(req, res, pathname) {
  const filePath = safePathFromUrl(pathname);
  if (!filePath || !fs.existsSync(filePath) || !fs.statSync(filePath).isFile()) {
    res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
    res.end('Halaman tidak ditemukan.');
    return;
  }

  const extension = path.extname(filePath).toLowerCase();
  res.writeHead(200, {
    'Content-Type': MIME_TYPES[extension] || 'application/octet-stream',
    'Cache-Control': extension === '.html' ? 'no-cache' : 'public, max-age=3600',
    'X-Content-Type-Options': 'nosniff'
  });
  if (req.method === 'HEAD') return res.end();
  fs.createReadStream(filePath).pipe(res);
}

const server = http.createServer(async (req, res) => {
  res.setHeader('Content-Security-Policy', "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'");
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
  res.setHeader('Cross-Origin-Resource-Policy', 'same-origin');
  res.setHeader('X-Permitted-Cross-Domain-Policies', 'none');

  let pathname;
  try { pathname = new URL(req.url, `http://${req.headers.host || 'localhost'}`).pathname; }
  catch { return sendJson(res, 400, { error: 'Alamat permintaan tidak valid.' }); }

  try {
    if (req.method === 'GET' && pathname === '/api/health') {
      return sendJson(res, 200, { ready: Boolean(VT_API_KEY && VT_API_KEY !== 'MASUKKAN_API_KEY_VIRUSTOTAL') });
    }

    if (req.method === 'POST' && pathname === '/api/scan') {
      if (req.headers['sec-fetch-site'] === 'cross-site') {
        throw new AppError('Permintaan lintas situs ditolak.', 403);
      }
      reserveClientSlot(req, 'scan');
      const body = await readJsonBody(req);
      const url = normalizeAndValidateUrl(body.url);
      const form = new URLSearchParams({ url });
      const submitted = await virusTotalRequest('/urls', {
        method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
        body: form.toString()
      });
      const analysisId = submitted?.data?.id;
      if (!analysisId) throw new AppError('VirusTotal tidak mengembalikan ID analisis.', 502);

      // Wait briefly, then use one report request. This keeps public API usage modest.
      await new Promise((resolve) => setTimeout(resolve, 3500));
      try {
        const analysis = await virusTotalRequest(`/analyses/${encodeURIComponent(analysisId)}`);
        return sendJson(res, 200, formatAnalysis(analysis, analysisId));
      } catch (error) {
        if (error.statusCode === 429 || error.statusCode === 404) {
          return sendJson(res, 202, {
            status: 'queued', verdict: 'pending', analysisId,
            stats: null, detections: [],
            message: 'Tautan sudah dikirim. Hasilnya masih diproses; periksa status lagi sebentar.'
          });
        }
        throw error;
      }
    }

    if (req.method === 'POST' && pathname === '/api/status') {
      if (req.headers['sec-fetch-site'] === 'cross-site') {
        throw new AppError('Permintaan lintas situs ditolak.', 403);
      }
      reserveClientSlot(req, 'status');
      const body = await readJsonBody(req);
      if (typeof body.analysisId !== 'string' || !/^[A-Za-z0-9_-]{8,220}$/.test(body.analysisId)) {
        throw new AppError('ID analisis tidak valid.', 400);
      }
      const analysis = await virusTotalRequest(`/analyses/${encodeURIComponent(body.analysisId)}`);
      return sendJson(res, 200, formatAnalysis(analysis, body.analysisId));
    }

    if (req.method === 'GET' || req.method === 'HEAD') {
      return serveStatic(req, res, pathname);
    }

    return sendJson(res, 405, { error: 'Metode permintaan tidak didukung.' });
  } catch (error) {
    const statusCode = error.statusCode || 500;
    return sendJson(res, statusCode, {
      error: error.message || 'Terjadi kesalahan pada server.',
      ...(error.extra || {})
    });
  }
});

server.listen(PORT, () => {
  console.log(`LinkSentry berjalan di http://localhost:${PORT}`);
  if (!VT_API_KEY || VT_API_KEY === 'MASUKKAN_API_KEY_VIRUSTOTAL') {
    console.warn('VT_API_KEY belum diatur. Salin .env.example menjadi .env dan isi API key.');
  }
});
