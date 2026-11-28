"use strict";

const http = require("http");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");

const PORT = Number(process.env.PORT) || 3000;
const ROOT_DIR = __dirname;
const RESULTS_JSON_PATH = path.join(ROOT_DIR, "data", "results.json");
const RESULTS_FALLBACK_PATH = path.join(ROOT_DIR, "data", "results-fallback.js");

// Default scrypt verifier (salted hash only; no plaintext password in source)
const DEFAULT_SCRYPT_SALT = "37aab9cf4b271939eacee00c68dc8874";
const DEFAULT_SCRYPT_HASH =
  "3db12527c29144bbd782b42e6b1ea5d6c794f58d58fc143018cd8772ad6e3856524fa954eba71bc1683cbd6884e4fdde915d13193b27b70993233ca9d9908740";

const SESSION_SECRET = process.env.SESSION_SECRET || crypto.randomBytes(32).toString("hex");
const SESSION_COOKIE = "dsp_admin_session";
const SESSION_TTL_MS = 4 * 60 * 60 * 1000;

// In-memory IP rate limiter for /api/login
const loginAttempts = new Map();
const MAX_LOGIN_FAILS = 5;
const LOCK_WINDOW_MS = 15 * 60 * 1000;

const ALLOWED_STATIC = new Map([
  ["/", { file: "index.html", type: "text/html; charset=utf-8" }],
  ["/index.html", { file: "index.html", type: "text/html; charset=utf-8" }],
  ["/admin.html", { file: "admin.html", type: "text/html; charset=utf-8" }],
  ["/styles.css", { file: "styles.css", type: "text/css; charset=utf-8" }],
  ["/app.js", { file: "app.js", type: "application/javascript; charset=utf-8" }],
  ["/admin.js", { file: "admin.js", type: "application/javascript; charset=utf-8" }],
  ["/assets/auth-config.js", { file: path.join("assets", "auth-config.js"), type: "application/javascript; charset=utf-8" }],
  ["/assets/logo-school.png", { file: path.join("assets", "logo-school.png"), type: "image/png" }],
  ["/assets/logo-science.png", { file: path.join("assets", "logo-science.png"), type: "image/png" }],
  ["/data/results.json", { file: path.join("data", "results.json"), type: "application/json; charset=utf-8" }],
  ["/data/results-fallback.js", { file: path.join("data", "results-fallback.js"), type: "application/javascript; charset=utf-8" }]
]);

function setSecurityHeaders(res) {
  res.setHeader(
    "Content-Security-Policy",
    "default-src 'self'; img-src 'self' data:; style-src 'self' https://fonts.googleapis.com 'unsafe-inline'; font-src 'self' https://fonts.gstatic.com; script-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none';"
  );
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("X-Frame-Options", "DENY");
  res.setHeader("Referrer-Policy", "no-referrer");
}

function sendJson(res, status, obj) {
  const body = JSON.stringify(obj);
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store"
  });
  res.end(body);
}

function parseCookies(req) {
  const header = req.headers.cookie || "";
  const out = {};
  header.split(";").forEach((part) => {
    const idx = part.indexOf("=");
    if (idx > 0) {
      const k = part.slice(0, idx).trim();
      const v = part.slice(idx + 1).trim();
      out[k] = v;
    }
  });
  return out;
}

function signSession(expMs) {
  const payload = String(expMs);
  const sig = crypto.createHmac("sha256", SESSION_SECRET).update(payload).digest("hex");
  return payload + "." + sig;
}

function verifySessionToken(token) {
  if (!token || typeof token !== "string") return false;
  const parts = token.split(".");
  if (parts.length !== 2) return false;
  const [payload, sig] = parts;
  const expMs = Number(payload);
  if (!Number.isFinite(expMs) || Date.now() > expMs) return false;
  const expected = crypto.createHmac("sha256", SESSION_SECRET).update(payload).digest("hex");
  const a = Buffer.from(sig, "utf8");
  const b = Buffer.from(expected, "utf8");
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

function verifyPassword(password) {
  if (typeof password !== "string" || password.length === 0 || password.length > 200) {
    return false;
  }
  if (process.env.ADMIN_PASSWORD) {
    const a = crypto.createHash("sha256").update(password).digest();
    const b = crypto.createHash("sha256").update(process.env.ADMIN_PASSWORD).digest();
    return crypto.timingSafeEqual(a, b);
  }
  const derived = crypto.scryptSync(password, Buffer.from(DEFAULT_SCRYPT_SALT, "hex"), 64, {
    N: 16384,
    r: 8,
    p: 1
  });
  const expected = Buffer.from(DEFAULT_SCRYPT_HASH, "hex");
  return crypto.timingSafeEqual(derived, expected);
}

function readJsonBody(req, maxBytes = 65536) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on("data", (chunk) => {
      size += chunk.length;
      if (size > maxBytes) {
        reject(new Error("Payload too large"));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => {
      try {
        const text = Buffer.concat(chunks).toString("utf8");
        resolve(JSON.parse(text));
      } catch {
        reject(new Error("Invalid JSON"));
      }
    });
    req.on("error", reject);
  });
}

function cleanText(val, maxLen) {
  return String(val || "")
    .replace(/[\u0000-\u001F\u007F]/g, " ")
    .trim()
    .slice(0, maxLen || 120);
}

function validateAndSanitizeResults(raw) {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    throw new Error("Invalid root object");
  }
  if (!raw.meta || typeof raw.meta !== "object") {
    throw new Error("Missing meta");
  }
  if (!Array.isArray(raw.subjects) || raw.subjects.length === 0 || raw.subjects.length > 10) {
    throw new Error("Invalid subjects list");
  }

  const allowedSubjects = new Set(["physics", "math", "chemistry"]);
  const sanitizedSubjects = raw.subjects.map((subj) => {
    const id = cleanText(subj.id, 30);
    if (!allowedSubjects.has(id)) {
      throw new Error("Unsupported subject id: " + id);
    }
    const status = subj.status === "announced" ? "announced" : "pending";
    if (!Array.isArray(subj.teams) || subj.teams.length > 20) {
      throw new Error("Invalid teams count");
    }
    const teams = subj.teams.map((t, idx) => {
      if (!Array.isArray(t.members) || t.members.length === 0 || t.members.length > 5) {
        throw new Error("Invalid team members");
      }
      return {
        teamLabel: cleanText(t.teamLabel || "ทีมที่ " + (idx + 1), 40),
        members: t.members.slice(0, 2).map((m) => ({
          firstName: cleanText(m.firstName, 80),
          lastName: cleanText(m.lastName, 80),
          grade: cleanText(m.grade, 20),
          room: cleanText(m.room, 20)
        }))
      };
    });

    return {
      id,
      nameTh: cleanText(subj.nameTh, 60),
      nameEn: cleanText(subj.nameEn, 60),
      level: cleanText(subj.level, 80),
      status,
      teams
    };
  });

  return {
    meta: {
      eventTitle: cleanText(raw.meta.eventTitle, 140),
      eventSubtitle: cleanText(raw.meta.eventSubtitle, 220),
      schoolName: cleanText(raw.meta.schoolName, 140),
      announcementNote: cleanText(raw.meta.announcementNote, 220),
      updatedAt: new Date().toISOString()
    },
    subjects: sanitizedSubjects
  };
}

function writeAtomic(filePath, content) {
  const tmp = filePath + ".tmp";
  fs.writeFileSync(tmp, content, "utf8");
  fs.renameSync(tmp, filePath);
}

const server = http.createServer(async (req, res) => {
  setSecurityHeaders(res);

  const parsedUrl = new URL(req.url, "http://127.0.0.1");
  const pathname = parsedUrl.pathname;

  if (pathname === "/api/health" && req.method === "GET") {
    return sendJson(res, 200, { ok: true, mode: "server" });
  }

  if (pathname === "/api/session" && req.method === "GET") {
    const cookies = parseCookies(req);
    return sendJson(res, 200, { authenticated: verifySessionToken(cookies[SESSION_COOKIE]) });
  }

  if (pathname === "/api/login" && req.method === "POST") {
    if (req.headers["x-requested-with"] !== "DSP-Admin") {
      return sendJson(res, 403, { error: "Forbidden header" });
    }
    const ip = req.socket.remoteAddress || "unknown";
    const now = Date.now();
    const rec = loginAttempts.get(ip) || { count: 0, lockedUntil: 0 };
    if (rec.lockedUntil && now < rec.lockedUntil) {
      const waitSec = Math.ceil((rec.lockedUntil - now) / 1000);
      return sendJson(res, 429, { error: "กรอกรหัสผิดเกินกำหนด กรุณารอ " + waitSec + " วินาที" });
    }

    try {
      const body = await readJsonBody(req, 4096);
      if (!verifyPassword(body.password)) {
        const nextCount = rec.count + 1;
        if (nextCount >= MAX_LOGIN_FAILS) {
          loginAttempts.set(ip, { count: 0, lockedUntil: now + LOCK_WINDOW_MS });
        } else {
          loginAttempts.set(ip, { count: nextCount, lockedUntil: 0 });
        }
        return sendJson(res, 401, { error: "Invalid password" });
      }

      loginAttempts.delete(ip);
      const token = signSession(now + SESSION_TTL_MS);
      const secureFlag = req.headers["x-forwarded-proto"] === "https" ? "; Secure" : "";
      res.setHeader(
        "Set-Cookie",
        `${SESSION_COOKIE}=${token}; HttpOnly; SameSite=Strict; Path=/; Max-Age=${Math.floor(SESSION_TTL_MS / 1000)}${secureFlag}`
      );
      return sendJson(res, 200, { ok: true });
    } catch {
      return sendJson(res, 400, { error: "Bad request" });
    }
  }

  if (pathname === "/api/logout" && req.method === "POST") {
    res.setHeader("Set-Cookie", `${SESSION_COOKIE}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0`);
    return sendJson(res, 200, { ok: true });
  }

  if (pathname === "/api/results" && req.method === "PUT") {
    if (req.headers["x-requested-with"] !== "DSP-Admin") {
      return sendJson(res, 403, { error: "Forbidden" });
    }
    const cookies = parseCookies(req);
    if (!verifySessionToken(cookies[SESSION_COOKIE])) {
      return sendJson(res, 401, { error: "Unauthorized" });
    }
    try {
      const body = await readJsonBody(req, 131072);
      const clean = validateAndSanitizeResults(body);
      const jsonStr = JSON.stringify(clean, null, 2) + "\n";
      const fallbackStr =
        "// Fallback snapshot for local file:// preview when browser blocks fetch()\nwindow.__DSP_FALLBACK_DATA__ = " +
        JSON.stringify(clean, null, 2) +
        ";\n";
      writeAtomic(RESULTS_JSON_PATH, jsonStr);
      writeAtomic(RESULTS_FALLBACK_PATH, fallbackStr);
      return sendJson(res, 200, { ok: true, updatedAt: clean.meta.updatedAt });
    } catch (err) {
      return sendJson(res, 400, { error: err.message || "Invalid payload" });
    }
  }

  if (req.method === "GET" && ALLOWED_STATIC.has(pathname)) {
    const entry = ALLOWED_STATIC.get(pathname);
    const fullPath = path.join(ROOT_DIR, entry.file);
    fs.readFile(fullPath, (err, content) => {
      if (err) {
        res.writeHead(404);
        res.end("Not found");
        return;
      }
      res.writeHead(200, {
        "Content-Type": entry.type,
        "Cache-Control": pathname.startsWith("/data/") ? "no-store" : "public, max-age=300"
      });
      res.end(content);
    });
    return;
  }

  res.writeHead(404, { "Content-Type": "text/plain; charset=utf-8" });
  res.end("Not found");
});

server.listen(PORT, "127.0.0.1", () => {
  console.log(`DSP Exam Results server running at http://127.0.0.1:${PORT}`);
});
