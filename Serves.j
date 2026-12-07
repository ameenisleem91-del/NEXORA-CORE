

"use strict";

const http = require("node:http");
const fs = require("node:fs");
const path = require("node:path");
const crypto = require("node:crypto");
const { promisify } = require("node:util");
const { Pool } = require("pg");

const scrypt = promisify(crypto.scrypt);

const PORT = Number(process.env.PORT || 3000);
const DATABASE_URL = process.env.DATABASE_URL;
const APP_USERNAME = process.env.APP_USERNAME;
const APP_PASSWORD = process.env.APP_PASSWORD;

const PUBLIC_DIR = path.join(__dirname, "public");
const SESSION_DAYS = 7;
const MAX_BODY = 20 * 1024;

if (!DATABASE_URL || !APP_USERNAME || !APP_PASSWORD) {
  console.error("Startup blocked: DATABASE_URL, APP_USERNAME and APP_PASSWORD are required.");
  process.exit(1);
}

if (APP_PASSWORD.length < 12) {
  console.error("APP_PASSWORD must contain at least 12 characters.");
  process.exit(1);
}

const pool = new Pool({
  connectionString: DATABASE_URL,
  ssl: { rejectUnauthorized: true },
  max: 10,
  idleTimeoutMillis: 30000,
  connectionTimeoutMillis: 10000
});

const MIME = {
  ".html": "text/html; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".jpg": "image/jpeg",
  ".ico": "image/x-icon"
};

const loginAttempts = new Map();

function send(res, status, data) {
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "strict-origin-when-cross-origin"
  });
  res.end(JSON.stringify(data));
}

function parseCookies(header = "") {
  return Object.fromEntries(
    header.split(";").map(part => {
      const index = part.indexOf("=");
      if (index < 0) return ["", ""];
      return [
        part.slice(0, index).trim(),
        decodeURIComponent(part.slice(index + 1).trim())
      ];
    }).filter(([key]) => key)
  );
}

function hashToken(token) {
  return crypto.createHash("sha256").update(token).digest("hex");
}

async function hashPassword(password, salt = crypto.randomBytes(16).toString("hex")) {
  const derived = await scrypt(password, salt, 64);
  return `${salt}:${derived.toString("hex")}`;
}

async function verifyPassword(password, stored) {
  const [salt, original] = stored.split(":");
  if (!salt || !original) return false;

  const derived = await scrypt(password, salt, 64);
  const expected = Buffer.from(original, "hex");

  return expected.length === derived.length &&
    crypto.timingSafeEqual(expected, derived);
}

async function readBody(req) {
  let body = "";
  for await (const chunk of req) {
    body += chunk;
    if (Buffer.byteLength(body) > MAX_BODY) {
      throw new Error("Request body too large");
    }
  }
  return JSON.parse(body || "{}");
}

function secureCookie(req) {
  return process.env.NODE_ENV === "production" ||
    req.headers["x-forwarded-proto"] === "https";
}

function setSessionCookie(req, res, token) {
  const secure = secureCookie(req) ? "; Secure" : "";
  res.setHeader("Set-Cookie",
    `nexora_session=${encodeURIComponent(token)}; HttpOnly; SameSite=Strict; Path=/; Max-Age=${SESSION_DAYS * 86400}${secure}`
  );
}

function clearSessionCookie(req, res) {
  const secure = secureCookie(req) ? "; Secure" : "";
  res.setHeader("Set-Cookie",
    `nexora_session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0${secure}`
  );
}

function checkOrigin(req) {
  const origin = req.headers.origin;
  if (!origin) return true;

  try {
    return new URL(origin).host === req.headers.host;
  } catch {
    return false;
  }
}

async function initializeDatabase() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS users (
      id BIGSERIAL PRIMARY KEY,
      username VARCHAR(100) UNIQUE NOT NULL,
      password_hash TEXT NOT NULL,
      role VARCHAR(30) NOT NULL DEFAULT 'owner',
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS sessions (
      id BIGSERIAL PRIMARY KEY,
      user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      token_hash TEXT UNIQUE NOT NULL,
      expires_at TIMESTAMPTZ NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS audit_logs (
      id BIGSERIAL PRIMARY KEY,
      user_id BIGINT REFERENCES users(id) ON DELETE SET NULL,
      action VARCHAR(100) NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
  `);

  const result = await pool.query(
    "SELECT id FROM users WHERE role = 'owner' LIMIT 1"
  );

  if (result.rowCount === 0) {
    const passwordHash = await hashPassword(APP_PASSWORD);

    await pool.query(
      `INSERT INTO users (username, password_hash, role)
       VALUES ($1, $2, 'owner')
       ON CONFLICT (username) DO NOTHING`,
      [APP_USERNAME, passwordHash]
    );
  }

  await pool.query("DELETE FROM sessions WHERE expires_at < NOW()");
  console.log("NEXORA database initialized.");
}

async function getCurrentUser(req) {
  const cookies = parseCookies(req.headers.cookie);
  const token = cookies.nexora_session;

  if (!token || token.length > 200) return null;

  const result = await pool.query(
    `SELECT u.id, u.username, u.role
     FROM sessions s
     JOIN users u ON u.id = s.user_id
     WHERE s.token_hash = $1 AND s.expires_at > NOW()`,
    [hashToken(token)]
  );

  return result.rows[0] || null;
}

async function audit(userId, action) {
  await pool.query(
    "INSERT INTO audit_logs (user_id, action) VALUES ($1, $2)",
    [userId || null, action]
  );
}

function limited(ip) {
  const now = Date.now();
  const entry = loginAttempts.get(ip);

  if (!entry || now - entry.started > 15 * 60 * 1000) {
    loginAttempts.set(ip, { count: 1, started: now });
    return false;
  }

  entry.count++;
  return entry.count > 8;
}

async function handle(req, res) {
  const url = new URL(req.url, `http://${req.headers.host}`);
  const pathname = url.pathname;

  if (req.method === "GET" && pathname === "/api/health") {
    try {
      await pool.query("SELECT 1");
      return send(res, 200, {
        status: "ok",
        database: "connected",
        platform: "NEXORA CORE"
      });
    } catch {
      return send(res, 503, { status: "error", database: "unavailable" });
    }
  }

  if (req.method === "POST" && !checkOrigin(req)) {
    return send(res, 403, { error: "Invalid request origin" });
  }

  if (req.method === "POST" && pathname === "/api/auth/login") {
    const ip = req.headers["x-forwarded-for"]?.split(",")[0] ||
      req.socket.remoteAddress || "unknown";

    if (limited(ip)) {
      return send(res, 429, { error: "محاولات كثيرة. حاول لاحقاً." });
    }

    try {
      const body = await readBody(req);
      const username = String(body.username || "").trim();
      const password = String(body.password || "");

      const result = await pool.query(
        "SELECT id, username, password_hash, role FROM users WHERE username = $1",
        [username]
      );

      const user = result.rows[0];

      if (!user || !(await verifyPassword(password, user.password_hash))) {
        await audit(user?.id, "login_failed");
        return send(res, 401, { error: "اسم المستخدم أو كلمة المرور غير صحيحة" });
      }

      const token = crypto.randomBytes(32).toString("hex");
      const expires = new Date(Date.now() + SESSION_DAYS * 86400000);

      await pool.query(
        `INSERT INTO sessions (user_id, token_hash, expires_at)
         VALUES ($1, $2, $3)`,
        [user.id, hashToken(token), expires]
      );

      await audit(user.id, "login_success");
      setSessionCookie(req, res, token);

      return send(res, 200, {
        success: true,
        user: {
          username: user.username,
          role: user.role
        }
      });
    } catch (error) {
      console.error("Login error:", error.message);
      return send(res, 400, { error: "تعذر إتمام تسجيل الدخول" });
    }
  }

  if (req.method === "GET" && pathname === "/api/auth/me") {
    const user = await getCurrentUser(req);
    if (!user) return send(res, 401, { authenticated: false });

    return send(res, 200, {
      authenticated: true,
      user: {
        username: user.username,
        role: user.role
      }
    });
  }

  if (req.method === "POST" && pathname === "/api/auth/logout") {
    const cookies = parseCookies(req.headers.cookie);
    const token = cookies.nexora_session;

    if (token) {
      const result = await pool.query(
        "DELETE FROM sessions WHERE token_hash = $1 RETURNING user_id",
        [hashToken(token)]
      );
      if (result.rows[0]) await audit(result.rows[0].user_id, "logout");
    }

    clearSessionCookie(req, res);
    return send(res, 200, { success: true });
  }

  if (pathname.startsWith("/api/")) {
    return send(res, 404, { error: "API route not found" });
  }

  const requested = pathname === "/" ? "/index.html" : pathname;
  const filePath = path.resolve(PUBLIC_DIR, "." + requested);

  if (!filePath.startsWith(PUBLIC_DIR + path.sep)) {
    return send(res, 403, { error: "Forbidden" });
  }

  fs.readFile(filePath, (error, content) => {
    if (error) {
      res.writeHead(404, { "Content-Type": "text/plain; charset=utf-8" });
      return res.end("NEXORA page not found");
    }

    res.writeHead(200, {
      "Content-Type": MIME[path.extname(filePath)] || "application/octet-stream",
      "X-Content-Type-Options": "nosniff",
      "X-Frame-Options": "DENY"
    });
    res.end(content);
  });
}

const server = http.createServer((req, res) => {
  handle(req, res).catch(error => {
    console.error("Request error:", error.message);
    if (!res.headersSent) send(res, 500, { error: "Internal server error" });
    else res.end();
  });
});

async function start() {
  await initializeDatabase();

  server.listen(PORT, "0.0.0.0", () => {
    console.log(`NEXORA CORE running on port ${PORT}`);
  });
}

start().catch(error => {
  console.error("Startup failed:", error.message);
  process.exit(1);
});

process.on("SIGTERM", async () => {
  server.close();
  await pool.end();
  process.exit(0);
});
