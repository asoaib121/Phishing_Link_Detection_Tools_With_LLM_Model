/**
 * SQLite persistence for CyberShield scan history, blacklist, and chat logs.
 */

const fs = require("fs");
const path = require("path");

const DB_DIR = path.join(__dirname, "data");
const DB_PATH = path.join(DB_DIR, "cybershield.db");

let db = null;

function getDb() {
  if (db) return db;

  fs.mkdirSync(DB_DIR, { recursive: true });

  const Database = require("better-sqlite3");
  db = new Database(DB_PATH);
  db.pragma("journal_mode = WAL");
  db.pragma("foreign_keys = ON");

  db.exec(`
    CREATE TABLE IF NOT EXISTS scans (
      id TEXT PRIMARY KEY,
      scan_type TEXT,
      category TEXT,
      prediction TEXT,
      score INTEGER,
      risk_score INTEGER,
      level TEXT,
      confidence REAL,
      is_phishing INTEGER DEFAULT 0,
      payload TEXT NOT NULL,
      created_at TEXT NOT NULL DEFAULT (datetime('now'))
    );

    CREATE INDEX IF NOT EXISTS idx_scans_created_at ON scans(created_at DESC);
    CREATE INDEX IF NOT EXISTS idx_scans_prediction ON scans(prediction);

    CREATE TABLE IF NOT EXISTS blacklist_domains (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      domain TEXT UNIQUE NOT NULL,
      reason TEXT,
      created_at TEXT NOT NULL DEFAULT (datetime('now'))
    );

    CREATE TABLE IF NOT EXISTS chat_messages (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      scan_id TEXT,
      role TEXT NOT NULL,
      content TEXT NOT NULL,
      source TEXT,
      created_at TEXT NOT NULL DEFAULT (datetime('now'))
    );

    CREATE INDEX IF NOT EXISTS idx_chat_scan_id ON chat_messages(scan_id);
  `);

  seedBlacklist();
  return db;
}

function seedBlacklist() {
  const defaults = [
    ["phish-bank-login.com", "Known phishing kit"],
    ["verify-wallet-security.net", "Crypto wallet lure"],
    ["urgent-reset-account.io", "Credential harvesting"],
  ];
  const insert = db.prepare(
    "INSERT OR IGNORE INTO blacklist_domains (domain, reason) VALUES (?, ?)"
  );
  const tx = db.transaction((rows) => {
    rows.forEach(([domain, reason]) => insert.run(domain, reason));
  });
  tx(defaults);
}

function saveScan(scan) {
  const conn = getDb();
  if (!scan.id) scan.id = require("crypto").randomUUID();
  if (!scan.createdAt) scan.createdAt = new Date().toISOString();

  conn.prepare(
    `INSERT OR REPLACE INTO scans
      (id, scan_type, category, prediction, score, risk_score, level, confidence, is_phishing, payload, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
  ).run(
    scan.id,
    scan.scanType || null,
    scan.category || null,
    scan.prediction || null,
    scan.score ?? scan.risk_score ?? null,
    scan.risk_score ?? scan.score ?? null,
    scan.level || null,
    scan.confidence ?? null,
    scan.is_phishing ? 1 : 0,
    JSON.stringify(scan),
    scan.createdAt
  );

  return scan;
}

function findScanById(scanId) {
  if (!scanId) return null;
  const row = getDb()
    .prepare("SELECT payload FROM scans WHERE id = ?")
    .get(String(scanId));
  if (!row) return null;
  try {
    return JSON.parse(row.payload);
  } catch (_e) {
    return null;
  }
}

function getRecentScans(limit = 80) {
  const rows = getDb()
    .prepare("SELECT payload FROM scans ORDER BY datetime(created_at) DESC LIMIT ?")
    .all(Math.min(Number(limit) || 80, 500));
  return rows
    .map((row) => {
      try {
        return JSON.parse(row.payload);
      } catch (_e) {
        return null;
      }
    })
    .filter(Boolean);
}

function getDashboardStats() {
  const conn = getDb();
  const total = conn.prepare("SELECT COUNT(*) AS n FROM scans").get().n;
  const phishing = conn
    .prepare("SELECT COUNT(*) AS n FROM scans WHERE prediction = 'Phishing'")
    .get().n;
  const legitimate = total - phishing;
  const phishingRate = total ? Math.round((phishing / total) * 100) : 0;
  const legitimateRate = total ? Math.round((legitimate / total) * 100) : 0;

  const trendRows = conn
    .prepare(
      `SELECT date(created_at) AS day, AVG(COALESCE(risk_score, score)) AS avg_risk, COUNT(*) AS cnt
       FROM scans
       GROUP BY date(created_at)
       ORDER BY day DESC
       LIMIT 7`
    )
    .all()
    .reverse();

  const riskTrend = trendRows.map((row) => ({
    date: row.day,
    avgRisk: Math.round(row.avg_risk || 0),
  }));

  return { totalScans: total, phishingRate, legitimateRate, riskTrend };
}

function getBlacklist() {
  return getDb()
    .prepare("SELECT domain FROM blacklist_domains ORDER BY domain")
    .all()
    .map((row) => row.domain);
}

function saveChatMessage({ scanId, role, content, source }) {
  getDb()
    .prepare(
      "INSERT INTO chat_messages (scan_id, role, content, source) VALUES (?, ?, ?, ?)"
    )
    .run(scanId || null, role, String(content).slice(0, 12000), source || null);
}

function closeDb() {
  if (db) {
    db.close();
    db = null;
  }
}

module.exports = {
  getDb,
  saveScan,
  findScanById,
  getRecentScans,
  getDashboardStats,
  getBlacklist,
  saveChatMessage,
  closeDb,
  DB_PATH,
};
