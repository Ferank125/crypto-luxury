require("dotenv").config();
const { Pool } = require("pg");

if (!process.env.DATABASE_URL) {
  console.error("DATABASE_URL is required. Add the connection URL for your managed PostgreSQL database.");
  process.exit(1);
}

const sslSetting = String(process.env.PGSSL || "require").toLowerCase();
const ssl = sslSetting === "disable" ? false
  : sslSetting === "require" ? { rejectUnauthorized: true }
  : undefined;

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl,
  max: Math.max(2, Number(process.env.DB_POOL_MAX || 10)),
  idleTimeoutMillis: 30000,
  connectionTimeoutMillis: Math.max(3000, Number(process.env.DB_CONNECT_TIMEOUT_MS || 10000))
});

pool.on("error", (error) => {
  console.error("Unexpected PostgreSQL pool error:", error.message);
});

async function initDatabase() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS orders (
      id TEXT PRIMARY KEY,
      email TEXT NOT NULL,
      quote_id TEXT,
      customer_json TEXT NOT NULL,
      items_json TEXT NOT NULL,
      total_usd DOUBLE PRECISION NOT NULL CHECK (total_usd > 0),
      asset TEXT NOT NULL,
      network TEXT NOT NULL,
      receive_address TEXT NOT NULL,
      expected_crypto_amount TEXT,
      quote_usd_price DOUBLE PRECISION,
      quote_expires_at TEXT,
      status TEXT NOT NULL DEFAULT 'awaiting_payment',
      txid TEXT,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_orders_created ON orders(created_at DESC);
    CREATE INDEX IF NOT EXISTS idx_orders_payment_match ON orders(asset, network, status, expected_crypto_amount);

    CREATE TABLE IF NOT EXISTS quotes (
      id TEXT PRIMARY KEY,
      asset TEXT NOT NULL,
      network TEXT NOT NULL,
      amount_usd DOUBLE PRECISION NOT NULL,
      usd_price DOUBLE PRECISION NOT NULL,
      crypto_amount TEXT NOT NULL,
      receive_address TEXT NOT NULL,
      expires_at TEXT NOT NULL,
      created_at TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_quotes_active_lookup ON quotes(asset, network, crypto_amount, expires_at);

    CREATE TABLE IF NOT EXISTS payment_events (
      event_key TEXT PRIMARY KEY,
      chain TEXT NOT NULL,
      asset TEXT NOT NULL,
      txid TEXT NOT NULL,
      log_index INTEGER NOT NULL DEFAULT -1,
      from_address TEXT,
      to_address TEXT NOT NULL,
      amount TEXT NOT NULL,
      confirmations INTEGER NOT NULL DEFAULT 0,
      block_number BIGINT,
      status TEXT NOT NULL DEFAULT 'unmatched',
      detected_at TEXT NOT NULL,
      raw_json TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_payment_events_detected ON payment_events(detected_at DESC);
    CREATE INDEX IF NOT EXISTS idx_payment_events_match ON payment_events(status, asset, to_address);

    CREATE TABLE IF NOT EXISTS monitor_state (
      key TEXT PRIMARY KEY,
      value TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS customers (
      id TEXT PRIMARY KEY,
      email TEXT NOT NULL,
      password_hash TEXT NOT NULL,
      first_name TEXT NOT NULL DEFAULT '',
      created_at TEXT NOT NULL
    );
    CREATE UNIQUE INDEX IF NOT EXISTS idx_customers_email_lower ON customers (LOWER(email));

    CREATE TABLE IF NOT EXISTS products (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      category TEXT NOT NULL,
      price_usd DOUBLE PRECISION NOT NULL CHECK (price_usd >= 0),
      image_url TEXT NOT NULL DEFAULT '',
      active BOOLEAN NOT NULL DEFAULT TRUE,
      updated_at TEXT NOT NULL
    );

    ALTER TABLE orders ADD COLUMN IF NOT EXISTS quote_id TEXT;
    CREATE UNIQUE INDEX IF NOT EXISTS idx_orders_quote_id ON orders(quote_id) WHERE quote_id IS NOT NULL;
    ALTER TABLE orders ADD COLUMN IF NOT EXISTS expected_crypto_amount TEXT;
    ALTER TABLE orders ADD COLUMN IF NOT EXISTS quote_usd_price DOUBLE PRECISION;
    ALTER TABLE orders ADD COLUMN IF NOT EXISTS quote_expires_at TEXT;
  `);
  await pool.query("SELECT 1");
}

module.exports = { pool, initDatabase };
