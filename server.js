require("dotenv").config();
const express = require("express");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const path = require("path");
const crypto = require("crypto");
const { pool, initDatabase } = require("./db");

const app = express();
const PORT = Number(process.env.PORT || 3000);
const JWT_SECRET = process.env.JWT_SECRET;
if (!JWT_SECRET || JWT_SECRET.includes("REPLACE_WITH") || JWT_SECRET.length < 32) {
  console.error("Set a strong JWT_SECRET (at least 32 characters) before starting.");
  process.exit(1);
}

app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: "30kb" }));
app.use("/api/", rateLimit({ windowMs: 60_000, limit: 60, standardHeaders: true, legacyHeaders: false }));
app.use(express.static(path.join(__dirname, "public")));

const wallets = {
  BTC: { network: "Bitcoin", address: process.env.WALLET_BTC || "" },
  ETH: { network: "Ethereum", address: process.env.WALLET_EVM || "" },
  BNB: { network: "BNB Smart Chain (BEP20)", address: process.env.WALLET_EVM || "" },
  ARB: { network: "Arbitrum One", address: process.env.WALLET_EVM || "" },
  USDC_ETH: { network: "Ethereum (ERC20)", address: process.env.WALLET_EVM || "" }
};

function requireCustomer(req, res, next) {
  const token = (req.headers.authorization || "").replace(/^Bearer\s+/i, "");
  try {
    const payload = jwt.verify(token, JWT_SECRET);
    if (payload.role !== "customer" || !payload.sub) throw new Error("role");
    req.customer = payload;
    next();
  } catch {
    res.status(401).json({ error: "Please sign in to your customer account." });
  }
}

function requireAdmin(req, res, next) {
  const token = (req.headers.authorization || "").replace(/^Bearer\s+/i, "");
  try {
    const payload = jwt.verify(token, JWT_SECRET);
    if (payload.role !== "admin") throw new Error("role");
    req.admin = payload;
    next();
  } catch {
    res.status(401).json({ error: "Unauthorized" });
  }
}

// Customer accounts: passwords are hashed and never stored or returned in plaintext.
app.post("/api/customers/register", async (req, res) => {
  try {
    const email = String(req.body?.email || "").trim().toLowerCase();
    const password = req.body?.password;
    const firstName = String(req.body?.firstName || "").trim().slice(0, 80);
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || typeof password !== "string" || password.length < 10 || password.length > 200) {
      return res.status(400).json({ error: "Enter a valid email and a password of at least 10 characters." });
    }
    const id = "CU-" + crypto.randomBytes(10).toString("hex").toUpperCase();
    const hash = await bcrypt.hash(password, 12);
    await pool.query(
      "INSERT INTO customers(id,email,password_hash,first_name,created_at) VALUES($1,$2,$3,$4,$5)",
      [id, email, hash, firstName, new Date().toISOString()]
    );
    const token = jwt.sign({ role: "customer", sub: id, email }, JWT_SECRET, { expiresIn: "7d" });
    res.status(201).json({ token, customer: { id, email, firstName } });
  } catch (error) {
    if (error.code === "23505") return res.status(409).json({ error: "An account with this email already exists." });
    console.error("Registration error:", error.message);
    res.status(500).json({ error: "Could not create account." });
  }
});

app.post("/api/customers/login", async (req, res) => {
  try {
    const email = String(req.body?.email || "").trim().toLowerCase();
    const password = req.body?.password;
    const result = await pool.query("SELECT * FROM customers WHERE LOWER(email)=LOWER($1) LIMIT 1", [email]);
    const customer = result.rows[0];
    if (!customer || typeof password !== "string" || !(await bcrypt.compare(password, customer.password_hash))) {
      return res.status(401).json({ error: "Email or password is incorrect." });
    }
    const token = jwt.sign({ role: "customer", sub: customer.id, email }, JWT_SECRET, { expiresIn: "7d" });
    res.json({ token, customer: { id: customer.id, email, firstName: customer.first_name } });
  } catch (error) {
    console.error("Customer login error:", error.message);
    res.status(500).json({ error: "Could not sign in." });
  }
});

app.get("/api/customers/me", requireCustomer, async (req, res) => {
  try {
    const result = await pool.query("SELECT id,email,first_name,created_at FROM customers WHERE id=$1", [req.customer.sub]);
    if (!result.rows[0]) return res.status(404).json({ error: "Account not found." });
    res.json({ customer: result.rows[0] });
  } catch (error) {
    console.error("Customer lookup error:", error.message);
    res.status(500).json({ error: "Could not load account." });
  }
});

app.get("/api/customers/orders", requireCustomer, async (req, res) => {
  try {
    const result = await pool.query(
      "SELECT id,email,items_json,total_usd,asset,network,expected_crypto_amount,status,created_at,updated_at FROM orders WHERE LOWER(email)=LOWER($1) ORDER BY created_at DESC LIMIT 100",
      [req.customer.email]
    );
    res.json(result.rows.map(row => ({ ...row, items: JSON.parse(row.items_json) })));
  } catch (error) {
    console.error("Customer orders error:", error.message);
    res.status(500).json({ error: "Could not load orders." });
  }
});

// This count is real for this running server instance; it is not a fabricated total.
const onlineVisitors = new Map();
function cleanOnlineVisitors() {
  const cutoff = Date.now() - 90_000;
  for (const [id, seen] of onlineVisitors) if (seen < cutoff) onlineVisitors.delete(id);
}
app.post("/api/online/heartbeat", (req, res) => {
  const visitorId = String(req.body?.visitorId || "").slice(0, 80);
  if (!/^[a-zA-Z0-9_-]{12,80}$/.test(visitorId)) return res.status(400).json({ error: "Invalid visitor id." });
  onlineVisitors.set(visitorId, Date.now());
  cleanOnlineVisitors();
  res.json({ online: onlineVisitors.size, windowSeconds: 90 });
});
app.get("/api/online", (_req, res) => {
  cleanOnlineVisitors();
  res.json({ online: onlineVisitors.size, windowSeconds: 90, note: "Approximate active browser sessions on this server instance." });
});

app.get("/api/admin/products", requireAdmin, async (_req, res) => {
  try {
    const result = await pool.query("SELECT * FROM products ORDER BY category,name");
    res.json(result.rows);
  } catch (error) {
    console.error("Products list error:", error.message);
    res.status(500).json({ error: "Could not load products." });
  }
});

app.post("/api/admin/products", requireAdmin, async (req, res) => {
  try {
    const { id, name, category, priceUsd, imageUrl = "" } = req.body || {};
    if (![id, name, category].every(value => typeof value === "string" && value.trim()) ||
        !Number.isFinite(priceUsd) || priceUsd < 0 || priceUsd > 100000000 || typeof imageUrl !== "string") {
      return res.status(400).json({ error: "Invalid product details." });
    }
    const now = new Date().toISOString();
    await pool.query(`
      INSERT INTO products(id,name,category,price_usd,image_url,updated_at)
      VALUES($1,$2,$3,$4,$5,$6)
      ON CONFLICT(id) DO UPDATE SET
        name=EXCLUDED.name, category=EXCLUDED.category, price_usd=EXCLUDED.price_usd,
        image_url=EXCLUDED.image_url, active=TRUE, updated_at=EXCLUDED.updated_at
    `, [id.trim().slice(0, 80), name.trim().slice(0, 160), category.trim().slice(0, 80), priceUsd, imageUrl.slice(0, 1000), now]);
    res.json({ ok: true });
  } catch (error) {
    console.error("Product save error:", error.message);
    res.status(500).json({ error: "Could not save product." });
  }
});

app.patch("/api/admin/products/:id", requireAdmin, async (req, res) => {
  try {
    const { priceUsd, active } = req.body || {};
    if (priceUsd !== undefined && (!Number.isFinite(priceUsd) || priceUsd < 0 || priceUsd > 100000000)) {
      return res.status(400).json({ error: "Invalid price." });
    }
    if (active !== undefined && typeof active !== "boolean") return res.status(400).json({ error: "Invalid active flag." });
    const result = await pool.query(
      "UPDATE products SET price_usd=COALESCE($1,price_usd), active=COALESCE($2,active), updated_at=$3 WHERE id=$4 RETURNING id",
      [priceUsd ?? null, active ?? null, new Date().toISOString(), req.params.id]
    );
    if (!result.rowCount) return res.status(404).json({ error: "Product not found." });
    res.json({ ok: true });
  } catch (error) {
    console.error("Product update error:", error.message);
    res.status(500).json({ error: "Could not update product." });
  }
});

app.get("/api/health", async (_req, res) => {
  try {
    await pool.query("SELECT 1");
    res.json({ ok: true, service: "Crypto Luxury API", database: "postgresql_connected", payments: "monitor_required" });
  } catch (error) {
    console.error("Health check database error:", error.message);
    res.status(503).json({ ok: false, database: "unavailable" });
  }
});

app.get("/api/payment-methods", (_req, res) => {
  res.json(Object.entries(wallets).map(([asset, value]) => ({
    asset, network: value.network, address: value.address, available: Boolean(value.address)
  })));
});

const assetConfig = {
  BTC: { network: "Bitcoin", walletKey: "BTC", priceId: "bitcoin", decimals: 8 },
  ETH: { network: "Ethereum", walletKey: "ETH", priceId: "ethereum", decimals: 8 },
  BNB: { network: "BNB Smart Chain (BEP20)", walletKey: "BNB", priceId: "binancecoin", decimals: 8 },
  ARB: { network: "Arbitrum One", walletKey: "ARB", priceId: "ethereum", decimals: 8 },
  USDC: { network: "Ethereum (ERC20)", walletKey: "USDC_ETH", priceId: null, decimals: 6 }
};

function roundCrypto(value, decimals) {
  return (Math.ceil(value * (10 ** decimals)) / (10 ** decimals)).toFixed(decimals);
}

async function getUsdPrice(asset) {
  if (asset === "USDC") return 1;
  const config = assetConfig[asset];
  if (!config) throw new Error("Unsupported asset");
  const url = `https://api.coingecko.com/api/v3/simple/price?ids=${config.priceId}&vs_currencies=usd`;
  const response = await fetch(url, { headers: { accept: "application/json" }, signal: AbortSignal.timeout(10000) });
  if (!response.ok) throw new Error(`Rate provider returned ${response.status}`);
  const data = await response.json();
  const price = data?.[config.priceId]?.usd;
  if (!Number.isFinite(price) || price <= 0) throw new Error("Live exchange rate unavailable");
  return price;
}

async function createUniqueQuote({ id, asset, network, amountUsd, usdPrice, baseAmount, decimals, address, now, expires }) {
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    // Serializes quote creation by asset/network so two concurrent visitors cannot get the same amount.
    await client.query("SELECT pg_advisory_xact_lock(hashtext($1))", [`crypto-luxury:${asset}:${network}`]);
    const scale = 10 ** decimals;
    let units = Math.ceil(Number(baseAmount) * scale);
    let cryptoAmount = null;
    for (let tries = 0; tries < 10000; tries++, units++) {
      const candidate = (units / scale).toFixed(decimals);
      const quoteExists = await client.query(
        "SELECT 1 FROM quotes WHERE asset=$1 AND network=$2 AND crypto_amount=$3 AND expires_at>$4 LIMIT 1",
        [asset, network, candidate, now]
      );
      const orderExists = await client.query(
        "SELECT 1 FROM orders WHERE asset=$1 AND network=$2 AND expected_crypto_amount=$3 AND status IN ('awaiting_payment','pending_confirmation') AND quote_expires_at>$4 LIMIT 1",
        [asset, network, candidate, now]
      );
      if (!quoteExists.rowCount && !orderExists.rowCount) { cryptoAmount = candidate; break; }
    }
    if (!cryptoAmount) throw new Error("Could not reserve a unique payment amount. Try again.");
    await client.query(`
      INSERT INTO quotes(id,asset,network,amount_usd,usd_price,crypto_amount,receive_address,expires_at,created_at)
      VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)
    `, [id, asset, network, amountUsd, usdPrice, cryptoAmount, address, expires, now]);
    await client.query("COMMIT");
    return cryptoAmount;
  } catch (error) {
    await client.query("ROLLBACK").catch(() => {});
    throw error;
  } finally {
    client.release();
  }
}

app.post("/api/quotes", async (req, res) => {
  try {
    const amountUsd = Number(req.body?.amountUsd);
    const requested = String(req.body?.asset || "").toUpperCase();
    const config = assetConfig[requested];
    if (!Number.isFinite(amountUsd) || amountUsd <= 0 || amountUsd > 10000000 || !config) {
      return res.status(400).json({ error: "Invalid USD total or payment asset." });
    }
    const method = wallets[config.walletKey];
    if (!method?.address) return res.status(503).json({ error: "Receiving address is not configured." });
    const usdPrice = await getUsdPrice(requested);
    const baseAmount = requested === "USDC" ? amountUsd : amountUsd / usdPrice;
    const id = "Q-" + crypto.randomBytes(10).toString("hex").toUpperCase();
    const now = new Date().toISOString();
    const expires = new Date(Date.now() + 15 * 60 * 1000).toISOString();
    const cryptoAmount = await createUniqueQuote({
      id, asset: requested, network: config.network, amountUsd, usdPrice,
      baseAmount, decimals: config.decimals, address: method.address, now, expires
    });
    res.status(201).json({
      quoteId: id, asset: requested, network: config.network, amountUsd,
      usdPrice, cryptoAmount, address: method.address,
      expiresAt: expires, expiresInSeconds: 900,
      pricingSource: "CoinGecko spot rate; fixed for 15 minutes",
      warning: "Send the exact amount on the exact network shown. A shared wallet address is used; unique quoted amounts help identify payments but do not replace order review."
    });
  } catch (error) {
    console.error("Quote error:", error.message);
    res.status(503).json({ error: "Could not obtain a fresh crypto quote. Please retry later." });
  }
});

app.post("/api/orders", async (req, res) => {
  try {
    const { email, customer = {}, items, totalUsd, asset, quoteId } = req.body || {};
    if (typeof email !== "string" || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) ||
        !Array.isArray(items) || items.length < 1 || items.length > 30 ||
        !Number.isFinite(totalUsd) || totalUsd <= 0 || totalUsd > 10000000) {
      return res.status(400).json({ error: "Invalid order details." });
    }
    const quoteResult = await pool.query("SELECT * FROM quotes WHERE id=$1", [String(quoteId || "")]);
    const quote = quoteResult.rows[0];
    if (!quote || quote.expires_at <= new Date().toISOString()) {
      return res.status(400).json({ error: "Quote is missing or expired. Request a fresh quote." });
    }
    if (Math.abs(Number(quote.amount_usd) - totalUsd) > 0.01 || quote.asset !== String(asset || "").toUpperCase()) {
      return res.status(400).json({ error: "Order total or payment asset does not match the quote." });
    }

    const safeItems = items.map(item => ({
      name: String(item.name || "Product").slice(0, 120),
      quantity: Math.max(1, Math.min(20, Number.parseInt(item.quantity, 10) || 1)),
      unitPrice: Math.max(0, Math.min(10000000, Number(item.unitPrice) || 0))
    }));
    const itemTotal = safeItems.reduce((sum, item) => sum + item.quantity * item.unitPrice, 0);
    if (Math.abs(itemTotal - totalUsd) > 0.01) return res.status(400).json({ error: "Order items do not add up to the quoted total." });

    const safeCustomer = {
      firstName: String(customer.firstName || "").slice(0, 80),
      lastName: String(customer.lastName || "").slice(0, 80),
      country: String(customer.country || "").slice(0, 80),
      address: String(customer.address || "").slice(0, 240),
      address2: String(customer.address2 || "").slice(0, 160),
      city: String(customer.city || "").slice(0, 100),
      region: String(customer.region || "").slice(0, 100),
      postal: String(customer.postal || "").slice(0, 30),
      phone: String(customer.phone || "").slice(0, 40)
    };
    const orderId = "CL-" + crypto.randomBytes(6).toString("hex").toUpperCase();
    const now = new Date().toISOString();
    await pool.query(`
      INSERT INTO orders
      (id,email,quote_id,customer_json,items_json,total_usd,asset,network,receive_address,expected_crypto_amount,quote_usd_price,quote_expires_at,status,created_at,updated_at)
      VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15)
    `, [
      orderId, email.trim().toLowerCase().slice(0, 254), quote.id, JSON.stringify(safeCustomer), JSON.stringify(safeItems),
      totalUsd, quote.asset, quote.network, quote.receive_address, quote.crypto_amount,
      quote.usd_price, quote.expires_at, "awaiting_payment", now, now
    ]);
    res.status(201).json({
      orderId, status: "awaiting_payment",
      payment: {
        asset: quote.asset, network: quote.network, address: quote.receive_address,
        expectedCryptoAmount: quote.crypto_amount, quoteExpiresAt: quote.expires_at
      },
      notice: "Order saved. Payment is not complete until the configured network monitor observes the transfer and the required confirmations."
    });
  } catch (error) {
    if (error.code === "23505") return res.status(409).json({ error: "This quote has already been used. Request a fresh quote." });
    console.error("Order creation error:", error.message);
    res.status(500).json({ error: "Could not save this order." });
  }
});

app.post("/api/admin/login", async (req, res) => {
  try {
    const { email, password } = req.body || {};
    const configuredEmail = process.env.ADMIN_EMAIL;
    const hash = process.env.ADMIN_PASSWORD_HASH;
    if (!configuredEmail || !hash || hash.includes("REPLACE_WITH") ||
        String(email || "").toLowerCase() !== configuredEmail.toLowerCase() || typeof password !== "string" ||
        !(await bcrypt.compare(password, hash))) {
      return res.status(401).json({ error: "Invalid credentials or admin credentials not configured." });
    }
    const token = jwt.sign({ role: "admin", email: configuredEmail }, JWT_SECRET, { expiresIn: "4h" });
    res.json({ token, expiresIn: 14400 });
  } catch (error) {
    console.error("Admin login error:", error.message);
    res.status(500).json({ error: "Could not sign in." });
  }
});

app.get("/api/admin/payments", requireAdmin, async (_req, res) => {
  try {
    const result = await pool.query("SELECT * FROM payment_events ORDER BY detected_at DESC LIMIT 1000");
    res.json(result.rows);
  } catch (error) {
    console.error("Admin payments error:", error.message);
    res.status(500).json({ error: "Could not load payments." });
  }
});

app.get("/api/admin/monitor", requireAdmin, async (_req, res) => {
  try {
    const result = await pool.query("SELECT key,value FROM monitor_state");
    res.json(Object.fromEntries(result.rows.map(row => [row.key, row.value])));
  } catch (error) {
    console.error("Admin monitor error:", error.message);
    res.status(500).json({ error: "Could not load monitor status." });
  }
});

app.get("/api/admin/orders", requireAdmin, async (_req, res) => {
  try {
    const result = await pool.query("SELECT * FROM orders ORDER BY created_at DESC LIMIT 500");
    res.json(result.rows.map(row => ({
      ...row,
      customer: JSON.parse(row.customer_json),
      items: JSON.parse(row.items_json)
    })));
  } catch (error) {
    console.error("Admin orders error:", error.message);
    res.status(500).json({ error: "Could not load orders." });
  }
});

app.patch("/api/admin/orders/:id/status", requireAdmin, async (req, res) => {
  try {
    const allowed = ["awaiting_payment", "pending_confirmation", "underpaid", "paid", "cancelled", "expired", "review"];
    const { status, txid } = req.body || {};
    if (!allowed.includes(status)) return res.status(400).json({ error: "Invalid status." });
    const result = await pool.query(
      "UPDATE orders SET status=$1, txid=$2, updated_at=$3 WHERE id=$4 RETURNING id",
      [status, typeof txid === "string" ? txid.slice(0, 160) : null, new Date().toISOString(), req.params.id]
    );
    if (!result.rowCount) return res.status(404).json({ error: "Order not found." });
    res.json({ ok: true, orderId: req.params.id, status });
  } catch (error) {
    console.error("Admin order update error:", error.message);
    res.status(500).json({ error: "Could not update order." });
  }
});

app.get("/admin", (_req, res) => {
  res.type("html").send(`<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>Crypto Luxury Admin</title><style>body{background:#090909;color:#eee;font:15px Arial;margin:30px}input,button{padding:12px;margin:6px;background:#222;color:white;border:1px solid #555;border-radius:6px}button{background:#f90;color:#111;font-weight:bold}pre{white-space:pre-wrap;overflow-wrap:anywhere}</style></head><body><h1>Crypto Luxury — Admin</h1><p>ورود مدیر</p><input id="email" placeholder="Admin email"><input id="password" type="password" placeholder="Password"><button onclick="login()">Login</button> <button onclick="loadOrders()">Refresh orders</button> <button onclick="loadPayments()">Incoming payments</button><pre id="out">PostgreSQL stores customers, orders, quotes and payment-monitor records persistently. Run the separate monitor worker to scan configured networks.</pre><script>let token='';async function login(){let r=await fetch('/api/admin/login',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({email:email.value,password:password.value})});let d=await r.json();if(!r.ok){out.textContent=JSON.stringify(d);return}token=d.token;loadOrders()}async function loadOrders(){let r=await fetch('/api/admin/orders',{headers:{Authorization:'Bearer '+token}});out.textContent=JSON.stringify(await r.json(),null,2)}async function loadPayments(){let r=await fetch('/api/admin/payments',{headers:{Authorization:'Bearer '+token}});out.textContent=JSON.stringify(await r.json(),null,2)}</script></body></html>`);
});

async function start() {
  try {
    await initDatabase();
    const server = app.listen(PORT, () => console.log(`Crypto Luxury server listening on port ${PORT} (PostgreSQL connected)`));
    const shutdown = async () => {
      server.close(async () => {
        await pool.end();
        process.exit(0);
      });
    };
    process.on("SIGTERM", shutdown);
    process.on("SIGINT", shutdown);
  } catch (error) {
    console.error("Could not initialize PostgreSQL:", error.message);
    process.exit(1);
  }
}

start();
