require("dotenv").config();
const { JsonRpcProvider, Interface, getAddress, formatUnits } = require("ethers");
const { pool, initDatabase } = require("./db");

const WALLET = (process.env.WALLET_EVM || "").toLowerCase();
const BTC_ADDRESS = process.env.WALLET_BTC || "";
const BTC_API = (process.env.BTC_API_BASE || "https://mempool.space/api").replace(/\/$/, "");
const INTERVAL = Math.max(15000, Number(process.env.MONITOR_INTERVAL_MS || 30000));
const EVM_CONFIRMATIONS = Math.max(1, Number(process.env.EVM_CONFIRMATIONS || 12));
const BTC_CONFIRMATIONS = Math.max(1, Number(process.env.BTC_CONFIRMATIONS || 2));
const TRANSFER_IFACE = new Interface(["event Transfer(address indexed from,address indexed to,uint256 value)"]);

const chains = [
  { key: "eth", name: "Ethereum", asset: "ETH", rpc: process.env.ETH_RPC_URL, start: process.env.MONITOR_START_BLOCK_ETH },
  { key: "bsc", name: "BNB Smart Chain", asset: "BNB", rpc: process.env.BSC_RPC_URL, start: process.env.MONITOR_START_BLOCK_BSC },
  { key: "arb", name: "Arbitrum One", asset: "ETH", rpc: process.env.ARB_RPC_URL, start: process.env.MONITOR_START_BLOCK_ARB }
].filter(chain => chain.rpc);

const tokens = [{
  key: "usdc_eth", chain: "eth", name: "USDC", decimals: 6,
  address: "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48"
}];

async function stateGet(key, fallback) {
  const result = await pool.query("SELECT value FROM monitor_state WHERE key=$1", [key]);
  return result.rows[0] ? result.rows[0].value : String(fallback);
}

async function stateSet(key, value) {
  await pool.query(
    "INSERT INTO monitor_state(key,value) VALUES($1,$2) ON CONFLICT(key) DO UPDATE SET value=EXCLUDED.value",
    [key, String(value)]
  );
}

async function recordEvent({ key, chain, asset, txid, logIndex = -1, from, to, amount, confirmations = 0, blockNumber = null, raw }) {
  const detectedAt = new Date().toISOString();
  await pool.query(`
    INSERT INTO payment_events
      (event_key,chain,asset,txid,log_index,from_address,to_address,amount,confirmations,block_number,status,detected_at,raw_json)
    VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,'unmatched',$11,$12)
    ON CONFLICT(event_key) DO NOTHING
  `, [key, chain, asset, txid, logIndex, from || null, to, String(amount), confirmations, blockNumber, detectedAt, JSON.stringify(raw || {})]);
  await pool.query("UPDATE payment_events SET confirmations=$1, block_number=$2 WHERE event_key=$3", [confirmations, blockNumber, key]);
}

async function getJson(url) {
  const response = await fetch(url, {
    headers: { accept: "application/json", "user-agent": "CryptoLuxuryPaymentMonitor/1.0" },
    signal: AbortSignal.timeout(20000)
  });
  if (!response.ok) throw new Error(`HTTP ${response.status} for ${url}`);
  return response.json();
}

async function scanBitcoin() {
  if (!BTC_ADDRESS) return;
  const [transactions, tip] = await Promise.all([
    getJson(`${BTC_API}/address/${encodeURIComponent(BTC_ADDRESS)}/txs`),
    getJson(`${BTC_API}/blocks/tip/height`)
  ]);
  for (const transaction of transactions) {
    const status = transaction.status || {};
    const confirmations = status.confirmed ? Math.max(0, Number(tip) - Number(status.block_height) + 1) : 0;
    const outputs = (transaction.vout || []).map((output, index) => ({ ...output, index }))
      .filter(output => output.scriptpubkey_address === BTC_ADDRESS);
    for (const output of outputs) {
      const key = `btc:${transaction.txid}:${output.index}`;
      await recordEvent({
        key, chain: "Bitcoin", asset: "BTC", txid: transaction.txid, logIndex: output.index,
        from: null, to: BTC_ADDRESS, amount: (Number(output.value) / 1e8).toFixed(8),
        confirmations, blockNumber: status.block_height || null, raw: { output, status }
      });
      await pool.query("UPDATE payment_events SET status=$1 WHERE event_key=$2", [
        confirmations >= BTC_CONFIRMATIONS ? "confirmed" : "unmatched", key
      ]);
    }
  }
}

async function scanEvmNative(chain) {
  const provider = new JsonRpcProvider(chain.rpc);
  const network = await provider.getNetwork();
  const expected = chain.key === "eth" ? 1n : chain.key === "bsc" ? 56n : 42161n;
  if (network.chainId !== expected) throw new Error(`${chain.name} RPC returned wrong chain ID ${network.chainId}`);
  const tip = await provider.getBlockNumber();
  const stateKey = `last_${chain.key}_block`;
  const configuredStart = Number(chain.start || Math.max(0, tip - 500));
  let fromBlock = Number(await stateGet(stateKey, configuredStart));
  if (fromBlock > tip) fromBlock = tip;
  const toBlock = Math.min(tip, fromBlock + 99);
  if (fromBlock <= toBlock) {
    for (let blockNumber = fromBlock; blockNumber <= toBlock; blockNumber++) {
      const block = await provider.getBlock(blockNumber, true);
      if (!block) continue;
      for (const tx of block.prefetchedTransactions || []) {
        if (tx.to && tx.to.toLowerCase() === WALLET && tx.value > 0n) {
          const confirmations = tip - blockNumber + 1;
          const eventKey = `${chain.key}:${tx.hash}:native`;
          await recordEvent({
            key: eventKey, chain: chain.name, asset: chain.asset, txid: tx.hash,
            from: tx.from, to: tx.to, amount: formatUnits(tx.value, 18),
            confirmations, blockNumber, raw: { valueWei: tx.value.toString() }
          });
          if (confirmations >= EVM_CONFIRMATIONS) {
            await pool.query("UPDATE payment_events SET status='confirmed' WHERE event_key=$1", [eventKey]);
          }
        }
      }
    }
    await stateSet(stateKey, toBlock + 1);
  }

  const existing = await pool.query(
    "SELECT event_key,block_number FROM payment_events WHERE chain=$1 AND block_number IS NOT NULL AND status<>'orphaned'",
    [chain.name]
  );
  for (const row of existing.rows) {
    const confirmations = Math.max(0, tip - Number(row.block_number) + 1);
    await pool.query("UPDATE payment_events SET confirmations=$1, status=$2 WHERE event_key=$3", [
      confirmations, confirmations >= EVM_CONFIRMATIONS ? "confirmed" : "unmatched", row.event_key
    ]);
  }
}

async function scanEvmToken(token) {
  const chain = chains.find(item => item.key === token.chain);
  if (!chain) return;
  const provider = new JsonRpcProvider(chain.rpc);
  const network = await provider.getNetwork();
  if (network.chainId !== 1n) throw new Error("USDC Ethereum RPC returned wrong chain ID");
  const tip = await provider.getBlockNumber();
  const stateKey = `last_${token.key}_block`;
  const configuredStart = Number(process.env.MONITOR_START_BLOCK_ETH || Math.max(0, tip - 500));
  let fromBlock = Number(await stateGet(stateKey, configuredStart));
  if (fromBlock > tip) fromBlock = tip;
  const toBlock = Math.min(tip, fromBlock + 1999);
  if (fromBlock > toBlock) return;

  const topicTo = "0x" + WALLET.slice(2).padStart(64, "0");
  const logs = await provider.getLogs({
    address: token.address,
    topics: [TRANSFER_IFACE.getEvent("Transfer").topicHash, null, topicTo],
    fromBlock, toBlock
  });
  for (const log of logs) {
    const parsed = TRANSFER_IFACE.parseLog(log);
    const confirmations = tip - log.blockNumber + 1;
    const eventKey = `${token.key}:${log.transactionHash}:${log.index}`;
    await recordEvent({
      key: eventKey, chain: "Ethereum", asset: "USDC", txid: log.transactionHash,
      logIndex: log.index, from: parsed.args.from, to: parsed.args.to,
      amount: formatUnits(parsed.args.value, token.decimals), confirmations,
      blockNumber: log.blockNumber, raw: { token: token.address, data: log.data }
    });
    if (confirmations >= EVM_CONFIRMATIONS) {
      await pool.query("UPDATE payment_events SET status='confirmed' WHERE event_key=$1", [eventKey]);
    }
  }
  await stateSet(stateKey, toBlock + 1);
}

async function reconcilePayments() {
  const candidates = await pool.query(
    "SELECT * FROM payment_events WHERE status IN ('unmatched','confirmed') ORDER BY detected_at ASC"
  );
  for (const event of candidates.rows) {
    const network = event.asset === "BNB" ? "BNB Smart Chain (BEP20)"
      : event.asset === "USDC" ? "Ethereum (ERC20)" : event.chain;
    const orderResult = await pool.query(`
      SELECT * FROM orders
      WHERE status IN ('awaiting_payment','pending_confirmation')
        AND asset=$1 AND network=$2 AND LOWER(receive_address)=LOWER($3)
        AND quote_expires_at IS NOT NULL
        AND created_at <= $4 AND quote_expires_at >= $4
      ORDER BY created_at ASC
    `, [event.asset, network, event.to_address, event.detected_at]);
    const amount = Number(event.amount);
    const matches = orderResult.rows.filter(order => {
      const expected = Number(order.expected_crypto_amount);
      if (!Number.isFinite(expected) || !Number.isFinite(amount)) return false;
      const tolerance = event.asset === "USDC" ? 0.000001 : 0.00000001;
      return Math.abs(expected - amount) <= tolerance;
    });
    // Do not automatically assign a transfer when more than one order could match it.
    if (matches.length !== 1) continue;
    const order = matches[0];
    const requiredConfirmations = event.chain === "Bitcoin" ? BTC_CONFIRMATIONS : EVM_CONFIRMATIONS;
    if (event.status === "confirmed" && Number(event.confirmations) >= requiredConfirmations) {
      await pool.query(
        "UPDATE orders SET status='paid', txid=$1, updated_at=$2 WHERE id=$3 AND status IN ('awaiting_payment','pending_confirmation')",
        [event.txid, new Date().toISOString(), order.id]
      );
      await pool.query("UPDATE payment_events SET status='matched' WHERE event_key=$1", [event.event_key]);
    } else {
      await pool.query(
        "UPDATE orders SET status='pending_confirmation', txid=$1, updated_at=$2 WHERE id=$3 AND status='awaiting_payment'",
        [event.txid, new Date().toISOString(), order.id]
      );
    }
  }
}

let isRunning = false;
async function loop() {
  if (isRunning) return;
  isRunning = true;
  try {
    const tasks = [];
    if (BTC_ADDRESS) tasks.push(["Bitcoin", scanBitcoin]);
    for (const chain of chains) tasks.push([chain.name, () => scanEvmNative(chain)]);
    for (const token of tokens) if (chains.some(chain => chain.key === token.chain)) tasks.push([token.name, () => scanEvmToken(token)]);
    for (const [name, task] of tasks) {
      try {
        await task();
        await stateSet(`health_${name}`, `ok ${new Date().toISOString()}`);
      } catch (error) {
        console.error(`[${name}]`, error.message);
        await stateSet(`health_${name}`, `error ${new Date().toISOString()}: ${error.message}`);
      }
    }
    try { await reconcilePayments(); } catch (error) { console.error("[reconcile]", error.message); }
  } finally {
    isRunning = false;
  }
}

async function start() {
  if (!WALLET || !/^0x[0-9a-f]{40}$/i.test(WALLET)) {
    console.error("WALLET_EVM must be a valid public EVM address.");
    process.exit(1);
  }
  try { getAddress(WALLET); } catch {
    console.error("Invalid EVM wallet address.");
    process.exit(1);
  }
  try {
    await initDatabase();
    console.log("Crypto Luxury PostgreSQL chain monitor started. Configure RPCs and test transfers before relying on payment matching.");
    await loop();
    const timer = setInterval(() => loop().catch(error => console.error("Monitor loop error:", error.message)), INTERVAL);
    const shutdown = async () => {
      clearInterval(timer);
      await pool.end();
      process.exit(0);
    };
    process.on("SIGTERM", shutdown);
    process.on("SIGINT", shutdown);
  } catch (error) {
    console.error("Could not start monitor:", error.message);
    await pool.end().catch(() => {});
    process.exit(1);
  }
}

start();
