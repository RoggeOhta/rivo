-- 1. Invoices master table
CREATE TABLE IF NOT EXISTS invoices (
    id TEXT PRIMARY KEY NOT NULL,
    idempotency_key TEXT UNIQUE,
    external_id TEXT,
    network TEXT NOT NULL,           -- 'testnet' | 'mainnet'
    chain TEXT NOT NULL,             -- 'eth' | 'tron' | 'sol' | 'xmr'
    asset TEXT NOT NULL,             -- 'ETH', 'USDT', 'TRX', 'SOL', 'USDC', 'XMR'
    contract TEXT,                   -- ERC-20 / TRC-20 contract or SPL mint; NULL for native coins
    decimals INTEGER NOT NULL,
    fiat_currency TEXT,              -- e.g. 'USD'; NULL when crypto amount is specified directly
    fiat_amount TEXT,                -- Decimal string
    locked_rate TEXT,                -- Locked exchange rate (1 asset = ? fiat)
    expected_atomic TEXT NOT NULL,   -- u128 decimal string to avoid SQLite i64 overflow
    received_atomic TEXT NOT NULL DEFAULT '0',
    confirmed_atomic TEXT NOT NULL DEFAULT '0',
    deposit_address TEXT NOT NULL,
    watch_address TEXT NOT NULL,     -- Actual on-chain watched address (ATA for SOL SPL derived mode)
    payment_ref TEXT,                -- Solana Pay reference public key
    payment_uri TEXT NOT NULL,       -- Standard payment URI (for frontend QR code rendering)
    sol_mode TEXT,                   -- 'reference' | 'derived'
    derivation_index INTEGER,        -- HD derivation index / XMR subaddress minor index / SOL pool index
    required_confirmations INTEGER NOT NULL,
    current_confirmations INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL,            -- pending | detected | confirming | paid | underpaid | expired | late_paid
    webhook_url TEXT,
    expires_at INTEGER NOT NULL,     -- Unix timestamp (seconds)
    watch_until INTEGER NOT NULL,    -- Post-expiry grace window deadline
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_invoices_watch
    ON invoices (network, status, watch_until);
CREATE INDEX IF NOT EXISTS idx_invoices_chain_active
    ON invoices (network, chain, status);

-- 2. Observed on-chain payments (strictly idempotent)
CREATE TABLE IF NOT EXISTS payments (
    id TEXT PRIMARY KEY NOT NULL,
    invoice_id TEXT NOT NULL REFERENCES invoices(id) ON DELETE CASCADE,
    chain TEXT NOT NULL,
    network TEXT NOT NULL,
    tx_hash TEXT NOT NULL,
    output_index INTEGER NOT NULL,
    amount_atomic TEXT NOT NULL,
    block_height INTEGER,
    block_hash TEXT,
    confirmations INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL,            -- 'detected' | 'confirming' | 'confirmed' | 'reorged'
    observed_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    UNIQUE(chain, network, tx_hash, output_index)
);

CREATE INDEX IF NOT EXISTS idx_payments_invoice
    ON payments (invoice_id);

-- 3. Transactional Webhook Outbox
CREATE TABLE IF NOT EXISTS webhook_outbox (
    id TEXT PRIMARY KEY NOT NULL,
    invoice_id TEXT NOT NULL REFERENCES invoices(id) ON DELETE CASCADE,
    webhook_url TEXT NOT NULL,
    event_type TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending', -- 'pending' | 'delivered' | 'dead_letter'
    attempts INTEGER NOT NULL DEFAULT 0,
    next_retry_at INTEGER NOT NULL,
    last_error TEXT,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_webhook_outbox_pending
    ON webhook_outbox (status, next_retry_at);

-- 4. Offline pre-generated Solana watch-only public-key pool (for derived mode, zero private keys)
CREATE TABLE IF NOT EXISTS sol_address_pool (
    address TEXT PRIMARY KEY NOT NULL,
    network TEXT NOT NULL,
    derivation_index INTEGER NOT NULL,
    assigned_invoice_id TEXT,
    created_at INTEGER NOT NULL,
    UNIQUE(network, derivation_index)
);

CREATE INDEX IF NOT EXISTS idx_sol_pool_free
    ON sol_address_pool (network, assigned_invoice_id, derivation_index);
