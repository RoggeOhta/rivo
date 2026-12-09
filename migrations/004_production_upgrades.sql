-- 1. Exception resolution tracking columns on invoices
ALTER TABLE invoices ADD COLUMN resolved_at INTEGER;
ALTER TABLE invoices ADD COLUMN resolved_note TEXT;
ALTER TABLE invoices ADD COLUMN refund_tx_hash TEXT;

-- 2. Audited operator & lifecycle action log
CREATE TABLE IF NOT EXISTS audit_logs (
    id TEXT PRIMARY KEY NOT NULL,
    invoice_id TEXT,
    action TEXT NOT NULL,
    details_json TEXT,
    created_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_audit_logs_created
    ON audit_logs (created_at DESC);

-- 3. Multi-chain Checkout Sessions (thin front layer before Invoice creation)
CREATE TABLE IF NOT EXISTS checkout_sessions (
    id TEXT PRIMARY KEY NOT NULL,
    idempotency_key TEXT UNIQUE,
    external_id TEXT,
    network TEXT NOT NULL,
    fiat_currency TEXT NOT NULL,
    fiat_amount TEXT NOT NULL,
    allowed_chains_json TEXT,
    allowed_assets_json TEXT,
    webhook_url TEXT,
    return_url TEXT,
    metadata_json TEXT,
    invoice_id TEXT REFERENCES invoices(id),
    expires_at INTEGER NOT NULL,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_checkout_sessions_external
    ON checkout_sessions (network, external_id);

-- 4. Unify EVM derivation counter namespace ('evm') so ETH/BSC/Base/Arbitrum/Polygon never collide on derivation_index
INSERT OR IGNORE INTO derivation_counters (chain, network, last_index)
SELECT 'evm', network, MAX(last_index)
FROM derivation_counters
WHERE chain IN ('eth', 'bsc', 'base', 'arbitrum', 'polygon')
GROUP BY network;
