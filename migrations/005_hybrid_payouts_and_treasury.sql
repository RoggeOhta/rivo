-- 1. Optional single-address unique-amount receiving mode on invoices (default 'derived' keeps 100% backward compatibility)
ALTER TABLE invoices ADD COLUMN address_mode TEXT NOT NULL DEFAULT 'derived';

CREATE TABLE IF NOT EXISTS treasury_amount_locks (
    network TEXT NOT NULL,
    chain TEXT NOT NULL,
    asset TEXT NOT NULL,
    deposit_address TEXT NOT NULL,
    expected_atomic TEXT NOT NULL,
    invoice_id TEXT NOT NULL,
    expires_at INTEGER NOT NULL,
    created_at INTEGER NOT NULL,
    PRIMARY KEY (network, chain, asset, deposit_address, expected_atomic)
);

CREATE INDEX IF NOT EXISTS idx_treasury_locks_expiry
    ON treasury_amount_locks (expires_at);
CREATE INDEX IF NOT EXISTS idx_treasury_locks_invoice
    ON treasury_amount_locks (invoice_id);

-- 2. Payout / Refund / Sweep intent queue (Watch-Only gateway writes intents; isolated signer executes)
CREATE TABLE IF NOT EXISTS payouts (
    id TEXT PRIMARY KEY NOT NULL,
    idempotency_key TEXT UNIQUE,
    external_id TEXT,
    invoice_id TEXT REFERENCES invoices(id) ON DELETE SET NULL,
    network TEXT NOT NULL,
    chain TEXT NOT NULL,
    asset TEXT NOT NULL,
    contract TEXT,
    decimals INTEGER NOT NULL,
    kind TEXT NOT NULL,                 -- 'refund' | 'withdrawal' | 'sweep'
    to_address TEXT NOT NULL,
    amount_atomic TEXT NOT NULL,
    status TEXT NOT NULL,               -- 'pending_approval' | 'approved' | 'leased' | 'broadcasted' | 'confirmed' | 'failed' | 'rejected' | 'cancelled'
    policy_decision TEXT,               -- 'auto_approved' | 'manual_approval_required'
    approved_by TEXT,
    approved_at INTEGER,
    rejected_reason TEXT,
    lease_owner TEXT,
    lease_token TEXT,
    lease_expires_at INTEGER,
    tx_hash TEXT,
    fee_atomic TEXT,
    error_message TEXT,
    attempts INTEGER NOT NULL DEFAULT 0,
    webhook_url TEXT,
    metadata_json TEXT,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_payouts_status
    ON payouts (network, status, created_at);
CREATE INDEX IF NOT EXISTS idx_payouts_daily_spend
    ON payouts (network, chain, asset, status, created_at);
CREATE INDEX IF NOT EXISTS idx_payouts_invoice
    ON payouts (invoice_id);
CREATE INDEX IF NOT EXISTS idx_payouts_external
    ON payouts (network, external_id);

-- 3. Generalize webhook_outbox to support both invoice_id and payout_id events
CREATE TABLE webhook_outbox_v2 (
    id TEXT PRIMARY KEY NOT NULL,
    invoice_id TEXT REFERENCES invoices(id) ON DELETE CASCADE,
    payout_id TEXT REFERENCES payouts(id) ON DELETE CASCADE,
    webhook_url TEXT NOT NULL,
    event_type TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending',
    attempts INTEGER NOT NULL DEFAULT 0,
    next_retry_at INTEGER NOT NULL,
    last_error TEXT,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);

INSERT INTO webhook_outbox_v2 (
    id, invoice_id, payout_id, webhook_url, event_type, payload_json,
    status, attempts, next_retry_at, last_error, created_at, updated_at
)
SELECT
    id, invoice_id, NULL, webhook_url, event_type, payload_json,
    status, attempts, next_retry_at, last_error, created_at, updated_at
FROM webhook_outbox;

DROP TABLE webhook_outbox;
ALTER TABLE webhook_outbox_v2 RENAME TO webhook_outbox;

CREATE INDEX IF NOT EXISTS idx_webhook_outbox_pending
    ON webhook_outbox (status, next_retry_at);
