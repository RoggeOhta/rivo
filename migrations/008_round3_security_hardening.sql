-- 1. Scope idempotency_key uniqueness per network on invoices, checkout_sessions, and payouts
--    (run_migrations disables PRAGMA foreign_keys before BEGIN IMMEDIATE, runs PRAGMA foreign_key_check,
--    and restores PRAGMA foreign_keys = ON before returning).

CREATE TABLE invoices_v2 (
    id TEXT PRIMARY KEY NOT NULL,
    idempotency_key TEXT,
    external_id TEXT,
    network TEXT NOT NULL,
    chain TEXT NOT NULL,
    asset TEXT NOT NULL,
    contract TEXT,
    decimals INTEGER NOT NULL,
    fiat_currency TEXT,
    fiat_amount TEXT,
    locked_rate TEXT,
    expected_atomic TEXT NOT NULL,
    received_atomic TEXT NOT NULL DEFAULT '0',
    confirmed_atomic TEXT NOT NULL DEFAULT '0',
    deposit_address TEXT NOT NULL,
    watch_address TEXT NOT NULL,
    payment_ref TEXT,
    payment_uri TEXT NOT NULL,
    sol_mode TEXT,
    derivation_index INTEGER,
    required_confirmations INTEGER NOT NULL,
    current_confirmations INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL,
    webhook_url TEXT,
    expires_at INTEGER NOT NULL,
    watch_until INTEGER NOT NULL,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    return_url TEXT,
    metadata_json TEXT,
    resolved_at INTEGER,
    resolved_note TEXT,
    refund_tx_hash TEXT,
    address_mode TEXT NOT NULL DEFAULT 'derived',
    cancelled_at INTEGER,
    UNIQUE(network, idempotency_key)
);

INSERT INTO invoices_v2 (
    id, idempotency_key, external_id, network, chain, asset, contract, decimals,
    fiat_currency, fiat_amount, locked_rate, expected_atomic, received_atomic, confirmed_atomic,
    deposit_address, watch_address, payment_ref, payment_uri, sol_mode, derivation_index,
    required_confirmations, current_confirmations, status, webhook_url, expires_at, watch_until,
    created_at, updated_at, return_url, metadata_json, resolved_at, resolved_note, refund_tx_hash,
    address_mode, cancelled_at
)
SELECT
    id, idempotency_key, external_id, network, chain, asset, contract, decimals,
    fiat_currency, fiat_amount, locked_rate, expected_atomic, received_atomic, confirmed_atomic,
    deposit_address, watch_address, payment_ref, payment_uri, sol_mode, derivation_index,
    required_confirmations, current_confirmations, status, webhook_url, expires_at, watch_until,
    created_at, updated_at, return_url, metadata_json, resolved_at, resolved_note, refund_tx_hash,
    address_mode, cancelled_at
FROM invoices;

DROP TABLE invoices;
ALTER TABLE invoices_v2 RENAME TO invoices;

CREATE INDEX IF NOT EXISTS idx_invoices_watch
    ON invoices (network, status, watch_until);
CREATE INDEX IF NOT EXISTS idx_invoices_chain_active
    ON invoices (network, chain, status);
CREATE INDEX IF NOT EXISTS idx_invoices_external_id
    ON invoices (network, external_id);
CREATE UNIQUE INDEX IF NOT EXISTS idx_invoices_unique_derivation
    ON invoices (network, chain, derivation_index)
    WHERE derivation_index IS NOT NULL;
-- Partial index enabling O(active) watchable invoice scans & counts instead of full-history scans
CREATE INDEX IF NOT EXISTS idx_invoices_network_watch_until
    ON invoices (network, watch_until)
    WHERE status NOT IN ('paid', 'late_paid');

CREATE TABLE checkout_sessions_v2 (
    id TEXT PRIMARY KEY NOT NULL,
    idempotency_key TEXT,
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
    updated_at INTEGER NOT NULL,
    UNIQUE(network, idempotency_key)
);

INSERT INTO checkout_sessions_v2 (
    id, idempotency_key, external_id, network, fiat_currency, fiat_amount,
    allowed_chains_json, allowed_assets_json, webhook_url, return_url, metadata_json,
    invoice_id, expires_at, created_at, updated_at
)
SELECT
    id, idempotency_key, external_id, network, fiat_currency, fiat_amount,
    allowed_chains_json, allowed_assets_json, webhook_url, return_url, metadata_json,
    invoice_id, expires_at, created_at, updated_at
FROM checkout_sessions;

DROP TABLE checkout_sessions;
ALTER TABLE checkout_sessions_v2 RENAME TO checkout_sessions;

CREATE INDEX IF NOT EXISTS idx_checkout_sessions_external
    ON checkout_sessions (network, external_id);

CREATE TABLE payouts_v2 (
    id TEXT PRIMARY KEY NOT NULL,
    idempotency_key TEXT,
    external_id TEXT,
    invoice_id TEXT REFERENCES invoices(id) ON DELETE SET NULL,
    network TEXT NOT NULL,
    chain TEXT NOT NULL,
    asset TEXT NOT NULL,
    contract TEXT,
    decimals INTEGER NOT NULL,
    kind TEXT NOT NULL,
    to_address TEXT NOT NULL,
    amount_atomic TEXT NOT NULL,
    status TEXT NOT NULL,
    policy_decision TEXT,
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
    updated_at INTEGER NOT NULL,
    broadcasted_at INTEGER,
    UNIQUE(network, idempotency_key)
);

INSERT INTO payouts_v2 (
    id, idempotency_key, external_id, invoice_id, network, chain, asset, contract, decimals,
    kind, to_address, amount_atomic, status, policy_decision, approved_by, approved_at,
    rejected_reason, lease_owner, lease_token, lease_expires_at, tx_hash, fee_atomic,
    error_message, attempts, webhook_url, metadata_json, created_at, updated_at, broadcasted_at
)
SELECT
    id, idempotency_key, external_id, invoice_id, network, chain, UPPER(TRIM(asset)), contract, decimals,
    kind, to_address, amount_atomic, status, policy_decision, approved_by, approved_at,
    rejected_reason, lease_owner, lease_token, lease_expires_at, tx_hash, fee_atomic,
    error_message, attempts, webhook_url, metadata_json, created_at, updated_at, broadcasted_at
FROM payouts;

DROP TABLE payouts;
ALTER TABLE payouts_v2 RENAME TO payouts;

CREATE INDEX IF NOT EXISTS idx_payouts_status
    ON payouts (network, status, created_at);
CREATE INDEX IF NOT EXISTS idx_payouts_daily_spend
    ON payouts (network, chain, asset, status, created_at);
CREATE INDEX IF NOT EXISTS idx_payouts_invoice
    ON payouts (invoice_id);
CREATE INDEX IF NOT EXISTS idx_payouts_external
    ON payouts (network, external_id);
CREATE INDEX IF NOT EXISTS idx_payouts_asset_daily
    ON payouts (network, asset, status, created_at);
CREATE UNIQUE INDEX IF NOT EXISTS idx_payouts_active_refund
    ON payouts (network, invoice_id)
    WHERE kind = 'refund'
      AND invoice_id IS NOT NULL
      AND status IN ('pending_approval', 'approved', 'leased', 'broadcasted', 'broadcast_uncertain', 'confirmed');
-- Time-bounded index for rolling 24h cap queries inside BEGIN IMMEDIATE write locks
CREATE INDEX IF NOT EXISTS idx_payouts_rolling_spend
    ON payouts (network, asset, status, COALESCE(broadcasted_at, approved_at, created_at));
