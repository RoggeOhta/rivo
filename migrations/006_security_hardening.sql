-- 1. Immutable cancellation timestamp so cancelled invoices can never resurrect into Paid
ALTER TABLE invoices ADD COLUMN cancelled_at INTEGER;

-- Backfill any existing cancelled invoices
UPDATE invoices SET cancelled_at = updated_at WHERE status = 'cancelled' AND cancelled_at IS NULL;

-- 2. Monero "Burning Bug" defense: every credited one-time stealth public key P can only be credited once
CREATE TABLE IF NOT EXISTS xmr_seen_outputs (
    network TEXT NOT NULL,
    target_key TEXT NOT NULL,
    invoice_id TEXT NOT NULL,
    tx_hash TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    PRIMARY KEY (network, target_key)
);

-- 3. Cross-chain asset-wide daily payout cap index
CREATE INDEX IF NOT EXISTS idx_payouts_asset_daily
    ON payouts (network, asset, status, created_at);

-- 4. DB-level guard: at most one active/uncertain/confirmed refund payout per invoice
CREATE UNIQUE INDEX IF NOT EXISTS idx_payouts_active_refund
    ON payouts (network, invoice_id)
    WHERE kind = 'refund'
      AND invoice_id IS NOT NULL
      AND status IN ('pending_approval', 'approved', 'leased', 'broadcasted', 'broadcast_uncertain', 'confirmed');
