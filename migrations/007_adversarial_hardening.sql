-- 1. Normalize pre-existing mixed-case hex tx_hash rows on hex-hash chains (EVM/TRON/XMR),
--    INCLUDING synthetic EVM `%_balance:%` rows (lowercased without `0x` prefix), so legacy
--    upgraded databases cannot crash migration or double-credit against canonicalized observations.
--    Solana Base58 signatures are case-sensitive and intentionally excluded.
DELETE FROM payments
WHERE rowid NOT IN (
    SELECT MIN(rowid)
    FROM payments
    WHERE chain != 'sol'
      AND tx_hash NOT GLOB 'sim_*'
      AND tx_hash NOT GLOB 'manual_*'
    GROUP BY chain, network,
             CASE
                 WHEN chain IN ('eth', 'bsc', 'base', 'arbitrum', 'polygon') THEN
                     CASE
                         WHEN tx_hash LIKE '%_balance:%' THEN LOWER(TRIM(tx_hash))
                         WHEN LOWER(SUBSTR(TRIM(tx_hash), 1, 2)) = '0x' THEN LOWER(TRIM(tx_hash))
                         WHEN LENGTH(TRIM(tx_hash)) = 64 AND TRIM(tx_hash) NOT GLOB '*[^0-9a-fA-F]*'
                             THEN '0x' || LOWER(TRIM(tx_hash))
                         ELSE LOWER(TRIM(tx_hash))
                     END
                 ELSE
                     CASE
                         WHEN LOWER(SUBSTR(TRIM(tx_hash), 1, 2)) = '0x' THEN LOWER(SUBSTR(TRIM(tx_hash), 3))
                         ELSE LOWER(TRIM(tx_hash))
                     END
             END,
             output_index
)
AND chain != 'sol'
AND tx_hash NOT GLOB 'sim_*'
AND tx_hash NOT GLOB 'manual_*';

UPDATE payments
SET tx_hash = CASE
    WHEN tx_hash LIKE '%_balance:%' THEN LOWER(TRIM(tx_hash))
    WHEN LOWER(SUBSTR(TRIM(tx_hash), 1, 2)) = '0x' THEN LOWER(TRIM(tx_hash))
    WHEN LENGTH(TRIM(tx_hash)) = 64 AND TRIM(tx_hash) NOT GLOB '*[^0-9a-fA-F]*'
        THEN '0x' || LOWER(TRIM(tx_hash))
    ELSE LOWER(TRIM(tx_hash))
END
WHERE chain IN ('eth', 'bsc', 'base', 'arbitrum', 'polygon')
  AND tx_hash NOT GLOB 'sim_*'
  AND tx_hash NOT GLOB 'manual_*';

UPDATE payments
SET tx_hash = CASE
    WHEN LOWER(SUBSTR(TRIM(tx_hash), 1, 2)) = '0x' THEN LOWER(SUBSTR(TRIM(tx_hash), 3))
    ELSE LOWER(TRIM(tx_hash))
END
WHERE chain IN ('tron', 'xmr')
  AND tx_hash NOT GLOB 'sim_*'
  AND tx_hash NOT GLOB 'manual_*';

CREATE UNIQUE INDEX IF NOT EXISTS idx_payments_hex_ci_unique
    ON payments (chain, network, LOWER(tx_hash), output_index)
    WHERE chain != 'sol'
      AND tx_hash NOT GLOB 'sim_*'
      AND tx_hash NOT GLOB 'manual_*';

-- 2. Atomic EPay order namespace reservation to eliminate /submit.php vs /mapi.php TOCTOU races
CREATE TABLE IF NOT EXISTS epay_orders (
    network TEXT NOT NULL,
    out_trade_no TEXT NOT NULL,
    kind TEXT NOT NULL,
    target_id TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    PRIMARY KEY (network, out_trade_no)
);

-- 3. Webhook outbox atomic claiming/leasing for single-delivery & replay optimistic concurrency control
ALTER TABLE webhook_outbox ADD COLUMN lease_token TEXT;
ALTER TABLE webhook_outbox ADD COLUMN lease_until INTEGER;

CREATE INDEX IF NOT EXISTS idx_webhook_outbox_due_lease
    ON webhook_outbox (status, attempts, next_retry_at, lease_until);

-- 4. Track actual on-chain broadcast timestamp on payouts so aged approvals cannot drop out of
--    the rolling 24h cap 1 second after broadcasting when a signer comes back online.
ALTER TABLE payouts ADD COLUMN broadcasted_at INTEGER;

UPDATE payouts
SET broadcasted_at = updated_at
WHERE status IN ('broadcasted', 'broadcast_uncertain', 'confirmed')
  AND broadcasted_at IS NULL;

-- 5. Normalize existing treasury_amount_locks keys (uppercase asset, lowercase EVM deposit_address)
DELETE FROM treasury_amount_locks
WHERE rowid NOT IN (
    SELECT MIN(rowid)
    FROM treasury_amount_locks
    GROUP BY network, chain, UPPER(TRIM(asset)),
             CASE
                 WHEN chain IN ('eth', 'bsc', 'base', 'arbitrum', 'polygon') THEN LOWER(TRIM(deposit_address))
                 ELSE TRIM(deposit_address)
             END,
             expected_atomic
);

UPDATE treasury_amount_locks
SET asset = UPPER(TRIM(asset)),
    deposit_address = CASE
        WHEN chain IN ('eth', 'bsc', 'base', 'arbitrum', 'polygon') THEN LOWER(TRIM(deposit_address))
        ELSE TRIM(deposit_address)
    END;
