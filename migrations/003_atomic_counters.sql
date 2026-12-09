-- Atomic derivation index counters (eliminates concurrent SELECT MAX index collisions)
CREATE TABLE IF NOT EXISTS derivation_counters (
    chain TEXT NOT NULL,
    network TEXT NOT NULL,
    last_index INTEGER NOT NULL,
    PRIMARY KEY (chain, network)
);

-- Backfill existing data: populate current max derivation index from invoices table
INSERT OR IGNORE INTO derivation_counters (chain, network, last_index)
SELECT chain, network, MAX(derivation_index)
FROM invoices
WHERE derivation_index IS NOT NULL
GROUP BY chain, network;

-- Database-level invariant: duplicate derivation indices are forbidden per (network, chain)
CREATE UNIQUE INDEX IF NOT EXISTS idx_invoices_unique_derivation
    ON invoices (network, chain, derivation_index)
    WHERE derivation_index IS NOT NULL;
