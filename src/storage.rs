use crate::domain::{
    AddressMode, AtomicAmount, Chain, CheckoutSession, DomainError, Invoice, InvoiceEvaluation,
    InvoiceStatus, Network, ObservedTransfer, PaymentRecord, PaymentStatus, Payout, PayoutKind,
    PayoutPolicy, PayoutStatus, PayoutWebhookEventType, PolicyApprovalOutcome, SolMode,
    WebhookEventType, evaluate_payout_policy_dual_decimal,
};
use rust_decimal::Decimal;
use serde::{Deserialize, Serialize};
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions, SqliteSynchronous};
use sqlx::{Row, SqlitePool};
use std::path::Path;
use std::str::FromStr;
use std::time::Duration;
use tracing::warn;
use uuid::Uuid;

/// Canonicalizes a transaction hash per chain to prevent case-sensitivity deduplication bypasses
/// in SQLite's binary-collated `UNIQUE(chain, network, tx_hash, output_index)` constraint.
pub fn canonicalize_tx_hash(chain: Chain, raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.starts_with("sim_") || trimmed.starts_with("manual_") {
        return trimmed.to_string();
    }
    if chain.is_evm() {
        if let Some(rest) = trimmed
            .strip_prefix("0x")
            .or_else(|| trimmed.strip_prefix("0X"))
        {
            return format!("0x{}", rest.to_ascii_lowercase());
        }
        // Normalize unprefixed 64-hex EVM transaction hashes to canonical 0x-prefixed lowercase
        if !trimmed.contains("_balance:")
            && trimmed.len() == 64
            && trimmed.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return format!("0x{}", trimmed.to_ascii_lowercase());
        }
        return trimmed.to_ascii_lowercase();
    }
    if matches!(chain, Chain::Tron | Chain::Xmr) {
        let stripped = trimmed
            .strip_prefix("0x")
            .or_else(|| trimmed.strip_prefix("0X"))
            .unwrap_or(trimmed);
        return stripped.to_ascii_lowercase();
    }
    // Solana Base58 signatures are case-sensitive
    trimmed.to_string()
}

#[derive(Clone)]
pub struct Storage {
    pool: SqlitePool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WebhookOutboxItem {
    pub id: String,
    pub invoice_id: Option<String>,
    pub payout_id: Option<String>,
    pub webhook_url: String,
    pub event_type: String,
    pub payload_json: String,
    pub status: String,
    pub attempts: i64,
    pub next_retry_at: i64,
    pub last_error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lease_token: Option<String>,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct SolPoolStats {
    pub total: i64,
    pub available: i64,
    pub used: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct AuditLogEntry {
    pub id: String,
    pub invoice_id: Option<String>,
    pub action: String,
    pub details: Option<serde_json::Value>,
    pub created_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SweepExportRow {
    pub invoice_id: String,
    pub external_id: Option<String>,
    pub network: Network,
    pub chain: Chain,
    pub chain_network: String,
    pub asset: String,
    pub contract: Option<String>,
    pub decimals: u8,
    pub address_mode: AddressMode,
    pub deposit_address: String,
    pub derivation_index: Option<i64>,
    pub sol_mode: Option<SolMode>,
    pub status: InvoiceStatus,
    pub expected_amount: String,
    pub confirmed_amount: String,
    pub confirmed_atomic: String,
    pub received_amount: String,
    pub fiat_currency: Option<String>,
    pub fiat_amount: Option<String>,
    pub locked_rate: Option<String>,
    pub tx_hashes: Vec<String>,
    pub resolved_at: Option<i64>,
    pub resolved_note: Option<String>,
    pub refund_tx_hash: Option<String>,
    pub created_at: i64,
}

pub enum CancelOutcome {
    Cancelled {
        invoice: Box<Invoice>,
        webhook_queued: bool,
    },
    NotFound,
    Conflict(String),
}

pub enum ForceResolveOutcome {
    Resolved {
        invoice: Box<Invoice>,
        event: Option<WebhookEventType>,
        credit_amount: AtomicAmount,
    },
    NotFound,
    Conflict(String),
    BadRequest(String),
}

pub enum InsertInvoiceOutcome {
    Inserted,
    DuplicateIdempotency(Box<Invoice>),
    ActiveCapReached(i64),
    WatchableCapReached(i64),
}

impl Storage {
    pub async fn connect(db_path: &str) -> Result<Self, sqlx::Error> {
        if db_path != ":memory:"
            && let Some(parent) = Path::new(db_path).parent()
            && !parent.as_os_str().is_empty()
        {
            let _ = std::fs::create_dir_all(parent);
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
            }
        }

        let opts = SqliteConnectOptions::from_str(if db_path == ":memory:" {
            "sqlite::memory:"
        } else {
            db_path
        })?
        .create_if_missing(true)
        .journal_mode(SqliteJournalMode::Wal)
        .synchronous(SqliteSynchronous::Full)
        .foreign_keys(true)
        .busy_timeout(Duration::from_secs(5));

        let pool = SqlitePoolOptions::new()
            .max_connections(8)
            .connect_with(opts)
            .await?;

        run_migrations(&pool).await?;

        #[cfg(unix)]
        if db_path != ":memory:" {
            use std::os::unix::fs::PermissionsExt;
            for suffix in ["", "-wal", "-shm"] {
                let p = format!("{db_path}{suffix}");
                if Path::new(&p).exists() {
                    let _ = std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600));
                }
            }
        }

        Ok(Self { pool })
    }

    pub async fn find_invoice_by_idempotency(
        &self,
        network: Network,
        key: &str,
    ) -> Result<Option<Invoice>, sqlx::Error> {
        let row = sqlx::query("SELECT * FROM invoices WHERE network = ? AND idempotency_key = ?")
            .bind(network.as_str())
            .bind(key)
            .fetch_optional(&self.pool)
            .await?;
        row.map(row_to_invoice).transpose()
    }

    pub async fn get_invoice(&self, id: &str) -> Result<Option<Invoice>, sqlx::Error> {
        let row = sqlx::query("SELECT * FROM invoices WHERE id = ?")
            .bind(id)
            .fetch_optional(&self.pool)
            .await?;
        row.map(row_to_invoice).transpose()
    }

    pub async fn find_invoice_by_external_id(
        &self,
        network: Network,
        external_id: &str,
    ) -> Result<Option<Invoice>, sqlx::Error> {
        let row = sqlx::query(
            "SELECT * FROM invoices WHERE network = ? AND external_id = ? ORDER BY created_at DESC LIMIT 1",
        )
        .bind(network.as_str())
        .bind(external_id)
        .fetch_optional(&self.pool)
        .await?;
        row.map(row_to_invoice).transpose()
    }

    pub async fn list_invoices(
        &self,
        network: Network,
        status: Option<InvoiceStatus>,
        limit: i64,
    ) -> Result<Vec<Invoice>, sqlx::Error> {
        let rows = if let Some(st) = status {
            sqlx::query(
                "SELECT * FROM invoices WHERE network = ? AND status = ? ORDER BY created_at DESC LIMIT ?",
            )
            .bind(network.as_str())
            .bind(st.as_str())
            .bind(limit)
            .fetch_all(&self.pool)
            .await?
        } else {
            sqlx::query("SELECT * FROM invoices WHERE network = ? ORDER BY created_at DESC LIMIT ?")
                .bind(network.as_str())
                .bind(limit)
                .fetch_all(&self.pool)
                .await?
        };
        rows.into_iter().map(row_to_invoice).collect()
    }

    /// Atomically allocate the next HD / Subaddress derivation index for a chain (single UPSERT RETURNING, zero concurrent collisions).
    /// All EVM chains share the global `"evm"` namespace so cross-chain wrong-network transfers never collide with another invoice.
    pub async fn reserve_next_derivation_index(
        &self,
        chain: Chain,
        network: Network,
        start_from: i64,
    ) -> Result<i64, sqlx::Error> {
        let next_idx: i64 = sqlx::query_scalar(
            "INSERT INTO derivation_counters (chain, network, last_index)
             VALUES (?, ?, ?)
             ON CONFLICT(chain, network) DO UPDATE SET last_index = last_index + 1
             RETURNING last_index",
        )
        .bind(chain.derivation_counter_key())
        .bind(network.as_str())
        .bind(start_from)
        .fetch_one(&self.pool)
        .await?;
        Ok(next_idx)
    }

    pub async fn count_active_invoices(&self, network: Network) -> Result<i64, sqlx::Error> {
        sqlx::query_scalar(
            "SELECT COUNT(*) FROM invoices
             WHERE network = ? AND status IN ('pending', 'detected', 'confirming')",
        )
        .bind(network.as_str())
        .fetch_one(&self.pool)
        .await
    }

    pub async fn count_watchable_invoices(
        &self,
        network: Network,
        now_ts: i64,
    ) -> Result<i64, sqlx::Error> {
        sqlx::query_scalar(
            "SELECT COUNT(*) FROM invoices
             WHERE network = ?
               AND status NOT IN ('paid', 'late_paid')
               AND watch_until >= ?",
        )
        .bind(network.as_str())
        .bind(now_ts)
        .fetch_one(&self.pool)
        .await
    }

    /// Query exception candidates directly in SQLite so high volumes of normal paid/expired orders never push older exceptions out of the queue.
    /// Uses exact unsigned base-10 numeric `>` comparison so normal tolerance-settled invoices (`confirmed < expected`) never blind the queue.
    pub async fn list_exception_invoices(
        &self,
        network: Network,
        include_resolved: bool,
        limit: i64,
    ) -> Result<Vec<Invoice>, sqlx::Error> {
        let rows = if include_resolved {
            sqlx::query(
                "SELECT * FROM invoices
                 WHERE network = ?
                   AND (
                       status IN ('underpaid', 'late_paid')
                       OR (
                           confirmed_atomic != '0'
                           AND (
                               LENGTH(confirmed_atomic) > LENGTH(expected_atomic)
                               OR (LENGTH(confirmed_atomic) = LENGTH(expected_atomic) AND confirmed_atomic > expected_atomic)
                           )
                       )
                   )
                 ORDER BY updated_at DESC
                 LIMIT ?",
            )
            .bind(network.as_str())
            .bind(limit)
            .fetch_all(&self.pool)
            .await?
        } else {
            sqlx::query(
                "SELECT * FROM invoices
                 WHERE network = ?
                   AND resolved_at IS NULL
                   AND (
                       status IN ('underpaid', 'late_paid')
                       OR (
                           confirmed_atomic != '0'
                           AND (
                               LENGTH(confirmed_atomic) > LENGTH(expected_atomic)
                               OR (LENGTH(confirmed_atomic) = LENGTH(expected_atomic) AND confirmed_atomic > expected_atomic)
                           )
                       )
                   )
                 ORDER BY updated_at DESC
                 LIMIT ?",
            )
            .bind(network.as_str())
            .bind(limit)
            .fetch_all(&self.pool)
            .await?
        };
        rows.into_iter().map(row_to_invoice).collect()
    }

    /// Release a claimed Solana pool address ONLY if the invoice was never committed to `invoices`
    /// (prevents post-commit cancellation races from double-assigning a live deposit address).
    pub async fn release_sol_pool_address(&self, invoice_id: &str) -> Result<(), sqlx::Error> {
        sqlx::query(
            "UPDATE sol_address_pool
             SET assigned_invoice_id = NULL
             WHERE assigned_invoice_id = ?
               AND NOT EXISTS (SELECT 1 FROM invoices WHERE id = ?)",
        )
        .bind(invoice_id)
        .bind(invoice_id)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Atomically claim one offline pre-generated Solana derived-mode public-key address (single UPDATE RETURNING, prevents double claims)
    pub async fn claim_sol_pool_address(
        &self,
        network: Network,
        invoice_id: &str,
    ) -> Result<Option<(String, i64)>, sqlx::Error> {
        let row = sqlx::query(
            "UPDATE sol_address_pool
             SET assigned_invoice_id = ?
             WHERE address = (
                 SELECT address FROM sol_address_pool
                 WHERE network = ? AND assigned_invoice_id IS NULL
                 ORDER BY derivation_index ASC
                 LIMIT 1
             ) AND assigned_invoice_id IS NULL
             RETURNING address, derivation_index",
        )
        .bind(invoice_id)
        .bind(network.as_str())
        .fetch_optional(&self.pool)
        .await?;

        match row {
            Some(r) => Ok(Some((
                r.try_get("address")?,
                r.try_get("derivation_index")?,
            ))),
            None => Ok(None),
        }
    }

    pub async fn import_sol_pool_addresses(
        &self,
        network: Network,
        entries: &[(i64, String)],
        now_ts: i64,
    ) -> Result<u64, sqlx::Error> {
        let mut tx = self.pool.begin().await?;
        let mut inserted = 0u64;
        for (idx, addr) in entries {
            let res = sqlx::query(
                "INSERT OR IGNORE INTO sol_address_pool (address, network, derivation_index, created_at)
                 VALUES (?, ?, ?, ?)",
            )
            .bind(addr)
            .bind(network.as_str())
            .bind(*idx)
            .bind(now_ts)
            .execute(&mut *tx)
            .await?;
            inserted += res.rows_affected();
        }
        tx.commit().await?;
        Ok(inserted)
    }

    pub async fn sol_pool_stats(&self, network: Network) -> Result<SolPoolStats, sqlx::Error> {
        let row = sqlx::query(
            "SELECT
                COUNT(*) AS total,
                SUM(CASE WHEN assigned_invoice_id IS NULL THEN 1 ELSE 0 END) AS available
             FROM sol_address_pool WHERE network = ?",
        )
        .bind(network.as_str())
        .fetch_one(&self.pool)
        .await?;
        let total: i64 = row.try_get("total")?;
        let available: Option<i64> = row.try_get("available")?;
        let available = available.unwrap_or(0);
        Ok(SolPoolStats {
            total,
            available,
            used: total - available,
        })
    }

    /// Atomically reserves a collision-free unique exact amount for single-address `TreasuryAmount` mode.
    /// Uses `BEGIN IMMEDIATE` + `treasury_amount_locks` so concurrent checkouts never receive the same exact amount.
    #[allow(clippy::too_many_arguments)]
    pub async fn reserve_unique_treasury_amount(
        &self,
        network: Network,
        chain: Chain,
        asset: &str,
        deposit_address: &str,
        base_atomic: AtomicAmount,
        step_atomic: u128,
        invoice_id: &str,
        now_ts: i64,
        lock_until: i64,
    ) -> Result<Option<AtomicAmount>, sqlx::Error> {
        // Hold the unique amount lock for 5 minutes past `watch_until` so a late payment arriving
        // right before `watch_until` (while grace polling runs every ~120s) can never be hijacked
        // by a newly issued invoice reusing the exact same amount.
        const TREASURY_LOCK_COOLDOWN_SECS: i64 = 300;
        let effective_lock_until = lock_until.saturating_add(TREASURY_LOCK_COOLDOWN_SECS);

        // Use managed `sqlx::Transaction` so cancellation, panic, or commit errors always ROLLBACK
        // cleanly instead of returning a connection holding SQLite's global write lock to the pool.
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;

        sqlx::query("DELETE FROM treasury_amount_locks WHERE expires_at < ?")
            .bind(now_ts)
            .execute(&mut *tx)
            .await?;

        let norm_asset = asset.trim().to_ascii_uppercase();
        let norm_addr = if chain.is_evm() {
            deposit_address.trim().to_ascii_lowercase()
        } else {
            deposit_address.trim().to_string()
        };

        let existing_rows = sqlx::query(
            "SELECT expected_atomic FROM treasury_amount_locks
             WHERE network = ? AND chain = ? AND asset = ? AND deposit_address = ?",
        )
        .bind(network.as_str())
        .bind(chain.as_str())
        .bind(&norm_asset)
        .bind(&norm_addr)
        .fetch_all(&mut *tx)
        .await?;

        let mut used = std::collections::HashSet::with_capacity(existing_rows.len());
        for row in existing_rows {
            let s: String = row.try_get("expected_atomic")?;
            used.insert(s);
        }

        let step = step_atomic.max(1);
        let mut chosen: Option<AtomicAmount> = None;
        // Start at a cryptographically random offset in 1..=500 (never slot = 0 and never deterministic
        // slot = 1) so neither round unmatched/CEX-fee-deducted deposits nor mempool front-runners
        // requesting `X - step` can deterministically collide with an observed transfer `X`.
        let start_offset = {
            use rand::RngCore;
            (rand::rngs::OsRng.next_u64() % 500) as u128
        };
        for i in 0u128..500u128 {
            let slot = ((start_offset + i) % 500) + 1;
            let Some(cand) = base_atomic.0.checked_add(slot.saturating_mul(step)) else {
                continue;
            };
            let cand_str = cand.to_string();
            if !used.contains(&cand_str) {
                sqlx::query(
                    "INSERT INTO treasury_amount_locks (
                        network, chain, asset, deposit_address, expected_atomic,
                        invoice_id, expires_at, created_at
                     ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                )
                .bind(network.as_str())
                .bind(chain.as_str())
                .bind(&norm_asset)
                .bind(&norm_addr)
                .bind(&cand_str)
                .bind(invoice_id)
                .bind(effective_lock_until)
                .bind(now_ts)
                .execute(&mut *tx)
                .await?;
                chosen = Some(AtomicAmount(cand));
                break;
            }
        }
        tx.commit().await?;
        Ok(chosen)
    }

    /// Release a treasury amount lock ONLY if the invoice was never committed to `invoices`
    /// (prevents post-commit cancellation races from freeing a live unique-amount lock).
    pub async fn release_treasury_amount_lock(&self, invoice_id: &str) -> Result<(), sqlx::Error> {
        sqlx::query(
            "DELETE FROM treasury_amount_locks
             WHERE invoice_id = ?
               AND NOT EXISTS (SELECT 1 FROM invoices WHERE id = ?)",
        )
        .bind(invoice_id)
        .bind(invoice_id)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn insert_invoice(&self, inv: &Invoice) -> Result<(), sqlx::Error> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        insert_invoice_conn(&mut tx, inv).await?;
        tx.commit().await?;
        Ok(())
    }

    /// Atomically verifies idempotency, enforces `max_pending_invoices` / `max_watchable_invoices`
    /// ceilings under `BEGIN IMMEDIATE`, inserts the invoice, and optionally binds an owning
    /// `checkout_sessions.invoice_id` in the same write transaction.
    pub async fn insert_invoice_checked(
        &self,
        inv: &Invoice,
        max_pending_invoices: i64,
        max_watchable_invoices: i64,
        checkout_session_id: Option<&str>,
        now_ts: i64,
    ) -> Result<InsertInvoiceOutcome, sqlx::Error> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;

        if let Some(ref key) = inv.idempotency_key {
            let existing = sqlx::query(
                "SELECT * FROM invoices WHERE network = ? AND idempotency_key = ?",
            )
            .bind(inv.network.as_str())
            .bind(key)
            .fetch_optional(&mut *tx)
            .await?;
            if let Some(row) = existing {
                let existing_inv = row_to_invoice(row)?;
                return Ok(InsertInvoiceOutcome::DuplicateIdempotency(Box::new(
                    existing_inv,
                )));
            }
        }

        if max_pending_invoices > 0 {
            let active_count: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM invoices
                 WHERE network = ? AND status IN ('pending', 'detected', 'confirming')",
            )
            .bind(inv.network.as_str())
            .fetch_one(&mut *tx)
            .await?;
            if active_count >= max_pending_invoices {
                return Ok(InsertInvoiceOutcome::ActiveCapReached(active_count));
            }
        }

        if max_watchable_invoices > 0 {
            let watchable_count: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM invoices
                 WHERE network = ?
                   AND status NOT IN ('paid', 'late_paid')
                   AND watch_until >= ?",
            )
            .bind(inv.network.as_str())
            .bind(now_ts)
            .fetch_one(&mut *tx)
            .await?;
            if watchable_count >= max_watchable_invoices {
                return Ok(InsertInvoiceOutcome::WatchableCapReached(watchable_count));
            }
        }

        insert_invoice_conn(&mut tx, inv).await?;

        if let Some(sess_id) = checkout_session_id {
            sqlx::query(
                "UPDATE checkout_sessions SET invoice_id = ?, updated_at = ?
                 WHERE id = ? AND invoice_id IS NULL",
            )
            .bind(&inv.id)
            .bind(now_ts)
            .bind(sess_id)
            .execute(&mut *tx)
            .await?;
        }

        tx.commit().await?;
        Ok(InsertInvoiceOutcome::Inserted)
    }

    /// Fetch all non-terminal invoices still inside their monitoring window (active or post-expiry grace window)
    pub async fn list_watchable_invoices(
        &self,
        network: Network,
        now_ts: i64,
    ) -> Result<Vec<Invoice>, sqlx::Error> {
        let rows = sqlx::query(
            "SELECT * FROM invoices
             WHERE network = ?
               AND status NOT IN ('paid', 'late_paid')
               AND watch_until >= ?
             ORDER BY created_at ASC",
        )
        .bind(network.as_str())
        .bind(now_ts)
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter().map(row_to_invoice).collect()
    }

    pub async fn list_payments_for_invoice(
        &self,
        invoice_id: &str,
    ) -> Result<Vec<PaymentRecord>, sqlx::Error> {
        let rows =
            sqlx::query("SELECT * FROM payments WHERE invoice_id = ? ORDER BY observed_at ASC")
                .bind(invoice_id)
                .fetch_all(&self.pool)
                .await?;
        rows.into_iter().map(row_to_payment).collect()
    }

    /// Atomically persist observed on-chain transfers, transition invoice state, and enqueue Webhook Outbox entries in one `BEGIN IMMEDIATE` transaction
    /// `authoritative_scan`: true when backed by a full chain scan (enables marking vanished unconfirmed txs as reorged)
    pub async fn apply_observations_and_transition(
        &self,
        invoice: &Invoice,
        transfers: &[ObservedTransfer],
        authoritative_scan: bool,
        now_ts: i64,
        tolerance_bps: u32,
    ) -> Result<(Invoice, Option<WebhookEventType>), sqlx::Error> {
        self.apply_observations_and_transition_with_scan_floor(
            invoice,
            transfers,
            authoritative_scan,
            None,
            now_ts,
            tolerance_bps,
        )
        .await
    }

    /// Extended observation persistence that accepts the chain scan's lower block height bound
    /// (`scan_floor_height`) so confirmed partial payments older than the lookback window are never
    /// falsely marked as `reorged`.
    pub async fn apply_observations_and_transition_with_scan_floor(
        &self,
        invoice: &Invoice,
        transfers: &[ObservedTransfer],
        authoritative_scan: bool,
        scan_floor_height: Option<u64>,
        now_ts: i64,
        tolerance_bps: u32,
    ) -> Result<(Invoice, Option<WebhookEventType>), sqlx::Error> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;

        // Load latest invoice row FIRST inside the write lock so reorg & state checks never act on stale state
        let fresh_row = sqlx::query("SELECT * FROM invoices WHERE id = ? AND network = ?")
            .bind(&invoice.id)
            .bind(invoice.network.as_str())
            .fetch_one(&mut *tx)
            .await?;
        let fresh_invoice = row_to_invoice(fresh_row)?;

        // Precompute the complete set of incoming (canonical_hash, output_index) keys and amounts
        // BEFORE iterating so processing output_index = 0 never prematurely deletes output_index = 1
        // or mutates pre-poll balance snapshots read by subsequent iterations.
        let mut incoming_keys: std::collections::HashSet<(String, i64)> =
            std::collections::HashSet::with_capacity(transfers.len());
        let mut incoming_amounts: std::collections::HashMap<(String, i64), AtomicAmount> =
            std::collections::HashMap::with_capacity(transfers.len());
        let mut synthetic_hashes: std::collections::HashSet<String> =
            std::collections::HashSet::new();
        for t in transfers {
            let ch = canonicalize_tx_hash(fresh_invoice.chain, &t.tx_hash);
            incoming_keys.insert((ch.clone(), t.output_index));
            incoming_amounts.insert((ch.clone(), t.output_index), t.amount);
            if ch.contains("_balance:") {
                synthetic_hashes.insert(ch);
            }
        }
        // Immutable pre-poll snapshot of synthetic `_balance:` rows (separating live vs reorged rows)
        // so synthetic timestamp preservation is 100% immune to transfer ordering and mid-loop upserts.
        let mut pre_snap: std::collections::HashMap<(String, i64), (AtomicAmount, i64)> =
            std::collections::HashMap::new();
        let mut pre_reorged: std::collections::HashSet<(String, i64)> =
            std::collections::HashSet::new();
        for sh in &synthetic_hashes {
            let rows = sqlx::query(
                "SELECT output_index, amount_atomic, observed_at, status FROM payments
                 WHERE chain = ? AND network = ? AND tx_hash = ? AND invoice_id = ?
                   AND output_index IN (0, 1)",
            )
            .bind(fresh_invoice.chain.as_str())
            .bind(fresh_invoice.network.as_str())
            .bind(sh)
            .bind(&fresh_invoice.id)
            .fetch_all(&mut *tx)
            .await?;
            for r in rows {
                let idx: i64 = r.try_get("output_index")?;
                let amt_s: String = r.try_get("amount_atomic")?;
                let obs: i64 = r.try_get("observed_at")?;
                let st: String = r.try_get("status")?;
                if st == "reorged" {
                    pre_reorged.insert((sh.clone(), idx));
                } else if let Ok(amt) = AtomicAmount::parse_atomic_str(&amt_s) {
                    pre_snap.insert((sh.clone(), idx), (amt, obs));
                }
            }
        }
        let mut seen_keys = std::collections::HashSet::with_capacity(transfers.len());

        for t in transfers {
            let canon_hash = canonicalize_tx_hash(fresh_invoice.chain, &t.tx_hash);

            // Defense-in-depth: never accept synthetic `manual_*` credits on an already-terminal invoice
            if canon_hash.starts_with("manual_") && fresh_invoice.status.is_terminal() {
                warn!(
                    invoice_id = %fresh_invoice.id,
                    status = %fresh_invoice.status,
                    tx_hash = %canon_hash,
                    "SECURITY: rejected manual_* credit on already-terminal invoice"
                );
                continue;
            }

            // Monero "Burning Bug" defense: refuse to credit a duplicate one-time stealth public key P
            if fresh_invoice.chain == Chain::Xmr
                && let Some(ref stealth_key) = t.stealth_key
            {
                let key_lc = stealth_key.trim().to_ascii_lowercase();
                if !key_lc.is_empty() {
                    let ins = sqlx::query(
                        "INSERT OR IGNORE INTO xmr_seen_outputs (network, target_key, invoice_id, tx_hash, created_at)
                         VALUES (?, ?, ?, ?, ?)",
                    )
                    .bind(fresh_invoice.network.as_str())
                    .bind(&key_lc)
                    .bind(&fresh_invoice.id)
                    .bind(&canon_hash)
                    .bind(now_ts)
                    .execute(&mut *tx)
                    .await?;
                    if ins.rows_affected() == 0 {
                        let owner: Option<(String, String)> = sqlx::query_as(
                            "SELECT invoice_id, tx_hash FROM xmr_seen_outputs WHERE network = ? AND target_key = ?",
                        )
                        .bind(fresh_invoice.network.as_str())
                        .bind(&key_lc)
                        .fetch_optional(&mut *tx)
                        .await?;
                        if owner.as_ref().is_some_and(|(oid, otx)| {
                            oid != &fresh_invoice.id || otx != &canon_hash
                        }) {
                            warn!(
                                invoice_id = %fresh_invoice.id,
                                tx_hash = %canon_hash,
                                target_key = %key_lc,
                                "SECURITY: rejected duplicate Monero stealth output key (burning bug)"
                            );
                            continue;
                        }
                    }
                }
            }

            seen_keys.insert((canon_hash.clone(), t.output_index));
            let pay_status = if t.is_confirmed {
                PaymentStatus::Confirmed
            } else if t.confirmations > 0 || t.block_height.is_some() {
                PaymentStatus::Confirming
            } else {
                PaymentStatus::Detected
            };

            let pay_id = Uuid::new_v4().to_string();
            let is_synthetic_balance = canon_hash.contains("_balance:");
            if is_synthetic_balance {
                // Synthetic native EVM balance rows split confirmed (output_index=0) and unconfirmed
                // delta (output_index=1). Handle roll-up & split atomically so:
                // 1) When unconfirmed delta confirms into output_index=0 (no index=1 in this poll),
                //    delete stale output_index=1 immediately so received_atomic NEVER double-counts!
                // 2) If prev_bal_0 + prev_bal_1 had ALREADY reached `min_required` before expiry
                //    (e.g. 1-wei confirmed dust + timely full top-up on index=1), preserve index=1's
                //    earlier `observed_at` when rolling into index=0 AND never let post-expiry dust
                //    overwrite `observed_at` on index=1.
                // 3) If an already-sufficient unconfirmed `output_index=0` splits into confirmed
                //    `output_index=0` + unconfirmed `output_index=1`, carry `prev_obs` onto `output_index=1`.
                let eff_tol = match fresh_invoice.address_mode {
                    AddressMode::TreasuryAmount => 0,
                    AddressMode::Derived => tolerance_bps,
                };
                let min_required = fresh_invoice
                    .expected_atomic
                    .min_accepted_with_tolerance(eff_tol);
                let key = (canon_hash.clone(), t.output_index);
                let mut effective_observed_at = now_ts;
                let mut overwrite_observed_at = false;

                if pre_reorged.contains(&key) {
                    // Reviving a previously reorged synthetic row MUST stamp fresh `now_ts`
                    overwrite_observed_at = true;
                } else if let Some(&(prev_amt, prev_obs)) = pre_snap.get(&key) {
                    if t.output_index == 0 {
                        if prev_amt < min_required && t.amount != prev_amt {
                            overwrite_observed_at = true;
                            if let Some(&(p1_amt, p1_obs)) =
                                pre_snap.get(&(canon_hash.clone(), 1))
                                && prev_amt.saturating_add(p1_amt) >= min_required
                            {
                                // Preserve the earlier completion timestamp across both partial
                                // and full confirmation roll-ups of an already-sufficient combined balance.
                                effective_observed_at = prev_obs.max(p1_obs);
                            }
                        }
                    } else if t.output_index == 1 && t.amount != prev_amt {
                        // Compare pre-poll combined balance (`pre_bal_0 + prev_bal_1`) against min_required
                        // so neither a 1-block safe_block dip nor post-expiry dust can corrupt observed_at.
                        let pre_bal_0 = pre_snap
                            .get(&(canon_hash.clone(), 0))
                            .map(|(a, _)| *a)
                            .unwrap_or(AtomicAmount::ZERO);
                        if pre_bal_0.saturating_add(prev_amt) < min_required {
                            overwrite_observed_at = true;
                        }
                    }
                } else if t.output_index == 1
                    && let Some(&(pre_bal_0, pre_obs_0)) = pre_snap.get(&(canon_hash.clone(), 0))
                    && pre_bal_0 >= min_required
                    && incoming_amounts
                        .get(&(canon_hash.clone(), 0))
                        .is_some_and(|&inc_0| inc_0 < pre_bal_0)
                {
                    // Previously sufficient `output_index = 0` split into confirmed index=0 + unconfirmed index=1
                    // (order-independent via pre-poll snapshot).
                    effective_observed_at = pre_obs_0;
                }

                // If output_index=0 is reported without an output_index=1 unconfirmed delta in this poll,
                // retire any old output_index=1 row immediately so received_atomic never double-counts.
                if t.output_index == 0
                    && !incoming_keys.contains(&(canon_hash.clone(), 1))
                {
                    sqlx::query(
                        "DELETE FROM payments
                         WHERE chain = ? AND network = ? AND tx_hash = ? AND output_index = 1 AND invoice_id = ?",
                    )
                    .bind(fresh_invoice.chain.as_str())
                    .bind(fresh_invoice.network.as_str())
                    .bind(&canon_hash)
                    .bind(&fresh_invoice.id)
                    .execute(&mut *tx)
                    .await?;
                }

                // Synthetic native EVM balance snapshot may increase on top-ups; allow status progression cleanly
                sqlx::query(
                    "INSERT INTO payments (
                        id, invoice_id, chain, network, tx_hash, output_index,
                        amount_atomic, block_height, block_hash, confirmations, status,
                        observed_at, updated_at
                     ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                     ON CONFLICT(chain, network, tx_hash, output_index) DO UPDATE SET
                        amount_atomic = excluded.amount_atomic,
                        block_height = excluded.block_height,
                        block_hash = excluded.block_hash,
                        confirmations = CASE
                            WHEN payments.amount_atomic = excluded.amount_atomic
                            THEN MAX(payments.confirmations, excluded.confirmations)
                            ELSE excluded.confirmations
                        END,
                        status = CASE
                            WHEN payments.status = 'confirmed' AND payments.amount_atomic = excluded.amount_atomic
                            THEN 'confirmed'
                            ELSE excluded.status
                        END,
                        observed_at = CASE
                            WHEN ? THEN excluded.observed_at
                            ELSE payments.observed_at
                        END,
                        updated_at = excluded.updated_at
                     WHERE payments.invoice_id = excluded.invoice_id",
                )
                .bind(&pay_id)
                .bind(&fresh_invoice.id)
                .bind(fresh_invoice.chain.as_str())
                .bind(fresh_invoice.network.as_str())
                .bind(&canon_hash)
                .bind(t.output_index)
                .bind(t.amount.to_string())
                .bind(t.block_height)
                .bind(&t.block_hash)
                .bind(t.confirmations as i64)
                .bind(pay_status.as_str())
                .bind(effective_observed_at)
                .bind(now_ts)
                .bind(overwrite_observed_at)
                .execute(&mut *tx)
                .await?;
            } else {
                // Guard against lagging backup RPC downgrading an already-confirmed real tx back to confirming
                sqlx::query(
                    "INSERT INTO payments (
                        id, invoice_id, chain, network, tx_hash, output_index,
                        amount_atomic, block_height, block_hash, confirmations, status,
                        observed_at, updated_at
                     ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                     ON CONFLICT(chain, network, tx_hash, output_index) DO UPDATE SET
                        amount_atomic = excluded.amount_atomic,
                        block_height = COALESCE(excluded.block_height, payments.block_height),
                        block_hash = COALESCE(excluded.block_hash, payments.block_hash),
                        confirmations = MAX(payments.confirmations, excluded.confirmations),
                        status = CASE
                            WHEN payments.status = 'confirmed' THEN 'confirmed'
                            ELSE excluded.status
                        END,
                        updated_at = excluded.updated_at
                     WHERE payments.invoice_id = excluded.invoice_id",
                )
                .bind(&pay_id)
                .bind(&fresh_invoice.id)
                .bind(fresh_invoice.chain.as_str())
                .bind(fresh_invoice.network.as_str())
                .bind(&canon_hash)
                .bind(t.output_index)
                .bind(t.amount.to_string())
                .bind(t.block_height)
                .bind(&t.block_hash)
                .bind(t.confirmations as i64)
                .bind(pay_status.as_str())
                .bind(now_ts)
                .bind(now_ts)
                .execute(&mut *tx)
                .await?;
            }
        }

        // Reorg safeguard: if an authoritative scan no longer sees a previously unconfirmed tx for >= 120s
        // (or a recently observed confirmed partial payment on a non-terminal invoice within 1h reorg depth
        // and inside the scan's block window), mark it reorged (excluding sim_/manual_ entries).
        if authoritative_scan && !fresh_invoice.status.is_terminal() {
            let existing = sqlx::query(
                "SELECT id, tx_hash, output_index, block_height, status, observed_at, updated_at FROM payments
                 WHERE invoice_id = ? AND status IN ('detected', 'confirming', 'confirmed')",
            )
            .bind(&fresh_invoice.id)
            .fetch_all(&mut *tx)
            .await?;

            for row in existing {
                let pay_id: String = row.try_get("id")?;
                let tx_hash: String = row.try_get("tx_hash")?;
                let output_index: i64 = row.try_get("output_index")?;
                let block_height: Option<i64> = row.try_get("block_height")?;
                let status_s: String = row.try_get("status")?;
                let observed_at: i64 = row.try_get("observed_at")?;
                let last_upd: i64 = row.try_get("updated_at")?;
                if tx_hash.starts_with("sim_") || tx_hash.starts_with("manual_") {
                    continue;
                }
                let canon_existing = canonicalize_tx_hash(fresh_invoice.chain, &tx_hash);
                let vanished = !seen_keys.contains(&(canon_existing, output_index));
                let should_reorg = if status_s == "confirmed" {
                    // Never mark a confirmed payment as reorged if its block_height predates the scan's
                    // lower bound (e.g. truncated lookback window or historical admin_reconcile_tx).
                    let older_than_scan_window = match (block_height, scan_floor_height) {
                        (Some(bh), Some(floor)) if bh >= 0 => (bh as u64) < floor,
                        _ => false,
                    };
                    vanished
                        && !older_than_scan_window
                        && (fresh_invoice.chain.is_evm() || fresh_invoice.chain == Chain::Xmr)
                        && now_ts - last_upd >= 180
                        && now_ts - observed_at <= 3600
                } else {
                    vanished && now_ts - last_upd >= 120
                };
                if should_reorg {
                    sqlx::query(
                        "UPDATE payments SET status = 'reorged', confirmations = 0, updated_at = ? WHERE id = ?",
                    )
                    .bind(now_ts)
                    .bind(&pay_id)
                    .execute(&mut *tx)
                    .await?;
                }
            }
        }

        // Reload the complete set of payments inside the transaction for pure state evaluation
        let pay_rows =
            sqlx::query("SELECT * FROM payments WHERE invoice_id = ? ORDER BY observed_at ASC")
                .bind(&fresh_invoice.id)
                .fetch_all(&mut *tx)
                .await?;
        let payments: Vec<PaymentRecord> = pay_rows
            .into_iter()
            .map(row_to_payment)
            .collect::<Result<_, _>>()?;

        let eval: InvoiceEvaluation =
            crate::domain::evaluate_invoice_state(&fresh_invoice, &payments, now_ts, tolerance_bps);

        let mut updated = fresh_invoice.clone();
        updated.status = eval.new_status;
        updated.received_atomic = eval.received_atomic;
        updated.confirmed_atomic = eval.confirmed_atomic;
        updated.current_confirmations = eval.current_confirmations;
        updated.updated_at = now_ts;

        let changed = updated.status != fresh_invoice.status
            || updated.received_atomic != fresh_invoice.received_atomic
            || updated.confirmed_atomic != fresh_invoice.confirmed_atomic
            || updated.current_confirmations != fresh_invoice.current_confirmations;

        if changed {
            sqlx::query(
                "UPDATE invoices
                 SET status = ?, received_atomic = ?, confirmed_atomic = ?,
                     current_confirmations = ?, updated_at = ?
                 WHERE id = ? AND network = ?",
            )
            .bind(updated.status.as_str())
            .bind(updated.received_atomic.to_string())
            .bind(updated.confirmed_atomic.to_string())
            .bind(updated.current_confirmations as i64)
            .bind(now_ts)
            .bind(&updated.id)
            .bind(updated.network.as_str())
            .execute(&mut *tx)
            .await?;
        }

        if let (Some(event_type), Some(webhook_url)) = (eval.event, updated.webhook_url.as_deref())
        {
            let outbox_id = Uuid::new_v4().to_string();
            let epay_payload = crate::epay::build_epay_notify_payload(&updated);

            let maybe_outbox = if let Some(epay_p) = epay_payload {
                // Only emit EPay TRADE_SUCCESS for timely `InvoicePaid`, never for `InvoiceLatePaid` (expired/cancelled)
                if event_type == WebhookEventType::InvoicePaid {
                    let body = serde_json::to_string(&epay_p)
                        .map_err(|e| sqlx::Error::Encode(Box::new(e)))?;
                    Some((crate::epay::EPAY_EVENT_TYPE, body))
                } else {
                    None
                }
            } else {
                let tx_hashes: Vec<&str> = payments
                    .iter()
                    .filter(|p| p.status != PaymentStatus::Reorged)
                    .map(|p| p.tx_hash.as_str())
                    .collect();
                let remaining_atomic = AtomicAmount(
                    updated
                        .expected_atomic
                        .0
                        .saturating_sub(updated.received_atomic.0),
                );
                let overpaid_atomic = AtomicAmount(
                    updated
                        .confirmed_atomic
                        .0
                        .saturating_sub(updated.expected_atomic.0),
                );
                let payload = serde_json::json!({
                    "event_id": outbox_id,
                    "event_type": event_type.as_str(),
                    "timestamp": now_ts,
                    "invoice": {
                        "id": updated.id,
                        "external_id": updated.external_id,
                        "network": updated.network.as_str(),
                        "chain": updated.chain.as_str(),
                        "chain_network": updated.network.chain_network_label(updated.chain),
                        "asset": updated.asset,
                        "status": updated.status.as_str(),
                        "expected_amount": updated.expected_atomic.format_decimal(updated.decimals),
                        "received_amount": updated.received_atomic.format_decimal(updated.decimals),
                        "confirmed_amount": updated.confirmed_atomic.format_decimal(updated.decimals),
                        "remaining_amount": remaining_atomic.format_decimal(updated.decimals),
                        "overpaid_amount": overpaid_atomic.format_decimal(updated.decimals),
                        "is_overpaid": overpaid_atomic.0 > 0,
                        "fiat_currency": updated.fiat_currency,
                        "fiat_amount": updated.fiat_amount,
                        "locked_rate": updated.locked_rate,
                        "deposit_address": updated.deposit_address,
                        "confirmations": updated.current_confirmations,
                        "required_confirmations": updated.required_confirmations,
                        "return_url": updated.return_url,
                        "metadata": updated.metadata,
                        "tx_hashes": tx_hashes,
                    }
                });
                Some((event_type.as_str(), payload.to_string()))
            };

            if let Some((outbox_event_type, payload_str)) = maybe_outbox {
                sqlx::query(
                    "INSERT INTO webhook_outbox (
                        id, invoice_id, webhook_url, event_type, payload_json,
                        status, attempts, next_retry_at, created_at, updated_at
                     ) VALUES (?, ?, ?, ?, ?, 'pending', 0, ?, ?, ?)",
                )
                .bind(&outbox_id)
                .bind(&updated.id)
                .bind(webhook_url)
                .bind(outbox_event_type)
                .bind(payload_str)
                .bind(now_ts)
                .bind(now_ts)
                .bind(now_ts)
                .execute(&mut *tx)
                .await?;
            }
        }

        tx.commit().await?;
        Ok((updated, eval.event))
    }

    /// Atomically force-resolves a non-terminal invoice inside a single `BEGIN IMMEDIATE` write lock
    /// so concurrent force-resolve clicks or racing watcher confirmations can never double-credit
    /// `confirmed_atomic` or manufacture phantom overpayments eligible for refunds.
    pub async fn force_resolve_invoice(
        &self,
        network: Network,
        invoice_id: &str,
        reason: &str,
        explicit_amount: Option<&str>,
        now_ts: i64,
        tolerance_bps: u32,
    ) -> Result<ForceResolveOutcome, sqlx::Error> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let Some(fresh_row) =
            sqlx::query("SELECT * FROM invoices WHERE id = ? AND network = ?")
                .bind(invoice_id)
                .bind(network.as_str())
                .fetch_optional(&mut *tx)
                .await?
        else {
            return Ok(ForceResolveOutcome::NotFound);
        };
        let fresh_invoice = row_to_invoice(fresh_row)?;
        if fresh_invoice.status.is_terminal() {
            return Ok(ForceResolveOutcome::Conflict(format!(
                "invoice {invoice_id} is already in terminal status {}",
                fresh_invoice.status
            )));
        }

        let credit_amount = match explicit_amount {
            Some(s) if !s.trim().is_empty() => {
                match AtomicAmount::parse_decimal_ceil(s, fresh_invoice.decimals) {
                    Ok(amt) => amt,
                    Err(e) => return Ok(ForceResolveOutcome::BadRequest(e.to_string())),
                }
            }
            _ => AtomicAmount(
                fresh_invoice
                    .expected_atomic
                    .0
                    .saturating_sub(fresh_invoice.confirmed_atomic.0)
                    .max(1),
            ),
        };

        let pay_id = Uuid::new_v4().to_string();
        let manual_tx_hash = format!("manual_{}", Uuid::new_v4().simple());
        let reason_trunc: String = reason.chars().take(128).collect();
        sqlx::query(
            "INSERT INTO payments (
                id, invoice_id, chain, network, tx_hash, output_index,
                amount_atomic, block_height, block_hash, confirmations, status,
                observed_at, updated_at
             ) VALUES (?, ?, ?, ?, ?, 0, ?, NULL, ?, ?, 'confirmed', ?, ?)",
        )
        .bind(&pay_id)
        .bind(&fresh_invoice.id)
        .bind(fresh_invoice.chain.as_str())
        .bind(fresh_invoice.network.as_str())
        .bind(&manual_tx_hash)
        .bind(credit_amount.to_string())
        .bind(&reason_trunc)
        .bind(fresh_invoice.required_confirmations as i64)
        .bind(now_ts)
        .bind(now_ts)
        .execute(&mut *tx)
        .await?;

        let pay_rows =
            sqlx::query("SELECT * FROM payments WHERE invoice_id = ? ORDER BY observed_at ASC")
                .bind(&fresh_invoice.id)
                .fetch_all(&mut *tx)
                .await?;
        let payments: Vec<PaymentRecord> = pay_rows
            .into_iter()
            .map(row_to_payment)
            .collect::<Result<_, _>>()?;

        let eval =
            crate::domain::evaluate_invoice_state(&fresh_invoice, &payments, now_ts, tolerance_bps);
        let mut updated = fresh_invoice.clone();
        updated.status = eval.new_status;
        updated.received_atomic = eval.received_atomic;
        updated.confirmed_atomic = eval.confirmed_atomic;
        updated.current_confirmations = eval.current_confirmations;
        updated.updated_at = now_ts;

        sqlx::query(
            "UPDATE invoices
             SET status = ?, received_atomic = ?, confirmed_atomic = ?,
                 current_confirmations = ?, updated_at = ?
             WHERE id = ? AND network = ?",
        )
        .bind(updated.status.as_str())
        .bind(updated.received_atomic.to_string())
        .bind(updated.confirmed_atomic.to_string())
        .bind(updated.current_confirmations as i64)
        .bind(now_ts)
        .bind(&updated.id)
        .bind(updated.network.as_str())
        .execute(&mut *tx)
        .await?;

        if let (Some(event_type), Some(webhook_url)) = (eval.event, updated.webhook_url.as_deref())
        {
            let outbox_id = Uuid::new_v4().to_string();
            let epay_payload = crate::epay::build_epay_notify_payload(&updated);
            let maybe_outbox = if let Some(epay_p) = epay_payload {
                if event_type == WebhookEventType::InvoicePaid {
                    let body = serde_json::to_string(&epay_p)
                        .map_err(|e| sqlx::Error::Encode(Box::new(e)))?;
                    Some((crate::epay::EPAY_EVENT_TYPE, body))
                } else {
                    None
                }
            } else {
                let tx_hashes: Vec<&str> = payments
                    .iter()
                    .filter(|p| p.status != PaymentStatus::Reorged)
                    .map(|p| p.tx_hash.as_str())
                    .collect();
                let remaining_atomic = AtomicAmount(
                    updated
                        .expected_atomic
                        .0
                        .saturating_sub(updated.received_atomic.0),
                );
                let overpaid_atomic = AtomicAmount(
                    updated
                        .confirmed_atomic
                        .0
                        .saturating_sub(updated.expected_atomic.0),
                );
                let payload = serde_json::json!({
                    "event_id": outbox_id,
                    "event_type": event_type.as_str(),
                    "timestamp": now_ts,
                    "invoice": {
                        "id": updated.id,
                        "external_id": updated.external_id,
                        "network": updated.network.as_str(),
                        "chain": updated.chain.as_str(),
                        "chain_network": updated.network.chain_network_label(updated.chain),
                        "asset": updated.asset,
                        "status": updated.status.as_str(),
                        "expected_amount": updated.expected_atomic.format_decimal(updated.decimals),
                        "received_amount": updated.received_atomic.format_decimal(updated.decimals),
                        "confirmed_amount": updated.confirmed_atomic.format_decimal(updated.decimals),
                        "remaining_amount": remaining_atomic.format_decimal(updated.decimals),
                        "overpaid_amount": overpaid_atomic.format_decimal(updated.decimals),
                        "is_overpaid": overpaid_atomic.0 > 0,
                        "fiat_currency": updated.fiat_currency,
                        "fiat_amount": updated.fiat_amount,
                        "locked_rate": updated.locked_rate,
                        "deposit_address": updated.deposit_address,
                        "confirmations": updated.current_confirmations,
                        "required_confirmations": updated.required_confirmations,
                        "return_url": updated.return_url,
                        "metadata": updated.metadata,
                        "tx_hashes": tx_hashes,
                    }
                });
                Some((event_type.as_str(), payload.to_string()))
            };

            if let Some((outbox_event_type, payload_str)) = maybe_outbox {
                sqlx::query(
                    "INSERT INTO webhook_outbox (
                        id, invoice_id, webhook_url, event_type, payload_json,
                        status, attempts, next_retry_at, created_at, updated_at
                     ) VALUES (?, ?, ?, ?, ?, 'pending', 0, ?, ?, ?)",
                )
                .bind(&outbox_id)
                .bind(&updated.id)
                .bind(webhook_url)
                .bind(outbox_event_type)
                .bind(payload_str)
                .bind(now_ts)
                .bind(now_ts)
                .bind(now_ts)
                .execute(&mut *tx)
                .await?;
            }
        }

        let audit_id = Uuid::new_v4().to_string();
        let audit_details = serde_json::json!({
            "reason": reason,
            "credit_atomic": credit_amount.to_string(),
            "new_status": updated.status.as_str(),
            "manual_tx_hash": manual_tx_hash,
        });
        sqlx::query(
            "INSERT INTO audit_logs (id, invoice_id, action, details_json, created_at) VALUES (?, ?, ?, ?, ?)",
        )
        .bind(&audit_id)
        .bind(&updated.id)
        .bind("force_resolve")
        .bind(audit_details.to_string())
        .bind(now_ts)
        .execute(&mut *tx)
        .await?;

        tx.commit().await?;
        Ok(ForceResolveOutcome::Resolved {
            invoice: Box::new(updated),
            event: eval.event,
            credit_amount,
        })
    }

    pub async fn find_payment_owner(
        &self,
        chain: Chain,
        network: Network,
        tx_hash: &str,
        output_index: i64,
    ) -> Result<Option<String>, sqlx::Error> {
        let canon = canonicalize_tx_hash(chain, tx_hash);
        if chain.is_evm() || matches!(chain, Chain::Tron | Chain::Xmr) {
            sqlx::query_scalar(
                "SELECT invoice_id FROM payments
                 WHERE chain = ? AND network = ? AND LOWER(tx_hash) = ? AND output_index = ?",
            )
            .bind(chain.as_str())
            .bind(network.as_str())
            .bind(&canon)
            .bind(output_index)
            .fetch_optional(&self.pool)
            .await
        } else {
            sqlx::query_scalar(
                "SELECT invoice_id FROM payments
                 WHERE chain = ? AND network = ? AND tx_hash = ? AND output_index = ?",
            )
            .bind(chain.as_str())
            .bind(network.as_str())
            .bind(&canon)
            .bind(output_index)
            .fetch_optional(&self.pool)
            .await
        }
    }

    /// Atomically reserves an EPay `out_trade_no` namespace slot (`"invoice"` or `"session"`)
    /// inside `BEGIN IMMEDIATE` so concurrent `/submit.php` and `/mapi.php` calls can never race
    /// to create duplicate active price locks for the same merchant order.
    /// Automatically reclaims orphaned reservations (>60s old with no backing invoice/session)
    /// so a mid-request timeout/crash never permanently locks an `out_trade_no`.
    pub async fn reserve_epay_order_slot(
        &self,
        network: Network,
        out_trade_no: &str,
        kind: &str,
        target_id: &str,
        now_ts: i64,
    ) -> Result<Option<(String, String)>, sqlx::Error> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let existing = sqlx::query(
            "SELECT kind, target_id, created_at FROM epay_orders WHERE network = ? AND out_trade_no = ?",
        )
        .bind(network.as_str())
        .bind(out_trade_no)
        .fetch_optional(&mut *tx)
        .await?;
        if let Some(row) = existing {
            let k: String = row.try_get("kind")?;
            let tid: String = row.try_get("target_id")?;
            let created_at: i64 = row.try_get("created_at")?;
            // Reclaim stale orphan slots (>60s old) if no backing invoice or checkout session was persisted
            if now_ts.saturating_sub(created_at) >= 60 {
                let has_inv: Option<String> = sqlx::query_scalar(
                    "SELECT id FROM invoices WHERE network = ? AND idempotency_key = ? LIMIT 1",
                )
                .bind(network.as_str())
                .bind(format!("epay:{out_trade_no}"))
                .fetch_optional(&mut *tx)
                .await?;
                let has_sess: Option<String> = sqlx::query_scalar(
                    "SELECT id FROM checkout_sessions WHERE network = ? AND idempotency_key = ? LIMIT 1",
                )
                .bind(network.as_str())
                .bind(format!("epay-sess:{out_trade_no}"))
                .fetch_optional(&mut *tx)
                .await?;
                if has_inv.is_none() && has_sess.is_none() {
                    sqlx::query(
                        "UPDATE epay_orders SET kind = ?, target_id = ?, created_at = ?
                         WHERE network = ? AND out_trade_no = ?",
                    )
                    .bind(kind)
                    .bind(target_id)
                    .bind(now_ts)
                    .bind(network.as_str())
                    .bind(out_trade_no)
                    .execute(&mut *tx)
                    .await?;
                    tx.commit().await?;
                    return Ok(None);
                }
            }
            tx.commit().await?;
            return Ok(Some((k, tid)));
        }
        sqlx::query(
            "INSERT INTO epay_orders (network, out_trade_no, kind, target_id, created_at)
             VALUES (?, ?, ?, ?, ?)",
        )
        .bind(network.as_str())
        .bind(out_trade_no)
        .bind(kind)
        .bind(target_id)
        .bind(now_ts)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(None)
    }

    /// Releases an EPay order reservation on creation failure ONLY if no backing invoice/session exists.
    pub async fn release_epay_order_slot(
        &self,
        network: Network,
        out_trade_no: &str,
        target_id: &str,
    ) -> Result<(), sqlx::Error> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let has_inv: Option<String> = sqlx::query_scalar(
            "SELECT id FROM invoices WHERE network = ? AND idempotency_key = ? LIMIT 1",
        )
        .bind(network.as_str())
        .bind(format!("epay:{out_trade_no}"))
        .fetch_optional(&mut *tx)
        .await?;
        let has_sess: Option<String> = sqlx::query_scalar(
            "SELECT id FROM checkout_sessions WHERE network = ? AND idempotency_key = ? LIMIT 1",
        )
        .bind(network.as_str())
        .bind(format!("epay-sess:{out_trade_no}"))
        .fetch_optional(&mut *tx)
        .await?;
        if has_inv.is_none() && has_sess.is_none() {
            sqlx::query(
                "DELETE FROM epay_orders WHERE network = ? AND out_trade_no = ? AND target_id = ?",
            )
            .bind(network.as_str())
            .bind(out_trade_no)
            .bind(target_id)
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
        Ok(())
    }

    pub async fn fetch_due_webhooks(
        &self,
        now_ts: i64,
        limit: i64,
    ) -> Result<Vec<WebhookOutboxItem>, sqlx::Error> {
        let rows = sqlx::query(
            "SELECT * FROM webhook_outbox
             WHERE status = 'pending' AND next_retry_at <= ?
               AND (lease_until IS NULL OR lease_until <= ?)
             ORDER BY CASE WHEN attempts = 0 THEN 0 ELSE 1 END ASC, next_retry_at ASC LIMIT ?",
        )
        .bind(now_ts)
        .bind(now_ts)
        .bind(limit)
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter().map(row_to_outbox).collect()
    }

    /// Atomically claims due webhooks for `network` with an expiring lease token so transient DB errors,
    /// cross-network shared DBs, or concurrent delivery loops cannot double-fire webhooks or leak across networks.
    /// Fresh events (`attempts = 0`) are prioritized ahead of retries to prevent failing endpoints
    /// from starving healthy `invoice.paid` deliveries.
    pub async fn claim_due_webhooks(
        &self,
        network: Network,
        now_ts: i64,
        limit: i64,
        lease_ttl_secs: i64,
    ) -> Result<Vec<WebhookOutboxItem>, sqlx::Error> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let lease_token = Uuid::new_v4().simple().to_string();
        let lease_until = now_ts.saturating_add(lease_ttl_secs.max(15));
        let candidate_ids: Vec<String> = sqlx::query_scalar(
            "SELECT w.id FROM webhook_outbox w
             LEFT JOIN invoices i ON w.invoice_id = i.id
             LEFT JOIN payouts p ON w.payout_id = p.id
             WHERE w.status = 'pending'
               AND w.next_retry_at <= ?
               AND (w.lease_until IS NULL OR w.lease_until <= ?)
               AND COALESCE(i.network, p.network, ?) = ?
             ORDER BY CASE WHEN w.attempts = 0 THEN 0 ELSE 1 END ASC, w.next_retry_at ASC
             LIMIT ?",
        )
        .bind(now_ts)
        .bind(now_ts)
        .bind(network.as_str())
        .bind(network.as_str())
        .bind(limit.clamp(1, 100))
        .fetch_all(&mut *tx)
        .await?;

        if candidate_ids.is_empty() {
            tx.commit().await?;
            return Ok(Vec::new());
        }

        let mut claimed = Vec::with_capacity(candidate_ids.len());
        for id in &candidate_ids {
            if let Some(row) = sqlx::query(
                "UPDATE webhook_outbox
                 SET lease_token = ?, lease_until = ?, updated_at = ?
                 WHERE id = ? AND status = 'pending'
                   AND (lease_until IS NULL OR lease_until <= ?)
                 RETURNING *",
            )
            .bind(&lease_token)
            .bind(lease_until)
            .bind(now_ts)
            .bind(id)
            .bind(now_ts)
            .fetch_optional(&mut *tx)
            .await?
            {
                claimed.push(row_to_outbox(row)?);
            }
        }
        tx.commit().await?;
        Ok(claimed)
    }

    pub async fn mark_webhook_delivered(&self, id: &str, now_ts: i64) -> Result<(), sqlx::Error> {
        let _ = self.mark_webhook_delivered_leased(id, None, now_ts).await?;
        Ok(())
    }

    pub async fn mark_webhook_delivered_leased(
        &self,
        id: &str,
        lease_token: Option<&str>,
        now_ts: i64,
    ) -> Result<bool, sqlx::Error> {
        let res = if let Some(tok) = lease_token {
            sqlx::query(
                "UPDATE webhook_outbox
                 SET status = 'delivered', lease_token = NULL, lease_until = NULL, updated_at = ?, last_error = NULL
                 WHERE id = ? AND lease_token = ?",
            )
            .bind(now_ts)
            .bind(id)
            .bind(tok)
            .execute(&self.pool)
            .await?
        } else {
            sqlx::query(
                "UPDATE webhook_outbox
                 SET status = 'delivered', lease_token = NULL, lease_until = NULL, updated_at = ?, last_error = NULL
                 WHERE id = ?",
            )
            .bind(now_ts)
            .bind(id)
            .execute(&self.pool)
            .await?
        };
        Ok(res.rows_affected() > 0)
    }

    pub async fn mark_webhook_retry(
        &self,
        id: &str,
        attempts: i64,
        next_retry_at: i64,
        dead_letter: bool,
        last_error: &str,
        now_ts: i64,
    ) -> Result<(), sqlx::Error> {
        let _ = self
            .mark_webhook_retry_leased(
                id,
                None,
                attempts,
                next_retry_at,
                dead_letter,
                last_error,
                now_ts,
            )
            .await?;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn mark_webhook_retry_leased(
        &self,
        id: &str,
        lease_token: Option<&str>,
        attempts: i64,
        next_retry_at: i64,
        dead_letter: bool,
        last_error: &str,
        now_ts: i64,
    ) -> Result<bool, sqlx::Error> {
        let status = if dead_letter {
            "dead_letter"
        } else {
            "pending"
        };
        let res = if let Some(tok) = lease_token {
            sqlx::query(
                "UPDATE webhook_outbox
                 SET status = ?, attempts = ?, next_retry_at = ?, last_error = ?,
                     lease_token = NULL, lease_until = NULL, updated_at = ?
                 WHERE id = ? AND lease_token = ?",
            )
            .bind(status)
            .bind(attempts)
            .bind(next_retry_at)
            .bind(last_error)
            .bind(now_ts)
            .bind(id)
            .bind(tok)
            .execute(&self.pool)
            .await?
        } else {
            sqlx::query(
                "UPDATE webhook_outbox
                 SET status = ?, attempts = ?, next_retry_at = ?, last_error = ?,
                     lease_token = NULL, lease_until = NULL, updated_at = ?
                 WHERE id = ?",
            )
            .bind(status)
            .bind(attempts)
            .bind(next_retry_at)
            .bind(last_error)
            .bind(now_ts)
            .bind(id)
            .execute(&self.pool)
            .await?
        };
        Ok(res.rows_affected() > 0)
    }

    pub async fn list_webhooks(
        &self,
        network: Network,
        limit: i64,
    ) -> Result<Vec<WebhookOutboxItem>, sqlx::Error> {
        let rows = sqlx::query(
            "SELECT w.* FROM webhook_outbox w
             LEFT JOIN invoices i ON w.invoice_id = i.id
             LEFT JOIN payouts p ON w.payout_id = p.id
             WHERE COALESCE(i.network, p.network, ?) = ?
             ORDER BY w.created_at DESC LIMIT ?",
        )
        .bind(network.as_str())
        .bind(network.as_str())
        .bind(limit)
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter().map(row_to_outbox).collect()
    }

    pub async fn list_dead_letter_webhooks(
        &self,
        network: Network,
        limit: i64,
    ) -> Result<Vec<WebhookOutboxItem>, sqlx::Error> {
        let rows = sqlx::query(
            "SELECT w.* FROM webhook_outbox w
             LEFT JOIN invoices i ON w.invoice_id = i.id
             LEFT JOIN payouts p ON w.payout_id = p.id
             WHERE w.status = 'dead_letter'
               AND COALESCE(i.network, p.network, ?) = ?
             ORDER BY w.updated_at DESC LIMIT ?",
        )
        .bind(network.as_str())
        .bind(network.as_str())
        .bind(limit)
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter().map(row_to_outbox).collect()
    }

    pub async fn replay_webhook(
        &self,
        network: Network,
        id: &str,
        now_ts: i64,
    ) -> Result<bool, sqlx::Error> {
        let res = sqlx::query(
            "UPDATE webhook_outbox
             SET status = 'pending', attempts = 0, next_retry_at = ?,
                 lease_token = NULL, lease_until = NULL, updated_at = ?
             WHERE id = ?
               AND id IN (
                   SELECT w.id FROM webhook_outbox w
                   LEFT JOIN invoices i ON w.invoice_id = i.id
                   LEFT JOIN payouts p ON w.payout_id = p.id
                   WHERE w.id = ? AND COALESCE(i.network, p.network, ?) = ?
               )",
        )
        .bind(now_ts)
        .bind(now_ts)
        .bind(id)
        .bind(id)
        .bind(network.as_str())
        .bind(network.as_str())
        .execute(&self.pool)
        .await?;
        Ok(res.rows_affected() > 0)
    }

    /// Atomically cancel a pending invoice with zero received funds.
    /// Cancelled invoices remain inside `watch_until` so late on-chain deposits are still caught as `late_paid` / `underpaid`.
    pub async fn cancel_invoice(
        &self,
        network: Network,
        invoice_id: &str,
        now_ts: i64,
    ) -> Result<CancelOutcome, sqlx::Error> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let Some(row) = sqlx::query("SELECT * FROM invoices WHERE id = ? AND network = ?")
            .bind(invoice_id)
            .bind(network.as_str())
            .fetch_optional(&mut *tx)
            .await?
        else {
            return Ok(CancelOutcome::NotFound);
        };
        let inv = row_to_invoice(row)?;

        if inv.status != InvoiceStatus::Pending {
            return Ok(CancelOutcome::Conflict(format!(
                "only pending invoices can be cancelled (current status: {})",
                inv.status
            )));
        }
        if inv.received_atomic.0 > 0 {
            return Ok(CancelOutcome::Conflict(
                "cannot cancel an invoice that already has observed funds".into(),
            ));
        }

        let res = sqlx::query(
            "UPDATE invoices
             SET status = 'cancelled', cancelled_at = ?, updated_at = ?
             WHERE id = ? AND network = ? AND status = 'pending' AND received_atomic = '0'",
        )
        .bind(now_ts)
        .bind(now_ts)
        .bind(invoice_id)
        .bind(network.as_str())
        .execute(&mut *tx)
        .await?;
        if res.rows_affected() == 0 {
            return Ok(CancelOutcome::Conflict(
                "invoice state changed concurrently; cannot cancel".into(),
            ));
        }

        let mut updated = inv;
        updated.status = InvoiceStatus::Cancelled;
        updated.cancelled_at = Some(now_ts);
        updated.updated_at = now_ts;

        let mut webhook_queued = false;
        if let Some(webhook_url) = updated.webhook_url.as_deref()
            && crate::epay::extract_epay_meta(&updated).is_none()
        {
            let outbox_id = Uuid::new_v4().to_string();
            let remaining_atomic = AtomicAmount(
                updated
                    .expected_atomic
                    .0
                    .saturating_sub(updated.received_atomic.0),
            );
            let payload = serde_json::json!({
                "event_id": outbox_id,
                "event_type": WebhookEventType::InvoiceCancelled.as_str(),
                "timestamp": now_ts,
                "invoice": {
                    "id": updated.id,
                    "external_id": updated.external_id,
                    "network": updated.network.as_str(),
                    "chain": updated.chain.as_str(),
                    "chain_network": updated.network.chain_network_label(updated.chain),
                    "asset": updated.asset,
                    "status": updated.status.as_str(),
                    "expected_amount": updated.expected_atomic.format_decimal(updated.decimals),
                    "received_amount": updated.received_atomic.format_decimal(updated.decimals),
                    "confirmed_amount": updated.confirmed_atomic.format_decimal(updated.decimals),
                    "remaining_amount": remaining_atomic.format_decimal(updated.decimals),
                    "overpaid_amount": "0",
                    "is_overpaid": false,
                    "fiat_currency": updated.fiat_currency,
                    "fiat_amount": updated.fiat_amount,
                    "locked_rate": updated.locked_rate,
                    "deposit_address": updated.deposit_address,
                    "confirmations": updated.current_confirmations,
                    "required_confirmations": updated.required_confirmations,
                    "return_url": updated.return_url,
                    "metadata": updated.metadata,
                    "tx_hashes": [],
                }
            });
            sqlx::query(
                "INSERT INTO webhook_outbox (
                    id, invoice_id, webhook_url, event_type, payload_json,
                    status, attempts, next_retry_at, created_at, updated_at
                 ) VALUES (?, ?, ?, ?, ?, 'pending', 0, ?, ?, ?)",
            )
            .bind(&outbox_id)
            .bind(&updated.id)
            .bind(webhook_url)
            .bind(WebhookEventType::InvoiceCancelled.as_str())
            .bind(payload.to_string())
            .bind(now_ts)
            .bind(now_ts)
            .bind(now_ts)
            .execute(&mut *tx)
            .await?;
            webhook_queued = true;
        }

        let audit_id = Uuid::new_v4().to_string();
        sqlx::query(
            "INSERT INTO audit_logs (id, invoice_id, action, details_json, created_at) VALUES (?, ?, ?, ?, ?)",
        )
        .bind(&audit_id)
        .bind(&updated.id)
        .bind("cancel_invoice")
        .bind(r#"{"reason":"cancelled via API"}"#)
        .bind(now_ts)
        .execute(&mut *tx)
        .await?;

        tx.commit().await?;
        Ok(CancelOutcome::Cancelled {
            invoice: Box::new(updated),
            webhook_queued,
        })
    }

    pub async fn resolve_exception(
        &self,
        network: Network,
        invoice_id: &str,
        note: &str,
        refund_tx_hash: Option<&str>,
        now_ts: i64,
    ) -> Result<Result<Option<Invoice>, String>, sqlx::Error> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        if let Some(new_hash) = refund_tx_hash {
            let active_or_confirmed_refund: Option<(String, String)> = sqlx::query_as(
                "SELECT id, status FROM payouts
                 WHERE network = ? AND invoice_id = ? AND kind = 'refund'
                   AND status IN ('pending_approval', 'approved', 'leased', 'broadcasted', 'broadcast_uncertain', 'confirmed')
                 LIMIT 1",
            )
            .bind(network.as_str())
            .bind(invoice_id)
            .fetch_optional(&mut *tx)
            .await?;
            if let Some((pid, st)) = active_or_confirmed_refund {
                return Ok(Err(format!(
                    "cannot record manual refund_tx_hash while automated refund payout {pid} is in status {st}"
                )));
            }
            let existing_hash: Option<Option<String>> = sqlx::query_scalar(
                "SELECT refund_tx_hash FROM invoices WHERE id = ? AND network = ?",
            )
            .bind(invoice_id)
            .bind(network.as_str())
            .fetch_optional(&mut *tx)
            .await?;
            if let Some(Some(prev_hash)) = existing_hash
                && prev_hash != new_hash
            {
                return Ok(Err(format!(
                    "invoice {invoice_id} already has an authoritative refund_tx_hash recorded ({prev_hash})"
                )));
            }
        }
        // Preserve any previously recorded refund_tx_hash when `refund_tx_hash` is None
        // so updating an exception note can never erase the double-refund guard.
        let res = sqlx::query(
            "UPDATE invoices
             SET resolved_at = ?, resolved_note = ?, refund_tx_hash = COALESCE(refund_tx_hash, ?), updated_at = ?
             WHERE id = ? AND network = ?",
        )
        .bind(now_ts)
        .bind(note)
        .bind(refund_tx_hash)
        .bind(now_ts)
        .bind(invoice_id)
        .bind(network.as_str())
        .execute(&mut *tx)
        .await?;

        if res.rows_affected() == 0 {
            return Ok(Ok(None));
        }

        let details = serde_json::json!({
            "note": note,
            "refund_tx_hash": refund_tx_hash,
        });
        let audit_id = Uuid::new_v4().to_string();
        sqlx::query(
            "INSERT INTO audit_logs (id, invoice_id, action, details_json, created_at) VALUES (?, ?, ?, ?, ?)",
        )
        .bind(&audit_id)
        .bind(invoice_id)
        .bind("resolve_exception")
        .bind(details.to_string())
        .bind(now_ts)
        .execute(&mut *tx)
        .await?;

        let row = sqlx::query("SELECT * FROM invoices WHERE id = ? AND network = ?")
            .bind(invoice_id)
            .bind(network.as_str())
            .fetch_one(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(Ok(Some(row_to_invoice(row)?)))
    }

    pub async fn record_audit_log(
        &self,
        invoice_id: Option<&str>,
        action: &str,
        details: Option<serde_json::Value>,
        now_ts: i64,
    ) -> Result<(), sqlx::Error> {
        let id = Uuid::new_v4().to_string();
        let details_str = details.map(|v| v.to_string());
        sqlx::query(
            "INSERT INTO audit_logs (id, invoice_id, action, details_json, created_at) VALUES (?, ?, ?, ?, ?)",
        )
        .bind(&id)
        .bind(invoice_id)
        .bind(action)
        .bind(details_str)
        .bind(now_ts)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn list_audit_logs(&self, limit: i64) -> Result<Vec<AuditLogEntry>, sqlx::Error> {
        let rows = sqlx::query("SELECT * FROM audit_logs ORDER BY created_at DESC LIMIT ?")
            .bind(limit)
            .fetch_all(&self.pool)
            .await?;
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            let details_s: Option<String> = r.try_get("details_json")?;
            let details = details_s.and_then(|s| serde_json::from_str(&s).ok());
            out.push(AuditLogEntry {
                id: r.try_get("id")?,
                invoice_id: r.try_get("invoice_id")?,
                action: r.try_get("action")?,
                details,
                created_at: r.try_get("created_at")?,
            });
        }
        Ok(out)
    }

    /// Export funded invoices (with derivation_index and non-reorged tx_hashes) for offline watch-only sweeping & financial reconciliation.
    /// Uses SQL-side filtering + batched IN queries to avoid N+1 overhead and unbounded memory growth.
    pub async fn list_sweep_export(
        &self,
        network: Network,
        chain_filter: Option<Chain>,
        include_unconfirmed: bool,
        since: Option<i64>,
        until: Option<i64>,
        limit: i64,
    ) -> Result<Vec<SweepExportRow>, sqlx::Error> {
        let mut sql = String::from("SELECT * FROM invoices WHERE network = ?");
        if include_unconfirmed {
            sql.push_str(" AND received_atomic != '0'");
        } else {
            sql.push_str(" AND confirmed_atomic != '0'");
        }
        if chain_filter.is_some() {
            sql.push_str(" AND chain = ?");
        }
        if since.is_some() {
            sql.push_str(" AND created_at >= ?");
        }
        if until.is_some() {
            sql.push_str(" AND created_at <= ?");
        }
        sql.push_str(" ORDER BY created_at DESC LIMIT ?");

        let mut q = sqlx::query(&sql).bind(network.as_str());
        if let Some(c) = chain_filter {
            q = q.bind(c.as_str());
        }
        if let Some(s) = since {
            q = q.bind(s);
        }
        if let Some(u) = until {
            q = q.bind(u);
        }
        let rows = q.bind(limit.clamp(1, 10_000)).fetch_all(&self.pool).await?;
        let invoices: Vec<Invoice> = rows
            .into_iter()
            .map(row_to_invoice)
            .collect::<Result<_, _>>()?;

        // Batch-fetch non-reorged tx_hashes in chunks of 400 invoice IDs (eliminates N+1 queries)
        let mut tx_map: std::collections::HashMap<String, Vec<String>> =
            std::collections::HashMap::with_capacity(invoices.len());
        let ids: Vec<&str> = invoices.iter().map(|i| i.id.as_str()).collect();
        for chunk in ids.chunks(400) {
            let placeholders = vec!["?"; chunk.len()].join(", ");
            let pay_sql = format!(
                "SELECT invoice_id, tx_hash FROM payments
                 WHERE invoice_id IN ({placeholders}) AND status != 'reorged'
                 ORDER BY observed_at ASC"
            );
            let mut pq = sqlx::query(&pay_sql);
            for id in chunk {
                pq = pq.bind(*id);
            }
            let pay_rows = pq.fetch_all(&self.pool).await?;
            for pr in pay_rows {
                let inv_id: String = pr.try_get("invoice_id")?;
                let tx_hash: String = pr.try_get("tx_hash")?;
                tx_map.entry(inv_id).or_default().push(tx_hash);
            }
        }

        let mut out = Vec::with_capacity(invoices.len());
        for inv in invoices {
            let has_funds = if include_unconfirmed {
                inv.received_atomic.0 > 0
            } else {
                inv.confirmed_atomic.0 > 0
            };
            if !has_funds {
                continue;
            }
            let tx_hashes = tx_map.remove(&inv.id).unwrap_or_default();
            out.push(SweepExportRow {
                invoice_id: inv.id,
                external_id: inv.external_id,
                network: inv.network,
                chain: inv.chain,
                chain_network: inv.network.chain_network_label(inv.chain).to_string(),
                asset: inv.asset,
                contract: inv.contract,
                decimals: inv.decimals,
                address_mode: inv.address_mode,
                deposit_address: inv.deposit_address,
                derivation_index: inv.derivation_index,
                sol_mode: inv.sol_mode,
                status: inv.status,
                expected_amount: inv.expected_atomic.format_decimal(inv.decimals),
                confirmed_amount: inv.confirmed_atomic.format_decimal(inv.decimals),
                confirmed_atomic: inv.confirmed_atomic.to_string(),
                received_amount: inv.received_atomic.format_decimal(inv.decimals),
                fiat_currency: inv.fiat_currency,
                fiat_amount: inv.fiat_amount,
                locked_rate: inv.locked_rate,
                tx_hashes,
                resolved_at: inv.resolved_at,
                resolved_note: inv.resolved_note,
                refund_tx_hash: inv.refund_tx_hash,
                created_at: inv.created_at,
            });
        }
        Ok(out)
    }

    pub async fn insert_checkout_session(&self, sess: &CheckoutSession) -> Result<(), sqlx::Error> {
        let chains_str = sess
            .allowed_chains
            .as_ref()
            .map(serde_json::to_string)
            .transpose()
            .map_err(|e| sqlx::Error::Encode(Box::new(e)))?;
        let assets_str = sess
            .allowed_assets
            .as_ref()
            .map(serde_json::to_string)
            .transpose()
            .map_err(|e| sqlx::Error::Encode(Box::new(e)))?;
        let meta_str = sess
            .metadata
            .as_ref()
            .map(serde_json::to_string)
            .transpose()
            .map_err(|e| sqlx::Error::Encode(Box::new(e)))?;

        sqlx::query(
            "INSERT INTO checkout_sessions (
                id, idempotency_key, external_id, network, fiat_currency, fiat_amount,
                allowed_chains_json, allowed_assets_json, webhook_url, return_url, metadata_json,
                invoice_id, expires_at, created_at, updated_at
             ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(&sess.id)
        .bind(&sess.idempotency_key)
        .bind(&sess.external_id)
        .bind(sess.network.as_str())
        .bind(&sess.fiat_currency)
        .bind(&sess.fiat_amount)
        .bind(chains_str)
        .bind(assets_str)
        .bind(&sess.webhook_url)
        .bind(&sess.return_url)
        .bind(meta_str)
        .bind(&sess.invoice_id)
        .bind(sess.expires_at)
        .bind(sess.created_at)
        .bind(sess.updated_at)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn get_checkout_session(
        &self,
        id: &str,
    ) -> Result<Option<CheckoutSession>, sqlx::Error> {
        let row = sqlx::query("SELECT * FROM checkout_sessions WHERE id = ?")
            .bind(id)
            .fetch_optional(&self.pool)
            .await?;
        row.map(row_to_checkout_session).transpose()
    }

    pub async fn find_checkout_session_by_idempotency(
        &self,
        network: Network,
        key: &str,
    ) -> Result<Option<CheckoutSession>, sqlx::Error> {
        let row = sqlx::query(
            "SELECT * FROM checkout_sessions WHERE network = ? AND idempotency_key = ?",
        )
        .bind(network.as_str())
        .bind(key)
        .fetch_optional(&self.pool)
        .await?;
        row.map(row_to_checkout_session).transpose()
    }

    pub async fn find_checkout_session_by_external_id(
        &self,
        network: Network,
        external_id: &str,
    ) -> Result<Option<CheckoutSession>, sqlx::Error> {
        let row = sqlx::query(
            "SELECT * FROM checkout_sessions WHERE network = ? AND external_id = ? ORDER BY created_at DESC LIMIT 1",
        )
        .bind(network.as_str())
        .bind(external_id)
        .fetch_optional(&self.pool)
        .await?;
        row.map(row_to_checkout_session).transpose()
    }

    pub async fn bind_invoice_to_checkout_session(
        &self,
        session_id: &str,
        invoice_id: &str,
        now_ts: i64,
    ) -> Result<bool, sqlx::Error> {
        let res = sqlx::query(
            "UPDATE checkout_sessions SET invoice_id = ?, updated_at = ? WHERE id = ? AND invoice_id IS NULL",
        )
        .bind(invoice_id)
        .bind(now_ts)
        .bind(session_id)
        .execute(&self.pool)
        .await?;
        Ok(res.rows_affected() > 0)
    }

    // ──────────────────────── Payout / Refund Intent Queue ────────────────────────

    pub async fn get_payout(&self, id: &str) -> Result<Option<Payout>, sqlx::Error> {
        let row = sqlx::query("SELECT * FROM payouts WHERE id = ?")
            .bind(id)
            .fetch_optional(&self.pool)
            .await?;
        row.map(row_to_payout).transpose()
    }

    pub async fn find_payout_by_idempotency(
        &self,
        network: Network,
        key: &str,
    ) -> Result<Option<Payout>, sqlx::Error> {
        let row = sqlx::query("SELECT * FROM payouts WHERE network = ? AND idempotency_key = ?")
            .bind(network.as_str())
            .bind(key)
            .fetch_optional(&self.pool)
            .await?;
        row.map(row_to_payout).transpose()
    }

    pub async fn list_payouts(
        &self,
        network: Network,
        status: Option<PayoutStatus>,
        limit: i64,
    ) -> Result<Vec<Payout>, sqlx::Error> {
        let rows = if let Some(st) = status {
            sqlx::query(
                "SELECT * FROM payouts WHERE network = ? AND status = ? ORDER BY created_at DESC LIMIT ?",
            )
            .bind(network.as_str())
            .bind(st.as_str())
            .bind(limit.clamp(1, 500))
            .fetch_all(&self.pool)
            .await?
        } else {
            sqlx::query("SELECT * FROM payouts WHERE network = ? ORDER BY created_at DESC LIMIT ?")
                .bind(network.as_str())
                .bind(limit.clamp(1, 500))
                .fetch_all(&self.pool)
                .await?
        };
        rows.into_iter().map(row_to_payout).collect()
    }

    pub async fn approve_payout(
        &self,
        network: Network,
        id: &str,
        approved_by: &str,
        policy: &PayoutPolicy,
        now_ts: i64,
    ) -> Result<Result<Option<Payout>, String>, sqlx::Error> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let Some(row) = sqlx::query("SELECT * FROM payouts WHERE id = ? AND network = ?")
            .bind(id)
            .bind(network.as_str())
            .fetch_optional(&mut *tx)
            .await?
        else {
            return Ok(Ok(None));
        };
        let mut payout = row_to_payout(row)?;
        if payout.status != PayoutStatus::PendingApproval {
            return Ok(Err(format!(
                "payout {id} cannot be approved from status {}",
                payout.status
            )));
        }

        // For Refund payouts, re-verify invoice state inside the write lock (blocks double-refund after manual
        // resolution and blocks approving a refund whose Underpaid partial deposit was reorged).
        if payout.kind == PayoutKind::Refund {
            let Some(ref inv_id) = payout.invoice_id else {
                return Ok(Err("refund payout is missing invoice_id".into()));
            };
            let Some(inv_row) =
                sqlx::query("SELECT * FROM invoices WHERE id = ? AND network = ?")
                    .bind(inv_id)
                    .bind(network.as_str())
                    .fetch_optional(&mut *tx)
                    .await?
            else {
                return Ok(Err(format!("referenced invoice {inv_id} not found")));
            };
            let inv = row_to_invoice(inv_row)?;
            if inv.refund_tx_hash.is_some() {
                return Ok(Err(format!(
                    "invoice {inv_id} already has a recorded refund_tx_hash"
                )));
            }
            if payout.amount_atomic > inv.confirmed_atomic {
                return Ok(Err(format!(
                    "refund amount {} now exceeds invoice confirmed amount {}",
                    payout.amount_atomic.format_decimal(inv.decimals),
                    inv.confirmed_atomic.format_decimal(inv.decimals)
                )));
            }
        }

        // Re-evaluate current policy & rolling 24h approved/executed spend (both chain-scoped & asset-wide)
        let (daily_chain_dec, daily_asset_dec) = sum_rolling_24h_spend_both_decimal(
            &mut tx,
            network,
            payout.chain,
            &payout.asset,
            now_ts - 86_400,
            true,
            Some(&payout.id),
        )
        .await?;

        if let Err(v) = evaluate_payout_policy_dual_decimal(
            policy,
            payout.chain,
            &payout.asset,
            payout.decimals,
            payout.kind,
            &payout.to_address,
            payout.amount_atomic,
            daily_chain_dec,
            daily_asset_dec,
            network == Network::Mainnet,
        ) {
            return Ok(Err(v.to_string()));
        }

        let res = sqlx::query(
            "UPDATE payouts
             SET status = 'approved', approved_by = ?, approved_at = ?, updated_at = ?
             WHERE id = ? AND network = ? AND status = 'pending_approval'",
        )
        .bind(approved_by)
        .bind(now_ts)
        .bind(now_ts)
        .bind(id)
        .bind(network.as_str())
        .execute(&mut *tx)
        .await?;
        if res.rows_affected() != 1 {
            return Ok(Err("payout state changed concurrently".into()));
        }

        payout.status = PayoutStatus::Approved;
        payout.approved_by = Some(approved_by.to_string());
        payout.approved_at = Some(now_ts);
        payout.updated_at = now_ts;

        enqueue_payout_webhook(
            &mut tx,
            &payout,
            PayoutWebhookEventType::PayoutApproved,
            now_ts,
        )
        .await?;
        tx.commit().await?;
        Ok(Ok(Some(payout)))
    }

    pub async fn reject_payout(
        &self,
        network: Network,
        id: &str,
        reason: &str,
        now_ts: i64,
    ) -> Result<Option<Payout>, sqlx::Error> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let Some(row) = sqlx::query("SELECT * FROM payouts WHERE id = ? AND network = ?")
            .bind(id)
            .bind(network.as_str())
            .fetch_optional(&mut *tx)
            .await?
        else {
            return Ok(None);
        };
        let mut payout = row_to_payout(row)?;
        if !matches!(
            payout.status,
            PayoutStatus::PendingApproval | PayoutStatus::Approved
        ) {
            return Ok(None);
        }

        let res = sqlx::query(
            "UPDATE payouts
             SET status = 'rejected', rejected_reason = ?, updated_at = ?
             WHERE id = ? AND network = ? AND status IN ('pending_approval', 'approved')",
        )
        .bind(reason)
        .bind(now_ts)
        .bind(id)
        .bind(network.as_str())
        .execute(&mut *tx)
        .await?;
        if res.rows_affected() != 1 {
            return Ok(None);
        }

        payout.status = PayoutStatus::Rejected;
        payout.rejected_reason = Some(reason.to_string());
        payout.updated_at = now_ts;

        enqueue_payout_webhook(
            &mut tx,
            &payout,
            PayoutWebhookEventType::PayoutRejected,
            now_ts,
        )
        .await?;
        tx.commit().await?;
        Ok(Some(payout))
    }

    pub async fn cancel_payout(
        &self,
        network: Network,
        id: &str,
        now_ts: i64,
    ) -> Result<Option<Payout>, sqlx::Error> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let Some(row) = sqlx::query("SELECT * FROM payouts WHERE id = ? AND network = ?")
            .bind(id)
            .bind(network.as_str())
            .fetch_optional(&mut *tx)
            .await?
        else {
            return Ok(None);
        };
        let mut payout = row_to_payout(row)?;
        if !matches!(
            payout.status,
            PayoutStatus::PendingApproval | PayoutStatus::Approved
        ) {
            return Ok(None);
        }

        let res = sqlx::query(
            "UPDATE payouts
             SET status = 'cancelled', updated_at = ?
             WHERE id = ? AND network = ? AND status IN ('pending_approval', 'approved')",
        )
        .bind(now_ts)
        .bind(id)
        .bind(network.as_str())
        .execute(&mut *tx)
        .await?;
        if res.rows_affected() != 1 {
            return Ok(None);
        }

        payout.status = PayoutStatus::Cancelled;
        payout.updated_at = now_ts;

        enqueue_payout_webhook(
            &mut tx,
            &payout,
            PayoutWebhookEventType::PayoutCancelled,
            now_ts,
        )
        .await?;
        tx.commit().await?;
        Ok(Some(payout))
    }

    /// Atomically evaluates the payout policy against rolling 24h daily spend and inserts the payout + outbox event
    /// inside a single `BEGIN IMMEDIATE` transaction (eliminates TOCTOU daily-limit bypasses under concurrent bursts).
    pub async fn create_payout_checked(
        &self,
        mut payout: Payout,
        policy: &PayoutPolicy,
    ) -> Result<Result<Payout, String>, sqlx::Error> {
        let meta_str = payout
            .metadata
            .as_ref()
            .map(serde_json::to_string)
            .transpose()
            .map_err(|e| sqlx::Error::Encode(Box::new(e)))?;

        // Use managed `sqlx::Transaction` with BEGIN IMMEDIATE so future cancellation, panic, or
        // COMMIT errors always roll back cleanly instead of poisoning the SQLite connection pool.
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;

        // Check idempotency key FIRST inside the write lock so concurrent retries return the existing payout cleanly
        // instead of failing daily-cap / duplicate-refund checks, and reject conflicting parameter reuse.
        if let Some(ref idem_key) = payout.idempotency_key
            && let Some(existing_row) =
                sqlx::query("SELECT * FROM payouts WHERE network = ? AND idempotency_key = ?")
                    .bind(payout.network.as_str())
                    .bind(idem_key)
                    .fetch_optional(&mut *tx)
                    .await?
        {
            let existing = row_to_payout(existing_row)?;
            let same_dest = if existing.chain.is_evm() {
                existing
                    .to_address
                    .eq_ignore_ascii_case(&payout.to_address)
            } else {
                existing.to_address == payout.to_address
            };
            if existing.chain != payout.chain
                || !existing.asset.eq_ignore_ascii_case(&payout.asset)
                || existing.kind != payout.kind
                || existing.amount_atomic != payout.amount_atomic
                || existing.invoice_id != payout.invoice_id
                || !same_dest
            {
                return Ok(Err(
                    "Idempotency-Key was already used with different payout parameters".into(),
                ));
            }
            return Ok(Ok(existing));
        }

        // Enforce strict invoice-to-refund integrity and prevent double-refunds or over-refunds
        if payout.kind == PayoutKind::Refund {
            let Some(ref inv_id) = payout.invoice_id else {
                return Ok(Err("refund payouts must reference an invoice_id".into()));
            };
            let Some(inv_row) = sqlx::query("SELECT * FROM invoices WHERE id = ? AND network = ?")
                .bind(inv_id)
                .bind(payout.network.as_str())
                .fetch_optional(&mut *tx)
                .await?
            else {
                return Ok(Err(format!(
                    "referenced invoice {inv_id} not found on network {}",
                    payout.network
                )));
            };
            let inv = row_to_invoice(inv_row)?;
            let contract_matches = match (&inv.contract, &payout.contract) {
                (None, None) => true,
                (Some(a), Some(b)) if inv.chain.is_evm() => a.eq_ignore_ascii_case(b),
                (Some(a), Some(b)) => a == b,
                _ => false,
            };
            if inv.chain != payout.chain
                || !inv.asset.eq_ignore_ascii_case(&payout.asset)
                || inv.decimals != payout.decimals
                || !contract_matches
            {
                return Ok(Err(format!(
                    "refund asset spec ({}:{} dec={}) does not match invoice ({}:{} dec={})",
                    payout.chain, payout.asset, payout.decimals, inv.chain, inv.asset, inv.decimals
                )));
            }
            if inv.refund_tx_hash.is_some() {
                return Ok(Err(format!(
                    "invoice {inv_id} was already refunded (refund_tx_hash is already recorded)"
                )));
            }
            if inv.confirmed_atomic.0 == 0 {
                return Ok(Err(format!(
                    "cannot refund invoice {inv_id} with zero confirmed funds"
                )));
            }
            if payout.amount_atomic > inv.confirmed_atomic {
                return Ok(Err(format!(
                    "refund amount {} exceeds invoice confirmed amount {}",
                    payout.amount_atomic.format_decimal(inv.decimals),
                    inv.confirmed_atomic.format_decimal(inv.decimals)
                )));
            }
            let existing_refund: Option<String> = sqlx::query_scalar(
                "SELECT id FROM payouts
                 WHERE network = ? AND invoice_id = ? AND kind = 'refund'
                   AND status IN ('pending_approval', 'approved', 'leased', 'broadcasted', 'broadcast_uncertain', 'confirmed')
                 LIMIT 1",
            )
            .bind(payout.network.as_str())
            .bind(inv_id)
            .fetch_optional(&mut *tx)
            .await?;
            if let Some(dup_id) = existing_refund {
                return Ok(Err(format!(
                    "invoice {inv_id} already has an active, uncertain, or confirmed refund payout ({dup_id})"
                )));
            }
        }

        payout.asset = payout.asset.trim().to_ascii_uppercase();
        // Admin-privileged Refund/Sweep payouts only count approved/executed spend so a compromised
        // merchant API key flooding unapproved `pending_approval` withdrawals cannot lock out refunds/sweeps.
        let count_approved_only = payout.kind != PayoutKind::Withdrawal;
        let (daily_chain_dec, daily_asset_dec) = sum_rolling_24h_spend_both_decimal(
            &mut tx,
            payout.network,
            payout.chain,
            &payout.asset,
            payout.created_at - 86_400,
            count_approved_only,
            None,
        )
        .await?;

        let outcome = match evaluate_payout_policy_dual_decimal(
            policy,
            payout.chain,
            &payout.asset,
            payout.decimals,
            payout.kind,
            &payout.to_address,
            payout.amount_atomic,
            daily_chain_dec,
            daily_asset_dec,
            payout.network == Network::Mainnet,
        ) {
            Ok(o) => o,
            Err(v) => return Ok(Err(v.to_string())),
        };

        let (approved_by, approved_at, initial_event) = match outcome {
            PolicyApprovalOutcome::AutoApproved => (
                Some("policy:auto".to_string()),
                Some(payout.created_at),
                PayoutWebhookEventType::PayoutApproved,
            ),
            PolicyApprovalOutcome::ManualApprovalRequired => {
                (None, None, PayoutWebhookEventType::PayoutCreated)
            }
        };
        payout.status = outcome.initial_status();
        payout.policy_decision = Some(outcome.as_str().to_string());
        payout.approved_by = approved_by;
        payout.approved_at = approved_at;

        sqlx::query(
            "INSERT INTO payouts (
                id, idempotency_key, external_id, invoice_id, network, chain, asset, contract, decimals,
                kind, to_address, amount_atomic, status, policy_decision, approved_by, approved_at,
                rejected_reason, lease_owner, lease_token, lease_expires_at, tx_hash, fee_atomic,
                error_message, attempts, webhook_url, metadata_json, created_at, updated_at
             ) VALUES (
                ?, ?, ?, ?, ?, ?, ?, ?, ?,
                ?, ?, ?, ?, ?, ?, ?,
                ?, ?, ?, ?, ?, ?,
                ?, ?, ?, ?, ?, ?
             )",
        )
        .bind(&payout.id)
        .bind(&payout.idempotency_key)
        .bind(&payout.external_id)
        .bind(&payout.invoice_id)
        .bind(payout.network.as_str())
        .bind(payout.chain.as_str())
        .bind(&payout.asset)
        .bind(&payout.contract)
        .bind(i64::from(payout.decimals))
        .bind(payout.kind.as_str())
        .bind(&payout.to_address)
        .bind(payout.amount_atomic.to_string())
        .bind(payout.status.as_str())
        .bind(&payout.policy_decision)
        .bind(&payout.approved_by)
        .bind(payout.approved_at)
        .bind(&payout.rejected_reason)
        .bind(&payout.lease_owner)
        .bind(&payout.lease_token)
        .bind(payout.lease_expires_at)
        .bind(&payout.tx_hash)
        .bind(payout.fee_atomic.map(|f| f.to_string()))
        .bind(&payout.error_message)
        .bind(payout.attempts)
        .bind(&payout.webhook_url)
        .bind(meta_str)
        .bind(payout.created_at)
        .bind(payout.updated_at)
        .execute(&mut *tx)
        .await?;

        enqueue_payout_webhook(&mut tx, &payout, initial_event, payout.created_at).await?;
        tx.commit().await?;
        Ok(Ok(payout))
    }

    pub async fn requeue_expired_leased_payout(
        &self,
        network: Network,
        id: &str,
        policy: &PayoutPolicy,
        now_ts: i64,
    ) -> Result<Result<Option<Payout>, String>, sqlx::Error> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let Some(row) = sqlx::query("SELECT * FROM payouts WHERE id = ? AND network = ?")
            .bind(id)
            .bind(network.as_str())
            .fetch_optional(&mut *tx)
            .await?
        else {
            return Ok(Ok(None));
        };
        let mut payout = row_to_payout(row)?;
        let expired = payout.lease_expires_at.is_some_and(|exp| exp <= now_ts);
        if payout.status != PayoutStatus::Leased || payout.tx_hash.is_some() || !expired {
            return Ok(Ok(None));
        }

        // Re-verify invoice refund invariants before requeuing an expired refund lease
        // (including guarding against ON DELETE SET NULL leaving invoice_id = None).
        if payout.kind == PayoutKind::Refund {
            let Some(ref inv_id) = payout.invoice_id else {
                return Ok(Err("refund payout is missing referenced invoice_id".into()));
            };
            let Some(inv_row) =
                sqlx::query("SELECT * FROM invoices WHERE id = ? AND network = ?")
                    .bind(inv_id)
                    .bind(network.as_str())
                    .fetch_optional(&mut *tx)
                    .await?
            else {
                return Ok(Err(format!("referenced invoice {inv_id} not found")));
            };
            let inv = row_to_invoice(inv_row)?;
            if inv.refund_tx_hash.is_some() {
                return Ok(Err(format!(
                    "invoice {inv_id} already has refund_tx_hash recorded; refusing to requeue"
                )));
            }
            if payout.amount_atomic > inv.confirmed_atomic {
                return Ok(Err(format!(
                    "refund amount exceeds current invoice confirmed amount ({})",
                    inv.confirmed_atomic.format_decimal(inv.decimals)
                )));
            }
        }

        // Re-evaluate current PayoutPolicy (allowlist, caps, rolling 24h spend) excluding this payout
        let (daily_chain_dec, daily_asset_dec) = sum_rolling_24h_spend_both_decimal(
            &mut tx,
            network,
            payout.chain,
            &payout.asset,
            now_ts - 86_400,
            true,
            Some(&payout.id),
        )
        .await?;
        if let Err(v) = evaluate_payout_policy_dual_decimal(
            policy,
            payout.chain,
            &payout.asset,
            payout.decimals,
            payout.kind,
            &payout.to_address,
            payout.amount_atomic,
            daily_chain_dec,
            daily_asset_dec,
            network == Network::Mainnet,
        ) {
            return Ok(Err(format!("payout policy violation on requeue: {v}")));
        }

        let res = sqlx::query(
            "UPDATE payouts
             SET status = 'approved',
                 approved_at = ?,
                 lease_owner = NULL,
                 lease_token = NULL,
                 lease_expires_at = NULL,
                 updated_at = ?
             WHERE id = ? AND network = ? AND status = 'leased' AND tx_hash IS NULL",
        )
        .bind(now_ts)
        .bind(now_ts)
        .bind(id)
        .bind(network.as_str())
        .execute(&mut *tx)
        .await?;
        if res.rows_affected() != 1 {
            return Ok(Ok(None));
        }
        payout.status = PayoutStatus::Approved;
        payout.approved_at = Some(now_ts);
        payout.lease_owner = None;
        payout.lease_token = None;
        payout.lease_expires_at = None;
        payout.updated_at = now_ts;
        tx.commit().await?;
        Ok(Ok(Some(payout)))
    }

    /// Atomically leases one `approved` payout to an isolated signer worker.
    /// Deliberately NEVER auto-re-leases an expired `leased` payout (prevents double-spend if a crashed signer already broadcasted).
    /// Also re-validates Refund invoice invariants inside `BEGIN IMMEDIATE` right before leasing.
    pub async fn lease_next_payout(
        &self,
        network: Network,
        worker_id: &str,
        lease_ttl_secs: i64,
        allowed_chains: &[Chain],
        now_ts: i64,
    ) -> Result<Option<Payout>, sqlx::Error> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;

        // Filter allowed_chains in SQL directly to avoid head-of-line starvation when another chain has a large backlog
        let candidate_rows = if allowed_chains.is_empty() {
            sqlx::query(
                "SELECT * FROM payouts
                 WHERE network = ? AND status = 'approved'
                 ORDER BY created_at ASC
                 LIMIT 20",
            )
            .bind(network.as_str())
            .fetch_all(&mut *tx)
            .await?
        } else {
            let placeholders = vec!["?"; allowed_chains.len()].join(", ");
            let sql = format!(
                "SELECT * FROM payouts
                 WHERE network = ? AND status = 'approved' AND chain IN ({placeholders})
                 ORDER BY created_at ASC
                 LIMIT 20"
            );
            let mut q = sqlx::query(&sql).bind(network.as_str());
            for c in allowed_chains {
                q = q.bind(c.as_str());
            }
            q.fetch_all(&mut *tx).await?
        };

        let mut selected: Option<Payout> = None;
        for row in candidate_rows {
            let mut payout = row_to_payout(row)?;
            if payout.kind == PayoutKind::Refund {
                let inv_invalid_reason = match payout.invoice_id.as_deref() {
                    None => Some("refund payout is missing referenced invoice_id".to_string()),
                    Some(inv_id) => match sqlx::query(
                        "SELECT * FROM invoices WHERE id = ? AND network = ?",
                    )
                    .bind(inv_id)
                    .bind(network.as_str())
                    .fetch_optional(&mut *tx)
                    .await?
                    {
                        None => Some(format!("referenced invoice {inv_id} no longer exists")),
                        Some(inv_row) => {
                            let inv = row_to_invoice(inv_row)?;
                            if inv.refund_tx_hash.is_some() {
                                Some(format!(
                                    "invoice {inv_id} was already refunded (refund_tx_hash recorded)"
                                ))
                            } else if inv.confirmed_atomic.0 == 0
                                || payout.amount_atomic > inv.confirmed_atomic
                            {
                                Some(format!(
                                    "invoice {inv_id} confirmed balance ({}) is now below refund amount ({})",
                                    inv.confirmed_atomic.format_decimal(inv.decimals),
                                    payout.amount_atomic.format_decimal(payout.decimals)
                                ))
                            } else {
                                None
                            }
                        }
                    },
                };
                if let Some(reason) = inv_invalid_reason {
                    sqlx::query(
                        "UPDATE payouts
                         SET status = 'failed', error_message = ?, updated_at = ?
                         WHERE id = ? AND status = 'approved'",
                    )
                    .bind(&reason)
                    .bind(now_ts)
                    .bind(&payout.id)
                    .execute(&mut *tx)
                    .await?;
                    payout.status = PayoutStatus::Failed;
                    payout.error_message = Some(reason);
                    payout.updated_at = now_ts;
                    enqueue_payout_webhook(&mut tx, &payout, PayoutWebhookEventType::PayoutFailed, now_ts)
                        .await?;
                    continue;
                }
            }
            selected = Some(payout);
            break;
        }

        let Some(mut payout) = selected else {
            tx.commit().await?;
            return Ok(None);
        };

        let lease_token = Uuid::new_v4().simple().to_string();
        let lease_expires_at = now_ts + lease_ttl_secs.max(30);
        let new_attempts = payout.attempts + 1;

        sqlx::query(
            "UPDATE payouts
             SET status = 'leased',
                 lease_owner = ?,
                 lease_token = ?,
                 lease_expires_at = ?,
                 attempts = ?,
                 updated_at = ?
             WHERE id = ?",
        )
        .bind(worker_id)
        .bind(&lease_token)
        .bind(lease_expires_at)
        .bind(new_attempts)
        .bind(now_ts)
        .bind(&payout.id)
        .execute(&mut *tx)
        .await?;

        payout.status = PayoutStatus::Leased;
        payout.lease_owner = Some(worker_id.to_string());
        payout.lease_token = Some(lease_token);
        payout.lease_expires_at = Some(lease_expires_at);
        payout.attempts = new_attempts;
        payout.updated_at = now_ts;
        tx.commit().await?;
        Ok(Some(payout))
    }

    pub async fn mark_payout_broadcasted(
        &self,
        network: Network,
        id: &str,
        lease_token: &str,
        tx_hash: &str,
        fee_atomic: Option<AtomicAmount>,
        now_ts: i64,
    ) -> Result<Option<Payout>, sqlx::Error> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let Some(row) = sqlx::query("SELECT * FROM payouts WHERE id = ? AND network = ?")
            .bind(id)
            .bind(network.as_str())
            .fetch_optional(&mut *tx)
            .await?
        else {
            return Ok(None);
        };
        let mut payout = row_to_payout(row)?;
        let token_ok = payout.lease_token.as_deref().is_some_and(|t| {
            crate::security::constant_time_eq(t.as_bytes(), lease_token.as_bytes())
        });
        if !token_ok || payout.status != PayoutStatus::Leased {
            return Ok(None);
        }

        let res = sqlx::query(
            "UPDATE payouts
             SET status = 'broadcasted',
                 tx_hash = ?,
                 fee_atomic = ?,
                 broadcasted_at = COALESCE(broadcasted_at, ?),
                 error_message = NULL,
                 updated_at = ?
             WHERE id = ? AND network = ? AND status = 'leased' AND lease_token = ?",
        )
        .bind(tx_hash)
        .bind(fee_atomic.map(|f| f.to_string()))
        .bind(now_ts)
        .bind(now_ts)
        .bind(id)
        .bind(network.as_str())
        .bind(lease_token)
        .execute(&mut *tx)
        .await?;
        if res.rows_affected() != 1 {
            return Ok(None);
        }

        payout.status = PayoutStatus::Broadcasted;
        payout.tx_hash = Some(tx_hash.to_string());
        payout.fee_atomic = fee_atomic;
        payout.error_message = None;
        payout.updated_at = now_ts;

        enqueue_payout_webhook(
            &mut tx,
            &payout,
            PayoutWebhookEventType::PayoutBroadcasted,
            now_ts,
        )
        .await?;
        tx.commit().await?;
        Ok(Some(payout))
    }

    /// Persists an ambiguous broadcast outcome (`BroadcastUncertain`) without releasing the daily spend cap
    /// or double-refund lock and without emitting `payout.failed`, while retaining `tx_hash` for confirmation polling.
    #[allow(clippy::too_many_arguments)]
    pub async fn mark_payout_broadcast_uncertain(
        &self,
        network: Network,
        id: &str,
        lease_token: &str,
        tx_hash: Option<&str>,
        error_message: &str,
        now_ts: i64,
    ) -> Result<Option<Payout>, sqlx::Error> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let Some(row) = sqlx::query("SELECT * FROM payouts WHERE id = ? AND network = ?")
            .bind(id)
            .bind(network.as_str())
            .fetch_optional(&mut *tx)
            .await?
        else {
            return Ok(None);
        };
        let mut payout = row_to_payout(row)?;
        let token_ok = payout.lease_token.as_deref().is_some_and(|t| {
            crate::security::constant_time_eq(t.as_bytes(), lease_token.as_bytes())
        });
        if !token_ok || payout.status != PayoutStatus::Leased {
            return Ok(None);
        }

        let final_tx = tx_hash
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .or_else(|| payout.tx_hash.clone());

        let res = sqlx::query(
            "UPDATE payouts
             SET status = 'broadcast_uncertain',
                 tx_hash = COALESCE(?, tx_hash),
                 broadcasted_at = COALESCE(broadcasted_at, ?),
                 error_message = ?,
                 updated_at = ?
             WHERE id = ? AND network = ? AND status = 'leased' AND lease_token = ?",
        )
        .bind(&final_tx)
        .bind(now_ts)
        .bind(error_message)
        .bind(now_ts)
        .bind(id)
        .bind(network.as_str())
        .bind(lease_token)
        .execute(&mut *tx)
        .await?;
        if res.rows_affected() != 1 {
            return Ok(None);
        }

        payout.status = PayoutStatus::BroadcastUncertain;
        payout.tx_hash = final_tx;
        payout.error_message = Some(error_message.to_string());
        payout.updated_at = now_ts;

        enqueue_payout_webhook(
            &mut tx,
            &payout,
            PayoutWebhookEventType::PayoutBroadcastUncertain,
            now_ts,
        )
        .await?;
        tx.commit().await?;
        Ok(Some(payout))
    }

    pub async fn mark_payout_confirmed(
        &self,
        network: Network,
        id: &str,
        lease_token: &str,
        tx_hash: Option<&str>,
        fee_atomic: Option<AtomicAmount>,
        now_ts: i64,
    ) -> Result<Option<Payout>, sqlx::Error> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let Some(row) = sqlx::query("SELECT * FROM payouts WHERE id = ? AND network = ?")
            .bind(id)
            .bind(network.as_str())
            .fetch_optional(&mut *tx)
            .await?
        else {
            return Ok(None);
        };
        let mut payout = row_to_payout(row)?;
        let token_ok = payout.lease_token.as_deref().is_some_and(|t| {
            crate::security::constant_time_eq(t.as_bytes(), lease_token.as_bytes())
        });
        if !token_ok
            || !matches!(
                payout.status,
                PayoutStatus::Leased | PayoutStatus::Broadcasted | PayoutStatus::BroadcastUncertain
            )
        {
            return Ok(None);
        }

        let final_tx = tx_hash
            .map(ToOwned::to_owned)
            .or_else(|| payout.tx_hash.clone());
        let final_fee = fee_atomic.or(payout.fee_atomic);

        let res = sqlx::query(
            "UPDATE payouts
             SET status = 'confirmed',
                 tx_hash = ?,
                 fee_atomic = ?,
                 broadcasted_at = COALESCE(broadcasted_at, ?),
                 error_message = NULL,
                 updated_at = ?
             WHERE id = ? AND network = ? AND status IN ('leased', 'broadcasted', 'broadcast_uncertain') AND lease_token = ?",
        )
        .bind(&final_tx)
        .bind(final_fee.map(|f| f.to_string()))
        .bind(now_ts)
        .bind(now_ts)
        .bind(id)
        .bind(network.as_str())
        .bind(lease_token)
        .execute(&mut *tx)
        .await?;
        if res.rows_affected() != 1 {
            return Ok(None);
        }

        // If this confirmed payout is a refund linked to an invoice, automatically record refund_tx_hash and resolve the exception
        if payout.kind == PayoutKind::Refund
            && let Some(ref inv_id) = payout.invoice_id
        {
            let note = format!("auto-refunded via payout {}", payout.id);
            sqlx::query(
                "UPDATE invoices
                 SET refund_tx_hash = COALESCE(refund_tx_hash, ?),
                     resolved_at = COALESCE(resolved_at, ?),
                     resolved_note = COALESCE(resolved_note, ?),
                     updated_at = ?
                 WHERE id = ? AND network = ?",
            )
            .bind(&final_tx)
            .bind(now_ts)
            .bind(&note)
            .bind(now_ts)
            .bind(inv_id)
            .bind(network.as_str())
            .execute(&mut *tx)
            .await?;
        }

        payout.status = PayoutStatus::Confirmed;
        payout.tx_hash = final_tx;
        payout.fee_atomic = final_fee;
        payout.error_message = None;
        payout.updated_at = now_ts;

        enqueue_payout_webhook(
            &mut tx,
            &payout,
            PayoutWebhookEventType::PayoutConfirmed,
            now_ts,
        )
        .await?;
        tx.commit().await?;
        Ok(Some(payout))
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn mark_payout_failed(
        &self,
        network: Network,
        id: &str,
        lease_token: &str,
        error_message: &str,
        retryable: bool,
        max_attempts: i64,
        now_ts: i64,
    ) -> Result<Option<Payout>, sqlx::Error> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let Some(row) = sqlx::query("SELECT * FROM payouts WHERE id = ? AND network = ?")
            .bind(id)
            .bind(network.as_str())
            .fetch_optional(&mut *tx)
            .await?
        else {
            return Ok(None);
        };
        let mut payout = row_to_payout(row)?;
        let token_ok = payout.lease_token.as_deref().is_some_and(|t| {
            crate::security::constant_time_eq(t.as_bytes(), lease_token.as_bytes())
        });
        if !token_ok
            || !matches!(
                payout.status,
                PayoutStatus::Leased | PayoutStatus::Broadcasted | PayoutStatus::BroadcastUncertain
            )
        {
            return Ok(None);
        }

        // Only re-queue for retry if NOT yet broadcasted (broadcasted/uncertain txs must never be blindly re-signed!)
        let should_retry = retryable
            && payout.status == PayoutStatus::Leased
            && payout.tx_hash.is_none()
            && payout.attempts < max_attempts.max(1);

        let next_status = if should_retry {
            PayoutStatus::Approved
        } else {
            PayoutStatus::Failed
        };

        let res = sqlx::query(
            "UPDATE payouts
             SET status = ?,
                 error_message = ?,
                 lease_owner = CASE WHEN ? = 'approved' THEN NULL ELSE lease_owner END,
                 lease_token = CASE WHEN ? = 'approved' THEN NULL ELSE lease_token END,
                 lease_expires_at = CASE WHEN ? = 'approved' THEN NULL ELSE lease_expires_at END,
                 updated_at = ?
             WHERE id = ? AND network = ? AND status IN ('leased', 'broadcasted', 'broadcast_uncertain') AND lease_token = ?",
        )
        .bind(next_status.as_str())
        .bind(error_message)
        .bind(next_status.as_str())
        .bind(next_status.as_str())
        .bind(next_status.as_str())
        .bind(now_ts)
        .bind(id)
        .bind(network.as_str())
        .bind(lease_token)
        .execute(&mut *tx)
        .await?;
        if res.rows_affected() != 1 {
            return Ok(None);
        }

        payout.status = next_status;
        payout.error_message = Some(error_message.to_string());
        if should_retry {
            payout.lease_owner = None;
            payout.lease_token = None;
            payout.lease_expires_at = None;
        }
        payout.updated_at = now_ts;

        if next_status == PayoutStatus::Failed {
            enqueue_payout_webhook(
                &mut tx,
                &payout,
                PayoutWebhookEventType::PayoutFailed,
                now_ts,
            )
            .await?;
        }
        tx.commit().await?;
        Ok(Some(payout))
    }

    /// Cleanly releases a `leased` payout back to `approved` without consuming an attempt (used by `--dry-run` signer verification).
    pub async fn release_payout_lease(
        &self,
        network: Network,
        id: &str,
        lease_token: &str,
        note: Option<&str>,
        now_ts: i64,
    ) -> Result<Option<Payout>, sqlx::Error> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let Some(row) = sqlx::query("SELECT * FROM payouts WHERE id = ? AND network = ?")
            .bind(id)
            .bind(network.as_str())
            .fetch_optional(&mut *tx)
            .await?
        else {
            return Ok(None);
        };
        let mut payout = row_to_payout(row)?;
        let token_ok = payout.lease_token.as_deref().is_some_and(|t| {
            crate::security::constant_time_eq(t.as_bytes(), lease_token.as_bytes())
        });
        if !token_ok || payout.status != PayoutStatus::Leased || payout.tx_hash.is_some() {
            return Ok(None);
        }

        let restored_attempts = payout.attempts.saturating_sub(1);
        let res = sqlx::query(
            "UPDATE payouts
             SET status = 'approved',
                 attempts = ?,
                 error_message = COALESCE(?, error_message),
                 lease_owner = NULL,
                 lease_token = NULL,
                 lease_expires_at = NULL,
                 updated_at = ?
             WHERE id = ? AND network = ? AND status = 'leased' AND lease_token = ? AND tx_hash IS NULL",
        )
        .bind(restored_attempts)
        .bind(note)
        .bind(now_ts)
        .bind(id)
        .bind(network.as_str())
        .bind(lease_token)
        .execute(&mut *tx)
        .await?;
        if res.rows_affected() != 1 {
            return Ok(None);
        }

        payout.status = PayoutStatus::Approved;
        payout.attempts = restored_attempts;
        if let Some(n) = note {
            payout.error_message = Some(n.to_string());
        }
        payout.lease_owner = None;
        payout.lease_token = None;
        payout.lease_expires_at = None;
        payout.updated_at = now_ts;
        tx.commit().await?;
        Ok(Some(payout))
    }

    pub async fn list_broadcasted_payouts(
        &self,
        network: Network,
        limit: i64,
    ) -> Result<Vec<Payout>, sqlx::Error> {
        // Prioritize active `broadcasted` payouts ahead of `broadcast_uncertain` (and newest first)
        // so stuck uncertain/expired-blockhash payouts can never head-of-line starve fresh confirmations.
        let rows = sqlx::query(
            "SELECT * FROM payouts
             WHERE network = ?
               AND status IN ('broadcasted', 'broadcast_uncertain')
               AND tx_hash IS NOT NULL
             ORDER BY CASE WHEN status = 'broadcasted' THEN 0 ELSE 1 END ASC, updated_at DESC
             LIMIT ?",
        )
        .bind(network.as_str())
        .bind(limit.clamp(1, 200))
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter().map(row_to_payout).collect()
    }
}

/// Sums rolling 24h payout spend in normalized human `Decimal` units so asset-wide caps (e.g. `USDT = "2000"`)
/// aggregate across ALL enabled chains even when token decimals differ (e.g. 6-decimal ETH USDT vs 18-decimal BSC USDT).
/// Computes BOTH the chain-scoped 24h spend and the cross-chain asset-wide 24h spend in a single
/// query so chain-qualified caps (`"eth:USDT"`) and global asset caps (`"USDT"`) are both enforced.
#[allow(clippy::too_many_arguments)]
async fn sum_rolling_24h_spend_both_decimal(
    conn: &mut sqlx::SqliteConnection,
    network: Network,
    chain: Chain,
    asset: &str,
    since_ts: i64,
    approved_only: bool,
    exclude_payout_id: Option<&str>,
) -> Result<(Decimal, Decimal), sqlx::Error> {
    let timed_statuses = if approved_only {
        "('broadcasted', 'broadcast_uncertain', 'confirmed')"
    } else {
        "('pending_approval', 'broadcasted', 'broadcast_uncertain', 'confirmed')"
    };
    let asset_up = asset.trim().to_ascii_uppercase();

    // Always include still-unexecuted in-flight `'approved'` / `'leased'` payouts regardless of
    // how long ago they were approved, AND anchor broadcasted/confirmed payouts to `broadcasted_at`
    // so an aged approval broadcasting after 24h cannot drop out of the rolling window 1 second later.
    // Split via UNION ALL so SQLite uses `idx_payouts_rolling_spend` with a time-bounded range seek
    // instead of scanning all historical confirmed payouts while holding BEGIN IMMEDIATE.
    let sql = format!(
        "SELECT chain, amount_atomic, decimals FROM payouts
         WHERE network = ? AND asset = ?
           AND status IN ('approved', 'leased')
           AND (? IS NULL OR id != ?)
         UNION ALL
         SELECT chain, amount_atomic, decimals FROM payouts
         WHERE network = ? AND asset = ?
           AND status IN {timed_statuses}
           AND COALESCE(broadcasted_at, approved_at, created_at) >= ?
           AND (? IS NULL OR id != ?)"
    );
    let rows = sqlx::query(&sql)
        .bind(network.as_str())
        .bind(&asset_up)
        .bind(exclude_payout_id)
        .bind(exclude_payout_id)
        .bind(network.as_str())
        .bind(&asset_up)
        .bind(since_ts)
        .bind(exclude_payout_id)
        .bind(exclude_payout_id)
        .fetch_all(conn)
        .await?;

    let mut chain_total = Decimal::ZERO;
    let mut asset_total = Decimal::ZERO;
    let target_chain = chain.as_str();
    for row in rows {
        let row_chain: String = row.try_get("chain")?;
        let amt_s: String = row.try_get("amount_atomic")?;
        let decs: i64 = row.try_get("decimals")?;
        let amt = decode_domain(AtomicAmount::parse_atomic_str(&amt_s))?;
        let dec = decode_domain(amt.to_decimal(decs as u8))?;
        asset_total = asset_total.checked_add(dec).unwrap_or(Decimal::MAX);
        if row_chain.eq_ignore_ascii_case(target_chain) {
            chain_total = chain_total.checked_add(dec).unwrap_or(Decimal::MAX);
        }
    }
    Ok((chain_total, asset_total))
}

async fn enqueue_payout_webhook(
    tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    payout: &Payout,
    event_type: PayoutWebhookEventType,
    now_ts: i64,
) -> Result<(), sqlx::Error> {
    enqueue_payout_webhook_conn(tx, payout, event_type, now_ts).await
}

async fn enqueue_payout_webhook_conn(
    conn: &mut sqlx::SqliteConnection,
    payout: &Payout,
    event_type: PayoutWebhookEventType,
    now_ts: i64,
) -> Result<(), sqlx::Error> {
    let Some(ref webhook_url) = payout.webhook_url else {
        return Ok(());
    };
    let outbox_id = Uuid::new_v4().to_string();
    let payload = serde_json::json!({
        "event_id": outbox_id,
        "event_type": event_type.as_str(),
        "timestamp": now_ts,
        "payout": {
            "id": payout.id,
            "external_id": payout.external_id,
            "invoice_id": payout.invoice_id,
            "network": payout.network.as_str(),
            "chain": payout.chain.as_str(),
            "chain_network": payout.network.chain_network_label(payout.chain),
            "asset": payout.asset,
            "kind": payout.kind.as_str(),
            "to_address": payout.to_address,
            "amount": payout.amount_atomic.format_decimal(payout.decimals),
            "amount_atomic": payout.amount_atomic.to_string(),
            "status": payout.status.as_str(),
            "tx_hash": payout.tx_hash,
            "fee_atomic": payout.fee_atomic.map(|f| f.to_string()),
            "error_message": payout.error_message,
            "rejected_reason": payout.rejected_reason,
            "metadata": payout.metadata,
        }
    });
    sqlx::query(
        "INSERT INTO webhook_outbox (
            id, invoice_id, payout_id, webhook_url, event_type, payload_json,
            status, attempts, next_retry_at, created_at, updated_at
         ) VALUES (?, ?, ?, ?, ?, ?, 'pending', 0, ?, ?, ?)",
    )
    .bind(&outbox_id)
    .bind(&payout.invoice_id)
    .bind(&payout.id)
    .bind(webhook_url)
    .bind(event_type.as_str())
    .bind(payload.to_string())
    .bind(now_ts)
    .bind(now_ts)
    .bind(now_ts)
    .execute(conn)
    .await?;
    Ok(())
}

const MIGRATIONS: &[(&str, &str)] = &[
    ("001_init", include_str!("../migrations/001_init.sql")),
    (
        "002_external_integration",
        include_str!("../migrations/002_external_integration.sql"),
    ),
    (
        "003_atomic_counters",
        include_str!("../migrations/003_atomic_counters.sql"),
    ),
    (
        "004_production_upgrades",
        include_str!("../migrations/004_production_upgrades.sql"),
    ),
    (
        "005_hybrid_payouts_and_treasury",
        include_str!("../migrations/005_hybrid_payouts_and_treasury.sql"),
    ),
    (
        "006_security_hardening",
        include_str!("../migrations/006_security_hardening.sql"),
    ),
    (
        "007_adversarial_hardening",
        include_str!("../migrations/007_adversarial_hardening.sql"),
    ),
    (
        "008_round3_security_hardening",
        include_str!("../migrations/008_round3_security_hardening.sql"),
    ),
];

async fn insert_invoice_conn(
    conn: &mut sqlx::SqliteConnection,
    inv: &Invoice,
) -> Result<(), sqlx::Error> {
    let metadata_str = inv
        .metadata
        .as_ref()
        .map(serde_json::to_string)
        .transpose()
        .map_err(|e| sqlx::Error::Encode(Box::new(e)))?;

    sqlx::query(
        "INSERT INTO invoices (
            id, idempotency_key, external_id, network, chain, asset, contract, decimals,
            fiat_currency, fiat_amount, locked_rate, expected_atomic, received_atomic, confirmed_atomic,
            deposit_address, watch_address, payment_ref, payment_uri, sol_mode, address_mode, derivation_index,
            required_confirmations, current_confirmations, status, webhook_url, return_url, metadata_json,
            cancelled_at, expires_at, watch_until, created_at, updated_at
         ) VALUES (
            ?, ?, ?, ?, ?, ?, ?, ?,
            ?, ?, ?, ?, ?, ?,
            ?, ?, ?, ?, ?, ?, ?,
            ?, ?, ?, ?, ?, ?,
            ?, ?, ?, ?, ?
         )",
    )
    .bind(&inv.id)
    .bind(&inv.idempotency_key)
    .bind(&inv.external_id)
    .bind(inv.network.as_str())
    .bind(inv.chain.as_str())
    .bind(&inv.asset)
    .bind(&inv.contract)
    .bind(i64::from(inv.decimals))
    .bind(&inv.fiat_currency)
    .bind(&inv.fiat_amount)
    .bind(&inv.locked_rate)
    .bind(inv.expected_atomic.to_string())
    .bind(inv.received_atomic.to_string())
    .bind(inv.confirmed_atomic.to_string())
    .bind(&inv.deposit_address)
    .bind(&inv.watch_address)
    .bind(&inv.payment_ref)
    .bind(&inv.payment_uri)
    .bind(inv.sol_mode.map(|m| m.as_str()))
    .bind(inv.address_mode.as_str())
    .bind(inv.derivation_index)
    .bind(inv.required_confirmations as i64)
    .bind(inv.current_confirmations as i64)
    .bind(inv.status.as_str())
    .bind(&inv.webhook_url)
    .bind(&inv.return_url)
    .bind(&metadata_str)
    .bind(inv.cancelled_at)
    .bind(inv.expires_at)
    .bind(inv.watch_until)
    .bind(inv.created_at)
    .bind(inv.updated_at)
    .execute(conn)
    .await?;
    Ok(())
}

async fn run_migrations(pool: &SqlitePool) -> Result<(), sqlx::Error> {
    sqlx::query(
        "CREATE TABLE IF NOT EXISTS _rivo_migrations (
            version TEXT PRIMARY KEY NOT NULL,
            applied_at INTEGER NOT NULL
        )",
    )
    .execute(pool)
    .await?;

    let mut conn = pool.acquire().await?;
    let mut fk_disabled = false;
    let res: Result<(), sqlx::Error> = async {
        for &(version, sql) in MIGRATIONS {
            let applied_fast: Option<String> =
                sqlx::query_scalar("SELECT version FROM _rivo_migrations WHERE version = ?")
                    .bind(version)
                    .fetch_optional(&mut *conn)
                    .await?;
            if applied_fast.is_some() {
                continue;
            }
            // SQLite requires `PRAGMA foreign_keys = OFF` outside a transaction before table-rebuild
            // migrations (`DROP TABLE` + `RENAME TO`), followed by `PRAGMA foreign_key_check`.
            if !fk_disabled {
                sqlx::query("PRAGMA foreign_keys = OFF")
                    .execute(&mut *conn)
                    .await?;
                fk_disabled = true;
            }
            sqlx::query("BEGIN IMMEDIATE").execute(&mut *conn).await?;
            let tx_res: Result<(), sqlx::Error> = async {
                let applied: Option<String> =
                    sqlx::query_scalar("SELECT version FROM _rivo_migrations WHERE version = ?")
                        .bind(version)
                        .fetch_optional(&mut *conn)
                        .await?;
                if applied.is_some() {
                    return Ok(());
                }
                sqlx::raw_sql(sql).execute(&mut *conn).await?;
                let fk_violations = sqlx::query("PRAGMA foreign_key_check")
                    .fetch_all(&mut *conn)
                    .await?;
                if !fk_violations.is_empty() {
                    return Err(sqlx::Error::Protocol(format!(
                        "migration {version} failed PRAGMA foreign_key_check ({} violation(s))",
                        fk_violations.len()
                    )));
                }
                sqlx::query("INSERT INTO _rivo_migrations (version, applied_at) VALUES (?, ?)")
                    .bind(version)
                    .bind(chrono::Utc::now().timestamp())
                    .execute(&mut *conn)
                    .await?;
                Ok(())
            }
            .await;
            match tx_res {
                Ok(()) => {
                    sqlx::query("COMMIT").execute(&mut *conn).await?;
                }
                Err(e) => {
                    let _ = sqlx::query("ROLLBACK").execute(&mut *conn).await;
                    return Err(e);
                }
            }
        }
        Ok(())
    }
    .await;

    if fk_disabled {
        let _ = sqlx::query("PRAGMA foreign_keys = ON")
            .execute(&mut *conn)
            .await;
    }
    res
}

fn decode_domain<T, E: std::fmt::Display>(res: Result<T, E>) -> Result<T, sqlx::Error> {
    res.map_err(|e| sqlx::Error::Decode(Box::new(DomainError::InvalidInput(e.to_string()))))
}

fn row_to_invoice(r: sqlx::sqlite::SqliteRow) -> Result<Invoice, sqlx::Error> {
    let network_s: String = r.try_get("network")?;
    let chain_s: String = r.try_get("chain")?;
    let status_s: String = r.try_get("status")?;
    let expected_s: String = r.try_get("expected_atomic")?;
    let received_s: String = r.try_get("received_atomic")?;
    let confirmed_s: String = r.try_get("confirmed_atomic")?;
    let sol_mode_s: Option<String> = r.try_get("sol_mode")?;
    let addr_mode_s: String = r
        .try_get::<String, _>("address_mode")
        .unwrap_or_else(|_| "derived".to_string());
    let metadata_s: Option<String> = r.try_get("metadata_json")?;
    let metadata = match metadata_s {
        Some(s) => Some(decode_domain(serde_json::from_str(&s))?),
        None => None,
    };

    Ok(Invoice {
        id: r.try_get("id")?,
        idempotency_key: r.try_get("idempotency_key")?,
        external_id: r.try_get("external_id")?,
        network: decode_domain(Network::from_str(&network_s))?,
        chain: decode_domain(Chain::from_str(&chain_s))?,
        asset: r.try_get("asset")?,
        contract: r.try_get("contract")?,
        decimals: r.try_get::<i64, _>("decimals")? as u8,
        fiat_currency: r.try_get("fiat_currency")?,
        fiat_amount: r.try_get("fiat_amount")?,
        locked_rate: r.try_get("locked_rate")?,
        expected_atomic: decode_domain(AtomicAmount::parse_atomic_str(&expected_s))?,
        received_atomic: decode_domain(AtomicAmount::parse_atomic_str(&received_s))?,
        confirmed_atomic: decode_domain(AtomicAmount::parse_atomic_str(&confirmed_s))?,
        deposit_address: r.try_get("deposit_address")?,
        watch_address: r.try_get("watch_address")?,
        payment_ref: r.try_get("payment_ref")?,
        payment_uri: r.try_get("payment_uri")?,
        sol_mode: match sol_mode_s {
            Some(s) => Some(decode_domain(SolMode::from_str(&s))?),
            None => None,
        },
        address_mode: decode_domain(AddressMode::from_str(&addr_mode_s))?,
        derivation_index: r.try_get("derivation_index")?,
        required_confirmations: r.try_get::<i64, _>("required_confirmations")? as u64,
        current_confirmations: r.try_get::<i64, _>("current_confirmations")? as u64,
        status: decode_domain(InvoiceStatus::from_str(&status_s))?,
        webhook_url: r.try_get("webhook_url")?,
        return_url: r.try_get("return_url")?,
        metadata,
        resolved_at: r.try_get("resolved_at")?,
        resolved_note: r.try_get("resolved_note")?,
        refund_tx_hash: r.try_get("refund_tx_hash")?,
        cancelled_at: r.try_get("cancelled_at").ok().flatten(),
        expires_at: r.try_get("expires_at")?,
        watch_until: r.try_get("watch_until")?,
        created_at: r.try_get("created_at")?,
        updated_at: r.try_get("updated_at")?,
    })
}

fn row_to_checkout_session(r: sqlx::sqlite::SqliteRow) -> Result<CheckoutSession, sqlx::Error> {
    let network_s: String = r.try_get("network")?;
    let chains_s: Option<String> = r.try_get("allowed_chains_json")?;
    let assets_s: Option<String> = r.try_get("allowed_assets_json")?;
    let meta_s: Option<String> = r.try_get("metadata_json")?;
    let allowed_chains = match chains_s {
        Some(s) => Some(decode_domain(serde_json::from_str(&s))?),
        None => None,
    };
    let allowed_assets = match assets_s {
        Some(s) => Some(decode_domain(serde_json::from_str(&s))?),
        None => None,
    };
    let metadata = match meta_s {
        Some(s) => Some(decode_domain(serde_json::from_str(&s))?),
        None => None,
    };

    Ok(CheckoutSession {
        id: r.try_get("id")?,
        idempotency_key: r.try_get("idempotency_key")?,
        external_id: r.try_get("external_id")?,
        network: decode_domain(Network::from_str(&network_s))?,
        fiat_currency: r.try_get("fiat_currency")?,
        fiat_amount: r.try_get("fiat_amount")?,
        allowed_chains,
        allowed_assets,
        webhook_url: r.try_get("webhook_url")?,
        return_url: r.try_get("return_url")?,
        metadata,
        invoice_id: r.try_get("invoice_id")?,
        expires_at: r.try_get("expires_at")?,
        created_at: r.try_get("created_at")?,
        updated_at: r.try_get("updated_at")?,
    })
}

fn row_to_payment(r: sqlx::sqlite::SqliteRow) -> Result<PaymentRecord, sqlx::Error> {
    let chain_s: String = r.try_get("chain")?;
    let network_s: String = r.try_get("network")?;
    let amount_s: String = r.try_get("amount_atomic")?;
    let status_s: String = r.try_get("status")?;

    Ok(PaymentRecord {
        id: r.try_get("id")?,
        invoice_id: r.try_get("invoice_id")?,
        chain: decode_domain(Chain::from_str(&chain_s))?,
        network: decode_domain(Network::from_str(&network_s))?,
        tx_hash: r.try_get("tx_hash")?,
        output_index: r.try_get("output_index")?,
        amount_atomic: decode_domain(AtomicAmount::parse_atomic_str(&amount_s))?,
        block_height: r.try_get("block_height")?,
        block_hash: r.try_get("block_hash")?,
        confirmations: r.try_get::<i64, _>("confirmations")? as u64,
        status: decode_domain(PaymentStatus::from_str(&status_s))?,
        observed_at: r.try_get("observed_at")?,
        updated_at: r.try_get("updated_at")?,
    })
}

fn row_to_outbox(r: sqlx::sqlite::SqliteRow) -> Result<WebhookOutboxItem, sqlx::Error> {
    Ok(WebhookOutboxItem {
        id: r.try_get("id")?,
        invoice_id: r.try_get("invoice_id")?,
        payout_id: r.try_get("payout_id").ok().flatten(),
        webhook_url: r.try_get("webhook_url")?,
        event_type: r.try_get("event_type")?,
        payload_json: r.try_get("payload_json")?,
        status: r.try_get("status")?,
        attempts: r.try_get("attempts")?,
        next_retry_at: r.try_get("next_retry_at")?,
        last_error: r.try_get("last_error")?,
        lease_token: r.try_get("lease_token").ok().flatten(),
        created_at: r.try_get("created_at")?,
        updated_at: r.try_get("updated_at")?,
    })
}

fn row_to_payout(r: sqlx::sqlite::SqliteRow) -> Result<Payout, sqlx::Error> {
    let network_s: String = r.try_get("network")?;
    let chain_s: String = r.try_get("chain")?;
    let kind_s: String = r.try_get("kind")?;
    let amount_s: String = r.try_get("amount_atomic")?;
    let status_s: String = r.try_get("status")?;
    let fee_s: Option<String> = r.try_get("fee_atomic")?;
    let meta_s: Option<String> = r.try_get("metadata_json")?;

    let fee_atomic = match fee_s {
        Some(s) => Some(decode_domain(AtomicAmount::parse_atomic_str(&s))?),
        None => None,
    };
    let metadata = match meta_s {
        Some(s) => Some(decode_domain(serde_json::from_str(&s))?),
        None => None,
    };

    Ok(Payout {
        id: r.try_get("id")?,
        idempotency_key: r.try_get("idempotency_key")?,
        external_id: r.try_get("external_id")?,
        invoice_id: r.try_get("invoice_id")?,
        network: decode_domain(Network::from_str(&network_s))?,
        chain: decode_domain(Chain::from_str(&chain_s))?,
        asset: r.try_get("asset")?,
        contract: r.try_get("contract")?,
        decimals: r.try_get::<i64, _>("decimals")? as u8,
        kind: decode_domain(PayoutKind::from_str(&kind_s))?,
        to_address: r.try_get("to_address")?,
        amount_atomic: decode_domain(AtomicAmount::parse_atomic_str(&amount_s))?,
        status: decode_domain(PayoutStatus::from_str(&status_s))?,
        policy_decision: r.try_get("policy_decision")?,
        approved_by: r.try_get("approved_by")?,
        approved_at: r.try_get("approved_at")?,
        rejected_reason: r.try_get("rejected_reason")?,
        lease_owner: r.try_get("lease_owner")?,
        lease_token: r.try_get("lease_token")?,
        lease_expires_at: r.try_get("lease_expires_at")?,
        tx_hash: r.try_get("tx_hash")?,
        fee_atomic,
        error_message: r.try_get("error_message")?,
        attempts: r.try_get("attempts")?,
        webhook_url: r.try_get("webhook_url")?,
        metadata,
        created_at: r.try_get("created_at")?,
        updated_at: r.try_get("updated_at")?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn atomic_outbox_and_sol_pool_claim() {
        let db = Storage::connect(":memory:").await.unwrap();

        let imported = db
            .import_sol_pool_addresses(
                Network::Testnet,
                &[(0, "SolAddr0".into()), (1, "SolAddr1".into())],
                100,
            )
            .await
            .unwrap();
        assert_eq!(imported, 2);

        let claimed = db
            .claim_sol_pool_address(Network::Testnet, "inv_1")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(claimed, ("SolAddr0".into(), 0));

        let stats = db.sol_pool_stats(Network::Testnet).await.unwrap();
        assert_eq!(stats.total, 2);
        assert_eq!(stats.available, 1);
        assert_eq!(stats.used, 1);
    }

    #[tokio::test]
    async fn updates_native_eth_balance_amount_on_topup_and_reorgs_vanished_tx() {
        let db = Storage::connect(":memory:").await.unwrap();
        let inv = Invoice {
            id: "inv_eth_topup".into(),
            idempotency_key: None,
            external_id: None,
            network: Network::Testnet,
            chain: Chain::Eth,
            asset: "ETH".into(),
            contract: None,
            decimals: 18,
            fiat_currency: None,
            fiat_amount: None,
            locked_rate: None,
            expected_atomic: AtomicAmount(1_000_000_000_000_000_000),
            received_atomic: AtomicAmount::ZERO,
            confirmed_atomic: AtomicAmount::ZERO,
            deposit_address: "0x1111111111111111111111111111111111111111".into(),
            watch_address: "0x1111111111111111111111111111111111111111".into(),
            payment_ref: None,
            payment_uri: "ethereum:0x1111".into(),
            sol_mode: None,
            address_mode: AddressMode::Derived,
            derivation_index: Some(0),
            required_confirmations: 6,
            current_confirmations: 0,
            status: InvoiceStatus::Pending,
            webhook_url: None,
            return_url: None,
            metadata: None,
            resolved_at: None,
            resolved_note: None,
            refund_tx_hash: None,
            cancelled_at: None,
            expires_at: 10_000,
            watch_until: 90_000,
            created_at: 100,
            updated_at: 100,
        };
        db.insert_invoice(&inv).await.unwrap();

        // 1. Initial 0.4 ETH observed (unconfirmed)
        let t1 = ObservedTransfer {
            tx_hash: "eth_balance:0x1111111111111111111111111111111111111111".into(),
            output_index: 0,
            amount: AtomicAmount(400_000_000_000_000_000),
            block_height: Some(100),
            block_hash: None,
            confirmations: 1,
            is_confirmed: false,
            stealth_key: None,
        };
        let (inv1, _) = db
            .apply_observations_and_transition(&inv, &[t1], true, 200, 50)
            .await
            .unwrap();
        assert_eq!(inv1.status, InvoiceStatus::Confirming);
        assert_eq!(inv1.received_atomic.0, 400_000_000_000_000_000);

        // 2. Unconfirmed tx disappears for >120s after reorg -> rolls back to Pending and emits Reorged
        let (inv_reorg, ev_reorg) = db
            .apply_observations_and_transition(&inv1, &[], true, 400, 50)
            .await
            .unwrap();
        assert_eq!(inv_reorg.status, InvoiceStatus::Pending);
        assert_eq!(ev_reorg, Some(WebhookEventType::InvoiceReorged));

        // 3. Re-received and topped up to 1.0 ETH confirmed -> same synthetic tx_hash updates amount_atomic and settles as Paid
        let t2 = ObservedTransfer {
            tx_hash: "eth_balance:0x1111111111111111111111111111111111111111".into(),
            output_index: 0,
            amount: AtomicAmount(1_000_000_000_000_000_000),
            block_height: Some(110),
            block_hash: None,
            confirmations: 6,
            is_confirmed: true,
            stealth_key: None,
        };
        let (inv_paid, _) = db
            .apply_observations_and_transition(&inv_reorg, &[t2], true, 500, 50)
            .await
            .unwrap();
        assert_eq!(inv_paid.status, InvoiceStatus::Paid);
        assert_eq!(inv_paid.confirmed_atomic.0, 1_000_000_000_000_000_000);
    }

    #[tokio::test]
    async fn concurrent_derivation_and_sol_pool_claims_never_collide() {
        // Use a temp file DB to verify multi-connection WAL concurrency
        let path = format!("/tmp/rivo-conc-{}.db", Uuid::new_v4().simple());
        let db = Storage::connect(&path).await.unwrap();

        // 1. 50 concurrent allocations for ETH (starting at 0) and XMR (starting at 1, no gaps)
        let mut eth_handles = Vec::new();
        let mut xmr_handles = Vec::new();
        for _ in 0..50 {
            let d = db.clone();
            eth_handles.push(tokio::spawn(async move {
                d.reserve_next_derivation_index(Chain::Eth, Network::Testnet, 0)
                    .await
                    .unwrap()
            }));
            let d2 = db.clone();
            xmr_handles.push(tokio::spawn(async move {
                d2.reserve_next_derivation_index(Chain::Xmr, Network::Testnet, 1)
                    .await
                    .unwrap()
            }));
        }

        let mut eth_ids: Vec<i64> = Vec::new();
        for h in eth_handles {
            eth_ids.push(h.await.unwrap());
        }
        eth_ids.sort_unstable();
        assert_eq!(eth_ids, (0..50).collect::<Vec<i64>>());

        let mut xmr_ids: Vec<i64> = Vec::new();
        for h in xmr_handles {
            xmr_ids.push(h.await.unwrap());
        }
        xmr_ids.sort_unstable();
        assert_eq!(xmr_ids, (1..=50).collect::<Vec<i64>>());

        // 2. 50 concurrent claims against 30 Solana pool addresses: must yield exactly 30 unique claims + 20 None
        let entries: Vec<(i64, String)> =
            (0..30).map(|i| (i, format!("SolPoolAddr_{i}"))).collect();
        db.import_sol_pool_addresses(Network::Testnet, &entries, 100)
            .await
            .unwrap();

        let mut pool_handles = Vec::new();
        for i in 0..50 {
            let d = db.clone();
            pool_handles.push(tokio::spawn(async move {
                d.claim_sol_pool_address(Network::Testnet, &format!("inv_{i}"))
                    .await
                    .unwrap()
            }));
        }

        let mut claimed_addrs = std::collections::HashSet::new();
        let mut none_count = 0usize;
        for h in pool_handles {
            match h.await.unwrap() {
                Some((addr, _)) => {
                    assert!(
                        claimed_addrs.insert(addr),
                        "duplicate sol pool address claimed!"
                    );
                }
                None => none_count += 1,
            }
        }
        assert_eq!(claimed_addrs.len(), 30);
        assert_eq!(none_count, 20);

        for s in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{path}{s}"));
        }
    }

    #[tokio::test]
    async fn shared_evm_derivation_counter_prevents_cross_chain_collisions() {
        let db = Storage::connect(":memory:").await.unwrap();
        let i0 = db
            .reserve_next_derivation_index(Chain::Eth, Network::Testnet, 0)
            .await
            .unwrap();
        let i1 = db
            .reserve_next_derivation_index(Chain::Bsc, Network::Testnet, 0)
            .await
            .unwrap();
        let i2 = db
            .reserve_next_derivation_index(Chain::Base, Network::Testnet, 0)
            .await
            .unwrap();
        let i3 = db
            .reserve_next_derivation_index(Chain::Arbitrum, Network::Testnet, 0)
            .await
            .unwrap();
        let i4 = db
            .reserve_next_derivation_index(Chain::Polygon, Network::Testnet, 0)
            .await
            .unwrap();
        assert_eq!(vec![i0, i1, i2, i3, i4], vec![0, 1, 2, 3, 4]);
    }

    #[tokio::test]
    async fn cancel_resolve_sweep_export_and_checkout_session_roundtrip() {
        let db = Storage::connect(":memory:").await.unwrap();
        let inv = Invoice {
            id: "inv_cancel_test".into(),
            idempotency_key: None,
            external_id: Some("ORD-99".into()),
            network: Network::Testnet,
            chain: Chain::Base,
            asset: "USDC".into(),
            contract: Some("0x0000000000000000000000000000000000000001".into()),
            decimals: 6,
            fiat_currency: Some("USD".into()),
            fiat_amount: Some("25".into()),
            locked_rate: Some("1".into()),
            expected_atomic: AtomicAmount(25_000_000),
            received_atomic: AtomicAmount::ZERO,
            confirmed_atomic: AtomicAmount::ZERO,
            deposit_address: "0x2222222222222222222222222222222222222222".into(),
            watch_address: "0x2222222222222222222222222222222222222222".into(),
            payment_ref: None,
            payment_uri: "ethereum:0x01@84532/transfer?address=0x2222&uint256=25000000".into(),
            sol_mode: None,
            address_mode: AddressMode::Derived,
            derivation_index: Some(0),
            required_confirmations: 6,
            current_confirmations: 0,
            status: InvoiceStatus::Pending,
            webhook_url: Some("https://shop.example/hook".into()),
            return_url: None,
            metadata: None,
            resolved_at: None,
            resolved_note: None,
            refund_tx_hash: None,
            cancelled_at: None,
            expires_at: 10_000,
            watch_until: 90_000,
            created_at: 100,
            updated_at: 100,
        };
        db.insert_invoice(&inv).await.unwrap();
        assert_eq!(db.count_active_invoices(Network::Testnet).await.unwrap(), 1);

        // Cancel pending invoice
        let cancelled = match db.cancel_invoice(Network::Testnet, &inv.id, 200).await.unwrap() {
            CancelOutcome::Cancelled {
                invoice,
                webhook_queued,
            } => {
                assert!(webhook_queued);
                *invoice
            }
            _ => panic!("expected cancellation to succeed"),
        };
        assert_eq!(cancelled.status, InvoiceStatus::Cancelled);
        assert_eq!(cancelled.cancelled_at, Some(200));
        assert_eq!(db.count_active_invoices(Network::Testnet).await.unwrap(), 0);

        // Still watchable during grace window!
        let watchable = db
            .list_watchable_invoices(Network::Testnet, 300)
            .await
            .unwrap();
        assert_eq!(watchable.len(), 1);

        // Late payment arrives on cancelled invoice -> LatePaid
        let t = ObservedTransfer {
            tx_hash: "0xdeadbeef".into(),
            output_index: 0,
            amount: AtomicAmount(25_000_000),
            block_height: Some(500),
            block_hash: Some("0xblk".into()),
            confirmations: 6,
            is_confirmed: true,
            stealth_key: None,
        };
        let (late, ev) = db
            .apply_observations_and_transition(&cancelled, &[t], true, 400, 50)
            .await
            .unwrap();
        assert_eq!(late.status, InvoiceStatus::LatePaid);
        assert_eq!(ev, Some(WebhookEventType::InvoiceLatePaid));

        // Resolve exception
        let resolved = db
            .resolve_exception(
                Network::Testnet,
                &inv.id,
                "refunded to buyer",
                Some("0xrefund123"),
                500,
            )
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(resolved.resolved_at, Some(500));
        assert_eq!(resolved.refund_tx_hash.as_deref(), Some("0xrefund123"));

        // Sweep export includes funded invoice with derivation_index & tx_hash
        let rows = db
            .list_sweep_export(Network::Testnet, None, false, None, None, 100)
            .await
            .unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].derivation_index, Some(0));
        assert_eq!(rows[0].tx_hashes, vec!["0xdeadbeef".to_string()]);

        // Checkout session roundtrip
        let sess = CheckoutSession {
            id: "cs_test1".into(),
            idempotency_key: Some("idem_sess_1".into()),
            external_id: Some("ORD-100".into()),
            network: Network::Testnet,
            fiat_currency: "USD".into(),
            fiat_amount: "19.99".into(),
            allowed_chains: Some(vec![Chain::Base, Chain::Tron]),
            allowed_assets: None,
            webhook_url: None,
            return_url: None,
            metadata: None,
            invoice_id: None,
            expires_at: 10_000,
            created_at: 100,
            updated_at: 100,
        };
        db.insert_checkout_session(&sess).await.unwrap();
        assert!(
            db.bind_invoice_to_checkout_session("cs_test1", &inv.id, 600)
                .await
                .unwrap()
        );
        assert!(
            !db.bind_invoice_to_checkout_session("cs_test1", &inv.id, 601)
                .await
                .unwrap()
        );
        let fetched = db.get_checkout_session("cs_test1").await.unwrap().unwrap();
        assert_eq!(fetched.invoice_id.as_deref(), Some("inv_cancel_test"));
    }

    #[tokio::test]
    async fn atomic_daily_payout_cap_and_no_auto_release_double_spend() {
        let db = Storage::connect(":memory:").await.unwrap();
        let mut policy = PayoutPolicy::default();
        policy.max_daily_amount.insert("USDT".into(), "150".into());
        policy
            .auto_approve_max_amount
            .insert("USDT".into(), "100".into());

        let make_draft = |id: &str, amt: u128| Payout {
            id: id.into(),
            idempotency_key: None,
            external_id: None,
            invoice_id: None,
            network: Network::Testnet,
            chain: Chain::Eth,
            asset: "USDT".into(),
            contract: Some("0x7169D38820dfd117C3FA1f22a697dBA58d90BA06".into()),
            decimals: 6,
            kind: PayoutKind::Withdrawal,
            to_address: "0x70997970C51812dc3A010C7d01b50e0d17dc79C8".into(),
            amount_atomic: AtomicAmount(amt),
            status: PayoutStatus::PendingApproval,
            policy_decision: None,
            approved_by: None,
            approved_at: None,
            rejected_reason: None,
            lease_owner: None,
            lease_token: None,
            lease_expires_at: None,
            tx_hash: None,
            fee_atomic: None,
            error_message: None,
            attempts: 0,
            webhook_url: None,
            metadata: None,
            created_at: 1000,
            updated_at: 1000,
        };

        // Two concurrent 100 USDT payouts against a 150 USDT daily cap: exactly one succeeds, one fails policy!
        let (r1, r2) = tokio::join!(
            db.create_payout_checked(make_draft("pay_c1", 100_000_000), &policy),
            db.create_payout_checked(make_draft("pay_c2", 100_000_000), &policy),
        );
        let ok_count = usize::from(r1.unwrap().is_ok()) + usize::from(r2.unwrap().is_ok());
        assert_eq!(
            ok_count, 1,
            "daily cap must be enforced atomically under concurrency"
        );

        // Lease the approved payout (TTL 60s -> expires at 1060)
        let leased = db
            .lease_next_payout(Network::Testnet, "w1", 60, &[Chain::Eth], 1000)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(leased.status, PayoutStatus::Leased);

        // Even AFTER lease expires (at t=2000), automatic lease MUST return None (never auto-double-spend!)
        let second_lease = db
            .lease_next_payout(Network::Testnet, "w2", 60, &[Chain::Eth], 2000)
            .await
            .unwrap();
        assert!(
            second_lease.is_none(),
            "expired leased payout must never be auto-re-leased without operator verification"
        );

        // Explicit audited requeue restores it to Approved once operator confirms no tx was broadcast
        let requeued = db
            .requeue_expired_leased_payout(Network::Testnet, &leased.id, &policy, 2000)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(requeued.status, PayoutStatus::Approved);

        // Cross-network mutation must return None without modifying the testnet payout!
        assert!(
            db.reject_payout(Network::Mainnet, &leased.id, "wrong net", 2001)
                .await
                .unwrap()
                .is_none()
        );
        assert_eq!(
            db.get_payout(&leased.id).await.unwrap().unwrap().status,
            PayoutStatus::Approved
        );

        // Dry-run release returns payout to Approved AND restores attempts count
        let leased_dry = db
            .lease_next_payout(Network::Testnet, "dry-w", 60, &[Chain::Eth], 2002)
            .await
            .unwrap()
            .unwrap();
        let before_attempts = leased_dry.attempts;
        let released = db
            .release_payout_lease(
                Network::Testnet,
                &leased_dry.id,
                leased_dry.lease_token.as_deref().unwrap(),
                Some("dry-run"),
                2003,
            )
            .await
            .unwrap()
            .unwrap();
        assert_eq!(released.status, PayoutStatus::Approved);
        assert_eq!(released.attempts, before_attempts - 1);

        // Cross-chain starvation test: 25 approved Base payouts must NOT starve a Solana signer worker
        let mut open_policy = PayoutPolicy::default();
        open_policy
            .auto_approve_max_amount
            .insert("USDC".into(), "100".into());
        for i in 0..25 {
            let mut d = make_draft(&format!("pay_base_{i}"), 1_000_000);
            d.chain = Chain::Base;
            d.asset = "USDC".into();
            d.created_at = 3000 + i;
            d.updated_at = 3000 + i;
            db.create_payout_checked(d, &open_policy)
                .await
                .unwrap()
                .unwrap();
        }
        let mut sol_draft = make_draft("pay_sol_1", 1_000_000);
        sol_draft.chain = Chain::Sol;
        sol_draft.asset = "USDC".into();
        sol_draft.to_address = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA".into();
        sol_draft.created_at = 4000;
        sol_draft.updated_at = 4000;
        db.create_payout_checked(sol_draft, &open_policy)
            .await
            .unwrap()
            .unwrap();

        let sol_leased = db
            .lease_next_payout(Network::Testnet, "sol-w", 60, &[Chain::Sol], 4001)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(sol_leased.id, "pay_sol_1");
    }

    #[tokio::test]
    async fn security_hardening_tx_hash_case_burning_bug_cross_chain_cap_and_over_refund() {
        let db = Storage::connect("sqlite::memory:").await.unwrap();

        // 1. Case-insensitive hex tx_hash dedup prevents 2x crediting 0xABCD vs 0xabcd
        let mut inv = Invoice {
            id: "inv_case".into(),
            idempotency_key: None,
            external_id: None,
            network: Network::Testnet,
            chain: Chain::Eth,
            asset: "USDT".into(),
            contract: Some("0x1111111111111111111111111111111111111111".into()),
            decimals: 6,
            fiat_currency: Some("USD".into()),
            fiat_amount: Some("10.00".into()),
            locked_rate: Some("1".into()),
            expected_atomic: AtomicAmount(10_000_000),
            received_atomic: AtomicAmount::ZERO,
            confirmed_atomic: AtomicAmount::ZERO,
            deposit_address: "0x2222222222222222222222222222222222222222".into(),
            watch_address: "0x2222222222222222222222222222222222222222".into(),
            payment_ref: None,
            payment_uri: String::new(),
            sol_mode: None,
            address_mode: AddressMode::Derived,
            derivation_index: Some(1),
            required_confirmations: 2,
            current_confirmations: 0,
            status: InvoiceStatus::Pending,
            webhook_url: None,
            return_url: None,
            metadata: None,
            resolved_at: None,
            resolved_note: None,
            refund_tx_hash: None,
            cancelled_at: None,
            expires_at: 2000,
            watch_until: 5000,
            created_at: 1000,
            updated_at: 1000,
        };
        db.insert_invoice(&inv).await.unwrap();
        let (res1_inv, _) = db
            .apply_observations_and_transition(
                &inv,
                &[ObservedTransfer {
                    tx_hash: "0xABCD1234".into(),
                    output_index: 0,
                    amount: AtomicAmount(5_000_000),
                    block_height: Some(100),
                    block_hash: Some("0xblk".into()),
                    confirmations: 2,
                    is_confirmed: true,
                    stealth_key: None,
                }],
                false,
                1100,
                0,
            )
            .await
            .unwrap();
        assert_eq!(res1_inv.confirmed_atomic, AtomicAmount(5_000_000));
        let (res2_inv, _) = db
            .apply_observations_and_transition(
                &res1_inv,
                &[ObservedTransfer {
                    tx_hash: "0xabcd1234".into(),
                    output_index: 0,
                    amount: AtomicAmount(5_000_000),
                    block_height: Some(100),
                    block_hash: Some("0xblk".into()),
                    confirmations: 3,
                    is_confirmed: true,
                    stealth_key: None,
                }],
                false,
                1110,
                0,
            )
            .await
            .unwrap();
        assert_eq!(
            res2_inv.confirmed_atomic,
            AtomicAmount(5_000_000),
            "uppercase and lowercase hex tx_hash must deduplicate to a single payment"
        );

        // 2. Monero Burning Bug: duplicate stealth_key across two tx_hashes/invoices only credits once
        inv.id = "inv_xmr_1".into();
        inv.chain = Chain::Xmr;
        inv.asset = "XMR".into();
        inv.contract = None;
        inv.decimals = 12;
        inv.expected_atomic = AtomicAmount(1_000_000_000_000);
        inv.deposit_address = "8xmraddr1".into();
        inv.watch_address = "8xmraddr1".into();
        inv.derivation_index = Some(1);
        db.insert_invoice(&inv).await.unwrap();

        let (xmr_inv, _) = db
            .apply_observations_and_transition(
                &inv,
                &[
                    ObservedTransfer {
                        tx_hash: "xmrtx1:0".into(),
                        output_index: 0,
                        amount: AtomicAmount(600_000_000_000),
                        block_height: Some(200),
                        block_hash: None,
                        confirmations: 10,
                        is_confirmed: true,
                        stealth_key: Some("deadbeef".repeat(8)),
                    },
                    ObservedTransfer {
                        tx_hash: "xmrtx2:0".into(),
                        output_index: 0,
                        amount: AtomicAmount(600_000_000_000),
                        block_height: Some(201),
                        block_hash: None,
                        confirmations: 10,
                        is_confirmed: true,
                        stealth_key: Some("deadbeef".repeat(8)),
                    },
                ],
                false,
                1201,
                0,
            )
            .await
            .unwrap();
        assert_eq!(
            xmr_inv.confirmed_atomic,
            AtomicAmount(600_000_000_000),
            "reused Monero one-time output stealth key must only be credited once"
        );

        // 3. Cross-chain asset-wide daily payout cap (ETH 6-dec USDT + BSC 18-dec USDT <= 100)
        let mut policy = PayoutPolicy::default();
        policy.max_daily_amount.insert("USDT".into(), "100".into());
        policy
            .auto_approve_max_amount
            .insert("USDT".into(), "100".into());
        let make_payout = |id: &str, chain: Chain, decimals: u8, amt: u128, kind: PayoutKind, invoice_id: Option<String>, ts: i64| Payout {
            id: id.into(),
            idempotency_key: None,
            external_id: None,
            invoice_id,
            network: Network::Testnet,
            chain,
            asset: "USDT".into(),
            contract: Some("0x1111111111111111111111111111111111111111".into()),
            decimals,
            kind,
            to_address: "0x3333333333333333333333333333333333333333".into(),
            amount_atomic: AtomicAmount(amt),
            status: PayoutStatus::PendingApproval,
            policy_decision: None,
            approved_by: None,
            approved_at: None,
            rejected_reason: None,
            lease_owner: None,
            lease_token: None,
            lease_expires_at: None,
            tx_hash: None,
            fee_atomic: None,
            error_message: None,
            attempts: 0,
            webhook_url: None,
            metadata: None,
            created_at: ts,
            updated_at: ts,
        };
        let eth_usdt = make_payout(
            "pay_xchain_eth",
            Chain::Eth,
            6,
            60_000_000,
            PayoutKind::Withdrawal,
            None,
            5000,
        );
        assert!(db.create_payout_checked(eth_usdt, &policy).await.unwrap().is_ok());

        let bsc_usdt = make_payout(
            "pay_xchain_bsc",
            Chain::Bsc,
            18,
            50_000_000_000_000_000_000, // 50 USDT -> 110 > 100
            PayoutKind::Withdrawal,
            None,
            5001,
        );
        let bsc_err = db
            .create_payout_checked(bsc_usdt, &policy)
            .await
            .unwrap()
            .unwrap_err();
        assert!(
            bsc_err.contains("daily cap"),
            "expected cross-chain daily cap error, got: {bsc_err}"
        );

        // 4. Over-refund beyond invoice confirmed_atomic must be rejected
        let over_refund = make_payout(
            "pay_over_refund",
            Chain::Eth,
            6,
            9_000_000, // invoice only has 5_000_000 confirmed!
            PayoutKind::Refund,
            Some("inv_case".into()),
            5002,
        );
        let refund_err = db
            .create_payout_checked(over_refund, &policy)
            .await
            .unwrap()
            .unwrap_err();
        assert!(refund_err.contains("exceeds"), "expected over-refund error, got: {refund_err}");

        // 5. Unprefixed 64-hex EVM hash canonicalizes identically to 0x-prefixed form
        let h64 = "AB".repeat(32);
        assert_eq!(
            canonicalize_tx_hash(Chain::Eth, &h64),
            canonicalize_tx_hash(Chain::Eth, &format!("0x{h64}"))
        );

        // 6. Manual exception resolution with refund_tx_hash blocks subsequent automated refund payout
        db.resolve_exception(
            Network::Testnet,
            "inv_case",
            "manual cold refund",
            Some("0xmanual_refund_tx"),
            5005,
        )
        .await
        .unwrap()
        .unwrap();
        let dup_after_manual = make_payout(
            "pay_dup_manual_refund",
            Chain::Eth,
            6,
            1_000_000,
            PayoutKind::Refund,
            Some("inv_case".into()),
            5006,
        );
        let manual_err = db
            .create_payout_checked(dup_after_manual, &policy)
            .await
            .unwrap()
            .unwrap_err();
        assert!(
            manual_err.contains("already refunded"),
            "expected manual refund block error, got: {manual_err}"
        );

        // 7. Subsequent resolve_exception without refund_tx_hash MUST NOT erase existing refund_tx_hash
        let after_note_update = db
            .resolve_exception(
                Network::Testnet,
                "inv_case",
                "updated note only",
                None,
                5007,
            )
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(
            after_note_update.refund_tx_hash.as_deref(),
            Some("0xmanual_refund_tx")
        );

        // 8. EPay atomic order slot reservation prevents concurrent /submit.php vs /mapi.php races
        assert!(
            db.reserve_epay_order_slot(Network::Testnet, "ORD-RACE-1", "session", "sess:1", 6000)
                .await
                .unwrap()
                .is_none()
        );
        let conflict_slot = db
            .reserve_epay_order_slot(Network::Testnet, "ORD-RACE-1", "invoice", "inv:1", 6001)
            .await
            .unwrap();
        assert_eq!(
            conflict_slot,
            Some(("session".to_string(), "sess:1".to_string()))
        );

        // 9. Merchant pending_approval withdrawals MUST NOT lock out admin Refund payouts against daily cap
        let mut cap_policy = PayoutPolicy {
            allowed_chains: vec![Chain::Eth],
            allowed_kinds: vec![PayoutKind::Withdrawal, PayoutKind::Refund],
            ..Default::default()
        };
        cap_policy
            .max_single_amount
            .insert("USDC".into(), "100".into());
        cap_policy
            .max_daily_amount
            .insert("USDC".into(), "100".into());
        // auto_approve_max_amount is empty -> merchant withdrawal sits in PendingApproval
        let mut pending_wd = make_payout(
            "pay_pending_wd_lockout",
            Chain::Eth,
            6,
            100_000_000,
            PayoutKind::Withdrawal,
            None,
            7000,
        );
        pending_wd.asset = "USDC".into();
        let wd = db
            .create_payout_checked(pending_wd, &cap_policy)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(wd.status, PayoutStatus::PendingApproval);

        // Create a funded USDC invoice and verify admin refund succeeds despite pending_approval withdrawal
        let mut usdc_inv = inv.clone();
        usdc_inv.id = "inv_usdc_ref".into();
        usdc_inv.chain = Chain::Eth;
        usdc_inv.asset = "USDC".into();
        usdc_inv.decimals = 6;
        usdc_inv.contract = None;
        usdc_inv.derivation_index = Some(99);
        usdc_inv.deposit_address = "0x3333333333333333333333333333333333333333".into();
        usdc_inv.watch_address = usdc_inv.deposit_address.clone();
        db.insert_invoice(&usdc_inv).await.unwrap();
        db.apply_observations_and_transition(
            &usdc_inv,
            &[ObservedTransfer {
                tx_hash: "0xdddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd".into(),
                output_index: 0,
                amount: AtomicAmount(50_000_000),
                block_height: Some(200),
                block_hash: None,
                confirmations: 6,
                is_confirmed: true,
                stealth_key: None,
            }],
            true,
            7001,
            50,
        )
        .await
        .unwrap();
        let mut admin_ref = make_payout(
            "pay_admin_ref_not_blocked",
            Chain::Eth,
            6,
            50_000_000,
            PayoutKind::Refund,
            Some("inv_usdc_ref".into()),
            7002,
        );
        admin_ref.asset = "USDC".into();
        admin_ref.contract = None;
        let ref_res = db.create_payout_checked(admin_ref, &cap_policy).await.unwrap();
        assert!(
            ref_res.is_ok(),
            "pending_approval merchant withdrawal must not lock out admin refund: {ref_res:?}"
        );

        // 10. EVM native balance 0/1 roll-up MUST NOT double-count received_atomic AND MUST NOT
        //     let 1-wei confirmed dust turn a timely pre-expiry top-up into LatePaid!
        let mut eth_nat = usdc_inv.clone();
        eth_nat.id = "inv_eth_native_rollup".into();
        eth_nat.asset = "ETH".into();
        eth_nat.decimals = 18;
        eth_nat.expected_atomic = AtomicAmount(1_000_000_000_000_000_000); // 1 ETH
        eth_nat.derivation_index = Some(101);
        eth_nat.deposit_address = "0x4444444444444444444444444444444444444444".into();
        eth_nat.watch_address = eth_nat.deposit_address.clone();
        eth_nat.expires_at = 10_000;
        eth_nat.watch_until = 20_000;
        eth_nat.created_at = 9_000;
        db.insert_invoice(&eth_nat).await.unwrap();
        let bal_tx = "eth_balance:0x4444444444444444444444444444444444444444".to_string();

        // Step A: Attacker sends 1 wei early; confirms at t=9500 (output_index=0)
        let (eth_nat, _) = db
            .apply_observations_and_transition(
                &eth_nat,
                &[ObservedTransfer {
                    tx_hash: bal_tx.clone(),
                    output_index: 0,
                    amount: AtomicAmount(1),
                    block_height: Some(100),
                    block_hash: None,
                    confirmations: 6,
                    is_confirmed: true,
                    stealth_key: None,
                }],
                true,
                9_500,
                50,
            )
            .await
            .unwrap();
        assert_eq!(eth_nat.status, InvoiceStatus::Underpaid);

        // Step B: Buyer pays 1 ETH BEFORE expires_at (t=9900 < 10000); surfaced as output_index=1
        let (eth_nat, _) = db
            .apply_observations_and_transition(
                &eth_nat,
                &[
                    ObservedTransfer {
                        tx_hash: bal_tx.clone(),
                        output_index: 0,
                        amount: AtomicAmount(1),
                        block_height: Some(105),
                        block_hash: None,
                        confirmations: 6,
                        is_confirmed: true,
                        stealth_key: None,
                    },
                    ObservedTransfer {
                        tx_hash: bal_tx.clone(),
                        output_index: 1,
                        amount: AtomicAmount(1_000_000_000_000_000_000),
                        block_height: Some(105),
                        block_hash: None,
                        confirmations: 1,
                        is_confirmed: false,
                        stealth_key: None,
                    },
                ],
                true,
                9_900,
                50,
            )
            .await
            .unwrap();
        assert_eq!(eth_nat.status, InvoiceStatus::Confirming);

        // Step C: Buyer's 1 ETH confirms AFTER expires_at (t=10050 > 10000); output_index=1 retires
        let (eth_nat, ev) = db
            .apply_observations_and_transition(
                &eth_nat,
                &[ObservedTransfer {
                    tx_hash: bal_tx.clone(),
                    output_index: 0,
                    amount: AtomicAmount(1_000_000_000_000_000_001),
                    block_height: Some(111),
                    block_hash: None,
                    confirmations: 6,
                    is_confirmed: true,
                    stealth_key: None,
                }],
                true,
                10_050,
                50,
            )
            .await
            .unwrap();
        assert_eq!(
            eth_nat.status,
            InvoiceStatus::Paid,
            "timely pre-expiry native top-up must settle as Paid despite earlier 1-wei dust"
        );
        assert_eq!(ev, Some(WebhookEventType::InvoicePaid));
        assert_eq!(
            eth_nat.received_atomic,
            AtomicAmount(1_000_000_000_000_000_001),
            "received_atomic must NOT double-count retired output_index=1"
        );

        // 11. Aged approved payout that broadcasts 25h later MUST stay counted for 24h from broadcasted_at
        let mut aged_policy = PayoutPolicy {
            allowed_chains: vec![Chain::Eth],
            allowed_kinds: vec![PayoutKind::Withdrawal],
            ..Default::default()
        };
        aged_policy.max_single_amount.insert("DAI".into(), "100".into());
        aged_policy.max_daily_amount.insert("DAI".into(), "100".into());
        aged_policy
            .auto_approve_max_amount
            .insert("DAI".into(), "100".into());
        let mut p_aged = make_payout(
            "pay_aged_1",
            Chain::Eth,
            6,
            100_000_000,
            PayoutKind::Withdrawal,
            None,
            1_000,
        );
        p_aged.asset = "DAI".into();
        let p_aged = db
            .create_payout_checked(p_aged, &aged_policy)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(p_aged.status, PayoutStatus::Approved);
        // Signer comes online 25 hours later (t = 91_000), leases & broadcasts
        let leased_aged = db
            .lease_next_payout(Network::Testnet, "w_aged", 60, &[Chain::Eth], 91_000)
            .await
            .unwrap()
            .unwrap();
        let bcast_aged = db
            .mark_payout_broadcasted(
                Network::Testnet,
                &leased_aged.id,
                leased_aged.lease_token.as_deref().unwrap(),
                "0xaged_tx_1",
                None,
                91_000,
            )
            .await
            .unwrap()
            .unwrap();
        assert_eq!(bcast_aged.status, PayoutStatus::Broadcasted);
        // 1 second later (t = 91_001), a second 100 DAI payout MUST be blocked by 24h cap anchored to broadcasted_at
        let mut p_aged_2 = make_payout(
            "pay_aged_2",
            Chain::Eth,
            6,
            100_000_000,
            PayoutKind::Withdrawal,
            None,
            91_001,
        );
        p_aged_2.asset = "DAI".into();
        let cap_err = db
            .create_payout_checked(p_aged_2, &aged_policy)
            .await
            .unwrap()
            .unwrap_err();
        assert!(
            cap_err.contains("daily cap"),
            "aged payout broadcasted 1s ago must still count against rolling 24h cap, got: {cap_err}"
        );
    }

    #[tokio::test]
    async fn round3_storage_and_state_machine_security_regressions() {
        let db = Storage::connect(":memory:").await.unwrap();
        let make_invoice = |id: &str, addr: &str| Invoice {
            id: id.into(),
            idempotency_key: None,
            external_id: None,
            network: Network::Testnet,
            chain: Chain::Eth,
            asset: "USDT".into(),
            contract: Some("0xdac17f958d2ee523a2206206994597c13d831ec7".into()),
            decimals: 6,
            fiat_currency: Some("USD".into()),
            fiat_amount: Some("10".into()),
            locked_rate: Some("1".into()),
            expected_atomic: AtomicAmount(10_000_000),
            received_atomic: AtomicAmount::ZERO,
            confirmed_atomic: AtomicAmount::ZERO,
            deposit_address: addr.into(),
            watch_address: addr.into(),
            payment_ref: None,
            payment_uri: format!("ethereum:{addr}"),
            sol_mode: None,
            address_mode: AddressMode::Derived,
            derivation_index: Some(1),
            required_confirmations: 6,
            current_confirmations: 0,
            status: InvoiceStatus::Pending,
            webhook_url: None,
            return_url: None,
            metadata: None,
            resolved_at: None,
            resolved_note: None,
            refund_tx_hash: None,
            cancelled_at: None,
            expires_at: 1000,
            watch_until: 5000,
            created_at: 100,
            updated_at: 100,
        };

        // 1. Native EVM synthetic balance: repeated polls with BOTH output_index=0 and output_index=1
        //    must NEVER delete output_index=1 or bump its pre-expiry observed_at past expires_at!
        let mut eth_inv = make_invoice("inv_r3_evm_dust", "0xdeadbeef00000000000000000000000000000001");
        eth_inv.chain = Chain::Eth;
        eth_inv.asset = "ETH".into();
        eth_inv.contract = None;
        eth_inv.decimals = 18;
        eth_inv.expected_atomic = AtomicAmount(1_000_000_000_000_000_000);
        eth_inv.required_confirmations = 6;
        eth_inv.expires_at = 1000;
        eth_inv.watch_until = 5000;
        db.insert_invoice(&eth_inv).await.unwrap();
        let bal_hash = "eth_balance:0xdeadbeef00000000000000000000000000000001".to_string();

        // t=500: 1-wei confirmed dust
        let (eth_inv, _) = db
            .apply_observations_and_transition(
                &eth_inv,
                &[ObservedTransfer {
                    tx_hash: bal_hash.clone(),
                    output_index: 0,
                    amount: AtomicAmount(1),
                    block_height: Some(100),
                    block_hash: None,
                    confirmations: 6,
                    is_confirmed: true,
                    stealth_key: None,
                }],
                true,
                500,
                50,
            )
            .await
            .unwrap();
        // t=950 (before expires_at=1000): customer pays 1 ETH (unconfirmed output_index=1)
        let (eth_inv, _) = db
            .apply_observations_and_transition(
                &eth_inv,
                &[
                    ObservedTransfer {
                        tx_hash: bal_hash.clone(),
                        output_index: 0,
                        amount: AtomicAmount(1),
                        block_height: Some(101),
                        block_hash: None,
                        confirmations: 6,
                        is_confirmed: true,
                        stealth_key: None,
                    },
                    ObservedTransfer {
                        tx_hash: bal_hash.clone(),
                        output_index: 1,
                        amount: AtomicAmount(1_000_000_000_000_000_000),
                        block_height: Some(101),
                        block_hash: None,
                        confirmations: 1,
                        is_confirmed: false,
                        stealth_key: None,
                    },
                ],
                true,
                950,
                50,
            )
            .await
            .unwrap();
        assert_eq!(eth_inv.status, InvoiceStatus::Confirming);

        // t=1010 (AFTER expires_at=1000): poll repeats with BOTH index=0 and index=1 + 1-wei extra dust!
        let (eth_inv, _) = db
            .apply_observations_and_transition(
                &eth_inv,
                &[
                    ObservedTransfer {
                        tx_hash: bal_hash.clone(),
                        output_index: 0,
                        amount: AtomicAmount(1),
                        block_height: Some(102),
                        block_hash: None,
                        confirmations: 6,
                        is_confirmed: true,
                        stealth_key: None,
                    },
                    ObservedTransfer {
                        tx_hash: bal_hash.clone(),
                        output_index: 1,
                        amount: AtomicAmount(1_000_000_000_000_000_001),
                        block_height: Some(102),
                        block_hash: None,
                        confirmations: 1,
                        is_confirmed: false,
                        stealth_key: None,
                    },
                ],
                true,
                1010,
                50,
            )
            .await
            .unwrap();
        assert_eq!(
            eth_inv.status,
            InvoiceStatus::Confirming,
            "repeated polls + post-expiry dust must NOT overwrite output_index=1 observed_at or flip to Expired"
        );
        // t=1050: rolls up into confirmed output_index=0 -> MUST settle Paid (not LatePaid!)
        let (eth_inv, ev) = db
            .apply_observations_and_transition(
                &eth_inv,
                &[ObservedTransfer {
                    tx_hash: bal_hash,
                    output_index: 0,
                    amount: AtomicAmount(1_000_000_000_000_000_002),
                    block_height: Some(108),
                    block_hash: None,
                    confirmations: 6,
                    is_confirmed: true,
                    stealth_key: None,
                }],
                true,
                1050,
                50,
            )
            .await
            .unwrap();
        assert_eq!(eth_inv.status, InvoiceStatus::Paid);
        assert_eq!(ev, Some(WebhookEventType::InvoicePaid));

        // 2. Concurrent force_resolve_invoice cannot double-credit confirmed_atomic
        let mut fr_inv = make_invoice("inv_r3_force", "0xdeadbeef00000000000000000000000000000002");
        fr_inv.derivation_index = Some(2);
        db.insert_invoice(&fr_inv).await.unwrap();
        let (r1, r2) = tokio::join!(
            db.force_resolve_invoice(Network::Testnet, &fr_inv.id, "manual wire", None, 200, 50),
            db.force_resolve_invoice(Network::Testnet, &fr_inv.id, "manual wire dup", None, 200, 50),
        );
        let outcomes = [r1.unwrap(), r2.unwrap()];
        let resolved_cnt = outcomes
            .iter()
            .filter(|o| matches!(o, ForceResolveOutcome::Resolved { .. }))
            .count();
        let conflict_cnt = outcomes
            .iter()
            .filter(|o| matches!(o, ForceResolveOutcome::Conflict(_)))
            .count();
        assert_eq!(resolved_cnt, 1);
        assert_eq!(conflict_cnt, 1);
        let reloaded = db.get_invoice(&fr_inv.id).await.unwrap().unwrap();
        assert_eq!(reloaded.status, InvoiceStatus::Paid);
        assert_eq!(reloaded.confirmed_atomic, reloaded.expected_atomic);

        // 3. scan_floor_height prevents confirmed partial payment older than lookback from being marked reorged
        let mut part_inv = make_invoice("inv_r3_part", "0xdeadbeef00000000000000000000000000000003");
        part_inv.derivation_index = Some(3);
        part_inv.expected_atomic = AtomicAmount(10_000_000);
        part_inv.expires_at = 50_000;
        part_inv.watch_until = 60_000;
        db.insert_invoice(&part_inv).await.unwrap();
        let (part_inv, _) = db
            .apply_observations_and_transition(
                &part_inv,
                &[ObservedTransfer {
                    tx_hash: "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                        .into(),
                    output_index: 0,
                    amount: AtomicAmount(5_000_000),
                    block_height: Some(1000),
                    block_hash: None,
                    confirmations: 10,
                    is_confirmed: true,
                    stealth_key: None,
                }],
                false,
                10_000,
                0,
            )
            .await
            .unwrap();
        assert_eq!(part_inv.confirmed_atomic, AtomicAmount(5_000_000));
        let (part_inv, _) = db
            .apply_observations_and_transition_with_scan_floor(
                &part_inv,
                &[],
                true,
                Some(5000),
                10_300,
                0,
            )
            .await
            .unwrap();
        assert_eq!(
            part_inv.confirmed_atomic,
            AtomicAmount(5_000_000),
            "confirmed payment at block 1000 < scan_floor 5000 must NOT be marked reorged"
        );

        // 4. Per-network idempotency_key isolation across Testnet & Mainnet in a shared DB
        let mut t_inv = make_invoice("inv_r3_net_t", "0xdeadbeef00000000000000000000000000000004");
        t_inv.derivation_index = Some(4);
        t_inv.network = Network::Testnet;
        t_inv.idempotency_key = Some("shared-idem-key".into());
        let mut m_inv = make_invoice("inv_r3_net_m", "0xdeadbeef00000000000000000000000000000005");
        m_inv.derivation_index = Some(4);
        m_inv.network = Network::Mainnet;
        m_inv.idempotency_key = Some("shared-idem-key".into());
        db.insert_invoice(&t_inv).await.unwrap();
        db.insert_invoice(&m_inv).await.unwrap();

        // 5. resolve_exception refuses to overwrite an existing refund_tx_hash
        db.resolve_exception(
            Network::Testnet,
            &part_inv.id,
            "initial refund",
            Some("0xreal_refund_hash"),
            10_400,
        )
        .await
        .unwrap()
        .unwrap()
        .unwrap();
        let overwrite_err = db
            .resolve_exception(
                Network::Testnet,
                &part_inv.id,
                "attempted overwrite",
                Some("0xfake_refund_hash"),
                10_500,
            )
            .await
            .unwrap()
            .unwrap_err();
        assert!(overwrite_err.contains("already has an authoritative refund_tx_hash"));
        assert_eq!(
            db.get_invoice(&part_inv.id)
                .await
                .unwrap()
                .unwrap()
                .refund_tx_hash
                .as_deref(),
            Some("0xreal_refund_hash")
        );

        // 6. Mainnet gateway enforces explicit per-asset caps (omitted asset fails closed)
        let mut mainnet_policy = PayoutPolicy {
            allowed_chains: vec![Chain::Eth],
            allowed_kinds: vec![PayoutKind::Withdrawal],
            ..Default::default()
        };
        mainnet_policy
            .max_single_amount
            .insert("USDT".into(), "100".into());
        mainnet_policy
            .max_daily_amount
            .insert("USDT".into(), "500".into());
        let mut uncapped_mainnet = Payout {
            id: "pay_r3_mainnet_uncapped".into(),
            idempotency_key: None,
            external_id: None,
            invoice_id: None,
            network: Network::Mainnet,
            chain: Chain::Eth,
            asset: "USDC".into(),
            contract: None,
            decimals: 6,
            kind: PayoutKind::Withdrawal,
            to_address: "0x1111111111111111111111111111111111111111".into(),
            amount_atomic: AtomicAmount(10_000_000),
            status: PayoutStatus::PendingApproval,
            policy_decision: None,
            approved_by: None,
            approved_at: None,
            rejected_reason: None,
            lease_owner: None,
            lease_token: None,
            lease_expires_at: None,
            tx_hash: None,
            fee_atomic: None,
            error_message: None,
            attempts: 0,
            webhook_url: None,
            metadata: None,
            created_at: 1000,
            updated_at: 1000,
        };
        uncapped_mainnet.asset = "USDC".into();
        let err = db
            .create_payout_checked(uncapped_mainnet, &mainnet_policy)
            .await
            .unwrap()
            .unwrap_err();
        assert!(
            err.contains("explicit") || err.contains("cap"),
            "mainnet omitted-asset payout must be rejected: {err}"
        );

        // 7. Round 2 regression: idx_invoices_unique_derivation survived migration 008
        let mut dup_idx_inv =
            make_invoice("inv_r3_dup_deriv", "0xdeadbeef00000000000000000000000000000099");
        dup_idx_inv.chain = Chain::Eth;
        dup_idx_inv.derivation_index = eth_inv.derivation_index; // collides with inv_r3_evm_dust on Testnet ETH
        assert!(
            db.insert_invoice(&dup_idx_inv).await.is_err(),
            "idx_invoices_unique_derivation must still prevent duplicate (network, chain, derivation_index) after migration 008"
        );

        // 8. Round 2 regression: post-commit release_sol_pool_address / release_treasury_amount_lock
        //    must NEVER release locks or pool addresses belonging to an already-committed invoice
        db.import_sol_pool_addresses(
            Network::Testnet,
            &[(42, "HAgk14JpMQLgt6rVgv7cBQFJWFto5Dqxi472uT3DKpqk".into())],
            1000,
        )
        .await
        .unwrap();
        let (claimed_addr, claimed_idx) = db
            .claim_sol_pool_address(Network::Testnet, "inv_r3_sol_committed")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(claimed_idx, 42);
        let mut sol_committed = make_invoice("inv_r3_sol_committed", &claimed_addr);
        sol_committed.chain = Chain::Sol;
        sol_committed.asset = "SOL".into();
        sol_committed.contract = None;
        sol_committed.decimals = 9;
        sol_committed.derivation_index = Some(42);
        sol_committed.sol_mode = Some(SolMode::Derived);
        db.insert_invoice(&sol_committed).await.unwrap();
        // Simulate post-commit cancellation guard firing: must NOT release the live pool row!
        db.release_sol_pool_address("inv_r3_sol_committed")
            .await
            .unwrap();
        assert_eq!(db.sol_pool_stats(Network::Testnet).await.unwrap().available, 0);

        // 9. Round 2 regression: multi-tranche native EVM incremental roll-up across expiry stays Confirming -> Paid
        let mut tr_inv = make_invoice("inv_r3_tranche", "0xdeadbeef00000000000000000000000000000055");
        tr_inv.chain = Chain::Eth;
        tr_inv.asset = "ETH".into();
        tr_inv.contract = None;
        tr_inv.decimals = 18;
        tr_inv.derivation_index = Some(55);
        tr_inv.expected_atomic = AtomicAmount(1_000_000_000_000_000_000);
        tr_inv.required_confirmations = 6;
        tr_inv.expires_at = 1000;
        tr_inv.watch_until = 5000;
        db.insert_invoice(&tr_inv).await.unwrap();
        let tr_hash = "eth_balance:0xdeadbeef00000000000000000000000000000055".to_string();
        // t=920: full 1.0 ETH arrives unconfirmed across 3 txs (index=0 unconfirmed)
        let (tr_inv, _) = db
            .apply_observations_and_transition(
                &tr_inv,
                &[ObservedTransfer {
                    tx_hash: tr_hash.clone(),
                    output_index: 0,
                    amount: AtomicAmount(1_000_000_000_000_000_000),
                    block_height: Some(200),
                    block_hash: None,
                    confirmations: 1,
                    is_confirmed: false,
                    stealth_key: None,
                }],
                true,
                920,
                0,
            )
            .await
            .unwrap();
        assert_eq!(tr_inv.status, InvoiceStatus::Confirming);
        // t=1005 (post-expiry): tx1 (0.4 ETH) confirms -> split into index=0 (0.4) + index=1 (0.6)
        let (tr_inv, _) = db
            .apply_observations_and_transition(
                &tr_inv,
                &[
                    ObservedTransfer {
                        tx_hash: tr_hash.clone(),
                        output_index: 0,
                        amount: AtomicAmount(400_000_000_000_000_000),
                        block_height: Some(206),
                        block_hash: None,
                        confirmations: 6,
                        is_confirmed: true,
                        stealth_key: None,
                    },
                    ObservedTransfer {
                        tx_hash: tr_hash.clone(),
                        output_index: 1,
                        amount: AtomicAmount(600_000_000_000_000_000),
                        block_height: Some(206),
                        block_hash: None,
                        confirmations: 1,
                        is_confirmed: false,
                        stealth_key: None,
                    },
                ],
                true,
                1005,
                0,
            )
            .await
            .unwrap();
        assert_eq!(tr_inv.status, InvoiceStatus::Confirming);
        // t=1015 (post-expiry): tx2 (0.3 ETH) confirms -> incremental roll-up index=0 (0.7) + index=1 (0.3)
        let (tr_inv, _) = db
            .apply_observations_and_transition(
                &tr_inv,
                &[
                    ObservedTransfer {
                        tx_hash: tr_hash.clone(),
                        output_index: 0,
                        amount: AtomicAmount(700_000_000_000_000_000),
                        block_height: Some(207),
                        block_hash: None,
                        confirmations: 6,
                        is_confirmed: true,
                        stealth_key: None,
                    },
                    ObservedTransfer {
                        tx_hash: tr_hash.clone(),
                        output_index: 1,
                        amount: AtomicAmount(300_000_000_000_000_000),
                        block_height: Some(207),
                        block_hash: None,
                        confirmations: 1,
                        is_confirmed: false,
                        stealth_key: None,
                    },
                ],
                true,
                1015,
                0,
            )
            .await
            .unwrap();
        assert_eq!(
            tr_inv.status,
            InvoiceStatus::Confirming,
            "incremental confirmation roll-up of timely multi-tranche payment must NOT flip to Expired"
        );
        // t=1025: tx3 confirms -> settles Paid
        let (tr_inv, ev) = db
            .apply_observations_and_transition(
                &tr_inv,
                &[ObservedTransfer {
                    tx_hash: tr_hash,
                    output_index: 0,
                    amount: AtomicAmount(1_000_000_000_000_000_000),
                    block_height: Some(208),
                    block_hash: None,
                    confirmations: 6,
                    is_confirmed: true,
                    stealth_key: None,
                }],
                true,
                1025,
                0,
            )
            .await
            .unwrap();
        assert_eq!(tr_inv.status, InvoiceStatus::Paid);
        assert_eq!(ev, Some(WebhookEventType::InvoicePaid));
    }
}
