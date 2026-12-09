use crate::domain::{
    AddressMode, AtomicAmount, Chain, CheckoutSession, DomainError, Invoice, InvoiceEvaluation,
    InvoiceStatus, Network, ObservedTransfer, PaymentRecord, PaymentStatus, Payout, PayoutKind,
    PayoutPolicy, PayoutStatus, PayoutWebhookEventType, PolicyApprovalOutcome, SolMode,
    WebhookEventType, evaluate_payout_policy,
};
use serde::{Deserialize, Serialize};
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions, SqliteSynchronous};
use sqlx::{Row, SqlitePool};
use std::path::Path;
use std::str::FromStr;
use std::time::Duration;
use uuid::Uuid;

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

impl Storage {
    pub async fn connect(db_path: &str) -> Result<Self, sqlx::Error> {
        if db_path != ":memory:"
            && let Some(parent) = Path::new(db_path).parent()
            && !parent.as_os_str().is_empty()
        {
            let _ = std::fs::create_dir_all(parent);
        }

        let opts = SqliteConnectOptions::from_str(if db_path == ":memory:" {
            "sqlite::memory:"
        } else {
            db_path
        })?
        .create_if_missing(true)
        .journal_mode(SqliteJournalMode::Wal)
        .synchronous(SqliteSynchronous::Normal)
        .foreign_keys(true)
        .busy_timeout(Duration::from_secs(5));

        let pool = SqlitePoolOptions::new()
            .max_connections(8)
            .connect_with(opts)
            .await?;

        run_migrations(&pool).await?;

        Ok(Self { pool })
    }

    pub async fn find_invoice_by_idempotency(
        &self,
        key: &str,
    ) -> Result<Option<Invoice>, sqlx::Error> {
        let row = sqlx::query("SELECT * FROM invoices WHERE idempotency_key = ?")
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
                       OR (confirmed_atomic != '0' AND confirmed_atomic != expected_atomic)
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
                       OR (confirmed_atomic != '0' AND confirmed_atomic != expected_atomic)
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
        let mut conn = self.pool.acquire().await?;
        sqlx::query("BEGIN IMMEDIATE").execute(&mut *conn).await?;

        let result: Result<Option<AtomicAmount>, sqlx::Error> = async {
            sqlx::query("DELETE FROM treasury_amount_locks WHERE expires_at < ?")
                .bind(now_ts)
                .execute(&mut *conn)
                .await?;

            let existing_rows = sqlx::query(
                "SELECT expected_atomic FROM treasury_amount_locks
                 WHERE network = ? AND chain = ? AND asset = ? AND deposit_address = ?",
            )
            .bind(network.as_str())
            .bind(chain.as_str())
            .bind(asset)
            .bind(deposit_address)
            .fetch_all(&mut *conn)
            .await?;

            let mut used = std::collections::HashSet::with_capacity(existing_rows.len());
            for row in existing_rows {
                let s: String = row.try_get("expected_atomic")?;
                used.insert(s);
            }

            let step = step_atomic.max(1);
            let mut chosen: Option<AtomicAmount> = None;
            for slot in 0u128..500u128 {
                let Some(cand) = base_atomic.0.checked_add(slot.saturating_mul(step)) else {
                    break;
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
                    .bind(asset)
                    .bind(deposit_address)
                    .bind(&cand_str)
                    .bind(invoice_id)
                    .bind(lock_until)
                    .bind(now_ts)
                    .execute(&mut *conn)
                    .await?;
                    chosen = Some(AtomicAmount(cand));
                    break;
                }
            }
            Ok(chosen)
        }
        .await;

        match result {
            Ok(val) => {
                sqlx::query("COMMIT").execute(&mut *conn).await?;
                Ok(val)
            }
            Err(e) => {
                let _ = sqlx::query("ROLLBACK").execute(&mut *conn).await;
                Err(e)
            }
        }
    }

    pub async fn release_treasury_amount_lock(&self, invoice_id: &str) -> Result<(), sqlx::Error> {
        sqlx::query("DELETE FROM treasury_amount_locks WHERE invoice_id = ?")
            .bind(invoice_id)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    pub async fn insert_invoice(&self, inv: &Invoice) -> Result<(), sqlx::Error> {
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
                expires_at, watch_until, created_at, updated_at
             ) VALUES (
                ?, ?, ?, ?, ?, ?, ?, ?,
                ?, ?, ?, ?, ?, ?,
                ?, ?, ?, ?, ?, ?, ?,
                ?, ?, ?, ?, ?, ?,
                ?, ?, ?, ?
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
        .bind(inv.expires_at)
        .bind(inv.watch_until)
        .bind(inv.created_at)
        .bind(inv.updated_at)
        .execute(&self.pool)
        .await?;
        Ok(())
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

    /// Atomically persist observed on-chain transfers, transition invoice state, and enqueue Webhook Outbox entries in one transaction
    /// `authoritative_scan`: true when backed by a full chain scan (enables marking vanished unconfirmed txs as reorged)
    pub async fn apply_observations_and_transition(
        &self,
        invoice: &Invoice,
        transfers: &[ObservedTransfer],
        authoritative_scan: bool,
        now_ts: i64,
        tolerance_bps: u32,
    ) -> Result<(Invoice, Option<WebhookEventType>), sqlx::Error> {
        let mut tx = self.pool.begin().await?;

        let mut seen_keys = std::collections::HashSet::with_capacity(transfers.len());

        for t in transfers {
            seen_keys.insert((t.tx_hash.clone(), t.output_index));
            let pay_status = if t.is_confirmed {
                PaymentStatus::Confirmed
            } else if t.confirmations > 0 || t.block_height.is_some() {
                PaymentStatus::Confirming
            } else {
                PaymentStatus::Detected
            };

            let pay_id = Uuid::new_v4().to_string();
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
                    confirmations = excluded.confirmations,
                    status = excluded.status,
                    updated_at = excluded.updated_at
                 WHERE payments.invoice_id = excluded.invoice_id",
            )
            .bind(&pay_id)
            .bind(&invoice.id)
            .bind(invoice.chain.as_str())
            .bind(invoice.network.as_str())
            .bind(&t.tx_hash)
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

        // Reorg safeguard: if an authoritative scan no longer sees a previously unconfirmed tx for >= 120s (excluding sim_/manual_ entries), mark it reorged
        if authoritative_scan && !invoice.status.is_terminal() {
            let existing_unconfirmed = sqlx::query(
                "SELECT id, tx_hash, output_index, updated_at FROM payments
                 WHERE invoice_id = ? AND status IN ('detected', 'confirming')",
            )
            .bind(&invoice.id)
            .fetch_all(&mut *tx)
            .await?;

            for row in existing_unconfirmed {
                let pay_id: String = row.try_get("id")?;
                let tx_hash: String = row.try_get("tx_hash")?;
                let output_index: i64 = row.try_get("output_index")?;
                let last_upd: i64 = row.try_get("updated_at")?;
                if tx_hash.starts_with("sim_") || tx_hash.starts_with("manual_") {
                    continue;
                }
                if !seen_keys.contains(&(tx_hash, output_index)) && now_ts - last_upd >= 120 {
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

        // Reload the latest invoice row inside the transaction to prevent concurrent watcher/manual actions from emitting duplicate webhooks based on stale state
        let fresh_row = sqlx::query("SELECT * FROM invoices WHERE id = ?")
            .bind(&invoice.id)
            .fetch_one(&mut *tx)
            .await?;
        let fresh_invoice = row_to_invoice(fresh_row)?;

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
                 WHERE id = ?",
            )
            .bind(updated.status.as_str())
            .bind(updated.received_atomic.to_string())
            .bind(updated.confirmed_atomic.to_string())
            .bind(updated.current_confirmations as i64)
            .bind(now_ts)
            .bind(&updated.id)
            .execute(&mut *tx)
            .await?;
        }

        if let (Some(event_type), Some(webhook_url)) = (eval.event, updated.webhook_url.as_deref())
        {
            let outbox_id = Uuid::new_v4().to_string();
            let epay_payload = crate::epay::build_epay_notify_payload(&updated);

            let maybe_outbox = if let Some(epay_p) = epay_payload {
                if matches!(
                    event_type,
                    WebhookEventType::InvoicePaid | WebhookEventType::InvoiceLatePaid
                ) {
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

    pub async fn find_payment_owner(
        &self,
        chain: Chain,
        network: Network,
        tx_hash: &str,
        output_index: i64,
    ) -> Result<Option<String>, sqlx::Error> {
        sqlx::query_scalar(
            "SELECT invoice_id FROM payments WHERE chain = ? AND network = ? AND tx_hash = ? AND output_index = ?",
        )
        .bind(chain.as_str())
        .bind(network.as_str())
        .bind(tx_hash)
        .bind(output_index)
        .fetch_optional(&self.pool)
        .await
    }

    pub async fn fetch_due_webhooks(
        &self,
        now_ts: i64,
        limit: i64,
    ) -> Result<Vec<WebhookOutboxItem>, sqlx::Error> {
        let rows = sqlx::query(
            "SELECT * FROM webhook_outbox
             WHERE status = 'pending' AND next_retry_at <= ?
             ORDER BY next_retry_at ASC LIMIT ?",
        )
        .bind(now_ts)
        .bind(limit)
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter().map(row_to_outbox).collect()
    }

    pub async fn mark_webhook_delivered(&self, id: &str, now_ts: i64) -> Result<(), sqlx::Error> {
        sqlx::query(
            "UPDATE webhook_outbox SET status = 'delivered', updated_at = ?, last_error = NULL WHERE id = ?",
        )
        .bind(now_ts)
        .bind(id)
        .execute(&self.pool)
        .await?;
        Ok(())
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
        let status = if dead_letter {
            "dead_letter"
        } else {
            "pending"
        };
        sqlx::query(
            "UPDATE webhook_outbox
             SET status = ?, attempts = ?, next_retry_at = ?, last_error = ?, updated_at = ?
             WHERE id = ?",
        )
        .bind(status)
        .bind(attempts)
        .bind(next_retry_at)
        .bind(last_error)
        .bind(now_ts)
        .bind(id)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn list_webhooks(&self, limit: i64) -> Result<Vec<WebhookOutboxItem>, sqlx::Error> {
        let rows = sqlx::query("SELECT * FROM webhook_outbox ORDER BY created_at DESC LIMIT ?")
            .bind(limit)
            .fetch_all(&self.pool)
            .await?;
        rows.into_iter().map(row_to_outbox).collect()
    }

    pub async fn replay_webhook(&self, id: &str, now_ts: i64) -> Result<bool, sqlx::Error> {
        let res = sqlx::query(
            "UPDATE webhook_outbox SET status = 'pending', next_retry_at = ?, updated_at = ? WHERE id = ?",
        )
        .bind(now_ts)
        .bind(now_ts)
        .bind(id)
        .execute(&self.pool)
        .await?;
        Ok(res.rows_affected() > 0)
    }

    /// Atomically cancel a pending invoice with zero received funds.
    /// Cancelled invoices remain inside `watch_until` so late on-chain deposits are still caught as `late_paid` / `underpaid`.
    pub async fn cancel_invoice(
        &self,
        invoice_id: &str,
        now_ts: i64,
    ) -> Result<CancelOutcome, sqlx::Error> {
        let mut tx = self.pool.begin().await?;
        let Some(row) = sqlx::query("SELECT * FROM invoices WHERE id = ?")
            .bind(invoice_id)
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

        sqlx::query("UPDATE invoices SET status = 'cancelled', updated_at = ? WHERE id = ?")
            .bind(now_ts)
            .bind(invoice_id)
            .execute(&mut *tx)
            .await?;

        let mut updated = inv;
        updated.status = InvoiceStatus::Cancelled;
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
        invoice_id: &str,
        note: &str,
        refund_tx_hash: Option<&str>,
        now_ts: i64,
    ) -> Result<Option<Invoice>, sqlx::Error> {
        let mut tx = self.pool.begin().await?;
        let res = sqlx::query(
            "UPDATE invoices
             SET resolved_at = ?, resolved_note = ?, refund_tx_hash = ?, updated_at = ?
             WHERE id = ?",
        )
        .bind(now_ts)
        .bind(note)
        .bind(refund_tx_hash)
        .bind(now_ts)
        .bind(invoice_id)
        .execute(&mut *tx)
        .await?;

        if res.rows_affected() == 0 {
            return Ok(None);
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

        let row = sqlx::query("SELECT * FROM invoices WHERE id = ?")
            .bind(invoice_id)
            .fetch_one(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(Some(row_to_invoice(row)?))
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
        key: &str,
    ) -> Result<Option<CheckoutSession>, sqlx::Error> {
        let row = sqlx::query("SELECT * FROM checkout_sessions WHERE idempotency_key = ?")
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
        key: &str,
    ) -> Result<Option<Payout>, sqlx::Error> {
        let row = sqlx::query("SELECT * FROM payouts WHERE idempotency_key = ?")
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
        now_ts: i64,
    ) -> Result<Option<Payout>, sqlx::Error> {
        let mut tx = self.pool.begin().await?;
        let Some(row) = sqlx::query("SELECT * FROM payouts WHERE id = ? AND network = ?")
            .bind(id)
            .bind(network.as_str())
            .fetch_optional(&mut *tx)
            .await?
        else {
            return Ok(None);
        };
        let mut payout = row_to_payout(row)?;
        if payout.status != PayoutStatus::PendingApproval {
            return Ok(Some(payout));
        }

        sqlx::query(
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
        Ok(Some(payout))
    }

    pub async fn reject_payout(
        &self,
        network: Network,
        id: &str,
        reason: &str,
        now_ts: i64,
    ) -> Result<Option<Payout>, sqlx::Error> {
        let mut tx = self.pool.begin().await?;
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
            return Ok(Some(payout));
        }

        sqlx::query(
            "UPDATE payouts
             SET status = 'rejected', rejected_reason = ?, updated_at = ?
             WHERE id = ? AND network = ?",
        )
        .bind(reason)
        .bind(now_ts)
        .bind(id)
        .bind(network.as_str())
        .execute(&mut *tx)
        .await?;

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
        let mut tx = self.pool.begin().await?;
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
            return Ok(Some(payout));
        }

        sqlx::query(
            "UPDATE payouts SET status = 'cancelled', updated_at = ? WHERE id = ? AND network = ?",
        )
        .bind(now_ts)
        .bind(id)
        .bind(network.as_str())
        .execute(&mut *tx)
        .await?;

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

        let mut conn = self.pool.acquire().await?;
        sqlx::query("BEGIN IMMEDIATE").execute(&mut *conn).await?;

        let res: Result<Result<Payout, String>, sqlx::Error> = async {
            // Prevent accidental double-refunds for the same invoice while an active or confirmed refund exists
            if payout.kind == PayoutKind::Refund
                && let Some(ref inv_id) = payout.invoice_id
            {
                let existing_refund: Option<String> = sqlx::query_scalar(
                    "SELECT id FROM payouts
                     WHERE network = ? AND invoice_id = ? AND kind = 'refund'
                       AND status IN ('pending_approval', 'approved', 'leased', 'broadcasted', 'confirmed')
                     LIMIT 1",
                )
                .bind(payout.network.as_str())
                .bind(inv_id)
                .fetch_optional(&mut *conn)
                .await?;
                if let Some(dup_id) = existing_refund {
                    return Ok(Err(format!(
                        "invoice {inv_id} already has an active or confirmed refund payout ({dup_id})"
                    )));
                }
            }

            let rows = sqlx::query(
                "SELECT amount_atomic FROM payouts
                 WHERE network = ? AND chain = ? AND asset = ?
                   AND status IN ('pending_approval', 'approved', 'leased', 'broadcasted', 'confirmed')
                   AND created_at >= ?",
            )
            .bind(payout.network.as_str())
            .bind(payout.chain.as_str())
            .bind(&payout.asset)
            .bind(payout.created_at - 86_400)
            .fetch_all(&mut *conn)
            .await?;

            let mut daily_spent = AtomicAmount::ZERO;
            for row in rows {
                let amt_s: String = row.try_get("amount_atomic")?;
                let amt = decode_domain(AtomicAmount::parse_atomic_str(&amt_s))?;
                daily_spent = daily_spent.saturating_add(amt);
            }

            let outcome = match evaluate_payout_policy(
                policy,
                payout.chain,
                &payout.asset,
                payout.decimals,
                payout.kind,
                &payout.to_address,
                payout.amount_atomic,
                daily_spent,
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
            .execute(&mut *conn)
            .await?;

            enqueue_payout_webhook_conn(&mut conn, &payout, initial_event, payout.created_at)
                .await?;
            Ok(Ok(payout))
        }
        .await;

        match res {
            Ok(Ok(p)) => {
                sqlx::query("COMMIT").execute(&mut *conn).await?;
                Ok(Ok(p))
            }
            Ok(Err(policy_err)) => {
                let _ = sqlx::query("ROLLBACK").execute(&mut *conn).await;
                Ok(Err(policy_err))
            }
            Err(e) => {
                let _ = sqlx::query("ROLLBACK").execute(&mut *conn).await;
                Err(e)
            }
        }
    }

    pub async fn requeue_expired_leased_payout(
        &self,
        network: Network,
        id: &str,
        now_ts: i64,
    ) -> Result<Option<Payout>, sqlx::Error> {
        let mut tx = self.pool.begin().await?;
        let Some(row) = sqlx::query("SELECT * FROM payouts WHERE id = ? AND network = ?")
            .bind(id)
            .bind(network.as_str())
            .fetch_optional(&mut *tx)
            .await?
        else {
            return Ok(None);
        };
        let mut payout = row_to_payout(row)?;
        let expired = payout.lease_expires_at.is_some_and(|exp| exp <= now_ts);
        if payout.status != PayoutStatus::Leased || payout.tx_hash.is_some() || !expired {
            return Ok(Some(payout));
        }
        sqlx::query(
            "UPDATE payouts
             SET status = 'approved', lease_owner = NULL, lease_token = NULL, lease_expires_at = NULL, updated_at = ?
             WHERE id = ? AND status = 'leased' AND tx_hash IS NULL",
        )
        .bind(now_ts)
        .bind(id)
        .execute(&mut *tx)
        .await?;
        payout.status = PayoutStatus::Approved;
        payout.lease_owner = None;
        payout.lease_token = None;
        payout.lease_expires_at = None;
        payout.updated_at = now_ts;
        tx.commit().await?;
        Ok(Some(payout))
    }

    /// Atomically leases one `approved` payout to an isolated signer worker.
    /// Deliberately NEVER auto-re-leases an expired `leased` payout (prevents double-spend if a crashed signer already broadcasted).
    pub async fn lease_next_payout(
        &self,
        network: Network,
        worker_id: &str,
        lease_ttl_secs: i64,
        allowed_chains: &[Chain],
        now_ts: i64,
    ) -> Result<Option<Payout>, sqlx::Error> {
        let mut conn = self.pool.acquire().await?;
        sqlx::query("BEGIN IMMEDIATE").execute(&mut *conn).await?;

        let result: Result<Option<Payout>, sqlx::Error> = async {
            // Filter allowed_chains in SQL directly to avoid head-of-line starvation when another chain has a large backlog
            let selected_row = if allowed_chains.is_empty() {
                sqlx::query(
                    "SELECT * FROM payouts
                     WHERE network = ? AND status = 'approved'
                     ORDER BY created_at ASC
                     LIMIT 1",
                )
                .bind(network.as_str())
                .fetch_optional(&mut *conn)
                .await?
            } else {
                let placeholders = vec!["?"; allowed_chains.len()].join(", ");
                let sql = format!(
                    "SELECT * FROM payouts
                     WHERE network = ? AND status = 'approved' AND chain IN ({placeholders})
                     ORDER BY created_at ASC
                     LIMIT 1"
                );
                let mut q = sqlx::query(&sql).bind(network.as_str());
                for c in allowed_chains {
                    q = q.bind(c.as_str());
                }
                q.fetch_optional(&mut *conn).await?
            };

            let Some(row) = selected_row else {
                return Ok(None);
            };
            let mut payout = row_to_payout(row)?;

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
            .execute(&mut *conn)
            .await?;

            payout.status = PayoutStatus::Leased;
            payout.lease_owner = Some(worker_id.to_string());
            payout.lease_token = Some(lease_token);
            payout.lease_expires_at = Some(lease_expires_at);
            payout.attempts = new_attempts;
            payout.updated_at = now_ts;
            Ok(Some(payout))
        }
        .await;

        match result {
            Ok(v) => {
                sqlx::query("COMMIT").execute(&mut *conn).await?;
                Ok(v)
            }
            Err(e) => {
                let _ = sqlx::query("ROLLBACK").execute(&mut *conn).await;
                Err(e)
            }
        }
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
        let mut tx = self.pool.begin().await?;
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

        sqlx::query(
            "UPDATE payouts
             SET status = 'broadcasted', tx_hash = ?, fee_atomic = ?, error_message = NULL, updated_at = ?
             WHERE id = ? AND network = ? AND lease_token = ?",
        )
        .bind(tx_hash)
        .bind(fee_atomic.map(|f| f.to_string()))
        .bind(now_ts)
        .bind(id)
        .bind(network.as_str())
        .bind(lease_token)
        .execute(&mut *tx)
        .await?;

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

    pub async fn mark_payout_confirmed(
        &self,
        network: Network,
        id: &str,
        lease_token: &str,
        tx_hash: Option<&str>,
        fee_atomic: Option<AtomicAmount>,
        now_ts: i64,
    ) -> Result<Option<Payout>, sqlx::Error> {
        let mut tx = self.pool.begin().await?;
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
                PayoutStatus::Leased | PayoutStatus::Broadcasted
            )
        {
            return Ok(None);
        }

        let final_tx = tx_hash
            .map(ToOwned::to_owned)
            .or_else(|| payout.tx_hash.clone());
        let final_fee = fee_atomic.or(payout.fee_atomic);

        sqlx::query(
            "UPDATE payouts
             SET status = 'confirmed', tx_hash = ?, fee_atomic = ?, error_message = NULL, updated_at = ?
             WHERE id = ? AND network = ? AND lease_token = ?",
        )
        .bind(&final_tx)
        .bind(final_fee.map(|f| f.to_string()))
        .bind(now_ts)
        .bind(id)
        .bind(network.as_str())
        .bind(lease_token)
        .execute(&mut *tx)
        .await?;

        // If this confirmed payout is a refund linked to an invoice, automatically record refund_tx_hash and resolve the exception
        if payout.kind == PayoutKind::Refund
            && let Some(ref inv_id) = payout.invoice_id
        {
            let note = format!("auto-refunded via payout {}", payout.id);
            sqlx::query(
                "UPDATE invoices
                 SET refund_tx_hash = COALESCE(?, refund_tx_hash),
                     resolved_at = COALESCE(resolved_at, ?),
                     resolved_note = COALESCE(resolved_note, ?),
                     updated_at = ?
                 WHERE id = ?",
            )
            .bind(&final_tx)
            .bind(now_ts)
            .bind(&note)
            .bind(now_ts)
            .bind(inv_id)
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
        let mut tx = self.pool.begin().await?;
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
                PayoutStatus::Leased | PayoutStatus::Broadcasted
            )
        {
            return Ok(None);
        }

        // Only re-queue for retry if NOT yet broadcasted (broadcasted txs must never be blindly re-signed!)
        let should_retry = retryable
            && payout.status == PayoutStatus::Leased
            && payout.tx_hash.is_none()
            && payout.attempts < max_attempts.max(1);

        let next_status = if should_retry {
            PayoutStatus::Approved
        } else {
            PayoutStatus::Failed
        };

        sqlx::query(
            "UPDATE payouts
             SET status = ?,
                 error_message = ?,
                 lease_owner = CASE WHEN ? = 'approved' THEN NULL ELSE lease_owner END,
                 lease_token = CASE WHEN ? = 'approved' THEN NULL ELSE lease_token END,
                 lease_expires_at = CASE WHEN ? = 'approved' THEN NULL ELSE lease_expires_at END,
                 updated_at = ?
             WHERE id = ? AND network = ?",
        )
        .bind(next_status.as_str())
        .bind(error_message)
        .bind(next_status.as_str())
        .bind(next_status.as_str())
        .bind(next_status.as_str())
        .bind(now_ts)
        .bind(id)
        .bind(network.as_str())
        .execute(&mut *tx)
        .await?;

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
        let mut tx = self.pool.begin().await?;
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
        sqlx::query(
            "UPDATE payouts
             SET status = 'approved',
                 attempts = ?,
                 error_message = COALESCE(?, error_message),
                 lease_owner = NULL,
                 lease_token = NULL,
                 lease_expires_at = NULL,
                 updated_at = ?
             WHERE id = ? AND network = ? AND lease_token = ?",
        )
        .bind(restored_attempts)
        .bind(note)
        .bind(now_ts)
        .bind(id)
        .bind(network.as_str())
        .bind(lease_token)
        .execute(&mut *tx)
        .await?;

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
        let rows = sqlx::query(
            "SELECT * FROM payouts
             WHERE network = ? AND status = 'broadcasted'
             ORDER BY updated_at ASC
             LIMIT ?",
        )
        .bind(network.as_str())
        .bind(limit.clamp(1, 200))
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter().map(row_to_payout).collect()
    }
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
];

async fn run_migrations(pool: &SqlitePool) -> Result<(), sqlx::Error> {
    sqlx::query(
        "CREATE TABLE IF NOT EXISTS _rivo_migrations (
            version TEXT PRIMARY KEY NOT NULL,
            applied_at INTEGER NOT NULL
        )",
    )
    .execute(pool)
    .await?;

    for &(version, sql) in MIGRATIONS {
        let applied: Option<String> =
            sqlx::query_scalar("SELECT version FROM _rivo_migrations WHERE version = ?")
                .bind(version)
                .fetch_optional(pool)
                .await?;
        if applied.is_some() {
            continue;
        }
        let mut tx = pool.begin().await?;
        sqlx::raw_sql(sql).execute(&mut *tx).await?;
        sqlx::query("INSERT INTO _rivo_migrations (version, applied_at) VALUES (?, ?)")
            .bind(version)
            .bind(chrono::Utc::now().timestamp())
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
    }
    Ok(())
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
            expires_at: 10_000,
            watch_until: 90_000,
            created_at: 100,
            updated_at: 100,
        };
        db.insert_invoice(&inv).await.unwrap();
        assert_eq!(db.count_active_invoices(Network::Testnet).await.unwrap(), 1);

        // Cancel pending invoice
        let cancelled = match db.cancel_invoice(&inv.id, 200).await.unwrap() {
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
        };
        let (late, ev) = db
            .apply_observations_and_transition(&cancelled, &[t], true, 400, 50)
            .await
            .unwrap();
        assert_eq!(late.status, InvoiceStatus::LatePaid);
        assert_eq!(ev, Some(WebhookEventType::InvoiceLatePaid));

        // Resolve exception
        let resolved = db
            .resolve_exception(&inv.id, "refunded to buyer", Some("0xrefund123"), 500)
            .await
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
            .requeue_expired_leased_payout(Network::Testnet, &leased.id, 2000)
            .await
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
        sol_draft.to_address = "11111111111111111111111111111111".into();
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
}
