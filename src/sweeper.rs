use crate::config::AppConfig;
use crate::domain::{AddressMode, AtomicAmount, Chain, Network, validate_chain_address};
use crate::storage::{Storage, SweepExportRow};
use crate::tx_signer::evm::{
    check_evm_tx_confirmation, estimate_eip1559_fees, evm_address_from_key, get_erc20_balance,
    get_native_balance, sign_and_broadcast_evm,
};
use crate::tx_signer::sol::{
    get_sol_balance, get_spl_balance, sol_address_from_key,
};
use crate::tx_signer::tron::{
    get_trc20_balance, get_trx_balance, sign_and_broadcast_tron, tron_address_from_key,
};
use crate::tx_signer::{
    SecretKeyBytes, SecretString, SignerError, TransferIntent,
    derive_secp256k1_privkey_from_mnemonic, derive_secp256k1_privkey_from_xprv,
    derive_sol_privkey_from_mnemonic, parse_hex_privkey, parse_sol_privkey,
};
use rand::Rng;
use rand::seq::SliceRandom;
use reqwest::Client;
use serde::Serialize;
use std::collections::HashSet;
use std::path::PathBuf;
use std::time::Duration;
use tracing::{info, warn};

pub struct SweepCommandOptions {
    pub config: PathBuf,
    pub input_json: Option<PathBuf>,
    pub chain: Chain,
    pub to_address: String,
    pub min_amount: Option<String>,
    pub mnemonic_path: Option<String>,
    pub execute: bool,
    pub jitter_secs: u64,
    pub out_receipt: Option<PathBuf>,
}

#[derive(Debug, Serialize)]
pub struct SweepItemReport {
    pub invoice_id: String,
    pub deposit_address: String,
    pub derivation_index: i64,
    pub asset: String,
    pub contract: Option<String>,
    pub live_balance: String,
    pub live_balance_atomic: String,
    pub gas_topup_tx: Option<String>,
    pub sweep_tx: Option<String>,
    pub status: String,
    pub detail: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct SweepSummaryReport {
    pub network: Network,
    pub chain: Chain,
    pub to_address: String,
    pub dry_run: bool,
    pub inspected: usize,
    pub sweepable: usize,
    pub executed: usize,
    pub failed: usize,
    pub items: Vec<SweepItemReport>,
}

pub async fn run_sweep_cli(opts: SweepCommandOptions) -> Result<(), Box<dyn std::error::Error>> {
    if opts.chain == Chain::Xmr {
        return Err(
            "Monero subaddresses automatically pool into a single wallet; no per-address sweeping is needed"
                .into(),
        );
    }
    if !validate_chain_address(opts.chain, &opts.to_address) {
        return Err(format!(
            "invalid destination cold wallet address for {}: {}",
            opts.chain, opts.to_address
        )
        .into());
    }

    let cfg = AppConfig::load(&opts.config)?;
    let http = Client::builder()
        .timeout(Duration::from_secs(20))
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .user_agent(cfg.server.http_user_agent())
        .build()?;

    let rows: Vec<SweepExportRow> = if let Some(ref json_path) = opts.input_json {
        let raw = std::fs::read_to_string(json_path)?;
        serde_json::from_str(&raw)?
    } else {
        let storage = Storage::connect(&cfg.server.db_path).await?;
        storage
            .list_sweep_export(
                cfg.server.network,
                Some(opts.chain),
                false,
                None,
                None,
                10_000,
            )
            .await?
    };

    let rpc_urls = rpc_urls_from_app_config(&cfg, opts.chain);
    if rpc_urls.is_empty() {
        return Err(format!("no RPC/API URLs configured for chain {}", opts.chain).into());
    }

    // Load offline signing material ONLY when --execute is explicitly passed (SecretString auto-zeroizes on drop / early `?`)
    let sweep_xprv = std::env::var("RIVO_SWEEP_XPRV")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(SecretString::new);
    let sweep_mnemonic = std::env::var("RIVO_SWEEP_MNEMONIC")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(SecretString::new);
    let gas_funder_key = load_gas_funder_key(opts.chain)?;

    if opts.execute && sweep_xprv.is_none() && sweep_mnemonic.is_none() {
        return Err(
            "--execute requires offline key material via RIVO_SWEEP_XPRV (EVM/TRON) or RIVO_SWEEP_MNEMONIC (EVM/TRON/SOL)"
                .into(),
        );
    }

    // Verify per-URL network identity once up front so balance/fee/confirmation calls in sweeper
    // NEVER hit a misconfigured wrong-network RPC endpoint!
    let rpc_urls = if opts.chain.is_evm() {
        let expected_id = opts
            .chain
            .evm_chain_id(cfg.server.network)
            .ok_or_else(|| format!("unsupported EVM chain {}", opts.chain))?;
        crate::tx_signer::evm::verify_evm_rpc_urls_chain_id(
            &http,
            &rpc_urls,
            expected_id,
            opts.chain,
            cfg.server.network,
        )
        .await
        .map_err(|e| e.to_string())?
    } else if opts.chain == Chain::Tron {
        crate::tx_signer::tron::verify_tron_api_urls_network(
            &http,
            &rpc_urls,
            &cfg.chains.tron.api_key,
            cfg.server.network,
        )
        .await
        .map_err(|e| e.to_string())?
    } else if opts.chain == Chain::Sol {
        crate::tx_signer::sol::verify_sol_rpc_urls_network(&http, &rpc_urls, cfg.server.network)
            .await
            .map_err(|e| e.to_string())?
    } else {
        rpc_urls
    };

    let mut seen_targets = HashSet::new();
    let mut items = Vec::new();
    let mut sweepable = 0usize;
    let mut executed = 0usize;
    let mut failed = 0usize;
    let mut batch_budget = SweepBatchBudget::default();

    let mut candidates: Vec<&SweepExportRow> = rows
        .iter()
        .filter(|r| {
            r.chain == opts.chain
                && r.network == cfg.server.network
                && r.address_mode == AddressMode::Derived
                && r.derivation_index.is_some()
                // Enforce across BOTH local SQLite and `--input-json` so sweeping never drains
                // a still-active/underpaid deposit address while the watcher expects top-ups.
                && matches!(
                    r.status,
                    crate::domain::InvoiceStatus::Paid
                        | crate::domain::InvoiceStatus::LatePaid
                        | crate::domain::InvoiceStatus::Expired
                        | crate::domain::InvoiceStatus::Cancelled
                )
        })
        .collect();

    if opts.execute && candidates.len() > 1 {
        // Shuffle execution order to avoid sequential derivation_index (0, 1, 2, ...) on-chain fingerprints
        candidates.shuffle(&mut rand::thread_rng());
        if gas_funder_key.is_some() {
            warn!(
                count = candidates.len(),
                jitter_secs = opts.jitter_secs,
                "sweeping multiple derived addresses with a single gas_funder creates on-chain Gas-Funder/Fan-In clustering; consider --jitter-secs or smaller batches"
            );
        }
    }

    eprintln!(
        "=== Rivo Offline Sweeper ({} {} | mode: {}) ===",
        opts.chain,
        cfg.server.network,
        if opts.execute { "EXECUTE" } else { "DRY-RUN" }
    );
    eprintln!("Cold destination: {}", opts.to_address);
    eprintln!("Candidate derived deposit rows: {}", candidates.len());

    for row in candidates {
        let Some(deriv_idx) = row.derivation_index else {
            continue;
        };
        // CRITICAL: Never trust `contract` or `decimals` blindly from an untrusted gateway `sweep.json`!
        // Re-verify against the local authoritative `AppConfig::resolve_asset` to prevent malicious contract
        // calls or `decimals = 0` dust-protection bypass draining `RIVO_GAS_FUNDER_KEY`.
        let local_asset = match cfg.resolve_asset(row.chain, &row.asset) {
            Ok(a) => a,
            Err(e) => {
                warn!(
                    invoice_id = %row.invoice_id,
                    chain = %row.chain,
                    asset = %row.asset,
                    error = %e,
                    "skipping sweep row: asset is not enabled in local config"
                );
                failed += 1;
                continue;
            }
        };
        let contract_ok = match (&local_asset.contract, &row.contract) {
            (None, None) => true,
            (Some(exp), Some(got)) => {
                if row.chain.is_evm() {
                    exp.trim().eq_ignore_ascii_case(got.trim())
                } else {
                    exp.trim() == got.trim()
                }
            }
            _ => false,
        };
        if !contract_ok || row.decimals != local_asset.decimals {
            warn!(
                invoice_id = %row.invoice_id,
                asset = %row.asset,
                expected_contract = ?local_asset.contract,
                got_contract = ?row.contract,
                expected_decimals = local_asset.decimals,
                got_decimals = row.decimals,
                "SECURITY: skipping sweep row with spoofed contract/decimals"
            );
            failed += 1;
            continue;
        }
        // Canonicalize using LOCAL asset config and trimmed deposit_address so whitespace-padded
        // `row.contract` / `row.deposit_address` in an untrusted sweep.json cannot bypass deduplication.
        let canon_deposit = row.deposit_address.trim().to_string();
        let canon_contract = local_asset.contract.as_deref().map(|s| s.trim().to_string());
        // Only lowercase EVM hex addresses; TRON and Solana Base58 addresses are case-sensitive!
        let dedup_key = if row.chain.is_evm() {
            (
                canon_deposit.to_ascii_lowercase(),
                canon_contract
                    .clone()
                    .unwrap_or_default()
                    .to_ascii_lowercase(),
            )
        } else {
            (
                canon_deposit.clone(),
                canon_contract.clone().unwrap_or_default(),
            )
        };
        if !seen_targets.insert(dedup_key) {
            continue;
        }

        let mut row = row.clone();
        row.deposit_address = canon_deposit;
        row.contract = canon_contract;
        row.decimals = local_asset.decimals;
        row.asset = local_asset.symbol.clone();
        let row = &row;

        let live_bal = query_live_balance(
            &http,
            &cfg,
            &rpc_urls,
            opts.chain,
            &row.deposit_address,
            row.contract.as_deref(),
        )
        .await?;

        // Refuse executing token sweeps (or gas-funder-sponsored native SOL sweeps) without an explicit
        // `--min-amount` threshold so dust-attacked addresses cannot drain `RIVO_GAS_FUNDER_KEY`.
        if opts.execute
            && opts.min_amount.is_none()
            && (row.contract.is_some() || (row.chain == Chain::Sol && gas_funder_key.is_some()))
        {
            return Err(format!(
                "refusing to --execute {} sweep without explicit --min-amount threshold (prevents dust gas-funder drain)",
                row.asset
            )
            .into());
        }
        let min_atomic = match opts.min_amount.as_deref() {
            Some(s) => AtomicAmount::parse_decimal_ceil(s.trim(), row.decimals)?,
            None => AtomicAmount(1),
        };

        let bal_human = AtomicAmount(live_bal).format_decimal(row.decimals);
        if live_bal < min_atomic.0 {
            items.push(SweepItemReport {
                invoice_id: row.invoice_id.clone(),
                deposit_address: row.deposit_address.clone(),
                derivation_index: deriv_idx,
                asset: row.asset.clone(),
                contract: row.contract.clone(),
                live_balance: bal_human,
                live_balance_atomic: live_bal.to_string(),
                gas_topup_tx: None,
                sweep_tx: None,
                status: "skipped_dust".into(),
                detail: Some(format!(
                    "below min_amount {}",
                    min_atomic.format_decimal(row.decimals)
                )),
            });
            continue;
        }

        sweepable += 1;
        eprintln!(
            "  [idx={deriv_idx:>4}] {}  bal={} {}  (invoice={})",
            row.deposit_address, bal_human, row.asset, row.invoice_id
        );

        if !opts.execute {
            items.push(SweepItemReport {
                invoice_id: row.invoice_id.clone(),
                deposit_address: row.deposit_address.clone(),
                derivation_index: deriv_idx,
                asset: row.asset.clone(),
                contract: row.contract.clone(),
                live_balance: bal_human,
                live_balance_atomic: live_bal.to_string(),
                gas_topup_tx: None,
                sweep_tx: None,
                status: "planned".into(),
                detail: Some("dry-run (pass --execute to sign & broadcast)".into()),
            });
            continue;
        }

        // Derive child private key strictly offline and verify address match before signing!
        let idx_u32 = u32::try_from(deriv_idx)?;
        let child_key = derive_child_key(
            opts.chain,
            idx_u32,
            sweep_xprv.as_ref().map(SecretString::as_str),
            sweep_mnemonic.as_ref().map(SecretString::as_str),
            opts.mnemonic_path.as_deref(),
        )?;
        verify_derived_address(opts.chain, &child_key, &row.deposit_address)?;

        match execute_single_sweep(
            &http,
            &cfg,
            &rpc_urls,
            row,
            live_bal,
            &opts.to_address,
            &child_key,
            gas_funder_key.as_ref(),
            &mut batch_budget,
        )
        .await
        {
            Ok((topup_tx, sweep_tx)) => {
                executed += 1;
                info!(
                    invoice_id = %row.invoice_id,
                    address = %row.deposit_address,
                    sweep_tx = %sweep_tx,
                    gas_topup_tx = ?topup_tx,
                    "swept deposit address to cold treasury"
                );
                items.push(SweepItemReport {
                    invoice_id: row.invoice_id.clone(),
                    deposit_address: row.deposit_address.clone(),
                    derivation_index: deriv_idx,
                    asset: row.asset.clone(),
                    contract: row.contract.clone(),
                    live_balance: bal_human,
                    live_balance_atomic: live_bal.to_string(),
                    gas_topup_tx: topup_tx,
                    sweep_tx: Some(sweep_tx),
                    status: "swept".into(),
                    detail: None,
                });
                if opts.jitter_secs > 0 {
                    let delay_ms = rand::thread_rng()
                        .gen_range(1_000u64..=opts.jitter_secs.saturating_mul(1_000).max(1_000));
                    tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                }
            }
            Err(e) => {
                failed += 1;
                warn!(
                    invoice_id = %row.invoice_id,
                    address = %row.deposit_address,
                    error = %e,
                    "sweep failed for address"
                );
                items.push(SweepItemReport {
                    invoice_id: row.invoice_id.clone(),
                    deposit_address: row.deposit_address.clone(),
                    derivation_index: deriv_idx,
                    asset: row.asset.clone(),
                    contract: row.contract.clone(),
                    live_balance: bal_human,
                    live_balance_atomic: live_bal.to_string(),
                    gas_topup_tx: None,
                    sweep_tx: None,
                    status: "failed".into(),
                    detail: Some(e.to_string()),
                });
            }
        }
    }

    let report = SweepSummaryReport {
        network: cfg.server.network,
        chain: opts.chain,
        to_address: opts.to_address,
        dry_run: !opts.execute,
        inspected: items.len(),
        sweepable,
        executed,
        failed,
        items,
    };

    let json_out = serde_json::to_string_pretty(&report)?;
    if let Some(out_path) = opts.out_receipt {
        use std::io::Write;
        let mut opts_f = std::fs::OpenOptions::new();
        opts_f.create(true).write(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts_f.mode(0o600);
        }
        let mut f = opts_f.open(&out_path)?;
        f.write_all(json_out.as_bytes())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&out_path, std::fs::Permissions::from_mode(0o600));
        }
        eprintln!("Wrote sweep report to {}", out_path.display());
    } else {
        println!("{json_out}");
    }
    Ok(())
}

/// Per-run cumulative gas-funder safety budget (replaces process-global static counters so
/// repeated CLI/test invocations start fresh and Solana cold-wallet ATAs are only charged once).
#[derive(Default)]
struct SweepBatchBudget {
    evm_topup_wei: u128,
    evm_funder_uncertain: bool,
    tron_topup_sun: u64,
    sol_fee_lamports: u64,
    initialized_sol_atas: HashSet<(String, String)>,
}

#[allow(clippy::too_many_arguments)]
async fn execute_single_sweep(
    http: &Client,
    cfg: &AppConfig,
    rpc_urls: &[String],
    row: &SweepExportRow,
    live_bal: u128,
    to_address: &str,
    child_key: &SecretKeyBytes,
    gas_funder_key: Option<&SecretKeyBytes>,
    budget: &mut SweepBatchBudget,
) -> Result<(Option<String>, String), SignerError> {
    if row.chain.is_evm() {
        let mut topup_tx = None;
        let precomputed_sweep_fees: Option<(u128, u128, u64)>;
        let sweep_amount = if let Some(ref contract) = row.contract {
            // ERC-20 sweep: estimate actual gas limit (covers Arbitrum L2 calldata gas & proxy tokens).
            // Propagate Permanent revert errors AND enforce max_gas_limit BEFORE funding gas so
            // RIVO_GAS_FUNDER_KEY never funds addresses whose ERC-20 sweep will revert or exceed gas caps.
            let (prio_fee, max_fee) = estimate_eip1559_fees(http, rpc_urls).await?;
            let to20 = crate::tx_signer::evm::parse_evm_addr20(to_address)?;
            let erc20_data = crate::tx_signer::evm::encode_erc20_transfer_data(to20, live_bal);
            let est_gas = match crate::tx_signer::evm::estimate_evm_transfer_gas_limit(
                http,
                rpc_urls,
                &row.deposit_address,
                contract,
                0,
                &erc20_data,
                120_000,
            )
            .await
            {
                Ok(g) => g.max(120_000),
                Err(e) if e.to_string().to_ascii_lowercase().contains("insufficient funds") => {
                    // Balance-checking RPCs (Erigon/Nethermind/BSC) reject eth_estimateGas from a
                    // 0-ETH deposit address prior to auto-topup; fall back to 120k while still
                    // propagating contract revert errors so we never fund un-sweepable tokens.
                    120_000
                }
                Err(e) => return Err(e),
            };
            let evm_bounds = crate::tx_signer::evm::EvmFeeBounds::default();
            if est_gas > evm_bounds.max_gas_limit {
                return Err(SignerError::Permanent(format!(
                    "estimated ERC-20 sweep gas_limit ({est_gas}) exceeds hard safety cap ({}) before gas top-up",
                    evm_bounds.max_gas_limit
                )));
            }
            let needed_gas = max_fee.saturating_mul(u128::from(est_gas));
            let cur_native = get_native_balance(http, rpc_urls, &row.deposit_address).await?;
            if cur_native < needed_gas {
                if budget.evm_funder_uncertain {
                    return Err(SignerError::Permanent(
                        "halting further EVM gas-funder top-ups in this batch after a prior BroadcastUncertain top-up (prevents nonce collision)".into(),
                    ));
                }
                let funder = gas_funder_key.ok_or_else(|| {
                    SignerError::Permanent(format!(
                        "ERC-20 sweep from {} needs {} wei gas (has {}); set RIVO_GAS_FUNDER_KEY to auto-fund gas",
                        row.deposit_address, needed_gas, cur_native
                    ))
                })?;
                let topup_amt = needed_gas.saturating_sub(cur_native).saturating_mul(120) / 100;
                // Hard safety ceiling (0.05 native coin per address, 0.25 native coin cumulative per batch run)
                // prevents a malicious RPC or dust-flooded sweep export from draining RIVO_GAS_FUNDER_KEY.
                const MAX_EVM_TOPUP_WEI: u128 = 50_000_000_000_000_000;
                const MAX_BATCH_EVM_TOPUP_WEI: u128 = 250_000_000_000_000_000;
                if topup_amt > MAX_EVM_TOPUP_WEI {
                    return Err(SignerError::Permanent(format!(
                        "computed EVM gas top-up ({topup_amt} wei) exceeds per-address safety cap ({MAX_EVM_TOPUP_WEI} wei)"
                    )));
                }
                let prev_total = budget.evm_topup_wei;
                let new_total = prev_total.saturating_add(topup_amt);
                if new_total > MAX_BATCH_EVM_TOPUP_WEI {
                    return Err(SignerError::Permanent(format!(
                        "cumulative EVM gas top-up ({new_total} wei) exceeds per-run safety cap ({MAX_BATCH_EVM_TOPUP_WEI} wei)"
                    )));
                }
                let topup_intent = TransferIntent {
                    chain: row.chain,
                    network: cfg.server.network,
                    asset: row.chain.native_symbol().to_string(),
                    contract: None,
                    decimals: 18,
                    to_address: row.deposit_address.clone(),
                    amount_atomic: AtomicAmount(topup_amt),
                    broadcast_deadline: None,
                };
                // Charge budget UPFRONT and refund ONLY on strictly pre-broadcast errors so
                // `BroadcastUncertain` from a malicious/flaky RPC can never bypass batch caps.
                budget.evm_topup_wei = new_total;
                let receipt = match sign_and_broadcast_evm(http, rpc_urls, &topup_intent, funder, false).await {
                    Ok(r) => r,
                    Err(e) => {
                        if e.uncertain_tx_hash().is_none() {
                            budget.evm_topup_wei = prev_total;
                        } else {
                            budget.evm_funder_uncertain = true;
                        }
                        return Err(e);
                    }
                };
                // Wait up to 90s for gas top-up confirmation before sweeping ERC-20
                let mut topup_confirmed = false;
                for _ in 0..30 {
                    tokio::time::sleep(Duration::from_secs(3)).await;
                    let c = check_evm_tx_confirmation(http, rpc_urls, &receipt.tx_hash, 1).await?;
                    if c.confirmed {
                        topup_confirmed = true;
                        break;
                    }
                    if c.failed_on_chain {
                        return Err(SignerError::Permanent(format!(
                            "gas top-up tx {} reverted on-chain",
                            receipt.tx_hash
                        )));
                    }
                }
                if !topup_confirmed {
                    return Err(SignerError::Transient(format!(
                        "gas top-up tx {} did not confirm within 90s; rerun sweep once confirmed",
                        receipt.tx_hash
                    )));
                }
                topup_tx = Some(receipt.tx_hash);
            }
            precomputed_sweep_fees = Some((prio_fee, max_fee, est_gas));
            live_bal
        } else {
            // Native coin sweep: estimate BOTH EIP-1559 fees and actual gas_limit ONCE (handling Arbitrum
            // L1 calldata gas and Gnosis Safe receive() >21k gas) and reuse exact fees when signing!
            let (prio_fee, max_fee) = estimate_eip1559_fees(http, rpc_urls).await?;
            let est_gas = crate::tx_signer::evm::estimate_evm_transfer_gas_limit(
                http,
                rpc_urls,
                &row.deposit_address,
                to_address,
                1,
                &[],
                21_000,
            )
            .await?;
            let gas_reserve = max_fee.saturating_mul(u128::from(est_gas));
            let sweepable_val = live_bal.checked_sub(gas_reserve).ok_or_else(|| {
                SignerError::Permanent(format!(
                    "native balance {live_bal} is lower than estimated gas reserve {gas_reserve} (gas_limit={est_gas})"
                ))
            })?;
            precomputed_sweep_fees = Some((prio_fee, max_fee, est_gas));
            sweepable_val
        };

        let sweep_intent = TransferIntent {
            chain: row.chain,
            network: cfg.server.network,
            asset: row.asset.clone(),
            contract: row.contract.clone(),
            decimals: row.decimals,
            to_address: to_address.to_string(),
            amount_atomic: AtomicAmount(sweep_amount),
            broadcast_deadline: None,
        };
        let receipt = crate::tx_signer::evm::sign_and_broadcast_evm_with_overrides(
            http,
            rpc_urls,
            &sweep_intent,
            child_key,
            false,
            crate::tx_signer::evm::EvmFeeBounds::default(),
            precomputed_sweep_fees,
        )
        .await?;
        Ok((topup_tx, receipt.tx_hash))
    } else if row.chain == Chain::Tron {
        let mut topup_tx = None;
        let sweep_amount = if row.contract.is_some() {
            // TRC-20 sweep: ensure at least 30 TRX (30_000_000 sun) for energy/bandwidth
            let cur_trx = get_trx_balance(
                http,
                rpc_urls,
                &cfg.chains.tron.api_key,
                &row.deposit_address,
            )
            .await?;
            let min_trx = 30_000_000u128;
            if cur_trx < min_trx {
                let funder = gas_funder_key.ok_or_else(|| {
                    SignerError::Permanent(format!(
                        "TRC-20 sweep from {} needs TRX for energy (has {} sun); set RIVO_GAS_FUNDER_KEY",
                        row.deposit_address, cur_trx
                    ))
                })?;
                let topup_sun = min_trx - cur_trx;
                // Hard cumulative per-run ceiling (300 TRX) prevents dust-flooded TRC-20 sweep from draining RIVO_GAS_FUNDER_KEY
                const MAX_BATCH_TRON_TOPUP_SUN: u64 = 300_000_000;
                let new_sun = budget.tron_topup_sun.saturating_add(topup_sun as u64);
                if new_sun > MAX_BATCH_TRON_TOPUP_SUN {
                    return Err(SignerError::Permanent(format!(
                        "cumulative TRON gas top-up ({new_sun} sun) exceeds per-run safety cap ({MAX_BATCH_TRON_TOPUP_SUN} sun)"
                    )));
                }
                let prev_sun = budget.tron_topup_sun;
                let topup_intent = TransferIntent {
                    chain: Chain::Tron,
                    network: cfg.server.network,
                    asset: "TRX".into(),
                    contract: None,
                    decimals: 6,
                    to_address: row.deposit_address.clone(),
                    amount_atomic: AtomicAmount(topup_sun),
                    broadcast_deadline: None,
                };
                budget.tron_topup_sun = new_sun;
                let receipt = match sign_and_broadcast_tron(
                    http,
                    rpc_urls,
                    &cfg.chains.tron.api_key,
                    &topup_intent,
                    funder,
                    false,
                )
                .await
                {
                    Ok(r) => r,
                    Err(e) => {
                        if e.uncertain_tx_hash().is_none() {
                            budget.tron_topup_sun = prev_sun;
                        }
                        return Err(e);
                    }
                };
                // Poll until the TRX energy top-up is actually visible on the deposit address (up to 30s)
                let mut funded = false;
                for _ in 0..10 {
                    tokio::time::sleep(Duration::from_secs(3)).await;
                    let bal = get_trx_balance(
                        http,
                        rpc_urls,
                        &cfg.chains.tron.api_key,
                        &row.deposit_address,
                    )
                    .await
                    .unwrap_or(0);
                    if bal >= min_trx {
                        funded = true;
                        break;
                    }
                }
                if !funded {
                    return Err(SignerError::Transient(format!(
                        "TRON TRX top-up tx {} not yet visible on {} after 30s; rerun sweep shortly",
                        receipt.tx_hash, row.deposit_address
                    )));
                }
                topup_tx = Some(receipt.tx_hash);
            }
            live_bal
        } else {
            // Leave 1.1 TRX reserve for bandwidth/activation if needed
            live_bal.saturating_sub(1_100_000)
        };
        if sweep_amount == 0 {
            return Err(SignerError::Permanent(
                "balance too low to cover TRON fee".into(),
            ));
        }
        let sweep_intent = TransferIntent {
            chain: Chain::Tron,
            network: cfg.server.network,
            asset: row.asset.clone(),
            contract: row.contract.clone(),
            decimals: row.decimals,
            to_address: to_address.to_string(),
            amount_atomic: AtomicAmount(sweep_amount),
            broadcast_deadline: None,
        };
        let receipt = sign_and_broadcast_tron(
            http,
            rpc_urls,
            &cfg.chains.tron.api_key,
            &sweep_intent,
            child_key,
            false,
        )
        .await?;
        Ok((topup_tx, receipt.tx_hash))
    } else if row.chain == Chain::Sol {
        // Hard cumulative SOL fee/rent safety cap per sweep run when using `gas_funder_key` as fee payer.
        // All SPL rows sweep into the SAME cold wallet `--to-address`, so cold ATA rent (~2,039,280 lamports)
        // is charged at most ONCE per `(to_address, mint)` instead of capping SPL sweeps at 24 addresses!
        const MAX_BATCH_SOL_FEE_LAMPORTS: u64 = 50_000_000; // 0.05 SOL
        let fee_payer = gas_funder_key.unwrap_or(child_key);
        let mut ata_key_to_mark: Option<(String, String)> = None;
        let mut est_fee: u64 = 10_000;
        if gas_funder_key.is_some() {
            if let Some(ref mint) = row.contract {
                let ata_key = (to_address.to_string(), mint.clone());
                if !budget.initialized_sol_atas.contains(&ata_key) {
                    let dst_ata = crate::crypto::derive_solana_ata(to_address, mint)
                        .map_err(|e| SignerError::Permanent(e.to_string()))?;
                    let exists = crate::tx_signer::sol::sol_spl_ata_initialized(
                        http,
                        rpc_urls,
                        &dst_ata,
                    )
                    .await
                    .unwrap_or(false);
                    if exists {
                        budget.initialized_sol_atas.insert(ata_key);
                    } else {
                        est_fee = 2_049_280;
                        ata_key_to_mark = Some(ata_key);
                    }
                }
            }
            if budget.sol_fee_lamports.saturating_add(est_fee) > MAX_BATCH_SOL_FEE_LAMPORTS {
                return Err(SignerError::Permanent(format!(
                    "cumulative Solana gas-funder fee/rent cap ({MAX_BATCH_SOL_FEE_LAMPORTS} lamports) exceeded for this sweep run"
                )));
            }
        }
        let sweep_amount = if row.contract.is_some() || gas_funder_key.is_some() {
            live_bal
        } else {
            live_bal.saturating_sub(5_000)
        };
        if sweep_amount == 0 {
            return Err(SignerError::Permanent(
                "Solana balance too low to cover 5000 lamport tx fee".into(),
            ));
        }
        let sweep_intent = TransferIntent {
            chain: Chain::Sol,
            network: cfg.server.network,
            asset: row.asset.clone(),
            contract: row.contract.clone(),
            decimals: row.decimals,
            to_address: to_address.to_string(),
            amount_atomic: AtomicAmount(sweep_amount),
            broadcast_deadline: None,
        };
        let create_ata = ata_key_to_mark.is_some() || gas_funder_key.is_none();
        let prev_sol_fee = budget.sol_fee_lamports;
        if gas_funder_key.is_some() {
            budget.sol_fee_lamports = prev_sol_fee.saturating_add(est_fee);
        }
        let receipt = match crate::tx_signer::sol::sign_and_broadcast_sol_with_ata_creation(
            http,
            rpc_urls,
            &sweep_intent,
            child_key,
            fee_payer,
            false,
            create_ata,
        )
        .await
        {
            Ok(r) => r,
            Err(e) => {
                if gas_funder_key.is_some() && e.uncertain_tx_hash().is_none() {
                    budget.sol_fee_lamports = prev_sol_fee;
                }
                return Err(e);
            }
        };
        if gas_funder_key.is_some()
            && let Some(k) = ata_key_to_mark
        {
            budget.initialized_sol_atas.insert(k);
        }
        Ok((None, receipt.tx_hash))
    } else {
        Err(SignerError::Permanent(format!(
            "unsupported sweep chain: {}",
            row.chain
        )))
    }
}

async fn query_live_balance(
    http: &Client,
    cfg: &AppConfig,
    rpc_urls: &[String],
    chain: Chain,
    address: &str,
    contract: Option<&str>,
) -> Result<u128, SignerError> {
    if chain.is_evm() {
        match contract {
            Some(c) => get_erc20_balance(http, rpc_urls, c, address).await,
            None => get_native_balance(http, rpc_urls, address).await,
        }
    } else if chain == Chain::Tron {
        match contract {
            Some(c) => {
                get_trc20_balance(http, rpc_urls, &cfg.chains.tron.api_key, c, address).await
            }
            None => get_trx_balance(http, rpc_urls, &cfg.chains.tron.api_key, address).await,
        }
    } else if chain == Chain::Sol {
        match contract {
            Some(mint) => get_spl_balance(http, rpc_urls, address, mint).await,
            None => get_sol_balance(http, rpc_urls, address).await,
        }
    } else {
        Err(SignerError::Permanent(format!(
            "balance query not supported for {chain}"
        )))
    }
}

fn rpc_urls_from_app_config(cfg: &AppConfig, chain: Chain) -> Vec<String> {
    if chain.is_evm() {
        cfg.chains
            .evm_configs()
            .into_iter()
            .find(|(c, _)| *c == chain)
            .map(|(_, c)| c.rpc_urls.clone())
            .unwrap_or_default()
    } else if chain == Chain::Tron {
        cfg.chains.tron.api_urls.clone()
    } else if chain == Chain::Sol {
        cfg.chains.sol.rpc_urls.clone()
    } else {
        Vec::new()
    }
}

fn load_gas_funder_key(chain: Chain) -> Result<Option<SecretKeyBytes>, SignerError> {
    let Some(sec) = std::env::var("RIVO_GAS_FUNDER_KEY")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(SecretString::new)
    else {
        return Ok(None);
    };
    if chain == Chain::Sol {
        Ok(Some(parse_sol_privkey(sec.as_str())?))
    } else {
        Ok(Some(parse_hex_privkey(sec.as_str())?))
    }
}

fn derive_child_key(
    chain: Chain,
    index: u32,
    xprv: Option<&str>,
    mnemonic: Option<&str>,
    mnemonic_path: Option<&str>,
) -> Result<SecretKeyBytes, SignerError> {
    if chain == Chain::Sol {
        let phrase = mnemonic.ok_or_else(|| {
            SignerError::Permanent(
                "Solana derived sweep requires RIVO_SWEEP_MNEMONIC (SLIP-0010 m/44'/501'/i'/0')"
                    .into(),
            )
        })?;
        return derive_sol_privkey_from_mnemonic(phrase, index);
    }
    if let Some(x) = xprv {
        return derive_secp256k1_privkey_from_xprv(x, index);
    }
    if let Some(m) = mnemonic {
        let default_prefix = if chain == Chain::Tron {
            "m/44'/195'/0'/0"
        } else {
            "m/44'/60'/0'/0"
        };
        let prefix = mnemonic_path.unwrap_or(default_prefix);
        return derive_secp256k1_privkey_from_mnemonic(m, prefix, index);
    }
    Err(SignerError::Permanent(
        "missing RIVO_SWEEP_XPRV or RIVO_SWEEP_MNEMONIC".into(),
    ))
}

fn verify_derived_address(
    chain: Chain,
    key: &SecretKeyBytes,
    expected_address: &str,
) -> Result<(), SignerError> {
    let derived = if chain.is_evm() {
        evm_address_from_key(key)?
    } else if chain == Chain::Tron {
        tron_address_from_key(key)?
    } else if chain == Chain::Sol {
        sol_address_from_key(key)
    } else {
        return Err(SignerError::Permanent(format!(
            "unsupported verification chain: {chain}"
        )));
    };
    let matches = if chain.is_evm() {
        derived.eq_ignore_ascii_case(expected_address)
    } else {
        derived == expected_address
    };
    if !matches {
        return Err(SignerError::Permanent(format!(
            "offline key mismatch: derived {derived} != invoice deposit_address {expected_address} (check RIVO_SWEEP_XPRV / RIVO_SWEEP_MNEMONIC / --mnemonic-path)"
        )));
    }
    Ok(())
}
