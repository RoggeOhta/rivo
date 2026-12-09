# Security Policy

Rivo handles cryptocurrency payment tracking, watch-only key derivation, webhook authentication, and optional transaction signing/sweeping (`rivo signer` and `rivo sweep`). Security is a core design priority.

## Audit Status & Disclaimer

> **Important:** Rivo has **not** yet undergone an independent third-party cryptographic or smart-contract/protocol security audit.
>
> - The software is provided "as is", without warranty of any kind (see [LICENSE](LICENSE)).
> - Before deploying to mainnet with real funds, thoroughly verify your configuration, key derivation parity, and settlement workflows on testnets (`Sepolia`, `Nile`, `Devnet`, `Stagenet`).
> - For high-value production deployments, keep the public gateway strictly **Watch-Only** (`[payouts] enabled = false`) and perform sweeps offline or via a hardware wallet / multisig treasury.
> - If you enable `rivo signer`, run it exclusively on a private, non-public host with tight local `max_single_amount`, `max_daily_amount`, and `destination_allowlist` caps, and never fund its hot wallet with more than your operational loss limit.

## Supported Versions

Only the latest release on the `main` branch receives security fixes.

## Reporting a Vulnerability

**Please do not report security vulnerabilities through public GitHub issues, discussions, or pull requests.**

Instead, please report them privately through one of the following channels:

1. **GitHub Private Vulnerability Reporting (Preferred):** Use the **Security → Advisories → Report a vulnerability** button on the GitHub repository (`https://github.com/RoggeOhta/rivo/security/advisories/new`).
2. **Email:** Send details to `roggeohta@outlook.com` with the subject prefix `[SECURITY][Rivo]`.

Please include as much of the following as possible:

- Affected component (`rivo serve`, `rivo signer`, `rivo sweep`, `xmr_crypto`, `tx_signer`, `epay`, `web`, etc.)
- Chain(s) and mode(s) affected (`derived`, `reference`, `treasury_amount`, etc.)
- Minimal reproduction steps or proof-of-concept
- Potential impact (e.g., fund loss, double-spend, SSRF, auth bypass, DoS)

We aim to acknowledge reports within **72 hours** and coordinate disclosure once a fix is ready.

## Production Hardening Checklist

Before going live on mainnet:

- Set `[server].network = "mainnet"` (enables startup guards against default credentials/keys and blocks private-network webhook SSRF by default).
- Inject secrets (`RIVO_API_KEY`, `RIVO_ADMIN_KEY`, `RIVO_WEBHOOK_SECRET`, `RIVO_SIGNER_KEY`, `RIVO_EPAY_KEY`, `RIVO_XMR_PRIVATE_VIEW_KEY`) via environment variables rather than committing them to config files.
- Terminate TLS in front of `rivo serve` (e.g., Caddy, Nginx, or Cloudflare Tunnel) and bind `rivo serve` to `127.0.0.1` unless directly behind a private VPC firewall; configure `trusted_proxies` if behind a reverse proxy.
- Verify offline that your watch-only `xPub` / Solana public-key pool / Monero view+spend keys derive the exact addresses controlled by your cold wallet before accepting real payments.
- Back up your SQLite database (`db_path`) and offline cold-wallet seed phrases safely.
