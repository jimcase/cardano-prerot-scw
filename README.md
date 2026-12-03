# cardano-prerot-scw

**Post-Quantum & Pre-Rotated Smart Contract Wallet (SCW) for Cardano** — featuring hash-committed key pre-rotation (`wallet.ak`), direct-to-SPO trusted submission paths (`PrivateRelaySubmitter`), single-sig **Blake2b-256 WOTS+ Post-Quantum validator** (`wallet_pq.ak`), **On-Chain M-of-N Post-Quantum Multisig (`wallet_multisig_pq.ak`, `2-of-3` / `3-of-5`)** with Conway SPO/DRep staking, a TypeScript SDK (`offchain/`), a hardened backend proxy (`server/`), and a Safe-style React/CIP-30 Vault dApp (`web/`).

**Stack:** Aiken `v1.1.23` (Plutus V3) · TypeScript / Mesh SDK `v1.9.2` · Scalus Local Plutus V3 VM · React `19` / Vite `6` · Node Proxy (`server/`)  
**License:** [`Apache-2.0`](./LICENSE) · **Status:** Preprod Verified · Unaudited Research / Reference Implementation

---

## Table of Contents

- [3-Tier Quantum Defense Model](#3-tier-quantum-defense-model)
- [Architecture Overview](#architecture-overview)
  - [Phase 4 WOTS+ Post-Quantum Design](#phase-4-wots-post-quantum-design-onchainlibprerotwotsak--validatorswallet_pqak)
  - [On-Chain Multisig WOTS+ (2-of-3 / 3-of-5)](#on-chain-multisig-wots-2-of-3--3-of-5-onchainvalidatorswallet_multisig_pqak)
  - [Conway Staking & Auto-Compounding Rewards](#conway-staking--auto-compounding-rewards)
  - [Web dApp Security, CSP/SRI & Multi-Provider Model (`web/` & `server/`)](#web-dapp-security-cspsri--multi-provider-model-web--server)
- [Project Structure](#project-structure)
- [Developer Setup (Quickstart)](#developer-setup-quickstart)
  - [Prerequisites](#prerequisites)
  - [1. On-Chain Validators (`onchain/`)](#1-on-chain-validators-onchain)
  - [2. Off-Chain SDK (`offchain/`)](#2-off-chain-sdk-offchain)
  - [3. Safe-Style Web dApp (`web/`)](#3-safe-style-web-dapp-web)
  - [4. Hardened Backend Proxy (`server/`)](#4-hardened-backend-proxy-server)
  - [Environment Variables Reference](#environment-variables-reference)
- [SDK Usage Examples](#sdk-usage-examples)
  - [Direct Trusted SPO Submission & Zero-Leak Evaluation](#direct-trusted-spo-submission--zero-leak-evaluation-offchainsrcprivate-submitterts)
  - [Browser / CIP-30 PQ Vault & Staking](#browser--cip-30-sdk-cardano-prerotscw-offchainbrowser)
- [Testing & Live Preprod E2E Guide](#testing--live-preprod-e2e-guide)
  - [Offline Unit & Local Plutus V3 VM Suites](#offline-unit--local-plutus-v3-vm-suites-0-tada)
  - [Live Cardano Preprod E2E Suites](#live-cardano-preprod-e2e-suites)
  - [Web dApp QA Checklist](#web-dapp-qa-checklist)
- [Live Cardano Preprod Verification & Benchmarks](#live-cardano-preprod-verification)
- [Roadmap & Ideas for Contributors](#roadmap--ideas-for-contributors)
- [Security Disclaimer](#security-disclaimer)
- [Contributing & Contributors](#contributing--contributors)
- [License](#license)

---

## 3-Tier Quantum Defense Model

| Tier | Component | Threat Mitigated | Trust / Tradeoff |
| --- | --- | --- | --- |
| **1. Public Pre-Rotation (`wallet.ak`)** | Thread NFT + `blake2b_256(vkh)` + `withdraw-zero` | Keys at rest are never exposed on-chain; each spend enforces forward rotation (`nonce + 1`) | ~20s public mempool window during spend |
| **2. Trusted SPO Submission Path (`PrivateRelaySubmitter`)** | Direct CBOR/Ogmios submission + local Scalus eval + `invalidHereafter` TTL | Minimizes early tx body exposure by evaluating locally via Scalus and submitting directly to trusted SPO relays instead of third-party APIs; note that standard relays still propagate txs via Ouroboros `TxSubmission` unless the SPO operates an isolated non-gossiping producer mempool | Relies on chosen SPO/conortium relay; standard peer gossip propagation still applies during block inclusion |
| **3. Post-Quantum On-Chain (`wallet_pq.ak` & `wallet_multisig_pq.ak`)** | WOTS+ over Blake2b-256 (`n=32, w=16`, 67 chains) + hardened `compute_tx_sig_hash` + `O(N)` selective M-of-N quorums | Eliminates Ed25519 completely & prevents TTL/withdrawal/certificate malleability (immune to mempool & short-reorg quantum attacks) | 2,144-byte sig per signer (`0.58–0.62 tADA` single-sig; `0.98 tADA` for `2-of-3` multisig on Preprod) |

---

## Architecture Overview

```
┌──────────────────────────────────────────────────────────────────────┐
│                         SCW Script Address                           │
│           payment = Script(wallet)   stake = Script(wallet)          │
├──────────────────────────────┬───────────────────────────────────────┤
│          State UTxO          │              Vault UTxOs              │
│  • 1x Thread NFT (SCW_STATE) │  • Any ADA / native tokens sent by    │
│  • InlineDatum:              │    anyone (NoDatum / arbitrary datum) │
│      WalletDatum (v1) or     │  • Spend handler checks:              │
│      PqWalletDatum (v2) or   │    Script(own_hash) in tx.withdrawals │
│      MultisigDatum (v3 M/N)  │                                       │
└──────────────┬───────────────┴──────────────────┬────────────────────┘
               │                                  │
               └──────────────┬───────────────────┘
                              ▼
         withdraw-zero (reward >= 0) runs ONCE per tx
     • v1 (wallet.ak): blake2b_256(revealed_vkh) + extra_signatories
     • v2 (wallet_pq.ak): WOTS+ verify over compute_tx_sig_hash(tx)
     • v3 (wallet_multisig_pq.ak): M-of-N selective WOTS+ + O(N) quorum
     • Enforces Thread NFT returns to same address with incremented nonce
```

### Phase 4 WOTS+ Post-Quantum Design (`onchain/lib/prerot/wots.ak` & `validators/wallet_pq.ak`)

- **Parameters**: Winternitz `w = 16`, `n = 32` bytes (Blake2b-256), `len1 = 64` message nibbles + `len2 = 3` checksum nibbles = `67` chains (`2,144`-byte signature). Compact compiled sizes: **`2,119` bytes** (`wallet_pq.ak`) and **`2,768` bytes** (`wallet_multisig_pq.ak`).
- **Per-tx Salt**: `derive_tx_salt(nft_policy_id, nonce)` = 16-byte prefix of `blake2b_256(nft_policy_id || uint32BE(nonce))`.
- **Native `builtin.serialise_data` Signing Digest & WOTS+ Fee-Grinding (`compute_tx_sig_hash`)**: Hashes all ledger-fixed Plutus V3 fields (`nft_policy_id`, `nonce`, `fee`, `inputs`, `outputs`, `mint`, `validity_range`, `withdrawals`, `certificates`) directly via native `builtin.serialise_data(...)` paired with canonical `PlutusCore.Data.encodeData` serialization (`serialisePlutusData` off-chain), avoiding `script_data_hash` circular dependencies while eliminating malleability on TTL slots, stake withdrawals, or certificates. Off-chain `PqPreRotWallet` & `MultisigPqWallet` pair this with **1-lovelace WOTS+ fee-grinding** (`grindFeeForWotsSteps`, capping on-chain verification hashes at **`<= 405` chain steps** in milliseconds), cutting single-sig `REWARD` memory to **`2.02M` mem (`0.54 tADA` fee)** and `2-of-3` multisig `REWARD` memory to **`4.08M` mem (`0.85 tADA` on Preprod)**.
- **Zero Ed25519 Wallet Keys**: `wallet_pq.ak` requires **0** `extra_signatories` from the wallet itself.

### On-Chain Multisig WOTS+ (2-of-3 / 3-of-5) (`onchain/validators/wallet_multisig_pq.ak`)

- **Selective Per-Signer Key Rotation (`v3`)**: Stores `MultisigDatum { threshold, cosigners: List<CosignerState>, tx_nonce }` on the `State UTxO`, where each cosigner maintains an independent `(pk_root, signer_nonce)`. Only the $M$ participating cosigners verify and rotate (`signer_nonce + 1`); non-participating cosigners keep their `pk_root` untouched.
- **Isolated Per-Signer WOTS+ Salt & $O(N)$ Quorum Check**: Derives each cosigner's salt via `derive_multisig_signer_salt(nft_policy_id, signer_index, signer_nonce)` so two cosigners never collide on WOTS+ masks, and traverses `approvals` alongside `datum.cosigners` in one $O(N)$ pass enforcing strictly increasing `prev_index < signer_index` (zero quadratic loops or duplicate-signer exploits).
- **Portable 2-Stage `.pqtx` Coordination (`offchain/src/multisig-pq-wallet.ts`)**:
  1. **Stage 1 (Commit + Deterministic Fee Pinning)**: The initiator builds a proposal (`Spend`, `Delegate`, `ClaimRewards`, `Close`), attaches cosigner `next_pk_root` commitments (via `commitNextKey`), and freezes the unsigned transaction CBOR with a pinned `+2,500` lovelace `setFee` margin (`freezeProposal`) and `computeMultisigRewardBudget(M)`.
  2. **Stage 2 (Parallel WOTS+ Sign + Invariant Assemble)**: Any $M$ cosigners sign the exact pinned digest in parallel (`signProposal`, exporting/merging portable `.pqtx` JSON envelopes) before the final submitter executes `assembleAndSubmit`, running a full local Scalus Plutus V3 preflight and tolerating distinct CIP-30 collateral owners without altering the WOTS+ signing hash.
- **Atomic Upgrade (`v2 -> v3`)**: Single-sig `wallet_pq` vaults can migrate balance, Thread NFT, and custody directly into an M-of-N `wallet_multisig_pq` safe in one atomic transaction (`PqPreRotWallet.migrateWallet` / `MultisigPqWallet.migrateFromSingleSig`).

### Conway Staking & Auto-Compounding Rewards

- Because the Vault address uses the parameterized `wallet_pq` script hash as its **staking credential**, Vault funds participate directly in Cardano staking and governance while remaining guarded by WOTS+.
- **`publish` delegation handler**: Verifies that `Script(own_hash)` is executing inside `tx.withdrawals` rather than running a second WOTS+ verification. Delegating to an SPO and setting a Conway DRep vote delegation (`AlwaysAbstain` by default) executes with **1 WOTS+ signature** for `0.600729 tADA`.
- **`withdraw` handler (`amount >= 0`)**: Claiming staking rewards via `claimRewards` withdraws the accumulated balance directly into the Vault in the same WOTS+-authenticated state transition.

### Web dApp Security, CSP/SRI & Multi-Provider Model (`web/` & `server/`)

- **Client-Side WebCrypto Keystore** ([`web/src/lib/keystore.ts`](./web/src/lib/keystore.ts)): Encrypts the 24-word WOTS+ seed in `localStorage` using `AES-256-GCM` with `PBKDF2` (`310,000` iterations). The unlocked seed phrase lives exclusively in React memory and is never persisted in plaintext.
- **Encrypted Backup Export / Import**: Supports `Export JSON` and `Import JSON`; `parseImportedVaultJson` explicitly rejects backups containing plaintext seed fields (`mnemonic`, `seed`, `plaintextSeed`) and validates the `EncryptedSeedPayload` + Vault config.
- **Pending Nonce Collision Lock (`PendingNonceLock`)**: Because WOTS+ is a one-time signature scheme, signing two transactions at the same `nonce` compromises key security. Submitting any PQ transaction persists a `PendingNonceLock` and blocks further signing while polling Preprod every 5 seconds until the on-chain `nonce` increments (with an explicit `Force Unlock (if expired)` escape hatch if a tx expires).
- **Strict CSP, SRI & Reproducible Builds** ([`web/vite.config.ts`](./web/vite.config.ts), [`web/public/_headers`](./web/public/_headers)): Production builds embed Subresource Integrity (`integrity="sha384-..."`) on every script/stylesheet, enforce a strict Content Security Policy (`default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; connect-src 'self' https://cardano-preprod.blockfrost.io https://preprod.koios.rest https://preprod.gomaestro-api.org`), set `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `X-Content-Type-Options: nosniff`, `Permissions-Policy`, `COOP`/`CORP`, omit source maps, and verify byte-for-byte determinism via `pnpm run build:reproducible` (`dist/build-manifest.json`).
- **Configurable Multi-Provider UI & Optional Zero-Key Proxy** ([`web/src/lib/providers.ts`](./web/src/lib/providers.ts), [`server/src/server.ts`](./server/src/server.ts)):
  - **Direct in Browser (no backend required)**: Users can configure their own `Blockfrost Preprod`, `Maestro Preprod`, CORS-enabled `Custom Blockfrost`, or `Custom Koios` endpoint directly in the Settings modal without routing through a backend.
  - **Backend Proxy (`server/`)**: Serves `web/dist/` with full HTTP security headers, exposes allowlisted zero-key `/api/koios/*` reverse-proxy routes (handling upstream `preprod.koios.rest` CORS limits cleanly), injects server-side `BLOCKFROST_API_KEY` on `/api/blockfrost/*`, exposes `/api/relay/submit` backed by `PrivateRelaySubmitter` (supporting SPO mTLS / `cardano-submit-api` / Ogmios), and enforces per-IP sliding-window rate limits (`429`).
- **CIP-30 Collateral & Network Guardrails** ([`web/src/lib/cardano.ts`](./web/src/lib/cardano.ts)): `checkCip30Collateral` verifies `>= 5 tADA` Plutus collateral and matching Preprod network before signing, while `formatWalletError` translates `BadInputsUTxO` / `All inputs are spent`, CIP-30 declines, CSP `connect-src` blocks, and provider HTTP errors cleanly.

---

## Project Structure

```
cardano-prerot-scw/
├── LICENSE                         # Apache License 2.0
├── CONTRIBUTING.md                 # Developer pipeline, invariants & PR checklist
├── README.md                       # Architecture, setup, E2E suites & benchmarks
├── onchain/
│   ├── aiken.toml                  # Aiken v1.1.23, Plutus V3, stdlib v3.1.0
│   ├── plutus.json                 # Generated CIP-57 blueprint
│   ├── lib/prerot/
│   │   ├── types.ak                # v1 WalletDatum, ThreadNftRedeemer, WalletRedeemer
│   │   ├── validation.ak           # Hash/signature checks & Thread NFT helpers
│   │   └── wots.ak                 # Blake2b-256 WOTS+ verifier & compute_tx_sig_hash
│   └── validators/
│       ├── thread_nft.ak           # One-shot Thread NFT policy + 7 unit tests
│       ├── wallet.ak               # v1 Ed25519 pre-rotation SCW + 22 unit tests
│       ├── wallet_pq.ak            # v2 WOTS+ post-quantum SCW + 8 unit tests (incl. TTL/withdrawal/cert tamper)
│       ├── wallet_multisig_pq.ak   # v3 M-of-N selective WOTS+ multisig SCW + 8 unit tests
│       └── ref_lock.ak             # Always-fail Reference Script lock + 1 unit test
├── offchain/
│   ├── package.json                # ESM TypeScript library (@meshsdk/core v1.9.2)
│   ├── .env.example                # Preprod configuration template
│   ├── src/
│   │   ├── types.ts                # Core interfaces, FundingWallet & config models
│   │   ├── crypto.ts               # blake2b_256 digest & PreRotKeyManager (Ed25519 HD)
│   │   ├── wots.ts                 # WotsKeyManager, computeTxSigHashFromCbor, PQ & Multisig codecs
│   │   ├── datum.ts                # v1 datum/redeemer Mesh encoders & CBOR decoders
│   │   ├── blueprint.ts            # CIP-57 parameterization (Node loader + core helpers)
│   │   ├── blueprint-core.ts       # Browser-safe script derivation using BUNDLED_BLUEPRINT
│   │   ├── bundled-blueprint.ts    # Auto-generated CIP-57 blueprint module (sync:blueprint)
│   │   ├── funding.ts              # CIP-30 BrowserWallet & MeshWallet collateral/submit helpers
│   │   ├── evaluator.ts            # Browser-safe local Scalus Plutus V3 evaluator
│   │   ├── wallet.ts               # PreRotWallet (v1 + Migrate + Reference Script)
│   │   ├── pq-wallet.ts            # PqPreRotWallet (v2 WOTS+ initVault, migrateWallet & 2-pass spend/close)
│   │   ├── multisig-pq-wallet.ts   # MultisigPqWallet (v3 M-of-N .pqtx 2-stage coordinator + recovery)
│   │   ├── private-submitter.ts    # PrivateRelaySubmitter (Node HTTP/HTTPS + mTLS)
│   │   ├── mock-provider.ts        # In-memory provider for offline tests
│   │   ├── index.ts                # Node + full exports (`@cardano-prerot/scw-offchain`)
│   │   └── browser.ts              # Browser/CIP-30 entrypoint (`@cardano-prerot/scw-offchain/browser`)
│   ├── test/
│   │   ├── crypto.test.ts          # Golden blake2b_256 match, HD derivation, signing
│   │   ├── datum.test.ts           # Datum/redeemer serialization round-trips
│   │   ├── blueprint.test.ts       # Script hashes vs plutus.json & address formats
│   │   ├── wallet.test.ts          # v1 Scalus evaluation (init, rotate, ref script, close, migrate)
│   │   ├── private-submitter.test.ts # Trusted SPO HTTP/Ogmios failover, TTL, local eval
│   │   ├── wots.test.ts            # WOTS+ tamper tests, initVault & v2 Scalus VM evaluation
│   │   └── multisig.test.ts        # 2-of-3 & 3-of-5 Scalus tests, .pqtx coordinator, recovery & v2->v3 migrate
│   └── scripts/
│       ├── sync-blueprint.mjs         # Syncs onchain/plutus.json -> src/bundled-blueprint.ts
│       ├── deploy-ref-script.ts       # Phase 3: publish Reference Script on Preprod
│       ├── e2e-preprod.ts             # Phase 3: full v1 Preprod E2E lifecycle test
│       ├── e2e-preprod-batch-close.ts # Phase 3: multi-asset 8-UTxO batching + Close
│       ├── e2e-preprod-pq.ts          # Phase 4: live Preprod Migrate + WOTS+ E2E test
│       ├── e2e-preprod-pq-hardened.ts # Phase 4: hardened WOTS+ (TTL + tight ExUnits + PqClose)
│       ├── e2e-preprod-pq-staking.ts  # Phase 4: 1-tx initVault + SPO & Conway DRep delegation
│       └── e2e-preprod-multisig.ts    # Phase B: live Preprod 2-of-3 Multisig, cross-rotation, recovery & close
├── server/                         # Hardened API proxy & static asset server (optional)
│   ├── package.json                # Node HTTP/HTTPS proxy + Vitest suite
│   ├── .env.example                # Proxy, rate-limit, CORS/CSP & Trusted SPO Relay config
│   ├── src/
│   │   ├── security-headers.ts     # Strict CSP, X-Frame-Options, Referrer-Policy, Permissions-Policy
│   │   ├── server.ts               # Allowlisted /api/blockfrost, /api/koios, /api/relay/submit & static dist
│   │   └── index.ts                # Server entrypoint (`PORT=8787`)
│   └── test/
│       └── server.test.ts          # 5 Vitest tests (headers, proxies, allowlist 403, relay, 429 rate-limit)
└── web/                            # Safe-style Cardano PQ Vault dApp (Vite + React + CIP-30)
    ├── .env.example                # Optional dev proxy & CSP extra origins (never embed operator keys)
    ├── public/_headers             # Static-host security headers & immutable asset caching
    ├── scripts/verify-reproducible-build.mjs # Dual-build SHA-256 + SRI + manifest verifier
    ├── vite.config.ts              # Vite + Tailwind v4 + WASM + SRI/CSP manifest plugin
    └── src/
        ├── App.tsx                 # Main state machine, backend auto-detect, pendingNonceLock & JSON import/export
        ├── lib/
        │   ├── keystore.ts         # Client-side 24-word WOTS+ seed, AES-256-GCM & PendingNonceLock
        │   ├── providers.ts        # Configurable Blockfrost/Koios/Proxy/Maestro + Trusted Relay submitter
        │   └── cardano.ts          # CIP-30 collateral precheck, Vault inspection & error formatting
        └── components/
            ├── Header.tsx          # Network indicator, CIP-30 wallet & multi-provider Settings modal
            ├── VaultDashboard.tsx  # Live balance, UTxOs, on-chain nonce, Cosigners & Thread NFT status
            ├── SendRotatePanel.tsx # WOTS+ spend & key rotation with PendingNonceLock
            ├── MultisigPanel.tsx   # Create/Recover/Migrate (2-of-3 / 3-of-5) & .pqtx 2-stage Co-Sign Queue
            ├── StakingPanel.tsx    # Conway SPO pool selector, AlwaysAbstain DRep & reward claiming
            └── CreateRecoverClosePanel.tsx # 1-tx Vault creation, zero-state seed recovery & PqClose
```

---

## Developer Setup (Quickstart)

### Prerequisites

- **Aiken**: `v1.1.23` (`aiken --version`)
- **Node.js**: `>= 20` (tested with `v24.14.1`)
- **pnpm**: `>= 9` (tested with `v10.30.1`)
- **Blockfrost Preprod API key** (only required for live Preprod E2E scripts and live dApp syncing; all unit & Scalus VM tests run completely offline)
- **Preprod CIP-30 Browser Wallet** (Eternl, Lace, or Vespr funded with Preprod tADA and `>= 5 tADA` collateral set) for interactive `web/` transactions

### 1. On-Chain Validators (`onchain/`)

```bash
cd onchain
aiken check   # Runs 46 Plutus V3 property/unit tests
aiken build   # Emits onchain/plutus.json (CIP-57 blueprint)
```

### 2. Off-Chain SDK (`offchain/`)

```bash
cd offchain
pnpm install
pnpm run sync:blueprint # Syncs onchain/plutus.json -> src/bundled-blueprint.ts
pnpm run typecheck
pnpm run build
pnpm test               # Runs 25 Vitest + local Scalus Plutus V3 tests
```

> **Important:** Whenever you change any validator under `onchain/`, always run `aiken build` followed by `pnpm run sync:blueprint` in `offchain/` so both Node and browser (`@cardano-prerot/scw-offchain/browser`) entrypoints pick up the updated `BUNDLED_BLUEPRINT`.

### 3. Safe-Style Web dApp (`web/`)

```bash
cd web
pnpm install
cp .env.example .env    # Optional: dev proxy target / CSP extra origins
pnpm run dev            # Starts Vite at http://localhost:5173
```

Users can configure a **Blockfrost Preprod**, **Maestro Preprod**, or custom endpoint key directly inside the browser Settings modal without running a backend, or connect automatically to the local **Backend Proxy (`server/`)** (`Blockfrost Proxy` or zero-key `Koios Proxy`).

To build and verify strict SRI + CSP + byte-for-byte build reproducibility locally:

```bash
cd web
pnpm run typecheck
pnpm run build:reproducible
```

### 4. Hardened Backend Proxy (`server/`)

```bash
cd server
pnpm install
cp .env.example .env    # Configure optional BLOCKFROST_API_KEY, KOIOS_BASE_URL, PRIVATE_RELAY_ENDPOINTS
pnpm run build
pnpm start              # Serves web/dist with strict headers + /api/blockfrost, /api/koios, /api/relay/submit on :8787
```

### Environment Variables Reference

#### `offchain/.env` (copy from [`offchain/.env.example`](./offchain/.env.example))

| Variable | Required For | Description |
| --- | --- | --- |
| `BLOCKFROST_API_KEY` | Preprod scripts | Blockfrost Preprod project ID (`preprod...`) |
| `WALLET_MNEMONIC` | Preprod scripts | 24-word BIP39 mnemonic (account `0` funds fees/collateral; hardened account branches `1'`–`4'` derive SCW keys) |
| `RECIPIENT_ADDRESS` | Optional (`preprod:e2e`) | External Preprod recipient address for `spendAndRotate`; defaults to the funding wallet address |
| `E2E_CYCLES` | Optional (`preprod:e2e`) | Number of sequential `spendAndRotate` cycles (default: `5`) |
| `WALLET_CONFIG_PATH` | Optional (`preprod:deploy-ref`) | Path to an existing SCW config file (default: `./wallet-config.json`) |

#### `web/.env` (copy from [`web/.env.example`](./web/.env.example))

| Variable | Required For | Description |
| --- | --- | --- |
| `VITE_BLOCKFROST_API_KEY` | Optional (Local dev only) | Optional dev convenience key (never set in production builds; use UI Settings or `server/` instead) |
| `VITE_BACKEND_PROXY_TARGET` | Optional (`pnpm run dev`) | Local dev `/api` proxy target (default `http://127.0.0.1:8787`) |
| `VITE_CSP_EXTRA_CONNECT_SRC` | Optional | Extra origins appended to `connect-src` in the built CSP `<meta>` tag |

#### `server/.env` (copy from [`server/.env.example`](./server/.env.example))

| Variable | Required For | Description |
| --- | --- | --- |
| `BLOCKFROST_API_KEY` | Optional (`/api/blockfrost/*`) | Server-side Blockfrost key (never exposed to browser) |
| `KOIOS_BASE_URL` / `KOIOS_TOKEN` | Optional (`/api/koios/*`) | Koios Preprod reverse proxy URL (defaults to `https://preprod.koios.rest/api/v1`) and optional Bearer token |
| `PRIVATE_RELAY_ENDPOINTS` | Optional (`/api/relay/submit`) | Comma-separated trusted SPO `cardano-submit-api` or Ogmios URLs (with optional mTLS certs) |
| `RATE_LIMIT_MAX` / `RATE_LIMIT_WINDOW_MS` | Rate limiting | Sliding-window per-IP request quota (defaults `120` req / `60000` ms) |
| `SERVE_STATIC` / `STATIC_DIR` | Static hosting | Serves `../web/dist` with strict CSP + security headers (`true` by default) |

---

## SDK Usage Examples

### Direct Trusted SPO Submission & Zero-Leak Evaluation (`offchain/src/private-submitter.ts`)

> **Network propagation note:** Standard `cardano-submit-api` and Ogmios relays receive the transaction into their local mempool and then broadcast it to peers via Ouroboros `TxSubmission`. Using a trusted submission path limits **early** transaction body exposure to your chosen SPO relay instead of third-party public APIs (like Blockfrost or Koios); eliminating mempool exposure during propagation altogether requires either an isolated non-gossiping block producer or Tier 3 on-chain **WOTS+** (`wallet_pq.ak` / `wallet_multisig_pq.ak`).

```ts
import {
  PreRotWallet,
  PrivateRelaySubmitter,
} from "@cardano-prerot/scw-offchain";

const submitter = new PrivateRelaySubmitter({
  endpoints: [
    "https://spo-relay-1.example/api/submit/tx",
    "https://spo-relay-2.example/api/submit/tx",
  ],
  protocol: "cardano-submit-api", // or "ogmios"
  tls: { ca, cert, key },         // optional mTLS
});

const wallet = new PreRotWallet(keyManager, config, {
  fetcher: provider,
  submitter,
  useLocalEvaluator: true, // Runs Scalus locally; never leaks tx bodies to Blockfrost
  network: "preprod",
  fundingWallet,
  submit: true,
});

await wallet.spendAndRotate(outputs, {
  invalidHereafter: currentSlot + 900, // ~15-min bounded TTL for SPO inclusion
});
```

### Browser / CIP-30 SDK (`@cardano-prerot/scw-offchain/browser`)

Any CIP-30 browser wallet (Lace, Eternl, Vespr, Nami) can fund collateral and deploy or co-sign PQ Vault transactions via `FundingWallet`:

```ts
import { BrowserWallet } from "@meshsdk/core";
import {
  PqPreRotWallet,
  WotsKeyManager,
} from "@cardano-prerot/scw-offchain/browser";

const cip30 = await BrowserWallet.enable("eternl");
const wotsKeys = new WotsKeyManager(seed24Words);

// 1-tx Safe deployment: Thread NFT mint + stake reg + Reference Script + State datum
const init = await PqPreRotWallet.initVault({
  wotsKeys,
  fundingWallet: cip30,
  fetcher: blockfrostProvider,
  submitter: cip30,
  useLocalEvaluator: true,
  network: "preprod",
  initialVaultLovelace: "10000000",
  submit: true,
});

// Post-Quantum Staking: delegate SPO + Conway AlwaysAbstain DRep with 1 WOTS+ signature
const pqWallet = new PqPreRotWallet(wotsKeys, init.config, {
  fetcher: blockfrostProvider,
  submitter: cip30,
  useLocalEvaluator: true,
  network: "preprod",
  fundingWallet: cip30,
  submit: true,
});
await pqWallet.delegateStake(poolId, { alwaysAbstain: null }, { invalidHereafter: tip + 600 });
await pqWallet.claimRewards(undefined, { invalidHereafter: tip + 600 }); // auto-compounds rewards
```

---

## Testing & Live Preprod E2E Guide

### Offline Unit & Local Plutus V3 VM Suites (`0 tADA`)

Run the complete local verification suite with no network dependency:

```bash
# 1. Aiken validator tests (46/46 checks, 0 warnings)
cd onchain && aiken check

# 2. TypeScript SDK + Scalus Plutus V3 evaluator tests (7 test files, 25/25 tests)
cd ../offchain && pnpm run typecheck && pnpm run build && pnpm test

# 3. Hardened Backend Proxy tests (5/5 Vitest tests)
cd ../server && pnpm run typecheck && pnpm run build && pnpm test

# 4. Web dApp TypeScript + Reproducible Build + SRI/CSP manifest check
cd ../web && pnpm run typecheck && pnpm run build:reproducible
```

What each suite verifies:
- **`onchain/` (`46` Aiken checks)**: `thread_nft` (7), `wallet` (22), `wallet_pq` (8, including TTL/withdrawal/certificate tamper rejection), `wallet_multisig_pq` (8, including M-of-N selective rotation, `O(N)` duplicate-signer rejection, and Conway publish checks), `ref_lock` (1).
- **`offchain/` (`25` Vitest + Scalus tests)**: `crypto.test.ts` (Blake2b-256 golden match & HD derivation), `datum.test.ts` (CBOR round-trips), `blueprint.test.ts` (parameterized hashes & addresses), `wallet.test.ts` (v1 Scalus VM eval), `private-submitter.test.ts` (failover, TTL, zero-leak eval), `wots.test.ts` (WOTS+ tamper checks, 1-tx `initVault`, Conway delegation, and `claimRewards` with simulated `amount > 0` in Scalus), `multisig.test.ts` (salt isolation, `2-of-3` & `3-of-5` Scalus VM evaluation, `.pqtx` 2-stage coordination invariant across distinct collateral owners, zero-state cosigner recovery, Conway delegation, and `v2 -> v3` migration).
- **`server/` (`5` Vitest tests)**: strict CSP & security headers, `/api/health` zero-secret reporting, allowlisted `/api/blockfrost/*` & `/api/koios/*` proxying (`403` on disallowed routes), `/api/relay/submit` via `PrivateRelaySubmitter`, and `429` sliding-window rate limits.
- **`web/` (`build:reproducible`)**: dual clean builds with identical SHA-256 hashes (`dist/build-manifest.json`), verified `sha384-...` SRI tags, and strict CSP meta tag.

### Live Cardano Preprod E2E Suites

Before running any Preprod script:
1. Configure `offchain/.env` from [`offchain/.env.example`](./offchain/.env.example) using a **dedicated testnet mnemonic**.
2. Fund account `0` with ~`30–50 tADA` via the Cardano Preprod Faucet.

| Command (run in `offchain/`) | Scope & Lifecycle Tested | Cleanup / State |
| --- | --- | --- |
| `pnpm run preprod:deploy-ref` | Deploys Reference Script to `ref_lock` for an existing SCW config | Persistent ref UTxO |
| `pnpm run preprod:e2e` | Phase 1–3: `initWallet`, `ref_lock`, `5x spendAndRotate`, `rotateOnly`, zero-state recovery | Writes local `wallet-config.json` |
| `pnpm run preprod:e2e-batch-close` | Phase 3: mint `1000 PREROT_TEST`, 8-UTxO batch `spendAndRotate`, full `closeWallet()` | Burns Thread NFT & sweeps tADA back |
| `pnpm run preprod:e2e-pq` | Phase 4: `wallet_pq` setup, atomic `Migrate` (`v1 -> v2`), 2x live WOTS+ spends, recovery | Writes local `wallet-pq-config.json` |
| `pnpm run preprod:e2e-pq-hardened` | Phase 4: hardened WOTS+ with `invalidHereafter` TTL, tightened `ExUnits` & `PqClose` | Burns Thread NFT & sweeps tADA back |
| `pnpm run preprod:e2e-pq-staking` | Phase 4: 1-tx `initVault`, live SPO + `AlwaysAbstain` DRep delegation, `PqClose` | Verifies pool/DRep on Blockfrost & sweeps back |
| `pnpm run preprod:e2e-multisig` | Phase B: 1-tx `2-of-3` deploy, `#0+#2` then `#1+#2` cross-rotation, zero-state recovery & `MultisigClose` | Burns Thread NFT & sweeps tADA back (`0` holders) |

### Web dApp QA Checklist

When modifying components under `web/`, validate the following flows on `http://localhost:5173` against Preprod using a **disposable** Vault seed:
1. **Demo Vault Sync**: Confirm live Vault balance, `State UTxO` (`Nonce`), `Thread NFT` policy, and stake address sync cleanly with zero uncaught console errors.
2. **Zero-State Seed Recovery**: Clear browser storage, enter a disposable 24-word seed + `nftPolicyId`, and confirm inline recovery banner (`no alert()`), synced `nonce`, UTxOs, SPO `pool_id`, and `drep_id`.
3. **Seed Custody & Export/Import**: Verify `Export JSON` produces an encrypted keystore payload (`AES-256-GCM` / `PBKDF2 310,000` iterations), zero seed words appear in the DOM, and `Import JSON` rejects plaintext mnemonic fields.
4. **Passphrase, Collateral & Nonce Lock Guardrails**: Confirm wrong passphrase error handling, `>= 5 tADA` CIP-30 collateral guardrail before submitting, and `PendingNonceLock` preventing duplicate WOTS+ signatures on the same `nonce`.

---

## Live Cardano Preprod Verification

- **Singleton Thread NFT Policy (v1/v2)**: `910fdb30ddc0373233281df50279369efe15a56bff1003d6cdc1245c`
- **v1 Ed25519 SCW**: `addr_test1xqq839pnc2haf9s046e8em6j0vw76x9d24c76twmjnmqzwqq0z2r8s406jtqlt4j0nh4y7caa5v264t3a5kah98kqyuqghjr5v`
- **v2 WOTS+ PQ SCW**: `addr_test1xpklsdl600ryhrxq7t0a83v6f459mg03qvay06n4dhh607tdlqml577xfwxvpukl60ze5ntgtkslzqe6gl482m005lusalxu6m`
- **v3 Multisig `2-of-3` Policy & Safe**: Policy `1e16ffa44de6668c5fd98939ea07a89ee9da46fd4b4def604a3c659a` (`addr_test1xz2lpe926uedt78nytl3fgq9dk4lc68s3jux8wxz6ezfd0u47rj244ej6hu0xghlzjsq2mdtl350pr9cvwuv94jyj6lszcxhe4`)

| Phase | Action | Confirmed Preprod Tx Hash |
| --- | --- | --- |
| **1–3** | `initWallet()` (Thread NFT mint + `RegCert`) | `2d7e4aed1407ffeb30ebd02ae1ca59059cb3e70ad4c9a0287629b800c7c59eb6` |
| **3** | `deployReferenceScript()` (`wallet` at `ref_lock`) | `a22221da13a05649649fcd0fdc7d2ecce1d564cce90c5ee4afcfb7a29ccadb80` |
| **3** | External datumless Vault deposits | `d2bfaa0b1247daa9d795ccafcc54ec53c00407c4389a0269b41ab195b6f006c4` |
| **3** | 5x `spendAndRotate` (`nonce 0 -> 5`) | `8f88c91e...`, `25907b70...`, `ba740322...`, `b19ca048...`, `8efeed67...` |
| **3** | `rotateOnly()` (`nonce 5 -> 6`) | `149a0821ac69c41dd7ecbd47395e3076eb839a7ab5aee5dd636d40fc2239c474` |
| **4** | `wallet_pq` stake registration + `ref_lock` | `bc99ea27c9ce23ca0dc4fadb232c9c0f2edf6f6e6f0804b0e1c37df97a088c1a` |
| **4** | Atomic `Migrate` (`v1 -> v2 WOTS+`) | `a2ae7d3bbd31703d88485e704c1f25b7f27503f6c46e952690062a7787696814` |
| **4** | Live WOTS+ `spendAndRotate` (`nonce 0 -> 1`) | `f90053a3bbe963208c3355f509104179fc1c8f2173c0839e24494fa847fab944` |
| **4** | Live WOTS+ `spendAndRotate` (`nonce 1 -> 2`) | `34d6c97b301b39d20c207440f352612b4a72da069d4661fa645d1ea8c8d6f465` |
| **3 (Batch)** | `initWallet()` (isolated account `2'`, Thread NFT `db6c753e...`) | `467405303195045ea50eb1a226a44fc6cd1f344b1e6ca8d5de44c9644b9ce26b` |
| **3 (Batch)** | `deployReferenceScript()` (`wallet` at `ref_lock`) | `09f73d95e1aceb0fecaa5b462710808c9108350a0719db5f04eba3729901f8b3` |
| **3 (Batch)** | Mint `1000 PREROT_TEST` + 8 datumless Vault UTxOs | `5129c9866c25583d1dc422bf150f6fd19ebc96f01fb23f2db9d774ce0a5f98f7` |
| **3 (Batch)** | Batch `spendAndRotate` (9 Plutus V3 inputs, `600 PREROT_TEST`) | `68eb075ceb1d666c6e7844714ad10ac738f822cd31b8bf2dc3f5b657f598e32c` |
| **3 (Close)** | `closeWallet()` (NFT burn + stake deregister + full sweep) | `8c800d82db508bd1b151891e869065572bee56ff2d7140a2a1e8e953a0505b30` |
| **4 (Hardened)** | `initWallet()` (isolated account `3'`, Thread NFT `60a36607...`) | `0d84af9b0e9f206df3ec5d5d0284ad6ee541712c698bbd99a357810f2894712e` |
| **4 (Hardened)** | `wallet_pq` (`f3a3126c...`) stake reg + `ref_lock` | `da4ae85b2fb960aa00f9fdc6a8fb08069c44c3b577cb9fe7dd2e04da9ca99590` |
| **4 (Hardened)** | Atomic `Migrate` (`v1 -> hardened wallet_pq`) | `672a1c1f8c9775317d42281706c62f46c8ea89a251cef7e48ef446f71beb8451` |
| **4 (Hardened)** | WOTS+ `spendAndRotate` (`nonce 0 -> 1`, TTL `140610035`) | `dd94c7a0e266aa8f7223b053941ffb5d25eb81806cf8edf5d51510a741d28e80` |
| **4 (Hardened)** | WOTS+ `spendAndRotate` (`nonce 1 -> 2`, TTL `140610053`) | `b285d144ffe53803162d1b9f690d88b2b51fea3559af89deea1c453dc04b850d` |
| **4 (Hardened)** | `PqClose` (WOTS+ burn NFT + TTL + full sweep, `0` holders) | `a709d627506fdf3542add836e75e6868a1e3acb1432411baf0a0159c3e4ae555` |
| **4 (Staking)** | `initVault()` 1-tx Safe deploy (Thread NFT `96b21b19...`) | `842e6fe890eec799ce42daa09fabcf8584bdc2f54a9a2e663969b4a8c450a301` |
| **4 (Staking)** | `delegateStake()` (SPO `pool1wn6a6f23...` + `AlwaysAbstain` DRep) | `14c065ac5095499f592288608932406067ba79528d5029a25dd7fa34880e9cf4` |
| **4 (Staking)** | `PqClose` cleanup (`0` Thread NFT holders) | `cbdb1f62324286cd76ef1011fbabe1760ce232d02925217917be2141bec522f2` |
| **B (Multisig 2/3)** | `initMultisigVault()` 1-tx Safe deploy (Thread NFT `1e16ffa4...`) | `00d5c710d301ce1cec848f7711a7c3cbe2eb3d838e368222eae397ada1ecb32f` |
| **B (Multisig 2/3)** | `Spend #1 (#0+#2)` (`tx_nonce 0 -> 1`, `signer_nonces=[1,0,1]`) | `254d63bb6c136710f418b61ba9e6e2e9d4779caf73ac5a1550f5e9ea9eaa4563` |
| **B (Multisig 2/3)** | `Spend #2 (#1+#2)` cross-rotation (`[1,1,2]` + zero-state recovery) | `69d69e4caf4e88538aa34261d0d62681eb0dc9ccea7e67a7bee202e7240cc61d` |
| **B (Multisig 2/3)** | `MultisigClose (#0+#1)` (burn NFT + sweep funds, `0` holders) | `2c5f35f93910b717ca145e3e8b197b3c162f4c753e009ea094852164f7538175` |
| **Opt (v2 Staking)** | `initVault()` (`serialise_data`, `5,536 B`, Policy `3460d103...`) | `0230d8141672ac4e72e9c6381d20ed9c4d50df5322c7e88166d76ad2ecd9e733` |
| **Opt (v2 Staking)** | `delegateStake()` SPO + `AlwaysAbstain` (`<=405`-step grind) | `971d93b6f412d8c0756a89b8b90f421e2900eb56f5fbc72b89bc9c038350360d` |
| **Opt (v2 Staking)** | `PqClose()` cleanup (`0` Thread NFT holders) | `242d4194be6cf44ab3d952c407cef0dbeb34a7d86d052678275b0ba8256709ad` |
| **Opt (Multisig 2/3)** | `initMultisigVault()` (`6,923 B`, Policy `f4424577...`) | `9a4166fa7f68f0f1ab0955bda6dac36d2fa684574cde21bafdf4f664ece11db9` |
| **Opt (Multisig 2/3)** | `Spend #1 (#0+#2)` (`serialise_data` + `<=405`-step grind) | `170467d48eea313b790d0c02982cc2ba299baedb9fa55553a8bf2f921ed64382` |
| **Opt (Multisig 2/3)** | `Spend #2 (#1+#2)` cross-rotation + recovery (`[1,1,2]`) | `344f92422b247eb5a00b0b36eee6c43c200ee2442ca192c4999a4f706dc4e167` |
| **Opt (Multisig 2/3)** | `MultisigClose (#0+#1)` (`0` Thread NFT holders) | `b9bbf9071597d5f56aaa445b3e86209cc5a18f3caadb0f4ea06394def8378100` |

### Benchmarks on Live Preprod & Local Scalus VM

| Scenario | Script Purposes & Budgets | Tx Size | Fee (tADA) | Outcome |
| --- | --- | --- | --- | --- |
| **v1 Single Vault `spendAndRotate`** | `2` spend + `1` withdraw | — | `0.243324` | Rotates `nonce`, keeps leftover Vault in SCW |
| **v1 8-UTxO Multi-Asset Batch** | `9` spend + `1` withdraw | `1,419 B` | `0.310600` | Sends `12 tADA + 600 PREROT_TEST`, keeps `400 PREROT_TEST` |
| **v1 Full `Close` (Burn + Deregister)** | `2` spend + `1` withdraw + `1` mint + `1` cert | `1,298 B` | `0.257772` | `0` SCW UTxOs left, `0` Thread NFT holders, 2 tADA refunded |
| **v2 WOTS+ Baseline (`NOOP` budget)** | `2` spend (`5.83M` mem) + `1` reward (`5.83M` mem) | `3,006 B` | `2.060554` | Functional before `ExUnits` tightening |
| **v2 WOTS+ Hardened Cycle 1 (legacy digest)** | `2` spend (`42,846 mem`) + `1` reward (`3,024,298 mem / 1.00B cpu`) | `3,013 B` | `0.591871` | Pre-`serialise_data` baseline (`-71.3%` vs NOOP) |
| **v2 WOTS+ `initVault` (`serialise_data`, Preprod)** | `1` mint + `1` cert + RefScript output | `5,536 B` | `0.403040` | Down from `7,808 B / 0.503008 tADA` (`-29%` bytes) |
| **v2 WOTS+ `spendAndRotate` (`serialise_data` + grind, Scalus)** | `2` spend + `1` reward (`2,017,030 mem / 780M cpu`) | `3,020 B` | `0.535978` | `verifySteps=390` (`<= 405`), `-33%` mem vs legacy digest |
| **v2 WOTS+ `delegateStake` SPO+DRep (Preprod)** | `2` spend (`42,846 mem`) + `2` cert (`30,479 mem`) + `1` reward (`2,450,000 mem`) | `3,085 B` | `0.543992` | Down from `0.600729 tADA`; active SPO + `drep_always_abstain` |
| **v2 WOTS+ Hardened `PqClose` (TTL)** | `2` spend + `1` mint (`32,233 mem`) + `1` reward (`2,712,180 mem / 888.65M cpu`) | `3,244 B` | `0.578257` | Thread NFT burned, `0` holders, full Vault sweep |
| **v3 Multisig `2-of-3` `initMultisigVault` (Preprod)** | `1` mint + `1` cert + RefScript output | `6,923 B` | `0.464051` | Down from `9,193 B / 0.563931 tADA` (`-24.7%` bytes) |
| **v3 Multisig `2-of-3` `Spend #1 (#0+#2)` (Preprod)** | `2` spend + `1` reward (`4,079,062 mem / 1.47B cpu`) | `5,360 B` | `0.852547` | Down from `0.975287 tADA` (`-12.6%` fee, `-18%` mem) |
| **v3 Multisig `2-of-3` `Spend #2 (#1+#2)` (Preprod)** | `2` spend + `1` reward (`4,079,062 mem / 1.47B cpu`) | `5,360 B` | `0.852435` | Cross-rotation (`[1,1,2]`) + zero-state recovery (`#0:n1,#1:n1,#2:n2`) |
| **v3 Multisig `2-of-3` `MultisigClose` (Preprod)** | `2` spend + `1` mint + `1` cert + `1` reward (`#0+#1`) | `5,475 B` | `0.872460` | Down from `0.995420 tADA`; `0` holders, full sweep |
| **v3 Multisig `3-of-5` Spend (Local Scalus VM, inline)** | `2` spend + `1` reward (`5,880,656 mem / 2.06B cpu`) | `10,355 B` | `1.215705` | Down from `11,490 B / 1.423466 tADA / 7.24M mem` |

---

## Roadmap & Ideas for Contributors

- **Hardware / Air-Gapped `.pqtx` QR Signing**: Add animated QR / UR transport for Stage 2 `.pqtx` co-signing envelopes across offline signing devices.
- **Passkey / WebAuthn PRF Keystore**: Wrap the client-side `AES-256-GCM` WOTS+ seed key using WebAuthn PRF hardware-backed keys alongside passphrase encryption.
- **Stateful XMSS / Merkle Trees & Stateless PQC**: Evaluate Merkle-authenticated WOTS+ batch commitments or stateless `SLH-DSA` / future Cardano Plutus builtins to remove strict sequential nonce locking where needed.
- **CIP Standardization**: Draft a Cardano Improvement Proposal (CIP) for standardized post-quantum SCW state datums, `compute_tx_sig_hash`, `.pqtx` multisig envelopes, and wallet discovery.
- **Independent Security Audit**: Formal third-party review of Aiken validators, CBOR canonicalization parity, and key-derivation code prior to any Mainnet deployment.

---

## Security Disclaimer

> **WARNING:** `cardano-prerot-scw` is an **unaudited research and reference implementation** built and tested on **Cardano Preprod**. Do **not** deploy it on Cardano Mainnet or lock real funds without an independent smart-contract and cryptographic audit. Furthermore, WOTS+ is a **one-time signature scheme**: reusing a `(nftPolicyId, nonce)` signature across two different transactions permanently weakens or reveals the underlying one-time chains.

---

## Contributing & Contributors

Contributions, issue reports, and cryptographic reviews are welcome! Please read [`CONTRIBUTING.md`](./CONTRIBUTING.md) before opening a pull request.

| Contributor | Role |
| --- | --- |
| **J Caso** (`@jimcase`) | Creator, Plutus V3 Contracts, TypeScript SDK & PQ Vault dApp |

---

## License

Licensed under the **Apache License, Version 2.0**. See [`LICENSE`](./LICENSE) for the full text.
