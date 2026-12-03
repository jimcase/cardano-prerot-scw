# cardano-prerot-scw

Cardano **Smart Contract Wallet (SCW)** with **hash-committed key pre-rotation**, **direct-to-SPO private mempool support**, and a **live Phase 4 Post-Quantum WOTS+ validator** in **Aiken (Plutus V3)** and **TypeScript (Mesh SDK)**.

---

## 3-Tier Quantum Defense Model

| Tier | Component | Threat Mitigated | Trust / Tradeoff |
| --- | --- | --- | --- |
| **1. Public Pre-Rotation (`wallet.ak`)** | Thread NFT + `blake2b_256(vkh)` + `withdraw-zero` | Keys at rest are never exposed on-chain; each spend enforces forward rotation (`nonce + 1`) | ~20s public mempool window during spend |
| **2. Private SPO Mempool (`PrivateRelaySubmitter`)** | Direct CBOR/Ogmios submission + local Scalus eval + `invalidHereafter` TTL | Eliminates public ~20s mempool exposure without L1 changes | Relies on chosen SPO/conortium relay; latency scales with SPO stake |
| **3. Post-Quantum On-Chain (`wallet_pq.ak`)** | WOTS+ over Blake2b-256 (`n=32, w=16`, 67 chains) + deterministic `compute_tx_sig_hash` | Eliminates Ed25519 completely (immune to mempool & short-reorg quantum attacks) | 2,144-byte signature in `withdraw` redeemer (~2.6M mem / ~0.85B cpu) |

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
│      PqWalletDatum (v2)      │    Script(own_hash) in tx.withdrawals │
└──────────────┬───────────────┴──────────────────┬────────────────────┘
               │                                  │
               └──────────────┬───────────────────┘
                              ▼
         withdraw-zero (reward = 0) runs ONCE per tx
     • v1 (wallet.ak): blake2b_256(revealed_vkh) + extra_signatories
     • v2 (wallet_pq.ak): WOTS+ verify over compute_tx_sig_hash(tx)
     • Enforces Thread NFT returns to same address with nonce + 1
```

### Private SPO Mempool & Zero-Leak Evaluation (`offchain/src/private-submitter.ts`)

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

### Phase 4 WOTS+ Post-Quantum Design (`onchain/lib/prerot/wots.ak` & `validators/wallet_pq.ak`)

- **Parameters**: Winternitz `w = 16`, `n = 32` bytes (Blake2b-256), `len1 = 64` message nibbles + `len2 = 3` checksum nibbles = `67` chains (`2,144`-byte signature).
- **Per-tx Salt**: `derive_tx_salt(nft_policy_id, nonce)` = 16-byte prefix of `blake2b_256(nft_policy_id || uint32BE(nonce))`.
- **Cycle-Free Signing Digest (`compute_tx_sig_hash`)**: Computed strictly over `(nft_policy_id, nonce, fee, sorted inputs, outputs, sorted mint)` — avoiding the circular dependency between `redeemer` and `script_data_hash`. The off-chain `PqPreRotWallet` executes a deterministic 2-pass build (2,144-byte zero placeholder -> sign exact digest -> rebuild with real signature & verify digest invariance).
- **Zero Ed25519 Wallet Keys**: `wallet_pq.ak` requires **0** `extra_signatories` from the wallet itself.

---

## Project Structure

```
cardano-prerot-scw/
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
│       ├── wallet_pq.ak            # v2 WOTS+ post-quantum SCW + 5 unit tests
│       └── ref_lock.ak             # Always-fail Reference Script lock + 1 unit test
└── offchain/
    ├── package.json                # ESM TypeScript library (@meshsdk/core v1.9.2)
    ├── .env.example                # Preprod configuration template
    ├── src/
    │   ├── types.ts                # Core interfaces & config models
    │   ├── crypto.ts               # blake2b_256 digest & PreRotKeyManager (Ed25519 HD)
    │   ├── wots.ts                 # WotsKeyManager, computeTxSigHashFromCbor, PQ codecs
    │   ├── datum.ts                # v1 datum/redeemer Mesh encoders & CBOR decoders
    │   ├── blueprint.ts            # CIP-57 parameterization for v1, v2 & ref_lock
    │   ├── wallet.ts               # PreRotWallet (v1 + Migrate + Reference Script)
    │   ├── pq-wallet.ts            # PqPreRotWallet (v2 WOTS+ 2-pass tx builder)
    │   ├── private-submitter.ts    # PrivateRelaySubmitter + createLocalEvaluator (Scalus)
    │   ├── mock-provider.ts        # In-memory provider for offline tests
    │   └── index.ts                # Public exports
    ├── test/
    │   ├── crypto.test.ts          # Golden blake2b_256 match, HD derivation, signing
    │   ├── datum.test.ts           # Datum/redeemer serialization round-trips
    │   ├── blueprint.test.ts       # Script hashes vs plutus.json & address formats
    │   ├── wallet.test.ts          # v1 Scalus evaluation (init, rotate, ref script, close, migrate)
    │   ├── private-submitter.test.ts # Private SPO HTTP/Ogmios failover, TTL, local eval
    │   └── wots.test.ts            # WOTS+ tamper tests & v2 Scalus VM evaluation
    └── scripts/
        ├── deploy-ref-script.ts       # Phase 3: publish Reference Script on Preprod
        ├── e2e-preprod.ts             # Phase 3: full v1 Preprod E2E lifecycle test
        ├── e2e-preprod-batch-close.ts # Phase 3: multi-asset 8-UTxO batching + Close
        └── e2e-preprod-pq.ts          # Phase 4: live Preprod Migrate + WOTS+ E2E test
```

---

## Build & Test

### On-Chain (Aiken / Plutus V3)

```bash
cd onchain
aiken check
aiken build
```

### Off-Chain (TypeScript + Mesh SDK + Scalus)

```bash
cd offchain
pnpm install
pnpm run typecheck
pnpm run build
pnpm test
```

### Live Preprod E2E Suites

```bash
cd offchain
cp .env.example .env
# Configure BLOCKFROST_API_KEY and funded WALLET_MNEMONIC in offchain/.env

pnpm run preprod:e2e             # Phase 1-3: initWallet, ref_lock, 5x spendAndRotate, rotateOnly, recovery
pnpm run preprod:e2e-batch-close # Phase 3: 1000 PREROT_TEST + 8-UTxO batch spend + full Close
pnpm run preprod:e2e-pq          # Phase 4: wallet_pq setup, atomic Migrate, 2x live WOTS+ spends, recovery
```

---

## Live Cardano Preprod Verification

- **Singleton Thread NFT Policy**: `910fdb30ddc0373233281df50279369efe15a56bff1003d6cdc1245c`
- **v1 Ed25519 SCW**: `addr_test1xqq839pnc2haf9s046e8em6j0vw76x9d24c76twmjnmqzwqq0z2r8s406jtqlt4j0nh4y7caa5v264t3a5kah98kqyuqghjr5v`
- **v2 WOTS+ PQ SCW**: `addr_test1xpklsdl600ryhrxq7t0a83v6f459mg03qvay06n4dhh607tdlqml577xfwxvpukl60ze5ntgtkslzqe6gl482m005lusalxu6m`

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

### Batching & Multi-Asset Benchmark (Preprod, Reference Script)

| Scenario | Script Inputs (`spend` + `withdraw-zero`) | Tx Size | Fee (tADA) | Outcome |
| --- | --- | --- | --- | --- |
| **Single Vault `spendAndRotate`** | 1 Vault + 1 State (`2` spend + `1` withdraw) | — | `0.243324` | Rotates `nonce`, keeps leftover Vault in SCW |
| **8-UTxO Multi-Asset Batch `spendAndRotate`** | 8 Vault + 1 State (`9` spend + `1` withdraw) | `1,419 B` | `0.310600` | Sends `12 tADA + 600 PREROT_TEST`, keeps `400 PREROT_TEST` |
| **Full `Close` (Burn + Deregister)** | 1 Vault + 1 State (`2` spend + `1` withdraw + `1` mint + `1` cert) | `1,298 B` | `0.257772` | `0` SCW UTxOs left, `0` Thread NFT holders, 2 tADA deposit refunded |
