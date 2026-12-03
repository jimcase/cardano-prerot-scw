# Contributing to `cardano-prerot-scw`

Thank you for your interest in contributing to **cardano-prerot-scw**! This guide documents the toolchain, cross-package build pipeline, cryptographic invariants, testing expectations, and security rules for working safely on the repository.

---

## 1. Toolchain & Prerequisites

| Component | Required / Tested Version | Notes |
| --- | --- | --- |
| **Aiken** | `v1.1.23` | Compiles Plutus V3 validators (`onchain/aiken.toml`, `aiken-lang/stdlib v3.1.0`) |
| **Node.js** | `>= 20` (tested `v24.14.1`) | Runs the TypeScript SDK, Scalus local VM evaluator, and Vite build |
| **pnpm** | `>= 9` (tested `v10.30.1`) | Package manager for `offchain/` and `web/` |
| **Blockfrost API Key** | Preprod network | Optional for offline unit/Scalus tests; required for live Preprod E2E and `web/` |
| **CIP-30 Browser Wallet** | Eternl, Lace, Vespr | Required on Preprod (`>= 5 tADA` collateral) when testing interactive `web/` signing |

---

## 2. Cross-Package Build Pipeline (Important)

The repository has three tightly linked layers: `onchain/` -> `offchain/` -> `web/`.

If you edit **any `.ak` file under `onchain/`**, you must propagate the updated CIP-57 blueprint (`onchain/plutus.json`) across all downstream packages in this exact order:

```bash
# 1. Verify and rebuild Plutus V3 validators
cd onchain
aiken check
aiken build

# 2. Sync onchain/plutus.json into offchain/src/bundled-blueprint.ts and rebuild SDK
cd ../offchain
pnpm run sync:blueprint
pnpm run typecheck
pnpm run build
pnpm test

# 3. Hardened backend proxy checks
cd ../server
pnpm run typecheck && pnpm run build && pnpm test

# 4. Rebuild and verify deterministic SRI/CSP frontend bundle (web/ consumes @cardano-prerot/scw-offchain via file:../offchain)
cd ../web
pnpm run typecheck
pnpm run build:reproducible
```

> **Note:** If you modify package `exports` or add dependencies in `offchain/package.json`, run `pnpm install` inside `web/` so Vite and TypeScript resolve the updated package layout.

---

## 3. Cryptographic & Protocol Invariants

Before modifying validators, serializers, or transaction builders, keep these invariants intact:

1. **Byte-for-Byte Digest Parity (`compute_tx_sig_hash`)**
   - `compute_tx_sig_hash` in [`onchain/lib/prerot/wots.ak`](./onchain/lib/prerot/wots.ak) and `computeTxSigHashFromCbor` in [`offchain/src/wots.ts`](./offchain/src/wots.ts) **must** serialize and hash the exact same fields in the exact same order (`nft_policy_id`, `nonce`, `fee`, sorted inputs, outputs, sorted mint, validity range, sorted withdrawals, certificates).
   - Any divergence will pass Aiken or JS unit tests in isolation while failing on Scalus Plutus V3 and Preprod.
2. **WOTS+ One-Time Signature Safety**
   - Every single-sig WOTS+ key derived at `(nftPolicyId, nonce)` and every multisig cosigner key derived at `(nftPolicyId, signerIndex, signerNonce)` is **strictly single-use**. Never reuse a nonce, and preserve `PendingNonceLock` safeguards in `web/` whenever adding new transaction-submitting flows.
3. **Script Hash Stability**
   - Any change to `onchain/validators/` changes the parameterized script hashes, payment credentials, and stake addresses. Update any affected fixtures or tests and add both Aiken unit tests and Scalus Vitest tests covering every new redeemer or failure branch.
4. **Deterministic 2-Pass Build, `.pqtx` Pinning & Tight `ExUnits`**
   - `PqPreRotWallet` computes a deterministic zeroed 2,144-byte placeholder pass, signs the exact tx digest, rebuilds with the real WOTS+ signature, verifies digest invariance, and tightens execution budgets via `createFixedBudgetEvaluator` + Scalus. Never bypass the digest invariance check.
   - `MultisigPqWallet` freezes Stage 1 proposals via `freezeProposal` with `computeMultisigRewardBudget(M)` and a pinned `+2,500` lovelace `setFee` margin so `assembleAndSubmit` stays digest-invariant across distinct CIP-30 collateral owners.

---

## 4. Testing Requirements Before Opening a PR

All pull requests **must** pass all offline suites cleanly with zero warnings or skipped assertions:

```bash
# 1. On-chain Aiken suite (46/46 checks, 0 warnings)
cd onchain && aiken check

# 2. Off-chain SDK + local Scalus Plutus V3 VM suite (7 files, 25/25 tests)
cd ../offchain && pnpm run typecheck && pnpm run build && pnpm test

# 3. Backend proxy unit suite (5/5 tests)
cd ../server && pnpm run typecheck && pnpm run build && pnpm test

# 4. Web frontend TypeScript & Reproducible SRI/CSP production build
cd ../web && pnpm run typecheck && pnpm run build:reproducible
```

### Live Preprod E2E Verification

When changing validators, datum/redeemer codecs, staking certificates, or transaction builders:

1. Copy `offchain/.env.example` to `offchain/.env` and fund a **disposable Preprod wallet** via the Cardano Preprod Faucet.
2. Run the relevant `preprod:e2e*` script(s) documented in [`README.md`](./README.md#live-cardano-preprod-e2e-suites).
3. Ensure every test vault is cleanly terminated with `closeWallet()` / `PqClose` / `MultisigClose` so Thread NFTs are burned and tADA is swept back.
4. Never test with a wallet containing Mainnet funds or personal/production secrets.

---

## 5. Security, Secrets & Responsible Disclosure

- **Never commit secrets or local state**: `.env`, `offchain/.env`, `web/.env`, `web/.env.local`, `server/.env`, `wallet-config.json`, `wallet-pq-config.json`, mnemonics, and Blockfrost API keys are gitignored and must never appear in commits, PR descriptions, screenshots, or logs. Never embed an operator `BLOCKFROST_API_KEY` into `web/dist/`.
- **Browser Keystore Hygiene**: Never persist unencrypted seed phrases or private keys in `localStorage`/`sessionStorage`, and maintain the explicit rejection of plaintext seed fields in `parseImportedVaultJson` ([`web/src/lib/keystore.ts`](./web/src/lib/keystore.ts)).
- **Reporting Vulnerabilities**: If you discover a cryptographic flaw, Plutus V3 validator bypass, or key-leak bug, **do not open a public issue or PR with exploit details**. Contact the repository maintainer privately (`@jimcase`) with reproduction steps and affected commit hash so a fix can be coordinated before disclosure.

---

## 6. Pull Request Checklist

- [ ] Changes stay focused on a single concern with clear commit messages.
- [ ] If `onchain/` changed, `offchain/src/bundled-blueprint.ts` was regenerated via `pnpm run sync:blueprint`.
- [ ] `aiken check`, `offchain` (`typecheck`, `build`, `test`), and `web` (`typecheck`, `build`) all pass after the final edit.
- [ ] Relevant Preprod tx hashes (for on-chain/SDK changes) or browser verification notes (for `web/` UI changes) are included in the PR description.
- [ ] `git diff --cached` contains zero API keys, mnemonics, or local config files.
- [ ] Documentation in `README.md` is updated if scripts, exports, or architecture changed.
