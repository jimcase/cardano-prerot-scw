import { useState } from "react";
import type { Asset, BrowserWallet } from "@meshsdk/core";
import {
  KeyRound,
  Lock,
  Send,
  ShieldAlert,
  ShieldCheck,
  Unlock,
} from "lucide-react";
import {
  PqPreRotWallet,
  WotsKeyManager,
  type PaymentOutput,
} from "@cardano-prerot/scw-offchain/browser";
import {
  createChainProvider,
  createTxSubmitter,
  fetchTipSlot,
  formatAda,
  formatWalletError,
  isProviderConfigured,
  type CollateralStatus,
  type LiveVaultSnapshot,
  type ProviderConfig,
} from "../lib/cardano";
import {
  decryptSeed,
  isValidMnemonic,
  normalizeMnemonic,
  type PendingNonceLock,
  type StoredVaultRecord,
} from "../lib/keystore";

interface SendRotatePanelProps {
  vault: StoredVaultRecord;
  snapshot: LiveVaultSnapshot | null;
  pendingLock: PendingNonceLock | null;
  collateralStatus: CollateralStatus | null;
  providerConfig: ProviderConfig;
  cip30Wallet: BrowserWallet | null;
  cip30Address: string;
  onTxSubmitted: (
    txHash: string,
    message: string,
    lockInfo?: { lockedNonce: number; invalidHereafter?: number }
  ) => void;
}

export function SendRotatePanel({
  vault,
  snapshot,
  pendingLock,
  collateralStatus,
  providerConfig,
  cip30Wallet,
  cip30Address,
  onTxSubmitted,
}: SendRotatePanelProps) {
  const [recipient, setRecipient] = useState(cip30Address);
  const [amountAda, setAmountAda] = useState("2");
  const [selectedTokenUnit, setSelectedTokenUnit] = useState<string>("");
  const [tokenAmount, setTokenAmount] = useState("0");
  const [ttlSlots, setTtlSlots] = useState("600");

  const [passphrase, setPassphrase] = useState("");
  const [manualMnemonic, setManualMnemonic] = useState("");
  const [unlockedMnemonic, setUnlockedMnemonic] = useState<string | null>(null);
  const [unlockErr, setUnlockErr] = useState<string | null>(null);

  const [sending, setSending] = useState(false);
  const [statusLog, setStatusLog] = useState<string | null>(null);
  const [sendErr, setSendErr] = useState<string | null>(null);

  const handleUnlockEncrypted = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!vault.encryptedSeed) return;
    setUnlockErr(null);
    try {
      const mnemonic = await decryptSeed(vault.encryptedSeed, passphrase);
      setUnlockedMnemonic(mnemonic);
      setPassphrase("");
    } catch (err) {
      setUnlockErr(err instanceof Error ? err.message : String(err));
    }
  };

  const handleUseManualSeed = () => {
    setUnlockErr(null);
    const norm = normalizeMnemonic(manualMnemonic);
    if (!isValidMnemonic(norm)) {
      setUnlockErr("Invalid 24-word BIP39 mnemonic phrase.");
      return;
    }
    setUnlockedMnemonic(norm);
    setManualMnemonic("");
  };

  const handleSendAndRotate = async (e: React.FormEvent) => {
    e.preventDefault();
    if (pendingLock) {
      setSendErr(
        `Nonce #${pendingLock.lockedNonce} is locked awaiting confirmation of tx ${pendingLock.txHash.slice(0, 12)}... Wait for block confirmation before signing again.`
      );
      return;
    }
    if (!unlockedMnemonic) {
      setSendErr("Unlock or enter the Vault's WOTS+ mnemonic first.");
      return;
    }
    if (!cip30Wallet) {
      setSendErr(
        "Connect a CIP-30 wallet to supply >= 5 tADA Plutus collateral (zero Vault keys leave your browser)."
      );
      return;
    }
    if (collateralStatus && !collateralStatus.ok) {
      setSendErr(collateralStatus.message);
      return;
    }
    if (!isProviderConfigured(providerConfig)) {
      setSendErr("Configure a Preprod provider in Network Settings first.");
      return;
    }
    const target = recipient.trim() || cip30Address;
    if (!target.startsWith("addr_test1")) {
      setSendErr("Enter a valid Cardano Preprod address (addr_test1...).");
      return;
    }

    const adaFloat = Number(amountAda);
    if (!Number.isFinite(adaFloat) || adaFloat < 1.2) {
      setSendErr("Enter an ADA amount of at least 1.2 tADA.");
      return;
    }

    setSendErr(null);
    setSending(true);
    setStatusLog("Fetching Preprod tip slot & syncing Vault UTxOs...");

    try {
      const provider = createChainProvider(providerConfig);
      const submitter = createTxSubmitter(providerConfig, cip30Wallet);
      const tipSlot = await fetchTipSlot(providerConfig);
      const offset = Math.max(60, Number.parseInt(ttlSlots, 10) || 600);
      const invalidHereafter = tipSlot + offset;

      const assets: Asset[] = [
        {
          unit: "lovelace",
          quantity: Math.round(adaFloat * 1_000_000).toString(),
        },
      ];
      if (selectedTokenUnit && BigInt(tokenAmount || "0") > 0n) {
        assets.push({
          unit: selectedTokenUnit,
          quantity: BigInt(tokenAmount).toString(),
        });
      }

      const outputs: PaymentOutput[] = [{ address: target, assets }];
      const wotsKeys = new WotsKeyManager(unlockedMnemonic);

      setStatusLog(
        "Building 2-pass deterministic WOTS+ tx (signing 32B digest + local Scalus ExUnits fit)..."
      );

      const pqWallet = new PqPreRotWallet(wotsKeys, vault.config, {
        fetcher: provider,
        submitter,
        useLocalEvaluator: true,
        network: "preprod",
        fundingWallet: cip30Wallet,
        submit: true,
      });

      const res = await pqWallet.spendAndRotate(outputs, { invalidHereafter });
      if (!res.txHash) {
        throw new Error("Transaction built but did not return a txHash.");
      }

      const usedNonce = snapshot?.datum.nonce ?? 0;
      onTxSubmitted(
        res.txHash,
        `Post-Quantum WOTS+ Spend & Rotate (nonce ${usedNonce} -> ${usedNonce + 1}) submitted`,
        { lockedNonce: usedNonce, invalidHereafter }
      );
      setStatusLog(null);
    } catch (err) {
      setSendErr(formatWalletError(err));
      setStatusLog(null);
    } finally {
      setSending(false);
    }
  };

  return (
    <div className="grid gap-6 lg:grid-cols-5">
      <div className="space-y-4 lg:col-span-3">
        {/* WOTS+ Signer Unlock Card */}
        <div className="rounded-2xl border border-slate-800 bg-slate-900/70 p-5">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-2 text-sm font-semibold text-slate-100">
              {unlockedMnemonic ? (
                <Unlock className="h-4 w-4 text-emerald-400" />
              ) : (
                <Lock className="h-4 w-4 text-amber-400" />
              )}
              <span>
                {unlockedMnemonic
                  ? "WOTS+ Signer Unlocked (In Memory)"
                  : "Step 1 · Unlock WOTS+ Signing Seed"}
              </span>
            </div>
            {unlockedMnemonic && (
              <button
                type="button"
                onClick={() => setUnlockedMnemonic(null)}
                className="rounded-md border border-slate-700 px-2.5 py-1 text-[11px] font-medium text-slate-300 hover:bg-slate-800"
              >
                Lock Seed
              </button>
            )}
          </div>

          {!unlockedMnemonic && (
            <div className="mt-4 space-y-4">
              {vault.encryptedSeed ? (
                <form
                  onSubmit={(e) => void handleUnlockEncrypted(e)}
                  className="flex flex-col gap-2.5 sm:flex-row"
                >
                  <input
                    type="password"
                    value={passphrase}
                    onChange={(e) => setPassphrase(e.target.value)}
                    placeholder="Enter AES-GCM vault passphrase..."
                    className="flex-1 rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-100 placeholder:text-slate-600 focus:border-cyan-500 focus:outline-none"
                  />
                  <button
                    type="submit"
                    className="inline-flex items-center justify-center gap-1.5 rounded-lg bg-emerald-500 px-4 py-2 text-xs font-semibold text-slate-950 hover:bg-emerald-400"
                  >
                    <KeyRound className="h-3.5 w-3.5" />
                    Unlock Keystore
                  </button>
                </form>
              ) : (
                <div className="space-y-2.5">
                  <p className="text-xs text-slate-400">
                    This Vault is loaded in read-only mode (no encrypted keystore saved locally). Paste its 24-word WOTS+ mnemonic in memory to authorize a spend:
                  </p>
                  <textarea
                    rows={2}
                    value={manualMnemonic}
                    onChange={(e) => setManualMnemonic(e.target.value)}
                    placeholder="word1 word2 ... word24"
                    className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-xs text-slate-100 placeholder:text-slate-600 focus:border-cyan-500 focus:outline-none"
                  />
                  <button
                    type="button"
                    onClick={handleUseManualSeed}
                    className="rounded-lg bg-slate-800 px-3.5 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-700"
                  >
                    Load Seed Into Session
                  </button>
                </div>
              )}

              {unlockErr && (
                <div className="rounded-lg border border-rose-500/35 bg-rose-500/10 px-3 py-2 text-xs text-rose-200">
                  {unlockErr}
                </div>
              )}
            </div>
          )}
        </div>

        {/* Send & Rotate Transaction Form */}
        <form
          onSubmit={(e) => void handleSendAndRotate(e)}
          className="rounded-2xl border border-slate-800 bg-slate-900/70 p-5"
        >
          <div className="flex items-center gap-2 text-sm font-semibold text-slate-100">
            <Send className="h-4 w-4 text-cyan-400" />
            <span>Step 2 · Build &amp; Sign Post-Quantum Spend</span>
          </div>

          <div className="mt-4 space-y-4">
            <div>
              <div className="flex items-center justify-between">
                <label className="text-xs font-medium text-slate-300">
                  Recipient Preprod Address
                </label>
                {cip30Address && (
                  <button
                    type="button"
                    onClick={() => setRecipient(cip30Address)}
                    className="text-[11px] text-cyan-400 hover:text-cyan-300"
                  >
                    Use Connected Wallet
                  </button>
                )}
              </div>
              <input
                type="text"
                value={recipient}
                onChange={(e) => setRecipient(e.target.value)}
                placeholder="addr_test1..."
                className="mt-1.5 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-xs text-slate-100 placeholder:text-slate-600 focus:border-cyan-500 focus:outline-none"
              />
            </div>

            <div className="grid gap-4 sm:grid-cols-2">
              <div>
                <div className="flex items-center justify-between">
                  <label className="text-xs font-medium text-slate-300">
                    Amount (tADA)
                  </label>
                  {snapshot && (
                    <span className="text-[11px] text-slate-400">
                      Avail: {formatAda(snapshot.totalVaultLovelace, 2)} tADA
                    </span>
                  )}
                </div>
                <input
                  type="number"
                  step="0.1"
                  min="1.2"
                  value={amountAda}
                  onChange={(e) => setAmountAda(e.target.value)}
                  className="mt-1.5 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-sm text-slate-100 focus:border-cyan-500 focus:outline-none"
                />
              </div>

              <div>
                <label className="block text-xs font-medium text-slate-300">
                  Strict TTL Offset (slots from tip)
                </label>
                <input
                  type="number"
                  min="60"
                  step="60"
                  value={ttlSlots}
                  onChange={(e) => setTtlSlots(e.target.value)}
                  className="mt-1.5 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-sm text-slate-100 focus:border-cyan-500 focus:outline-none"
                />
              </div>
            </div>

            {snapshot && snapshot.nativeAssets.length > 0 && (
              <div className="grid gap-4 sm:grid-cols-2">
                <div>
                  <label className="block text-xs font-medium text-slate-300">
                    Optional Native Token
                  </label>
                  <select
                    value={selectedTokenUnit}
                    onChange={(e) => setSelectedTokenUnit(e.target.value)}
                    className="mt-1.5 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-100 focus:border-cyan-500 focus:outline-none"
                  >
                    <option value="">None (ADA only)</option>
                    {snapshot.nativeAssets.map((a) => (
                      <option key={a.unit} value={a.unit}>
                        {a.assetNameDisplay} (avail: {a.quantity.toString()})
                      </option>
                    ))}
                  </select>
                </div>
                <div>
                  <label className="block text-xs font-medium text-slate-300">
                    Token Quantity
                  </label>
                  <input
                    type="number"
                    min="0"
                    value={tokenAmount}
                    onChange={(e) => setTokenAmount(e.target.value)}
                    disabled={!selectedTokenUnit}
                    className="mt-1.5 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-sm text-slate-100 disabled:opacity-40 focus:border-cyan-500 focus:outline-none"
                  />
                </div>
              </div>
            )}

            {statusLog && (
              <div className="rounded-lg border border-cyan-500/30 bg-cyan-500/10 px-3 py-2 text-xs text-cyan-200">
                {statusLog}
              </div>
            )}
            {sendErr && (
              <div className="rounded-lg border border-rose-500/35 bg-rose-500/10 px-3 py-2 text-xs text-rose-200">
                {sendErr}
              </div>
            )}

            {pendingLock && (
              <div className="rounded-lg border border-amber-500/35 bg-amber-500/10 px-3 py-2 text-xs text-amber-200">
                WOTS+ Nonce #{pendingLock.lockedNonce} is locked while pending tx{" "}
                <span className="font-mono">{pendingLock.txHash.slice(0, 12)}...</span>{" "}
                awaits block confirmation.
              </div>
            )}

            <button
              type="submit"
              disabled={sending || !unlockedMnemonic || Boolean(pendingLock)}
              className="flex w-full items-center justify-center gap-2 rounded-xl bg-cyan-500 px-4 py-3 text-xs font-semibold text-slate-950 shadow-sm shadow-cyan-500/20 transition hover:bg-cyan-400 disabled:cursor-not-allowed disabled:opacity-50"
            >
              <Send className="h-3.5 w-3.5" />
              {pendingLock
                ? `Nonce #${pendingLock.lockedNonce} Locked (Tx Pending)`
                : sending
                  ? "Signing WOTS+ & Evaluating Locally..."
                  : "Sign with WOTS+ & Rotate Nonce"}
            </button>
          </div>
        </form>
      </div>

      {/* Cryptographic Guarantees Sidebar */}
      <div className="space-y-4 lg:col-span-2">
        <div className="rounded-2xl border border-emerald-500/25 bg-emerald-500/5 p-5">
          <div className="flex items-center gap-2 text-sm font-semibold text-emerald-300">
            <ShieldCheck className="h-4 w-4" />
            <span>Quantum Security Properties</span>
          </div>
          <ul className="mt-3 space-y-2.5 text-xs leading-relaxed text-slate-300">
            <li>
              <strong className="text-slate-100">0 Ed25519 Vault Keys:</strong>{" "}
              <code className="text-emerald-300">wallet_pq.ak</code> ignores{" "}
              <code className="text-slate-200">extra_signatories</code> for Vault authorization — even intercepting the public mempool exposes zero Ed25519 keys for the Vault.
            </li>
            <li>
              <strong className="text-slate-100">One-Time Winternitz Chain (67 x 32B):</strong>{" "}
              Every spend consumes nonce{" "}
              <span className="font-mono text-emerald-300">
                #{snapshot?.datum.nonce ?? "?"}
              </span>{" "}
              and commits <code className="text-slate-200">next_pk_root</code> for{" "}
              <span className="font-mono text-emerald-300">
                #{(snapshot?.datum.nonce ?? 0) + 1}
              </span>
              .
            </li>
            <li>
              <strong className="text-slate-100">Hardened Digest:</strong> Binds{" "}
              <code className="text-slate-200">fee</code>, <code className="text-slate-200">inputs</code>,{" "}
              <code className="text-slate-200">outputs</code>, <code className="text-slate-200">mint</code>,{" "}
              <code className="text-slate-200">validity_range</code>,{" "}
              <code className="text-slate-200">withdrawals</code>, and{" "}
              <code className="text-slate-200">certificates</code>.
            </li>
            <li>
              <strong className="text-slate-100">Tight Plutus V3 Budget:</strong> Auto-fitted via local Scalus WASM (~0.58–0.62 tADA total fee with Reference Script).
            </li>
          </ul>
        </div>

        <div className="rounded-2xl border border-slate-800 bg-slate-900/60 p-5">
          <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-slate-400">
            <ShieldAlert className="h-3.5 w-3.5 text-cyan-400" />
            <span>Role of Your CIP-30 Wallet</span>
          </div>
          <p className="mt-2 text-xs leading-relaxed text-slate-400">
            Lace / Eternl / Vespr is only asked to supply Plutus collateral (via a partial witness signature). It never sees or stores the Vault&apos;s WOTS+ seed and cannot authorize spends without the WOTS+ signature.
          </p>
        </div>
      </div>
    </div>
  );
}
