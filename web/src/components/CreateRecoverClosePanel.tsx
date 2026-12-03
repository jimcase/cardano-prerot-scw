import { useState } from "react";
import type { BrowserWallet } from "@meshsdk/core";
import {
  Check,
  Copy,
  Flame,
  PlusCircle,
  RefreshCcw,
  SearchCheck,
  ShieldAlert,
} from "lucide-react";
import {
  PqPreRotWallet,
  WotsKeyManager,
  derivePqWalletScripts,
} from "@cardano-prerot/scw-offchain/browser";
import {
  createChainProvider,
  createTxSubmitter,
  fetchTipSlot,
  formatWalletError,
  isProviderConfigured,
  type CollateralStatus,
  type LiveVaultSnapshot,
  type ProviderConfig,
} from "../lib/cardano";
import {
  decryptSeed,
  encryptSeed,
  generateWotsMnemonic,
  isValidMnemonic,
  normalizeMnemonic,
  type PendingNonceLock,
  type StoredVaultRecord,
} from "../lib/keystore";

interface CreateRecoverClosePanelProps {
  activeVault: StoredVaultRecord;
  snapshot: LiveVaultSnapshot | null;
  pendingLock: PendingNonceLock | null;
  collateralStatus: CollateralStatus | null;
  providerConfig: ProviderConfig;
  cip30Wallet: BrowserWallet | null;
  cip30Address: string;
  onVaultCreatedOrRecovered: (
    record: StoredVaultRecord,
    statusMessage?: string
  ) => void;
  onTxSubmitted: (
    txHash: string,
    message: string,
    lockInfo?: { lockedNonce: number; invalidHereafter?: number }
  ) => void;
}

export function CreateRecoverClosePanel({
  activeVault,
  snapshot,
  pendingLock,
  collateralStatus,
  providerConfig,
  cip30Wallet,
  cip30Address,
  onVaultCreatedOrRecovered,
  onTxSubmitted,
}: CreateRecoverClosePanelProps) {
  const [subTab, setSubTab] = useState<"create" | "recover" | "close">("create");

  // Create state
  const [label, setLabel] = useState("My PQ Safe Vault");
  const [createMnemonic, setCreateMnemonic] = useState(() =>
    generateWotsMnemonic()
  );
  const [backedUp, setBackedUp] = useState(false);
  const [copiedSeed, setCopiedSeed] = useState(false);
  const [createPassphrase, setCreatePassphrase] = useState("");
  const [initialDepositAda, setInitialDepositAda] = useState("10");
  const [refMode, setRefMode] = useState<"immutable" | "owner">("immutable");
  const [creating, setCreating] = useState(false);
  const [createErr, setCreateErr] = useState<string | null>(null);

  // Recover state
  const [recoverPolicyId, setRecoverPolicyId] = useState("");
  const [recoverLabel, setRecoverLabel] = useState("Recovered PQ Vault");
  const [recoverMnemonic, setRecoverMnemonic] = useState("");
  const [recoverPassphrase, setRecoverPassphrase] = useState("");
  const [recovering, setRecovering] = useState(false);
  const [recoverErr, setRecoverErr] = useState<string | null>(null);

  // Close state
  const [closeDest, setCloseDest] = useState(cip30Address);
  const [closePassphrase, setClosePassphrase] = useState("");
  const [closeManualSeed, setCloseManualSeed] = useState("");
  const [closeNftScriptCbor, setCloseNftScriptCbor] = useState(
    activeVault.config.threadNftScriptCbor ?? ""
  );
  const [closing, setClosing] = useState(false);
  const [closeErr, setCloseErr] = useState<string | null>(null);

  const handleCopySeed = async () => {
    await navigator.clipboard.writeText(createMnemonic);
    setCopiedSeed(true);
    setTimeout(() => setCopiedSeed(false), 1800);
  };

  const handleCreateVault = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!cip30Wallet) {
      setCreateErr(
        "Connect a CIP-30 wallet (Lace, Eternl, Vespr...) to fund the Thread NFT mint and Reference Script."
      );
      return;
    }
    if (!isProviderConfigured(providerConfig)) {
      setCreateErr("Configure a Preprod provider in Network Settings first.");
      return;
    }
    const normSeed = normalizeMnemonic(createMnemonic);
    if (!isValidMnemonic(normSeed)) {
      setCreateErr("Invalid 24-word BIP39 mnemonic.");
      return;
    }
    if (!backedUp) {
      setCreateErr("Confirm that you have backed up your 24-word WOTS+ seed.");
      return;
    }
    if (createPassphrase.length < 6) {
      setCreateErr("Enter a passphrase (min 6 chars) to encrypt the local keystore.");
      return;
    }

    const adaFloat = Number(initialDepositAda || "0");
    if (!Number.isFinite(adaFloat) || adaFloat < 0) {
      setCreateErr("Initial deposit must be >= 0 tADA.");
      return;
    }

    setCreateErr(null);
    setCreating(true);
    try {
      const provider = createChainProvider(providerConfig);
      const submitter = createTxSubmitter(providerConfig, cip30Wallet);
      const wotsKeys = new WotsKeyManager(normSeed);
      const encryptedSeed = await encryptSeed(normSeed, createPassphrase);

      const res = await PqPreRotWallet.initVault({
        wotsKeys,
        fundingWallet: cip30Wallet,
        fetcher: provider,
        submitter,
        useLocalEvaluator: true,
        network: "preprod",
        networkId: 0,
        refScriptMode: refMode,
        initialVaultLovelace:
          adaFloat > 0 ? Math.round(adaFloat * 1_000_000).toString() : undefined,
        submit: true,
      });

      const record: StoredVaultRecord = {
        id: `vault-${res.config.nftPolicyId.slice(0, 12)}`,
        label: label.trim() || "PQ Safe Vault",
        createdAt: new Date().toISOString(),
        config: res.config,
        encryptedSeed,
      };
      onVaultCreatedOrRecovered(record);
      onTxSubmitted(
        res.txHash!,
        `PQ Vault deployed on Preprod (Thread NFT ${res.config.nftPolicyId.slice(0, 10)}...)`
      );
      setCreatePassphrase("");
    } catch (err) {
      setCreateErr(formatWalletError(err));
    } finally {
      setCreating(false);
    }
  };

  const handleRecoverVault = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!isProviderConfigured(providerConfig)) {
      setRecoverErr("Configure a Preprod provider in Network Settings first.");
      return;
    }
    const policy = recoverPolicyId.trim().toLowerCase();
    if (!/^[0-9a-f]{56}$/.test(policy)) {
      setRecoverErr("Thread NFT Policy ID must be a 56-character hex string.");
      return;
    }
    const normSeed = normalizeMnemonic(recoverMnemonic);
    if (!isValidMnemonic(normSeed)) {
      setRecoverErr("Invalid 24-word BIP39 mnemonic.");
      return;
    }

    setRecoverErr(null);
    setRecovering(true);
    try {
      const provider = createChainProvider(providerConfig);
      const cfg = derivePqWalletScripts(policy, 0);
      const wotsKeys = new WotsKeyManager(normSeed);
      const pqWallet = new PqPreRotWallet(wotsKeys, cfg, {
        fetcher: provider,
        network: "preprod",
      });
      const recovery = await pqWallet.recoverFromSeed();
      const encryptedSeed =
        recoverPassphrase.length >= 6
          ? await encryptSeed(normSeed, recoverPassphrase)
          : undefined;

      const record: StoredVaultRecord = {
        id: `vault-${policy.slice(0, 12)}`,
        label:
          recoverLabel.trim() || `PQ Vault (${policy.slice(0, 8)}...)`,
        createdAt: new Date().toISOString(),
        config: cfg,
        encryptedSeed,
      };
      onVaultCreatedOrRecovered(
        record,
        `Recovered PQ Vault cleanly at on-chain nonce #${recovery.recoveredKey.nonce}!`
      );
      setRecoverErr(null);
      setRecoverMnemonic("");
      setRecoverPassphrase("");
    } catch (err) {
      setRecoverErr(formatWalletError(err));
    } finally {
      setRecovering(false);
    }
  };

  const handleCloseVault = async (e: React.FormEvent) => {
    e.preventDefault();
    if (pendingLock) {
      setCloseErr(
        `Nonce #${pendingLock.lockedNonce} is locked awaiting confirmation of tx ${pendingLock.txHash.slice(0, 12)}...`
      );
      return;
    }
    if (!cip30Wallet) {
      setCloseErr("Connect a CIP-30 wallet for >= 5 tADA Plutus collateral.");
      return;
    }
    if (collateralStatus && !collateralStatus.ok) {
      setCloseErr(collateralStatus.message);
      return;
    }
    if (!isProviderConfigured(providerConfig)) {
      setCloseErr("Configure a Preprod provider in Network Settings first.");
      return;
    }
    const dest = closeDest.trim() || cip30Address;
    if (!dest.startsWith("addr_test1")) {
      setCloseErr("Enter a valid Preprod destination address.");
      return;
    }
    const nftScript =
      closeNftScriptCbor.trim() ||
      activeVault.config.threadNftScriptCbor ||
      "";
    if (!nftScript) {
      setCloseErr(
        "Thread NFT script CBOR is missing (automatically stored when created via 1-tx initVault, or enter it here)."
      );
      return;
    }

    setCloseErr(null);
    setClosing(true);
    try {
      const mnemonic = activeVault.encryptedSeed
        ? await decryptSeed(activeVault.encryptedSeed, closePassphrase)
        : normalizeMnemonic(closeManualSeed);

      if (!isValidMnemonic(mnemonic)) {
        throw new Error("Invalid 24-word WOTS+ mnemonic.");
      }

      const provider = createChainProvider(providerConfig);
      const submitter = createTxSubmitter(providerConfig, cip30Wallet);
      const tipSlot = await fetchTipSlot(providerConfig);
      const wotsKeys = new WotsKeyManager(mnemonic);
      const pqWallet = new PqPreRotWallet(wotsKeys, activeVault.config, {
        fetcher: provider,
        submitter,
        useLocalEvaluator: true,
        network: "preprod",
        fundingWallet: cip30Wallet,
        submit: true,
      });

      const invalidHereafter = tipSlot + 600;
      const res = await pqWallet.closeWallet(dest, nftScript, {
        invalidHereafter,
      });
      const usedNonce = snapshot?.datum.nonce ?? 0;
      onTxSubmitted(
        res.txHash!,
        "PQ Vault closed: Thread NFT burned & full balance swept",
        { lockedNonce: usedNonce, invalidHereafter }
      );
    } catch (err) {
      setCloseErr(formatWalletError(err));
    } finally {
      setClosing(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap gap-2 border-b border-slate-800 pb-3">
        <button
          type="button"
          onClick={() => setSubTab("create")}
          className={`inline-flex items-center gap-1.5 rounded-lg px-3.5 py-2 text-xs font-medium transition ${
            subTab === "create"
              ? "bg-cyan-500/15 text-cyan-300 ring-1 ring-cyan-500/40"
              : "text-slate-400 hover:bg-slate-900 hover:text-slate-200"
          }`}
        >
          <PlusCircle className="h-3.5 w-3.5" />
          Deploy New PQ Vault (1-Tx)
        </button>
        <button
          type="button"
          onClick={() => setSubTab("recover")}
          className={`inline-flex items-center gap-1.5 rounded-lg px-3.5 py-2 text-xs font-medium transition ${
            subTab === "recover"
              ? "bg-emerald-500/15 text-emerald-300 ring-1 ring-emerald-500/40"
              : "text-slate-400 hover:bg-slate-900 hover:text-slate-200"
          }`}
        >
          <SearchCheck className="h-3.5 w-3.5" />
          Zero-State Seed Recovery
        </button>
        <button
          type="button"
          onClick={() => setSubTab("close")}
          className={`inline-flex items-center gap-1.5 rounded-lg px-3.5 py-2 text-xs font-medium transition ${
            subTab === "close"
              ? "bg-rose-500/15 text-rose-300 ring-1 ring-rose-500/40"
              : "text-slate-400 hover:bg-slate-900 hover:text-slate-200"
          }`}
        >
          <Flame className="h-3.5 w-3.5" />
          Close &amp; Sweep Active Vault
        </button>
      </div>

      {subTab === "create" && (
        <form
          onSubmit={(e) => void handleCreateVault(e)}
          className="grid gap-6 lg:grid-cols-5"
        >
          <div className="space-y-4 rounded-2xl border border-slate-800 bg-slate-900/70 p-5 lg:col-span-3">
            <h2 className="text-sm font-semibold text-slate-100">
              1-Transaction Safe Deployment (<code className="text-cyan-300">PqPreRotWallet.initVault</code>)
            </h2>

            <div>
              <label className="block text-xs font-medium text-slate-300">
                Vault Label
              </label>
              <input
                type="text"
                value={label}
                onChange={(e) => setLabel(e.target.value)}
                className="mt-1.5 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-100 focus:border-cyan-500 focus:outline-none"
              />
            </div>

            <div>
              <div className="flex items-center justify-between">
                <label className="text-xs font-medium text-slate-300">
                  24-Word Post-Quantum WOTS+ Seed (Client-Side Only)
                </label>
                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    onClick={() => void handleCopySeed()}
                    className="inline-flex items-center gap-1 text-[11px] text-slate-300 hover:text-cyan-300"
                  >
                    {copiedSeed ? (
                      <>
                        <Check className="h-3 w-3 text-emerald-400" />
                        Copied
                      </>
                    ) : (
                      <>
                        <Copy className="h-3 w-3" />
                        Copy
                      </>
                    )}
                  </button>
                  <button
                    type="button"
                    onClick={() => {
                      setCreateMnemonic(generateWotsMnemonic());
                      setBackedUp(false);
                    }}
                    className="inline-flex items-center gap-1 text-[11px] text-cyan-400 hover:text-cyan-300"
                  >
                    <RefreshCcw className="h-3 w-3" />
                    Regenerate
                  </button>
                </div>
              </div>
              <textarea
                rows={3}
                value={createMnemonic}
                onChange={(e) => setCreateMnemonic(e.target.value)}
                className="mt-1.5 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-xs text-emerald-300 focus:border-cyan-500 focus:outline-none"
              />
              <label className="mt-2 flex items-center gap-2 text-xs text-slate-300">
                <input
                  type="checkbox"
                  checked={backedUp}
                  onChange={(e) => setBackedUp(e.target.checked)}
                  className="rounded border-slate-600 bg-slate-900 accent-cyan-500"
                />
                <span>
                  I saved this 24-word WOTS+ seed offline (not recoverable without it).
                </span>
              </label>
            </div>

            <div className="grid gap-4 sm:grid-cols-2">
              <div>
                <label className="block text-xs font-medium text-slate-300">
                  Browser Keystore Passphrase (AES-256-GCM)
                </label>
                <input
                  type="password"
                  value={createPassphrase}
                  onChange={(e) => setCreatePassphrase(e.target.value)}
                  placeholder="Min 6 characters"
                  className="mt-1.5 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-100 placeholder:text-slate-600 focus:border-cyan-500 focus:outline-none"
                />
              </div>

              <div>
                <label className="block text-xs font-medium text-slate-300">
                  Initial Vault Deposit (tADA)
                </label>
                <input
                  type="number"
                  min="0"
                  step="1"
                  value={initialDepositAda}
                  onChange={(e) => setInitialDepositAda(e.target.value)}
                  className="mt-1.5 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-xs text-slate-100 focus:border-cyan-500 focus:outline-none"
                />
              </div>
            </div>

            <div>
              <label className="block text-xs font-medium text-slate-300">
                Reference Script Storage (~35 tADA Min-UTxO)
              </label>
              <div className="mt-1.5 grid gap-2 sm:grid-cols-2">
                <button
                  type="button"
                  onClick={() => setRefMode("immutable")}
                  className={`rounded-xl border p-3 text-left text-xs transition ${
                    refMode === "immutable"
                      ? "border-cyan-500/50 bg-cyan-500/10 text-slate-100"
                      : "border-slate-800 bg-slate-950/60 text-slate-400"
                  }`}
                >
                  <div className="font-semibold">Immutable (<code className="text-cyan-300">ref_lock</code>)</div>
                  <div className="mt-0.5 text-[11px] text-slate-400">
                    Locked forever so Reference Script can never be spent or broken.
                  </div>
                </button>
                <button
                  type="button"
                  onClick={() => setRefMode("owner")}
                  className={`rounded-xl border p-3 text-left text-xs transition ${
                    refMode === "owner"
                      ? "border-cyan-500/50 bg-cyan-500/10 text-slate-100"
                      : "border-slate-800 bg-slate-950/60 text-slate-400"
                  }`}
                >
                  <div className="font-semibold">Owner Address</div>
                  <div className="mt-0.5 text-[11px] text-slate-400">
                    Held at your CIP-30 address (recoverable 35 tADA on Preprod tests).
                  </div>
                </button>
              </div>
            </div>

            {createErr && (
              <div className="rounded-lg border border-rose-500/35 bg-rose-500/10 px-3 py-2 text-xs text-rose-200">
                {createErr}
              </div>
            )}

            <button
              type="submit"
              disabled={creating}
              className="flex w-full items-center justify-center gap-2 rounded-xl bg-cyan-500 px-4 py-3 text-xs font-semibold text-slate-950 hover:bg-cyan-400 disabled:opacity-50"
            >
              <PlusCircle className="h-4 w-4" />
              {creating ? "Minting Thread NFT & Deploying Vault..." : "Deploy PQ Vault with CIP-30"}
            </button>
          </div>

          <div className="space-y-4 rounded-2xl border border-slate-800 bg-slate-900/50 p-5 text-xs text-slate-400 lg:col-span-2">
            <h3 className="text-sm font-semibold text-slate-200">
              What happens in 1 atomic transaction?
            </h3>
            <ol className="list-inside list-decimal space-y-2 leading-relaxed">
              <li>Spends a seed UTxO from your CIP-30 wallet to guarantee Thread NFT uniqueness.</li>
              <li>Mints <code className="text-slate-200">1 SCW_STATE</code> under the one-shot <code className="text-slate-200">thread_nft</code> V3 policy.</li>
              <li>Registers the <code className="text-slate-200">wallet_pq</code> script stake credential (2 ADA refundable deposit).</li>
              <li>Publishes the 3.2 KB <code className="text-slate-200">wallet_pq</code> Reference Script so all future WOTS+ spends stay ~3 KB (~0.59 tADA fee).</li>
              <li>Locks the <code className="text-slate-200">nonce = 0</code> WOTS+ <code className="text-slate-200">next_pk_root</code> commitment on-chain.</li>
            </ol>
          </div>
        </form>
      )}

      {subTab === "recover" && (
        <form
          onSubmit={(e) => void handleRecoverVault(e)}
          className="max-w-2xl space-y-4 rounded-2xl border border-slate-800 bg-slate-900/70 p-5"
        >
          <h2 className="text-sm font-semibold text-slate-100">
            Zero-State Recovery (<code className="text-emerald-300">recoverFromSeed</code>)
          </h2>
          <p className="text-xs text-slate-400">
            Lost your browser data? Provide your Thread NFT Policy ID and 24-word WOTS+ seed — the SDK reads the active <code className="text-slate-200">InlineDatum</code> on Cardano Preprod and automatically scans/verifies the active WOTS+ nonce.
          </p>

          <div>
            <label className="block text-xs font-medium text-slate-300">
              Vault Label
            </label>
            <input
              type="text"
              value={recoverLabel}
              onChange={(e) => setRecoverLabel(e.target.value)}
              className="mt-1.5 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-100 focus:border-emerald-500 focus:outline-none"
            />
          </div>

          <div>
            <div className="flex items-center justify-between">
              <label className="text-xs font-medium text-slate-300">
                Thread NFT Policy ID (56 hex chars)
              </label>
              <button
                type="button"
                onClick={() => setRecoverPolicyId(activeVault.config.nftPolicyId)}
                className="text-[11px] text-cyan-400 hover:text-cyan-300"
              >
                Use Active Vault Policy
              </button>
            </div>
            <input
              type="text"
              value={recoverPolicyId}
              onChange={(e) => setRecoverPolicyId(e.target.value)}
              placeholder="910fdb30ddc0373233281df50279369efe15a56bff1003d6cdc1245c"
              className="mt-1.5 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-xs text-slate-100 focus:border-emerald-500 focus:outline-none"
            />
          </div>

          <div>
            <label className="block text-xs font-medium text-slate-300">
              24-Word WOTS+ Mnemonic
            </label>
            <textarea
              rows={3}
              value={recoverMnemonic}
              onChange={(e) => setRecoverMnemonic(e.target.value)}
              placeholder="word1 word2 ... word24"
              className="mt-1.5 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-xs text-slate-100 focus:border-emerald-500 focus:outline-none"
            />
          </div>

          <div>
            <label className="block text-xs font-medium text-slate-300">
              Optional Passphrase to Save Encrypted Keystore (min 6 chars)
            </label>
            <input
              type="password"
              value={recoverPassphrase}
              onChange={(e) => setRecoverPassphrase(e.target.value)}
              placeholder="Leave blank to inspect without saving seed"
              className="mt-1.5 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-100 focus:border-emerald-500 focus:outline-none"
            />
          </div>

          {recoverErr && (
            <div className="rounded-lg border border-rose-500/35 bg-rose-500/10 px-3 py-2 text-xs text-rose-200">
              {recoverErr}
            </div>
          )}

          <button
            type="submit"
            disabled={recovering}
            className="inline-flex items-center gap-2 rounded-xl bg-emerald-500 px-4 py-2.5 text-xs font-semibold text-slate-950 hover:bg-emerald-400 disabled:opacity-50"
          >
            <SearchCheck className="h-4 w-4" />
            {recovering ? "Scanning Preprod State..." : "Recover Vault from Seed"}
          </button>
        </form>
      )}

      {subTab === "close" && (
        <form
          onSubmit={(e) => void handleCloseVault(e)}
          className="max-w-2xl space-y-4 rounded-2xl border border-rose-500/30 bg-rose-950/15 p-5"
        >
          <div className="flex items-center gap-2 text-sm font-semibold text-rose-300">
            <ShieldAlert className="h-4 w-4" />
            <span>Close Active Vault (<code className="text-rose-200">PqClose</code> + Burn Thread NFT)</span>
          </div>
          <p className="text-xs text-slate-300">
            Permanently burns the singleton Thread NFT (<code className="text-rose-200">SCW_STATE</code>) and sweeps all Vault + State UTxOs ({snapshot ? `${snapshot.vaultUtxos.length + 1} inputs` : "current UTxOs"}) to your destination address.
          </p>

          <div>
            <label className="block text-xs font-medium text-slate-300">
              Destination Address
            </label>
            <input
              type="text"
              value={closeDest}
              onChange={(e) => setCloseDest(e.target.value)}
              placeholder={cip30Address || "addr_test1..."}
              className="mt-1.5 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-xs text-slate-100 focus:border-rose-500 focus:outline-none"
            />
          </div>

          {!activeVault.config.threadNftScriptCbor && (
            <div>
              <label className="block text-xs font-medium text-slate-300">
                Thread NFT Policy Script CBOR (required if imported without seed ref)
              </label>
              <input
                type="text"
                value={closeNftScriptCbor}
                onChange={(e) => setCloseNftScriptCbor(e.target.value)}
                placeholder="590179..."
                className="mt-1.5 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-xs text-slate-100 focus:border-rose-500 focus:outline-none"
              />
            </div>
          )}

          {activeVault.encryptedSeed ? (
            <div>
              <label className="block text-xs font-medium text-slate-300">
                Keystore Passphrase
              </label>
              <input
                type="password"
                value={closePassphrase}
                onChange={(e) => setClosePassphrase(e.target.value)}
                className="mt-1.5 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-100 focus:border-rose-500 focus:outline-none"
              />
            </div>
          ) : (
            <div>
              <label className="block text-xs font-medium text-slate-300">
                24-Word WOTS+ Mnemonic
              </label>
              <textarea
                rows={2}
                value={closeManualSeed}
                onChange={(e) => setCloseManualSeed(e.target.value)}
                className="mt-1.5 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-xs text-slate-100 focus:border-rose-500 focus:outline-none"
              />
            </div>
          )}

          {closeErr && (
            <div className="rounded-lg border border-rose-500/35 bg-rose-500/10 px-3 py-2 text-xs text-rose-200">
              {closeErr}
            </div>
          )}

          <button
            type="submit"
            disabled={closing || Boolean(pendingLock)}
            className="inline-flex items-center gap-2 rounded-xl bg-rose-500 px-4 py-2.5 text-xs font-semibold text-white hover:bg-rose-400 disabled:opacity-50"
          >
            <Flame className="h-4 w-4" />
            {pendingLock
              ? `Nonce #${pendingLock.lockedNonce} Locked`
              : closing
                ? "Burning NFT & Sweeping..."
                : "Execute PqClose"}
          </button>
        </form>
      )}
    </div>
  );
}
