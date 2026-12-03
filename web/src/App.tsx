import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { BrowserWallet } from "@meshsdk/core";
import {
  AlertTriangle,
  CheckCircle2,
  Download,
  ExternalLink,
  Landmark,
  LayoutDashboard,
  Lock,
  PlusSquare,
  Send,
  Trash2,
  Unlock,
  Upload,
  Users,
  X,
} from "lucide-react";
import { Header } from "./components/Header";
import { VaultDashboard } from "./components/VaultDashboard";
import { SendRotatePanel } from "./components/SendRotatePanel";
import { StakingPanel } from "./components/StakingPanel";
import { CreateRecoverClosePanel } from "./components/CreateRecoverClosePanel";
import { MultisigPanel } from "./components/MultisigPanel";
import {
  DEMO_PREPROD_VAULT_RECORD,
  cardanoscanTxUrl,
  checkCip30Collateral,
  createChainProvider,
  fetchBackendHealth,
  fetchVaultStakingInfo,
  formatWalletError,
  hasSavedProviderConfig,
  inspectVaultOnChain,
  isProviderConfigured,
  loadProviderConfig,
  saveProviderConfig,
  shortenHash,
  type CollateralStatus,
  type LiveStakingInfo,
  type LiveVaultSnapshot,
  type ProviderConfig,
} from "./lib/cardano";
import {
  clearPendingLock,
  getActiveVaultId,
  loadPendingLock,
  loadVaultRecords,
  parseImportedVaultJson,
  removeVaultRecord,
  savePendingLock,
  setActiveVaultId,
  upsertVaultRecord,
  type PendingNonceLock,
  type StoredVaultRecord,
} from "./lib/keystore";

type MainTab = "overview" | "send" | "staking" | "multisig" | "manage";

export function App() {
  const [providerConfig, setProviderConfig] = useState<ProviderConfig>(() =>
    loadProviderConfig()
  );
  const [vaults, setVaults] = useState<StoredVaultRecord[]>(() =>
    loadVaultRecords()
  );
  const [activeId, setActiveId] = useState<string>(
    () => getActiveVaultId() || DEMO_PREPROD_VAULT_RECORD.id
  );
  const [activeTab, setActiveTab] = useState<MainTab>("overview");

  const [cip30Wallet, setCip30Wallet] = useState<BrowserWallet | null>(null);
  const [cip30WalletName, setCip30WalletName] = useState("");
  const [cip30Address, setCip30Address] = useState("");
  const [cip30NetworkId, setCip30NetworkId] = useState<number | null>(null);
  const [collateralStatus, setCollateralStatus] =
    useState<CollateralStatus | null>(null);

  const [snapshot, setSnapshot] = useState<LiveVaultSnapshot | null>(null);
  const [stakingInfo, setStakingInfo] = useState<LiveStakingInfo | null>(null);
  const [loadingSnapshot, setLoadingSnapshot] = useState(false);
  const [snapshotErr, setSnapshotErr] = useState<string | null>(null);
  const [pendingLock, setPendingLock] = useState<PendingNonceLock | null>(null);
  const [txBanner, setTxBanner] = useState<{
    txHash?: string;
    message: string;
    kind?: "success" | "error";
  } | null>(null);

  const importFileRef = useRef<HTMLInputElement | null>(null);

  const allSelectableVaults = useMemo(
    () => [...vaults, DEMO_PREPROD_VAULT_RECORD],
    [vaults]
  );

  const activeVault = useMemo(() => {
    return (
      allSelectableVaults.find((v) => v.id === activeId) ??
      allSelectableVaults[0] ??
      DEMO_PREPROD_VAULT_RECORD
    );
  }, [allSelectableVaults, activeId]);

  useEffect(() => {
    setPendingLock(loadPendingLock(activeVault.config.nftPolicyId));
  }, [activeVault.config.nftPolicyId]);

  const handleSaveProviderConfig = (next: ProviderConfig) => {
    saveProviderConfig(next);
    setProviderConfig(next);
  };

  useEffect(() => {
    if (hasSavedProviderConfig() || providerConfig.blockfrostApiKey.trim()) {
      return;
    }
    let cancelled = false;
    void fetchBackendHealth().then((health) => {
      if (cancelled || !health?.ok) return;
      if (health.blockfrostProxyConfigured) {
        setProviderConfig((prev) => ({ ...prev, kind: "backend-proxy" }));
      } else if (health.koiosProxyConfigured) {
        setProviderConfig((prev) => ({ ...prev, kind: "koios-proxy" }));
      }
    });
    return () => {
      cancelled = true;
    };
  }, []);

  const handleConnectWallet = async (walletId: string) => {
    const enabled = await BrowserWallet.enable(walletId);
    const addr = await enabled.getChangeAddress();
    const netId = await enabled.getNetworkId();
    const colStatus = await checkCip30Collateral(enabled);
    setCip30Wallet(enabled);
    setCip30WalletName(walletId);
    setCip30Address(addr);
    setCip30NetworkId(netId);
    setCollateralStatus(colStatus);
  };

  const handleDisconnectWallet = () => {
    setCip30Wallet(null);
    setCip30WalletName("");
    setCip30Address("");
    setCip30NetworkId(null);
    setCollateralStatus(null);
  };

  const refreshVaultState = useCallback(async () => {
    if (!isProviderConfigured(providerConfig)) {
      setSnapshot(null);
      setStakingInfo(null);
      setSnapshotErr(null);
      return;
    }
    setLoadingSnapshot(true);
    setSnapshotErr(null);
    try {
      const provider = createChainProvider(providerConfig);
      const [data, staking] = await Promise.all([
        inspectVaultOnChain(provider, activeVault.config, activeVault.vaultType),
        fetchVaultStakingInfo(providerConfig, activeVault.config.rewardAddress),
      ]);
      setSnapshot(data);
      setStakingInfo(staking);

      const lock = loadPendingLock(activeVault.config.nftPolicyId);
      if (lock && data.nonce > lock.lockedNonce) {
        clearPendingLock(activeVault.config.nftPolicyId);
        setPendingLock(null);
      }
    } catch (err) {
      setSnapshot(null);
      setStakingInfo(null);
      setSnapshotErr(formatWalletError(err));
    } finally {
      setLoadingSnapshot(false);
    }
  }, [providerConfig, activeVault]);

  useEffect(() => {
    void refreshVaultState();
  }, [refreshVaultState]);

  useEffect(() => {
    if (!pendingLock || !isProviderConfigured(providerConfig)) return;
    const timer = window.setInterval(() => {
      void refreshVaultState();
    }, 5000);
    return () => window.clearInterval(timer);
  }, [pendingLock, providerConfig, refreshVaultState]);

  const handleSelectVault = (id: string) => {
    setActiveId(id);
    setActiveVaultId(id);
  };

  const handleTxSubmitted = (
    txHash: string,
    message: string,
    lockInfo?: { lockedNonce: number; invalidHereafter?: number }
  ) => {
    setTxBanner({ txHash, message, kind: "success" });
    if (lockInfo) {
      const lock: PendingNonceLock = {
        nftPolicyId: activeVault.config.nftPolicyId,
        lockedNonce: lockInfo.lockedNonce,
        txHash,
        invalidHereafter: lockInfo.invalidHereafter,
        submittedAt: new Date().toISOString(),
      };
      savePendingLock(lock);
      setPendingLock(lock);
    }
  };

  const handleVaultCreatedOrRecovered = (
    record: StoredVaultRecord,
    statusMessage?: string
  ) => {
    const next = upsertVaultRecord(record);
    setVaults(next);
    setActiveId(record.id);
    setActiveTab("overview");
    if (statusMessage) {
      setTxBanner({ message: statusMessage, kind: "success" });
    }
  };

  const handleRemoveVault = (id: string) => {
    const target = vaults.find((v) => v.id === id);
    if (target) {
      clearPendingLock(target.config.nftPolicyId);
    }
    const next = removeVaultRecord(id);
    setVaults(next);
    if (activeId === id) {
      const fallback = next[0]?.id ?? DEMO_PREPROD_VAULT_RECORD.id;
      setActiveId(fallback);
      setActiveVaultId(fallback);
    }
  };

  const handleExportVaultConfig = () => {
    const payload = JSON.stringify(activeVault, null, 2);
    const blob = new Blob([payload], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `pq-vault-${activeVault.config.nftPolicyId.slice(0, 10)}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const handleImportVaultFile = async (
    e: React.ChangeEvent<HTMLInputElement>
  ) => {
    const file = e.target.files?.[0];
    e.target.value = "";
    if (!file) return;
    try {
      const text = await file.text();
      const record = parseImportedVaultJson(text);
      handleVaultCreatedOrRecovered(
        record,
        `Imported encrypted Vault "${record.label}" cleanly`
      );
    } catch (err) {
      setTxBanner({
        message: formatWalletError(err),
        kind: "error",
      });
    }
  };

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100">
      <Header
        providerConfig={providerConfig}
        onSaveProviderConfig={handleSaveProviderConfig}
        cip30Wallet={cip30Wallet}
        cip30WalletName={cip30WalletName}
        cip30Address={cip30Address}
        cip30NetworkId={cip30NetworkId}
        onConnectWallet={handleConnectWallet}
        onDisconnectWallet={handleDisconnectWallet}
      />

      <main className="mx-auto max-w-6xl space-y-6 px-4 py-6 sm:px-6">
        {/* Submitted Transaction / Status Toast Banner */}
        {txBanner && (
          <div
            className={`flex items-center justify-between gap-4 rounded-xl border px-4 py-3 text-xs ${
              txBanner.kind === "error"
                ? "border-rose-500/35 bg-rose-500/10 text-rose-200"
                : "border-emerald-500/35 bg-emerald-500/10 text-emerald-200"
            }`}
          >
            <div className="flex items-center gap-2.5">
              {txBanner.kind === "error" ? (
                <AlertTriangle className="h-4 w-4 shrink-0 text-rose-400" />
              ) : (
                <CheckCircle2 className="h-4 w-4 shrink-0 text-emerald-400" />
              )}
              <div>
                <span className="font-medium">{txBanner.message}</span>
                {txBanner.txHash && (
                  <>
                    <span className="mx-2 text-emerald-500/60">·</span>
                    <a
                      href={cardanoscanTxUrl(txBanner.txHash)}
                      target="_blank"
                      rel="noreferrer"
                      className="inline-flex items-center gap-1 font-mono text-emerald-300 underline decoration-emerald-500/50 hover:text-emerald-100"
                    >
                      {shortenHash(txBanner.txHash, 10, 8)}
                      <ExternalLink className="h-3 w-3" />
                    </a>
                  </>
                )}
              </div>
            </div>
            <button
              type="button"
              onClick={() => setTxBanner(null)}
              className="rounded p-1 hover:bg-slate-800/40"
            >
              <X className="h-3.5 w-3.5" />
            </button>
          </div>
        )}

        {/* Collateral / Network Guardrail Banner */}
        {cip30Wallet &&
          ((cip30NetworkId !== null && cip30NetworkId !== 0) ||
            (collateralStatus && !collateralStatus.ok)) && (
            <div className="flex items-center gap-2.5 rounded-xl border border-amber-500/35 bg-amber-500/10 px-4 py-3 text-xs text-amber-200">
              <AlertTriangle className="h-4 w-4 shrink-0 text-amber-400" />
              <span>
                {cip30NetworkId !== null && cip30NetworkId !== 0
                  ? "Connected CIP-30 wallet is not on Cardano Preprod (networkId 0). Switch your wallet to Preprod before signing."
                  : collateralStatus?.message}
              </span>
            </div>
          )}

        {/* WOTS+ One-Time Pending Nonce Lock Banner */}
        {pendingLock && (
          <div className="flex flex-col justify-between gap-3 rounded-xl border border-amber-500/40 bg-amber-500/10 px-4 py-3 text-xs text-amber-200 sm:flex-row sm:items-center">
            <div className="flex items-center gap-2.5">
              <Lock className="h-4 w-4 shrink-0 text-amber-400" />
              <div>
                <span className="font-semibold">
                  WOTS+ Nonce #{pendingLock.lockedNonce} Pending Confirmation:
                </span>{" "}
                Submitting another tx at this nonce is blocked to protect WOTS+ one-time security. Auto-polling Preprod every 5s ({" "}
                <a
                  href={cardanoscanTxUrl(pendingLock.txHash)}
                  target="_blank"
                  rel="noreferrer"
                  className="font-mono underline hover:text-amber-100"
                >
                  {shortenHash(pendingLock.txHash, 8, 6)}
                </a>
                ).
              </div>
            </div>
            <button
              type="button"
              onClick={() => {
                clearPendingLock(activeVault.config.nftPolicyId);
                setPendingLock(null);
              }}
              className="inline-flex shrink-0 items-center gap-1 rounded-lg border border-amber-500/40 bg-amber-950/50 px-2.5 py-1.5 text-[11px] font-medium text-amber-200 hover:bg-amber-900/50"
            >
              <Unlock className="h-3 w-3" />
              Force Unlock (if expired)
            </button>
          </div>
        )}

        {/* Active Vault Switcher + Main Navigation */}
        <div className="flex flex-col justify-between gap-4 rounded-2xl border border-slate-800/90 bg-slate-900/50 p-4 sm:flex-row sm:items-center">
          <div className="flex flex-wrap items-center gap-2">
            <label className="text-xs font-medium text-slate-400">
              Active Safe:
            </label>
            <select
              value={activeVault.id}
              onChange={(e) => handleSelectVault(e.target.value)}
              className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs font-medium text-slate-100 focus:border-cyan-500 focus:outline-none"
            >
              {allSelectableVaults.map((v) => (
                <option key={v.id} value={v.id}>
                  {v.label} ({shortenHash(v.config.nftPolicyId, 6, 4)})
                </option>
              ))}
            </select>

            <button
              type="button"
              onClick={handleExportVaultConfig}
              title="Export encrypted Vault config JSON"
              className="inline-flex items-center gap-1 rounded-lg border border-slate-800 bg-slate-950 px-2.5 py-1.5 text-[11px] text-slate-300 hover:border-slate-700"
            >
              <Download className="h-3 w-3" />
              Export JSON
            </button>

            <input
              ref={importFileRef}
              type="file"
              accept="application/json,.json"
              onChange={(e) => void handleImportVaultFile(e)}
              className="hidden"
            />
            <button
              type="button"
              onClick={() => importFileRef.current?.click()}
              title="Import encrypted Vault backup JSON"
              className="inline-flex items-center gap-1 rounded-lg border border-slate-800 bg-slate-950 px-2.5 py-1.5 text-[11px] text-slate-300 hover:border-slate-700"
            >
              <Upload className="h-3 w-3" />
              Import JSON
            </button>

            {!activeVault.isDemo && (
              <button
                type="button"
                onClick={() => handleRemoveVault(activeVault.id)}
                title="Remove from browser localStorage"
                className="inline-flex items-center gap-1 rounded-lg border border-slate-800 bg-slate-950 px-2 py-1.5 text-[11px] text-rose-400 hover:border-rose-500/40"
              >
                <Trash2 className="h-3 w-3" />
              </button>
            )}
          </div>

          <nav className="flex flex-wrap items-center gap-1.5">
            <button
              type="button"
              onClick={() => setActiveTab("overview")}
              className={`inline-flex shrink-0 items-center gap-1.5 whitespace-nowrap rounded-lg px-3 py-2 text-xs font-medium transition ${
                activeTab === "overview"
                  ? "bg-slate-800 text-cyan-300"
                  : "text-slate-400 hover:bg-slate-800/60 hover:text-slate-200"
              }`}
            >
              <LayoutDashboard className="h-3.5 w-3.5" />
              Overview
            </button>
            <button
              type="button"
              onClick={() => setActiveTab("send")}
              className={`inline-flex shrink-0 items-center gap-1.5 whitespace-nowrap rounded-lg px-3 py-2 text-xs font-medium transition ${
                activeTab === "send"
                  ? "bg-slate-800 text-cyan-300"
                  : "text-slate-400 hover:bg-slate-800/60 hover:text-slate-200"
              }`}
            >
              <Send className="h-3.5 w-3.5" />
              Send &amp; Rotate (WOTS+)
            </button>
            <button
              type="button"
              onClick={() => setActiveTab("staking")}
              className={`inline-flex shrink-0 items-center gap-1.5 whitespace-nowrap rounded-lg px-3 py-2 text-xs font-medium transition ${
                activeTab === "staking"
                  ? "bg-slate-800 text-cyan-300"
                  : "text-slate-400 hover:bg-slate-800/60 hover:text-slate-200"
              }`}
            >
              <Landmark className="h-3.5 w-3.5" />
              Staking &amp; Rewards
            </button>
            <button
              type="button"
              onClick={() => setActiveTab("multisig")}
              className={`inline-flex shrink-0 items-center gap-1.5 whitespace-nowrap rounded-lg px-3 py-2 text-xs font-medium transition ${
                activeTab === "multisig"
                  ? "bg-slate-800 text-cyan-300"
                  : "text-slate-400 hover:bg-slate-800/60 hover:text-slate-200"
              }`}
            >
              <Users className="h-3.5 w-3.5" />
              Multisig Co-Sign
            </button>
            <button
              type="button"
              onClick={() => setActiveTab("manage")}
              className={`inline-flex shrink-0 items-center gap-1.5 whitespace-nowrap rounded-lg px-3 py-2 text-xs font-medium transition ${
                activeTab === "manage"
                  ? "bg-slate-800 text-cyan-300"
                  : "text-slate-400 hover:bg-slate-800/60 hover:text-slate-200"
              }`}
            >
              <PlusSquare className="h-3.5 w-3.5" />
              Create / Recover / Close
            </button>
          </nav>
        </div>

        {/* Active View */}
        {activeTab === "overview" && (
          <VaultDashboard
            vault={activeVault}
            snapshot={snapshot}
            loading={loadingSnapshot}
            loadError={snapshotErr}
            providerConfig={providerConfig}
            cip30Wallet={cip30Wallet}
            onRefresh={refreshVaultState}
            onTxSubmitted={(txHash, message) => {
              setTxBanner({ txHash, message });
            }}
          />
        )}

        {activeTab === "send" && (
          <SendRotatePanel
            vault={activeVault}
            snapshot={snapshot}
            pendingLock={pendingLock}
            collateralStatus={collateralStatus}
            providerConfig={providerConfig}
            cip30Wallet={cip30Wallet}
            cip30Address={cip30Address}
            onTxSubmitted={(txHash, message, lockInfo) => {
              handleTxSubmitted(txHash, message, lockInfo);
              setActiveTab("overview");
            }}
          />
        )}

        {activeTab === "staking" && (
          <StakingPanel
            vault={activeVault}
            stakingInfo={stakingInfo}
            currentNonce={snapshot?.nonce ?? null}
            pendingLock={pendingLock}
            collateralStatus={collateralStatus}
            providerConfig={providerConfig}
            cip30Wallet={cip30Wallet}
            cip30Address={cip30Address}
            onRefreshStaking={refreshVaultState}
            onTxSubmitted={handleTxSubmitted}
          />
        )}

        {activeTab === "multisig" && (
          <MultisigPanel
            activeVault={activeVault}
            snapshot={snapshot}
            pendingLock={pendingLock}
            collateralStatus={collateralStatus}
            providerConfig={providerConfig}
            cip30Wallet={cip30Wallet}
            cip30Address={cip30Address}
            onVaultCreatedOrRecovered={handleVaultCreatedOrRecovered}
            onTxSubmitted={handleTxSubmitted}
          />
        )}

        {activeTab === "manage" && (
          <CreateRecoverClosePanel
            activeVault={activeVault}
            snapshot={snapshot}
            pendingLock={pendingLock}
            collateralStatus={collateralStatus}
            providerConfig={providerConfig}
            cip30Wallet={cip30Wallet}
            cip30Address={cip30Address}
            onVaultCreatedOrRecovered={handleVaultCreatedOrRecovered}
            onTxSubmitted={handleTxSubmitted}
          />
        )}
      </main>
    </div>
  );
}

export default App;
