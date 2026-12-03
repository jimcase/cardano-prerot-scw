import { useCallback, useEffect, useMemo, useState } from "react";
import { BrowserWallet } from "@meshsdk/core";
import {
  CheckCircle2,
  Download,
  ExternalLink,
  Landmark,
  LayoutDashboard,
  PlusSquare,
  Send,
  Trash2,
  X,
} from "lucide-react";
import { Header } from "./components/Header";
import { VaultDashboard } from "./components/VaultDashboard";
import { SendRotatePanel } from "./components/SendRotatePanel";
import { StakingPanel } from "./components/StakingPanel";
import { CreateRecoverClosePanel } from "./components/CreateRecoverClosePanel";
import {
  DEMO_PREPROD_VAULT_RECORD,
  cardanoscanTxUrl,
  createPreprodProvider,
  fetchVaultStakingInfo,
  inspectVaultOnChain,
  shortenHash,
  type LiveStakingInfo,
  type LiveVaultSnapshot,
} from "./lib/cardano";
import {
  getActiveVaultId,
  loadBlockfrostApiKey,
  loadVaultRecords,
  removeVaultRecord,
  saveBlockfrostApiKey,
  setActiveVaultId,
  upsertVaultRecord,
  type StoredVaultRecord,
} from "./lib/keystore";

type MainTab = "overview" | "send" | "staking" | "manage";

export function App() {
  const [blockfrostKey, setBlockfrostKey] = useState<string>(() =>
    loadBlockfrostApiKey()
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

  const [snapshot, setSnapshot] = useState<LiveVaultSnapshot | null>(null);
  const [stakingInfo, setStakingInfo] = useState<LiveStakingInfo | null>(null);
  const [loadingSnapshot, setLoadingSnapshot] = useState(false);
  const [snapshotErr, setSnapshotErr] = useState<string | null>(null);
  const [txBanner, setTxBanner] = useState<{
    txHash: string;
    message: string;
  } | null>(null);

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

  const handleSaveBlockfrostKey = (key: string) => {
    saveBlockfrostApiKey(key);
    setBlockfrostKey(key.trim());
  };

  const handleConnectWallet = async (walletId: string) => {
    const enabled = await BrowserWallet.enable(walletId);
    const addr = await enabled.getChangeAddress();
    const netId = await enabled.getNetworkId();
    setCip30Wallet(enabled);
    setCip30WalletName(walletId);
    setCip30Address(addr);
    setCip30NetworkId(netId);
  };

  const handleDisconnectWallet = () => {
    setCip30Wallet(null);
    setCip30WalletName("");
    setCip30Address("");
    setCip30NetworkId(null);
  };

  const refreshVaultState = useCallback(async () => {
    if (!blockfrostKey) {
      setSnapshot(null);
      setStakingInfo(null);
      setSnapshotErr(null);
      return;
    }
    setLoadingSnapshot(true);
    setSnapshotErr(null);
    try {
      const provider = createPreprodProvider(blockfrostKey);
      const [data, staking] = await Promise.all([
        inspectVaultOnChain(provider, activeVault.config),
        fetchVaultStakingInfo(blockfrostKey, activeVault.config.rewardAddress),
      ]);
      setSnapshot(data);
      setStakingInfo(staking);
    } catch (err) {
      setSnapshot(null);
      setStakingInfo(null);
      setSnapshotErr(err instanceof Error ? err.message : String(err));
    } finally {
      setLoadingSnapshot(false);
    }
  }, [blockfrostKey, activeVault]);

  useEffect(() => {
    void refreshVaultState();
  }, [refreshVaultState]);

  const handleSelectVault = (id: string) => {
    setActiveId(id);
    setActiveVaultId(id);
  };

  const handleVaultCreatedOrRecovered = (record: StoredVaultRecord) => {
    const next = upsertVaultRecord(record);
    setVaults(next);
    setActiveId(record.id);
    setActiveTab("overview");
  };

  const handleRemoveVault = (id: string) => {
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

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100">
      <Header
        blockfrostKey={blockfrostKey}
        onSaveBlockfrostKey={handleSaveBlockfrostKey}
        cip30Wallet={cip30Wallet}
        cip30WalletName={cip30WalletName}
        cip30Address={cip30Address}
        cip30NetworkId={cip30NetworkId}
        onConnectWallet={handleConnectWallet}
        onDisconnectWallet={handleDisconnectWallet}
      />

      <main className="mx-auto max-w-6xl space-y-6 px-4 py-6 sm:px-6">
        {/* Submitted Transaction Toast Banner */}
        {txBanner && (
          <div className="flex items-center justify-between gap-4 rounded-xl border border-emerald-500/35 bg-emerald-500/10 px-4 py-3 text-xs text-emerald-200">
            <div className="flex items-center gap-2.5">
              <CheckCircle2 className="h-4 w-4 shrink-0 text-emerald-400" />
              <div>
                <span className="font-medium">{txBanner.message}</span>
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
              </div>
            </div>
            <button
              type="button"
              onClick={() => setTxBanner(null)}
              className="rounded p-1 text-emerald-300 hover:bg-emerald-500/20"
            >
              <X className="h-3.5 w-3.5" />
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
            blockfrostKey={blockfrostKey}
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
            blockfrostKey={blockfrostKey}
            cip30Wallet={cip30Wallet}
            cip30Address={cip30Address}
            onTxSubmitted={(txHash, message) => {
              setTxBanner({ txHash, message });
              setActiveTab("overview");
            }}
          />
        )}

        {activeTab === "staking" && (
          <StakingPanel
            vault={activeVault}
            stakingInfo={stakingInfo}
            blockfrostKey={blockfrostKey}
            cip30Wallet={cip30Wallet}
            cip30Address={cip30Address}
            onRefreshStaking={refreshVaultState}
            onTxSubmitted={(txHash, message) => {
              setTxBanner({ txHash, message });
            }}
          />
        )}

        {activeTab === "manage" && (
          <CreateRecoverClosePanel
            activeVault={activeVault}
            snapshot={snapshot}
            blockfrostKey={blockfrostKey}
            cip30Wallet={cip30Wallet}
            cip30Address={cip30Address}
            onVaultCreatedOrRecovered={handleVaultCreatedOrRecovered}
            onTxSubmitted={(txHash, message) => {
              setTxBanner({ txHash, message });
            }}
          />
        )}
      </main>
    </div>
  );
}

export default App;
