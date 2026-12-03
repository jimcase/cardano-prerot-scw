import { useState } from "react";
import type { BrowserWallet, DRep } from "@meshsdk/core";
import {
  Award,
  Coins,
  KeyRound,
  Landmark,
  Lock,
  RefreshCw,
  ShieldCheck,
  Unlock,
  Vote,
} from "lucide-react";
import {
  PqPreRotWallet,
  WotsKeyManager,
} from "@cardano-prerot/scw-offchain/browser";
import {
  createChainProvider,
  createTxSubmitter,
  fetchPreprodPools,
  fetchTipSlot,
  formatAda,
  formatWalletError,
  isProviderConfigured,
  shortenHash,
  type CollateralStatus,
  type LiveStakingInfo,
  type ProviderConfig,
} from "../lib/cardano";
import {
  decryptSeed,
  isValidMnemonic,
  normalizeMnemonic,
  type PendingNonceLock,
  type StoredVaultRecord,
} from "../lib/keystore";

interface StakingPanelProps {
  vault: StoredVaultRecord;
  stakingInfo: LiveStakingInfo | null;
  currentNonce: number | null;
  pendingLock: PendingNonceLock | null;
  collateralStatus: CollateralStatus | null;
  providerConfig: ProviderConfig;
  cip30Wallet: BrowserWallet | null;
  cip30Address: string;
  onRefreshStaking: () => Promise<void>;
  onTxSubmitted: (
    txHash: string,
    message: string,
    lockInfo?: { lockedNonce: number; invalidHereafter?: number }
  ) => void;
}

export function StakingPanel({
  vault,
  stakingInfo,
  currentNonce,
  pendingLock,
  collateralStatus,
  providerConfig,
  cip30Wallet,
  cip30Address,
  onRefreshStaking,
  onTxSubmitted,
}: StakingPanelProps) {
  const [poolId, setPoolId] = useState(
    stakingInfo?.poolId ??
      "pool1wn6a6f23ctq06udwhw27ravdpd6zcr7jlut3yez0wzdackz3222"
  );
  const [preprodPools, setPreprodPools] = useState<string[]>([]);
  const [loadingPools, setLoadingPools] = useState(false);

  const [drepMode, setDrepMode] = useState<
    "abstain" | "no_confidence" | "custom"
  >("abstain");
  const [customDrepId, setCustomDrepId] = useState("");
  const [ttlSlots, setTtlSlots] = useState("600");

  const [claimMode, setClaimMode] = useState<"compound" | "external">(
    "compound"
  );
  const [claimDest, setClaimDest] = useState(cip30Address);

  const [passphrase, setPassphrase] = useState("");
  const [manualMnemonic, setManualMnemonic] = useState("");
  const [unlockedMnemonic, setUnlockedMnemonic] = useState<string | null>(null);
  const [unlockErr, setUnlockErr] = useState<string | null>(null);

  const [busyAction, setBusyAction] = useState<"delegate" | "claim" | null>(
    null
  );
  const [actionErr, setActionErr] = useState<string | null>(null);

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

  const handleLoadManualSeed = () => {
    setUnlockErr(null);
    const norm = normalizeMnemonic(manualMnemonic);
    if (!isValidMnemonic(norm)) {
      setUnlockErr("Invalid 24-word BIP39 mnemonic phrase.");
      return;
    }
    setUnlockedMnemonic(norm);
    setManualMnemonic("");
  };

  const handleFetchPools = async () => {
    if (!isProviderConfigured(providerConfig)) {
      setActionErr("Configure a Preprod provider in Network Settings first.");
      return;
    }
    setActionErr(null);
    setLoadingPools(true);
    try {
      const pools = await fetchPreprodPools(providerConfig);
      setPreprodPools(pools);
      if (pools[0] && !poolId) setPoolId(pools[0]);
    } catch (err) {
      setActionErr(err instanceof Error ? err.message : String(err));
    } finally {
      setLoadingPools(false);
    }
  };

  const handleDelegateStake = async (e: React.FormEvent) => {
    e.preventDefault();
    if (pendingLock) {
      setActionErr(
        `Nonce #${pendingLock.lockedNonce} is locked awaiting confirmation of tx ${pendingLock.txHash.slice(0, 12)}...`
      );
      return;
    }
    if (!unlockedMnemonic) {
      setActionErr("Unlock or load the Vault's WOTS+ seed first.");
      return;
    }
    if (!cip30Wallet) {
      setActionErr("Connect a CIP-30 wallet for >= 5 tADA Plutus collateral.");
      return;
    }
    if (collateralStatus && !collateralStatus.ok) {
      setActionErr(collateralStatus.message);
      return;
    }
    if (!isProviderConfigured(providerConfig)) {
      setActionErr("Configure a Preprod provider in Network Settings first.");
      return;
    }
    const cleanPool = poolId.trim();
    if (!cleanPool.startsWith("pool1")) {
      setActionErr("Enter a valid Bech32 Stake Pool ID (pool1...).");
      return;
    }

    let drep: DRep;
    if (drepMode === "abstain") {
      drep = { alwaysAbstain: null };
    } else if (drepMode === "no_confidence") {
      drep = { alwaysNoConfidence: null };
    } else {
      const cleanDrep = customDrepId.trim();
      if (!cleanDrep.startsWith("drep1")) {
        setActionErr("Enter a valid CIP-105/129 Bech32 DRep ID (drep1...).");
        return;
      }
      drep = { dRepId: cleanDrep };
    }

    setActionErr(null);
    setBusyAction("delegate");
    try {
      const provider = createChainProvider(providerConfig);
      const submitter = createTxSubmitter(providerConfig, cip30Wallet);
      const tipSlot = await fetchTipSlot(providerConfig);
      const offset = Math.max(60, Number.parseInt(ttlSlots, 10) || 600);
      const wotsKeys = new WotsKeyManager(unlockedMnemonic);
      const pqWallet = new PqPreRotWallet(wotsKeys, vault.config, {
        fetcher: provider,
        submitter,
        useLocalEvaluator: true,
        network: "preprod",
        fundingWallet: cip30Wallet,
        submit: true,
      });

      const invalidHereafter = tipSlot + offset;
      const res = await pqWallet.delegateStake(cleanPool, drep, {
        invalidHereafter,
      });
      const usedNonce = currentNonce ?? 0;
      onTxSubmitted(
        res.txHash!,
        `Delegated PQ Vault to ${shortenHash(cleanPool, 10, 6)} + Conway DRep`,
        { lockedNonce: usedNonce, invalidHereafter }
      );
    } catch (err) {
      setActionErr(formatWalletError(err));
    } finally {
      setBusyAction(null);
    }
  };

  const handleClaimRewards = async () => {
    if (pendingLock) {
      setActionErr(
        `Nonce #${pendingLock.lockedNonce} is locked awaiting confirmation of tx ${pendingLock.txHash.slice(0, 12)}...`
      );
      return;
    }
    if (!unlockedMnemonic) {
      setActionErr("Unlock or load the Vault's WOTS+ seed first.");
      return;
    }
    if (!cip30Wallet) {
      setActionErr("Connect a CIP-30 wallet for >= 5 tADA Plutus collateral.");
      return;
    }
    if (collateralStatus && !collateralStatus.ok) {
      setActionErr(collateralStatus.message);
      return;
    }
    if (!isProviderConfigured(providerConfig)) {
      setActionErr("Configure a Preprod provider in Network Settings first.");
      return;
    }
    if ((stakingInfo?.withdrawableRewards ?? 0n) <= 0n) {
      setActionErr("No withdrawable staking rewards available yet.");
      return;
    }

    const dest =
      claimMode === "external"
        ? claimDest.trim() || cip30Address
        : undefined;
    if (claimMode === "external" && (!dest || !dest.startsWith("addr_test1"))) {
      setActionErr("Enter a valid Preprod destination address.");
      return;
    }

    setActionErr(null);
    setBusyAction("claim");
    try {
      const provider = createChainProvider(providerConfig);
      const submitter = createTxSubmitter(providerConfig, cip30Wallet);
      const tipSlot = await fetchTipSlot(providerConfig);
      const offset = Math.max(60, Number.parseInt(ttlSlots, 10) || 600);
      const wotsKeys = new WotsKeyManager(unlockedMnemonic);
      const pqWallet = new PqPreRotWallet(wotsKeys, vault.config, {
        fetcher: provider,
        submitter,
        useLocalEvaluator: true,
        network: "preprod",
        fundingWallet: cip30Wallet,
        submit: true,
      });

      const invalidHereafter = tipSlot + offset;
      const res = await pqWallet.claimRewards(dest, {
        invalidHereafter,
      });
      const usedNonce = currentNonce ?? 0;
      onTxSubmitted(
        res.txHash!,
        `Claimed ${formatAda(res.claimedLovelace, 4)} tADA staking rewards (${claimMode === "compound" ? "compounded into PQ Vault" : "sent externally"})`,
        { lockedNonce: usedNonce, invalidHereafter }
      );
    } catch (err) {
      setActionErr(formatWalletError(err));
    } finally {
      setBusyAction(null);
    }
  };

  return (
    <div className="space-y-6">
      {/* Live Staking Summary Cards */}
      <div className="grid gap-4 md:grid-cols-3">
        <div className="rounded-2xl border border-slate-800 bg-slate-900/70 p-5">
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium uppercase tracking-wider text-slate-400">
              Delegated Stake Pool
            </span>
            <Landmark className="h-4 w-4 text-cyan-400" />
          </div>
          <div className="mt-3 truncate font-mono text-sm font-semibold text-slate-100">
            {stakingInfo?.poolId
              ? shortenHash(stakingInfo.poolId, 12, 8)
              : stakingInfo?.registered
                ? "Not delegated yet"
                : "Not active / Unregistered"}
          </div>
          <div className="mt-1 truncate font-mono text-[11px] text-slate-400">
            {shortenHash(vault.config.rewardAddress, 14, 8)}
          </div>
        </div>

        <div className="rounded-2xl border border-slate-800 bg-slate-900/70 p-5">
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium uppercase tracking-wider text-slate-400">
              Conway Governance DRep
            </span>
            <Vote className="h-4 w-4 text-emerald-400" />
          </div>
          <div className="mt-3 text-lg font-semibold text-emerald-300">
            {stakingInfo?.drepId === "drep_always_abstain"
              ? "Always Abstain"
              : stakingInfo?.drepId === "drep_always_no_confidence"
                ? "Always No Confidence"
                : stakingInfo?.drepId
                  ? shortenHash(stakingInfo.drepId, 12, 8)
                  : "Not Set"}
          </div>
          <div className="mt-1 text-xs text-slate-400">
            Required in Conway era to unlock reward withdrawals
          </div>
        </div>

        <div className="rounded-2xl border border-slate-800 bg-slate-900/70 p-5">
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium uppercase tracking-wider text-slate-400">
              Withdrawable Rewards
            </span>
            <Award className="h-4 w-4 text-amber-400" />
          </div>
          <div className="mt-3 text-2xl font-bold text-slate-100">
            {stakingInfo
              ? `${formatAda(stakingInfo.withdrawableRewards, 4)} tADA`
              : "—"}
          </div>
          <div className="mt-1 flex items-center justify-between text-xs text-slate-400">
            <span>
              Controlled:{" "}
              {stakingInfo
                ? `${formatAda(stakingInfo.controlledAmount, 2)} tADA`
                : "—"}
            </span>
            <button
              type="button"
              onClick={() => void onRefreshStaking()}
              disabled={!isProviderConfigured(providerConfig)}
              className="inline-flex items-center gap-1 rounded border border-slate-700 bg-slate-800 px-2 py-0.5 text-[11px] text-slate-200 hover:bg-slate-700 disabled:opacity-50"
            >
              <RefreshCw className="h-3 w-3" />
              Sync
            </button>
          </div>
        </div>
      </div>

      {/* WOTS+ Unlock Card */}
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
                ? "WOTS+ Signer Unlocked (Authorizes Staking & Claims)"
                : "Unlock WOTS+ Seed to Sign Staking / Reward Transactions"}
            </span>
          </div>
          {unlockedMnemonic && (
            <button
              type="button"
              onClick={() => setUnlockedMnemonic(null)}
              className="rounded-md border border-slate-700 px-2.5 py-1 text-[11px] text-slate-300 hover:bg-slate-800"
            >
              Lock Seed
            </button>
          )}
        </div>

        {!unlockedMnemonic && (
          <div className="mt-3 space-y-3">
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
              <div className="flex flex-col gap-2 sm:flex-row">
                <input
                  type="password"
                  value={manualMnemonic}
                  onChange={(e) => setManualMnemonic(e.target.value)}
                  placeholder="Paste 24-word WOTS+ mnemonic into session..."
                  className="flex-1 rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-xs text-slate-100 placeholder:text-slate-600 focus:border-cyan-500 focus:outline-none"
                />
                <button
                  type="button"
                  onClick={handleLoadManualSeed}
                  className="rounded-lg bg-slate-800 px-4 py-2 text-xs font-medium text-slate-200 hover:bg-slate-700"
                >
                  Load Seed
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

      {actionErr && (
        <div className="rounded-xl border border-rose-500/35 bg-rose-500/10 px-4 py-3 text-xs text-rose-200">
          {actionErr}
        </div>
      )}

      <div className="grid gap-6 lg:grid-cols-5">
        {/* Delegate SPO + DRep Form */}
        <form
          onSubmit={(e) => void handleDelegateStake(e)}
          className="space-y-4 rounded-2xl border border-slate-800 bg-slate-900/70 p-5 lg:col-span-3"
        >
          <div className="flex items-center justify-between">
            <h2 className="flex items-center gap-2 text-sm font-semibold text-slate-100">
              <ShieldCheck className="h-4 w-4 text-cyan-400" />
              Delegate Stake Pool &amp; Conway DRep (1 WOTS+ Tx)
            </h2>
            <button
              type="button"
              onClick={() => void handleFetchPools()}
              disabled={loadingPools || !isProviderConfigured(providerConfig)}
              className="text-[11px] font-medium text-cyan-400 hover:text-cyan-300 disabled:opacity-50"
            >
              {loadingPools ? "Loading pools..." : "Load Preprod Pools"}
            </button>
          </div>

          {preprodPools.length > 0 && (
            <div className="flex flex-wrap gap-1.5">
              {preprodPools.map((p) => (
                <button
                  key={p}
                  type="button"
                  onClick={() => setPoolId(p)}
                  className={`rounded-md border px-2 py-1 font-mono text-[11px] transition ${
                    poolId === p
                      ? "border-cyan-500/50 bg-cyan-500/15 text-cyan-200"
                      : "border-slate-800 bg-slate-950 text-slate-400 hover:border-slate-700"
                  }`}
                >
                  {shortenHash(p, 8, 6)}
                </button>
              ))}
            </div>
          )}

          <div>
            <label className="block text-xs font-medium text-slate-300">
              Target Stake Pool ID (<code className="text-slate-400">pool1...</code>)
            </label>
            <input
              type="text"
              value={poolId}
              onChange={(e) => setPoolId(e.target.value)}
              placeholder="pool1..."
              className="mt-1.5 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-xs text-slate-100 focus:border-cyan-500 focus:outline-none"
            />
          </div>

          <div className="grid gap-4 sm:grid-cols-2">
            <div>
              <label className="block text-xs font-medium text-slate-300">
                Conway Vote Delegation (DRep)
              </label>
              <select
                value={drepMode}
                onChange={(e) =>
                  setDrepMode(
                    e.target.value as "abstain" | "no_confidence" | "custom"
                  )
                }
                className="mt-1.5 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-100 focus:border-cyan-500 focus:outline-none"
              >
                <option value="abstain">Always Abstain (Recommended)</option>
                <option value="no_confidence">Always No Confidence</option>
                <option value="custom">Custom DRep ID (drep1...)</option>
              </select>
            </div>

            <div>
              <label className="block text-xs font-medium text-slate-300">
                Strict TTL Offset (slots)
              </label>
              <input
                type="number"
                min="60"
                step="60"
                value={ttlSlots}
                onChange={(e) => setTtlSlots(e.target.value)}
                className="mt-1.5 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-xs text-slate-100 focus:border-cyan-500 focus:outline-none"
              />
            </div>
          </div>

          {drepMode === "custom" && (
            <div>
              <label className="block text-xs font-medium text-slate-300">
                Custom DRep ID (<code className="text-slate-400">drep1...</code>)
              </label>
              <input
                type="text"
                value={customDrepId}
                onChange={(e) => setCustomDrepId(e.target.value)}
                placeholder="drep1..."
                className="mt-1.5 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-xs text-slate-100 focus:border-cyan-500 focus:outline-none"
              />
            </div>
          )}

          <p className="text-[11px] leading-relaxed text-slate-400">
            Both certificates (<code className="text-slate-300">publish</code>) verify once via{" "}
            <code className="text-slate-300">withdraw</code> — only one WOTS+ signature (~0.60 tADA total fee) is paid, and{" "}
            <code className="text-slate-300">poolId</code> + <code className="text-slate-300">dRep</code> are bound inside{" "}
            <code className="text-slate-300">compute_tx_sig_hash</code>.
          </p>

          <button
            type="submit"
            disabled={
              busyAction !== null || !unlockedMnemonic || Boolean(pendingLock)
            }
            className="flex w-full items-center justify-center gap-2 rounded-xl bg-cyan-500 px-4 py-3 text-xs font-semibold text-slate-950 hover:bg-cyan-400 disabled:cursor-not-allowed disabled:opacity-50"
          >
            <Landmark className="h-4 w-4" />
            {pendingLock
              ? `Nonce #${pendingLock.lockedNonce} Locked (Tx Pending)`
              : busyAction === "delegate"
                ? "Delegating via WOTS+..."
                : "Delegate SPO + DRep with WOTS+"}
          </button>
        </form>

        {/* Claim Rewards Card */}
        <div className="space-y-4 rounded-2xl border border-slate-800 bg-slate-900/70 p-5 lg:col-span-2">
          <div className="flex items-center gap-2 text-sm font-semibold text-slate-100">
            <Coins className="h-4 w-4 text-emerald-400" />
            <span>Claim Staking Rewards</span>
          </div>
          <p className="text-xs leading-relaxed text-slate-400">
            Withdraws 100% of accrued rewards via the same WOTS+ <code className="text-slate-300">withdraw</code> handler while advancing <code className="text-slate-300">nonce</code>.
          </p>

          <div className="grid grid-cols-2 gap-2">
            <button
              type="button"
              onClick={() => setClaimMode("compound")}
              className={`rounded-xl border px-3 py-2 text-left text-xs transition ${
                claimMode === "compound"
                  ? "border-emerald-500/50 bg-emerald-500/10 text-emerald-200"
                  : "border-slate-800 bg-slate-950 text-slate-400"
              }`}
            >
              <div className="font-semibold">Auto-Compound</div>
              <div className="mt-0.5 text-[10px] text-slate-400">
                Keep rewards inside PQ Vault
              </div>
            </button>
            <button
              type="button"
              onClick={() => setClaimMode("external")}
              className={`rounded-xl border px-3 py-2 text-left text-xs transition ${
                claimMode === "external"
                  ? "border-cyan-500/50 bg-cyan-500/10 text-cyan-200"
                  : "border-slate-800 bg-slate-950 text-slate-400"
              }`}
            >
              <div className="font-semibold">External Payout</div>
              <div className="mt-0.5 text-[10px] text-slate-400">
                Send to connected wallet
              </div>
            </button>
          </div>

          {claimMode === "external" && (
            <div>
              <label className="block text-xs font-medium text-slate-300">
                Destination Address
              </label>
              <input
                type="text"
                value={claimDest}
                onChange={(e) => setClaimDest(e.target.value)}
                placeholder={cip30Address || "addr_test1..."}
                className="mt-1.5 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-xs text-slate-100 focus:border-cyan-500 focus:outline-none"
              />
            </div>
          )}

          <button
            type="button"
            disabled={
              busyAction !== null ||
              !unlockedMnemonic ||
              Boolean(pendingLock) ||
              (stakingInfo?.withdrawableRewards ?? 0n) <= 0n
            }
            onClick={() => void handleClaimRewards()}
            className="flex w-full items-center justify-center gap-2 rounded-xl bg-emerald-500 px-4 py-3 text-xs font-semibold text-slate-950 hover:bg-emerald-400 disabled:cursor-not-allowed disabled:opacity-50"
          >
            <Award className="h-4 w-4" />
            {busyAction === "claim"
              ? "Claiming Rewards..."
              : stakingInfo && stakingInfo.withdrawableRewards > 0n
                ? `Claim ${formatAda(stakingInfo.withdrawableRewards, 2)} tADA`
                : "No Rewards Available Yet"}
          </button>
        </div>
      </div>
    </div>
  );
}
