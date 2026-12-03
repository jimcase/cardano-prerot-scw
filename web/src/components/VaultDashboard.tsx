import { useState } from "react";
import type { BrowserWallet } from "@meshsdk/core";
import { QRCodeSVG } from "qrcode.react";
import {
  ArrowDownToLine,
  Check,
  Coins,
  Copy,
  ExternalLink,
  Layers,
  Lock,
  RefreshCw,
  Shield,
} from "lucide-react";
import {
  cardanoscanAddressUrl,
  cardanoscanTxUrl,
  createChainProvider,
  depositToVaultWithCip30,
  formatAda,
  formatWalletError,
  isProviderConfigured,
  shortenHash,
  type LiveVaultSnapshot,
  type ProviderConfig,
} from "../lib/cardano";
import type { StoredVaultRecord } from "../lib/keystore";

interface VaultDashboardProps {
  vault: StoredVaultRecord;
  snapshot: LiveVaultSnapshot | null;
  loading: boolean;
  loadError: string | null;
  providerConfig: ProviderConfig;
  cip30Wallet: BrowserWallet | null;
  onRefresh: () => Promise<void>;
  onTxSubmitted: (txHash: string, message: string) => void;
}

export function VaultDashboard({
  vault,
  snapshot,
  loading,
  loadError,
  providerConfig,
  cip30Wallet,
  onRefresh,
  onTxSubmitted,
}: VaultDashboardProps) {
  const [copiedAddr, setCopiedAddr] = useState(false);
  const [depositAda, setDepositAda] = useState("10");
  const [depositing, setDepositing] = useState(false);
  const [depositErr, setDepositErr] = useState<string | null>(null);

  const handleCopy = async (text: string) => {
    await navigator.clipboard.writeText(text);
    setCopiedAddr(true);
    setTimeout(() => setCopiedAddr(false), 1800);
  };

  const handleQuickDeposit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!cip30Wallet) {
      setDepositErr("Connect a CIP-30 wallet first to deposit ADA.");
      return;
    }
    const adaNum = Number(depositAda);
    if (!Number.isFinite(adaNum) || adaNum < 2) {
      setDepositErr("Enter an amount of at least 2 ADA.");
      return;
    }
    setDepositErr(null);
    setDepositing(true);
    try {
      const lovelace = Math.round(adaNum * 1_000_000).toString();
      const fetcher = createChainProvider(providerConfig);
      const txHash = await depositToVaultWithCip30({
        wallet: cip30Wallet,
        fetcher,
        vaultAddress: vault.config.walletAddress,
        lovelace,
      });
      onTxSubmitted(txHash, `Deposited ${adaNum} tADA to PQ Vault`);
    } catch (err) {
      setDepositErr(formatWalletError(err));
    } finally {
      setDepositing(false);
    }
  };

  return (
    <div className="space-y-6">
      {/* Top Safe Summary Cards */}
      <div className="grid gap-4 md:grid-cols-3">
        <div className="rounded-2xl border border-slate-800 bg-slate-900/70 p-5">
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium uppercase tracking-wider text-slate-400">
              Vault Balance (Spendable)
            </span>
            <Coins className="h-4 w-4 text-cyan-400" />
          </div>
          <div className="mt-3 text-2xl font-bold tracking-tight text-slate-100">
            {snapshot ? `${formatAda(snapshot.totalVaultLovelace, 4)} tADA` : "—"}
          </div>
          <div className="mt-1 text-xs text-slate-400">
            {snapshot
              ? `+ ${formatAda(snapshot.totalStateLovelace, 2)} tADA locked with Thread NFT`
              : isProviderConfigured(providerConfig)
                ? "Click refresh to query Preprod"
                : "Configure a Preprod provider in Network Settings"}
          </div>
        </div>

        <div className="rounded-2xl border border-slate-800 bg-slate-900/70 p-5">
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium uppercase tracking-wider text-slate-400">
              On-Chain WOTS+ State
            </span>
            <Shield className="h-4 w-4 text-emerald-400" />
          </div>
          <div className="mt-3 flex items-baseline gap-2.5">
            <span className="text-2xl font-bold text-emerald-300">
              {snapshot
                ? snapshot.kind === "multisig" && snapshot.multisigDatum
                  ? `${snapshot.multisigDatum.threshold}-of-${snapshot.multisigDatum.cosigners.length} · tx #${snapshot.multisigDatum.txNonce}`
                  : `Nonce #${snapshot.nonce}`
                : "—"}
            </span>
            {snapshot && (
              <span className="rounded-md bg-slate-800 px-2 py-0.5 font-mono text-[11px] text-slate-300">
                v{snapshot.version}
              </span>
            )}
          </div>
          <div className="mt-1 truncate font-mono text-[11px] text-slate-400">
            {snapshot
              ? snapshot.multisigDatum
                ? `Cosigners: ${snapshot.multisigDatum.cosigners.map((c, i) => `#${i}:n${c.signerNonce}`).join(" · ")}`
                : `next_pk_root: ${shortenHash(snapshot.datum?.nextPkRoot ?? "", 12, 10)}`
              : "Inline PqWalletDatum committed on Thread NFT UTxO"}
          </div>
        </div>

        <div className="rounded-2xl border border-slate-800 bg-slate-900/70 p-5">
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium uppercase tracking-wider text-slate-400">
              UTxOs &amp; Native Assets
            </span>
            <Layers className="h-4 w-4 text-violet-400" />
          </div>
          <div className="mt-3 text-2xl font-bold text-slate-100">
            {snapshot
              ? `${snapshot.vaultUtxos.length} Vault · ${snapshot.nativeAssets.length} Tokens`
              : "—"}
          </div>
          <div className="mt-1 flex items-center justify-between text-xs text-slate-400">
            <span>
              Ref Script:{" "}
              {vault.config.refScriptUtxo ? (
                <span className="text-cyan-300">
                  {shortenHash(vault.config.refScriptUtxo.txHash, 8, 6)}#
                  {vault.config.refScriptUtxo.outputIndex}
                </span>
              ) : (
                "Inline fallback"
              )}
            </span>
            <button
              type="button"
              onClick={() => void onRefresh()}
              disabled={loading || !isProviderConfigured(providerConfig)}
              className="inline-flex items-center gap-1 rounded-md border border-slate-700 bg-slate-800 px-2 py-1 text-[11px] font-medium text-slate-200 hover:bg-slate-700 disabled:opacity-50"
            >
              <RefreshCw className={`h-3 w-3 ${loading ? "animate-spin" : ""}`} />
              Sync
            </button>
          </div>
        </div>
      </div>

      {loadError && (
        <div className="rounded-xl border border-amber-500/35 bg-amber-500/10 px-4 py-3 text-xs text-amber-200">
          {loadError}
        </div>
      )}

      {/* Address + QR + Quick CIP-30 Deposit */}
      <div className="grid gap-6 lg:grid-cols-5">
        <div className="rounded-2xl border border-slate-800 bg-slate-900/60 p-5 lg:col-span-3">
          <div className="flex items-center justify-between">
            <h2 className="text-sm font-semibold text-slate-100">
              Vault Receive Address (No Datum Required)
            </h2>
            <a
              href={cardanoscanAddressUrl(vault.config.walletAddress)}
              target="_blank"
              rel="noreferrer"
              className="inline-flex items-center gap-1 text-xs text-cyan-400 hover:text-cyan-300"
            >
              <span>Cardanoscan</span>
              <ExternalLink className="h-3 w-3" />
            </a>
          </div>
          <p className="mt-1 text-xs text-slate-400">
            Anyone can send ADA or Cardano Native Tokens to this script address from Lace, Eternl, Vespr, or an exchange without attaching any datum.
          </p>

          <div className="mt-4 flex flex-col items-start gap-4 sm:flex-row sm:items-center">
            <div className="rounded-xl bg-white p-2.5 shadow-sm">
              <QRCodeSVG value={vault.config.walletAddress} size={96} />
            </div>
            <div className="min-w-0 flex-1 space-y-2.5">
              <div className="rounded-xl border border-slate-800 bg-slate-950 p-3 font-mono text-xs break-all text-slate-200">
                {vault.config.walletAddress}
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <button
                  type="button"
                  onClick={() => void handleCopy(vault.config.walletAddress)}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-800 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-700"
                >
                  {copiedAddr ? (
                    <>
                      <Check className="h-3.5 w-3.5 text-emerald-400" />
                      Copied
                    </>
                  ) : (
                    <>
                      <Copy className="h-3.5 w-3.5" />
                      Copy Address
                    </>
                  )}
                </button>
                <span className="rounded-lg border border-slate-800 bg-slate-950 px-2.5 py-1.5 font-mono text-[11px] text-slate-400">
                  Policy: {shortenHash(vault.config.nftPolicyId, 10, 8)}
                </span>
              </div>
            </div>
          </div>
        </div>

        <form
          onSubmit={(e) => void handleQuickDeposit(e)}
          className="rounded-2xl border border-slate-800 bg-slate-900/60 p-5 lg:col-span-2"
        >
          <div className="flex items-center gap-2">
            <ArrowDownToLine className="h-4 w-4 text-cyan-400" />
            <h2 className="text-sm font-semibold text-slate-100">
              Deposit via CIP-30 Wallet
            </h2>
          </div>
          <p className="mt-1 text-xs text-slate-400">
            Transfer tADA from your connected browser wallet straight into post-quantum custody.
          </p>

          <div className="mt-4">
            <label className="block text-xs font-medium text-slate-300">
              Amount (tADA)
            </label>
            <input
              type="number"
              min="2"
              step="0.5"
              value={depositAda}
              onChange={(e) => setDepositAda(e.target.value)}
              className="mt-1.5 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-sm text-slate-100 focus:border-cyan-500 focus:outline-none"
            />
          </div>

          {depositErr && (
            <div className="mt-3 rounded-lg border border-rose-500/35 bg-rose-500/10 px-3 py-2 text-xs text-rose-200">
              {depositErr}
            </div>
          )}

          <button
            type="submit"
            disabled={depositing || !cip30Wallet || !isProviderConfigured(providerConfig)}
            className="mt-4 flex w-full items-center justify-center gap-2 rounded-lg bg-cyan-500 px-4 py-2.5 text-xs font-semibold text-slate-950 transition hover:bg-cyan-400 disabled:cursor-not-allowed disabled:opacity-50"
          >
            {depositing ? "Signing & Submitting..." : "Deposit to PQ Vault"}
          </button>
          {!cip30Wallet && (
            <p className="mt-2 text-center text-[11px] text-slate-500">
              Connect Lace / Eternl / Vespr above to deposit directly.
            </p>
          )}
        </form>
      </div>

      {/* Native Tokens & Vault UTxOs */}
      {snapshot && (
        <div className="grid gap-6 lg:grid-cols-2">
          <div className="rounded-2xl border border-slate-800 bg-slate-900/60 p-5">
            <h3 className="text-sm font-semibold text-slate-100">
              Vault UTxOs ({snapshot.vaultUtxos.length})
            </h3>
            <div className="mt-3 space-y-2">
              <div className="flex items-center justify-between rounded-xl border border-emerald-500/25 bg-emerald-500/5 px-3 py-2.5 text-xs">
                <div>
                  <div className="flex items-center gap-1.5 font-medium text-emerald-300">
                    <Lock className="h-3.5 w-3.5" />
                    State UTxO · Thread NFT (<code className="text-emerald-200">SCW_STATE</code>)
                  </div>
                  <a
                    href={cardanoscanTxUrl(snapshot.stateUtxo.input.txHash)}
                    target="_blank"
                    rel="noreferrer"
                    className="font-mono text-[11px] text-slate-400 hover:text-cyan-300"
                  >
                    {shortenHash(snapshot.stateUtxo.input.txHash, 12, 8)}#
                    {snapshot.stateUtxo.input.outputIndex}
                  </a>
                </div>
                <span className="font-mono font-semibold text-slate-200">
                  {formatAda(snapshot.totalStateLovelace, 2)} tADA
                </span>
              </div>

              {snapshot.vaultUtxos.length === 0 ? (
                <p className="py-4 text-center text-xs text-slate-500">
                  No datumless Vault UTxOs yet — deposit ADA or tokens to fund this Vault.
                </p>
              ) : (
                snapshot.vaultUtxos.map((u) => {
                  const lovelace =
                    u.output.amount.find((a) => a.unit === "lovelace")?.quantity ??
                    "0";
                  const tokenCount = u.output.amount.filter(
                    (a) => a.unit !== "lovelace"
                  ).length;
                  return (
                    <div
                      key={`${u.input.txHash}#${u.input.outputIndex}`}
                      className="flex items-center justify-between rounded-xl border border-slate-800 bg-slate-950/60 px-3 py-2 text-xs"
                    >
                      <a
                        href={cardanoscanTxUrl(u.input.txHash)}
                        target="_blank"
                        rel="noreferrer"
                        className="font-mono text-slate-300 hover:text-cyan-300"
                      >
                        {shortenHash(u.input.txHash, 12, 8)}#{u.input.outputIndex}
                      </a>
                      <div className="flex items-center gap-2">
                        {tokenCount > 0 && (
                          <span className="rounded bg-violet-500/15 px-1.5 py-0.5 text-[10px] font-medium text-violet-300">
                            +{tokenCount} asset{tokenCount > 1 ? "s" : ""}
                          </span>
                        )}
                        <span className="font-mono font-semibold text-slate-100">
                          {formatAda(lovelace, 4)} tADA
                        </span>
                      </div>
                    </div>
                  );
                })
              )}
            </div>
          </div>

          <div className="rounded-2xl border border-slate-800 bg-slate-900/60 p-5">
            <h3 className="text-sm font-semibold text-slate-100">
              Native Assets ({snapshot.nativeAssets.length})
            </h3>
            {snapshot.nativeAssets.length === 0 ? (
              <p className="py-8 text-center text-xs text-slate-500">
                No Cardano Native Tokens held in this Vault.
              </p>
            ) : (
              <div className="mt-3 space-y-2">
                {snapshot.nativeAssets.map((asset) => (
                  <div
                    key={asset.unit}
                    className="flex items-center justify-between rounded-xl border border-slate-800 bg-slate-950/60 px-3 py-2 text-xs"
                  >
                    <div className="min-w-0">
                      <div className="font-medium text-slate-200">
                        {asset.assetNameDisplay}
                      </div>
                      <div className="truncate font-mono text-[11px] text-slate-500">
                        {shortenHash(asset.policyId, 10, 8)}
                      </div>
                    </div>
                    <span className="font-mono font-semibold text-violet-300">
                      {asset.quantity.toString()}
                    </span>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      )}

      {snapshot?.multisigDatum && (
        <div className="rounded-2xl border border-cyan-500/25 bg-slate-900/70 p-5">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h3 className="text-sm font-semibold text-slate-100">
              Multisig Cosigner Quorum ({snapshot.multisigDatum.threshold}-of-
              {snapshot.multisigDatum.cosigners.length})
            </h3>
            <span className="rounded-full border border-cyan-500/30 bg-cyan-500/10 px-2.5 py-0.5 font-mono text-[11px] text-cyan-300">
              tx_nonce #{snapshot.multisigDatum.txNonce}
            </span>
          </div>
          <div className="mt-3 grid gap-2 sm:grid-cols-2 lg:grid-cols-3">
            {snapshot.multisigDatum.cosigners.map((c, idx) => (
              <div
                key={idx}
                className="rounded-xl border border-slate-800 bg-slate-950/70 px-3 py-2.5 text-xs"
              >
                <div className="flex items-center justify-between">
                  <span className="font-semibold text-slate-200">
                    Cosigner #{idx}
                    {vault.multisigMeta?.localSignerIndex === idx && (
                      <span className="ml-1.5 rounded bg-emerald-500/15 px-1.5 py-0.5 text-[10px] text-emerald-300">
                        You
                      </span>
                    )}
                  </span>
                  <span className="font-mono text-[11px] text-cyan-300">
                    signer_nonce #{c.signerNonce}
                  </span>
                </div>
                <div className="mt-1 truncate font-mono text-[11px] text-slate-400">
                  {shortenHash(c.pkRoot, 12, 10)}
                </div>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}
