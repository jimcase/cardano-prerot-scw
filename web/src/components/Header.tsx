import { useEffect, useState } from "react";
import type { BrowserWallet, Wallet } from "@meshsdk/core";
import {
  ChevronDown,
  KeyRound,
  LogOut,
  Settings,
  ShieldCheck,
  Wallet as WalletIcon,
  X,
} from "lucide-react";
import {
  getInstalledCip30Wallets,
  shortenHash,
} from "../lib/cardano";

interface HeaderProps {
  blockfrostKey: string;
  onSaveBlockfrostKey: (key: string) => void;
  cip30Wallet: BrowserWallet | null;
  cip30WalletName: string;
  cip30Address: string;
  cip30NetworkId: number | null;
  onConnectWallet: (walletId: string) => Promise<void>;
  onDisconnectWallet: () => void;
}

export function Header({
  blockfrostKey,
  onSaveBlockfrostKey,
  cip30Wallet,
  cip30WalletName,
  cip30Address,
  cip30NetworkId,
  onConnectWallet,
  onDisconnectWallet,
}: HeaderProps) {
  const [installedWallets, setInstalledWallets] = useState<Wallet[]>([]);
  const [walletMenuOpen, setWalletMenuOpen] = useState(false);
  const [settingsOpen, setSettingsOpen] = useState(false);
  const [keyDraft, setKeyDraft] = useState(blockfrostKey);
  const [connectingId, setConnectingId] = useState<string | null>(null);

  useEffect(() => {
    setKeyDraft(blockfrostKey);
  }, [blockfrostKey]);

  const refreshWallets = async () => {
    try {
      const list = await getInstalledCip30Wallets();
      setInstalledWallets(list);
    } catch {
      setInstalledWallets([]);
    }
  };

  useEffect(() => {
    void refreshWallets();
  }, []);

  const handleToggleWalletMenu = async () => {
    if (!walletMenuOpen) {
      await refreshWallets();
    }
    setWalletMenuOpen((v) => !v);
  };

  const handleConnect = async (walletId: string) => {
    setConnectingId(walletId);
    try {
      await onConnectWallet(walletId);
      setWalletMenuOpen(false);
    } finally {
      setConnectingId(null);
    }
  };

  return (
    <>
      <header className="sticky top-0 z-30 border-b border-slate-800/80 bg-slate-950/85 backdrop-blur-md">
        <div className="mx-auto flex max-w-6xl items-center justify-between gap-4 px-4 py-3.5 sm:px-6">
          <div className="flex items-center gap-3">
            <div className="flex h-10 w-10 items-center justify-center rounded-xl border border-cyan-500/30 bg-cyan-500/10 text-cyan-400 shadow-inner shadow-cyan-500/10">
              <ShieldCheck className="h-5 w-5" />
            </div>
            <div>
              <div className="flex items-center gap-2">
                <h1 className="text-base font-semibold tracking-tight text-slate-100 sm:text-lg">
                  Cardano PQ Vault
                </h1>
                <span className="rounded-full border border-emerald-500/30 bg-emerald-500/10 px-2 py-0.5 text-[11px] font-medium text-emerald-300">
                  Preprod · WOTS+ Plutus V3
                </span>
              </div>
              <p className="text-xs text-slate-400">
                Safe-style Post-Quantum Smart Contract Vault · Zero Ed25519 spend exposure
              </p>
            </div>
          </div>

          <div className="flex items-center gap-2.5">
            <button
              type="button"
              onClick={() => setSettingsOpen(true)}
              className={`inline-flex items-center gap-1.5 rounded-lg border px-3 py-2 text-xs font-medium transition ${
                blockfrostKey
                  ? "border-slate-700 bg-slate-900 text-slate-200 hover:border-slate-600"
                  : "border-amber-500/40 bg-amber-500/10 text-amber-300 hover:bg-amber-500/20"
              }`}
            >
              <Settings className="h-3.5 w-3.5" />
              <span className="hidden sm:inline">
                {blockfrostKey ? "Blockfrost Connected" : "Set Blockfrost Key"}
              </span>
            </button>

            <div className="relative">
              {cip30Wallet ? (
                <div className="flex items-center gap-1.5 rounded-lg border border-cyan-500/35 bg-cyan-500/10 px-3 py-2 text-xs text-cyan-200">
                  <WalletIcon className="h-3.5 w-3.5 text-cyan-400" />
                  <span className="font-medium capitalize">{cip30WalletName}</span>
                  <span className="hidden font-mono text-cyan-300/80 md:inline">
                    {shortenHash(cip30Address, 9, 6)}
                  </span>
                  {cip30NetworkId !== null && cip30NetworkId !== 0 && (
                    <span className="rounded bg-rose-500/20 px-1.5 py-0.5 text-[10px] font-semibold text-rose-300">
                      Wrong Net
                    </span>
                  )}
                  <button
                    type="button"
                    onClick={onDisconnectWallet}
                    title="Disconnect CIP-30 wallet"
                    className="ml-1 rounded p-0.5 text-slate-400 hover:bg-slate-800 hover:text-slate-100"
                  >
                    <LogOut className="h-3.5 w-3.5" />
                  </button>
                </div>
              ) : (
                <button
                  type="button"
                  onClick={() => void handleToggleWalletMenu()}
                  className="inline-flex items-center gap-2 rounded-lg bg-cyan-500 px-3.5 py-2 text-xs font-semibold text-slate-950 shadow-sm shadow-cyan-500/20 transition hover:bg-cyan-400"
                >
                  <WalletIcon className="h-3.5 w-3.5" />
                  <span>Connect CIP-30</span>
                  <ChevronDown className="h-3.5 w-3.5" />
                </button>
              )}

              {walletMenuOpen && !cip30Wallet && (
                <div className="absolute right-0 mt-2 w-64 rounded-xl border border-slate-800 bg-slate-900 p-2 shadow-2xl">
                  <div className="mb-1.5 px-2 py-1 text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                    Browser CIP-30 Wallets
                  </div>
                  {installedWallets.length === 0 ? (
                    <div className="rounded-lg border border-slate-800 bg-slate-950/70 p-3 text-xs text-slate-400">
                      No CIP-30 Cardano wallet extension detected (Lace, Eternl, Vespr, Nami).
                      You can still generate WOTS+ seeds and inspect Preprod vaults in read-only mode.
                    </div>
                  ) : (
                    <div className="space-y-1">
                      {installedWallets.map((w) => (
                        <button
                          key={w.id}
                          type="button"
                          disabled={connectingId === w.id}
                          onClick={() => void handleConnect(w.id)}
                          className="flex w-full items-center justify-between rounded-lg px-2.5 py-2 text-left text-xs font-medium text-slate-200 transition hover:bg-slate-800 disabled:opacity-50"
                        >
                          <span className="flex items-center gap-2.5">
                            {w.icon && (
                              <img
                                src={w.icon}
                                alt={w.name}
                                className="h-5 w-5 rounded"
                              />
                            )}
                            <span className="capitalize">{w.name}</span>
                          </span>
                          <span className="text-[11px] text-cyan-400">
                            {connectingId === w.id ? "Connecting..." : "Enable"}
                          </span>
                        </button>
                      ))}
                    </div>
                  )}
                </div>
              )}
            </div>
          </div>
        </div>
      </header>

      {settingsOpen && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/80 p-4 backdrop-blur-sm">
          <div className="w-full max-w-md rounded-2xl border border-slate-800 bg-slate-900 p-5 shadow-2xl">
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-2 text-sm font-semibold text-slate-100">
                <KeyRound className="h-4 w-4 text-cyan-400" />
                Blockfrost Preprod Provider
              </div>
              <button
                type="button"
                onClick={() => setSettingsOpen(false)}
                className="rounded-lg p-1 text-slate-400 hover:bg-slate-800 hover:text-slate-100"
              >
                <X className="h-4 w-4" />
              </button>
            </div>
            <p className="mt-2 text-xs leading-relaxed text-slate-400">
              Stored strictly in your browser&apos;s <code className="text-slate-300">localStorage</code> to fetch Vault UTxOs, decode inline <code className="text-slate-300">PqWalletDatum</code>, and submit signed WOTS+ transactions. Script evaluation still runs 100% locally via Scalus WASM.
            </p>
            <div className="mt-4">
              <label className="block text-xs font-medium text-slate-300">
                Preprod API Key (<code className="text-slate-400">preprod...</code>)
              </label>
              <input
                type="password"
                value={keyDraft}
                onChange={(e) => setKeyDraft(e.target.value)}
                placeholder="preprod..."
                className="mt-1.5 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-xs text-slate-100 placeholder:text-slate-600 focus:border-cyan-500 focus:outline-none"
              />
            </div>
            <div className="mt-5 flex justify-end gap-2">
              <button
                type="button"
                onClick={() => setSettingsOpen(false)}
                className="rounded-lg border border-slate-700 px-3 py-1.5 text-xs font-medium text-slate-300 hover:bg-slate-800"
              >
                Cancel
              </button>
              <button
                type="button"
                onClick={() => {
                  onSaveBlockfrostKey(keyDraft);
                  setSettingsOpen(false);
                }}
                className="rounded-lg bg-cyan-500 px-3.5 py-1.5 text-xs font-semibold text-slate-950 hover:bg-cyan-400"
              >
                Save Key
              </button>
            </div>
          </div>
        </div>
      )}
    </>
  );
}
