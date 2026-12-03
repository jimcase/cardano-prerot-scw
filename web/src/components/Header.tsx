import { useEffect, useState } from "react";
import type { BrowserWallet, Wallet } from "@meshsdk/core";
import {
  AlertTriangle,
  CheckCircle2,
  ChevronDown,
  Globe,
  LogOut,
  Radio,
  Server,
  Settings,
  ShieldCheck,
  Wallet as WalletIcon,
  X,
} from "lucide-react";
import {
  fetchBackendHealth,
  fetchTipSlot,
  formatWalletError,
  getInstalledCip30Wallets,
  getProviderSummary,
  getSubmissionModeSummary,
  isCspDefaultAllowed,
  isProviderConfigured,
  shortenHash,
  validateEndpointUrl,
  type BackendHealth,
  type ChainProviderKind,
  type ProviderConfig,
  type TxSubmissionMode,
} from "../lib/cardano";

interface HeaderProps {
  providerConfig: ProviderConfig;
  onSaveProviderConfig: (next: ProviderConfig) => void;
  cip30Wallet: BrowserWallet | null;
  cip30WalletName: string;
  cip30Address: string;
  cip30NetworkId: number | null;
  onConnectWallet: (walletId: string) => Promise<void>;
  onDisconnectWallet: () => void;
}

const PROVIDER_OPTIONS: Array<{
  kind: ChainProviderKind;
  title: string;
  subtitle: string;
}> = [
  {
    kind: "blockfrost-direct",
    title: "Blockfrost Preprod (Direct in Browser)",
    subtitle:
      "Configurable in UI with your own preprod... API key stored in browser localStorage. Works without any backend.",
  },
  {
    kind: "koios-proxy",
    title: "Koios Preprod (Via Backend Proxy /api/koios · Zero Key)",
    subtitle:
      "Zero API key required anywhere; routes Koios calls through server/ to satisfy browser CORS policies.",
  },
  {
    kind: "backend-proxy",
    title: "Blockfrost Backend Proxy (/api/blockfrost)",
    subtitle:
      "Zero API keys in browser; forwards allowlisted routes to a server-held Blockfrost key.",
  },
  {
    kind: "koios-preprod",
    title: "Koios Preprod (Direct Endpoint)",
    subtitle:
      "Direct https://preprod.koios.rest/api/v1 (note: public preprod.koios.rest may reject browser CORS without proxy).",
  },
  {
    kind: "custom-blockfrost",
    title: "Custom Blockfrost / RYO Endpoint",
    subtitle:
      "Connect to a self-hosted Blockfrost/Blockfrost-compatible URL and optional project_id.",
  },
  {
    kind: "custom-koios",
    title: "Custom Koios / PostgREST Endpoint",
    subtitle:
      "Connect to a private or CORS-enabled Koios endpoint URL and optional Bearer token.",
  },
  {
    kind: "maestro-preprod",
    title: "Maestro Preprod (Direct)",
    subtitle: "Uses https://preprod.gomaestro-api.org/v1 with your Maestro key.",
  },
];

const SUBMISSION_OPTIONS: Array<{
  mode: TxSubmissionMode;
  title: string;
  subtitle: string;
}> = [
  {
    mode: "cip30",
    title: "Connected CIP-30 Wallet (Default)",
    subtitle: "Submits through Lace / Eternl / Vespr connected browser wallet.",
  },
  {
    mode: "provider",
    title: "Active Chain Provider",
    subtitle:
      "Submits via Blockfrost Direct, Koios Preprod, Backend Proxy, Maestro, or your Custom endpoint.",
  },
  {
    mode: "backend-relay",
    title: "Trusted SPO Relay (Backend Proxy)",
    subtitle:
      "Submits via /api/relay/submit using server-side PrivateRelaySubmitter (SPO HTTP/mTLS/Ogmios), minimizing early third-party API exposure.",
  },
  {
    mode: "custom-submit-api",
    title: "Custom Submit API / Ogmios Endpoint",
    subtitle:
      "Direct POST to a user-configured cardano-submit-api or Ogmios JSON-RPC endpoint.",
  },
];

export function Header({
  providerConfig,
  onSaveProviderConfig,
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
  const [draft, setDraft] = useState<ProviderConfig>(providerConfig);
  const [backendHealth, setBackendHealth] = useState<BackendHealth | null>(null);
  const [testingConn, setTestingConn] = useState(false);
  const [testResult, setTestResult] = useState<{
    ok: boolean;
    message: string;
  } | null>(null);
  const [connectingId, setConnectingId] = useState<string | null>(null);

  useEffect(() => {
    setDraft(providerConfig);
  }, [providerConfig]);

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
    void fetchBackendHealth().then(setBackendHealth);
  }, []);

  const handleOpenSettings = () => {
    setDraft(providerConfig);
    setTestResult(null);
    setSettingsOpen(true);
    void fetchBackendHealth().then(setBackendHealth);
  };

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

  const handleTestConnection = async () => {
    setTestingConn(true);
    setTestResult(null);
    try {
      if (
        draft.kind === "backend-proxy" ||
        draft.kind === "koios-proxy" ||
        draft.kind === "custom-blockfrost" ||
        draft.kind === "custom-koios"
      ) {
        validateEndpointUrl(
          draft.kind === "backend-proxy"
            ? draft.proxyBaseUrl
            : draft.kind === "koios-proxy"
              ? draft.koiosProxyBaseUrl
              : draft.customUrl
        );
      }
      const slot = await fetchTipSlot(draft);
      setTestResult({
        ok: true,
        message: `Connected cleanly · Preprod tip slot #${slot.toLocaleString()}`,
      });
    } catch (err) {
      setTestResult({
        ok: false,
        message: formatWalletError(err),
      });
    } finally {
      setTestingConn(false);
    }
  };

  const handleSave = () => {
    setTestResult(null);
    try {
      if (draft.kind === "backend-proxy") {
        validateEndpointUrl(draft.proxyBaseUrl || "/api/blockfrost");
      } else if (draft.kind === "koios-proxy") {
        validateEndpointUrl(draft.koiosProxyBaseUrl || "/api/koios");
      } else if (
        draft.kind === "custom-blockfrost" ||
        draft.kind === "custom-koios"
      ) {
        validateEndpointUrl(draft.customUrl);
      }
      if (draft.submissionMode === "backend-relay") {
        validateEndpointUrl(draft.relayProxyUrl || "/api/relay/submit");
      } else if (draft.submissionMode === "custom-submit-api") {
        validateEndpointUrl(draft.customSubmitUrl);
      }
      onSaveProviderConfig(draft);
      setSettingsOpen(false);
    } catch (err) {
      setTestResult({
        ok: false,
        message: err instanceof Error ? err.message : String(err),
      });
    }
  };

  const configured = isProviderConfigured(providerConfig);
  const customCspWarning =
    ((draft.kind === "custom-blockfrost" || draft.kind === "custom-koios") &&
      draft.customUrl.trim() &&
      !isCspDefaultAllowed(draft.customUrl)) ||
    (draft.submissionMode === "custom-submit-api" &&
      draft.customSubmitUrl.trim() &&
      !isCspDefaultAllowed(draft.customSubmitUrl));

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
              onClick={handleOpenSettings}
              className={`inline-flex items-center gap-1.5 rounded-lg border px-3 py-2 text-xs font-medium transition ${
                configured
                  ? "border-slate-700 bg-slate-900 text-slate-200 hover:border-slate-600"
                  : "border-amber-500/40 bg-amber-500/10 text-amber-300 hover:bg-amber-500/20"
              }`}
            >
              <Settings className="h-3.5 w-3.5" />
              <span className="hidden sm:inline">
                {getProviderSummary(providerConfig)}
              </span>
              {providerConfig.submissionMode !== "cip30" && (
                <span className="hidden rounded bg-cyan-500/15 px-1.5 py-0.5 text-[10px] font-semibold text-cyan-300 lg:inline">
                  {getSubmissionModeSummary(providerConfig)}
                </span>
              )}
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
        <div className="fixed inset-0 z-50 flex items-center justify-center overflow-y-auto bg-slate-950/85 p-4 backdrop-blur-sm">
          <div className="my-8 w-full max-w-2xl rounded-2xl border border-slate-800 bg-slate-900 p-5 shadow-2xl">
            <div className="flex items-center justify-between border-b border-slate-800 pb-3">
              <div className="flex items-center gap-2 text-sm font-semibold text-slate-100">
                <Globe className="h-4 w-4 text-cyan-400" />
                Network Provider &amp; Trusted Relay Settings
              </div>
              <button
                type="button"
                onClick={() => setSettingsOpen(false)}
                className="rounded-lg p-1 text-slate-400 hover:bg-slate-800 hover:text-slate-100"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            <div className="mt-4 space-y-5">
              {/* Backend health strip */}
              <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-slate-800 bg-slate-950/80 px-3.5 py-2.5 text-xs">
                <div className="flex items-center gap-2 text-slate-300">
                  <Server className="h-3.5 w-3.5 text-cyan-400" />
                  <span>Optional Backend Proxy (`server/`):</span>
                </div>
                {backendHealth ? (
                  <div className="flex flex-wrap items-center gap-2">
                    <span
                      className={`rounded-full px-2 py-0.5 text-[11px] font-medium ${
                        backendHealth.koiosProxyConfigured
                          ? "bg-emerald-500/15 text-emerald-300"
                          : "bg-slate-800 text-slate-400"
                      }`}
                    >
                      Koios Proxy:{" "}
                      {backendHealth.koiosProxyConfigured
                        ? "Active (Zero Key)"
                        : "Off"}
                    </span>
                    <span
                      className={`rounded-full px-2 py-0.5 text-[11px] font-medium ${
                        backendHealth.blockfrostProxyConfigured
                          ? "bg-emerald-500/15 text-emerald-300"
                          : "bg-slate-800 text-slate-400"
                      }`}
                    >
                      Blockfrost Proxy:{" "}
                      {backendHealth.blockfrostProxyConfigured
                        ? "Active (Key Server-Side)"
                        : "Not Configured"}
                    </span>
                    <span
                      className={`rounded-full px-2 py-0.5 text-[11px] font-medium ${
                        backendHealth.privateRelayConfigured
                          ? "bg-emerald-500/15 text-emerald-300"
                          : "bg-slate-800 text-slate-400"
                      }`}
                    >
                      SPO Relay:{" "}
                      {backendHealth.privateRelayConfigured
                        ? `${backendHealth.privateRelayCount} (${backendHealth.privateRelayProtocol})`
                        : "Off"}
                    </span>
                  </div>
                ) : (
                  <span className="text-slate-400">
                    Standalone browser mode (using Koios / Direct UI keys directly)
                  </span>
                )}
              </div>

              {/* Chain Data Provider */}
              <div>
                <label className="block text-xs font-semibold uppercase tracking-wider text-slate-400">
                  1. Chain Data Provider (UTxOs, Datum &amp; Staking)
                </label>
                <select
                  value={draft.kind}
                  onChange={(e) =>
                    setDraft({
                      ...draft,
                      kind: e.target.value as ChainProviderKind,
                    })
                  }
                  className="mt-1.5 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs font-medium text-slate-100 focus:border-cyan-500 focus:outline-none"
                >
                  {PROVIDER_OPTIONS.map((opt) => (
                    <option key={opt.kind} value={opt.kind}>
                      {opt.title}
                    </option>
                  ))}
                </select>
                <p className="mt-1.5 text-[11px] text-slate-400">
                  {PROVIDER_OPTIONS.find((o) => o.kind === draft.kind)?.subtitle}
                </p>

                {(draft.kind === "koios-preprod" || draft.kind === "koios-proxy") && (
                  <div className="mt-3 space-y-3">
                    {draft.kind === "koios-proxy" && (
                      <div>
                        <label className="block text-xs font-medium text-slate-300">
                          Koios Proxy Path or URL
                        </label>
                        <input
                          type="text"
                          value={draft.koiosProxyBaseUrl}
                          onChange={(e) =>
                            setDraft({
                              ...draft,
                              koiosProxyBaseUrl: e.target.value,
                            })
                          }
                          placeholder="/api/koios"
                          className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-xs text-slate-100 placeholder:text-slate-600 focus:border-cyan-500 focus:outline-none"
                        />
                      </div>
                    )}
                    <div>
                      <label className="block text-xs font-medium text-slate-300">
                        Optional Koios Bearer Token (leave blank for public free tier)
                      </label>
                      <input
                        type="password"
                        value={draft.koiosToken}
                        onChange={(e) =>
                          setDraft({ ...draft, koiosToken: e.target.value })
                        }
                        placeholder="Optional JWT Bearer token"
                        className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-xs text-slate-100 placeholder:text-slate-600 focus:border-cyan-500 focus:outline-none"
                      />
                    </div>
                  </div>
                )}

                {draft.kind === "blockfrost-direct" && (
                  <div className="mt-3">
                    <label className="block text-xs font-medium text-slate-300">
                      Blockfrost Preprod Project ID (<code className="text-slate-400">preprod...</code>)
                    </label>
                    <input
                      type="password"
                      value={draft.blockfrostApiKey}
                      onChange={(e) =>
                        setDraft({ ...draft, blockfrostApiKey: e.target.value })
                      }
                      placeholder="preprod..."
                      className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-xs text-slate-100 placeholder:text-slate-600 focus:border-cyan-500 focus:outline-none"
                    />
                  </div>
                )}

                {draft.kind === "backend-proxy" && (
                  <div className="mt-3">
                    <label className="block text-xs font-medium text-slate-300">
                      Proxy Base Path or URL
                    </label>
                    <input
                      type="text"
                      value={draft.proxyBaseUrl}
                      onChange={(e) =>
                        setDraft({ ...draft, proxyBaseUrl: e.target.value })
                      }
                      placeholder="/api/blockfrost"
                      className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-xs text-slate-100 placeholder:text-slate-600 focus:border-cyan-500 focus:outline-none"
                    />
                  </div>
                )}

                {(draft.kind === "custom-blockfrost" ||
                  draft.kind === "custom-koios") && (
                  <div className="mt-3 grid gap-3 sm:grid-cols-2">
                    <div>
                      <label className="block text-xs font-medium text-slate-300">
                        Custom Endpoint URL
                      </label>
                      <input
                        type="text"
                        value={draft.customUrl}
                        onChange={(e) =>
                          setDraft({ ...draft, customUrl: e.target.value })
                        }
                        placeholder={
                          draft.kind === "custom-koios"
                            ? "https://my-koios.example/api/v1"
                            : "https://my-blockfrost.example/api/v0"
                        }
                        className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-xs text-slate-100 placeholder:text-slate-600 focus:border-cyan-500 focus:outline-none"
                      />
                    </div>
                    <div>
                      <label className="block text-xs font-medium text-slate-300">
                        {draft.kind === "custom-koios"
                          ? "Optional Bearer Token"
                          : "Optional project_id Header"}
                      </label>
                      <input
                        type="password"
                        value={
                          draft.kind === "custom-koios"
                            ? draft.koiosToken
                            : draft.customApiKey
                        }
                        onChange={(e) =>
                          draft.kind === "custom-koios"
                            ? setDraft({ ...draft, koiosToken: e.target.value })
                            : setDraft({ ...draft, customApiKey: e.target.value })
                        }
                        placeholder="Optional credential"
                        className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-xs text-slate-100 placeholder:text-slate-600 focus:border-cyan-500 focus:outline-none"
                      />
                    </div>
                  </div>
                )}

                {draft.kind === "maestro-preprod" && (
                  <div className="mt-3">
                    <label className="block text-xs font-medium text-slate-300">
                      Maestro Preprod API Key
                    </label>
                    <input
                      type="password"
                      value={draft.maestroApiKey}
                      onChange={(e) =>
                        setDraft({ ...draft, maestroApiKey: e.target.value })
                      }
                      placeholder="Maestro Preprod key"
                      className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-xs text-slate-100 placeholder:text-slate-600 focus:border-cyan-500 focus:outline-none"
                    />
                  </div>
                )}
              </div>

              {/* Tx Submission Route */}
              <div className="border-t border-slate-800 pt-4">
                <label className="flex items-center gap-1.5 text-xs font-semibold uppercase tracking-wider text-slate-400">
                  <Radio className="h-3.5 w-3.5 text-cyan-400" />
                  2. Transaction Submission Route
                </label>
                <select
                  value={draft.submissionMode}
                  onChange={(e) =>
                    setDraft({
                      ...draft,
                      submissionMode: e.target.value as TxSubmissionMode,
                    })
                  }
                  className="mt-1.5 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs font-medium text-slate-100 focus:border-cyan-500 focus:outline-none"
                >
                  {SUBMISSION_OPTIONS.map((opt) => (
                    <option key={opt.mode} value={opt.mode}>
                      {opt.title}
                    </option>
                  ))}
                </select>
                <p className="mt-1.5 text-[11px] text-slate-400">
                  {
                    SUBMISSION_OPTIONS.find(
                      (o) => o.mode === draft.submissionMode
                    )?.subtitle
                  }
                </p>

                {draft.submissionMode === "backend-relay" && (
                  <div className="mt-3">
                    <label className="block text-xs font-medium text-slate-300">
                      Backend Relay Submit Path
                    </label>
                    <input
                      type="text"
                      value={draft.relayProxyUrl}
                      onChange={(e) =>
                        setDraft({ ...draft, relayProxyUrl: e.target.value })
                      }
                      placeholder="/api/relay/submit"
                      className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-xs text-slate-100 placeholder:text-slate-600 focus:border-cyan-500 focus:outline-none"
                    />
                  </div>
                )}

                {draft.submissionMode === "custom-submit-api" && (
                  <div className="mt-3 grid gap-3 sm:grid-cols-3">
                    <div className="sm:col-span-2">
                      <label className="block text-xs font-medium text-slate-300">
                        Submit Endpoint URL
                      </label>
                      <input
                        type="text"
                        value={draft.customSubmitUrl}
                        onChange={(e) =>
                          setDraft({ ...draft, customSubmitUrl: e.target.value })
                        }
                        placeholder="https://spo-relay.example/api/submit/tx"
                        className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-xs text-slate-100 placeholder:text-slate-600 focus:border-cyan-500 focus:outline-none"
                      />
                    </div>
                    <div>
                      <label className="block text-xs font-medium text-slate-300">
                        Protocol
                      </label>
                      <select
                        value={draft.customSubmitProtocol}
                        onChange={(e) =>
                          setDraft({
                            ...draft,
                            customSubmitProtocol: e.target.value as
                              | "cardano-submit-api"
                              | "ogmios",
                          })
                        }
                        className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-100 focus:border-cyan-500 focus:outline-none"
                      >
                        <option value="cardano-submit-api">
                          cardano-submit-api
                        </option>
                        <option value="ogmios">Ogmios JSON-RPC</option>
                      </select>
                    </div>
                  </div>
                )}
              </div>

              {customCspWarning && (
                <div className="flex items-start gap-2 rounded-lg border border-amber-500/35 bg-amber-500/10 p-3 text-[11px] text-amber-200">
                  <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-amber-400" />
                  <span>
                    Production builds enforce strict CSP{" "}
                    <code className="text-amber-100">connect-src</code>. To call a custom external domain directly from browser, include it in{" "}
                    <code className="text-amber-100">VITE_CSP_EXTRA_CONNECT_SRC</code> /{" "}
                    <code className="text-amber-100">CSP_EXTRA_CONNECT_SRC</code>, or proxy it via{" "}
                    <code className="text-amber-100">&apos;self&apos;</code>.
                  </span>
                </div>
              )}

              {testResult && (
                <div
                  className={`flex items-start gap-2 rounded-lg border p-3 text-xs ${
                    testResult.ok
                      ? "border-emerald-500/35 bg-emerald-500/10 text-emerald-200"
                      : "border-rose-500/35 bg-rose-500/10 text-rose-200"
                  }`}
                >
                  {testResult.ok ? (
                    <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-emerald-400" />
                  ) : (
                    <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-rose-400" />
                  )}
                  <span>{testResult.message}</span>
                </div>
              )}
            </div>

            <div className="mt-6 flex flex-wrap items-center justify-between gap-2 border-t border-slate-800 pt-4">
              <button
                type="button"
                disabled={testingConn}
                onClick={() => void handleTestConnection()}
                className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs font-medium text-slate-200 hover:border-cyan-500/50 disabled:opacity-50"
              >
                {testingConn ? "Testing..." : "Test Connection"}
              </button>

              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={() => setSettingsOpen(false)}
                  className="rounded-lg border border-slate-700 px-3 py-1.5 text-xs font-medium text-slate-300 hover:bg-slate-800"
                >
                  Cancel
                </button>
                <button
                  type="button"
                  onClick={handleSave}
                  className="rounded-lg bg-cyan-500 px-3.5 py-1.5 text-xs font-semibold text-slate-950 hover:bg-cyan-400"
                >
                  Save Settings
                </button>
              </div>
            </div>
          </div>
        </div>
      )}
    </>
  );
}
