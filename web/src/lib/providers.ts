import {
  BlockfrostProvider,
  BrowserWallet,
  KoiosProvider,
  MaestroProvider,
  type IFetcher,
  type ISubmitter,
} from "@meshsdk/core";

export type ChainProviderKind =
  | "koios-proxy"
  | "koios-preprod"
  | "blockfrost-direct"
  | "backend-proxy"
  | "custom-blockfrost"
  | "custom-koios"
  | "maestro-preprod";

export type TxSubmissionMode =
  | "cip30"
  | "provider"
  | "backend-relay"
  | "custom-submit-api";

export interface ProviderConfig {
  kind: ChainProviderKind;
  blockfrostApiKey: string;
  koiosToken: string;
  maestroApiKey: string;
  proxyBaseUrl: string;
  koiosProxyBaseUrl: string;
  customUrl: string;
  customApiKey: string;
  submissionMode: TxSubmissionMode;
  relayProxyUrl: string;
  customSubmitUrl: string;
  customSubmitProtocol: "cardano-submit-api" | "ogmios";
  customSubmitHeaderName: string;
  customSubmitHeaderValue: string;
}

export interface BackendHealth {
  ok: boolean;
  network: string;
  blockfrostProxyConfigured: boolean;
  koiosProxyConfigured: boolean;
  privateRelayConfigured: boolean;
  privateRelayCount: number;
  privateRelayProtocol: "cardano-submit-api" | "ogmios";
}

export interface LiveStakingInfo {
  registered: boolean;
  active: boolean;
  poolId: string | null;
  drepId: string | null;
  controlledAmount: bigint;
  withdrawableRewards: bigint;
}

const STORAGE_PROVIDER_CONFIG_KEY = "pq_vault_provider_config_v2";
const LEGACY_BLOCKFROST_KEY = "pq_vault_blockfrost_key_v1";

export const DEFAULT_CONNECT_ORIGINS = [
  "https://cardano-preprod.blockfrost.io",
  "https://preprod.koios.rest",
  "https://preprod.gomaestro-api.org",
];

function getEnvBlockfrostKey(): string {
  try {
    return (
      (import.meta as { env?: Record<string, string | undefined> }).env
        ?.VITE_BLOCKFROST_API_KEY || ""
    ).trim();
  } catch {
    return "";
  }
}

export function defaultProviderConfig(): ProviderConfig {
  const legacyKey = (() => {
    try {
      return localStorage.getItem(LEGACY_BLOCKFROST_KEY)?.trim() || "";
    } catch {
      return "";
    }
  })();
  const initialKey = legacyKey || getEnvBlockfrostKey();

  return {
    kind: "blockfrost-direct",
    blockfrostApiKey: initialKey,
    koiosToken: "",
    maestroApiKey: "",
    proxyBaseUrl: "/api/blockfrost",
    koiosProxyBaseUrl: "/api/koios",
    customUrl: "",
    customApiKey: "",
    submissionMode: "cip30",
    relayProxyUrl: "/api/relay/submit",
    customSubmitUrl: "",
    customSubmitProtocol: "cardano-submit-api",
    customSubmitHeaderName: "",
    customSubmitHeaderValue: "",
  };
}

export function hasSavedProviderConfig(): boolean {
  try {
    return Boolean(localStorage.getItem(STORAGE_PROVIDER_CONFIG_KEY));
  } catch {
    return false;
  }
}

export function loadProviderConfig(): ProviderConfig {
  const base = defaultProviderConfig();
  try {
    const raw = localStorage.getItem(STORAGE_PROVIDER_CONFIG_KEY);
    if (!raw) return base;
    const parsed = JSON.parse(raw) as Partial<ProviderConfig>;
    return {
      ...base,
      ...parsed,
    };
  } catch {
    return base;
  }
}

export function saveProviderConfig(config: ProviderConfig): void {
  const clean: ProviderConfig = {
    ...config,
    blockfrostApiKey: config.blockfrostApiKey.trim(),
    koiosToken: config.koiosToken.trim(),
    maestroApiKey: config.maestroApiKey.trim(),
    proxyBaseUrl: config.proxyBaseUrl.trim() || "/api/blockfrost",
    koiosProxyBaseUrl: config.koiosProxyBaseUrl.trim() || "/api/koios",
    customUrl: config.customUrl.trim(),
    customApiKey: config.customApiKey.trim(),
    relayProxyUrl: config.relayProxyUrl.trim() || "/api/relay/submit",
    customSubmitUrl: config.customSubmitUrl.trim(),
    customSubmitHeaderName: config.customSubmitHeaderName.trim(),
    customSubmitHeaderValue: config.customSubmitHeaderValue.trim(),
  };
  localStorage.setItem(STORAGE_PROVIDER_CONFIG_KEY, JSON.stringify(clean));
  try {
    if (clean.blockfrostApiKey) {
      localStorage.setItem(LEGACY_BLOCKFROST_KEY, clean.blockfrostApiKey);
    } else {
      localStorage.removeItem(LEGACY_BLOCKFROST_KEY);
    }
  } catch {
    // Ignore storage quota errors
  }
}

export function validateEndpointUrl(rawUrl: string): string {
  const trimmed = rawUrl.trim().replace(/\/+$/, "");
  if (!trimmed) {
    throw new Error("Endpoint URL cannot be empty.");
  }
  if (trimmed.startsWith("/")) {
    if (trimmed.startsWith("//") || trimmed.includes("..")) {
      throw new Error("Invalid relative proxy path.");
    }
    return trimmed;
  }
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new Error("Invalid endpoint URL. Use https://... or a /api/... proxy path.");
  }
  const isLocalHttp =
    parsed.protocol === "http:" &&
    (parsed.hostname === "localhost" || parsed.hostname === "127.0.0.1");
  if (parsed.protocol !== "https:" && !isLocalHttp) {
    throw new Error(
      "Insecure http:// endpoints are blocked except localhost / 127.0.0.1. Use https://."
    );
  }
  return trimmed;
}

export function isCspDefaultAllowed(urlOrPath: string): boolean {
  const trimmed = urlOrPath.trim();
  if (!trimmed || trimmed.startsWith("/")) return true;
  try {
    const parsed = new URL(trimmed);
    return (
      DEFAULT_CONNECT_ORIGINS.includes(parsed.origin) ||
      (typeof window !== "undefined" && parsed.origin === window.location.origin)
    );
  } catch {
    return true;
  }
}

export function isProviderConfigured(config: ProviderConfig): boolean {
  switch (config.kind) {
    case "koios-proxy":
      return Boolean(config.koiosProxyBaseUrl.trim());
    case "koios-preprod":
      return true;
    case "blockfrost-direct":
      return Boolean(config.blockfrostApiKey.trim());
    case "backend-proxy":
      return Boolean(config.proxyBaseUrl.trim());
    case "custom-blockfrost":
    case "custom-koios":
      return Boolean(config.customUrl.trim());
    case "maestro-preprod":
      return Boolean(config.maestroApiKey.trim());
  }
}

export function getProviderSummary(config: ProviderConfig): string {
  switch (config.kind) {
    case "koios-proxy":
      return "Koios Proxy";
    case "koios-preprod":
      return "Koios Direct";
    case "blockfrost-direct":
      return config.blockfrostApiKey.trim()
        ? "Blockfrost Direct"
        : "Set Provider / Key";
    case "backend-proxy":
      return "Backend Proxy";
    case "custom-blockfrost":
      return "Custom Blockfrost";
    case "custom-koios":
      return "Custom Koios";
    case "maestro-preprod":
      return config.maestroApiKey.trim() ? "Maestro Direct" : "Set Maestro Key";
  }
}

export function getSubmissionModeSummary(config: ProviderConfig): string {
  switch (config.submissionMode) {
    case "cip30":
      return "CIP-30 Wallet";
    case "provider":
      return getProviderSummary(config);
    case "backend-relay":
      return "Trusted SPO Relay";
    case "custom-submit-api":
      return config.customSubmitProtocol === "ogmios"
        ? "Custom Ogmios"
        : "Custom Submit API";
  }
}

function getAxiosInstance(provider: unknown): {
  defaults?: { headers?: Record<string, Record<string, string>> & { common?: Record<string, string> } };
} | null {
  if (typeof provider !== "object" || provider === null) return null;
  const ax = (provider as { _axiosInstance?: unknown })._axiosInstance;
  return typeof ax === "object" && ax !== null
    ? (ax as { defaults?: { headers?: Record<string, Record<string, string>> & { common?: Record<string, string> } } })
    : null;
}

function applyKoiosAxiosAuth(provider: unknown, token: string): void {
  const ax = getAxiosInstance(provider);
  if (!ax?.defaults?.headers) return;
  if (token) {
    ax.defaults.headers.common = ax.defaults.headers.common ?? {};
    ax.defaults.headers.common["Authorization"] = `Bearer ${token}`;
  } else {
    delete (ax.defaults.headers as Record<string, unknown>)["Authorization"];
    if (ax.defaults.headers.common) {
      delete ax.defaults.headers.common["Authorization"];
    }
  }
}

function resolveAbsoluteKoiosUrl(base: string): string {
  const clean = validateEndpointUrl(base);
  if (clean.startsWith("/") && typeof window !== "undefined") {
    return `${window.location.origin}${clean}`;
  }
  return clean;
}

export function createChainProvider(
  config: ProviderConfig
): IFetcher & ISubmitter {
  switch (config.kind) {
    case "koios-proxy": {
      const absUrl = resolveAbsoluteKoiosUrl(
        config.koiosProxyBaseUrl || "/api/koios"
      );
      const token = config.koiosToken.trim();
      const provider = new KoiosProvider(absUrl);
      applyKoiosAxiosAuth(provider, token);
      return provider;
    }

    case "koios-preprod": {
      const token = config.koiosToken.trim();
      if (token) {
        return new KoiosProvider("preprod", token);
      }
      // Mesh's TypeScript overload omits the 1-arg constructor even though runtime supports it without Bearer header.
      return new (KoiosProvider as unknown as new (
        network: "preprod"
      ) => KoiosProvider)("preprod");
    }

    case "blockfrost-direct": {
      const key = config.blockfrostApiKey.trim();
      if (!key) {
        throw new Error(
          "Configure a Blockfrost Preprod API key in Network Settings (or enable Koios / Backend Proxy)."
        );
      }
      return new BlockfrostProvider(key);
    }

    case "backend-proxy": {
      const base = validateEndpointUrl(config.proxyBaseUrl || "/api/blockfrost");
      return new BlockfrostProvider(base);
    }

    case "custom-blockfrost": {
      const base = validateEndpointUrl(config.customUrl);
      const provider = new BlockfrostProvider(base);
      const apiKey = config.customApiKey.trim();
      if (apiKey) {
        const ax = getAxiosInstance(provider);
        if (ax?.defaults?.headers) {
          ax.defaults.headers.common = ax.defaults.headers.common ?? {};
          ax.defaults.headers.common["project_id"] = apiKey;
        }
      }
      return provider;
    }

    case "custom-koios": {
      const base = validateEndpointUrl(config.customUrl);
      const token = config.koiosToken.trim();
      const provider = new KoiosProvider(base);
      applyKoiosAxiosAuth(provider, token);
      return provider;
    }

    case "maestro-preprod": {
      const apiKey = config.maestroApiKey.trim();
      if (!apiKey) {
        throw new Error("Configure a Maestro Preprod API key in Network Settings.");
      }
      return new MaestroProvider({
        network: "Preprod",
        apiKey,
      });
    }
  }
}

function hexToBytes(hex: string): Uint8Array {
  const clean = hex.trim();
  if (clean.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(clean)) {
    throw new Error("Invalid CBOR transaction hex");
  }
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i += 1) {
    out[i] = Number.parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

class HttpTxSubmitter implements ISubmitter {
  constructor(
    private readonly endpoint: string,
    private readonly mode: "proxy-relay" | "cardano-submit-api" | "ogmios",
    private readonly extraHeaders: Record<string, string> = {}
  ) {}

  async submitTx(txCborHex: string): Promise<string> {
    if (this.mode === "proxy-relay") {
      const res = await fetch(this.endpoint, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          ...this.extraHeaders,
        },
        body: JSON.stringify({ txCborHex }),
      });
      const text = await res.text();
      if (!res.ok) {
        throw new Error(`Private relay proxy failed (${res.status}): ${text}`);
      }
      const parsed = JSON.parse(text) as { txHash?: string };
      if (!parsed.txHash) {
        throw new Error(`Unexpected relay proxy response: ${text}`);
      }
      return parsed.txHash;
    }

    if (this.mode === "ogmios") {
      const res = await fetch(this.endpoint, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          ...this.extraHeaders,
        },
        body: JSON.stringify({
          jsonrpc: "2.0",
          method: "submitTransaction",
          params: { transaction: { cbor: txCborHex } },
          id: 1,
        }),
      });
      const text = await res.text();
      if (!res.ok) {
        throw new Error(`Ogmios submit failed (${res.status}): ${text}`);
      }
      const parsed = JSON.parse(text) as {
        result?: { transaction?: { id?: string } };
        error?: { message?: string };
      };
      if (parsed.error) {
        throw new Error(`Ogmios error: ${parsed.error.message ?? text}`);
      }
      const txId = parsed.result?.transaction?.id;
      if (!txId) throw new Error(`Unexpected Ogmios response: ${text}`);
      return txId;
    }

    const bytes = hexToBytes(txCborHex);
    const bodyBuf = new ArrayBuffer(bytes.byteLength);
    new Uint8Array(bodyBuf).set(bytes);
    const res = await fetch(this.endpoint, {
      method: "POST",
      headers: {
        "Content-Type": "application/cbor",
        ...this.extraHeaders,
      },
      body: bodyBuf,
    });
    const text = (await res.text()).trim();
    if (!res.ok) {
      throw new Error(`cardano-submit-api failed (${res.status}): ${text}`);
    }
    if (/^[0-9a-fA-F]{64}$/.test(text)) {
      return text.toLowerCase();
    }
    const parsed = JSON.parse(text) as string | { txId?: string; txHash?: string };
    if (typeof parsed === "string") return parsed.toLowerCase();
    if (parsed.txId) return parsed.txId.toLowerCase();
    if (parsed.txHash) return parsed.txHash.toLowerCase();
    throw new Error(`Unexpected submit-api response: ${text}`);
  }
}

export function createTxSubmitter(
  config: ProviderConfig,
  cip30Wallet: BrowserWallet | null
): ISubmitter {
  if (config.submissionMode === "provider") {
    return createChainProvider(config);
  }
  if (config.submissionMode === "backend-relay") {
    const url = validateEndpointUrl(config.relayProxyUrl || "/api/relay/submit");
    return new HttpTxSubmitter(url, "proxy-relay");
  }
  if (config.submissionMode === "custom-submit-api") {
    const url = validateEndpointUrl(config.customSubmitUrl);
    const headers: Record<string, string> = {};
    if (config.customSubmitHeaderName.trim() && config.customSubmitHeaderValue.trim()) {
      headers[config.customSubmitHeaderName.trim()] =
        config.customSubmitHeaderValue.trim();
    }
    return new HttpTxSubmitter(url, config.customSubmitProtocol, headers);
  }
  if (!cip30Wallet) {
    throw new Error("Connect a CIP-30 wallet first to submit transactions.");
  }
  return cip30Wallet;
}

export async function fetchBackendHealth(
  healthUrl = "/api/health"
): Promise<BackendHealth | null> {
  try {
    const res = await fetch(healthUrl, { cache: "no-store" });
    const ct = res.headers.get("content-type") || "";
    if (!res.ok || !ct.includes("application/json")) {
      return null;
    }
    const json = (await res.json()) as Partial<BackendHealth>;
    if (typeof json.ok !== "boolean") return null;
    return {
      ok: json.ok,
      network: String(json.network || "preprod"),
      blockfrostProxyConfigured: Boolean(json.blockfrostProxyConfigured),
      koiosProxyConfigured: Boolean(json.koiosProxyConfigured),
      privateRelayConfigured: Boolean(json.privateRelayConfigured),
      privateRelayCount: Number(json.privateRelayCount || 0),
      privateRelayProtocol:
        json.privateRelayProtocol === "ogmios"
          ? "ogmios"
          : "cardano-submit-api",
    };
  } catch {
    return null;
  }
}

function resolveBlockfrostHttp(config: ProviderConfig): {
  baseUrl: string;
  headers: Record<string, string>;
} {
  if (config.kind === "blockfrost-direct") {
    const key = config.blockfrostApiKey.trim();
    if (!key) {
      throw new Error("Configure a Blockfrost Preprod API key first");
    }
    return {
      baseUrl: "https://cardano-preprod.blockfrost.io/api/v0",
      headers: { project_id: key },
    };
  }
  if (config.kind === "backend-proxy") {
    return {
      baseUrl: validateEndpointUrl(config.proxyBaseUrl || "/api/blockfrost"),
      headers: {},
    };
  }
  if (config.kind === "custom-blockfrost") {
    const headers: Record<string, string> = {};
    if (config.customApiKey.trim()) {
      headers.project_id = config.customApiKey.trim();
    }
    return {
      baseUrl: validateEndpointUrl(config.customUrl),
      headers,
    };
  }
  throw new Error(`Not a Blockfrost-compatible provider: ${config.kind}`);
}

function resolveKoiosHttp(config: ProviderConfig): {
  baseUrl: string;
  headers: Record<string, string>;
} {
  const baseUrl =
    config.kind === "koios-proxy"
      ? validateEndpointUrl(config.koiosProxyBaseUrl || "/api/koios")
      : config.kind === "custom-koios"
        ? validateEndpointUrl(config.customUrl)
        : "https://preprod.koios.rest/api/v1";
  const headers: Record<string, string> = {};
  if (config.koiosToken.trim()) {
    headers.Authorization = `Bearer ${config.koiosToken.trim()}`;
  }
  return { baseUrl, headers };
}

function isKoiosKind(kind: ChainProviderKind): boolean {
  return (
    kind === "koios-proxy" ||
    kind === "koios-preprod" ||
    kind === "custom-koios"
  );
}

export async function fetchTipSlot(config: ProviderConfig): Promise<number> {
  if (isKoiosKind(config.kind)) {
    const { baseUrl, headers } = resolveKoiosHttp(config);
    const res = await fetch(`${baseUrl}/tip`, { headers });
    if (!res.ok) {
      throw new Error(`Koios /tip failed: HTTP ${res.status}`);
    }
    const rows = (await res.json()) as Array<{ abs_slot?: number }>;
    const slot = rows[0]?.abs_slot;
    if (typeof slot !== "number") {
      throw new Error("Koios /tip returned unexpected payload");
    }
    return slot;
  }

  if (config.kind === "maestro-preprod") {
    const apiKey = config.maestroApiKey.trim();
    if (!apiKey) throw new Error("Configure a Maestro Preprod API key first");
    const res = await fetch("https://preprod.gomaestro-api.org/v1/blocks/latest", {
      headers: { "api-key": apiKey },
    });
    if (!res.ok) {
      throw new Error(`Maestro /blocks/latest failed: HTTP ${res.status}`);
    }
    const json = (await res.json()) as {
      data?: { absolute_slot?: number; slot?: number };
      slot?: number;
    };
    const slot = json.data?.absolute_slot ?? json.data?.slot ?? json.slot;
    if (typeof slot !== "number") {
      throw new Error("Maestro /blocks/latest returned unexpected payload");
    }
    return slot;
  }

  const { baseUrl, headers } = resolveBlockfrostHttp(config);
  const res = await fetch(`${baseUrl}/blocks/latest`, { headers });
  if (!res.ok) {
    throw new Error(`Blockfrost /blocks/latest failed: HTTP ${res.status}`);
  }
  const json = (await res.json()) as { slot: number };
  return Number(json.slot);
}

export async function fetchVaultStakingInfo(
  config: ProviderConfig,
  rewardAddress: string
): Promise<LiveStakingInfo> {
  if (isKoiosKind(config.kind)) {
    const { baseUrl, headers } = resolveKoiosHttp(config);
    const res = await fetch(`${baseUrl}/account_info`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        ...headers,
      },
      body: JSON.stringify({ _stake_addresses: [rewardAddress] }),
    });
    if (!res.ok) {
      throw new Error(`Koios /account_info failed: HTTP ${res.status}`);
    }
    const rows = (await res.json()) as Array<{
      status?: string;
      delegated_pool?: string | null;
      delegated_drep?: string | null;
      total_balance?: string;
      rewards_available?: string;
    }>;
    const row = rows[0];
    if (!row) {
      return {
        registered: false,
        active: false,
        poolId: null,
        drepId: null,
        controlledAmount: 0n,
        withdrawableRewards: 0n,
      };
    }
    const registered = row.status === "registered";
    return {
      registered,
      active: registered,
      poolId: row.delegated_pool ?? null,
      drepId: row.delegated_drep ?? null,
      controlledAmount: BigInt(row.total_balance ?? "0"),
      withdrawableRewards: BigInt(row.rewards_available ?? "0"),
    };
  }

  if (config.kind === "maestro-preprod") {
    const apiKey = config.maestroApiKey.trim();
    if (!apiKey) throw new Error("Configure a Maestro Preprod API key first");
    const res = await fetch(
      `https://preprod.gomaestro-api.org/v1/accounts/${rewardAddress}`,
      { headers: { "api-key": apiKey } }
    );
    if (res.status === 404) {
      return {
        registered: false,
        active: false,
        poolId: null,
        drepId: null,
        controlledAmount: 0n,
        withdrawableRewards: 0n,
      };
    }
    if (!res.ok) {
      throw new Error(`Maestro /accounts failed: HTTP ${res.status}`);
    }
    const json = (await res.json()) as {
      data?: {
        registered?: boolean;
        delegated_pool?: string | null;
        vote_delegated_drep?: string | null;
        total_balance?: string;
        rewards_available?: string;
      };
    };
    const d = json.data;
    return {
      registered: d?.registered ?? true,
      active: Boolean(d?.registered ?? true),
      poolId: d?.delegated_pool ?? null,
      drepId: d?.vote_delegated_drep ?? null,
      controlledAmount: BigInt(d?.total_balance ?? "0"),
      withdrawableRewards: BigInt(d?.rewards_available ?? "0"),
    };
  }

  const { baseUrl, headers } = resolveBlockfrostHttp(config);
  const res = await fetch(`${baseUrl}/accounts/${rewardAddress}`, { headers });
  if (res.status === 404) {
    return {
      registered: false,
      active: false,
      poolId: null,
      drepId: null,
      controlledAmount: 0n,
      withdrawableRewards: 0n,
    };
  }
  if (!res.ok) {
    throw new Error(`Blockfrost /accounts failed: HTTP ${res.status}`);
  }
  const json = (await res.json()) as {
    active?: boolean;
    registered?: boolean;
    pool_id?: string | null;
    drep_id?: string | null;
    controlled_amount?: string;
    withdrawable_amount?: string;
  };
  return {
    registered: json.registered ?? true,
    active: Boolean(json.active),
    poolId: json.pool_id ?? null,
    drepId: json.drep_id ?? null,
    controlledAmount: BigInt(json.controlled_amount ?? "0"),
    withdrawableRewards: BigInt(json.withdrawable_amount ?? "0"),
  };
}

export async function fetchPreprodPools(
  config: ProviderConfig
): Promise<string[]> {
  if (isKoiosKind(config.kind)) {
    const { baseUrl, headers } = resolveKoiosHttp(config);
    const res = await fetch(
      `${baseUrl}/pool_list?limit=6&pool_status=eq.registered`,
      { headers }
    );
    if (!res.ok) {
      throw new Error(`Koios /pool_list failed: HTTP ${res.status}`);
    }
    const rows = (await res.json()) as Array<{ pool_id_bech32?: string }>;
    return rows
      .map((r) => r.pool_id_bech32)
      .filter((id): id is string => Boolean(id));
  }

  if (config.kind === "maestro-preprod") {
    const apiKey = config.maestroApiKey.trim();
    if (!apiKey) throw new Error("Configure a Maestro Preprod API key first");
    const res = await fetch(
      "https://preprod.gomaestro-api.org/v1/pools?count=6",
      { headers: { "api-key": apiKey } }
    );
    if (!res.ok) {
      throw new Error(`Maestro /pools failed: HTTP ${res.status}`);
    }
    const json = (await res.json()) as {
      data?: Array<{ pool_id_bech32?: string }>;
    };
    return (json.data ?? [])
      .map((p) => p.pool_id_bech32)
      .filter((id): id is string => Boolean(id));
  }

  const { baseUrl, headers } = resolveBlockfrostHttp(config);
  const res = await fetch(`${baseUrl}/pools?count=6`, { headers });
  if (!res.ok) {
    throw new Error(`Blockfrost /pools failed: HTTP ${res.status}`);
  }
  return (await res.json()) as string[];
}
