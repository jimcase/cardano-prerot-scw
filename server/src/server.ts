import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import {
  PrivateRelaySubmitter,
  type PrivateRelayProtocol,
  type PrivateRelayTlsOptions,
} from "@cardano-prerot/scw-offchain";
import {
  buildSecurityHeaders,
  parseExtraConnectOrigins,
} from "./security-headers.js";

const MAX_TX_CBOR_BYTES = 65_536;
const MAX_JSON_BODY_BYTES = 160_000;

const ALLOWED_BLOCKFROST_GET_PATTERNS: RegExp[] = [
  /^\/blocks\/(?:latest|[0-9a-fA-F]{64})$/,
  /^\/epochs\/(?:latest|\d+)\/parameters$/,
  /^\/addresses\/[a-z0-9_]+\/(?:utxos(?:\/[0-9a-fA-F]+)?|transactions)$/,
  /^\/accounts\/[a-z0-9_]+$/,
  /^\/pools$/,
  /^\/txs\/[0-9a-fA-F]{64}(?:\/utxos)?$/,
  /^\/scripts\/[0-9a-fA-F]{56}(?:\/cbor|\/json|\/datum\/[0-9a-fA-F]{64})?$/,
  /^\/assets\/(?:policy\/[0-9a-fA-F]{56}|[0-9a-fA-F]+(?:\/addresses)?)$/,
];

const ALLOWED_BLOCKFROST_POST_PATTERNS: RegExp[] = [/^\/tx\/submit$/];

const ALLOWED_KOIOS_GET_PATTERNS: RegExp[] = [
  /^\/tip$/,
  /^\/epoch_params$/,
  /^\/pool_list$/,
  /^\/genesis$/,
  /^\/totals$/,
];

const ALLOWED_KOIOS_POST_PATTERNS: RegExp[] = [
  /^\/address_info$/,
  /^\/address_utxos$/,
  /^\/address_txs$/,
  /^\/account_info$/,
  /^\/tx_info$/,
  /^\/block_info$/,
  /^\/asset_info$/,
  /^\/asset_addresses$/,
  /^\/script_info$/,
  /^\/datum_info$/,
  /^\/submittx$/,
];

const MIME_TYPES: Record<string, string> = {
  ".html": "text/html; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".mjs": "application/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".wasm": "application/wasm",
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".ico": "image/x-icon",
  ".txt": "text/plain; charset=utf-8",
};

export interface ProxyServerConfig {
  host: string;
  port: number;
  network: string;
  blockfrostApiKey?: string;
  blockfrostBaseUrl?: string;
  koiosBaseUrl?: string;
  koiosToken?: string;
  privateRelayEndpoints: string[];
  privateRelayProtocol: PrivateRelayProtocol;
  privateRelayTls?: PrivateRelayTlsOptions;
  privateRelayHeaders?: Record<string, string>;
  allowedOrigins: string[];
  extraConnectOrigins: string[];
  rateLimitMax: number;
  rateLimitWindowMs: number;
  serveStatic: boolean;
  staticDir?: string;
  enableHsts: boolean;
}

export interface ProxyServerDependencies {
  fetchImpl?: typeof fetch;
  submitter?: { submitTx(txCborHex: string): Promise<string> };
}

function readOptionalFile(filePath: string | undefined): Buffer | undefined {
  const trimmed = filePath?.trim();
  if (!trimmed) return undefined;
  return fs.readFileSync(trimmed);
}

export function loadConfigFromEnv(
  env: NodeJS.ProcessEnv = process.env
): ProxyServerConfig {
  const network = (env.CARDANO_NETWORK || "preprod").trim();
  const blockfrostBaseUrl =
    env.BLOCKFROST_BASE_URL?.trim() ||
    `https://cardano-${network}.blockfrost.io/api/v0`;
  const koiosHostPrefix = network === "mainnet" ? "api" : network;
  const koiosBaseUrl =
    env.KOIOS_BASE_URL?.trim() ||
    `https://${koiosHostPrefix}.koios.rest/api/v1`;

  const privateRelayEndpoints = (env.PRIVATE_RELAY_ENDPOINTS || "")
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);

  const protocolRaw = (env.PRIVATE_RELAY_PROTOCOL || "cardano-submit-api").trim();
  const privateRelayProtocol: PrivateRelayProtocol =
    protocolRaw === "ogmios" ? "ogmios" : "cardano-submit-api";

  const ca = readOptionalFile(env.PRIVATE_RELAY_TLS_CA_PATH);
  const cert = readOptionalFile(env.PRIVATE_RELAY_TLS_CERT_PATH);
  const key = readOptionalFile(env.PRIVATE_RELAY_TLS_KEY_PATH);
  const privateRelayTls =
    ca || cert || key ? { ca, cert, key, rejectUnauthorized: true } : undefined;

  const authHeader = env.PRIVATE_RELAY_AUTH_HEADER?.trim();
  const authValue = env.PRIVATE_RELAY_AUTH_VALUE?.trim();
  const privateRelayHeaders =
    authHeader && authValue ? { [authHeader]: authValue } : undefined;

  const allowedOrigins = (env.ALLOWED_ORIGINS || "")
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);

  const staticDir = env.STATIC_DIR?.trim()
    ? path.resolve(process.cwd(), env.STATIC_DIR.trim())
    : path.resolve(process.cwd(), "../web/dist");

  return {
    host: (env.HOST || "127.0.0.1").trim(),
    port: Number.parseInt(env.PORT || "8787", 10) || 8787,
    network,
    blockfrostApiKey: env.BLOCKFROST_API_KEY?.trim() || undefined,
    blockfrostBaseUrl: blockfrostBaseUrl.replace(/\/+$/, ""),
    koiosBaseUrl: koiosBaseUrl.replace(/\/+$/, ""),
    koiosToken: env.KOIOS_TOKEN?.trim() || undefined,
    privateRelayEndpoints,
    privateRelayProtocol,
    privateRelayTls,
    privateRelayHeaders,
    allowedOrigins,
    extraConnectOrigins: parseExtraConnectOrigins(env.CSP_EXTRA_CONNECT_SRC),
    rateLimitMax: Number.parseInt(env.RATE_LIMIT_MAX || "120", 10) || 120,
    rateLimitWindowMs:
      Number.parseInt(env.RATE_LIMIT_WINDOW_MS || "60000", 10) || 60_000,
    serveStatic: (env.SERVE_STATIC ?? "true").toLowerCase() !== "false",
    staticDir,
    enableHsts: (env.ENABLE_HSTS ?? "false").toLowerCase() === "true",
  };
}

function isAllowedSubpath(
  method: string,
  subpath: string,
  getPatterns: RegExp[],
  postPatterns: RegExp[]
): boolean {
  if (
    subpath.includes("..") ||
    subpath.includes("\\") ||
    subpath.includes("//")
  ) {
    return false;
  }
  const patterns =
    method === "GET" ? getPatterns : method === "POST" ? postPatterns : [];
  return patterns.some((re) => re.test(subpath));
}

async function readBodyLimited(
  req: http.IncomingMessage,
  maxBytes: number
): Promise<Buffer> {
  const chunks: Buffer[] = [];
  let total = 0;
  for await (const chunk of req) {
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    total += buf.byteLength;
    if (total > maxBytes) {
      throw Object.assign(new Error(`Request body exceeds ${maxBytes} bytes`), {
        statusCode: 413,
      });
    }
    chunks.push(buf);
  }
  return Buffer.concat(chunks);
}

function sendJson(
  res: http.ServerResponse,
  statusCode: number,
  payload: unknown,
  extraHeaders: Record<string, string> = {}
): void {
  const body = JSON.stringify(payload);
  res.writeHead(statusCode, {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    ...extraHeaders,
  });
  res.end(body);
}

class SlidingWindowRateLimiter {
  private readonly hits = new Map<string, number[]>();

  constructor(
    private readonly maxRequests: number,
    private readonly windowMs: number
  ) {}

  check(ip: string): { allowed: boolean; retryAfterSec: number } {
    if (this.maxRequests <= 0 || this.windowMs <= 0) {
      return { allowed: true, retryAfterSec: 0 };
    }
    const now = Date.now();
    const cutoff = now - this.windowMs;
    const prev = (this.hits.get(ip) ?? []).filter((ts) => ts > cutoff);
    if (prev.length >= this.maxRequests) {
      const oldest = prev[0] ?? now;
      const retryAfterSec = Math.max(
        1,
        Math.ceil((oldest + this.windowMs - now) / 1000)
      );
      this.hits.set(ip, prev);
      return { allowed: false, retryAfterSec };
    }
    prev.push(now);
    this.hits.set(ip, prev);
    return { allowed: true, retryAfterSec: 0 };
  }
}

export function createProxyServer(
  config: ProxyServerConfig,
  deps: ProxyServerDependencies = {}
): http.Server {
  const fetchImpl = deps.fetchImpl ?? fetch;
  const securityHeaders = buildSecurityHeaders({
    extraConnectOrigins: config.extraConnectOrigins,
    enableHsts: config.enableHsts,
  });
  const limiter = new SlidingWindowRateLimiter(
    config.rateLimitMax,
    config.rateLimitWindowMs
  );

  const relaySubmitter =
    deps.submitter ??
    (config.privateRelayEndpoints.length > 0
      ? new PrivateRelaySubmitter({
          endpoints: config.privateRelayEndpoints,
          protocol: config.privateRelayProtocol,
          tls: config.privateRelayTls,
          headers: config.privateRelayHeaders,
        })
      : null);

  const blockfrostBase = (
    config.blockfrostBaseUrl ||
    `https://cardano-${config.network}.blockfrost.io/api/v0`
  ).replace(/\/+$/, "");

  const koiosHostPrefix = config.network === "mainnet" ? "api" : config.network;
  const koiosBase = (
    config.koiosBaseUrl || `https://${koiosHostPrefix}.koios.rest/api/v1`
  ).replace(/\/+$/, "");

  const corsHeadersFor = (origin: string | undefined): Record<string, string> => {
    if (!origin) return {};
    if (config.allowedOrigins.includes(origin)) {
      return {
        "Access-Control-Allow-Origin": origin,
        "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
        "Access-Control-Allow-Headers": "Content-Type",
        Vary: "Origin",
      };
    }
    return {};
  };

  return http.createServer(async (req, res) => {
    for (const [k, v] of Object.entries(securityHeaders)) {
      res.setHeader(k, v);
    }

    const corsHeaders = corsHeadersFor(req.headers.origin);
    for (const [k, v] of Object.entries(corsHeaders)) {
      res.setHeader(k, v);
    }

    const method = (req.method || "GET").toUpperCase();
    if (method === "OPTIONS") {
      res.writeHead(204);
      res.end();
      return;
    }

    const clientIp = req.socket.remoteAddress || "unknown";
    const limit = limiter.check(clientIp);
    if (!limit.allowed) {
      sendJson(
        res,
        429,
        { error: "Rate limit exceeded. Try again shortly." },
        { "Retry-After": String(limit.retryAfterSec) }
      );
      return;
    }

    let url: URL;
    try {
      url = new URL(req.url || "/", `http://${req.headers.host || "localhost"}`);
    } catch {
      sendJson(res, 400, { error: "Malformed request URL" });
      return;
    }

    let pathname: string;
    try {
      pathname = decodeURIComponent(url.pathname);
    } catch {
      sendJson(res, 400, { error: "Invalid URL encoding" });
      return;
    }

    // 1. Safe server health status (never exposes keys, URLs, or cert paths)
    if (method === "GET" && pathname === "/api/health") {
      sendJson(res, 200, {
        ok: true,
        network: config.network,
        blockfrostProxyConfigured: Boolean(config.blockfrostApiKey),
        koiosProxyConfigured: Boolean(koiosBase),
        privateRelayConfigured: Boolean(relaySubmitter),
        privateRelayCount: relaySubmitter
          ? Math.max(1, config.privateRelayEndpoints.length)
          : 0,
        privateRelayProtocol: config.privateRelayProtocol,
      });
      return;
    }

    // 2. Blockfrost Server-Side Key Proxy (/api/blockfrost/*)
    if (pathname.startsWith("/api/blockfrost")) {
      if (!config.blockfrostApiKey) {
        sendJson(res, 503, {
          error:
            "Server Blockfrost proxy is not configured (set BLOCKFROST_API_KEY on server or enter your key directly in UI Settings).",
        });
        return;
      }

      const subpath = pathname.slice("/api/blockfrost".length) || "/";
      if (
        !isAllowedSubpath(
          method,
          subpath,
          ALLOWED_BLOCKFROST_GET_PATTERNS,
          ALLOWED_BLOCKFROST_POST_PATTERNS
        )
      ) {
        sendJson(res, 403, {
          error: `Blocked proxy route: ${method} ${subpath}`,
        });
        return;
      }

      try {
        const targetUrl = `${blockfrostBase}${subpath}${url.search}`;
        const forwardHeaders: Record<string, string> = {
          project_id: config.blockfrostApiKey,
        };
        let forwardBody: Buffer | undefined;
        if (method === "POST") {
          forwardBody = await readBodyLimited(req, MAX_TX_CBOR_BYTES);
          forwardHeaders["Content-Type"] =
            req.headers["content-type"] || "application/cbor";
        }

        const upstream = await fetchImpl(targetUrl, {
          method,
          headers: forwardHeaders,
          body: forwardBody ? new Uint8Array(forwardBody) : undefined,
        });

        const buf = Buffer.from(await upstream.arrayBuffer());
        res.writeHead(upstream.status, {
          "Content-Type":
            upstream.headers.get("content-type") ||
            "application/json; charset=utf-8",
          "Cache-Control": "no-store",
        });
        res.end(buf);
      } catch (err) {
        const status =
          typeof err === "object" &&
          err !== null &&
          "statusCode" in err &&
          typeof (err as { statusCode?: number }).statusCode === "number"
            ? (err as { statusCode: number }).statusCode
            : 502;
        sendJson(res, status, {
          error: err instanceof Error ? err.message : "Upstream proxy error",
        });
      }
      return;
    }

    // 2b. Zero-Key Koios Reverse Proxy (/api/koios/*)
    if (pathname.startsWith("/api/koios")) {
      const subpath = pathname.slice("/api/koios".length) || "/";
      if (
        !isAllowedSubpath(
          method,
          subpath,
          ALLOWED_KOIOS_GET_PATTERNS,
          ALLOWED_KOIOS_POST_PATTERNS
        )
      ) {
        sendJson(res, 403, {
          error: `Blocked Koios proxy route: ${method} ${subpath}`,
        });
        return;
      }

      try {
        const targetUrl = `${koiosBase}${subpath}${url.search}`;
        const forwardHeaders: Record<string, string> = {};
        if (config.koiosToken) {
          forwardHeaders["Authorization"] = `Bearer ${config.koiosToken}`;
        }
        let forwardBody: Buffer | undefined;
        if (method === "POST") {
          const isRawCbor = subpath === "/submittx";
          forwardBody = await readBodyLimited(
            req,
            isRawCbor ? MAX_TX_CBOR_BYTES : MAX_JSON_BODY_BYTES
          );
          forwardHeaders["Content-Type"] =
            req.headers["content-type"] ||
            (isRawCbor ? "application/cbor" : "application/json");
        }

        const upstream = await fetchImpl(targetUrl, {
          method,
          headers: forwardHeaders,
          body: forwardBody ? new Uint8Array(forwardBody) : undefined,
        });

        const buf = Buffer.from(await upstream.arrayBuffer());
        res.writeHead(upstream.status, {
          "Content-Type":
            upstream.headers.get("content-type") ||
            "application/json; charset=utf-8",
          "Cache-Control": "no-store",
        });
        res.end(buf);
      } catch (err) {
        const status =
          typeof err === "object" &&
          err !== null &&
          "statusCode" in err &&
          typeof (err as { statusCode?: number }).statusCode === "number"
            ? (err as { statusCode: number }).statusCode
            : 502;
        sendJson(res, status, {
          error:
            err instanceof Error ? err.message : "Upstream Koios proxy error",
        });
      }
      return;
    }

    // 3. Private SPO Relay Submission Proxy (/api/relay/submit)
    if (pathname === "/api/relay/submit") {
      if (method !== "POST") {
        sendJson(res, 405, { error: "Method not allowed" });
        return;
      }
      if (!relaySubmitter) {
        sendJson(res, 503, {
          error:
            "Private SPO relay is not configured on this server (set PRIVATE_RELAY_ENDPOINTS).",
        });
        return;
      }

      try {
        const contentType = String(req.headers["content-type"] || "").toLowerCase();
        const raw = await readBodyLimited(req, MAX_JSON_BODY_BYTES);
        let txCborHex: string;

        if (contentType.includes("application/json")) {
          const parsed = JSON.parse(raw.toString("utf8")) as {
            txCborHex?: unknown;
          };
          if (typeof parsed.txCborHex !== "string") {
            sendJson(res, 400, { error: "Missing txCborHex string in JSON body" });
            return;
          }
          txCborHex = parsed.txCborHex.trim();
        } else {
          if (raw.byteLength === 0 || raw.byteLength > MAX_TX_CBOR_BYTES) {
            sendJson(res, 400, {
              error: `CBOR transaction payload must be 1..${MAX_TX_CBOR_BYTES} bytes`,
            });
            return;
          }
          txCborHex = raw.toString("hex");
        }

        if (
          !txCborHex ||
          txCborHex.length % 2 !== 0 ||
          !/^[0-9a-fA-F]+$/.test(txCborHex) ||
          txCborHex.length / 2 > MAX_TX_CBOR_BYTES
        ) {
          sendJson(res, 400, { error: "Invalid transaction CBOR hex payload" });
          return;
        }

        const txHash = await relaySubmitter.submitTx(txCborHex);
        sendJson(res, 200, { txHash });
      } catch (err) {
        const status =
          typeof err === "object" &&
          err !== null &&
          "statusCode" in err &&
          typeof (err as { statusCode?: number }).statusCode === "number"
            ? (err as { statusCode: number }).statusCode
            : 502;
        sendJson(res, status, {
          error: err instanceof Error ? err.message : "Relay submission failed",
        });
      }
      return;
    }

    if (pathname.startsWith("/api/")) {
      sendJson(res, 404, { error: "API route not found" });
      return;
    }

    // 4. Hardened static file server for web/dist
    if (!config.serveStatic || !config.staticDir) {
      sendJson(res, 404, { error: "Static serving disabled" });
      return;
    }

    if (method !== "GET" && method !== "HEAD") {
      sendJson(res, 405, { error: "Method not allowed" });
      return;
    }

    const staticRoot = path.resolve(config.staticDir);
    const rel = pathname === "/" ? "index.html" : pathname.replace(/^\/+/, "");
    let filePath = path.resolve(staticRoot, rel);

    if (
      filePath !== staticRoot &&
      !filePath.startsWith(`${staticRoot}${path.sep}`)
    ) {
      sendJson(res, 403, { error: "Forbidden path" });
      return;
    }

    const existsAsFile = (p: string): boolean => {
      try {
        return fs.statSync(p).isFile();
      } catch {
        return false;
      }
    };

    if (!existsAsFile(filePath)) {
      if (pathname.startsWith("/assets/")) {
        sendJson(res, 404, { error: "Asset not found" });
        return;
      }
      filePath = path.join(staticRoot, "index.html");
      if (!existsAsFile(filePath)) {
        sendJson(res, 404, {
          error: "Built web bundle not found. Run `cd web && pnpm run build`.",
        });
        return;
      }
    }

    const ext = path.extname(filePath).toLowerCase();
    const contentType = MIME_TYPES[ext] || "application/octet-stream";
    const isImmutableAsset = pathname.startsWith("/assets/");

    const data = fs.readFileSync(filePath);
    res.writeHead(200, {
      "Content-Type": contentType,
      "Content-Length": String(data.byteLength),
      "Cache-Control": isImmutableAsset
        ? "public, max-age=31536000, immutable"
        : "no-cache",
    });
    if (method === "HEAD") {
      res.end();
    } else {
      res.end(data);
    }
  });
}
