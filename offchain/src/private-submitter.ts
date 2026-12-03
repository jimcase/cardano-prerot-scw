import http from "node:http";
import https from "node:https";
import type { IEvaluator, IFetcher, ISubmitter, Network } from "@meshsdk/core";
import { OfflineEvaluatorScalus } from "@meshsdk/core-cst";

export type PrivateRelayProtocol = "cardano-submit-api" | "ogmios";

export interface PrivateRelayTlsOptions {
  ca?: string | Buffer;
  cert?: string | Buffer;
  key?: string | Buffer;
  rejectUnauthorized?: boolean;
}

export interface PrivateRelaySubmitterConfig {
  /** Ordered list of private SPO / consortium relay endpoints (never falls back to public mempool). */
  endpoints: string[];
  protocol?: PrivateRelayProtocol;
  headers?: Record<string, string>;
  timeoutMs?: number;
  tls?: PrivateRelayTlsOptions;
}

/**
 * Create a 100% local Plutus script evaluator backed by Scalus so transaction bodies
 * and redeemers are never leaked to external evaluator APIs prior to private submission.
 */
export function createLocalEvaluator(
  fetcher: IFetcher,
  network?: Network
): IEvaluator {
  return new OfflineEvaluatorScalus(fetcher, network);
}

/**
 * Direct-to-SPO private mempool submitter (`ISubmitter`).
 *
 * Submits signed transactions directly to private SPO / consortium relays via
 * `cardano-submit-api` (`application/cbor`) or Ogmios (`submitTransaction` JSON-RPC)
 * over HTTP/HTTPS (with optional mTLS client certificates), failing over strictly
 * within the configured private endpoints.
 */
export class PrivateRelaySubmitter implements ISubmitter {
  private readonly endpoints: string[];
  private readonly protocol: PrivateRelayProtocol;
  private readonly headers: Record<string, string>;
  private readonly timeoutMs: number;
  private readonly tls?: PrivateRelayTlsOptions;

  constructor(config: PrivateRelaySubmitterConfig) {
    if (!config.endpoints || config.endpoints.length === 0) {
      throw new Error("PrivateRelaySubmitter requires at least one private endpoint");
    }
    this.endpoints = config.endpoints.map((e) => e.trim()).filter(Boolean);
    if (this.endpoints.length === 0) {
      throw new Error("PrivateRelaySubmitter endpoints cannot be empty");
    }
    this.protocol = config.protocol ?? "cardano-submit-api";
    this.headers = config.headers ?? {};
    this.timeoutMs = config.timeoutMs ?? 15_000;
    this.tls = config.tls;
  }

  async submitTx(txCborHex: string): Promise<string> {
    const errors: string[] = [];
    for (const endpoint of this.endpoints) {
      try {
        return await this.submitToEndpoint(endpoint, txCborHex);
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        errors.push(`${endpoint}: ${msg}`);
      }
    }
    throw new Error(
      `Private relay submission failed across all ${this.endpoints.length} endpoints: ${errors.join("; ")}`
    );
  }

  private async submitToEndpoint(
    endpoint: string,
    txCborHex: string
  ): Promise<string> {
    const isOgmios = this.protocol === "ogmios";
    const body: Buffer | string = isOgmios
      ? JSON.stringify({
          jsonrpc: "2.0",
          method: "submitTransaction",
          params: { transaction: { cbor: txCborHex } },
          id: 1,
        })
      : Buffer.from(txCborHex, "hex");

    const headers: Record<string, string> = {
      "Content-Type": isOgmios ? "application/json" : "application/cbor",
      ...this.headers,
    };

    const { statusCode, responseText } = await this.postRaw(
      endpoint,
      headers,
      body
    );

    if (statusCode < 200 || statusCode >= 300) {
      throw new Error(`HTTP ${statusCode}: ${responseText}`);
    }

    if (isOgmios) {
      const parsed = JSON.parse(responseText) as {
        result?: { transaction?: { id?: string } };
        error?: { code?: number; message?: string };
      };
      if (parsed.error) {
        throw new Error(
          `Ogmios error ${parsed.error.code ?? ""}: ${parsed.error.message ?? responseText}`
        );
      }
      const txId = parsed.result?.transaction?.id;
      if (!txId) {
        throw new Error(`Unexpected Ogmios response: ${responseText}`);
      }
      return txId;
    }

    const trimmed = responseText.trim();
    if (/^[0-9a-fA-F]{64}$/.test(trimmed)) {
      return trimmed.toLowerCase();
    }
    try {
      const parsed = JSON.parse(trimmed) as string | { txId?: string; txHash?: string };
      if (typeof parsed === "string") return parsed.toLowerCase();
      if (parsed.txId) return parsed.txId.toLowerCase();
      if (parsed.txHash) return parsed.txHash.toLowerCase();
    } catch {
      // fall through
    }
    throw new Error(`Unexpected cardano-submit-api response: ${responseText}`);
  }

  private postRaw(
    endpoint: string,
    headers: Record<string, string>,
    body: Buffer | string
  ): Promise<{ statusCode: number; responseText: string }> {
    const url = new URL(endpoint);
    const isHttps = url.protocol === "https:";
    const payload = typeof body === "string" ? Buffer.from(body, "utf8") : body;

    return new Promise((resolve, reject) => {
      const reqOptions: https.RequestOptions = {
        hostname: url.hostname,
        port: url.port ? Number(url.port) : isHttps ? 443 : 80,
        path: `${url.pathname}${url.search}`,
        method: "POST",
        headers: {
          ...headers,
          "Content-Length": String(payload.byteLength),
        },
        timeout: this.timeoutMs,
        ...(isHttps && this.tls
          ? {
              ca: this.tls.ca,
              cert: this.tls.cert,
              key: this.tls.key,
              rejectUnauthorized: this.tls.rejectUnauthorized ?? true,
            }
          : {}),
      };

      const client = isHttps ? https : http;
      const req = client.request(reqOptions, (res) => {
        const chunks: Buffer[] = [];
        res.on("data", (chunk: Buffer) => chunks.push(chunk));
        res.on("end", () => {
          resolve({
            statusCode: res.statusCode ?? 0,
            responseText: Buffer.concat(chunks).toString("utf8"),
          });
        });
      });

      req.on("timeout", () => {
        req.destroy(new Error(`Request timed out after ${this.timeoutMs}ms`));
      });
      req.on("error", reject);
      req.write(payload);
      req.end();
    });
  }
}
