import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import {
  createProxyServer,
  type ProxyServerConfig,
} from "../src/server.js";

const runningServers: http.Server[] = [];

async function listenEphemeral(server: http.Server): Promise<string> {
  runningServers.push(server);
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const addr = server.address();
  if (!addr || typeof addr === "string") {
    throw new Error("Expected TCP address");
  }
  return `http://127.0.0.1:${addr.port}`;
}

afterEach(async () => {
  while (runningServers.length > 0) {
    const srv = runningServers.pop()!;
    await new Promise<void>((resolve) => srv.close(() => resolve()));
  }
});

function baseConfig(overrides: Partial<ProxyServerConfig> = {}): ProxyServerConfig {
  return {
    host: "127.0.0.1",
    port: 0,
    network: "preprod",
    blockfrostApiKey: "preprodServerSecretKey123",
    blockfrostBaseUrl: "https://cardano-preprod.blockfrost.io/api/v0",
    privateRelayEndpoints: [],
    privateRelayProtocol: "cardano-submit-api",
    allowedOrigins: ["http://localhost:5173"],
    extraConnectOrigins: [],
    rateLimitMax: 100,
    rateLimitWindowMs: 60_000,
    serveStatic: false,
    enableHsts: false,
    ...overrides,
  };
}

describe("PQ Vault Hardened Backend Proxy", () => {
  it("exposes /api/health without leaking secrets and enforces strict security headers", async () => {
    const srv = createProxyServer(
      baseConfig({ privateRelayEndpoints: ["https://spo-relay.example/api/submit/tx"] })
    );
    const baseUrl = await listenEphemeral(srv);

    const res = await fetch(`${baseUrl}/api/health`);
    expect(res.status).toBe(200);

    const csp = res.headers.get("content-security-policy") || "";
    expect(csp).toContain("default-src 'none'");
    expect(csp).toContain("script-src 'self' 'wasm-unsafe-eval'");
    expect(csp).toContain("style-src 'self'");
    expect(csp).toContain("frame-ancestors 'none'");
    expect(csp).not.toContain("'unsafe-eval'");
    expect(res.headers.get("x-frame-options")).toBe("DENY");
    expect(res.headers.get("referrer-policy")).toBe("no-referrer");
    expect(res.headers.get("x-content-type-options")).toBe("nosniff");

    const text = await res.text();
    expect(text).not.toContain("preprodServerSecretKey123");
    expect(text).not.toContain("spo-relay.example");

    const body = JSON.parse(text) as {
      ok: boolean;
      blockfrostProxyConfigured: boolean;
      koiosProxyConfigured: boolean;
      privateRelayConfigured: boolean;
      privateRelayCount: number;
    };
    expect(body.ok).toBe(true);
    expect(body.blockfrostProxyConfigured).toBe(true);
    expect(body.koiosProxyConfigured).toBe(true);
    expect(body.privateRelayConfigured).toBe(true);
    expect(body.privateRelayCount).toBe(1);
  });

  it("proxies allowlisted zero-key /api/koios/* routes and blocks disallowed Koios routes", async () => {
    const calls: Array<{ url: string; method: string; auth: string | null }> = [];
    const mockFetch: typeof fetch = async (input, init) => {
      const headers = new Headers(init?.headers);
      calls.push({
        url: String(input),
        method: init?.method || "GET",
        auth: headers.get("Authorization"),
      });
      return new Response(JSON.stringify([{ abs_slot: 140624000 }]), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    };

    const srv = createProxyServer(
      baseConfig({ blockfrostApiKey: undefined }),
      { fetchImpl: mockFetch }
    );
    const baseUrl = await listenEphemeral(srv);

    const tipRes = await fetch(`${baseUrl}/api/koios/tip`);
    expect(tipRes.status).toBe(200);
    expect(await tipRes.json()).toEqual([{ abs_slot: 140624000 }]);
    expect(calls[0]?.url).toBe("https://preprod.koios.rest/api/v1/tip");
    expect(calls[0]?.auth).toBeNull();

    const acctRes = await fetch(`${baseUrl}/api/koios/account_info`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ _stake_addresses: ["stake_test1..."] }),
    });
    expect(acctRes.status).toBe(200);
    expect(calls[1]?.url).toBe(
      "https://preprod.koios.rest/api/v1/account_info"
    );

    const blockedRes = await fetch(`${baseUrl}/api/koios/rpc/secret`);
    expect(blockedRes.status).toBe(403);
  });

  it("injects server-side project_id for allowlisted Blockfrost routes and rejects disallowed routes", async () => {
    const seenHeaders: Array<{ url: string; projectId: string | null }> = [];
    const mockFetch: typeof fetch = async (input, init) => {
      const headers = new Headers(init?.headers);
      seenHeaders.push({
        url: String(input),
        projectId: headers.get("project_id"),
      });
      return new Response(JSON.stringify({ slot: 140614999 }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    };

    const srv = createProxyServer(baseConfig(), { fetchImpl: mockFetch });
    const baseUrl = await listenEphemeral(srv);

    const okRes = await fetch(`${baseUrl}/api/blockfrost/blocks/latest`);
    expect(okRes.status).toBe(200);
    expect(await okRes.json()).toEqual({ slot: 140614999 });
    expect(seenHeaders[0]?.projectId).toBe("preprodServerSecretKey123");
    expect(seenHeaders[0]?.url).toBe(
      "https://cardano-preprod.blockfrost.io/api/v0/blocks/latest"
    );

    const blockedRes = await fetch(`${baseUrl}/api/blockfrost/nutlink/tickers`);
    expect(blockedRes.status).toBe(403);

    const traversalRes = await fetch(`${baseUrl}/api/blockfrost/blocks/..%2Fsecrets`);
    expect(traversalRes.status).toBe(403);
  });

  it("forwards /api/relay/submit to private SPO relays via PrivateRelaySubmitter", async () => {
    const expectedTxHash = "a".repeat(64);
    let receivedHex = "";
    const mockRelay = http.createServer(async (req, res) => {
      const chunks: Buffer[] = [];
      for await (const chunk of req) {
        chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
      }
      receivedHex = Buffer.concat(chunks).toString("hex");
      res.writeHead(202, { "Content-Type": "application/json" });
      res.end(JSON.stringify(expectedTxHash));
    });
    const relayUrl = await listenEphemeral(mockRelay);

    const srv = createProxyServer(
      baseConfig({
        privateRelayEndpoints: [relayUrl],
        privateRelayProtocol: "cardano-submit-api",
      })
    );
    const baseUrl = await listenEphemeral(srv);

    const cborPayload = Buffer.from("84a40081825820", "hex");
    const submitRes = await fetch(`${baseUrl}/api/relay/submit`, {
      method: "POST",
      headers: { "Content-Type": "application/cbor" },
      body: cborPayload,
    });
    expect(submitRes.status).toBe(200);
    expect(await submitRes.json()).toEqual({ txHash: expectedTxHash });
    expect(receivedHex).toBe("84a40081825820");
  });

  it("enforces per-IP rate limits with HTTP 429 and serves static assets safely", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "pq-static-"));
    try {
      fs.writeFileSync(path.join(tmpDir, "index.html"), "<html><body>PQ</body></html>");
      fs.mkdirSync(path.join(tmpDir, "assets"), { recursive: true });
      fs.writeFileSync(
        path.join(tmpDir, "assets", "app.js"),
        "console.log('pq');"
      );

      const srv = createProxyServer(
        baseConfig({
          rateLimitMax: 3,
          rateLimitWindowMs: 60_000,
          serveStatic: true,
          staticDir: tmpDir,
        })
      );
      const baseUrl = await listenEphemeral(srv);

      const htmlRes = await fetch(`${baseUrl}/`);
      expect(htmlRes.status).toBe(200);
      expect(htmlRes.headers.get("cache-control")).toBe("no-cache");
      expect(htmlRes.headers.get("x-frame-options")).toBe("DENY");

      const assetRes = await fetch(`${baseUrl}/assets/app.js`);
      expect(assetRes.status).toBe(200);
      expect(assetRes.headers.get("cache-control")).toContain("immutable");

      await fetch(`${baseUrl}/api/health`);
      const limitedRes = await fetch(`${baseUrl}/api/health`);
      expect(limitedRes.status).toBe(429);
      expect(limitedRes.headers.get("retry-after")).toBeTruthy();
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
