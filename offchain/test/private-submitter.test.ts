import http from "node:http";
import type { AddressInfo } from "node:net";
import { afterEach, describe, expect, it } from "vitest";
import { MeshWallet, serializeData, type Budget, type UTxO } from "@meshsdk/core";
import { Crypto, Serialization } from "@meshsdk/core-cst";
import {
  CURRENT_VERSION,
  InMemoryMockProvider,
  PreRotKeyManager,
  PreRotWallet,
  PrivateRelaySubmitter,
  STATE_TOKEN_NAME_HEX,
  deriveWalletScripts,
  encodeWalletDatum,
} from "../src/index.js";

const TEST_MNEMONIC =
  "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art";

const FIXED_BUDGET: Budget = { mem: 500_000, steps: 200_000_000 };

async function startServer(
  handler: (
    req: http.IncomingMessage,
    body: Buffer,
    res: http.ServerResponse
  ) => void
): Promise<{ url: string; close: () => Promise<void> }> {
  const server = http.createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (c: Buffer) => chunks.push(c));
    req.on("end", () => handler(req, Buffer.concat(chunks), res));
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const port = (server.address() as AddressInfo).port;
  return {
    url: `http://127.0.0.1:${port}`,
    close: () => new Promise<void>((resolve) => server.close(() => resolve())),
  };
}

describe("PrivateRelaySubmitter, Local Evaluator & TTL", () => {
  const servers: Array<() => Promise<void>> = [];

  afterEach(async () => {
    while (servers.length > 0) {
      const close = servers.pop();
      if (close) await close();
    }
  });

  it("submits raw CBOR to cardano-submit-api with custom headers", async () => {
    let seenContentType = "";
    let seenAuth = "";
    let seenBytes = Buffer.alloc(0);
    const expectedTxId = "ab".repeat(32);

    const srv = await startServer((req, body, res) => {
      seenContentType = String(req.headers["content-type"] ?? "");
      seenAuth = String(req.headers["x-spo-token"] ?? "");
      seenBytes = body;
      res.writeHead(202, { "Content-Type": "application/json" });
      res.end(JSON.stringify(expectedTxId));
    });
    servers.push(srv.close);

    const submitter = new PrivateRelaySubmitter({
      endpoints: [`${srv.url}/api/submit/tx`],
      protocol: "cardano-submit-api",
      headers: { "x-spo-token": "secret-spo-auth" },
    });

    const txId = await submitter.submitTx("84a400");
    expect(txId).toBe(expectedTxId);
    expect(seenContentType).toBe("application/cbor");
    expect(seenAuth).toBe("secret-spo-auth");
    expect(seenBytes.toString("hex")).toBe("84a400");
  });

  it("submits Ogmios JSON-RPC 2.0 and fails over cleanly between private SPO relays", async () => {
    const expectedTxId = "cd".repeat(32);
    let primaryHits = 0;
    let secondaryPayload: Record<string, unknown> | undefined;

    const primary = await startServer((_req, _body, res) => {
      primaryHits += 1;
      res.writeHead(503);
      res.end("SPO relay busy");
    });
    const secondary = await startServer((_req, body, res) => {
      secondaryPayload = JSON.parse(body.toString("utf8")) as Record<
        string,
        unknown
      >;
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(
        JSON.stringify({
          jsonrpc: "2.0",
          method: "submitTransaction",
          result: { transaction: { id: expectedTxId } },
          id: 1,
        })
      );
    });
    servers.push(primary.close, secondary.close);

    const submitter = new PrivateRelaySubmitter({
      endpoints: [primary.url, secondary.url],
      protocol: "ogmios",
    });

    const txId = await submitter.submitTx("deadbeef");
    expect(primaryHits).toBe(1);
    expect(txId).toBe(expectedTxId);
    expect(secondaryPayload?.method).toBe("submitTransaction");
  });

  it("fails strictly without falling back to public mempool when all private relays fail", async () => {
    const down = await startServer((_req, _body, res) => {
      res.writeHead(500);
      res.end("down");
    });
    servers.push(down.close);

    const submitter = new PrivateRelaySubmitter({ endpoints: [down.url] });
    await expect(submitter.submitTx("deadbeef")).rejects.toThrow(
      /Private relay submission failed/
    );
  });

  it("propagates invalidHereafter TTL and evaluates locally with useLocalEvaluator", async () => {
    await Crypto.ready();
    const provider = new InMemoryMockProvider();
    const fundingWallet = new MeshWallet({
      networkId: 0,
      fetcher: provider,
      submitter: provider,
      key: { type: "mnemonic", words: TEST_MNEMONIC.split(" ") },
    });
    await fundingWallet.init();
    const fundingAddr = await fundingWallet.getChangeAddress();
    const keyManager = new PreRotKeyManager(TEST_MNEMONIC);
    const seedRef = { txHash: "12".repeat(32), outputIndex: 0 };
    const config = deriveWalletScripts(seedRef, 0);

    const key0 = await keyManager.deriveKey(0);
    const datum0 = serializeData(
      encodeWalletDatum({
        version: CURRENT_VERSION,
        nextKeyDigest: key0.nextKeyDigestHex,
        nonce: 0,
      }),
      "Mesh"
    );
    const nftUnit = `${config.nftPolicyId}${STATE_TOKEN_NAME_HEX}`;

    provider.setAddressUtxos(config.walletAddress, [
      {
        input: { txHash: "34".repeat(32), outputIndex: 0 },
        output: {
          address: config.walletAddress,
          amount: [
            { unit: "lovelace", quantity: "2000000" },
            { unit: nftUnit, quantity: "1" },
          ],
          plutusData: datum0,
        },
      },
      {
        input: { txHash: "34".repeat(32), outputIndex: 1 },
        output: {
          address: config.walletAddress,
          amount: [{ unit: "lovelace", quantity: "10000000" }],
        },
      },
    ]);
    provider.setAddressUtxos(fundingAddr, [
      {
        input: { txHash: "56".repeat(32), outputIndex: 0 },
        output: {
          address: fundingAddr,
          amount: [{ unit: "lovelace", quantity: "5000000" }],
        },
      },
    ]);

    const scw = new PreRotWallet(keyManager, config, {
      fetcher: provider,
      useLocalEvaluator: true,
      network: "preprod",
      fundingWallet,
      defaultExUnits: FIXED_BUDGET,
    });

    const ttlSlot = 85_000_000;
    const res = await scw.spendAndRotate(
      [{ address: fundingAddr, assets: [{ unit: "lovelace", quantity: "3000000" }] }],
      { invalidBefore: 84_999_000, invalidHereafter: ttlSlot }
    );
    const parsed = Serialization.Transaction.fromCbor(
      res.signedTx! as Serialization.TxCBOR
    );
    expect(Number(parsed.body().ttl())).toBe(ttlSlot);
    expect(Number(parsed.body().validityStartInterval())).toBe(84_999_000);
  });
});
