import fs from "node:fs";
import path from "node:path";
import "dotenv/config";
import { BlockfrostProvider, MeshWallet } from "@meshsdk/core";
import {
  PQ_VERSION,
  PqPreRotWallet,
  PreRotKeyManager,
  PreRotWallet,
  STATE_TOKEN_NAME_HEX,
  WotsKeyManager,
  derivePqWalletScripts,
  encodePqWalletDatum,
  type PqWalletScriptConfig,
  type WalletInstanceConfig,
} from "../src/index.js";

function requireEnv(name: string): string {
  const value = process.env[name]?.trim();
  if (!value) {
    throw new Error(`Missing required environment variable: ${name}`);
  }
  return value;
}

async function waitForTx(
  provider: BlockfrostProvider,
  txHash: string,
  watchAddresses: string[] = [],
  timeoutMs = 180_000
): Promise<void> {
  const start = Date.now();
  let txIndexed = false;
  while (Date.now() - start < timeoutMs) {
    if (!txIndexed) {
      try {
        await provider.fetchTxInfo(txHash);
        txIndexed = true;
      } catch {
        await new Promise((resolve) => setTimeout(resolve, 4000));
        continue;
      }
    }

    let allAddressesVisible = true;
    for (const addr of watchAddresses) {
      const utxos = await provider.fetchAddressUTxOs(addr);
      if (!utxos.some((u) => u.input.txHash === txHash)) {
        allAddressesVisible = false;
        break;
      }
    }
    if (allAddressesVisible) {
      return;
    }
    await new Promise((resolve) => setTimeout(resolve, 3000));
  }
  throw new Error(`Timed out waiting for tx confirmation: ${txHash}`);
}

async function main() {
  const apiKey = requireEnv("BLOCKFROST_API_KEY");
  const mnemonic = requireEnv("WALLET_MNEMONIC");
  const v1ConfigPath = path.resolve(
    process.env.WALLET_CONFIG_PATH ?? "./wallet-config.json"
  );
  const pqConfigPath = path.resolve(
    process.env.WALLET_PQ_CONFIG_PATH ?? "./wallet-pq-config.json"
  );

  if (!fs.existsSync(v1ConfigPath)) {
    throw new Error(
      `Missing v1 wallet config at ${v1ConfigPath}. Run pnpm run preprod:e2e first.`
    );
  }
  const v1Config = JSON.parse(
    fs.readFileSync(v1ConfigPath, "utf8")
  ) as WalletInstanceConfig;

  const provider = new BlockfrostProvider(apiKey);
  const fundingWallet = new MeshWallet({
    networkId: 0,
    fetcher: provider,
    submitter: provider,
    key: {
      type: "mnemonic",
      words: mnemonic.split(/\s+/),
    },
  });
  await fundingWallet.init();

  const fundingAddress = await fundingWallet.getChangeAddress();
  const recipientAddress =
    process.env.RECIPIENT_ADDRESS?.trim() || fundingAddress;

  const v1KeyManager = new PreRotKeyManager(mnemonic);
  const wotsKeys = new WotsKeyManager(mnemonic);
  const pqKey0 = wotsKeys.deriveKey(0, v1Config.nftPolicyId);

  let pqConfig: PqWalletScriptConfig;
  if (fs.existsSync(pqConfigPath)) {
    pqConfig = JSON.parse(
      fs.readFileSync(pqConfigPath, "utf8")
    ) as PqWalletScriptConfig;
    console.log(`\n[1/4] Loaded existing PQ config from ${pqConfigPath}`);
  } else {
    pqConfig = derivePqWalletScripts(v1Config.nftPolicyId, 0);
    console.log("\n[1/4] Registering wallet_pq stake credential & deploying immutable Reference Script...");
    const setupWallet = new PqPreRotWallet(wotsKeys, pqConfig, {
      fetcher: provider,
      submitter: provider,
      fundingWallet,
      submit: true,
    });
    const setupRes = await setupWallet.registerStakeAndDeployRefScript();
    console.log(`PQ setup tx: ${setupRes.txHash}`);
    console.log(`PQ wallet address: ${pqConfig.walletAddress}`);
    console.log(`PQ script hash: ${pqConfig.walletScriptHash}`);
    await waitForTx(provider, setupRes.txHash!, [
      fundingAddress,
      setupRes.lockAddress,
    ]);
    pqConfig = {
      ...pqConfig,
      refScriptUtxo: setupRes.refScriptUtxo,
    };
    fs.writeFileSync(pqConfigPath, JSON.stringify(pqConfig, null, 2));
  }

  // [2/4] Migrate v1 Ed25519 SCW -> v2 WOTS+ PQ SCW atomically if Thread NFT is still at v1
  const nftUnit = `${v1Config.nftPolicyId.toLowerCase()}${STATE_TOKEN_NAME_HEX}`;
  const v1Utxos = await provider.fetchAddressUTxOs(v1Config.walletAddress);
  const hasStateAtV1 = v1Utxos.some((u) =>
    u.output.amount.some((a) => a.unit.toLowerCase() === nftUnit && BigInt(a.quantity) === 1n)
  );

  if (hasStateAtV1) {
    console.log("\n[2/4] Migrating Thread NFT + all Vault funds from v1 -> v2 WOTS+ PQ SCW...");
    const v1Wallet = new PreRotWallet(v1KeyManager, v1Config, {
      fetcher: provider,
      submitter: provider,
      useLocalEvaluator: true,
      network: "preprod",
      fundingWallet,
      submit: true,
    });
    const migRes = await v1Wallet.migrateWallet(
      pqConfig.walletScriptHash,
      pqConfig.walletAddress,
      encodePqWalletDatum({
        version: PQ_VERSION,
        nextPkRoot: pqKey0.pkRootHex,
        nonce: 0,
      })
    );
    console.log(`Phase 4 atomic Migrate tx: ${migRes.txHash}`);
    await waitForTx(provider, migRes.txHash!, [pqConfig.walletAddress]);
  } else {
    console.log("\n[2/4] Thread NFT already migrated to v2 WOTS+ PQ SCW.");
  }

  // [3/4] Execute 2 sequential LIVE WOTS+ Post-Quantum spendAndRotate transactions!
  const pqWallet = new PqPreRotWallet(wotsKeys, pqConfig, {
    fetcher: provider,
    submitter: provider,
    useLocalEvaluator: true,
    network: "preprod",
    fundingWallet,
    submit: true,
  });

  const startState = await pqWallet.syncWallet();
  const startNonce = startState.currentNonce;
  console.log(
    `\n[3/4] Running 2 live WOTS+ spendAndRotate cycles (starting nonce=${startNonce}, vault=${startState.totalVaultLovelace} lovelace)...`
  );

  for (let i = 0; i < 2; i += 1) {
    const before = await pqWallet.syncWallet();
    console.log(
      `  PQ Cycle ${i + 1}/2: nonce=${before.currentNonce}, vault=${before.totalVaultLovelace} lovelace`
    );
    const res = await pqWallet.spendAndRotate([
      {
        address: recipientAddress,
        assets: [{ unit: "lovelace", quantity: "2000000" }],
      },
    ]);
    console.log(`  Submitted WOTS+ PQ tx: ${res.txHash}`);
    await waitForTx(provider, res.txHash!, [pqConfig.walletAddress]);
  }

  // [4/4] Zero-state WOTS+ recovery verification
  console.log("\n[4/4] Verifying zero-state WOTS+ recovery from mnemonic...");
  const freshWots = new WotsKeyManager(mnemonic);
  const freshPqConfig = derivePqWalletScripts(v1Config.nftPolicyId, 0);
  const recoveredPq = new PqPreRotWallet(freshWots, freshPqConfig, {
    fetcher: provider,
  });
  const recovery = await recoveredPq.recoverFromSeed();
  console.log(
    `Recovered WOTS+ active nonce: ${recovery.recoveredKey.nonce} (on-chain nonce=${recovery.syncedState.datum.nonce})`
  );
  if (
    recovery.recoveredKey.nonce !== startNonce + 2 ||
    recovery.recoveredKey.nonce !== recovery.syncedState.datum.nonce
  ) {
    throw new Error(
      `Expected recovered PQ nonce ${startNonce + 2}, got ${recovery.recoveredKey.nonce}`
    );
  }
  console.log("Phase 4 Preprod WOTS+ E2E completed successfully!");
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
