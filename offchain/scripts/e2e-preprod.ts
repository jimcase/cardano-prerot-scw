import fs from "node:fs";
import path from "node:path";
import "dotenv/config";
import { BlockfrostProvider, MeshTxBuilder, MeshWallet } from "@meshsdk/core";
import {
  PreRotKeyManager,
  PreRotWallet,
  deriveWalletScripts,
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
  const cycles = Number(process.env.E2E_CYCLES ?? "5");
  const configPath = path.resolve(
    process.env.WALLET_CONFIG_PATH ?? "./wallet-config.json"
  );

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

  console.log(`Funding wallet address: ${fundingAddress}`);
  console.log(`Target Preprod cycles: ${cycles}`);

  // 0. Ensure a dedicated small pure-ADA collateral UTxO exists alongside working funds
  const initialUtxos = await fundingWallet.getUtxos();
  if (initialUtxos.length === 0) {
    throw new Error(`Funding wallet ${fundingAddress} has 0 UTxOs`);
  }
  if (initialUtxos.length < 2) {
    console.log(
      "\n[0/6] Splitting funding UTxO to isolate 5 tADA collateral + 100 tADA working funds..."
    );
    const splitBuilder = new MeshTxBuilder({
      fetcher: provider,
      submitter: provider,
    });
    const splitUnsigned = await splitBuilder
      .txOut(fundingAddress, [{ unit: "lovelace", quantity: "5000000" }])
      .txOut(fundingAddress, [{ unit: "lovelace", quantity: "100000000" }])
      .changeAddress(fundingAddress)
      .selectUtxosFrom(initialUtxos)
      .complete();
    const splitSigned = await fundingWallet.signTx(splitUnsigned);
    const splitTxHash = await fundingWallet.submitTx(splitSigned);
    console.log(`Collateral split tx: ${splitTxHash}`);
    await waitForTx(provider, splitTxHash, [fundingAddress]);
  }

  const keyManager = new PreRotKeyManager(mnemonic);

  let configWithRef: WalletInstanceConfig | undefined;
  if (process.env.E2E_FRESH !== "1" && fs.existsSync(configPath)) {
    const loaded = JSON.parse(
      fs.readFileSync(configPath, "utf8")
    ) as WalletInstanceConfig;
    if (loaded.refScriptUtxo) {
      const existingScwUtxos = await provider.fetchAddressUTxOs(
        loaded.walletAddress
      );
      if (existingScwUtxos.length > 0) {
        configWithRef = loaded;
        console.log(
          `\n[1-2/6] Resuming existing live Preprod SCW from ${configPath}:`
        );
        console.log(`  SCW address: ${configWithRef.walletAddress}`);
        console.log(`  Thread NFT policy: ${configWithRef.nftPolicyId}`);
        console.log(
          `  Reference Script UTxO: ${configWithRef.refScriptUtxo!.txHash}#${configWithRef.refScriptUtxo!.outputIndex}`
        );
      }
    }
  }

  if (!configWithRef) {
    // 1. Initialize SCW (mints Thread NFT, registers stake credential, sets nonce=0)
    console.log("\n[1/6] Initializing SCW...");
    const initRes = await PreRotWallet.initWallet({
      keyManager,
      fundingWallet,
      fetcher: provider,
      submitter: provider,
      evaluator: provider,
      networkId: 0,
      initialVaultLovelace: "30000000",
      submit: true,
    });
    console.log(`initWallet tx: ${initRes.txHash}`);
    console.log(`SCW address: ${initRes.config.walletAddress}`);
    console.log(`Thread NFT policy: ${initRes.config.nftPolicyId}`);
    await waitForTx(provider, initRes.txHash!, [
      fundingAddress,
      initRes.config.walletAddress,
    ]);

    // 2. Publish immutable Reference Script on Preprod
    console.log("\n[2/6] Deploying immutable Reference Script...");
    const tempScw = new PreRotWallet(keyManager, initRes.config, {
      fetcher: provider,
      submitter: provider,
      evaluator: provider,
      fundingWallet,
      submit: true,
    });
    const deployRef = await tempScw.deployReferenceScript({
      mode: "immutable",
      submit: true,
    });
    console.log(`deployReferenceScript tx: ${deployRef.txHash}`);
    await waitForTx(provider, deployRef.txHash!, [
      fundingAddress,
      deployRef.lockAddress,
    ]);

    configWithRef = {
      ...initRes.config,
      refScriptUtxo: deployRef.refScriptUtxo,
    };
    fs.writeFileSync(configPath, JSON.stringify(configWithRef, null, 2));
  }

  const scw = new PreRotWallet(keyManager, configWithRef, {
    fetcher: provider,
    submitter: provider,
    evaluator: provider,
    fundingWallet,
    submit: true,
  });

  // 3. Receive multiple datumless ADA UTxOs from external wallet
  console.log("\n[3/6] Sending 2 datumless Vault UTxOs to SCW...");
  const fundingUtxos = await fundingWallet.getUtxos();
  const fundBuilder = new MeshTxBuilder({
    fetcher: provider,
    submitter: provider,
  });
  const fundUnsigned = await fundBuilder
    .txOut(configWithRef.walletAddress, [
      { unit: "lovelace", quantity: "5000000" },
    ])
    .txOut(configWithRef.walletAddress, [
      { unit: "lovelace", quantity: "5000000" },
    ])
    .changeAddress(fundingAddress)
    .selectUtxosFrom(fundingUtxos)
    .complete();
  const fundSigned = await fundingWallet.signTx(fundUnsigned);
  const fundTxHash = await fundingWallet.submitTx(fundSigned);
  console.log(`External funding tx: ${fundTxHash}`);
  await waitForTx(provider, fundTxHash, [
    configWithRef.walletAddress,
    fundingAddress,
  ]);

  const startState = await scw.syncWallet();
  const startNonce = startState.datum.nonce;

  // 4. Chain N sequential spendAndRotate cycles using Reference Script
  console.log(
    `\n[4/6] Running ${cycles} sequential spendAndRotate cycles (starting nonce=${startNonce})...`
  );
  for (let cycle = 0; cycle < cycles; cycle += 1) {
    const syncedBefore = await scw.syncWallet();
    console.log(
      `  Cycle ${cycle + 1}/${cycles}: current nonce=${syncedBefore.datum.nonce}, vault=${syncedBefore.totalVaultLovelace} lovelace`
    );
    const res = await scw.spendAndRotate([
      {
        address: recipientAddress,
        assets: [{ unit: "lovelace", quantity: "2000000" }],
      },
    ]);
    console.log(`  Submitted spendAndRotate tx: ${res.txHash}`);
    await waitForTx(provider, res.txHash!, [configWithRef.walletAddress]);
  }

  // 5. Emergency rotateOnly (rotates key without moving Vault funds)
  console.log("\n[5/6] Running rotateOnly (no fund movement)...");
  const rotRes = await scw.rotateOnly();
  console.log(`rotateOnly tx: ${rotRes.txHash}`);
  await waitForTx(provider, rotRes.txHash!, [
    configWithRef.walletAddress,
    fundingAddress,
  ]);

  // 6. Zero-local-state recovery from seed phrase only
  console.log("\n[6/6] Verifying zero-state recovery from mnemonic...");
  const freshKm = new PreRotKeyManager(mnemonic);
  const freshConfig = deriveWalletScripts(configWithRef.utxoRef, 0);
  const recoveredScw = new PreRotWallet(freshKm, freshConfig, {
    fetcher: provider,
  });
  const recovery = await recoveredScw.recoverFromSeed();
  console.log(
    `Recovered active index: ${recovery.recoveredKey.index} (on-chain nonce=${recovery.syncedState.datum.nonce})`
  );
  if (
    recovery.recoveredKey.index !== startNonce + cycles + 1 ||
    recovery.recoveredKey.index !== recovery.syncedState.datum.nonce
  ) {
    throw new Error(
      `Expected recovered index ${startNonce + cycles + 1}, got ${recovery.recoveredKey.index}`
    );
  }
  console.log("Preprod E2E suite completed successfully!");
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
