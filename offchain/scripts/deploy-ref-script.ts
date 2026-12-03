import fs from "node:fs";
import path from "node:path";
import "dotenv/config";
import { BlockfrostProvider, MeshWallet } from "@meshsdk/core";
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

  let config: WalletInstanceConfig;
  if (fs.existsSync(configPath)) {
    config = JSON.parse(
      fs.readFileSync(configPath, "utf8")
    ) as WalletInstanceConfig;
  } else {
    const seedTxHash = requireEnv("SCW_UTXO_TX_HASH");
    const seedOutputIndex = Number(requireEnv("SCW_UTXO_OUTPUT_INDEX"));
    config = deriveWalletScripts(
      { txHash: seedTxHash, outputIndex: seedOutputIndex },
      0
    );
  }

  const keyManager = new PreRotKeyManager(mnemonic);
  const wallet = new PreRotWallet(keyManager, config, {
    fetcher: provider,
    submitter: provider,
    evaluator: provider,
    fundingWallet,
    submit: true,
  });

  console.log("Deploying immutable Reference Script UTxO on Preprod...");
  const result = await wallet.deployReferenceScript({
    mode: "immutable",
    submit: true,
  });

  if (!result.txHash || !result.refScriptUtxo) {
    throw new Error("Reference script transaction did not return a txHash");
  }

  console.log(`Submitted tx: ${result.txHash}`);
  console.log(`Lock address: ${result.lockAddress}`);
  console.log("Waiting for confirmation...");
  await waitForTx(provider, result.txHash, [result.lockAddress]);

  const updatedConfig: WalletInstanceConfig = {
    ...config,
    refScriptUtxo: result.refScriptUtxo,
  };
  fs.writeFileSync(configPath, JSON.stringify(updatedConfig, null, 2));
  console.log(
    `Confirmed! Reference Script UTxO: ${result.refScriptUtxo.txHash}#${result.refScriptUtxo.outputIndex}`
  );
  console.log(`Saved updated config to ${configPath}`);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
