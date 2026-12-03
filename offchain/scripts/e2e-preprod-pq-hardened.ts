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
} from "../src/index.js";

function requireEnv(name: string): string {
  const value = process.env[name]?.trim();
  if (!value) {
    throw new Error(`Missing required environment variable: ${name}`);
  }
  return value;
}

async function fetchTipSlot(apiKey: string): Promise<number> {
  const res = await fetch(
    "https://cardano-preprod.blockfrost.io/api/v0/blocks/latest",
    { headers: { project_id: apiKey } }
  );
  if (!res.ok) {
    throw new Error(`Blockfrost /blocks/latest failed: HTTP ${res.status}`);
  }
  const json = (await res.json()) as { slot: number };
  return Number(json.slot);
}

interface BlockfrostRedeemer {
  tx_index: number;
  purpose: string;
  unit_mem: string;
  unit_steps: string;
  fee: string;
}

async function fetchTxRedeemers(
  apiKey: string,
  txHash: string
): Promise<BlockfrostRedeemer[]> {
  const res = await fetch(
    `https://cardano-preprod.blockfrost.io/api/v0/txs/${txHash}/redeemers`,
    { headers: { project_id: apiKey } }
  );
  if (!res.ok) {
    throw new Error(
      `Blockfrost /txs/${txHash}/redeemers failed: HTTP ${res.status}`
    );
  }
  return (await res.json()) as BlockfrostRedeemer[];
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

async function waitUntilAddressEmpty(
  provider: BlockfrostProvider,
  address: string,
  txHash: string,
  timeoutMs = 180_000
): Promise<void> {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    try {
      await provider.fetchTxInfo(txHash);
      const utxos = await provider.fetchAddressUTxOs(address);
      if (utxos.length === 0) return;
    } catch {
      // still waiting for indexing
    }
    await new Promise((resolve) => setTimeout(resolve, 4000));
  }
  throw new Error(`Timed out waiting for ${address} to become empty`);
}

async function main() {
  const apiKey = requireEnv("BLOCKFROST_API_KEY");
  const mnemonic = requireEnv("WALLET_MNEMONIC");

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

  // Isolated HD account 3' so existing v1/v2 Preprod artifacts stay untouched
  const v1KeyManager = new PreRotKeyManager(mnemonic, 3);
  const wotsKeys = new WotsKeyManager(mnemonic);

  console.log(
    "\n[1/5] Initializing isolated v1 SCW (account 3') with 15 tADA Vault..."
  );
  const initRes = await PreRotWallet.initWallet({
    keyManager: v1KeyManager,
    fundingWallet,
    fetcher: provider,
    submitter: provider,
    evaluator: provider,
    networkId: 0,
    initialVaultLovelace: "15000000",
    submit: true,
  });
  console.log(`initWallet tx: ${initRes.txHash}`);
  console.log(`Thread NFT policy: ${initRes.config.nftPolicyId}`);
  await waitForTx(provider, initRes.txHash!, [
    fundingAddress,
    initRes.config.walletAddress,
  ]);

  let pqConfig: PqWalletScriptConfig = derivePqWalletScripts(
    initRes.config.nftPolicyId,
    0
  );
  const pqKey0 = wotsKeys.deriveKey(0, initRes.config.nftPolicyId);

  console.log(
    "\n[2/5] Registering hardened wallet_pq stake credential & deploying immutable Reference Script..."
  );
  const setupWallet = new PqPreRotWallet(wotsKeys, pqConfig, {
    fetcher: provider,
    submitter: provider,
    network: "preprod",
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

  console.log(
    "\n[3/5] Migrating Thread NFT + 15 tADA Vault atomically from v1 -> hardened v2 wallet_pq..."
  );
  const v1Wallet = new PreRotWallet(v1KeyManager, initRes.config, {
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
  console.log(`Atomic Migrate tx: ${migRes.txHash}`);
  await waitForTx(provider, migRes.txHash!, [pqConfig.walletAddress]);

  console.log(
    "\n[4/5] Executing 2 live hardened WOTS+ spendAndRotate cycles WITH invalidHereafter TTL + auto-tightened ExUnits..."
  );
  const pqWallet = new PqPreRotWallet(wotsKeys, pqConfig, {
    fetcher: provider,
    submitter: provider,
    useLocalEvaluator: true,
    network: "preprod",
    fundingWallet,
    submit: true,
  });

  const cycleMetrics: Array<{
    nonce: number;
    txHash: string;
    invalidHereafter: number;
    feeLovelace: string;
    sizeBytes: number;
    redeemers: BlockfrostRedeemer[];
  }> = [];

  for (let i = 0; i < 2; i += 1) {
    const before = await pqWallet.syncWallet();
    const tipSlot = await fetchTipSlot(apiKey);
    const invalidHereafter = tipSlot + 600;
    console.log(
      `  PQ Hardened Cycle ${i + 1}/2: nonce=${before.currentNonce}, vault=${before.totalVaultLovelace} lovelace, ttlSlot=${invalidHereafter}`
    );
    const res = await pqWallet.spendAndRotate(
      [
        {
          address: fundingAddress,
          assets: [{ unit: "lovelace", quantity: "2000000" }],
        },
      ],
      { invalidHereafter }
    );
    console.log(`  Submitted WOTS+ PQ tx: ${res.txHash}`);
    await waitForTx(provider, res.txHash!, [pqConfig.walletAddress]);
    const info = await provider.fetchTxInfo(res.txHash!);
    const redeemers = await fetchTxRedeemers(apiKey, res.txHash!);
    cycleMetrics.push({
      nonce: before.currentNonce,
      txHash: res.txHash!,
      invalidHereafter,
      feeLovelace: info.fees,
      sizeBytes: info.size,
      redeemers,
    });
  }

  // Zero-state recovery check at nonce 2 before closing
  const freshRecovered = await new PqPreRotWallet(
    new WotsKeyManager(mnemonic),
    derivePqWalletScripts(initRes.config.nftPolicyId, 0),
    { fetcher: provider }
  ).recoverFromSeed();
  if (freshRecovered.recoveredKey.nonce !== 2) {
    throw new Error(
      `Expected recovered PQ nonce 2, got ${freshRecovered.recoveredKey.nonce}`
    );
  }

  console.log(
    "\n[5/5] Executing live PqClose (WOTS+ signature + Thread NFT burn + full sweep + invalidHereafter)..."
  );
  const closeTipSlot = await fetchTipSlot(apiKey);
  const closeRes = await pqWallet.closeWallet(
    fundingAddress,
    initRes.config.threadNftScriptCbor,
    { invalidHereafter: closeTipSlot + 600 }
  );
  console.log(`PQ Close tx: ${closeRes.txHash}`);
  await waitUntilAddressEmpty(
    provider,
    pqConfig.walletAddress,
    closeRes.txHash!
  );

  const closeInfo = await provider.fetchTxInfo(closeRes.txHash!);
  const closeRedeemers = await fetchTxRedeemers(apiKey, closeRes.txHash!);
  const threadNftUnit = `${initRes.config.nftPolicyId}${STATE_TOKEN_NAME_HEX}`;
  let nftHolders = 0;
  try {
    const holders = await provider.fetchAssetAddresses(threadNftUnit);
    nftHolders = holders.filter((h) => BigInt(h.quantity) > 0n).length;
  } catch {
    nftHolders = 0;
  }

  console.log(
    JSON.stringify(
      {
        nftPolicyId: initRes.config.nftPolicyId,
        v1Address: initRes.config.walletAddress,
        pqAddress: pqConfig.walletAddress,
        pqScriptHash: pqConfig.walletScriptHash,
        initTx: initRes.txHash,
        pqSetupTx: setupRes.txHash,
        migrateTx: migRes.txHash,
        recoveredNonceBeforeClose: freshRecovered.recoveredKey.nonce,
        cycles: cycleMetrics,
        pqCloseTx: closeRes.txHash,
        pqCloseFeeLovelace: closeInfo.fees,
        pqCloseSizeBytes: closeInfo.size,
        pqCloseRedeemers: closeRedeemers,
        remainingThreadNftHolders: nftHolders,
      },
      null,
      2
    )
  );
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
