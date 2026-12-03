import "dotenv/config";
import { BlockfrostProvider, MeshWallet } from "@meshsdk/core";
import {
  PqPreRotWallet,
  STATE_TOKEN_NAME_HEX,
  WotsKeyManager,
} from "../src/index.js";

function requireEnv(name: string): string {
  const value = process.env[name]?.trim();
  if (!value) {
    throw new Error(`Missing required environment variable: ${name}`);
  }
  return value;
}

async function fetchJson<T>(url: string, apiKey: string): Promise<T> {
  const res = await fetch(url, { headers: { project_id: apiKey } });
  if (!res.ok) {
    throw new Error(`GET ${url} failed: HTTP ${res.status}`);
  }
  return (await res.json()) as T;
}

async function fetchTipSlot(apiKey: string): Promise<number> {
  const data = await fetchJson<{ slot: number }>(
    "https://cardano-preprod.blockfrost.io/api/v0/blocks/latest",
    apiKey
  );
  return Number(data.slot);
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

    let allVisible = true;
    for (const addr of watchAddresses) {
      const utxos = await provider.fetchAddressUTxOs(addr);
      if (!utxos.some((u) => u.input.txHash === txHash)) {
        allVisible = false;
        break;
      }
    }
    if (allVisible) return;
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
      // still waiting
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
  const wotsKeys = new WotsKeyManager(mnemonic);

  console.log(
    "\n[1/4] Initializing PQ Vault in 1 transaction via PqPreRotWallet.initVault (owner RefScript)..."
  );
  const initRes = await PqPreRotWallet.initVault({
    wotsKeys,
    fundingWallet,
    fetcher: provider,
    submitter: provider,
    useLocalEvaluator: true,
    network: "preprod",
    networkId: 0,
    initialVaultLovelace: "10000000",
    refScriptMode: "owner",
    submit: true,
  });
  console.log(`initVault tx: ${initRes.txHash}`);
  console.log(`Thread NFT policy: ${initRes.config.nftPolicyId}`);
  console.log(`PQ Vault address: ${initRes.config.walletAddress}`);
  console.log(`PQ Reward address: ${initRes.config.rewardAddress}`);
  await waitForTx(provider, initRes.txHash!, [
    fundingAddress,
    initRes.config.walletAddress,
  ]);

  const initTxInfo = await provider.fetchTxInfo(initRes.txHash!);
  const pools = await fetchJson<string[]>(
    "https://cardano-preprod.blockfrost.io/api/v0/pools?count=5",
    apiKey
  );
  const targetPoolId = pools[0];
  if (!targetPoolId) {
    throw new Error("No active Preprod stake pools returned by Blockfrost");
  }

  console.log(
    `\n[2/4] Delegating PQ Vault stake credential -> SPO ${targetPoolId} + Conway AlwaysAbstain DRep (1 WOTS+ tx)...`
  );
  const pqWallet = new PqPreRotWallet(wotsKeys, initRes.config, {
    fetcher: provider,
    submitter: provider,
    useLocalEvaluator: true,
    network: "preprod",
    fundingWallet,
    submit: true,
  });

  const tipSlot = await fetchTipSlot(apiKey);
  const delegRes = await pqWallet.delegateStake(
    targetPoolId,
    { alwaysAbstain: null },
    { invalidHereafter: tipSlot + 600 }
  );
  console.log(`delegateStake tx: ${delegRes.txHash}`);
  await waitForTx(provider, delegRes.txHash!, [initRes.config.walletAddress]);

  const delegTxInfo = await provider.fetchTxInfo(delegRes.txHash!);
  const delegRedeemers = await fetchJson<
    Array<{
      tx_index: number;
      purpose: string;
      unit_mem: string;
      unit_steps: string;
      fee: string;
    }>
  >(
    `https://cardano-preprod.blockfrost.io/api/v0/txs/${delegRes.txHash}/redeemers`,
    apiKey
  );

  // Brief retry in case Blockfrost account index lags 1-2s behind tx indexing
  let accountRaw: {
    stake_address: string;
    active: boolean;
    pool_id: string | null;
    drep_id: string | null;
    controlled_amount: string;
    withdrawable_amount: string;
  } | null = null;
  for (let i = 0; i < 6; i += 1) {
    try {
      accountRaw = await fetchJson(
        `https://cardano-preprod.blockfrost.io/api/v0/accounts/${initRes.config.rewardAddress}`,
        apiKey
      );
      if (accountRaw.pool_id === targetPoolId && accountRaw.drep_id) break;
    } catch {
      // wait
    }
    await new Promise((r) => setTimeout(r, 3000));
  }

  console.log("\n[3/4] Verified on-chain Stake & Conway DRep state:", accountRaw);
  if (
    !accountRaw ||
    accountRaw.pool_id !== targetPoolId ||
    accountRaw.drep_id !== "drep_always_abstain"
  ) {
    throw new Error(
      `Unexpected account delegation state: ${JSON.stringify(accountRaw)}`
    );
  }

  console.log(
    "\n[4/4] Cleaning up Preprod test Vault via PqClose (Thread NFT burn + sweep)..."
  );
  const closeTip = await fetchTipSlot(apiKey);
  const closeRes = await pqWallet.closeWallet(fundingAddress, undefined, {
    invalidHereafter: closeTip + 600,
  });
  console.log(`PqClose tx: ${closeRes.txHash}`);
  await waitUntilAddressEmpty(
    provider,
    initRes.config.walletAddress,
    closeRes.txHash!
  );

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
        pqAddress: initRes.config.walletAddress,
        rewardAddress: initRes.config.rewardAddress,
        initVaultTx: initRes.txHash,
        initVaultFeeLovelace: initTxInfo.fees,
        initVaultSizeBytes: initTxInfo.size,
        targetPoolId,
        delegateStakeTx: delegRes.txHash,
        delegateStakeFeeLovelace: delegTxInfo.fees,
        delegateStakeSizeBytes: delegTxInfo.size,
        delegateStakeRedeemers: delegRedeemers,
        verifiedAccountState: accountRaw,
        closeTx: closeRes.txHash,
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
