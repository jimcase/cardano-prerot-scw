import "dotenv/config";
import {
  BlockfrostProvider,
  ForgeScript,
  MeshTxBuilder,
  MeshWallet,
  resolveScriptHash,
} from "@meshsdk/core";
import {
  PreRotKeyManager,
  PreRotWallet,
  STATE_TOKEN_NAME_HEX,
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
  // Isolated HD account 2' so existing v1/v2 Preprod SCWs stay intact
  const keyManager = new PreRotKeyManager(mnemonic, 2);

  // [1/4] Initialize fresh v1 SCW + deploy Reference Script (owner mode so ADA is recoverable too)
  console.log("\n[1/4] Initializing isolated SCW (account 2') and deploying Reference Script...");
  const initRes = await PreRotWallet.initWallet({
    keyManager,
    fundingWallet,
    fetcher: provider,
    submitter: provider,
    evaluator: provider,
    networkId: 0,
    submit: true,
  });
  console.log(`initWallet tx: ${initRes.txHash}`);
  console.log(`SCW address: ${initRes.config.walletAddress}`);
  console.log(`Thread NFT policy: ${initRes.config.nftPolicyId}`);
  await waitForTx(provider, initRes.txHash!, [
    fundingAddress,
    initRes.config.walletAddress,
  ]);

  let scw = new PreRotWallet(keyManager, initRes.config, {
    fetcher: provider,
    submitter: provider,
    useLocalEvaluator: true,
    network: "preprod",
    fundingWallet,
    submit: true,
  });
  const refRes = await scw.deployReferenceScript({
    mode: "immutable",
    submit: true,
  });
  console.log(`deployReferenceScript tx: ${refRes.txHash}`);
  await waitForTx(provider, refRes.txHash!, [
    fundingAddress,
    refRes.lockAddress,
  ]);

  const configWithRef = {
    ...initRes.config,
    refScriptUtxo: refRes.refScriptUtxo,
  };
  scw = new PreRotWallet(keyManager, configWithRef, {
    fetcher: provider,
    submitter: provider,
    useLocalEvaluator: true,
    network: "preprod",
    fundingWallet,
    submit: true,
  });

  // [2/4] Mint 1000 PREROT_TEST native tokens and deposit 8 datumless Vault UTxOs
  console.log("\n[2/4] Minting 1000 PREROT_TEST and sending 8 datumless Vault UTxOs...");
  const tokenNameHex = Buffer.from("PREROT_TEST", "utf8").toString("hex");
  const forgingScript = ForgeScript.withOneSignature(fundingAddress);
  const testPolicyId = resolveScriptHash(forgingScript);
  const testTokenUnit = `${testPolicyId}${tokenNameHex}`;

  const fundingUtxos = await fundingWallet.getUtxos();
  const collateralUtxo = fundingUtxos.find(
    (u) =>
      u.output.amount.length === 1 &&
      BigInt(u.output.amount[0]!.quantity) >= 3_000_000n &&
      BigInt(u.output.amount[0]!.quantity) <= 10_000_000n
  );
  const selectableFunding = collateralUtxo
    ? fundingUtxos.filter(
        (u) =>
          !(
            u.input.txHash === collateralUtxo.input.txHash &&
            u.input.outputIndex === collateralUtxo.input.outputIndex
          )
      )
    : fundingUtxos;

  const mintBuilder = new MeshTxBuilder({
    fetcher: provider,
    submitter: provider,
  });
  mintBuilder
    .mint("1000", testPolicyId, tokenNameHex)
    .mintingScript(forgingScript);

  for (let i = 0; i < 7; i += 1) {
    mintBuilder.txOut(configWithRef.walletAddress, [
      { unit: "lovelace", quantity: "2000000" },
    ]);
  }
  mintBuilder.txOut(configWithRef.walletAddress, [
    { unit: "lovelace", quantity: "2000000" },
    { unit: testTokenUnit, quantity: "1000" },
  ]);

  const mintUnsigned = await mintBuilder
    .changeAddress(fundingAddress)
    .selectUtxosFrom(selectableFunding)
    .complete();
  const mintSigned = await fundingWallet.signTx(mintUnsigned);
  const mintTxHash = await fundingWallet.submitTx(mintSigned);
  console.log(`Mint + 8 Vault UTxOs tx: ${mintTxHash}`);
  console.log(`Test token unit: ${testTokenUnit}`);
  await waitForTx(provider, mintTxHash, [
    configWithRef.walletAddress,
    fundingAddress,
  ]);

  // Verify 8 Vault UTxOs + 1 State UTxO
  const preBatch = await scw.syncWallet();
  console.log(
    `Pre-batch state: nonce=${preBatch.datum.nonce}, vaultUtxos=${preBatch.vaultUtxos.length}, totalVaultLovelace=${preBatch.totalVaultLovelace}`
  );
  if (preBatch.vaultUtxos.length !== 8) {
    throw new Error(`Expected 8 Vault UTxOs, found ${preBatch.vaultUtxos.length}`);
  }

  // [3/4] Spend ALL 8 Vault UTxOs (multi-asset) + 1 State UTxO = 9 script inputs in 1 tx
  console.log("\n[3/4] Batch-spending all 8 Vault UTxOs + State UTxO (9 Plutus V3 inputs) with multi-asset transfer...");
  const batchRes = await scw.spendAndRotate([
    {
      address: fundingAddress,
      assets: [
        { unit: "lovelace", quantity: "12000000" },
        { unit: testTokenUnit, quantity: "600" },
      ],
    },
  ]);
  console.log(`Batch spendAndRotate tx: ${batchRes.txHash}`);
  await waitForTx(provider, batchRes.txHash!, [configWithRef.walletAddress]);

  const batchTxInfo = await provider.fetchTxInfo(batchRes.txHash!);
  const postBatch = await scw.syncWallet();
  const remainingTokenQty = postBatch.vaultUtxos
    .flatMap((u) => u.output.amount)
    .filter((a) => a.unit.toLowerCase() === testTokenUnit.toLowerCase())
    .reduce((sum, a) => sum + BigInt(a.quantity), 0n);

  console.log(
    `Post-batch state: nonce=${postBatch.datum.nonce}, vaultUtxos=${postBatch.vaultUtxos.length}, remainingTestTokens=${remainingTokenQty}, fee=${batchTxInfo.fees} lovelace, size=${batchTxInfo.size} bytes`
  );
  if (postBatch.datum.nonce !== 1 || remainingTokenQty !== 400n) {
    throw new Error(
      `Unexpected post-batch state: nonce=${postBatch.datum.nonce}, remainingTokens=${remainingTokenQty}`
    );
  }

  // [4/4] Close wallet: burn Thread NFT, deregister stake credential (2 ADA refund), sweep multi-asset Vault
  console.log("\n[4/4] Closing wallet (Thread NFT burn + stake deregistration + full sweep)...");
  const closeRes = await scw.closeWallet(fundingAddress, {
    deregisterStake: true,
  });
  console.log(`Close tx: ${closeRes.txHash}`);
  await waitUntilAddressEmpty(
    provider,
    configWithRef.walletAddress,
    closeRes.txHash!
  );

  const closeTxInfo = await provider.fetchTxInfo(closeRes.txHash!);
  const remainingScwUtxos = await provider.fetchAddressUTxOs(
    configWithRef.walletAddress
  );
  const threadNftUnit = `${configWithRef.nftPolicyId}${STATE_TOKEN_NAME_HEX}`;
  let nftHoldersCount = 0;
  try {
    const holders = await provider.fetchAssetAddresses(threadNftUnit);
    nftHoldersCount = holders.filter((h) => BigInt(h.quantity) > 0n).length;
  } catch {
    nftHoldersCount = 0;
  }

  console.log(
    JSON.stringify(
      {
        scwAddress: configWithRef.walletAddress,
        nftPolicyId: configWithRef.nftPolicyId,
        testTokenUnit,
        initTx: initRes.txHash,
        refScriptTx: refRes.txHash,
        mintAndFund8Tx: mintTxHash,
        batch9InputsTx: batchRes.txHash,
        batchFeeLovelace: batchTxInfo.fees,
        batchTxSizeBytes: batchTxInfo.size,
        closeTx: closeRes.txHash,
        closeFeeLovelace: closeTxInfo.fees,
        closeTxSizeBytes: closeTxInfo.size,
        remainingScwUtxos: remainingScwUtxos.length,
        threadNftActiveHolders: nftHoldersCount,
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
