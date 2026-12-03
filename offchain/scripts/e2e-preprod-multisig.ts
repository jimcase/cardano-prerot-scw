import "dotenv/config";
import * as bip39 from "bip39";
import { BlockfrostProvider, MeshWallet } from "@meshsdk/core";
import { Serialization } from "@meshsdk/core-cst";
import {
  MultisigPqWallet,
  STATE_TOKEN_NAME_HEX,
  WotsKeyManager,
  createLocalEvaluator,
  deriveThreadNftScript,
} from "../src/index.js";
import {
  getUtxoLovelace,
  resolveWalletCollateral,
  sameOutRef,
} from "../src/funding.js";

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
  const data = (await res.json()) as { slot: number };
  return Number(data.slot);
}

async function waitForTx(
  provider: BlockfrostProvider,
  txHash: string,
  watchAddresses: string[] = [],
  timeoutMs = 240_000
): Promise<void> {
  const start = Date.now();
  let txIndexed = false;
  while (Date.now() - start < timeoutMs) {
    if (!txIndexed) {
      try {
        await provider.fetchTxInfo(txHash);
        txIndexed = true;
      } catch {
        await new Promise((r) => setTimeout(r, 4000));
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
    await new Promise((r) => setTimeout(r, 4000));
  }
  throw new Error(`Timed out waiting for tx confirmation: ${txHash}`);
}

async function waitUntilAddressEmpty(
  provider: BlockfrostProvider,
  address: string,
  txHash: string,
  timeoutMs = 240_000
): Promise<void> {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    try {
      await provider.fetchTxInfo(txHash);
      const utxos = await provider.fetchAddressUTxOs(address);
      if (utxos.length === 0) return;
    } catch {
      // keep polling
    }
    await new Promise((r) => setTimeout(r, 4000));
  }
  throw new Error(`Timed out waiting for ${address} to sweep empty`);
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

  // 3 independent disposable WOTS+ cosigner seeds (never reusing WALLET_MNEMONIC)
  const key0 = new WotsKeyManager(bip39.generateMnemonic(256));
  const key1 = new WotsKeyManager(bip39.generateMnemonic(256));
  const key2 = new WotsKeyManager(bip39.generateMnemonic(256));

  const utxos = await fundingWallet.getUtxos();
  const collateralUtxo = await resolveWalletCollateral(
    fundingWallet,
    utxos,
    5_000_000n
  );
  const selectable = utxos.filter((u) => !sameOutRef(u, collateralUtxo));
  const seedUtxo =
    selectable.find((u) => getUtxoLovelace(u) >= 55_000_000n) ?? selectable[0]!;
  const { nftPolicyId } = deriveThreadNftScript({
    txHash: seedUtxo.input.txHash,
    outputIndex: seedUtxo.input.outputIndex,
  });

  console.log("\n[1/5] Deploying 2-of-3 PQ Multisig Vault in 1 tx on Preprod...");
  const initRes = await MultisigPqWallet.initMultisigVault({
    threshold: 2,
    initialCosigners: [
      { pkRootHex: key0.deriveMultisigKey(nftPolicyId, 0, 0).pkRootHex },
      { pkRootHex: key1.deriveMultisigKey(nftPolicyId, 1, 0).pkRootHex },
      { pkRootHex: key2.deriveMultisigKey(nftPolicyId, 2, 0).pkRootHex },
    ],
    seedUtxo,
    fundingWallet,
    fetcher: provider,
    submitter: provider,
    useLocalEvaluator: true,
    network: "preprod",
    networkId: 0,
    refScriptMode: "owner",
    initialVaultLovelace: "12000000",
    submit: true,
  });
  console.log(`initMultisigVault tx: ${initRes.txHash}`);
  console.log(`Thread NFT Policy: ${initRes.config.nftPolicyId}`);
  console.log(`Multisig Address:  ${initRes.config.walletAddress}`);

  await waitForTx(provider, initRes.txHash!, [initRes.config.walletAddress]);
  const initInfo = await provider.fetchTxInfo(initRes.txHash!);
  console.log(
    `Confirmed init: ${initRes.signedTx.length / 2} B, fee=${initInfo.fees} lovelace`
  );

  const msig = new MultisigPqWallet(initRes.config, {
    fetcher: provider,
    submitter: provider,
    useLocalEvaluator: true,
    network: "preprod",
    fundingWallet,
    submit: true,
  });

  // [2/5] Cross-signer spend #1: Cosigner #0 + #2 (#1 stays untouched at signer_nonce = 0)
  console.log("\n[2/5] Spend & Rotate #1 (Cosigner #0 + #2; #1 untouched)...");
  const tip1 = await fetchTipSlot(apiKey);
  const prop1 = await msig.createProposal({
    action: {
      type: "spend",
      outputs: [
        {
          address: fundingAddress,
          assets: [{ unit: "lovelace", quantity: "2000000" }],
        },
      ],
    },
    currentTipSlot: tip1,
    invalidHereafter: tip1 + 7200,
  });
  const commit1 = MultisigPqWallet.mergeProposalEnvelopes(
    MultisigPqWallet.commitNextKey(prop1, key0, 0),
    MultisigPqWallet.commitNextKey(prop1, key2, 2)
  );
  const frozen1 = await msig.freezeProposal(commit1, { fundingWallet });
  const ready1 = MultisigPqWallet.mergeProposalEnvelopes(
    MultisigPqWallet.signProposal(frozen1, key0, 0),
    MultisigPqWallet.signProposal(frozen1, key2, 2)
  );
  const localEval = createLocalEvaluator(provider, "preprod");
  const spend1Res = await msig.assembleAndSubmit(ready1, {
    fundingWallet,
    submit: true,
  });
  const spend1Eval = await localEval.evaluateTx(spend1Res.signedTx);
  const spend1Reward = spend1Eval.find((a) => a.tag === "REWARD");
  const spend1Fee = Serialization.Transaction.fromCbor(
    spend1Res.signedTx as Serialization.TxCBOR
  )
    .body()
    .fee();
  console.log(
    `Spend #1 (#0+#2) tx: ${spend1Res.txHash} (${spend1Res.signedTx.length / 2} B, fee=${spend1Fee} lovelace, REWARD mem=${spend1Reward?.budget.mem}, steps=${spend1Reward?.budget.steps})`
  );
  await waitForTx(provider, spend1Res.txHash!, [initRes.config.walletAddress]);

  const after1 = await msig.syncVault();
  const noncesAfter1 = after1.datum.cosigners.map((c) => c.signerNonce);
  console.log(
    `Verified on-chain after #1: tx_nonce=${after1.datum.txNonce}, signer_nonces=${JSON.stringify(noncesAfter1)}`
  );
  if (
    after1.datum.txNonce !== 1 ||
    noncesAfter1[0] !== 1 ||
    noncesAfter1[1] !== 0 ||
    noncesAfter1[2] !== 1
  ) {
    throw new Error(
      `Unexpected datum state after Spend #1: txNonce=${after1.datum.txNonce}, nonces=${JSON.stringify(noncesAfter1)}`
    );
  }

  // [3/5] Cross-signer spend #2: Cosigner #1 (signer_nonce=0) + #2 (signer_nonce=1)
  console.log("\n[3/5] Spend & Rotate #2 (Cosigner #1 + #2 cross-rotation)...");
  const tip2 = await fetchTipSlot(apiKey);
  const prop2 = await msig.createProposal({
    action: {
      type: "spend",
      outputs: [
        {
          address: fundingAddress,
          assets: [{ unit: "lovelace", quantity: "2000000" }],
        },
      ],
    },
    currentTipSlot: tip2,
    invalidHereafter: tip2 + 7200,
  });
  const commit2 = MultisigPqWallet.mergeProposalEnvelopes(
    MultisigPqWallet.commitNextKey(prop2, key1, 1),
    MultisigPqWallet.commitNextKey(prop2, key2, 2)
  );
  const frozen2 = await msig.freezeProposal(commit2, { fundingWallet });
  const ready2 = MultisigPqWallet.mergeProposalEnvelopes(
    MultisigPqWallet.signProposal(frozen2, key1, 1),
    MultisigPqWallet.signProposal(frozen2, key2, 2)
  );
  const spend2Res = await msig.assembleAndSubmit(ready2, {
    fundingWallet,
    submit: true,
  });
  const spend2Eval = await localEval.evaluateTx(spend2Res.signedTx);
  const spend2Reward = spend2Eval.find((a) => a.tag === "REWARD");
  const spend2Fee = Serialization.Transaction.fromCbor(
    spend2Res.signedTx as Serialization.TxCBOR
  )
    .body()
    .fee();
  console.log(
    `Spend #2 (#1+#2) tx: ${spend2Res.txHash} (${spend2Res.signedTx.length / 2} B, fee=${spend2Fee} lovelace, REWARD mem=${spend2Reward?.budget.mem}, steps=${spend2Reward?.budget.steps})`
  );
  await waitForTx(provider, spend2Res.txHash!, [initRes.config.walletAddress]);

  const after2 = await msig.syncVault();
  const noncesAfter2 = after2.datum.cosigners.map((c) => c.signerNonce);
  console.log(
    `Verified on-chain after #2: tx_nonce=${after2.datum.txNonce}, signer_nonces=${JSON.stringify(noncesAfter2)}`
  );
  if (
    after2.datum.txNonce !== 2 ||
    noncesAfter2[0] !== 1 ||
    noncesAfter2[1] !== 1 ||
    noncesAfter2[2] !== 2
  ) {
    throw new Error(
      `Unexpected datum state after Spend #2: txNonce=${after2.datum.txNonce}, nonces=${JSON.stringify(noncesAfter2)}`
    );
  }

  // [4/5] Individual Zero-State Recovery for all 3 seeds
  console.log("\n[4/5] Testing Zero-State Cosigner Recovery for all 3 seeds...");
  const rec0 = await msig.recoverCosignerFromSeed(key0);
  const rec1 = await msig.recoverCosignerFromSeed(key1);
  const rec2 = await msig.recoverCosignerFromSeed(key2);
  console.log(
    `Recovered slots: #${rec0.cosigner.signerIndex}:n${rec0.cosigner.signerNonce}, #${rec1.cosigner.signerIndex}:n${rec1.cosigner.signerNonce}, #${rec2.cosigner.signerIndex}:n${rec2.cosigner.signerNonce}`
  );

  // [5/5] MultisigClose (#0 + #1): burn Thread NFT & sweep tADA back
  console.log("\n[5/5] Closing 2-of-3 Multisig Vault (#0 + #1) & sweeping funds...");
  const tipClose = await fetchTipSlot(apiKey);
  const propClose = await msig.createProposal({
    action: {
      type: "close",
      destinationAddress: fundingAddress,
      threadNftScriptCbor: initRes.config.threadNftScriptCbor,
    },
    currentTipSlot: tipClose,
    invalidHereafter: tipClose + 7200,
  });
  const commitClose = MultisigPqWallet.mergeProposalEnvelopes(
    MultisigPqWallet.commitNextKey(propClose, key0, 0),
    MultisigPqWallet.commitNextKey(propClose, key1, 1)
  );
  const frozenClose = await msig.freezeProposal(commitClose, { fundingWallet });
  const readyClose = MultisigPqWallet.mergeProposalEnvelopes(
    MultisigPqWallet.signProposal(frozenClose, key0, 0),
    MultisigPqWallet.signProposal(frozenClose, key1, 1)
  );
  const closeRes = await msig.assembleAndSubmit(readyClose, {
    fundingWallet,
    submit: true,
  });
  const closeFee = Serialization.Transaction.fromCbor(
    closeRes.signedTx as Serialization.TxCBOR
  )
    .body()
    .fee();
  console.log(
    `MultisigClose tx: ${closeRes.txHash} (${closeRes.signedTx.length / 2} B, fee=${closeFee} lovelace)`
  );
  await waitUntilAddressEmpty(
    provider,
    initRes.config.walletAddress,
    closeRes.txHash!
  );
  const holders = await provider.fetchAssetAddresses(
    `${initRes.config.nftPolicyId}${STATE_TOKEN_NAME_HEX}`
  );
  console.log(
    `Cleanup confirmed: script UTxOs=0, Thread NFT holders=${holders.length}`
  );
}

main().catch((err) => {
  console.error("E2E Multisig Preprod failed:", err);
  process.exit(1);
});
