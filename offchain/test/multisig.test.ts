import { describe, expect, it } from "vitest";
import {
  MeshWallet,
  resolveScriptRef,
  serializeData,
  type UTxO,
} from "@meshsdk/core";
import { Crypto, Serialization } from "@meshsdk/core-cst";
import { bytesToHex } from "@noble/hashes/utils";
import * as bip39 from "bip39";
import {
  InMemoryMockProvider,
  MULTISIG_PQ_VERSION,
  MultisigPqWallet,
  PQ_VERSION,
  PqPreRotWallet,
  STATE_TOKEN_NAME_HEX,
  WOTS_SIG_LENGTH,
  WotsKeyManager,
  computeMultisigRewardBudget,
  computeTxSigHashFromCbor,
  createLocalEvaluator,
  decodeMultisigDatum,
  deriveMultisigPqWalletScripts,
  deriveMultisigSignerSalt,
  derivePqWalletScripts,
  deriveThreadNftScript,
  encodeMultisigDatum,
  encodePqWalletDatum,
  verifyMultisigWotsSignature,
} from "../src/index.js";

const MNEMONIC_A =
  "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art";
const MNEMONIC_B = bip39.entropyToMnemonic("11".repeat(32));
const MNEMONIC_C = bip39.entropyToMnemonic("22".repeat(32));
const MNEMONIC_D = bip39.entropyToMnemonic("33".repeat(32));
const MNEMONIC_E = bip39.entropyToMnemonic("44".repeat(32));

const TEST_POLICY = "a10fdb30ddc0373233281df50279369efe15a56bff1003d6cdc1245c";
const TEST_POOL_ID = "pool1wn6a6f23ctq06udwhw27ravdpd6zcr7jlut3yez0wzdackz3222";

function extractProducedUtxos(
  txHex: string,
  filterAddress?: string
): { txHash: string; utxos: UTxO[] } {
  const parsed = Serialization.Transaction.fromCbor(
    txHex as Serialization.TxCBOR
  );
  const txHash = parsed.getId();
  const outputs = parsed.body().outputs();
  const out: UTxO[] = [];
  for (let i = 0; i < outputs.length; i += 1) {
    const o = outputs[i]!;
    const addr = o.address().toBech32();
    if (filterAddress && addr !== filterAddress) continue;
    const amt = [{ unit: "lovelace", quantity: o.amount().coin().toString() }];
    const ma = o.amount().multiasset();
    if (ma) {
      for (const [assetId, qty] of ma.entries()) {
        amt.push({ unit: String(assetId), quantity: qty.toString() });
      }
    }
    const inlineData = o.datum()?.asInlineData()?.toCbor();
    const refScript = o.scriptRef();
    out.push({
      input: { txHash, outputIndex: i },
      output: {
        address: addr,
        amount: amt,
        ...(inlineData ? { plutusData: inlineData } : {}),
        ...(refScript ? { scriptRef: resolveScriptRef(refScript.toCbor()) } : {}),
      },
    });
  }
  return { txHash, utxos: out };
}

describe("Phase B Post-Quantum Multisig WOTS+ SDK & Scalus Verification", () => {
  it("isolates per-signer salts, round-trips MultisigDatum, and recovers cosigner zero-state", () => {
    const salt0 = bytesToHex(deriveMultisigSignerSalt(TEST_POLICY, 0, 0));
    const salt1 = bytesToHex(deriveMultisigSignerSalt(TEST_POLICY, 1, 0));
    expect(salt0).toHaveLength(32);
    expect(salt0).not.toBe(salt1);

    const k0 = new WotsKeyManager(MNEMONIC_A);
    const k1 = new WotsKeyManager(MNEMONIC_B);
    const k2 = new WotsKeyManager(MNEMONIC_C);

    const datum = {
      version: MULTISIG_PQ_VERSION,
      threshold: 2,
      cosigners: [
        { pkRoot: k0.deriveMultisigKey(TEST_POLICY, 0, 0).pkRootHex, signerNonce: 0 },
        { pkRoot: k1.deriveMultisigKey(TEST_POLICY, 1, 0).pkRootHex, signerNonce: 0 },
        { pkRoot: k2.deriveMultisigKey(TEST_POLICY, 2, 1).pkRootHex, signerNonce: 1 },
      ],
      txNonce: 4,
    };

    const encodedHex = serializeData(encodeMultisigDatum(datum), "Mesh");
    expect(decodeMultisigDatum(encodedHex)).toEqual(datum);

    const rec2 = k2.findMultisigCosignerState(TEST_POLICY, datum.cosigners);
    expect(rec2.signerIndex).toBe(2);
    expect(rec2.signerNonce).toBe(1);

    const msgHash = "ab".repeat(32);
    const sig = k2.signMultisigDigest(TEST_POLICY, 2, 1, msgHash);
    expect(sig).toHaveLength(WOTS_SIG_LENGTH * 2);
    expect(
      verifyMultisigWotsSignature(
        TEST_POLICY,
        2,
        1,
        msgHash,
        sig,
        datum.cosigners[2]!.pkRoot
      )
    ).toBe(true);
    expect(
      verifyMultisigWotsSignature(
        TEST_POLICY,
        2,
        0,
        msgHash,
        sig,
        datum.cosigners[2]!.pkRoot
      )
    ).toBe(false);
  });

  it("evaluates 2-of-3 full lifecycle via Scalus VM (init, cross-signer #0+#2 then #1+#2, alternate collateral, recovery, close)", async () => {
    await Crypto.ready();
    const provider = new InMemoryMockProvider();
    const fundingWalletA = new MeshWallet({
      networkId: 0,
      fetcher: provider,
      submitter: provider,
      key: { type: "mnemonic", words: MNEMONIC_A.split(" ") },
    });
    const fundingWalletB = new MeshWallet({
      networkId: 0,
      fetcher: provider,
      submitter: provider,
      key: { type: "mnemonic", words: MNEMONIC_B.split(" ") },
    });
    await Promise.all([fundingWalletA.init(), fundingWalletB.init()]);
    const addrA = await fundingWalletA.getChangeAddress();
    const addrB = await fundingWalletB.getChangeAddress();

    const seedUtxo: UTxO = {
      input: { txHash: "10".repeat(32), outputIndex: 0 },
      output: {
        address: addrA,
        amount: [{ unit: "lovelace", quantity: "80000000" }],
      },
    };
    const collateralA: UTxO = {
      input: { txHash: "10".repeat(32), outputIndex: 1 },
      output: {
        address: addrA,
        amount: [{ unit: "lovelace", quantity: "6000000" }],
      },
    };
    const collateralB: UTxO = {
      input: { txHash: "20".repeat(32), outputIndex: 27 }, // outputIndex >= 24 exercises 2-byte CBOR int width
      output: {
        address: addrB,
        amount: [{ unit: "lovelace", quantity: "7000000" }],
      },
    };
    provider.setAddressUtxos(addrA, [seedUtxo, collateralA]);
    provider.setAddressUtxos(addrB, [collateralB]);

    const { nftPolicyId } = deriveThreadNftScript({
      txHash: seedUtxo.input.txHash,
      outputIndex: seedUtxo.input.outputIndex,
    });
    const key0 = new WotsKeyManager(MNEMONIC_A);
    const key1 = new WotsKeyManager(MNEMONIC_B);
    const key2 = new WotsKeyManager(MNEMONIC_C);

    const init = await MultisigPqWallet.initMultisigVault({
      threshold: 2,
      initialCosigners: [
        { pkRootHex: key0.deriveMultisigKey(nftPolicyId, 0, 0).pkRootHex },
        { pkRootHex: key1.deriveMultisigKey(nftPolicyId, 1, 0).pkRootHex },
        { pkRootHex: key2.deriveMultisigKey(nftPolicyId, 2, 0).pkRootHex },
      ],
      seedUtxo,
      fundingWallet: fundingWalletA,
      fetcher: provider,
      submitter: provider,
      useLocalEvaluator: true,
      network: "preprod",
      deployRefScript: false,
      initialVaultLovelace: "15000000",
      submit: true,
    });
    expect(init.txHash).toBeDefined();

    const { utxos: initVaultUtxos } = extractProducedUtxos(
      init.signedTx,
      init.config.walletAddress
    );
    expect(initVaultUtxos).toHaveLength(2);
    provider.setAddressUtxos(init.config.walletAddress, initVaultUtxos);

    const coordinator = new MultisigPqWallet(init.config, {
      fetcher: provider,
      submitter: provider,
      useLocalEvaluator: true,
      network: "preprod",
    });

    // Tx 0: Proposal by #0, joined by #2 -> #1 sits out!
    const prop0 = await coordinator.createProposal({
      action: {
        type: "spend",
        outputs: [
          { address: addrB, assets: [{ unit: "lovelace", quantity: "2500000" }] },
        ],
      },
      invalidHereafter: 140_620_000,
    });
    const c0 = MultisigPqWallet.commitNextKey(prop0, key0, 0);
    const c2 = MultisigPqWallet.commitNextKey(prop0, key2, 2);
    const mergedCommit0 = MultisigPqWallet.mergeProposalEnvelopes(c0, c2);

    const frozen0 = await coordinator.freezeProposal(mergedCommit0, {
      fundingWallet: fundingWalletA,
    });
    expect(frozen0.stage).toBe("sign");
    expect(frozen0.txSigHash).toHaveLength(64);
    expect(frozen0.verifySteps).toBeDefined();
    expect(frozen0.verifySteps!).toBeLessThanOrEqual(405);

    // Parallel WOTS+ signing by #0 and #2
    const sig0 = MultisigPqWallet.signProposal(frozen0, key0, 0);
    const sig2 = MultisigPqWallet.signProposal(frozen0, key2, 2);
    const ready0 = MultisigPqWallet.mergeProposalEnvelopes(sig0, sig2);

    // Submitted by wallet B (a DIFFERENT collateral owner with outputIndex=27) -> zero return trip!
    const tx0Res = await coordinator.assembleAndSubmit(ready0, {
      fundingWallet: fundingWalletB,
      submit: true,
    });
    expect(tx0Res.txHash).toBeDefined();

    const localEval = createLocalEvaluator(provider, "preprod");
    const tx0Eval = await localEval.evaluateTx(tx0Res.signedTx);
    const reward0 = tx0Eval.find((a) => a.tag === "REWARD")!;
    console.log(
      `[Scalus 2-of-3] bytes=${tx0Res.signedTx.length / 2}, fee=${frozen0.frozenFee}, verifySteps=${frozen0.verifySteps}, REWARD mem=${reward0.budget.mem}, steps=${reward0.budget.steps}`
    );
    expect(reward0.budget.mem).toBeLessThan(14_000_000);
    expect(reward0.budget.steps).toBeLessThan(10_000_000_000);

    // Index Tx 0 outputs into MockProvider
    const { utxos: postTx0Utxos } = extractProducedUtxos(
      tx0Res.signedTx,
      init.config.walletAddress
    );
    provider.setAddressUtxos(init.config.walletAddress, postTx0Utxos);

    const afterTx0 = await coordinator.syncVault();
    expect(afterTx0.datum.txNonce).toBe(1);
    expect(afterTx0.datum.cosigners.map((c) => c.signerNonce)).toEqual([1, 0, 1]);

    // Tx 1: Cross-signer rotation with #1 (still signerNonce=0!) and #2 (signerNonce=1!)
    const prop1 = await coordinator.createProposal({
      action: {
        type: "spend",
        outputs: [
          { address: addrA, assets: [{ unit: "lovelace", quantity: "2000000" }] },
        ],
      },
      invalidHereafter: 140_621_000,
    });
    const commit1 = MultisigPqWallet.mergeProposalEnvelopes(
      MultisigPqWallet.commitNextKey(prop1, key1, 1),
      MultisigPqWallet.commitNextKey(prop1, key2, 2)
    );
    const frozen1 = await coordinator.freezeProposal(commit1, {
      fundingWallet: fundingWalletB,
    });
    const ready1 = MultisigPqWallet.mergeProposalEnvelopes(
      MultisigPqWallet.signProposal(frozen1, key1, 1),
      MultisigPqWallet.signProposal(frozen1, key2, 2)
    );
    const tx1Res = await coordinator.assembleAndSubmit(ready1, {
      fundingWallet: fundingWalletA,
      submit: true,
    });
    const { utxos: postTx1Utxos } = extractProducedUtxos(
      tx1Res.signedTx,
      init.config.walletAddress
    );
    provider.setAddressUtxos(init.config.walletAddress, postTx1Utxos);

    // Zero-state recovery for all 3 independent seeds at [1, 1, 2]
    const r0 = await coordinator.recoverCosignerFromSeed(key0);
    const r1 = await coordinator.recoverCosignerFromSeed(key1);
    const r2 = await coordinator.recoverCosignerFromSeed(key2);
    expect([r0.cosigner.signerIndex, r0.cosigner.signerNonce]).toEqual([0, 1]);
    expect([r1.cosigner.signerIndex, r1.cosigner.signerNonce]).toEqual([1, 1]);
    expect([r2.cosigner.signerIndex, r2.cosigner.signerNonce]).toEqual([2, 2]);
    expect(r0.synced.datum.txNonce).toBe(2);

    // Close Vault cleanly with #0 + #1
    const closeProp = await coordinator.createProposal({
      action: {
        type: "close",
        destinationAddress: addrA,
        threadNftScriptCbor: init.config.threadNftScriptCbor,
      },
      invalidHereafter: 140_622_000,
    });
    const closeCommitted = MultisigPqWallet.mergeProposalEnvelopes(
      MultisigPqWallet.commitNextKey(closeProp, key0, 0),
      MultisigPqWallet.commitNextKey(closeProp, key1, 1)
    );
    const frozenClose = await coordinator.freezeProposal(closeCommitted, {
      fundingWallet: fundingWalletA,
    });
    const readyClose = MultisigPqWallet.mergeProposalEnvelopes(
      MultisigPqWallet.signProposal(frozenClose, key0, 0),
      MultisigPqWallet.signProposal(frozenClose, key1, 1)
    );
    const closeRes = await coordinator.assembleAndSubmit(readyClose, {
      fundingWallet: fundingWalletB,
      submit: true,
    });
    const { utxos: closeLeftover } = extractProducedUtxos(
      closeRes.signedTx,
      init.config.walletAddress
    );
    expect(closeLeftover).toHaveLength(0);
  });

  it("evaluates 3-of-5 WOTS+ Multisig spend & rotate well within Plutus V3 limits in Scalus", async () => {
    await Crypto.ready();
    const provider = new InMemoryMockProvider();
    const fundingWallet = new MeshWallet({
      networkId: 0,
      fetcher: provider,
      submitter: provider,
      key: { type: "mnemonic", words: MNEMONIC_A.split(" ") },
    });
    await fundingWallet.init();
    const fundingAddr = await fundingWallet.getChangeAddress();

    const seeds = [MNEMONIC_A, MNEMONIC_B, MNEMONIC_C, MNEMONIC_D, MNEMONIC_E].map(
      (m) => new WotsKeyManager(m)
    );
    const cfg = deriveMultisigPqWalletScripts(TEST_POLICY, 0);
    const nftUnit = `${TEST_POLICY}${STATE_TOKEN_NAME_HEX}`;

    const d0 = {
      version: MULTISIG_PQ_VERSION,
      threshold: 3,
      cosigners: seeds.map((k, idx) => ({
        pkRoot: k.deriveMultisigKey(TEST_POLICY, idx, 0).pkRootHex,
        signerNonce: 0,
      })),
      txNonce: 0,
    };

    const stateUtxo: UTxO = {
      input: { txHash: "30".repeat(32), outputIndex: 0 },
      output: {
        address: cfg.walletAddress,
        amount: [
          { unit: "lovelace", quantity: "2500000" },
          { unit: nftUnit, quantity: "1" },
        ],
        plutusData: serializeData(encodeMultisigDatum(d0), "Mesh"),
      },
    };
    const vaultUtxo: UTxO = {
      input: { txHash: "30".repeat(32), outputIndex: 1 },
      output: {
        address: cfg.walletAddress,
        amount: [{ unit: "lovelace", quantity: "12000000" }],
      },
    };
    const collateralUtxo: UTxO = {
      input: { txHash: "31".repeat(32), outputIndex: 0 },
      output: {
        address: fundingAddr,
        amount: [{ unit: "lovelace", quantity: "6000000" }],
      },
    };
    provider.setAddressUtxos(cfg.walletAddress, [stateUtxo, vaultUtxo]);
    provider.setAddressUtxos(fundingAddr, [collateralUtxo]);

    const msig = new MultisigPqWallet(cfg, {
      fetcher: provider,
      submitter: provider,
      useLocalEvaluator: true,
      network: "preprod",
    });

    const prop = await msig.createProposal({
      action: {
        type: "spend",
        outputs: [
          { address: fundingAddr, assets: [{ unit: "lovelace", quantity: "2000000" }] },
        ],
      },
      invalidHereafter: 140_625_000,
    });
    const c0 = MultisigPqWallet.commitNextKey(prop, seeds[0]!, 0);
    const c2 = MultisigPqWallet.commitNextKey(c0, seeds[2]!, 2);
    const c4 = MultisigPqWallet.commitNextKey(c2, seeds[4]!, 4);
    const frozen = await msig.freezeProposal(c4, { collateralUtxo });

    const s0 = MultisigPqWallet.signProposal(frozen, seeds[0]!, 0);
    const s2 = MultisigPqWallet.signProposal(s0, seeds[2]!, 2);
    const s4 = MultisigPqWallet.signProposal(s2, seeds[4]!, 4);

    const res = await msig.assembleAndSubmit(s4, { collateralUtxo, submit: false });
    const evalActions = await createLocalEvaluator(provider, "preprod").evaluateTx(
      res.unsignedTx
    );
    const reward = evalActions.find((a) => a.tag === "REWARD")!;
    console.log(
      `[Scalus 3-of-5] bytes=${res.unsignedTx.length / 2}, fee=${s4.frozenFee}, REWARD mem=${reward.budget.mem}, steps=${reward.budget.steps}`
    );

    expect(reward.budget.mem).toBeLessThan(14_000_000);
    expect(reward.budget.steps).toBeLessThan(10_000_000_000);
    expect(computeMultisigRewardBudget(3).mem).toBeGreaterThanOrEqual(
      reward.budget.mem
    );
  });

  it("evaluates 2-of-3 Conway delegateStake AND atomic v2 -> v3 migration via Scalus VM", async () => {
    await Crypto.ready();
    const provider = new InMemoryMockProvider();
    const fundingWallet = new MeshWallet({
      networkId: 0,
      fetcher: provider,
      submitter: provider,
      key: { type: "mnemonic", words: MNEMONIC_A.split(" ") },
    });
    await fundingWallet.init();
    const fundingAddr = await fundingWallet.getChangeAddress();

    const kSingle = new WotsKeyManager(MNEMONIC_A);
    const k0 = new WotsKeyManager(MNEMONIC_B);
    const k1 = new WotsKeyManager(MNEMONIC_C);
    const k2 = new WotsKeyManager(MNEMONIC_D);

    const v2Cfg = derivePqWalletScripts(TEST_POLICY, 0);
    const v3Cfg = deriveMultisigPqWalletScripts(TEST_POLICY, 0);
    const nftUnit = `${TEST_POLICY}${STATE_TOKEN_NAME_HEX}`;

    // Stage v2 State + Vault UTxO
    const v2State: UTxO = {
      input: { txHash: "40".repeat(32), outputIndex: 0 },
      output: {
        address: v2Cfg.walletAddress,
        amount: [
          { unit: "lovelace", quantity: "2500000" },
          { unit: nftUnit, quantity: "1" },
        ],
        plutusData: serializeData(
          encodePqWalletDatum({
            version: PQ_VERSION,
            nextPkRoot: kSingle.deriveKey(0, TEST_POLICY).pkRootHex,
            nonce: 0,
          }),
          "Mesh"
        ),
      },
    };
    const v2Vault: UTxO = {
      input: { txHash: "40".repeat(32), outputIndex: 1 },
      output: {
        address: v2Cfg.walletAddress,
        amount: [{ unit: "lovelace", quantity: "12000000" }],
      },
    };
    const collateralUtxo: UTxO = {
      input: { txHash: "41".repeat(32), outputIndex: 0 },
      output: {
        address: fundingAddr,
        amount: [{ unit: "lovelace", quantity: "6000000" }],
      },
    };
    const feeUtxo: UTxO = {
      input: { txHash: "41".repeat(32), outputIndex: 1 },
      output: {
        address: fundingAddr,
        amount: [{ unit: "lovelace", quantity: "50000000" }],
      },
    };
    provider.setAddressUtxos(v2Cfg.walletAddress, [v2State, v2Vault]);
    provider.setAddressUtxos(fundingAddr, [collateralUtxo, feeUtxo]);

    const singleWallet = new PqPreRotWallet(kSingle, v2Cfg, {
      fetcher: provider,
      submitter: provider,
      useLocalEvaluator: true,
      network: "preprod",
      fundingWallet,
    });

    const mig = await MultisigPqWallet.migrateFromSingleSig({
      singleSigWallet: singleWallet,
      threshold: 2,
      initialCosigners: [
        { pkRootHex: k0.deriveMultisigKey(TEST_POLICY, 0, 0).pkRootHex },
        { pkRootHex: k1.deriveMultisigKey(TEST_POLICY, 1, 0).pkRootHex },
        { pkRootHex: k2.deriveMultisigKey(TEST_POLICY, 2, 0).pkRootHex },
      ],
      fundingWallet,
      fetcher: provider,
      submitter: provider,
      useLocalEvaluator: true,
      network: "preprod",
      registerStake: true,
      deployRefScript: false,
      submit: true,
    });
    expect(mig.setupTx?.txHash).toBeDefined();
    expect(mig.migrateTx.txHash).toBeDefined();

    // Now place migrated UTxOs into v3 address and test 2-of-3 Conway SPO + DRep delegation
    const { utxos: v3Utxos } = extractProducedUtxos(
      mig.migrateTx.signedTx,
      v3Cfg.walletAddress
    );
    provider.setAddressUtxos(v3Cfg.walletAddress, v3Utxos);

    const msig = new MultisigPqWallet(v3Cfg, {
      fetcher: provider,
      submitter: provider,
      useLocalEvaluator: true,
      network: "preprod",
    });

    const delProp = await msig.createProposal({
      action: {
        type: "delegate",
        poolId: TEST_POOL_ID,
        drep: { alwaysAbstain: null },
      },
      invalidHereafter: 140_626_000,
    });
    const delCommit = MultisigPqWallet.commitNextKey(
      MultisigPqWallet.commitNextKey(delProp, k0, 0),
      k2,
      2
    );
    const delFrozen = await msig.freezeProposal(delCommit, { collateralUtxo });
    const delReady = MultisigPqWallet.signProposal(
      MultisigPqWallet.signProposal(delFrozen, k0, 0),
      k2,
      2
    );
    const delRes = await msig.assembleAndSubmit(delReady, {
      collateralUtxo,
      submit: false,
    });
    const delEval = await createLocalEvaluator(provider, "preprod").evaluateTx(
      delRes.unsignedTx
    );
    expect(delEval.some((a) => a.tag === "CERT")).toBe(true);
    expect(delEval.find((a) => a.tag === "REWARD")!.budget.mem).toBeLessThan(
      14_000_000
    );
  });
});
