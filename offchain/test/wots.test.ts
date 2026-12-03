import { describe, expect, it } from "vitest";
import {
  MeshWallet,
  resolveScriptRef,
  serializeData,
  type Budget,
  type UTxO,
} from "@meshsdk/core";
import { Crypto, Serialization, Cardano } from "@meshsdk/core-cst";
import { blake2b } from "@noble/hashes/blake2b";
import { bytesToHex } from "@noble/hashes/utils";
import {
  CURRENT_VERSION,
  InMemoryMockProvider,
  PQ_VERSION,
  PqPreRotWallet,
  PreRotKeyManager,
  PreRotWallet,
  STATE_TOKEN_NAME_HEX,
  WOTS_SIG_LENGTH,
  WotsKeyManager,
  computeTxSigHashFromCbor,
  computeWotsVerifySteps,
  createLocalEvaluator,
  decodePqWalletDatum,
  derivePqWalletScripts,
  deriveWalletScripts,
  deriveWotsTxSalt,
  encodePqWalletDatum,
  encodeWalletDatum,
  serialisePlutusData,
  verifyWotsSignature,
} from "../src/index.js";

const TEST_MNEMONIC =
  "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art";

const TEST_POLICY = "910fdb30ddc0373233281df50279369efe15a56bff1003d6cdc1245c";
const FIXED_V1_BUDGET: Budget = { mem: 500_000, steps: 200_000_000 };

describe("Phase 4 Post-Quantum WOTS+ SDK & Scalus Verification", () => {
  it("matches Aiken derive_tx_salt vector, canonical serialisePlutusData CBOR rules, and round-trips PqWalletDatum", () => {
    const saltHex = bytesToHex(deriveWotsTxSalt(TEST_POLICY, 0));
    expect(saltHex).toBe("37e19869140435771c99c695235a4910");

    // Verify canonical PlutusCore.Data.encodeData rules (empty list 0x80, definite map 0xa1,
    // constr tag 121 + indefinite fields 0x9f..0xff, >64B chunked bytestring 0x5f..0xff)
    expect(bytesToHex(serialisePlutusData({ type: "list", items: [] }))).toBe("80");
    expect(
      bytesToHex(
        serialisePlutusData({
          type: "map",
          entries: [[{ type: "int", value: 1n }, { type: "int", value: 2n }]],
        })
      )
    ).toBe("a10102");
    expect(
      bytesToHex(
        serialisePlutusData({
          type: "constr",
          index: 0n,
          fields: [{ type: "int", value: 7n }],
        })
      )
    ).toBe("d8799f07ff");
    expect(
      bytesToHex(
        serialisePlutusData({
          type: "bytes",
          value: new Uint8Array(65).fill(0xab),
        })
      )
    ).toBe(`5f5840${"ab".repeat(64)}41abff`);

    const pkRoot = "aa".repeat(32);
    const cbor = serializeData(
      encodePqWalletDatum({
        version: PQ_VERSION,
        nextPkRoot: pkRoot,
        nonce: 3,
      }),
      "Mesh"
    );
    expect(decodePqWalletDatum(cbor)).toEqual({
      version: PQ_VERSION,
      nextPkRoot: pkRoot,
      nonce: 3,
    });
  });

  it("generates WOTS+ keys, signs, verifies, rejects 1-byte signature tamper, and recovers nonce", () => {
    const wots = new WotsKeyManager(TEST_MNEMONIC);
    const key0 = wots.deriveKey(0, TEST_POLICY);
    const key4 = wots.deriveKey(4, TEST_POLICY);
    expect(key0.pkRootHex).toHaveLength(64);
    expect(key0.pkRootHex).not.toBe(key4.pkRootHex);

    const msgHash = bytesToHex(blake2b(Buffer.from("tx-digest", "utf8"), { dkLen: 32 }));
    const sig = wots.signDigest(0, TEST_POLICY, msgHash);
    expect(sig).toHaveLength(WOTS_SIG_LENGTH * 2);

    expect(
      verifyWotsSignature(TEST_POLICY, 0, msgHash, sig, key0.pkRootHex)
    ).toBe(true);

    // Flip 1 nibble in signature -> must reject
    const flippedFirst = sig[0] === "0" ? "1" : "0";
    const tamperedSig = `${flippedFirst}${sig.slice(1)}`;
    expect(
      verifyWotsSignature(TEST_POLICY, 0, msgHash, tamperedSig, key0.pkRootHex)
    ).toBe(false);

    // Wrong digest -> must reject
    const wrongMsg = bytesToHex(blake2b(Buffer.from("tampered-tx", "utf8"), { dkLen: 32 }));
    expect(
      verifyWotsSignature(TEST_POLICY, 0, wrongMsg, sig, key0.pkRootHex)
    ).toBe(false);

    // Zero-state recovery
    const recovered = wots.findNonceForPkRoot(TEST_POLICY, key4.pkRootHex, undefined, 20);
    expect(recovered.nonce).toBe(4);
  });

  it("evaluates v1->v2 migration AND live WOTS+ spendAndRotate via real Scalus Plutus V3 VM", async () => {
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

    const seedRef = { txHash: "11".repeat(32), outputIndex: 0 };
    const v1Config = deriveWalletScripts(seedRef, 0);
    const pqConfig = derivePqWalletScripts(v1Config.nftPolicyId, 0);

    const v1KeyManager = new PreRotKeyManager(TEST_MNEMONIC);
    const wotsManager = new WotsKeyManager(TEST_MNEMONIC);
    const key0 = await v1KeyManager.deriveKey(0);
    const pqKey0 = wotsManager.deriveKey(0, v1Config.nftPolicyId);

    const nftUnit = `${v1Config.nftPolicyId}${STATE_TOKEN_NAME_HEX}`;

    // Stage collateral in fundingWallet
    const collateralUtxo: UTxO = {
      input: { txHash: "22".repeat(32), outputIndex: 0 },
      output: {
        address: fundingAddr,
        amount: [{ unit: "lovelace", quantity: "6000000" }],
      },
    };
    const fundingWorkingUtxo: UTxO = {
      input: { txHash: "22".repeat(32), outputIndex: 1 },
      output: {
        address: fundingAddr,
        amount: [{ unit: "lovelace", quantity: "50000000" }],
      },
    };
    provider.setAddressUtxos(fundingAddr, [collateralUtxo, fundingWorkingUtxo]);

    // Stage v1 State + Vault UTxOs
    const v1Datum0 = serializeData(
      encodeWalletDatum({
        version: CURRENT_VERSION,
        nextKeyDigest: key0.nextKeyDigestHex,
        nonce: 0,
      }),
      "Mesh"
    );
    provider.setAddressUtxos(v1Config.walletAddress, [
      {
        input: { txHash: "33".repeat(32), outputIndex: 0 },
        output: {
          address: v1Config.walletAddress,
          amount: [
            { unit: "lovelace", quantity: "2000000" },
            { unit: nftUnit, quantity: "1" },
          ],
          plutusData: v1Datum0,
        },
      },
      {
        input: { txHash: "33".repeat(32), outputIndex: 1 },
        output: {
          address: v1Config.walletAddress,
          amount: [{ unit: "lovelace", quantity: "20000000" }],
        },
      },
    ]);

    // 1. Evaluate v1 -> v2 Migrate via Scalus
    const v1Wallet = new PreRotWallet(v1KeyManager, v1Config, {
      fetcher: provider,
      useLocalEvaluator: true,
      network: "preprod",
      fundingWallet,
      defaultExUnits: FIXED_V1_BUDGET,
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
    expect(migRes.signedTx).toBeTruthy();

    // 2. Stage PQ State + Vault + Reference Script UTxOs
    const pqDatum0 = serializeData(
      encodePqWalletDatum({
        version: PQ_VERSION,
        nextPkRoot: pqKey0.pkRootHex,
        nonce: 0,
      }),
      "Mesh"
    );
    provider.setAddressUtxos(pqConfig.walletAddress, [
      {
        input: { txHash: "44".repeat(32), outputIndex: 0 },
        output: {
          address: pqConfig.walletAddress,
          amount: [
            { unit: "lovelace", quantity: "2000000" },
            { unit: nftUnit, quantity: "1" },
          ],
          plutusData: pqDatum0,
        },
      },
      {
        input: { txHash: "44".repeat(32), outputIndex: 1 },
        output: {
          address: pqConfig.walletAddress,
          amount: [{ unit: "lovelace", quantity: "20000000" }],
        },
      },
    ]);

    const pqRefUtxo: UTxO = {
      input: { txHash: "55".repeat(32), outputIndex: 0 },
      output: {
        address: fundingAddr,
        amount: [{ unit: "lovelace", quantity: "35000000" }],
        scriptRef: resolveScriptRef({
          code: pqConfig.walletScriptCbor,
          version: "V3",
        }),
        scriptHash: pqConfig.walletScriptHash,
      },
    };
    provider.registerUtxo(pqRefUtxo);
    pqConfig.refScriptUtxo = { txHash: "55".repeat(32), outputIndex: 0 };

    const pqWallet = new PqPreRotWallet(wotsManager, pqConfig, {
      fetcher: provider,
      useLocalEvaluator: true,
      network: "preprod",
      fundingWallet,
    });

    const pqSpendRes = await pqWallet.spendAndRotate(
      [
        {
          address: fundingAddr,
          assets: [{ unit: "lovelace", quantity: "4000000" }],
        },
      ],
      {
        invalidBefore: 100_000,
        invalidHereafter: 200_000,
      }
    );
    expect(pqSpendRes.signedTx).toBeTruthy();

    // Verify zero Ed25519 requiredSigners for the SCW itself, tight fee, and tight ExUnits
    const parsedPqTx = Serialization.Transaction.fromCbor(
      pqSpendRes.signedTx! as Serialization.TxCBOR
    );
    expect(parsedPqTx.body().requiredSigners()?.size() ?? 0).toBe(0);
    expect(Number(parsedPqTx.body().fee())).toBeLessThan(700_000);

    const txRedeemers = parsedPqTx.witnessSet().redeemers()?.values() ?? [];
    for (const r of txRedeemers) {
      const tag = Number(r.tag());
      const mem = Number(r.exUnits().mem());
      if (tag === 0) {
        expect(mem).toBeLessThan(150_000);
      } else if (tag === 3) {
        expect(mem).toBeLessThan(4_500_000);
      }
    }

    const localEval = createLocalEvaluator(provider, "preprod");
    const evalRes = await localEval.evaluateTx(pqSpendRes.unsignedTx);
    const rewardEval = evalRes.find((a) => a.tag === "REWARD");
    expect(rewardEval).toBeDefined();
    expect(rewardEval!.budget.mem).toBeLessThan(4_000_000);
    expect(rewardEval!.budget.steps).toBeLessThan(1_500_000_000);

    // Deterministic digest check (with resolved inputs + network matching validity_range slots)
    const spendInputs = await provider.fetchAddressUTxOs(pqConfig.walletAddress);
    const txHashCheck = computeTxSigHashFromCbor(
      pqConfig.nftPolicyId,
      0,
      pqSpendRes.unsignedTx,
      spendInputs,
      "preprod"
    );
    expect(txHashCheck).toHaveLength(64);
    const verifySteps = computeWotsVerifySteps(txHashCheck);
    expect(verifySteps).toBeLessThanOrEqual(405);
    console.log(
      `[Scalus v2 single-sig] bytes=${pqSpendRes.signedTx!.length / 2}, fee=${parsedPqTx.body().fee()}, verifySteps=${verifySteps}, REWARD mem=${rewardEval!.budget.mem}, steps=${rewardEval!.budget.steps}`
    );

    // 3. Evaluate hardened PQ Close (burning Thread NFT + validity_range + tight ExUnits) via Scalus
    const pqCloseRes = await pqWallet.closeWallet(
      fundingAddr,
      v1Config.threadNftScriptCbor,
      {
        invalidBefore: 100_000,
        invalidHereafter: 200_000,
      }
    );
    expect(pqCloseRes.signedTx).toBeTruthy();
    const parsedCloseTx = Serialization.Transaction.fromCbor(
      pqCloseRes.signedTx! as Serialization.TxCBOR
    );
    expect(Number(parsedCloseTx.body().fee())).toBeLessThan(750_000);
    const closeEval = await localEval.evaluateTx(pqCloseRes.unsignedTx);
    expect(closeEval.find((a) => a.tag === "REWARD")).toBeDefined();
    expect(closeEval.find((a) => a.tag === "MINT")).toBeDefined();
  });

  it("initializes a brand-new PQ Vault directly in 1 transaction via PqPreRotWallet.initVault (CIP-30 style + Scalus)", async () => {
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

    provider.setAddressUtxos(fundingAddr, [
      {
        input: { txHash: "aa".repeat(32), outputIndex: 0 },
        output: {
          address: fundingAddr,
          amount: [{ unit: "lovelace", quantity: "5000000" }],
        },
      },
      {
        input: { txHash: "bb".repeat(32), outputIndex: 0 },
        output: {
          address: fundingAddr,
          amount: [{ unit: "lovelace", quantity: "80000000" }],
        },
      },
    ]);

    const wotsKeys = new WotsKeyManager(TEST_MNEMONIC);
    const initRes = await PqPreRotWallet.initVault({
      wotsKeys,
      fundingWallet,
      fetcher: provider,
      submitter: provider,
      useLocalEvaluator: true,
      network: "preprod",
      networkId: 0,
      initialVaultLovelace: "10000000",
      refScriptMode: "immutable",
      submit: true,
    });

    expect(initRes.txHash).toBeTruthy();
    expect(initRes.config.nftPolicyId).toHaveLength(56);
    expect(initRes.config.refScriptUtxo?.outputIndex).toBe(0);
    expect(initRes.config.threadNftScriptCbor).toBeTruthy();

    const parsedInit = Serialization.Transaction.fromCbor(
      initRes.unsignedTx as Serialization.TxCBOR
    );
    expect(parsedInit.body().outputs().length).toBeGreaterThanOrEqual(3);
  });

  it("evaluates PQ WOTS+ delegateStake (SPO + AlwaysAbstain DRep) AND claimRewards (amount > 0) via Scalus Plutus V3 VM", async () => {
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

    const seedRef = { txHash: "66".repeat(32), outputIndex: 0 };
    const v1Cfg = deriveWalletScripts(seedRef, 0);
    const pqConfig = derivePqWalletScripts(v1Cfg.nftPolicyId, 0);
    const wotsManager = new WotsKeyManager(TEST_MNEMONIC);
    const key0 = wotsManager.deriveKey(0, v1Cfg.nftPolicyId);
    const nftUnit = `${v1Cfg.nftPolicyId}${STATE_TOKEN_NAME_HEX}`;

    provider.setAddressUtxos(fundingAddr, [
      {
        input: { txHash: "77".repeat(32), outputIndex: 0 },
        output: {
          address: fundingAddr,
          amount: [{ unit: "lovelace", quantity: "6000000" }],
        },
      },
    ]);

    const pqRefUtxo: UTxO = {
      input: { txHash: "88".repeat(32), outputIndex: 0 },
      output: {
        address: fundingAddr,
        amount: [{ unit: "lovelace", quantity: "35000000" }],
        scriptRef: resolveScriptRef({
          code: pqConfig.walletScriptCbor,
          version: "V3",
        }),
        scriptHash: pqConfig.walletScriptHash,
      },
    };
    provider.registerUtxo(pqRefUtxo);
    pqConfig.refScriptUtxo = { txHash: "88".repeat(32), outputIndex: 0 };

    const pqDatum0 = serializeData(
      encodePqWalletDatum({
        version: PQ_VERSION,
        nextPkRoot: key0.pkRootHex,
        nonce: 0,
      }),
      "Mesh"
    );

    provider.setAddressUtxos(pqConfig.walletAddress, [
      {
        input: { txHash: "99".repeat(32), outputIndex: 0 },
        output: {
          address: pqConfig.walletAddress,
          amount: [
            { unit: "lovelace", quantity: "2000000" },
            { unit: nftUnit, quantity: "1" },
          ],
          plutusData: pqDatum0,
        },
      },
      {
        input: { txHash: "99".repeat(32), outputIndex: 1 },
        output: {
          address: pqConfig.walletAddress,
          amount: [{ unit: "lovelace", quantity: "15000000" }],
        },
      },
    ]);

    const pqWallet = new PqPreRotWallet(wotsManager, pqConfig, {
      fetcher: provider,
      useLocalEvaluator: true,
      network: "preprod",
      fundingWallet,
    });

    // 1. Delegate to SPO + Conway AlwaysAbstain DRep with 1 WOTS+ signature + strict TTL
    const poolId = Cardano.PoolId.fromKeyHash(
      Crypto.Ed25519KeyHashHex("11".repeat(28))
    );
    const delegRes = await pqWallet.delegateStake(
      poolId,
      { alwaysAbstain: null },
      { invalidBefore: 100_000, invalidHereafter: 200_000 }
    );
    expect(delegRes.signedTx).toBeTruthy();

    const parsedDeleg = Serialization.Transaction.fromCbor(
      delegRes.unsignedTx as Serialization.TxCBOR
    );
    expect(parsedDeleg.body().requiredSigners()?.size() ?? 0).toBe(0);
    expect(parsedDeleg.body().certs()?.size()).toBe(2);
    expect(Number(parsedDeleg.body().fee())).toBeLessThan(800_000);

    const localEval = createLocalEvaluator(provider, "preprod");
    const delegEval = await localEval.evaluateTx(delegRes.unsignedTx);
    const certEvals = delegEval.filter((a) => a.tag === "CERT");
    expect(certEvals).toHaveLength(2);
    expect(certEvals[0]!.budget.mem).toBeLessThan(150_000);
    expect(delegEval.find((a) => a.tag === "REWARD")).toBeDefined();

    // 2. Claim staking rewards > 0 (fetching from mock account + explicit auto-compounding)
    provider.setAccountInfo(pqConfig.rewardAddress, {
      active: true,
      poolId,
      balance: "17000000",
      rewards: "5000000",
      withdrawals: "0",
    });

    const claimExternalRes = await pqWallet.claimRewards(fundingAddr, {
      invalidHereafter: 200_000,
    });
    expect(claimExternalRes.claimedLovelace).toBe("5000000");
    const parsedClaimExt = Serialization.Transaction.fromCbor(
      claimExternalRes.unsignedTx as Serialization.TxCBOR
    );
    expect(parsedClaimExt.body().withdrawals()?.size).toBe(1);
    expect(Number(parsedClaimExt.body().fee())).toBeLessThan(700_000);

    const claimCompoundRes = await pqWallet.claimRewards(undefined, {
      rewardsLovelace: "5000000",
    });
    const parsedCompound = Serialization.Transaction.fromCbor(
      claimCompoundRes.unsignedTx as Serialization.TxCBOR
    );
    const compoundOutToVault = parsedCompound
      .body()
      .outputs()
      .some(
        (o) =>
          o.address().toBech32() === pqConfig.walletAddress &&
          o.amount().coin() > 3_500_000n &&
          !o.datum()
      );
    expect(compoundOutToVault).toBe(true);
  });
});
