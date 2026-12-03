import { describe, expect, it } from "vitest";
import {
  MeshWallet,
  mConStr0,
  resolveScriptRef,
  scriptAddress,
  serializeAddressObj,
  serializeData,
  type Budget,
  type UTxO,
} from "@meshsdk/core";
import { Crypto, Serialization } from "@meshsdk/core-cst";
import {
  CURRENT_VERSION,
  InMemoryMockProvider,
  PreRotKeyManager,
  PreRotWallet,
  STATE_TOKEN_NAME_HEX,
  deriveWalletScripts,
  encodeWalletDatum,
} from "../src/index.js";

const TEST_MNEMONIC =
  "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art";

const FIXED_BUDGET: Budget = { mem: 500_000, steps: 200_000_000 };

async function createFundingWallet(fetcher: InMemoryMockProvider) {
  const wallet = new MeshWallet({
    networkId: 0,
    fetcher,
    submitter: fetcher,
    key: {
      type: "mnemonic",
      words: TEST_MNEMONIC.split(" "),
    },
  });
  await wallet.init();
  return wallet;
}

describe("PreRotWallet Off-Chain Flows", () => {
  it("builds and signs initWallet, syncWallet, recoverFromSeed, spendAndRotate (inline + ref script), rotateOnly, deployReferenceScript, migrateWallet, and closeWallet", async () => {
    await Crypto.ready();
    const provider = new InMemoryMockProvider();
    const fundingWallet = await createFundingWallet(provider);
    const fundingAddr = await fundingWallet.getChangeAddress();
    const keyManager = new PreRotKeyManager(TEST_MNEMONIC);

    const seedUtxo: UTxO = {
      input: { txHash: "11".repeat(32), outputIndex: 0 },
      output: {
        address: fundingAddr,
        amount: [{ unit: "lovelace", quantity: "100000000" }],
      },
    };
    const collateralUtxo: UTxO = {
      input: { txHash: "22".repeat(32), outputIndex: 1 },
      output: {
        address: fundingAddr,
        amount: [{ unit: "lovelace", quantity: "5000000" }],
      },
    };
    provider.setAddressUtxos(fundingAddr, [seedUtxo, collateralUtxo]);

    // 1. initWallet
    const initRes = await PreRotWallet.initWallet({
      keyManager,
      fundingWallet,
      fetcher: provider,
      networkId: 0,
      seedUtxo,
      initialVaultLovelace: "20000000",
      exUnits: { mint: FIXED_BUDGET, cert: FIXED_BUDGET },
    });

    expect(initRes.unsignedTx).toBeTruthy();
    expect(initRes.signedTx).toBeTruthy();
    expect(initRes.config.nftPolicyId).toHaveLength(56);
    expect(initRes.initialKey.index).toBe(0);

    // Populate on-chain state at walletAddress (1 State UTxO + 2 datumless Vault UTxOs)
    const nftUnit = `${initRes.config.nftPolicyId}${STATE_TOKEN_NAME_HEX}`;
    const key0 = await keyManager.deriveKey(0);
    const datum0Cbor = serializeData(
      encodeWalletDatum({
        version: CURRENT_VERSION,
        nextKeyDigest: key0.nextKeyDigestHex,
        nonce: 0,
      }),
      "Mesh"
    );

    const stateUtxo0: UTxO = {
      input: { txHash: "33".repeat(32), outputIndex: 0 },
      output: {
        address: initRes.config.walletAddress,
        amount: [
          { unit: "lovelace", quantity: "2000000" },
          { unit: nftUnit, quantity: "1" },
        ],
        plutusData: datum0Cbor,
      },
    };
    const vaultUtxo1: UTxO = {
      input: { txHash: "33".repeat(32), outputIndex: 1 },
      output: {
        address: initRes.config.walletAddress,
        amount: [{ unit: "lovelace", quantity: "12000000" }],
      },
    };
    const vaultUtxo2: UTxO = {
      input: { txHash: "44".repeat(32), outputIndex: 0 },
      output: {
        address: initRes.config.walletAddress,
        amount: [{ unit: "lovelace", quantity: "8000000" }],
      },
    };
    provider.setAddressUtxos(initRes.config.walletAddress, [
      stateUtxo0,
      vaultUtxo1,
      vaultUtxo2,
    ]);

    const scw = new PreRotWallet(keyManager, initRes.config, {
      fetcher: provider,
      fundingWallet,
      defaultExUnits: FIXED_BUDGET,
    });

    // 2. syncWallet
    const synced0 = await scw.syncWallet();
    expect(synced0.currentIndex).toBe(0);
    expect(synced0.vaultUtxos).toHaveLength(2);
    expect(synced0.totalVaultLovelace).toBe(20_000_000n);

    // 3. spendAndRotate across multiple datumless Vault UTxOs (inline script mode)
    const spendRes = await scw.spendAndRotate([
      {
        address: fundingAddr,
        assets: [{ unit: "lovelace", quantity: "15000000" }],
      },
    ]);
    expect(spendRes.signedTx).toBeTruthy();

    const parsedSpend = Serialization.Transaction.fromCbor(
      spendRes.signedTx! as Serialization.TxCBOR
    );
    // Must contain both key_0 witness and fundingWallet (collateral) witness
    const spendVkeys = parsedSpend.witnessSet().vkeys()?.values() ?? [];
    expect(spendVkeys.length).toBeGreaterThanOrEqual(2);
    expect(
      spendVkeys.some(
        (w) => w.vkey().toLowerCase() === key0.publicKeyHex.toLowerCase()
      )
    ).toBe(true);
    // Verify withdraw-zero is present in body
    expect(parsedSpend.body().withdrawals()?.size).toBe(1);
    // Verify no fake datum was injected into witness set for datumless Vault UTxOs
    expect(parsedSpend.witnessSet().plutusData()?.size() ?? 0).toBe(0);
    // Verify spent inputs were NOT leaked into referenceInputs
    expect(parsedSpend.body().referenceInputs()?.size() ?? 0).toBe(0);
    // Verify required_signers includes vkh_0
    const reqSigners = parsedSpend.body().requiredSigners()?.toCore() ?? [];
    expect(
      reqSigners.some((s) => s.toLowerCase() === key0.vkhHex.toLowerCase())
    ).toBe(true);

    // 4. Advance mock chain state to nonce = 5 and test zero-state recovery + Reference Script mode
    const key5 = await keyManager.deriveKey(5);
    const datum5Cbor = serializeData(
      encodeWalletDatum({
        version: CURRENT_VERSION,
        nextKeyDigest: key5.nextKeyDigestHex,
        nonce: 5,
      }),
      "Mesh"
    );
    const stateUtxo5: UTxO = {
      input: { txHash: "55".repeat(32), outputIndex: 0 },
      output: {
        address: initRes.config.walletAddress,
        amount: [
          { unit: "lovelace", quantity: "2000000" },
          { unit: nftUnit, quantity: "1" },
        ],
        plutusData: datum5Cbor,
      },
    };
    const vaultUtxo5: UTxO = {
      input: { txHash: "55".repeat(32), outputIndex: 1 },
      output: {
        address: initRes.config.walletAddress,
        amount: [{ unit: "lovelace", quantity: "10000000" }],
      },
    };
    provider.setAddressUtxos(initRes.config.walletAddress, [
      stateUtxo5,
      vaultUtxo5,
    ]);

    // Register mock Reference Script UTxO in provider
    const refScriptUtxo: UTxO = {
      input: { txHash: "66".repeat(32), outputIndex: 0 },
      output: {
        address: fundingAddr,
        amount: [{ unit: "lovelace", quantity: "15000000" }],
        scriptRef: resolveScriptRef({
          code: initRes.config.walletScriptCbor,
          version: "V3",
        }),
        scriptHash: initRes.config.walletScriptHash,
      },
    };
    provider.registerUtxo(refScriptUtxo);

    // Fresh PreRotWallet with zero prior local state
    const freshKeyManager = new PreRotKeyManager(TEST_MNEMONIC);
    const freshConfig = deriveWalletScripts(seedUtxo.input, 0);
    freshConfig.refScriptUtxo = { txHash: "66".repeat(32), outputIndex: 0 };

    const recoveredWallet = new PreRotWallet(freshKeyManager, freshConfig, {
      fetcher: provider,
      fundingWallet,
      defaultExUnits: FIXED_BUDGET,
    });

    const recovery = await recoveredWallet.recoverFromSeed();
    expect(recovery.recoveredKey.index).toBe(5);
    expect(recovery.recoveredKey.vkhHex).toBe(key5.vkhHex);

    // Reference-script spendAndRotate + rotateOnly
    const refSpendRes = await recoveredWallet.spendAndRotate([
      {
        address: fundingAddr,
        assets: [{ unit: "lovelace", quantity: "5000000" }],
      },
    ]);
    const parsedRefSpend = Serialization.Transaction.fromCbor(
      refSpendRes.signedTx! as Serialization.TxCBOR
    );
    expect(parsedRefSpend.body().referenceInputs()?.size()).toBe(1);

    const rotateOnlyRes = await recoveredWallet.rotateOnly();
    expect(rotateOnlyRes.signedTx).toBeTruthy();

    // 5. Phase 3 deployReferenceScript (immutable ref_lock)
    const deployRefRes = await recoveredWallet.deployReferenceScript({
      mode: "immutable",
    });
    expect(deployRefRes.signedTx).toBeTruthy();
    expect(deployRefRes.lockAddress.startsWith("addr_test1")).toBe(true);

    // 6. Phase 4 migrateWallet
    const targetScriptHash = "99".repeat(28);
    const targetAddr = serializeAddressObj(
      scriptAddress(targetScriptHash, targetScriptHash, true),
      0
    );
    const migrateRes = await recoveredWallet.migrateWallet(
      targetScriptHash,
      targetAddr,
      mConStr0([2, key5.nextKeyDigestHex, 0])
    );
    expect(migrateRes.signedTx).toBeTruthy();

    // 7. closeWallet
    const closeRes = await recoveredWallet.closeWallet(fundingAddr);
    expect(closeRes.signedTx).toBeTruthy();
    const parsedClose = Serialization.Transaction.fromCbor(
      closeRes.signedTx! as Serialization.TxCBOR
    );
    expect(parsedClose.body().mint()).toBeDefined();
  });
});
