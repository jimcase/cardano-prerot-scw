import { describe, expect, it } from "vitest";
import { deserializeAddress } from "@meshsdk/core";
import {
  deriveWalletScripts,
  getRefLockScript,
  loadBlueprint,
} from "../src/blueprint.js";

describe("Blueprint & Script Derivation", () => {
  it("matches ref_lock script hash in onchain/plutus.json (no double-CBOR mismatch)", () => {
    const blueprint = loadBlueprint();
    const expectedRefLockHash = blueprint.validators.find(
      (v) => v.title === "ref_lock.ref_lock.spend"
    )?.hash;

    const refLock = getRefLockScript(0, blueprint);
    expect(refLock.scriptHash).toBe(expectedRefLockHash);
    expect(refLock.address.startsWith("addr_test1")).toBe(true);
  });

  it("derives valid Preprod and Mainnet SCW addresses and policy IDs", () => {
    const utxoRef = { txHash: "aa".repeat(32), outputIndex: 0 };
    const preprod = deriveWalletScripts(utxoRef, 0);
    const mainnet = deriveWalletScripts(utxoRef, 1);

    expect(preprod.nftPolicyId).toHaveLength(56);
    expect(preprod.walletScriptHash).toHaveLength(56);
    expect(preprod.walletAddress.startsWith("addr_test1")).toBe(true);
    expect(preprod.rewardAddress.startsWith("stake_test1")).toBe(true);

    expect(mainnet.nftPolicyId).toBe(preprod.nftPolicyId);
    expect(mainnet.walletScriptHash).toBe(preprod.walletScriptHash);
    expect(mainnet.walletAddress.startsWith("addr1")).toBe(true);
    expect(mainnet.rewardAddress.startsWith("stake1")).toBe(true);

    const parsed = deserializeAddress(preprod.walletAddress);
    expect(parsed.scriptHash).toBe(preprod.walletScriptHash);
    expect(parsed.stakeScriptCredentialHash).toBe(preprod.walletScriptHash);
  });
});
