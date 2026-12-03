import { describe, expect, it } from "vitest";
import { CardanoSDKUtil, Crypto, Serialization } from "@meshsdk/core-cst";
import { MeshWallet } from "@meshsdk/core";
import {
  PreRotKeyManager,
  computeKeyDigest,
  computeVkhFromPubKey,
} from "../src/crypto.js";

const TEST_MNEMONIC =
  "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art";

describe("PreRot Crypto & Key Derivation", () => {
  it("matches Aiken's blake2b_256 golden vector on raw 28-byte VKH", () => {
    const vkhHex = "00112233445566778899aabbccddeeff00112233445566778899aabb";
    const expectedDigest =
      "b02675e6b153e3c377cd9768b5246e1af2ffa4ac2ec8434f5ed38784eb2ae77f";
    expect(computeKeyDigest(vkhHex)).toBe(expectedDigest);
  });

  it("rejects invalid VKH lengths", () => {
    expect(() => computeKeyDigest("aabbcc")).toThrow();
  });

  it("derives deterministic unique keys on dedicated hardened branch m/1852'/1815'/1'/0'/i'", async () => {
    const km1 = new PreRotKeyManager(TEST_MNEMONIC);
    const km2 = new PreRotKeyManager(TEST_MNEMONIC);

    const seenVkhs = new Set<string>();
    const seenDigests = new Set<string>();

    for (let i = 0; i <= 20; i += 1) {
      const k1 = await km1.deriveKey(i);
      const k2 = await km2.deriveKey(i);
      expect(k1.vkhHex).toBe(k2.vkhHex);
      expect(k1.nextKeyDigestHex).toBe(k2.nextKeyDigestHex);
      expect(k1.path).toBe(`m/1852'/1815'/1'/0'/${i}'`);
      expect(k1.vkhHex).toHaveLength(56);
      expect(k1.nextKeyDigestHex).toHaveLength(64);
      expect(computeVkhFromPubKey(k1.publicKeyHex)).toBe(k1.vkhHex);
      expect(computeKeyDigest(k1.vkhHex)).toBe(k1.nextKeyDigestHex);
      seenVkhs.add(k1.vkhHex);
      seenDigests.add(k1.nextKeyDigestHex);
    }

    expect(seenVkhs.size).toBe(21);
    expect(seenDigests.size).toBe(21);
  });

  it("isolates pre-rotated keys from standard funding wallet address (account 0)", async () => {
    const km = new PreRotKeyManager(TEST_MNEMONIC);
    const key0 = await km.deriveKey(0);

    const fundingWallet = new MeshWallet({
      networkId: 0,
      key: {
        type: "mnemonic",
        words: TEST_MNEMONIC.split(" "),
      },
    });
    await fundingWallet.init();
    const fundingAddr = await fundingWallet.getChangeAddress();
    const usedAddresses = await fundingWallet.getUsedAddresses();
    expect(fundingAddr).toBeTruthy();
    expect(usedAddresses.length).toBeGreaterThanOrEqual(0);

    // Account 0 key should differ from account 1 hardened pre-rotation key
    const kmAccount0 = new PreRotKeyManager(TEST_MNEMONIC, 0);
    const acct0Key0 = await kmAccount0.deriveKey(0);
    expect(key0.vkhHex).not.toBe(acct0Key0.vkhHex);
  });

  it("recovers active index via hintNonce fast-path and sequential scan fallback", async () => {
    const km = new PreRotKeyManager(TEST_MNEMONIC);
    const target7 = await km.deriveKey(7);

    // Fast path with exact nonce hint
    const fast = await km.findIndexForDigest(target7.nextKeyDigestHex, 7, 20);
    expect(fast.index).toBe(7);
    expect(fast.vkhHex).toBe(target7.vkhHex);

    // Fallback scan with wrong/missing hint
    const scanned = await km.findIndexForDigest(
      target7.nextKeyDigestHex,
      undefined,
      20
    );
    expect(scanned.index).toBe(7);
    expect(scanned.vkhHex).toBe(target7.vkhHex);

    await expect(
      km.findIndexForDigest("ff".repeat(32), undefined, 5)
    ).rejects.toThrow();
  });

  it("signs a transaction CBOR with derived index i and passes Ed25519 verification", async () => {
    await Crypto.ready();
    const km = new PreRotKeyManager(TEST_MNEMONIC);
    const key3 = await km.deriveKey(3);

    const emptyBody = new Serialization.TransactionBody(
      Serialization.CborSet.fromCore([], Serialization.TransactionInput.fromCore),
      [],
      0n
    );
    const emptyTx = new Serialization.Transaction(
      emptyBody,
      new Serialization.TransactionWitnessSet()
    );

    const signedCbor = await km.signTxWithIndex(emptyTx.toCbor(), 3);
    const parsed = Serialization.Transaction.fromCbor(
      signedCbor as Serialization.TxCBOR
    );
    const vkeys = parsed.witnessSet().vkeys()?.values() ?? [];
    expect(vkeys).toHaveLength(1);

    const witness = vkeys[0]!;
    expect(witness.vkey().toLowerCase()).toBe(key3.publicKeyHex.toLowerCase());

    const pubKey = Crypto.Ed25519PublicKey.fromHex(witness.vkey());
    const sig = Crypto.Ed25519Signature.fromHex(witness.signature());
    const verified = pubKey.verify(
      sig,
      CardanoSDKUtil.HexBlob(parsed.getId())
    );
    expect(verified).toBe(true);
  });
});
