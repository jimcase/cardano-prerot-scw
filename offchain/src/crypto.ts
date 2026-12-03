import { blake2b } from "@noble/hashes/blake2b";
import { bytesToHex, hexToBytes } from "@noble/hashes/utils";
import { CardanoSDKUtil, Crypto, Serialization } from "@meshsdk/core-cst";
import * as bip39 from "bip39";
import type { DerivedPreRotKey } from "./types.js";

const HARDENED_OFFSET = 0x80000000;

function hardened(index: number): number {
  if (!Number.isInteger(index) || index < 0 || index >= HARDENED_OFFSET) {
    throw new Error(`Invalid hardened derivation index: ${index}`);
  }
  return (index + HARDENED_OFFSET) >>> 0;
}

function assertHexBytes(hex: string, expectedBytes: number, label: string): Uint8Array {
  const normalized = hex.trim().toLowerCase();
  if (!/^[0-9a-f]+$/.test(normalized) || normalized.length !== expectedBytes * 2) {
    throw new Error(
      `${label} must be ${expectedBytes} bytes (${expectedBytes * 2} hex chars), got length ${normalized.length}`
    );
  }
  return hexToBytes(normalized);
}

/**
 * Compute Cardano `blake2b_256` digest of a raw 28-byte VerificationKeyHash.
 * Matches Aiken's `aiken/crypto.blake2b_256(revealed_vkh)`.
 */
export function computeKeyDigest(vkhHex: string): string {
  const vkhBytes = assertHexBytes(vkhHex, 28, "VerificationKeyHash");
  const digest = blake2b(vkhBytes, { dkLen: 32 });
  return bytesToHex(digest);
}

/**
 * Compute Cardano 28-byte VerificationKeyHash (`blake2b_224`) from a 32-byte Ed25519 public key.
 */
export function computeVkhFromPubKey(pubKeyHex: string): string {
  const pkBytes = assertHexBytes(pubKeyHex, 32, "Ed25519PublicKey");
  const hash = blake2b(pkBytes, { dkLen: 28 });
  return bytesToHex(hash);
}

/**
 * Deterministic sequential HD key manager for pre-rotated SCW keys.
 *
 * Uses a dedicated hardened CIP-1852 branch:
 *   `m / 1852' / 1815' / <account>' / 0' / <i>'` (default accountIndex = 1)
 * so pre-rotated keys never collide with standard funding/collateral keys (`account 0`, chain `0/0`)
 * and remain unlinkable across key rotations.
 */
export class PreRotKeyManager {
  private readonly entropy: Uint8Array;
  public readonly accountIndex: number;

  constructor(mnemonic: string | string[], accountIndex = 1) {
    const phrase = Array.isArray(mnemonic) ? mnemonic.join(" ") : mnemonic;
    const normalized = phrase.trim().replace(/\s+/g, " ");
    if (!bip39.validateMnemonic(normalized)) {
      throw new Error("Invalid BIP39 mnemonic phrase");
    }
    if (!Number.isInteger(accountIndex) || accountIndex < 0) {
      throw new Error(`Invalid accountIndex: ${accountIndex}`);
    }
    this.entropy = hexToBytes(bip39.mnemonicToEntropy(normalized));
    this.accountIndex = accountIndex;
  }

  private async derivePrivateKeyAt(index: number): Promise<Crypto.Ed25519PrivateKey> {
    await Crypto.ready();
    const rootKey = Crypto.Bip32PrivateKey.fromBip39Entropy(
      this.entropy as unknown as Buffer,
      ""
    );
    const path = [
      hardened(1852),
      hardened(1815),
      hardened(this.accountIndex),
      hardened(0),
      hardened(index),
    ];
    const child = rootKey.derive(path);
    return child.toRawKey();
  }

  /**
   * Derive public key, 28-byte VKH, 32-byte `blake2b_256(vkh)` digest, and signer at index `i`.
   */
  async deriveKey(index: number): Promise<DerivedPreRotKey> {
    if (!Number.isInteger(index) || index < 0) {
      throw new Error(`Invalid key index: ${index}`);
    }
    const rawPrivKey = await this.derivePrivateKeyAt(index);
    const pubKey = rawPrivKey.toPublic();
    const publicKeyHex = pubKey.hex();
    const vkhHex = pubKey.hash().hex();
    const nextKeyDigestHex = computeKeyDigest(vkhHex);
    const path = `m/1852'/1815'/${this.accountIndex}'/0'/${index}'`;

    return {
      index,
      path,
      publicKeyHex,
      vkhHex,
      nextKeyDigestHex,
      sign: async (messageHex: string) => {
        await Crypto.ready();
        const sig = rawPrivKey.sign(CardanoSDKUtil.HexBlob(messageHex));
        return sig.hex();
      },
    };
  }

  /**
   * Recover the active key index from on-chain `next_key_digest` (and optional `nonce` hint).
   * Checks `hintNonce` in O(1) first, then falls back to sequential scan `0..maxScan`.
   */
  async findIndexForDigest(
    targetDigestHex: string,
    hintNonce?: number,
    maxScan = 1000
  ): Promise<DerivedPreRotKey> {
    const normalizedTarget = targetDigestHex.trim().toLowerCase();
    assertHexBytes(normalizedTarget, 32, "nextKeyDigest");

    if (hintNonce !== undefined && Number.isInteger(hintNonce) && hintNonce >= 0) {
      const candidate = await this.deriveKey(hintNonce);
      if (candidate.nextKeyDigestHex === normalizedTarget) {
        return candidate;
      }
    }

    for (let i = 0; i <= maxScan; i += 1) {
      if (i === hintNonce) continue;
      const candidate = await this.deriveKey(i);
      if (candidate.nextKeyDigestHex === normalizedTarget) {
        return candidate;
      }
    }

    throw new Error(
      `Could not match on-chain next_key_digest within indices 0..${maxScan}`
    );
  }

  /**
   * Sign a serialized Cardano transaction CBOR hex with the pre-rotated Ed25519 key at `index`,
   * preserving any existing vkey witnesses in the witness set.
   */
  async signTxWithIndex(txCborHex: string, index: number): Promise<string> {
    await Crypto.ready();
    const rawPrivKey = await this.derivePrivateKeyAt(index);
    const pubKey = rawPrivKey.toPublic();

    const tx = Serialization.Transaction.fromCbor(
      txCborHex as Serialization.TxCBOR
    );
    const txId = tx.getId();
    const signature = rawPrivKey.sign(CardanoSDKUtil.HexBlob(txId));

    const witnessSet = tx.witnessSet();
    const existingVkeys = witnessSet.vkeys()?.values() ?? [];
    const newWitness = new Serialization.VkeyWitness(
      pubKey.hex(),
      signature.hex()
    );

    const deduped = existingVkeys.filter(
      (w) => w.vkey().toLowerCase() !== newWitness.vkey().toLowerCase()
    );
    deduped.push(newWitness);

    const updatedVkeySet = Serialization.CborSet.fromCore(
      deduped.map((w) => w.toCore()),
      Serialization.VkeyWitness.fromCore
    );
    witnessSet.setVkeys(updatedVkeySet);
    tx.setWitnessSet(witnessSet);

    return tx.toCbor();
  }
}
