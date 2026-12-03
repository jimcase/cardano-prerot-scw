import { blake2b } from "@noble/hashes/blake2b";
import { bytesToHex, hexToBytes } from "@noble/hashes/utils";
import {
  deserializeDatum,
  mConStr0,
  mConStr1,
  mConStr2,
  type Data,
} from "@meshsdk/core";
import { Cardano, Serialization } from "@meshsdk/core-cst";
import * as bip39 from "bip39";

export const WOTS_SIG_LENGTH = 2144;
export const WOTS_CHAINS = 67;
export const PQ_VERSION = 2;

export interface PqWalletDatumModel {
  version: number;
  nextPkRoot: string;
  nonce: number;
}

export interface DerivedWotsKey {
  nonce: number;
  pkRootHex: string;
}

function uint32BE(n: number): Uint8Array {
  const buf = new Uint8Array(4);
  new DataView(buf.buffer).setUint32(0, n >>> 0, false);
  return buf;
}

function uint64BE(n: bigint): Uint8Array {
  const buf = new Uint8Array(8);
  new DataView(buf.buffer).setBigUint64(0, n, false);
  return buf;
}

function concatBytes(...parts: Uint8Array[]): Uint8Array {
  const total = parts.reduce((sum, p) => sum + p.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const p of parts) {
    out.set(p, offset);
    offset += p.length;
  }
  return out;
}

function compareCanonicalCborBytes(aHex: string, bHex: string): number {
  const a = hexToBytes(aHex);
  const b = hexToBytes(bHex);
  if (a.length !== b.length) return a.length - b.length;
  for (let i = 0; i < a.length; i += 1) {
    if (a[i]! !== b[i]!) return a[i]! - b[i]!;
  }
  return 0;
}

function compareLexBytes(aHex: string, bHex: string): number {
  const a = hexToBytes(aHex);
  const b = hexToBytes(bHex);
  const len = Math.min(a.length, b.length);
  for (let i = 0; i < len; i += 1) {
    if (a[i]! !== b[i]!) return a[i]! - b[i]!;
  }
  return a.length - b.length;
}

function assertHexBytes(hex: string, expectedBytes: number, label: string): Uint8Array {
  const normalized = hex.trim().toLowerCase();
  if (!/^[0-9a-f]*$/.test(normalized) || normalized.length !== expectedBytes * 2) {
    throw new Error(
      `${label} must be ${expectedBytes} bytes (${expectedBytes * 2} hex chars), got length ${normalized.length}`
    );
  }
  return hexToBytes(normalized);
}

/**
 * Derive the 16-byte per-transaction WOTS+ domain salt matching Aiken's `derive_tx_salt`.
 */
export function deriveWotsTxSalt(
  nftPolicyIdHex: string,
  nonce: number
): Uint8Array {
  const policyBytes = assertHexBytes(nftPolicyIdHex, 28, "nftPolicyId");
  const digest = blake2b(concatBytes(policyBytes, uint32BE(nonce)), {
    dkLen: 32,
  });
  return digest.subarray(0, 16);
}

/**
 * Single Winternitz chain step matching Aiken's `chain_hash`:
 * `blake2b_256(step || chain_idx || salt(16B) || val(32B))`.
 */
function advanceChain(
  salt: Uint8Array,
  chainIdx: number,
  startStep: number,
  targetStep: number,
  startVal: Uint8Array
): Uint8Array {
  const chainPrefix = concatBytes(Uint8Array.of(chainIdx), salt);
  let cur = startVal;
  for (let step = startStep; step < targetStep; step += 1) {
    cur = blake2b(concatBytes(Uint8Array.of(step), chainPrefix, cur), {
      dkLen: 32,
    });
  }
  return cur;
}

function computeMessageSteps(msg32: Uint8Array): number[] {
  const steps: number[] = [];
  let csum = 0;
  for (let i = 0; i < 32; i += 1) {
    const b = msg32[i]!;
    const hi = b >> 4;
    const lo = b & 0x0f;
    steps.push(hi, lo);
    csum += 15 - hi + (15 - lo);
  }
  steps.push((csum >> 8) & 0x0f, (csum >> 4) & 0x0f, csum & 0x0f);
  return steps;
}

function foldPkRoot(pks: Uint8Array[]): Uint8Array {
  let acc: Uint8Array = blake2b(Buffer.from("WOTS_PK_ROOT", "utf8"), {
    dkLen: 32,
  });
  for (const pk of pks) {
    acc = blake2b(concatBytes(acc, pk), { dkLen: 32 });
  }
  return acc;
}

/**
 * Verify a 2,144-byte WOTS+ signature against `expectedPkRootHex`.
 */
export function verifyWotsSignature(
  nftPolicyIdHex: string,
  nonce: number,
  msgHashHex: string,
  signatureHex: string,
  expectedPkRootHex: string
): boolean {
  const msg = assertHexBytes(msgHashHex, 32, "msgHash");
  const sig = assertHexBytes(signatureHex, WOTS_SIG_LENGTH, "wotsSignature");
  const expectedRoot = assertHexBytes(expectedPkRootHex, 32, "expectedPkRoot");
  const salt = deriveWotsTxSalt(nftPolicyIdHex, nonce);
  const steps = computeMessageSteps(msg);

  const pks: Uint8Array[] = [];
  for (let j = 0; j < WOTS_CHAINS; j += 1) {
    const elem = sig.subarray(j * 32, (j + 1) * 32);
    pks.push(advanceChain(salt, j, steps[j]!, 15, elem));
  }
  const recomputed = foldPkRoot(pks);
  return bytesToHex(recomputed) === bytesToHex(expectedRoot);
}

/**
 * Deterministic Post-Quantum WOTS+ Key Manager derived from a BIP39 mnemonic.
 */
export class WotsKeyManager {
  private readonly masterSeed: Uint8Array;

  constructor(mnemonic: string | string[]) {
    const phrase = Array.isArray(mnemonic) ? mnemonic.join(" ") : mnemonic;
    const normalized = phrase.trim().replace(/\s+/g, " ");
    if (!bip39.validateMnemonic(normalized)) {
      throw new Error("Invalid BIP39 mnemonic phrase");
    }
    const entropy = Buffer.from(bip39.mnemonicToEntropy(normalized), "hex");
    this.masterSeed = blake2b(
      concatBytes(Buffer.from("CARDANO_PREROT_WOTS_V2", "utf8"), entropy),
      { dkLen: 32 }
    );
  }

  private deriveChainSecrets(nonce: number): Uint8Array[] {
    if (!Number.isInteger(nonce) || nonce < 0) {
      throw new Error(`Invalid WOTS+ nonce: ${nonce}`);
    }
    const nonceBytes = uint32BE(nonce);
    const secrets: Uint8Array[] = [];
    for (let j = 0; j < WOTS_CHAINS; j += 1) {
      secrets.push(
        blake2b(concatBytes(this.masterSeed, nonceBytes, Uint8Array.of(j)), {
          dkLen: 32,
        })
      );
    }
    return secrets;
  }

  /**
   * Compute the 32-byte `next_pk_root` commitment for `(nonce, nftPolicyIdHex)`.
   */
  deriveKey(nonce: number, nftPolicyIdHex: string): DerivedWotsKey {
    const salt = deriveWotsTxSalt(nftPolicyIdHex, nonce);
    const secrets = this.deriveChainSecrets(nonce);
    const pks = secrets.map((sk, j) => advanceChain(salt, j, 0, 15, sk));
    return {
      nonce,
      pkRootHex: bytesToHex(foldPkRoot(pks)),
    };
  }

  /**
   * Produce a 2,144-byte (4,288 hex chars) WOTS+ signature over a 32-byte digest.
   */
  signDigest(
    nonce: number,
    nftPolicyIdHex: string,
    msgHashHex: string
  ): string {
    const msg = assertHexBytes(msgHashHex, 32, "msgHash");
    const salt = deriveWotsTxSalt(nftPolicyIdHex, nonce);
    const secrets = this.deriveChainSecrets(nonce);
    const steps = computeMessageSteps(msg);

    const sigParts = secrets.map((sk, j) =>
      advanceChain(salt, j, 0, steps[j]!, sk)
    );
    return bytesToHex(concatBytes(...sigParts));
  }

  /**
   * Zero-state recovery: find the active WOTS+ nonce matching `targetPkRootHex`.
   */
  findNonceForPkRoot(
    nftPolicyIdHex: string,
    targetPkRootHex: string,
    hintNonce?: number,
    maxScan = 1000
  ): DerivedWotsKey {
    const normalized = bytesToHex(
      assertHexBytes(targetPkRootHex, 32, "targetPkRoot")
    );
    if (hintNonce !== undefined && Number.isInteger(hintNonce) && hintNonce >= 0) {
      const candidate = this.deriveKey(hintNonce, nftPolicyIdHex);
      if (candidate.pkRootHex === normalized) return candidate;
    }
    for (let i = 0; i <= maxScan; i += 1) {
      if (i === hintNonce) continue;
      const candidate = this.deriveKey(i, nftPolicyIdHex);
      if (candidate.pkRootHex === normalized) return candidate;
    }
    throw new Error(
      `Could not recover WOTS+ nonce matching pk_root within 0..${maxScan}`
    );
  }
}

function encodeOutputCredentials(addr: Cardano.Address): Uint8Array {
  const props = addr.getProps();
  const pay = props.paymentPart;
  if (!pay) {
    throw new Error("Bootstrap/Byron addresses are not supported by WOTS+ tx hash");
  }
  const payTypeByte =
    pay.type === Cardano.CredentialType.KeyHash ? 0 : 1;
  const payBytes = concatBytes(Uint8Array.of(payTypeByte), hexToBytes(pay.hash));

  let stakeBytes: Uint8Array;
  if (props.delegationPart) {
    const stakeTypeByte =
      props.delegationPart.type === Cardano.CredentialType.KeyHash ? 0 : 1;
    stakeBytes = concatBytes(
      Uint8Array.of(1, stakeTypeByte),
      hexToBytes(props.delegationPart.hash)
    );
  } else if (props.pointer) {
    stakeBytes = Uint8Array.of(2);
  } else {
    stakeBytes = Uint8Array.of(0);
  }

  return concatBytes(payBytes, stakeBytes);
}

function encodeOutputDatum(out: Serialization.TransactionOutput): Uint8Array {
  const d = out.datum();
  if (!d) return Uint8Array.of(0);
  const dh = d.asDataHash();
  if (dh) {
    return concatBytes(Uint8Array.of(1), hexToBytes(dh));
  }
  const inline = d.asInlineData();
  if (inline) {
    const cborBytes = hexToBytes(inline.toCbor());
    const hash = blake2b(cborBytes, { dkLen: 32 });
    return concatBytes(Uint8Array.of(2), hash);
  }
  return Uint8Array.of(0);
}

/**
 * Compute the exact 32-byte deterministic transaction signing digest matching
 * Aiken's `prerot/wots.compute_tx_sig_hash(nft_policy_id, nonce, tx)`.
 */
export function computeTxSigHashFromCbor(
  nftPolicyIdHex: string,
  nonce: number,
  txCborHex: string
): string {
  const policyBytes = assertHexBytes(nftPolicyIdHex, 28, "nftPolicyId");
  const tx = Serialization.Transaction.fromCbor(
    txCborHex as Serialization.TxCBOR
  );
  const body = tx.body();

  // h0 = blake2b_256(nft_policy_id || uint32BE(nonce) || uint64BE(fee))
  let h: Uint8Array = blake2b(
    concatBytes(policyBytes, uint32BE(nonce), uint64BE(body.fee())),
    { dkLen: 32 }
  );

  // Inputs sorted by (transactionId, index) matching Cardano ledger Set ordering
  const inputs = [...body.inputs().toCore()].sort((a, b) => {
    const cmp = compareLexBytes(a.txId, b.txId);
    return cmp !== 0 ? cmp : a.index - b.index;
  });
  for (const inp of inputs) {
    h = blake2b(
      concatBytes(h, hexToBytes(inp.txId), uint32BE(inp.index)),
      { dkLen: 32 }
    );
  }

  // Outputs in exact body order
  const initAssetsAcc = blake2b(Buffer.from("ASSETS", "utf8"), { dkLen: 32 });
  for (const out of body.outputs()) {
    const credBytes = encodeOutputCredentials(out.address());
    const val = out.amount();
    const lovelaceBytes = uint64BE(val.coin());

    let assetAcc: Uint8Array = initAssetsAcc;
    const multiAsset = val.multiasset();
    if (multiAsset && multiAsset.size > 0) {
      const entries: Array<{ pid: string; name: string; qty: bigint }> = [];
      for (const [assetId, qty] of multiAsset.entries()) {
        if (qty === 0n) continue;
        const pid = Cardano.AssetId.getPolicyId(assetId);
        const name = Cardano.AssetId.getAssetName(assetId);
        entries.push({ pid, name, qty });
      }
      entries.sort((a, b) => {
        const pCmp = compareCanonicalCborBytes(a.pid, b.pid);
        return pCmp !== 0 ? pCmp : compareCanonicalCborBytes(a.name, b.name);
      });
      for (const item of entries) {
        const entryBytes = concatBytes(
          hexToBytes(item.pid),
          hexToBytes(item.name),
          uint64BE(item.qty)
        );
        assetAcc = blake2b(concatBytes(assetAcc, entryBytes), { dkLen: 32 });
      }
    }

    const datumBytes = encodeOutputDatum(out);
    h = blake2b(
      concatBytes(h, credBytes, lovelaceBytes, assetAcc, datumBytes),
      { dkLen: 32 }
    );
  }

  // Mint entries sorted canonically by (policyId, assetName)
  const mint = body.mint();
  if (mint && mint.size > 0) {
    const entries: Array<{ pid: string; name: string; qty: bigint }> = [];
    for (const [assetId, qty] of mint.entries()) {
      if (qty === 0n) continue;
      const pid = Cardano.AssetId.getPolicyId(assetId);
      const name = Cardano.AssetId.getAssetName(assetId);
      entries.push({ pid, name, qty });
    }
    entries.sort((a, b) => {
      const pCmp = compareCanonicalCborBytes(a.pid, b.pid);
      return pCmp !== 0 ? pCmp : compareCanonicalCborBytes(a.name, b.name);
    });
    for (const item of entries) {
      const signByte = item.qty >= 0n ? 1 : 0;
      const absQty = item.qty >= 0n ? item.qty : -item.qty;
      h = blake2b(
        concatBytes(
          h,
          hexToBytes(item.pid),
          hexToBytes(item.name),
          Uint8Array.of(signByte),
          uint64BE(absQty)
        ),
        { dkLen: 32 }
      );
    }
  }

  return bytesToHex(h);
}

export function encodePqWalletDatum(datum: PqWalletDatumModel): Data {
  return mConStr0([datum.version, datum.nextPkRoot.toLowerCase(), datum.nonce]);
}

export function decodePqWalletDatum(plutusDataCborHex: string): PqWalletDatumModel {
  const decoded = deserializeDatum<{
    constructor: number;
    fields: Array<{ int?: number | bigint; bytes?: string }>;
  }>(plutusDataCborHex);

  if (
    !decoded ||
    Number(decoded.constructor) !== 0 ||
    !Array.isArray(decoded.fields) ||
    decoded.fields.length !== 3
  ) {
    throw new Error(
      "Invalid PqWalletDatum structure: expected Constr 0 with 3 fields"
    );
  }

  const [versionField, rootField, nonceField] = decoded.fields;
  if (
    versionField?.int === undefined ||
    typeof rootField?.bytes !== "string" ||
    nonceField?.int === undefined
  ) {
    throw new Error("Invalid PqWalletDatum field types");
  }

  const nextPkRoot = rootField.bytes.toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(nextPkRoot)) {
    throw new Error(
      `Invalid next_pk_root length in PqWalletDatum: got ${nextPkRoot.length}`
    );
  }

  return {
    version: Number(versionField.int),
    nextPkRoot,
    nonce: Number(nonceField.int),
  };
}

export function encodePqSpendAndRotateRedeemer(
  wotsSignatureHex: string,
  newNextPkRootHex: string
): Data {
  return mConStr0([
    wotsSignatureHex.toLowerCase(),
    newNextPkRootHex.toLowerCase(),
  ]);
}

export function encodePqCloseRedeemer(wotsSignatureHex: string): Data {
  return mConStr1([wotsSignatureHex.toLowerCase()]);
}

export function encodePqMigrateRedeemer(
  wotsSignatureHex: string,
  targetScriptHashHex: string
): Data {
  return mConStr2([
    wotsSignatureHex.toLowerCase(),
    targetScriptHashHex.toLowerCase(),
  ]);
}
