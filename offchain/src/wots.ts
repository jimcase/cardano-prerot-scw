import { blake2b } from "@noble/hashes/blake2b";
import { bytesToHex, hexToBytes } from "@noble/hashes/utils";
import {
  SLOT_CONFIG_NETWORK,
  deserializeDatum,
  mConStr0,
  mConStr1,
  mConStr2,
  type Data,
  type Network,
  type UTxO,
} from "@meshsdk/core";
import { Cardano, Serialization } from "@meshsdk/core-cst";
import * as bip39 from "bip39";

export const WOTS_SIG_LENGTH = 2144;
export const WOTS_CHAINS = 67;
export const PQ_VERSION = 2;
export const MULTISIG_PQ_VERSION = 3;
export const DEFAULT_WOTS_MAX_VERIFY_STEPS = 405;

export interface PqWalletDatumModel {
  version: number;
  nextPkRoot: string;
  nonce: number;
}

export interface DerivedWotsKey {
  nonce: number;
  pkRootHex: string;
}

export interface CosignerStateModel {
  pkRoot: string;
  signerNonce: number;
}

export interface MultisigDatumModel {
  version: number;
  threshold: number;
  cosigners: CosignerStateModel[];
  txNonce: number;
}

export interface CosignerApprovalModel {
  signerIndex: number;
  signature: string;
  nextPkRoot: string;
}

export interface DerivedMultisigWotsKey {
  signerIndex: number;
  signerNonce: number;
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

function compareLexBytes(aHex: string, bHex: string): number {
  const a = hexToBytes(aHex);
  const b = hexToBytes(bHex);
  const len = Math.min(a.length, b.length);
  for (let i = 0; i < len; i += 1) {
    if (a[i]! !== b[i]!) return a[i]! - b[i]!;
  }
  return a.length - b.length;
}

/**
 * Compute the total number of Blake2b chain steps executed on-chain to verify a
 * 32-byte digest (`sum_{j=0..66} (15 - step_j)`), including the 3 checksum chains.
 */
export function computeWotsVerifySteps(msgHashHexOrBytes: string | Uint8Array): number {
  const msg =
    typeof msgHashHexOrBytes === "string"
      ? assertHexBytes(msgHashHexOrBytes, 32, "msgHash")
      : msgHashHexOrBytes;
  if (msg.length !== 32) {
    throw new Error(`Expected 32-byte message hash, got ${msg.length} bytes`);
  }
  const steps = computeMessageSteps(msg);
  let verifySteps = 0;
  for (let j = 0; j < WOTS_CHAINS; j += 1) {
    verifySteps += 15 - steps[j]!;
  }
  return verifySteps;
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

const UTF8 = new TextEncoder();

function foldPkRoot(pks: Uint8Array[]): Uint8Array {
  let acc: Uint8Array = blake2b(UTF8.encode("WOTS_PK_ROOT"), {
    dkLen: 32,
  });
  for (const pk of pks) {
    acc = blake2b(concatBytes(acc, pk), { dkLen: 32 });
  }
  return acc;
}

/**
 * Derive the 16-byte per-signer isolated Multisig WOTS+ salt matching Aiken's
 * `derive_multisig_signer_salt(nft_policy_id, signer_index, signer_nonce)`.
 */
export function deriveMultisigSignerSalt(
  nftPolicyIdHex: string,
  signerIndex: number,
  signerNonce: number
): Uint8Array {
  if (!Number.isInteger(signerIndex) || signerIndex < 0) {
    throw new Error(`Invalid multisig signerIndex: ${signerIndex}`);
  }
  if (!Number.isInteger(signerNonce) || signerNonce < 0) {
    throw new Error(`Invalid multisig signerNonce: ${signerNonce}`);
  }
  const policyBytes = assertHexBytes(nftPolicyIdHex, 28, "nftPolicyId");
  const digest = blake2b(
    concatBytes(
      UTF8.encode("MSIG"),
      policyBytes,
      uint32BE(signerIndex),
      uint32BE(signerNonce)
    ),
    { dkLen: 32 }
  );
  return digest.subarray(0, 16);
}

/**
 * Verify a 2,144-byte WOTS+ signature against an explicit 16-byte salt and `expectedPkRootHex`.
 */
export function verifyWotsSignatureWithSalt(
  salt: Uint8Array,
  msgHashHex: string,
  signatureHex: string,
  expectedPkRootHex: string
): boolean {
  const msg = assertHexBytes(msgHashHex, 32, "msgHash");
  const sig = assertHexBytes(signatureHex, WOTS_SIG_LENGTH, "wotsSignature");
  const expectedRoot = assertHexBytes(expectedPkRootHex, 32, "expectedPkRoot");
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
 * Verify a 2,144-byte WOTS+ signature against `expectedPkRootHex`.
 */
export function verifyWotsSignature(
  nftPolicyIdHex: string,
  nonce: number,
  msgHashHex: string,
  signatureHex: string,
  expectedPkRootHex: string
): boolean {
  const salt = deriveWotsTxSalt(nftPolicyIdHex, nonce);
  return verifyWotsSignatureWithSalt(salt, msgHashHex, signatureHex, expectedPkRootHex);
}

/**
 * Verify a Multisig cosigner's 2,144-byte WOTS+ signature under
 * `(nftPolicyIdHex, signerIndex, signerNonce)`.
 */
export function verifyMultisigWotsSignature(
  nftPolicyIdHex: string,
  signerIndex: number,
  signerNonce: number,
  msgHashHex: string,
  signatureHex: string,
  expectedPkRootHex: string
): boolean {
  const salt = deriveMultisigSignerSalt(nftPolicyIdHex, signerIndex, signerNonce);
  return verifyWotsSignatureWithSalt(salt, msgHashHex, signatureHex, expectedPkRootHex);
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
    const entropy = hexToBytes(bip39.mnemonicToEntropy(normalized));
    this.masterSeed = blake2b(
      concatBytes(UTF8.encode("CARDANO_PREROT_WOTS_V2"), entropy),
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

  private deriveMultisigChainSecrets(
    signerIndex: number,
    signerNonce: number
  ): Uint8Array[] {
    if (!Number.isInteger(signerIndex) || signerIndex < 0) {
      throw new Error(`Invalid multisig signerIndex: ${signerIndex}`);
    }
    if (!Number.isInteger(signerNonce) || signerNonce < 0) {
      throw new Error(`Invalid multisig signerNonce: ${signerNonce}`);
    }
    const idxBytes = uint32BE(signerIndex);
    const nonceBytes = uint32BE(signerNonce);
    const prefix = UTF8.encode("MSIG_SK");
    const secrets: Uint8Array[] = [];
    for (let j = 0; j < WOTS_CHAINS; j += 1) {
      secrets.push(
        blake2b(
          concatBytes(prefix, this.masterSeed, idxBytes, nonceBytes, Uint8Array.of(j)),
          { dkLen: 32 }
        )
      );
    }
    return secrets;
  }

  /**
   * Compute a Multisig cosigner's 32-byte `pk_root` at `(nftPolicyIdHex, signerIndex, signerNonce)`.
   */
  deriveMultisigKey(
    nftPolicyIdHex: string,
    signerIndex: number,
    signerNonce: number
  ): DerivedMultisigWotsKey {
    const salt = deriveMultisigSignerSalt(nftPolicyIdHex, signerIndex, signerNonce);
    const secrets = this.deriveMultisigChainSecrets(signerIndex, signerNonce);
    const pks = secrets.map((sk, j) => advanceChain(salt, j, 0, 15, sk));
    return {
      signerIndex,
      signerNonce,
      pkRootHex: bytesToHex(foldPkRoot(pks)),
    };
  }

  /**
   * Sign a 32-byte digest as multisig cosigner `(signerIndex, signerNonce)`.
   */
  signMultisigDigest(
    nftPolicyIdHex: string,
    signerIndex: number,
    signerNonce: number,
    msgHashHex: string
  ): string {
    const msg = assertHexBytes(msgHashHex, 32, "msgHash");
    const salt = deriveMultisigSignerSalt(nftPolicyIdHex, signerIndex, signerNonce);
    const secrets = this.deriveMultisigChainSecrets(signerIndex, signerNonce);
    const steps = computeMessageSteps(msg);

    const sigParts = secrets.map((sk, j) =>
      advanceChain(salt, j, 0, steps[j]!, sk)
    );
    return bytesToHex(concatBytes(...sigParts));
  }

  /**
   * Zero-state Multisig cosigner recovery: find which cosigner slot matches this seed.
   */
  findMultisigCosignerState(
    nftPolicyIdHex: string,
    cosigners: CosignerStateModel[],
    maxScan = 250
  ): DerivedMultisigWotsKey {
    for (let idx = 0; idx < cosigners.length; idx += 1) {
      const slot = cosigners[idx]!;
      const normalized = bytesToHex(
        assertHexBytes(slot.pkRoot, 32, `cosigner[${idx}].pkRoot`)
      );
      if (Number.isInteger(slot.signerNonce) && slot.signerNonce >= 0) {
        const fast = this.deriveMultisigKey(nftPolicyIdHex, idx, slot.signerNonce);
        if (fast.pkRootHex === normalized) return fast;
      }
      for (let n = 0; n <= maxScan; n += 1) {
        if (n === slot.signerNonce) continue;
        const candidate = this.deriveMultisigKey(nftPolicyIdHex, idx, n);
        if (candidate.pkRootHex === normalized) return candidate;
      }
    }
    throw new Error(
      `Seed did not match any cosigner pk_root in this Multisig Vault within 0..${maxScan}`
    );
  }
}

export type PlutusDataNode =
  | { type: "constr"; index: bigint; fields: PlutusDataNode[] }
  | { type: "map"; entries: Array<[PlutusDataNode, PlutusDataNode]> }
  | { type: "list"; items: PlutusDataNode[] }
  | { type: "int"; value: bigint }
  | { type: "bytes"; value: Uint8Array };

const PD_U64 = 1n << 64n;
const EMPTY_BYTES = new Uint8Array(0);
const pdConstr = (index: number | bigint, fields: PlutusDataNode[]): PlutusDataNode => ({
  type: "constr",
  index: BigInt(index),
  fields,
});
const pdList = (items: PlutusDataNode[]): PlutusDataNode => ({ type: "list", items });
const pdMap = (
  entries: Array<[PlutusDataNode, PlutusDataNode]>
): PlutusDataNode => ({ type: "map", entries });
const pdInt = (value: number | bigint): PlutusDataNode => ({
  type: "int",
  value: BigInt(value),
});
const pdBytes = (value: Uint8Array): PlutusDataNode => ({ type: "bytes", value });
const PD_FALSE = pdConstr(0, []);
const PD_TRUE = pdConstr(1, []);
const PD_NONE = pdConstr(1, []);
const pdSome = (v: PlutusDataNode): PlutusDataNode => pdConstr(0, [v]);

function writeCborHead(out: number[], major: number, n: bigint): void {
  const m = major << 5;
  if (n < 24n) {
    out.push(m | Number(n));
    return;
  }
  let size = 8;
  let info = 27;
  if (n < 0x100n) {
    size = 1;
    info = 24;
  } else if (n < 0x10000n) {
    size = 2;
    info = 25;
  } else if (n < 0x100000000n) {
    size = 4;
    info = 26;
  }
  out.push(m | info);
  for (let i = size - 1; i >= 0; i -= 1) {
    out.push(Number((n >> BigInt(8 * i)) & 0xffn));
  }
}

function writePlutusBytes(out: number[], b: Uint8Array): void {
  if (b.length <= 64) {
    writeCborHead(out, 2, BigInt(b.length));
    for (let i = 0; i < b.length; i += 1) out.push(b[i]!);
    return;
  }
  out.push(0x5f);
  for (let at = 0; at < b.length; at += 64) {
    const end = Math.min(at + 64, b.length);
    writeCborHead(out, 2, BigInt(end - at));
    for (let i = at; i < end; i += 1) out.push(b[i]!);
  }
  out.push(0xff);
}

function bigintMagnitudeBytes(n: bigint): Uint8Array {
  let hex = n.toString(16);
  if (hex.length % 2 === 1) hex = `0${hex}`;
  return hexToBytes(hex);
}

function writePlutusInt(out: number[], n: bigint): void {
  if (n >= 0n) {
    if (n < PD_U64) writeCborHead(out, 0, n);
    else {
      out.push(0xc2);
      writePlutusBytes(out, bigintMagnitudeBytes(n));
    }
    return;
  }
  const m = -1n - n;
  if (m < PD_U64) writeCborHead(out, 1, m);
  else {
    out.push(0xc3);
    writePlutusBytes(out, bigintMagnitudeBytes(m));
  }
}

function writePlutusList(out: number[], items: readonly PlutusDataNode[]): void {
  if (items.length === 0) {
    out.push(0x80);
    return;
  }
  out.push(0x9f);
  for (const item of items) writePlutusDataNode(out, item);
  out.push(0xff);
}

function writePlutusDataNode(out: number[], node: PlutusDataNode): void {
  switch (node.type) {
    case "constr": {
      if (node.index < 7n) {
        writeCborHead(out, 6, 121n + node.index);
      } else if (node.index < 128n) {
        writeCborHead(out, 6, 1280n + node.index - 7n);
      } else {
        writeCborHead(out, 6, 102n);
        out.push(0x82);
        writeCborHead(out, 0, node.index);
      }
      writePlutusList(out, node.fields);
      return;
    }
    case "map": {
      writeCborHead(out, 5, BigInt(node.entries.length));
      for (const [k, v] of node.entries) {
        writePlutusDataNode(out, k);
        writePlutusDataNode(out, v);
      }
      return;
    }
    case "list": {
      writePlutusList(out, node.items);
      return;
    }
    case "int": {
      writePlutusInt(out, node.value);
      return;
    }
    case "bytes": {
      writePlutusBytes(out, node.value);
      return;
    }
  }
}

/**
 * Exact off-chain replica of Plutus V3 `builtin.serialise_data` (`PlutusCore.Data.encodeData`).
 */
export function serialisePlutusData(node: PlutusDataNode): Uint8Array {
  const out: number[] = [];
  writePlutusDataNode(out, node);
  return Uint8Array.from(out);
}

function plutusDataFromCst(pd: Serialization.PlutusData): PlutusDataNode {
  switch (pd.getKind()) {
    case Serialization.PlutusDataKind.ConstrPlutusData: {
      const constr = pd.asConstrPlutusData()!;
      const list = constr.getData();
      const fields: PlutusDataNode[] = [];
      for (let i = 0; i < list.getLength(); i += 1) {
        fields.push(plutusDataFromCst(list.get(i)));
      }
      return pdConstr(constr.getAlternative(), fields);
    }
    case Serialization.PlutusDataKind.Map: {
      const m = pd.asMap()!;
      const keys = m.getKeys();
      const entries: Array<[PlutusDataNode, PlutusDataNode]> = [];
      for (let i = 0; i < keys.getLength(); i += 1) {
        const k = keys.get(i);
        const v = m.get(k)!;
        entries.push([plutusDataFromCst(k), plutusDataFromCst(v)]);
      }
      return pdMap(entries);
    }
    case Serialization.PlutusDataKind.List: {
      const list = pd.asList()!;
      const items: PlutusDataNode[] = [];
      for (let i = 0; i < list.getLength(); i += 1) {
        items.push(plutusDataFromCst(list.get(i)));
      }
      return pdList(items);
    }
    case Serialization.PlutusDataKind.Integer: {
      return pdInt(pd.asInteger()!);
    }
    case Serialization.PlutusDataKind.Bytes: {
      return pdBytes(pd.asBoundedBytes()!);
    }
    default:
      throw new Error(`Unsupported PlutusData kind: ${pd.getKind()}`);
  }
}

function encodeCredentialData(cred: Cardano.Credential): PlutusDataNode {
  const idx = cred.type === Cardano.CredentialType.KeyHash ? 0 : 1;
  return pdConstr(idx, [pdBytes(hexToBytes(cred.hash))]);
}

function encodeAddressData(addr: Cardano.Address): PlutusDataNode {
  const props = addr.getProps();
  if (!props.paymentPart) {
    throw new Error("Bootstrap/Byron addresses are not supported by Plutus V3 WOTS+ tx hash");
  }
  const payNode = encodeCredentialData(props.paymentPart);
  let stakeNode: PlutusDataNode = PD_NONE;
  if (props.delegationPart) {
    stakeNode = pdSome(pdConstr(0, [encodeCredentialData(props.delegationPart)]));
  } else if (props.pointer) {
    stakeNode = pdSome(
      pdConstr(1, [
        pdInt(props.pointer.slot),
        pdInt(props.pointer.txIndex),
        pdInt(props.pointer.certIndex),
      ])
    );
  }
  return pdConstr(0, [payNode, stakeNode]);
}

function encodeDRepData(drep: Cardano.DelegateRepresentative): PlutusDataNode {
  if ("hash" in drep && "type" in drep) {
    return pdConstr(0, [encodeCredentialData(drep)]);
  }
  if (drep.__typename === "AlwaysAbstain") {
    return pdConstr(1, []);
  }
  if (drep.__typename === "AlwaysNoConfidence") {
    return pdConstr(2, []);
  }
  throw new Error(`Unsupported DRep shape in WOTS+ tx hash: ${JSON.stringify(drep)}`);
}

function encodeCertificateData(cert: Serialization.Certificate): PlutusDataNode {
  const core = cert.toCore();
  switch (core.__typename) {
    case Cardano.CertificateType.StakeRegistration:
    case Cardano.CertificateType.Registration:
      return pdConstr(0, [encodeCredentialData(core.stakeCredential), PD_NONE]);
    case Cardano.CertificateType.StakeDeregistration:
    case Cardano.CertificateType.Unregistration:
      return pdConstr(1, [encodeCredentialData(core.stakeCredential), PD_NONE]);
    case Cardano.CertificateType.StakeDelegation: {
      const poolKh = hexToBytes(Cardano.PoolId.toKeyHash(core.poolId).toString());
      return pdConstr(2, [
        encodeCredentialData(core.stakeCredential),
        pdConstr(0, [pdBytes(poolKh)]),
      ]);
    }
    case Cardano.CertificateType.VoteDelegation:
      return pdConstr(2, [
        encodeCredentialData(core.stakeCredential),
        pdConstr(1, [encodeDRepData(core.dRep)]),
      ]);
    case Cardano.CertificateType.StakeVoteDelegation: {
      const poolKh = hexToBytes(Cardano.PoolId.toKeyHash(core.poolId).toString());
      return pdConstr(2, [
        encodeCredentialData(core.stakeCredential),
        pdConstr(2, [pdBytes(poolKh), encodeDRepData(core.dRep)]),
      ]);
    }
    case Cardano.CertificateType.StakeRegistrationDelegation: {
      const poolKh = hexToBytes(Cardano.PoolId.toKeyHash(core.poolId).toString());
      return pdConstr(3, [
        encodeCredentialData(core.stakeCredential),
        pdConstr(0, [pdBytes(poolKh)]),
        pdInt(core.deposit),
      ]);
    }
    case Cardano.CertificateType.VoteRegistrationDelegation:
      return pdConstr(3, [
        encodeCredentialData(core.stakeCredential),
        pdConstr(1, [encodeDRepData(core.dRep)]),
        pdInt(core.deposit),
      ]);
    case Cardano.CertificateType.StakeVoteRegistrationDelegation: {
      const poolKh = hexToBytes(Cardano.PoolId.toKeyHash(core.poolId).toString());
      return pdConstr(3, [
        encodeCredentialData(core.stakeCredential),
        pdConstr(2, [pdBytes(poolKh), encodeDRepData(core.dRep)]),
        pdInt(core.deposit),
      ]);
    }
    case Cardano.CertificateType.RegisterDelegateRepresentative:
      return pdConstr(4, [encodeCredentialData(core.dRepCredential), pdInt(core.deposit)]);
    case Cardano.CertificateType.UpdateDelegateRepresentative:
      return pdConstr(5, [encodeCredentialData(core.dRepCredential)]);
    case Cardano.CertificateType.UnregisterDelegateRepresentative:
      return pdConstr(6, [encodeCredentialData(core.dRepCredential), pdInt(core.deposit)]);
    default:
      throw new Error(
        `Unsupported certificate type in WOTS+ computeTxSigHashFromCbor: ${core.__typename}`
      );
  }
}

interface MultiAssetEntry {
  pid: string;
  name: string;
  qty: bigint;
}

function encodeValueData(
  lovelace: bigint,
  multiAssets: MultiAssetEntry[],
  includeAdaIfPositive: boolean
): PlutusDataNode {
  const policyMapEntries: Array<[PlutusDataNode, PlutusDataNode]> = [];
  if (includeAdaIfPositive && lovelace > 0n) {
    policyMapEntries.push([
      pdBytes(EMPTY_BYTES),
      pdMap([[pdBytes(EMPTY_BYTES), pdInt(lovelace)]]),
    ]);
  }

  const byPolicy = new Map<string, Map<string, bigint>>();
  for (const item of multiAssets) {
    if (item.qty === 0n) continue;
    const pid = item.pid.toLowerCase();
    const name = item.name.toLowerCase();
    let inner = byPolicy.get(pid);
    if (!inner) {
      inner = new Map<string, bigint>();
      byPolicy.set(pid, inner);
    }
    inner.set(name, (inner.get(name) ?? 0n) + item.qty);
  }

  const sortedPids = [...byPolicy.keys()].sort(compareLexBytes);
  for (const pid of sortedPids) {
    const inner = byPolicy.get(pid)!;
    const sortedNames = [...inner.keys()]
      .filter((name) => inner.get(name)! !== 0n)
      .sort(compareLexBytes);
    if (sortedNames.length === 0) continue;
    const assetPairs: Array<[PlutusDataNode, PlutusDataNode]> = sortedNames.map(
      (name) => [pdBytes(hexToBytes(name)), pdInt(inner.get(name)!)]
    );
    policyMapEntries.push([pdBytes(hexToBytes(pid)), pdMap(assetPairs)]);
  }

  return pdMap(policyMapEntries);
}

function encodeDatumFromCst(out: Serialization.TransactionOutput): PlutusDataNode {
  const d = out.datum();
  if (!d) return pdConstr(0, []);
  const dh = d.asDataHash();
  if (dh) return pdConstr(1, [pdBytes(hexToBytes(dh))]);
  const inline = d.asInlineData();
  if (inline) return pdConstr(2, [plutusDataFromCst(inline)]);
  return pdConstr(0, []);
}

function encodeRefScriptOptFromHex(scriptRefHex?: string): PlutusDataNode {
  if (!scriptRefHex) return PD_NONE;
  const normalized = scriptRefHex.trim().toLowerCase();
  if (/^[0-9a-f]{56}$/.test(normalized)) {
    return pdSome(pdBytes(hexToBytes(normalized)));
  }
  const script = Serialization.Script.fromCbor(
    normalized as Parameters<typeof Serialization.Script.fromCbor>[0]
  );
  return pdSome(pdBytes(hexToBytes(script.hash())));
}

function encodeOutputNodeFromCst(
  out: Serialization.TransactionOutput,
  overrideLovelace?: bigint
): PlutusDataNode {
  const val = out.amount();
  const lovelace = overrideLovelace ?? val.coin();
  const entries: MultiAssetEntry[] = [];
  const multiAsset = val.multiasset();
  if (multiAsset && multiAsset.size > 0) {
    for (const [assetId, qty] of multiAsset.entries()) {
      if (qty === 0n) continue;
      entries.push({
        pid: Cardano.AssetId.getPolicyId(assetId),
        name: Cardano.AssetId.getAssetName(assetId),
        qty,
      });
    }
  }
  const refScript = out.scriptRef();
  const refOpt = refScript
    ? pdSome(pdBytes(hexToBytes(refScript.hash())))
    : PD_NONE;

  return pdConstr(0, [
    encodeAddressData(out.address()),
    encodeValueData(lovelace, entries, true),
    encodeDatumFromCst(out),
    refOpt,
  ]);
}

function encodeOutputNodeFromMeshUtxo(utxo: UTxO): PlutusDataNode {
  let lovelace = 0n;
  const entries: MultiAssetEntry[] = [];
  for (const a of utxo.output.amount) {
    if (a.unit === "lovelace") {
      lovelace += BigInt(a.quantity);
    } else {
      entries.push({
        pid: a.unit.slice(0, 56),
        name: a.unit.slice(56),
        qty: BigInt(a.quantity),
      });
    }
  }

  let datumNode: PlutusDataNode;
  if (utxo.output.plutusData) {
    const pd = Serialization.PlutusData.fromCbor(
      utxo.output.plutusData as Parameters<typeof Serialization.PlutusData.fromCbor>[0]
    );
    datumNode = pdConstr(2, [plutusDataFromCst(pd)]);
  } else if (utxo.output.dataHash) {
    datumNode = pdConstr(1, [pdBytes(hexToBytes(utxo.output.dataHash))]);
  } else {
    datumNode = pdConstr(0, []);
  }

  const addr = Cardano.Address.fromString(utxo.output.address);
  if (!addr) {
    throw new Error(`Invalid address on resolved UTxO: ${utxo.output.address}`);
  }

  return pdConstr(0, [
    encodeAddressData(addr),
    encodeValueData(lovelace, entries, true),
    datumNode,
    encodeRefScriptOptFromHex(utxo.output.scriptRef),
  ]);
}

interface PrecomputedTxBodyParts {
  baseFee: bigint;
  outputObjects: Serialization.TransactionOutput[];
  inputsSer: Uint8Array;
  mintSer: Uint8Array;
  validitySer: Uint8Array;
  withdrawalsSer: Uint8Array;
  certsSer: Uint8Array;
}

function precomputeTxBodyParts(
  txCborHex: string,
  resolvedInputs: UTxO[],
  network: Network
): PrecomputedTxBodyParts {
  const tx = Serialization.Transaction.fromCbor(
    txCborHex as Serialization.TxCBOR
  );
  const body = tx.body();

  const utxoMap = new Map<string, UTxO>();
  for (const u of resolvedInputs) {
    utxoMap.set(`${u.input.txHash.toLowerCase()}#${u.input.outputIndex}`, u);
  }

  const sortedInputs = [...body.inputs().toCore()].sort((a, b) => {
    const cmp = compareLexBytes(a.txId, b.txId);
    return cmp !== 0 ? cmp : a.index - b.index;
  });

  const inputNodes: PlutusDataNode[] = sortedInputs.map((inp) => {
    const key = `${inp.txId.toLowerCase()}#${inp.index}`;
    const resolved = utxoMap.get(key);
    if (!resolved) {
      throw new Error(
        `Missing resolved UTxO for spent input ${key} in computeTxSigHashFromCbor`
      );
    }
    const outRefNode = pdConstr(0, [
      pdBytes(hexToBytes(inp.txId)),
      pdInt(inp.index),
    ]);
    return pdConstr(0, [outRefNode, encodeOutputNodeFromMeshUtxo(resolved)]);
  });
  const inputsSer = serialisePlutusData(pdList(inputNodes));

  const mintEntries: MultiAssetEntry[] = [];
  const mint = body.mint();
  if (mint && mint.size > 0) {
    for (const [assetId, qty] of mint.entries()) {
      if (qty === 0n) continue;
      mintEntries.push({
        pid: Cardano.AssetId.getPolicyId(assetId),
        name: Cardano.AssetId.getAssetName(assetId),
        qty,
      });
    }
  }
  const mintSer = serialisePlutusData(encodeValueData(0n, mintEntries, false));

  const slotConfig = SLOT_CONFIG_NETWORK[network];
  const slotToPosixMs = (slot: bigint): bigint =>
    BigInt(slotConfig.zeroTime) +
    (slot - BigInt(slotConfig.zeroSlot)) * BigInt(slotConfig.slotLength);

  const validityStart = body.validityStartInterval();
  const loBound =
    validityStart === undefined
      ? pdConstr(0, [pdConstr(0, []), PD_TRUE])
      : pdConstr(0, [
          pdConstr(1, [pdInt(slotToPosixMs(BigInt(validityStart)))]),
          PD_TRUE,
        ]);

  const ttl = body.ttl();
  const hiBound =
    ttl === undefined
      ? pdConstr(0, [pdConstr(2, []), PD_TRUE])
      : pdConstr(0, [
          pdConstr(1, [pdInt(slotToPosixMs(BigInt(ttl)))]),
          PD_FALSE,
        ]);

  const validitySer = serialisePlutusData(pdConstr(0, [loBound, hiBound]));

  const wEntries: Array<{ cred: Cardano.Credential; coin: bigint }> = [];
  const withdrawals = body.withdrawals();
  if (withdrawals && withdrawals.size > 0) {
    for (const [account, coin] of withdrawals.entries()) {
      const cred = Cardano.Address.fromBech32(String(account))
        .asReward()
        ?.getPaymentCredential();
      if (!cred) {
        throw new Error(`Invalid reward account in withdrawals: ${String(account)}`);
      }
      wEntries.push({ cred, coin: BigInt(coin) });
    }
    wEntries.sort((a, b) => {
      const aRank = a.cred.type === Cardano.CredentialType.ScriptHash ? 0 : 1;
      const bRank = b.cred.type === Cardano.CredentialType.ScriptHash ? 0 : 1;
      if (aRank !== bRank) return aRank - bRank;
      return compareLexBytes(a.cred.hash, b.cred.hash);
    });
  }
  const withdrawalsSer = serialisePlutusData(
    pdMap(wEntries.map((e) => [encodeCredentialData(e.cred), pdInt(e.coin)]))
  );

  const certNodes: PlutusDataNode[] = [];
  const certs = body.certs();
  if (certs && certs.size() > 0) {
    for (const cert of certs.values()) {
      certNodes.push(encodeCertificateData(cert));
    }
  }
  const certsSer = serialisePlutusData(pdList(certNodes));

  return {
    baseFee: body.fee(),
    outputObjects: body.outputs(),
    inputsSer,
    mintSer,
    validitySer,
    withdrawalsSer,
    certsSer,
  };
}

function finalizeTxSigHash(
  policyBytes: Uint8Array,
  nonceBytes: Uint8Array,
  fee: bigint,
  parts: PrecomputedTxBodyParts,
  outputsSer: Uint8Array
): Uint8Array {
  const h0 = blake2b(concatBytes(policyBytes, nonceBytes, uint64BE(fee)), {
    dkLen: 32,
  });
  const h1 = blake2b(concatBytes(h0, parts.inputsSer), { dkLen: 32 });
  const h2 = blake2b(concatBytes(h1, outputsSer), { dkLen: 32 });
  const h3 = blake2b(concatBytes(h2, parts.mintSer), { dkLen: 32 });
  const h4 = blake2b(concatBytes(h3, parts.validitySer), { dkLen: 32 });
  const h5 = blake2b(concatBytes(h4, parts.withdrawalsSer), { dkLen: 32 });
  return blake2b(concatBytes(h5, parts.certsSer), { dkLen: 32 });
}

/**
 * Compute the exact 32-byte deterministic transaction signing digest matching
 * Aiken's `prerot/wots.compute_tx_sig_hash(nft_policy_id, nonce, tx)`.
 */
export function computeTxSigHashFromCbor(
  nftPolicyIdHex: string,
  nonce: number,
  txCborHex: string,
  resolvedInputs: UTxO[],
  network: Network = "preprod"
): string {
  const policyBytes = assertHexBytes(nftPolicyIdHex, 28, "nftPolicyId");
  const nonceBytes = uint32BE(nonce);
  const parts = precomputeTxBodyParts(txCborHex, resolvedInputs, network);
  const outputsSer = serialisePlutusData(
    pdList(parts.outputObjects.map((o) => encodeOutputNodeFromCst(o)))
  );
  return bytesToHex(
    finalizeTxSigHash(policyBytes, nonceBytes, parts.baseFee, parts, outputsSer)
  );
}

export interface FeeGrindResult {
  fee: bigint;
  txSigHash: string;
  verifySteps: number;
  attempts: number;
  changeOutputIndex: number;
  didGrind: boolean;
}

/**
 * Grind the transaction fee upward by 1 lovelace at a time (deducting the exact
 * delta from an un-datumed change output to preserve Cardano value balance) until
 * the resulting digest requires `<= maxVerifySteps` (default 405) WOTS+ hash steps on-chain.
 */
export function grindFeeForWotsSteps(params: {
  nftPolicyIdHex: string;
  nonce: number;
  draftTxCborHex: string;
  resolvedInputs: UTxO[];
  network?: Network;
  changeAddress: string;
  minExtraFee?: bigint;
  maxVerifySteps?: number;
  maxAttempts?: number;
  minChangeLovelace?: bigint;
}): FeeGrindResult {
  const network = params.network ?? "preprod";
  const minExtraFee = params.minExtraFee ?? 0n;
  const maxVerifySteps = params.maxVerifySteps ?? DEFAULT_WOTS_MAX_VERIFY_STEPS;
  const maxAttempts = params.maxAttempts ?? 4000;
  const minChangeLovelace = params.minChangeLovelace ?? 1_500_000n;

  const policyBytes = assertHexBytes(params.nftPolicyIdHex, 28, "nftPolicyId");
  const nonceBytes = uint32BE(params.nonce);
  const parts = precomputeTxBodyParts(
    params.draftTxCborHex,
    params.resolvedInputs,
    network
  );

  // Pick the last plain change output matching changeAddress (no inline datum, no scriptRef)
  let changeIdx = -1;
  let baseChangeLovelace = 0n;
  for (let i = parts.outputObjects.length - 1; i >= 0; i -= 1) {
    const out = parts.outputObjects[i]!;
    if (
      out.address().toBech32() === params.changeAddress &&
      !out.datum()?.asInlineData() &&
      !out.scriptRef()
    ) {
      const coin = out.amount().coin();
      if (coin >= minChangeLovelace + minExtraFee + 16n) {
        changeIdx = i;
        baseChangeLovelace = coin;
        break;
      }
    }
  }

  const baseNodes = parts.outputObjects.map((o) => encodeOutputNodeFromCst(o));
  if (changeIdx < 0) {
    const outputsSer = serialisePlutusData(pdList(baseNodes));
    const h = finalizeTxSigHash(
      policyBytes,
      nonceBytes,
      parts.baseFee,
      parts,
      outputsSer
    );
    return {
      fee: parts.baseFee,
      txSigHash: bytesToHex(h),
      verifySteps: computeWotsVerifySteps(h),
      attempts: 0,
      changeOutputIndex: -1,
      didGrind: false,
    };
  }

  const availableSlack = baseChangeLovelace - minChangeLovelace - minExtraFee;
  const cappedAttempts = Number(
    availableSlack < BigInt(maxAttempts) ? availableSlack + 1n : BigInt(maxAttempts)
  );

  let best: FeeGrindResult | undefined;
  const workingNodes = [...baseNodes];
  const changeOut = parts.outputObjects[changeIdx]!;

  for (let i = 0; i < cappedAttempts; i += 1) {
    const delta = minExtraFee + BigInt(i);
    const fee = parts.baseFee + delta;
    workingNodes[changeIdx] = encodeOutputNodeFromCst(
      changeOut,
      baseChangeLovelace - delta
    );
    const outputsSer = serialisePlutusData(pdList(workingNodes));
    const h = finalizeTxSigHash(policyBytes, nonceBytes, fee, parts, outputsSer);
    const steps = computeWotsVerifySteps(h);

    if (!best || steps < best.verifySteps) {
      best = {
        fee,
        txSigHash: bytesToHex(h),
        verifySteps: steps,
        attempts: i + 1,
        changeOutputIndex: changeIdx,
        didGrind: true,
      };
    }
    if (steps <= maxVerifySteps) {
      return best;
    }
  }

  return best!;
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

export function encodeMultisigDatum(datum: MultisigDatumModel): Data {
  return mConStr0([
    datum.version,
    datum.threshold,
    datum.cosigners.map((c) => mConStr0([c.pkRoot.toLowerCase(), c.signerNonce])),
    datum.txNonce,
  ]);
}

export function decodeMultisigDatum(plutusDataCborHex: string): MultisigDatumModel {
  const decoded = deserializeDatum<{
    constructor: number;
    fields: Array<{
      int?: number | bigint;
      list?: Array<{
        constructor: number;
        fields: Array<{ bytes?: string; int?: number | bigint }>;
      }>;
    }>;
  }>(plutusDataCborHex);

  if (
    !decoded ||
    Number(decoded.constructor) !== 0 ||
    !Array.isArray(decoded.fields) ||
    decoded.fields.length !== 4
  ) {
    throw new Error(
      "Invalid MultisigDatum structure: expected Constr 0 with 4 fields"
    );
  }

  const [versionField, thresholdField, cosignersField, txNonceField] =
    decoded.fields;
  if (
    versionField?.int === undefined ||
    thresholdField?.int === undefined ||
    !Array.isArray(cosignersField?.list) ||
    txNonceField?.int === undefined
  ) {
    throw new Error("Invalid MultisigDatum field types");
  }

  const cosigners: CosignerStateModel[] = cosignersField.list.map((entry, idx) => {
    if (
      !entry ||
      Number(entry.constructor) !== 0 ||
      !Array.isArray(entry.fields) ||
      entry.fields.length !== 2
    ) {
      throw new Error(`Invalid CosignerState at index ${idx}`);
    }
    const [pkField, nonceField] = entry.fields;
    if (typeof pkField?.bytes !== "string" || nonceField?.int === undefined) {
      throw new Error(`Invalid CosignerState fields at index ${idx}`);
    }
    const pkRoot = pkField.bytes.toLowerCase();
    if (!/^[0-9a-f]{64}$/.test(pkRoot)) {
      throw new Error(`Invalid pk_root hex length at cosigner[${idx}]`);
    }
    return { pkRoot, signerNonce: Number(nonceField.int) };
  });

  return {
    version: Number(versionField.int),
    threshold: Number(thresholdField.int),
    cosigners,
    txNonce: Number(txNonceField.int),
  };
}

function encodeCosignerApproval(app: CosignerApprovalModel): Data {
  return mConStr0([
    app.signerIndex,
    app.signature.toLowerCase(),
    app.nextPkRoot.toLowerCase(),
  ]);
}

export function encodeMultisigSpendAndRotateRedeemer(
  approvals: CosignerApprovalModel[]
): Data {
  const sorted = [...approvals].sort((a, b) => a.signerIndex - b.signerIndex);
  return mConStr0([sorted.map(encodeCosignerApproval)]);
}

export function encodeMultisigCloseRedeemer(
  approvals: CosignerApprovalModel[]
): Data {
  const sorted = [...approvals].sort((a, b) => a.signerIndex - b.signerIndex);
  return mConStr1([sorted.map(encodeCosignerApproval)]);
}

export function encodeMultisigMigrateRedeemer(
  approvals: CosignerApprovalModel[],
  targetScriptHashHex: string
): Data {
  const sorted = [...approvals].sort((a, b) => a.signerIndex - b.signerIndex);
  return mConStr2([sorted.map(encodeCosignerApproval), targetScriptHashHex.toLowerCase()]);
}
