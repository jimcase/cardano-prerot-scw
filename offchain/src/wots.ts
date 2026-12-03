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
} from "@meshsdk/core";
import { Cardano, Serialization } from "@meshsdk/core-cst";
import * as bip39 from "bip39";

export const WOTS_SIG_LENGTH = 2144;
export const WOTS_CHAINS = 67;
export const PQ_VERSION = 2;
export const MULTISIG_PQ_VERSION = 3;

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

function encodeCredential(cred: Cardano.Credential): Uint8Array {
  const typeByte = cred.type === Cardano.CredentialType.KeyHash ? 0 : 1;
  return concatBytes(Uint8Array.of(typeByte), hexToBytes(cred.hash));
}

function encodeDRep(drep: Cardano.DelegateRepresentative): Uint8Array {
  if ("hash" in drep && "type" in drep) {
    return concatBytes(Uint8Array.of(0), encodeCredential(drep));
  }
  if (drep.__typename === "AlwaysAbstain") {
    return Uint8Array.of(1);
  }
  if (drep.__typename === "AlwaysNoConfidence") {
    return Uint8Array.of(2);
  }
  throw new Error(`Unsupported DRep shape in WOTS+ tx hash: ${JSON.stringify(drep)}`);
}

function encodePoolDelegate(poolId: Cardano.PoolId): Uint8Array {
  return concatBytes(
    Uint8Array.of(0),
    hexToBytes(Cardano.PoolId.toKeyHash(poolId).toString())
  );
}

function encodeCertificate(cert: Serialization.Certificate): Uint8Array {
  const core = cert.toCore();
  switch (core.__typename) {
    case Cardano.CertificateType.StakeRegistration:
    case Cardano.CertificateType.Registration:
      return concatBytes(
        Uint8Array.of(0),
        encodeCredential(core.stakeCredential)
      );
    case Cardano.CertificateType.StakeDeregistration:
    case Cardano.CertificateType.Unregistration:
      return concatBytes(
        Uint8Array.of(1),
        encodeCredential(core.stakeCredential)
      );
    case Cardano.CertificateType.StakeDelegation:
      return concatBytes(
        Uint8Array.of(2),
        encodeCredential(core.stakeCredential),
        encodePoolDelegate(core.poolId)
      );
    case Cardano.CertificateType.VoteDelegation:
      return concatBytes(
        Uint8Array.of(2),
        encodeCredential(core.stakeCredential),
        Uint8Array.of(1),
        encodeDRep(core.dRep)
      );
    case Cardano.CertificateType.StakeVoteDelegation:
      return concatBytes(
        Uint8Array.of(2),
        encodeCredential(core.stakeCredential),
        Uint8Array.of(2),
        hexToBytes(Cardano.PoolId.toKeyHash(core.poolId).toString()),
        encodeDRep(core.dRep)
      );
    case Cardano.CertificateType.StakeRegistrationDelegation:
      return concatBytes(
        Uint8Array.of(3),
        encodeCredential(core.stakeCredential),
        encodePoolDelegate(core.poolId),
        uint64BE(BigInt(core.deposit))
      );
    case Cardano.CertificateType.VoteRegistrationDelegation:
      return concatBytes(
        Uint8Array.of(3),
        encodeCredential(core.stakeCredential),
        Uint8Array.of(1),
        encodeDRep(core.dRep),
        uint64BE(BigInt(core.deposit))
      );
    case Cardano.CertificateType.StakeVoteRegistrationDelegation:
      return concatBytes(
        Uint8Array.of(3),
        encodeCredential(core.stakeCredential),
        Uint8Array.of(2),
        hexToBytes(Cardano.PoolId.toKeyHash(core.poolId).toString()),
        encodeDRep(core.dRep),
        uint64BE(BigInt(core.deposit))
      );
    default:
      throw new Error(
        `Unsupported certificate type in WOTS+ computeTxSigHashFromCbor: ${core.__typename}`
      );
  }
}

function encodeOutputCredentials(addr: Cardano.Address): Uint8Array {
  const props = addr.getProps();
  const pay = props.paymentPart;
  if (!pay) {
    throw new Error("Bootstrap/Byron addresses are not supported by WOTS+ tx hash");
  }
  const payBytes = encodeCredential(pay);

  let stakeBytes: Uint8Array;
  if (props.delegationPart) {
    stakeBytes = concatBytes(
      Uint8Array.of(1),
      encodeCredential(props.delegationPart)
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
  txCborHex: string,
  network: Network = "preprod"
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
  const initAssetsAcc = blake2b(UTF8.encode("ASSETS"), { dkLen: 32 });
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

  // Validity range: slot bounds converted to POSIX ms matching Plutus V3 ValidityRange
  const slotConfig = SLOT_CONFIG_NETWORK[network];
  const slotToPosixMs = (slot: bigint): bigint =>
    BigInt(slotConfig.zeroTime) +
    (slot - BigInt(slotConfig.zeroSlot)) * BigInt(slotConfig.slotLength);

  const validityStart = body.validityStartInterval();
  const loBytes =
    validityStart === undefined
      ? Uint8Array.of(0)
      : concatBytes(
          Uint8Array.of(1),
          uint64BE(slotToPosixMs(BigInt(validityStart)))
        );

  const ttl = body.ttl();
  const hiBytes =
    ttl === undefined
      ? Uint8Array.of(0)
      : concatBytes(Uint8Array.of(1), uint64BE(slotToPosixMs(BigInt(ttl))));

  h = blake2b(concatBytes(h, loBytes, hiBytes), { dkLen: 32 });

  // Withdrawals sorted in Plutus V3 Ord Credential order: Script before VerificationKey, then hash
  const withdrawals = body.withdrawals();
  if (withdrawals && withdrawals.size > 0) {
    const entries: Array<{ cred: Cardano.Credential; coin: bigint }> = [];
    for (const [account, coin] of withdrawals.entries()) {
      const cred = Cardano.Address.fromBech32(String(account))
        .asReward()
        ?.getPaymentCredential();
      if (!cred) {
        throw new Error(`Invalid reward account in withdrawals: ${String(account)}`);
      }
      entries.push({ cred, coin: BigInt(coin) });
    }
    entries.sort((a, b) => {
      const aRank = a.cred.type === Cardano.CredentialType.ScriptHash ? 0 : 1;
      const bRank = b.cred.type === Cardano.CredentialType.ScriptHash ? 0 : 1;
      if (aRank !== bRank) return aRank - bRank;
      return compareLexBytes(a.cred.hash, b.cred.hash);
    });
    for (const item of entries) {
      h = blake2b(
        concatBytes(h, encodeCredential(item.cred), uint64BE(item.coin)),
        { dkLen: 32 }
      );
    }
  }

  // Certificates in exact tx body order
  const certs = body.certs();
  if (certs && certs.size() > 0) {
    for (const cert of certs.values()) {
      const certBytes = encodeCertificate(cert);
      h = blake2b(concatBytes(h, certBytes), { dkLen: 32 });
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
