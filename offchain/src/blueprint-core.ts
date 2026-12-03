import {
  applyCborEncoding,
  applyParamsToScript,
  mConStr0,
  resolveScriptHash,
  serializePlutusScript,
  serializeRewardAddress,
} from "@meshsdk/core";
import { BUNDLED_BLUEPRINT } from "./bundled-blueprint.js";
import type {
  OutputRef,
  PlutusBlueprint,
  PlutusBlueprintValidator,
  WalletInstanceConfig,
} from "./types.js";

function findValidator(
  blueprint: PlutusBlueprint,
  title: string
): PlutusBlueprintValidator {
  const found = blueprint.validators.find((v) => v.title === title);
  if (!found) {
    throw new Error(`Validator "${title}" not found in plutus.json`);
  }
  return found;
}

/**
 * Derive the one-shot Thread NFT minting policy script CBOR & policy ID from a seed UTxO.
 */
export function deriveThreadNftScript(
  utxoRef: OutputRef,
  blueprint: PlutusBlueprint = BUNDLED_BLUEPRINT
): { threadNftScriptCbor: string; nftPolicyId: string } {
  const threadNftCompiled = findValidator(
    blueprint,
    "thread_nft.thread_nft.mint"
  ).compiledCode;

  const threadNftScriptCbor = applyParamsToScript(
    threadNftCompiled,
    [mConStr0([utxoRef.txHash.toLowerCase(), utxoRef.outputIndex])],
    "Mesh"
  );
  const nftPolicyId = resolveScriptHash(threadNftScriptCbor, "V3");
  return { threadNftScriptCbor, nftPolicyId };
}

/**
 * Derive all parameterized Plutus V3 scripts and Cardano addresses for a v1 wallet
 * instance seeded by `utxoRef` (browser-safe via BUNDLED_BLUEPRINT by default).
 */
export function deriveWalletScripts(
  utxoRef: OutputRef,
  networkId: 0 | 1 = 0,
  blueprint: PlutusBlueprint = BUNDLED_BLUEPRINT
): WalletInstanceConfig {
  const { threadNftScriptCbor, nftPolicyId } = deriveThreadNftScript(
    utxoRef,
    blueprint
  );
  const walletCompiled = findValidator(
    blueprint,
    "wallet.wallet.spend"
  ).compiledCode;

  const walletScriptCbor = applyParamsToScript(
    walletCompiled,
    [nftPolicyId],
    "Mesh"
  );
  const walletScriptHash = resolveScriptHash(walletScriptCbor, "V3");

  const { address: walletAddress } = serializePlutusScript(
    { code: walletScriptCbor, version: "V3" },
    walletScriptHash,
    networkId,
    true
  );

  const rewardAddress = serializeRewardAddress(
    walletScriptHash,
    true,
    networkId
  ) as string;

  return {
    networkId,
    utxoRef,
    nftPolicyId,
    walletScriptHash,
    walletAddress,
    rewardAddress,
    threadNftScriptCbor,
    walletScriptCbor,
  };
}

export interface PqWalletScriptConfig {
  networkId: 0 | 1;
  nftPolicyId: string;
  walletScriptHash: string;
  walletAddress: string;
  rewardAddress: string;
  walletScriptCbor: string;
  utxoRef?: OutputRef;
  threadNftScriptCbor?: string;
  refScriptUtxo?: OutputRef;
}

/**
 * Derive the Phase 4 post-quantum `wallet_pq` validator parameterized by an
 * existing Thread NFT `nftPolicyId` so the same Thread NFT can either be minted
 * directly or migrated seamlessly from v1.
 */
export function derivePqWalletScripts(
  nftPolicyId: string,
  networkId: 0 | 1 = 0,
  blueprint: PlutusBlueprint = BUNDLED_BLUEPRINT
): PqWalletScriptConfig {
  const walletPqCompiled = findValidator(
    blueprint,
    "wallet_pq.wallet_pq.spend"
  ).compiledCode;

  const walletScriptCbor = applyParamsToScript(
    walletPqCompiled,
    [nftPolicyId.toLowerCase()],
    "Mesh"
  );
  const walletScriptHash = resolveScriptHash(walletScriptCbor, "V3");

  const { address: walletAddress } = serializePlutusScript(
    { code: walletScriptCbor, version: "V3" },
    walletScriptHash,
    networkId,
    true
  );

  const rewardAddress = serializeRewardAddress(
    walletScriptHash,
    true,
    networkId
  ) as string;

  return {
    networkId,
    nftPolicyId: nftPolicyId.toLowerCase(),
    walletScriptHash,
    walletAddress,
    rewardAddress,
    walletScriptCbor,
  };
}

/**
 * Derive the Phase B On-Chain M-of-N Post-Quantum Multisig (`wallet_multisig_pq`)
 * validator parameterized by a Thread NFT `nftPolicyId`.
 */
export function deriveMultisigPqWalletScripts(
  nftPolicyId: string,
  networkId: 0 | 1 = 0,
  blueprint: PlutusBlueprint = BUNDLED_BLUEPRINT
): PqWalletScriptConfig {
  const compiled = findValidator(
    blueprint,
    "wallet_multisig_pq.wallet_multisig_pq.spend"
  ).compiledCode;

  const walletScriptCbor = applyParamsToScript(
    compiled,
    [nftPolicyId.toLowerCase()],
    "Mesh"
  );
  const walletScriptHash = resolveScriptHash(walletScriptCbor, "V3");

  const { address: walletAddress } = serializePlutusScript(
    { code: walletScriptCbor, version: "V3" },
    walletScriptHash,
    networkId,
    true
  );

  const rewardAddress = serializeRewardAddress(
    walletScriptHash,
    true,
    networkId
  ) as string;

  return {
    networkId,
    nftPolicyId: nftPolicyId.toLowerCase(),
    walletScriptHash,
    walletAddress,
    rewardAddress,
    walletScriptCbor,
  };
}

/**
 * Derive the immutable `ref_lock` script CBOR, hash, and address used in Phase 3/4
 * for permanently locking Reference Script UTxOs on-chain.
 */
export function getRefLockScript(
  networkId: 0 | 1 = 0,
  blueprint: PlutusBlueprint = BUNDLED_BLUEPRINT
): { scriptCbor: string; scriptHash: string; address: string } {
  const refLockCompiled = findValidator(
    blueprint,
    "ref_lock.ref_lock.spend"
  ).compiledCode;
  const scriptCbor = applyCborEncoding(refLockCompiled);
  const scriptHash = resolveScriptHash(scriptCbor, "V3");
  const { address } = serializePlutusScript(
    { code: scriptCbor, version: "V3" },
    undefined,
    networkId,
    false
  );
  return { scriptCbor, scriptHash, address };
}
