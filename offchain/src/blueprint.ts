import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  applyCborEncoding,
  applyParamsToScript,
  mConStr0,
  resolveScriptHash,
  serializePlutusScript,
  serializeRewardAddress,
} from "@meshsdk/core";
import type {
  OutputRef,
  PlutusBlueprint,
  PlutusBlueprintValidator,
  WalletInstanceConfig,
} from "./types.js";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

export function defaultBlueprintPath(): string {
  return path.resolve(__dirname, "../../onchain/plutus.json");
}

export function loadBlueprint(blueprintPath = defaultBlueprintPath()): PlutusBlueprint {
  const raw = fs.readFileSync(blueprintPath, "utf8");
  return JSON.parse(raw) as PlutusBlueprint;
}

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
 * Derive all parameterized Plutus V3 scripts and Cardano addresses for a wallet
 * instance seeded by `utxoRef`.
 */
export function deriveWalletScripts(
  utxoRef: OutputRef,
  networkId: 0 | 1 = 0,
  blueprint: PlutusBlueprint = loadBlueprint()
): WalletInstanceConfig {
  const threadNftCompiled = findValidator(
    blueprint,
    "thread_nft.thread_nft.mint"
  ).compiledCode;
  const walletCompiled = findValidator(
    blueprint,
    "wallet.wallet.spend"
  ).compiledCode;

  // Plutus V3 OutputReference: Constr 0 [transaction_id: ByteArray, output_index: Int]
  const threadNftScriptCbor = applyParamsToScript(
    threadNftCompiled,
    [mConStr0([utxoRef.txHash.toLowerCase(), utxoRef.outputIndex])],
    "Mesh"
  );
  const nftPolicyId = resolveScriptHash(threadNftScriptCbor, "V3");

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
  refScriptUtxo?: OutputRef;
}

/**
 * Derive the Phase 4 post-quantum `wallet_pq` validator parameterized by an
 * existing Thread NFT `nftPolicyId` so the same Thread NFT migrates seamlessly.
 */
export function derivePqWalletScripts(
  nftPolicyId: string,
  networkId: 0 | 1 = 0,
  blueprint: PlutusBlueprint = loadBlueprint()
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
 * Derive the immutable `ref_lock` script CBOR, hash, and address used in Phase 3
 * for permanently locking Reference Script UTxOs on-chain.
 */
export function getRefLockScript(
  networkId: 0 | 1 = 0,
  blueprint: PlutusBlueprint = loadBlueprint()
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
