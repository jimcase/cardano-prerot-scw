import { bytesToHex } from "@noble/hashes/utils";
import {
  deserializeDatum,
  mConStr0,
  mConStr1,
  mConStr2,
  type Data,
} from "@meshsdk/core";
import type { WalletDatumModel } from "./types.js";

export const STATE_TOKEN_NAME_UTF8 = "SCW_STATE";
export const STATE_TOKEN_NAME_HEX = bytesToHex(
  new TextEncoder().encode(STATE_TOKEN_NAME_UTF8)
); // "5343575f5354415445"
export const CURRENT_VERSION = 1;

/**
 * Encode `WalletDatum { version, next_key_digest, nonce }` as Mesh Data (`Constr 0`).
 */
export function encodeWalletDatum(datum: WalletDatumModel): Data {
  return mConStr0([datum.version, datum.nextKeyDigest.toLowerCase(), datum.nonce]);
}

/**
 * Decode on-chain CBOR PlutusData into `WalletDatumModel`.
 */
export function decodeWalletDatum(plutusDataCborHex: string): WalletDatumModel {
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
    throw new Error("Invalid WalletDatum structure: expected Constr 0 with 3 fields");
  }

  const [versionField, digestField, nonceField] = decoded.fields;
  if (
    versionField?.int === undefined ||
    typeof digestField?.bytes !== "string" ||
    nonceField?.int === undefined
  ) {
    throw new Error("Invalid WalletDatum field types");
  }

  const nextKeyDigest = digestField.bytes.toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(nextKeyDigest)) {
    throw new Error(
      `Invalid next_key_digest length in WalletDatum: expected 64 hex chars, got ${nextKeyDigest.length}`
    );
  }

  return {
    version: Number(versionField.int),
    nextKeyDigest,
    nonce: Number(nonceField.int),
  };
}

/** `ThreadNftRedeemer::MintState` */
export function encodeMintStateRedeemer(): Data {
  return mConStr0([]);
}

/** `ThreadNftRedeemer::BurnState` */
export function encodeBurnStateRedeemer(): Data {
  return mConStr1([]);
}

/** `WalletRedeemer::SpendAndRotate { revealed_vkh, new_next_key_digest }` */
export function encodeSpendAndRotateRedeemer(
  revealedVkhHex: string,
  newNextKeyDigestHex: string
): Data {
  return mConStr0([
    revealedVkhHex.toLowerCase(),
    newNextKeyDigestHex.toLowerCase(),
  ]);
}

/** `WalletRedeemer::Close { revealed_vkh }` */
export function encodeCloseRedeemer(revealedVkhHex: string): Data {
  return mConStr1([revealedVkhHex.toLowerCase()]);
}

/** `WalletRedeemer::Migrate { revealed_vkh, target_script_hash }` */
export function encodeMigrateRedeemer(
  revealedVkhHex: string,
  targetScriptHashHex: string
): Data {
  return mConStr2([
    revealedVkhHex.toLowerCase(),
    targetScriptHashHex.toLowerCase(),
  ]);
}
