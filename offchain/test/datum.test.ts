import { describe, expect, it } from "vitest";
import { serializeData } from "@meshsdk/core";
import {
  CURRENT_VERSION,
  STATE_TOKEN_NAME_HEX,
  decodeWalletDatum,
  encodeBurnStateRedeemer,
  encodeCloseRedeemer,
  encodeMigrateRedeemer,
  encodeMintStateRedeemer,
  encodeSpendAndRotateRedeemer,
  encodeWalletDatum,
} from "../src/datum.js";

describe("Datum & Redeemer Codecs", () => {
  it("encodes SCW_STATE token name hex accurately", () => {
    expect(STATE_TOKEN_NAME_HEX).toBe("5343575f5354415445");
  });

  it("round-trips WalletDatum through CBOR serialization", () => {
    const original = {
      version: CURRENT_VERSION,
      nextKeyDigest:
        "b02675e6b153e3c377cd9768b5246e1af2ffa4ac2ec8434f5ed38784eb2ae77f",
      nonce: 42,
    };

    const meshData = encodeWalletDatum(original);
    const cborHex = serializeData(meshData, "Mesh");
    const decoded = decodeWalletDatum(cborHex);

    expect(decoded).toEqual(original);
  });

  it("serializes ThreadNftRedeemer and WalletRedeemer constructors cleanly", () => {
    const vkh = "00112233445566778899aabbccddeeff00112233445566778899aabb";
    const digest =
      "b02675e6b153e3c377cd9768b5246e1af2ffa4ac2ec8434f5ed38784eb2ae77f";
    const targetHash = "22".repeat(28);

    expect(serializeData(encodeMintStateRedeemer(), "Mesh")).toBeTruthy();
    expect(serializeData(encodeBurnStateRedeemer(), "Mesh")).toBeTruthy();
    expect(
      serializeData(encodeSpendAndRotateRedeemer(vkh, digest), "Mesh")
    ).toBeTruthy();
    expect(serializeData(encodeCloseRedeemer(vkh), "Mesh")).toBeTruthy();
    expect(
      serializeData(encodeMigrateRedeemer(vkh, targetHash), "Mesh")
    ).toBeTruthy();
  });
});
