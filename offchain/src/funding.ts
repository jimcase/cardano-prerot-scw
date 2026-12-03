import type { ISubmitter, UTxO } from "@meshsdk/core";
import type { FundingWallet } from "./types.js";

export function sameOutRef(a: UTxO, b: UTxO): boolean {
  return (
    a.input.txHash === b.input.txHash &&
    a.input.outputIndex === b.input.outputIndex
  );
}

export function getUtxoLovelace(utxo: UTxO): bigint {
  const entry = utxo.output.amount.find((a) => a.unit === "lovelace");
  return entry ? BigInt(entry.quantity) : 0n;
}

export function pickCollateralUtxo(
  utxos: UTxO[],
  minLovelace = 3_000_000n
): UTxO {
  const pureAda = utxos
    .filter(
      (u) =>
        u.output.amount.length === 1 &&
        u.output.amount[0]?.unit === "lovelace" &&
        BigInt(u.output.amount[0].quantity) >= minLovelace
    )
    .sort((a, b) =>
      getUtxoLovelace(a) < getUtxoLovelace(b)
        ? -1
        : getUtxoLovelace(a) > getUtxoLovelace(b)
          ? 1
          : 0
    );
  if (pureAda[0]) return pureAda[0];

  const fallback = [...utxos]
    .filter((u) => getUtxoLovelace(u) >= minLovelace)
    .sort((a, b) =>
      getUtxoLovelace(a) < getUtxoLovelace(b)
        ? -1
        : getUtxoLovelace(a) > getUtxoLovelace(b)
          ? 1
          : 0
    );
  if (!fallback[0]) {
    const minAda = Number(minLovelace) / 1_000_000;
    throw new Error(
      `No suitable collateral UTxO (>= ${minAda} ADA) found in funding wallet`
    );
  }
  return fallback[0];
}

/**
 * Resolve collateral from CIP-30 `wallet.getCollateral()` first if available,
 * falling back to selecting a clean UTxO from `wallet.getUtxos()`.
 */
export async function resolveWalletCollateral(
  wallet: FundingWallet,
  utxos: UTxO[],
  minLovelace = 3_000_000n
): Promise<UTxO> {
  if (wallet.getCollateral) {
    try {
      const explicit = await wallet.getCollateral();
      if (explicit && explicit.length > 0 && explicit[0]) {
        return explicit[0];
      }
    } catch {
      // Fall back to UTxO scan if CIP-30 wallet throws when collateral is unset
    }
  }
  return pickCollateralUtxo(utxos, minLovelace);
}

/**
 * Submit a signed transaction via an explicit `ISubmitter` or fallback to `wallet.submitTx`.
 */
export async function submitSignedTransaction(
  signedTx: string,
  submitter?: ISubmitter,
  wallet?: FundingWallet
): Promise<string> {
  if (submitter) {
    return submitter.submitTx(signedTx);
  }
  if (wallet?.submitTx) {
    return wallet.submitTx(signedTx);
  }
  throw new Error(
    "submit=true requested but neither submitter nor fundingWallet.submitTx is configured"
  );
}
