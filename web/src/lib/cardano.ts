import {
  BlockfrostProvider,
  BrowserWallet,
  MeshTxBuilder,
  serializeRewardAddress,
  type Asset,
  type IFetcher,
  type UTxO,
  type Wallet,
} from "@meshsdk/core";
import {
  STATE_TOKEN_NAME_HEX,
  decodePqWalletDatum,
  derivePqWalletScripts,
  type PqWalletDatumModel,
  type PqWalletScriptConfig,
} from "@cardano-prerot/scw-offchain/browser";
import type { StoredVaultRecord } from "./keystore";

export const DEMO_PREPROD_NFT_POLICY =
  "910fdb30ddc0373233281df50279369efe15a56bff1003d6cdc1245c";

const DEMO_LEGACY_SCRIPT_HASH =
  "6df837fa7bc64b8cc0f2dfd3c59a4d685da1f1033a47ea756defa7f9";

export const DEMO_PREPROD_VAULT_RECORD: StoredVaultRecord = {
  id: "demo-preprod-v2",
  label: "Live Preprod Demo Vault (Read-Only)",
  createdAt: "2026-12-03T10:30:00Z",
  isDemo: true,
  config: {
    ...derivePqWalletScripts(DEMO_PREPROD_NFT_POLICY, 0),
    // Deployed live Preprod v2 address holding singleton Thread NFT 910fdb30... for read-only inspection
    walletScriptHash: DEMO_LEGACY_SCRIPT_HASH,
    walletAddress:
      "addr_test1xpklsdl600ryhrxq7t0a83v6f459mg03qvay06n4dhh607tdlqml577xfwxvpukl60ze5ntgtkslzqe6gl482m005lusalxu6m",
    rewardAddress: serializeRewardAddress(
      DEMO_LEGACY_SCRIPT_HASH,
      true,
      0
    ) as string,
  },
};

export interface NativeAssetBalance {
  unit: string;
  policyId: string;
  assetNameHex: string;
  assetNameDisplay: string;
  quantity: bigint;
}

export interface LiveVaultSnapshot {
  config: PqWalletScriptConfig;
  stateUtxo: UTxO;
  vaultUtxos: UTxO[];
  datum: PqWalletDatumModel;
  totalVaultLovelace: bigint;
  totalStateLovelace: bigint;
  nativeAssets: NativeAssetBalance[];
}

export interface LiveStakingInfo {
  registered: boolean;
  active: boolean;
  poolId: string | null;
  drepId: string | null;
  controlledAmount: bigint;
  withdrawableRewards: bigint;
}

export function cardanoscanTxUrl(txHash: string): string {
  return `https://preprod.cardanoscan.io/transaction/${txHash}`;
}

export function cardanoscanAddressUrl(address: string): string {
  return `https://preprod.cardanoscan.io/address/${address}`;
}

export function formatAda(lovelace: bigint | string | number, decimals = 6): string {
  const v = BigInt(lovelace);
  const whole = v / 1_000_000n;
  const frac = (v % 1_000_000n).toString().padStart(6, "0").slice(0, decimals);
  return decimals > 0 ? `${whole.toLocaleString()}.${frac}` : whole.toLocaleString();
}

export function shortenHash(hash: string, prefix = 10, suffix = 8): string {
  if (hash.length <= prefix + suffix + 3) return hash;
  return `${hash.slice(0, prefix)}...${hash.slice(-suffix)}`;
}

export function hexToAsciiSafe(hex: string): string {
  if (!hex || hex.length % 2 !== 0) return hex;
  let out = "";
  for (let i = 0; i < hex.length; i += 2) {
    const code = Number.parseInt(hex.slice(i, i + 2), 16);
    if (code < 32 || code > 126) return hex;
    out += String.fromCharCode(code);
  }
  return out || "(empty)";
}

export function createPreprodProvider(apiKey: string): BlockfrostProvider {
  const trimmed = apiKey.trim();
  if (!trimmed) {
    throw new Error("Configure a Blockfrost Preprod API key first");
  }
  return new BlockfrostProvider(trimmed);
}

export async function fetchPreprodTipSlot(apiKey: string): Promise<number> {
  const res = await fetch(
    "https://cardano-preprod.blockfrost.io/api/v0/blocks/latest",
    {
      headers: { project_id: apiKey.trim() },
    }
  );
  if (!res.ok) {
    throw new Error(`Blockfrost /blocks/latest failed: HTTP ${res.status}`);
  }
  const json = (await res.json()) as { slot: number };
  return Number(json.slot);
}

export async function inspectVaultOnChain(
  fetcher: IFetcher,
  config: PqWalletScriptConfig
): Promise<LiveVaultSnapshot> {
  const utxos = await fetcher.fetchAddressUTxOs(config.walletAddress);
  const nftUnit = `${config.nftPolicyId.toLowerCase()}${STATE_TOKEN_NAME_HEX}`;

  const stateMatches = utxos.filter((u) =>
    u.output.amount.some(
      (a) => a.unit.toLowerCase() === nftUnit && BigInt(a.quantity) === 1n
    )
  );
  if (stateMatches.length !== 1) {
    throw new Error(
      `Expected 1 Thread NFT State UTxO at ${shortenHash(config.walletAddress)}, found ${stateMatches.length}. If just closed, the Vault has been swept.`
    );
  }

  const stateUtxo = stateMatches[0]!;
  if (!stateUtxo.output.plutusData) {
    throw new Error("State UTxO is missing inline PqWalletDatum");
  }
  const datum = decodePqWalletDatum(stateUtxo.output.plutusData);

  const vaultUtxos = utxos.filter(
    (u) =>
      !(
        u.input.txHash === stateUtxo.input.txHash &&
        u.input.outputIndex === stateUtxo.input.outputIndex
      )
  );

  const getLovelace = (u: UTxO): bigint => {
    const entry = u.output.amount.find((a) => a.unit === "lovelace");
    return entry ? BigInt(entry.quantity) : 0n;
  };

  const totalStateLovelace = getLovelace(stateUtxo);
  const totalVaultLovelace = vaultUtxos.reduce(
    (sum, u) => sum + getLovelace(u),
    0n
  );

  const assetTotals = new Map<string, bigint>();
  for (const u of vaultUtxos) {
    for (const a of u.output.amount) {
      if (a.unit === "lovelace") continue;
      const unit = a.unit.toLowerCase();
      assetTotals.set(unit, (assetTotals.get(unit) ?? 0n) + BigInt(a.quantity));
    }
  }

  const nativeAssets: NativeAssetBalance[] = [...assetTotals.entries()].map(
    ([unit, quantity]) => {
      const policyId = unit.slice(0, 56);
      const assetNameHex = unit.slice(56);
      return {
        unit,
        policyId,
        assetNameHex,
        assetNameDisplay: hexToAsciiSafe(assetNameHex),
        quantity,
      };
    }
  );

  return {
    config,
    stateUtxo,
    vaultUtxos,
    datum,
    totalVaultLovelace,
    totalStateLovelace,
    nativeAssets,
  };
}

export async function getInstalledCip30Wallets(): Promise<Wallet[]> {
  return BrowserWallet.getInstalledWallets();
}

export async function depositToVaultWithCip30(params: {
  wallet: BrowserWallet;
  fetcher: IFetcher;
  vaultAddress: string;
  lovelace: string;
  extraAssets?: Asset[];
}): Promise<string> {
  const utxos = await params.wallet.getUtxos();
  const changeAddress = await params.wallet.getChangeAddress();
  const assets: Asset[] = [
    { unit: "lovelace", quantity: params.lovelace },
    ...(params.extraAssets ?? []),
  ];

  const txBuilder = new MeshTxBuilder({
    fetcher: params.fetcher,
    submitter: params.wallet,
  });
  txBuilder
    .txOut(params.vaultAddress, assets)
    .changeAddress(changeAddress)
    .selectUtxosFrom(utxos);

  const unsignedTx = await txBuilder.complete();
  const signedTx = await params.wallet.signTx(unsignedTx, false);
  return params.wallet.submitTx(signedTx);
}

export async function fetchVaultStakingInfo(
  apiKey: string,
  rewardAddress: string
): Promise<LiveStakingInfo> {
  const res = await fetch(
    `https://cardano-preprod.blockfrost.io/api/v0/accounts/${rewardAddress}`,
    { headers: { project_id: apiKey.trim() } }
  );
  if (res.status === 404) {
    return {
      registered: false,
      active: false,
      poolId: null,
      drepId: null,
      controlledAmount: 0n,
      withdrawableRewards: 0n,
    };
  }
  if (!res.ok) {
    throw new Error(`Blockfrost /accounts failed: HTTP ${res.status}`);
  }
  const json = (await res.json()) as {
    active?: boolean;
    registered?: boolean;
    pool_id?: string | null;
    drep_id?: string | null;
    controlled_amount?: string;
    withdrawable_amount?: string;
  };
  return {
    registered: json.registered ?? true,
    active: Boolean(json.active),
    poolId: json.pool_id ?? null,
    drepId: json.drep_id ?? null,
    controlledAmount: BigInt(json.controlled_amount ?? "0"),
    withdrawableRewards: BigInt(json.withdrawable_amount ?? "0"),
  };
}

export async function fetchPreprodPools(apiKey: string): Promise<string[]> {
  const res = await fetch(
    "https://cardano-preprod.blockfrost.io/api/v0/pools?count=6",
    { headers: { project_id: apiKey.trim() } }
  );
  if (!res.ok) {
    throw new Error(`Blockfrost /pools failed: HTTP ${res.status}`);
  }
  return (await res.json()) as string[];
}

export interface CollateralStatus {
  ok: boolean;
  source: "cip30" | "utxo" | "none";
  lovelace: bigint;
  message: string;
}

export async function checkCip30Collateral(
  wallet: BrowserWallet
): Promise<CollateralStatus> {
  try {
    const explicit = await wallet.getCollateral();
    if (explicit && explicit.length > 0 && explicit[0]) {
      const amt = BigInt(
        explicit[0].output.amount.find((a) => a.unit === "lovelace")?.quantity ??
          "0"
      );
      if (amt >= 5_000_000n) {
        return {
          ok: true,
          source: "cip30",
          lovelace: amt,
          message: `CIP-30 collateral ready (${formatAda(amt, 2)} tADA)`,
        };
      }
    }
  } catch {
    // Fall back to UTxO scan below
  }

  try {
    const utxos = await wallet.getUtxos();
    const candidate = utxos.find((u) => {
      const amt = BigInt(
        u.output.amount.find((a) => a.unit === "lovelace")?.quantity ?? "0"
      );
      return amt >= 5_000_000n;
    });
    if (candidate) {
      const amt = BigInt(
        candidate.output.amount.find((a) => a.unit === "lovelace")?.quantity ??
          "0"
      );
      return {
        ok: true,
        source: "utxo",
        lovelace: amt,
        message: `Fallback collateral UTxO found (${formatAda(amt, 2)} tADA)`,
      };
    }
  } catch {
    // No UTxOs readable
  }

  return {
    ok: false,
    source: "none",
    lovelace: 0n,
    message:
      "No >= 5 tADA collateral UTxO found in connected wallet. Set collateral in Lace/Eternl settings or fund >= 5 tADA.",
  };
}

export function formatWalletError(err: unknown): string {
  const raw = err instanceof Error ? err.message : String(err);
  const lower = raw.toLowerCase();

  if (lower.includes("no suitable collateral") || lower.includes("collateral")) {
    return "Missing >= 5 tADA Plutus collateral UTxO in your connected CIP-30 wallet. Configure collateral in Lace/Eternl or ensure you hold a clean 5+ tADA UTxO.";
  }
  if (lower.includes("all inputs are spent") || lower.includes("badinputsutxo")) {
    return "Selected State/Vault UTxO was already spent or Blockfrost is still indexing the previous block. Wait ~20s for confirmation and click Sync before retrying (never reuse a spent WOTS+ nonce).";
  }
  if (lower.includes("user declined") || lower.includes("rejected")) {
    return "Signature request cancelled in browser wallet.";
  }
  if (lower.includes("403") || lower.includes("invalid project token")) {
    return "Blockfrost API key rejected (HTTP 403). Check your Preprod project ID in Settings.";
  }
  return raw;
}
