import type {
  Asset,
  Budget,
  IEvaluator,
  IFetcher,
  ISubmitter,
  Network,
  UTxO,
} from "@meshsdk/core";

/** Minimal CIP-30 / MeshWallet interface used for funding, collateral, and optional submission. */
export interface FundingWallet {
  getUtxos(): Promise<UTxO[]>;
  getChangeAddress(): Promise<string>;
  signTx(unsignedTx: string, partialSign?: boolean): Promise<string>;
  getCollateral?(): Promise<UTxO[]>;
  submitTx?(signedTx: string): Promise<string>;
}

export type NetworkName = "preprod" | "preview" | "mainnet";

export interface OutputRef {
  txHash: string;
  outputIndex: number;
}

export interface WalletDatumModel {
  version: number;
  nextKeyDigest: string;
  nonce: number;
}

export interface DerivedPreRotKey {
  index: number;
  path: string;
  publicKeyHex: string;
  vkhHex: string;
  nextKeyDigestHex: string;
  sign: (messageHex: string) => Promise<string>;
}

export interface WalletInstanceConfig {
  networkId: 0 | 1;
  utxoRef: OutputRef;
  nftPolicyId: string;
  walletScriptHash: string;
  walletAddress: string;
  rewardAddress: string;
  threadNftScriptCbor: string;
  walletScriptCbor: string;
  refScriptUtxo?: OutputRef;
}

export interface PaymentOutput {
  address: string;
  assets: Asset[];
}

export interface SyncedWalletState {
  stateUtxo: UTxO;
  vaultUtxos: UTxO[];
  datum: WalletDatumModel;
  currentIndex: number;
  totalVaultLovelace: bigint;
}

export interface TxBuildResult {
  unsignedTx: string;
  signedTx?: string;
  txHash?: string;
}

export interface InitWalletResult extends TxBuildResult {
  config: WalletInstanceConfig;
  initialKey: DerivedPreRotKey;
}

export interface DeployRefScriptResult extends TxBuildResult {
  lockAddress: string;
  refScriptUtxo?: OutputRef;
}

export interface RecoveryResult {
  syncedState: SyncedWalletState;
  recoveredKey: DerivedPreRotKey;
}

export interface PreRotWalletOptions {
  fetcher: IFetcher;
  submitter?: ISubmitter;
  evaluator?: IEvaluator;
  /** Run Plutus script evaluation 100% locally via Scalus to avoid leaking tx bodies before private submit. */
  useLocalEvaluator?: boolean;
  network?: Network;
  fundingWallet?: FundingWallet;
  defaultExUnits?: Budget;
  submit?: boolean;
}

export interface TxActionOptions {
  fundingWallet?: FundingWallet;
  collateralUtxo?: UTxO;
  feeUtxos?: UTxO[];
  changeAddress?: string;
  /** Optional lower validity slot boundary. */
  invalidBefore?: number;
  /** Optional TTL slot boundary (recommended when submitting to private SPO mempools). */
  invalidHereafter?: number;
  /** Optional staking reward withdrawal amount in lovelace (must match reward account balance). */
  withdrawLovelace?: string;
  /** Optional upper bound on on-chain WOTS+ verification hash steps (defaults to 405 via fee-grinding). */
  maxVerifySteps?: number;
  exUnits?: {
    spend?: Budget;
    withdraw?: Budget;
    mint?: Budget;
    cert?: Budget;
  };
  submit?: boolean;
}

export interface PlutusBlueprintValidator {
  title: string;
  compiledCode: string;
  hash: string;
}

export interface PlutusBlueprint {
  preamble: {
    title: string;
    version: string;
    plutusVersion: string;
  };
  validators: PlutusBlueprintValidator[];
}
