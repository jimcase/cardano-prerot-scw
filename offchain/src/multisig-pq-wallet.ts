import {
  MeshTxBuilder,
  mConStr0,
  type Asset,
  type Budget,
  type DRep,
  type Data,
  type IEvaluator,
  type IFetcher,
  type ISubmitter,
  type Network,
  type UTxO,
} from "@meshsdk/core";
import { Serialization } from "@meshsdk/core-cst";
import { BUNDLED_BLUEPRINT } from "./bundled-blueprint.js";
import {
  deriveMultisigPqWalletScripts,
  deriveThreadNftScript,
  getRefLockScript,
  type PqWalletScriptConfig,
} from "./blueprint-core.js";
import {
  STATE_TOKEN_NAME_HEX,
  encodeBurnStateRedeemer,
  encodeMintStateRedeemer,
} from "./datum.js";
import { createLocalEvaluator } from "./evaluator.js";
import {
  getUtxoLovelace as getLovelace,
  resolveWalletCollateral,
  sameOutRef,
  submitSignedTransaction,
} from "./funding.js";
import { PqPreRotWallet, createFixedBudgetEvaluator, type FixedBudgets } from "./pq-wallet.js";
import {
  DEFAULT_WOTS_MAX_VERIFY_STEPS,
  MULTISIG_PQ_VERSION,
  WOTS_SIG_LENGTH,
  WotsKeyManager,
  computeTxSigHashFromCbor,
  computeWotsVerifySteps,
  decodeMultisigDatum,
  encodeMultisigCloseRedeemer,
  encodeMultisigDatum,
  encodeMultisigSpendAndRotateRedeemer,
  grindFeeForWotsSteps,
  verifyMultisigWotsSignature,
  type CosignerApprovalModel,
  type CosignerStateModel,
  type DerivedMultisigWotsKey,
  type MultisigDatumModel,
} from "./wots.js";
import type {
  FundingWallet,
  OutputRef,
  PaymentOutput,
  PlutusBlueprint,
  TxActionOptions,
  TxBuildResult,
} from "./types.js";

const DEFAULT_MSIG_SPEND_BUDGET: Budget = { mem: 65_000, steps: 25_000_000 };
const DEFAULT_MSIG_MINT_BUDGET: Budget = { mem: 180_000, steps: 65_000_000 };
const DEFAULT_MSIG_CERT_BUDGET: Budget = { mem: 65_000, steps: 25_000_000 };
const DEFAULT_MSIG_STATE_LOVELACE = "2500000";
const DEFAULT_MSIG_REF_SCRIPT_LOVELACE = "40000000";

export const ENVELOPE_FORMAT_V1 = "cardano-pq-multisig-envelope-v1";

export function computeMultisigRewardBudget(signerCount: number): Budget {
  const m = Math.max(1, Math.min(5, Math.floor(signerCount)));
  return {
    mem: 500_000 + m * 2_200_000,
    steps: 200_000_000 + m * 750_000_000,
  };
}

function assetUnit(policyId: string, assetNameHex: string): string {
  return `${policyId.toLowerCase()}${assetNameHex.toLowerCase()}`;
}

function hasThreadNft(utxo: UTxO, nftPolicyId: string): boolean {
  const unit = assetUnit(nftPolicyId, STATE_TOKEN_NAME_HEX);
  return utxo.output.amount.some(
    (a) => a.unit.toLowerCase() === unit && BigInt(a.quantity) === 1n
  );
}

function selectVaultUtxosForOutputs(
  vaultUtxos: UTxO[],
  outputs: PaymentOutput[],
  feeBufferLovelace = 5_000_000n
): UTxO[] {
  const required = new Map<string, bigint>();
  for (const out of outputs) {
    for (const a of out.assets) {
      const unit = a.unit.toLowerCase();
      required.set(unit, (required.get(unit) ?? 0n) + BigInt(a.quantity));
    }
  }
  required.set("lovelace", (required.get("lovelace") ?? 0n) + feeBufferLovelace);

  const accumulated = new Map<string, bigint>();
  const selected: UTxO[] = [];
  const sorted = [...vaultUtxos].sort((a, b) =>
    getLovelace(b) > getLovelace(a) ? 1 : getLovelace(b) < getLovelace(a) ? -1 : 0
  );

  const satisfied = () => {
    for (const [u, need] of required.entries()) {
      if ((accumulated.get(u) ?? 0n) < need) return false;
    }
    return true;
  };

  for (const utxo of sorted) {
    if (satisfied()) break;
    selected.push(utxo);
    for (const a of utxo.output.amount) {
      const u = a.unit.toLowerCase();
      accumulated.set(u, (accumulated.get(u) ?? 0n) + BigInt(a.quantity));
    }
  }
  if (!satisfied()) {
    throw new Error(
      "Insufficient Multisig PQ Vault UTxOs to cover outputs and fee buffer"
    );
  }
  return selected;
}

export type MultisigProposalAction =
  | { type: "spend"; outputs: PaymentOutput[] }
  | {
      type: "delegate";
      poolId: string;
      drep: DRep;
      skipVoteDelegation?: boolean;
    }
  | {
      type: "claimRewards";
      rewardsLovelace: string;
      destinationAddress?: string;
    }
  | {
      type: "close";
      destinationAddress: string;
      threadNftScriptCbor?: string;
    };

export interface CosignerCommitment {
  signerIndex: number;
  nextPkRoot: string;
}

export interface MultisigEnvelopeV1 {
  format: typeof ENVELOPE_FORMAT_V1;
  proposalId: string;
  stage: "commit" | "sign";
  createdAt: string;
  network: Network;
  config: PqWalletScriptConfig;
  threshold: number;
  txNonce: number;
  cosignersSnapshot: CosignerStateModel[];
  action: MultisigProposalAction;
  invalidBefore?: number;
  invalidHereafter?: number;
  commitments: CosignerCommitment[];
  approvals: CosignerApprovalModel[];
  selectedInputRefs?: OutputRef[];
  resolvedInputs?: UTxO[];
  changeAddress?: string;
  frozenFee?: string;
  frozenBudgets?: FixedBudgets;
  draftTxCbor?: string;
  txSigHash?: string;
  verifySteps?: number;
}

export interface MultisigSyncedState {
  stateUtxo: UTxO;
  vaultUtxos: UTxO[];
  datum: MultisigDatumModel;
  totalVaultLovelace: bigint;
}

export interface MultisigWalletOptions {
  fetcher: IFetcher;
  submitter?: ISubmitter;
  evaluator?: IEvaluator;
  useLocalEvaluator?: boolean;
  network?: Network;
  fundingWallet?: FundingWallet;
  submit?: boolean;
}

export interface InitMultisigVaultParams {
  threshold: number;
  initialCosigners: Array<{ pkRootHex: string; signerNonce?: number }>;
  fundingWallet: FundingWallet;
  fetcher: IFetcher;
  submitter?: ISubmitter;
  evaluator?: IEvaluator;
  useLocalEvaluator?: boolean;
  network?: Network;
  networkId?: 0 | 1;
  seedUtxo?: UTxO;
  stateLovelace?: string;
  initialVaultLovelace?: string;
  deployRefScript?: boolean;
  refScriptMode?: "immutable" | "owner";
  refScriptLovelace?: string;
  registerStake?: boolean;
  blueprint?: PlutusBlueprint;
  exUnits?: { mint?: Budget; cert?: Budget };
  submit?: boolean;
}

export interface InitMultisigVaultResult extends TxBuildResult {
  config: PqWalletScriptConfig;
  datum: MultisigDatumModel;
  lockAddress?: string;
}

export interface MigrateFromSingleSigParams {
  singleSigWallet: PqPreRotWallet;
  threshold: number;
  initialCosigners: Array<{ pkRootHex: string; signerNonce?: number }>;
  fundingWallet?: FundingWallet;
  fetcher: IFetcher;
  submitter?: ISubmitter;
  evaluator?: IEvaluator;
  useLocalEvaluator?: boolean;
  network?: Network;
  networkId?: 0 | 1;
  deployRefScript?: boolean;
  refScriptMode?: "immutable" | "owner";
  refScriptLovelace?: string;
  registerStake?: boolean;
  blueprint?: PlutusBlueprint;
  submit?: boolean;
}

export interface MigrateFromSingleSigResult {
  config: PqWalletScriptConfig;
  datum: MultisigDatumModel;
  setupTx?: TxBuildResult;
  migrateTx: TxBuildResult;
}

function randomProposalId(): string {
  const bytes = new Uint8Array(8);
  crypto.getRandomValues(bytes);
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

/**
 * Derive all initial CosignerState entries and Multisig config given a known Thread NFT `nftPolicyId`.
 * Cosigners can share their `(signerIndex, pkRootHex)` independently from 24-word seeds without revealing mnemonics.
 */
export function buildInitialCosignerStates(
  cosignerKeys: Array<{ pkRootHex: string; signerNonce?: number }>,
  threshold: number
): CosignerStateModel[] {
  if (cosignerKeys.length < 1 || cosignerKeys.length > 5) {
    throw new Error(
      `Multisig requires 1..5 cosigners, got ${cosignerKeys.length}`
    );
  }
  if (!Number.isInteger(threshold) || threshold < 1 || threshold > cosignerKeys.length) {
    throw new Error(
      `Invalid multisig threshold ${threshold} for ${cosignerKeys.length} cosigners`
    );
  }
  return cosignerKeys.map((c, idx) => {
    const clean = c.pkRootHex.trim().toLowerCase();
    if (!/^[0-9a-f]{64}$/.test(clean)) {
      throw new Error(`Invalid 32-byte pkRootHex at cosigner[${idx}]`);
    }
    return { pkRoot: clean, signerNonce: c.signerNonce ?? 0 };
  });
}

/**
 * Off-chain controller & 2-stage `.pqtx` coordinator for the On-Chain M-of-N
 * Post-Quantum Multisig Smart Contract Wallet (`wallet_multisig_pq` v3).
 */
export class MultisigPqWallet {
  public readonly config: PqWalletScriptConfig;
  private readonly fetcher: IFetcher;
  private readonly submitter?: ISubmitter;
  private readonly preflightEvaluator?: IEvaluator;
  private readonly network: Network;
  private readonly fundingWallet?: FundingWallet;
  private readonly autoSubmit: boolean;

  constructor(config: PqWalletScriptConfig, options: MultisigWalletOptions) {
    this.config = config;
    this.fetcher = options.fetcher;
    this.submitter = options.submitter;
    this.network = options.network ?? "preprod";
    this.preflightEvaluator =
      options.evaluator ??
      (options.useLocalEvaluator
        ? createLocalEvaluator(options.fetcher, this.network)
        : undefined);
    this.fundingWallet = options.fundingWallet;
    this.autoSubmit = options.submit ?? false;
  }

  /**
   * 1-tx Safe deployment of a brand-new M-of-N Post-Quantum Multisig Vault.
   * Because the seed UTxO determines `nftPolicyId` before cosigner roots can be derived,
   * callers either supply explicit `seedUtxo` so cosigners precompute roots for that `nftPolicyId`,
   * OR use a factory helper (`deriveThreadNftScript(seedUtxo)` -> collect roots -> `initMultisigVault`).
   */
  static async initMultisigVault(
    params: InitMultisigVaultParams
  ): Promise<InitMultisigVaultResult> {
    const networkId = params.networkId ?? 0;
    const blueprint = params.blueprint ?? BUNDLED_BLUEPRINT;
    const fundingUtxos = await params.fundingWallet.getUtxos();
    if (fundingUtxos.length === 0) {
      throw new Error("Funding wallet has no UTxOs to seed the Thread NFT");
    }

    const collateralUtxo = await resolveWalletCollateral(
      params.fundingWallet,
      fundingUtxos,
      5_000_000n
    );
    const nonCollateral = fundingUtxos.filter(
      (u) => !sameOutRef(u, collateralUtxo)
    );
    const selectableUtxos =
      nonCollateral.length > 0 ? nonCollateral : fundingUtxos;

    const seedUtxo =
      params.seedUtxo ??
      selectableUtxos.find((u) => getLovelace(u) >= 50_000_000n) ??
      selectableUtxos[0]!;
    const utxoRef: OutputRef = {
      txHash: seedUtxo.input.txHash,
      outputIndex: seedUtxo.input.outputIndex,
    };

    const { threadNftScriptCbor, nftPolicyId } = deriveThreadNftScript(
      utxoRef,
      blueprint
    );
    const baseConfig = deriveMultisigPqWalletScripts(
      nftPolicyId,
      networkId,
      blueprint
    );
    const cosigners = buildInitialCosignerStates(
      params.initialCosigners,
      params.threshold
    );
    const datumModel: MultisigDatumModel = {
      version: MULTISIG_PQ_VERSION,
      threshold: params.threshold,
      cosigners,
      txNonce: 0,
    };

    const changeAddress = await params.fundingWallet.getChangeAddress();
    const stateLovelace = params.stateLovelace ?? DEFAULT_MSIG_STATE_LOVELACE;
    const deployRef = params.deployRefScript ?? true;
    const refMode = params.refScriptMode ?? "immutable";
    const lockAddress = deployRef
      ? refMode === "owner"
        ? changeAddress
        : getRefLockScript(networkId, blueprint).address
      : undefined;

    const evaluator =
      params.evaluator ??
      (params.useLocalEvaluator
        ? createLocalEvaluator(
            params.fetcher,
            params.network ?? (networkId === 0 ? "preprod" : "mainnet")
          )
        : undefined);

    const txBuilder = new MeshTxBuilder({
      fetcher: params.fetcher,
      submitter: params.submitter,
      evaluator,
    });

    txBuilder.txIn(
      seedUtxo.input.txHash,
      seedUtxo.input.outputIndex,
      seedUtxo.output.amount,
      seedUtxo.output.address
    );

    txBuilder
      .mintPlutusScriptV3()
      .mint("1", nftPolicyId, STATE_TOKEN_NAME_HEX)
      .mintingScript(threadNftScriptCbor)
      .mintRedeemerValue(encodeMintStateRedeemer(), "Mesh", params.exUnits?.mint);

    if (params.registerStake ?? true) {
      txBuilder
        .registerStakeCertificate(baseConfig.rewardAddress)
        .certificateScript(baseConfig.walletScriptCbor, "V3")
        .certificateRedeemerValue(mConStr0([]), "Mesh", params.exUnits?.cert);
    }

    if (deployRef && lockAddress) {
      txBuilder
        .txOut(lockAddress, [
          {
            unit: "lovelace",
            quantity: params.refScriptLovelace ?? DEFAULT_MSIG_REF_SCRIPT_LOVELACE,
          },
        ])
        .txOutReferenceScript(baseConfig.walletScriptCbor, "V3");
    }

    const nftUnit = assetUnit(nftPolicyId, STATE_TOKEN_NAME_HEX);
    txBuilder
      .txOut(baseConfig.walletAddress, [
        { unit: "lovelace", quantity: stateLovelace },
        { unit: nftUnit, quantity: "1" },
      ])
      .txOutInlineDatumValue(encodeMultisigDatum(datumModel));

    if (params.initialVaultLovelace && BigInt(params.initialVaultLovelace) > 0n) {
      txBuilder.txOut(baseConfig.walletAddress, [
        { unit: "lovelace", quantity: params.initialVaultLovelace },
      ]);
    }

    const remainingFeeUtxos = selectableUtxos.filter(
      (u) => !sameOutRef(u, seedUtxo)
    );
    if (remainingFeeUtxos.length > 0) {
      txBuilder.selectUtxosFrom(remainingFeeUtxos);
    }

    txBuilder
      .txInCollateral(
        collateralUtxo.input.txHash,
        collateralUtxo.input.outputIndex,
        collateralUtxo.output.amount,
        collateralUtxo.output.address
      )
      .changeAddress(changeAddress);

    const unsignedTx = await txBuilder.complete();
    const signedTx = await params.fundingWallet.signTx(unsignedTx, false);

    let txHash: string | undefined;
    if (params.submit) {
      txHash = await submitSignedTransaction(
        signedTx,
        params.submitter,
        params.fundingWallet
      );
    }

    const config: PqWalletScriptConfig = {
      ...baseConfig,
      utxoRef,
      threadNftScriptCbor,
      ...(txHash && deployRef ? { refScriptUtxo: { txHash, outputIndex: 0 } } : {}),
    };

    return {
      unsignedTx,
      signedTx,
      txHash,
      config,
      datum: datumModel,
      lockAddress,
    };
  }

  /**
   * Atomically migrate an active single-sig v2 `wallet_pq` Vault into a v3 M-of-N
   * `wallet_multisig_pq` Vault, preserving the exact same Thread NFT Policy ID.
   */
  static async migrateFromSingleSig(
    params: MigrateFromSingleSigParams
  ): Promise<MigrateFromSingleSigResult> {
    const networkId =
      params.networkId ?? params.singleSigWallet.config.networkId ?? 0;
    const blueprint = params.blueprint ?? BUNDLED_BLUEPRINT;
    const nftPolicyId = params.singleSigWallet.config.nftPolicyId;
    const baseConfig = deriveMultisigPqWalletScripts(
      nftPolicyId,
      networkId,
      blueprint
    );

    const cosigners = buildInitialCosignerStates(
      params.initialCosigners,
      params.threshold
    );
    const datum: MultisigDatumModel = {
      version: MULTISIG_PQ_VERSION,
      threshold: params.threshold,
      cosigners,
      txNonce: 0,
    };

    const wallet = params.fundingWallet;
    let setupTx: TxBuildResult | undefined;
    let refScriptUtxo: OutputRef | undefined;

    const deployRef = params.deployRefScript ?? false;
    const registerStake = params.registerStake ?? false;
    if ((deployRef || registerStake) && wallet) {
      const utxos = await wallet.getUtxos();
      const collateralUtxo = await resolveWalletCollateral(wallet, utxos, 5_000_000n);
      const nonCollateral = utxos.filter((u) => !sameOutRef(u, collateralUtxo));
      const changeAddress = await wallet.getChangeAddress();
      const lockAddress =
        params.refScriptMode === "owner"
          ? changeAddress
          : getRefLockScript(networkId, blueprint).address;

      const evaluator =
        params.evaluator ??
        (params.useLocalEvaluator
          ? createLocalEvaluator(
              params.fetcher,
              params.network ?? (networkId === 0 ? "preprod" : "mainnet")
            )
          : undefined);

      const setupBuilder = new MeshTxBuilder({
        fetcher: params.fetcher,
        submitter: params.submitter,
        evaluator,
      });

      if (registerStake) {
        setupBuilder
          .registerStakeCertificate(baseConfig.rewardAddress)
          .certificateScript(baseConfig.walletScriptCbor, "V3")
          .certificateRedeemerValue(mConStr0([]), "Mesh");
      }

      if (deployRef) {
        setupBuilder
          .txOut(lockAddress, [
            {
              unit: "lovelace",
              quantity:
                params.refScriptLovelace ?? DEFAULT_MSIG_REF_SCRIPT_LOVELACE,
            },
          ])
          .txOutReferenceScript(baseConfig.walletScriptCbor, "V3");
      }

      setupBuilder
        .txInCollateral(
          collateralUtxo.input.txHash,
          collateralUtxo.input.outputIndex,
          collateralUtxo.output.amount,
          collateralUtxo.output.address
        )
        .changeAddress(changeAddress)
        .selectUtxosFrom(nonCollateral.length > 0 ? nonCollateral : utxos);

      const unsignedSetup = await setupBuilder.complete();
      const signedSetup = await wallet.signTx(unsignedSetup, false);
      let setupHash: string | undefined;
      if (params.submit) {
        setupHash = await submitSignedTransaction(
          signedSetup,
          params.submitter,
          wallet
        );
        if (deployRef && setupHash) {
          refScriptUtxo = { txHash: setupHash, outputIndex: 0 };
        }
      }
      setupTx = { unsignedTx: unsignedSetup, signedTx: signedSetup, txHash: setupHash };
    }

    const migrateTx = await params.singleSigWallet.migrateWallet(
      baseConfig.walletScriptHash,
      baseConfig.walletAddress,
      encodeMultisigDatum(datum),
      { submit: params.submit }
    );

    return {
      config: {
        ...baseConfig,
        utxoRef: params.singleSigWallet.config.utxoRef,
        threadNftScriptCbor: params.singleSigWallet.config.threadNftScriptCbor,
        refScriptUtxo,
      },
      datum,
      setupTx,
      migrateTx,
    };
  }

  async syncVault(): Promise<MultisigSyncedState> {
    const allUtxos = await this.fetcher.fetchAddressUTxOs(
      this.config.walletAddress
    );
    const stateUtxo = allUtxos.find((u) =>
      hasThreadNft(u, this.config.nftPolicyId)
    );
    if (!stateUtxo) {
      throw new Error(
        `Multisig PQ State UTxO with Thread NFT ${this.config.nftPolicyId} not found at ${this.config.walletAddress}`
      );
    }
    if (!stateUtxo.output.plutusData) {
      throw new Error("Multisig State UTxO is missing inline MultisigDatum");
    }
    const datum = decodeMultisigDatum(stateUtxo.output.plutusData);
    const vaultUtxos = allUtxos.filter((u) => !sameOutRef(u, stateUtxo));
    const totalVaultLovelace = vaultUtxos.reduce(
      (sum, u) => sum + getLovelace(u),
      0n
    );
    return {
      stateUtxo,
      vaultUtxos,
      datum,
      totalVaultLovelace,
    };
  }

  /**
   * Stage 1 (`stage: "commit"`): Create a portable `.pqtx` proposal envelope.
   */
  async createProposal(params: {
    action: MultisigProposalAction;
    invalidBefore?: number;
    invalidHereafter?: number;
    currentTipSlot?: number;
  }): Promise<MultisigEnvelopeV1> {
    const synced = await this.syncVault();
    const invalidHereafter =
      params.invalidHereafter ??
      (params.currentTipSlot !== undefined
        ? params.currentTipSlot + 7_200 // +2 hours default for async human co-signing
        : undefined);

    return {
      format: ENVELOPE_FORMAT_V1,
      proposalId: randomProposalId(),
      stage: "commit",
      createdAt: new Date().toISOString(),
      network: this.network,
      config: {
        networkId: this.config.networkId,
        nftPolicyId: this.config.nftPolicyId,
        walletScriptHash: this.config.walletScriptHash,
        walletAddress: this.config.walletAddress,
        rewardAddress: this.config.rewardAddress,
        walletScriptCbor: this.config.walletScriptCbor,
        utxoRef: this.config.utxoRef,
        threadNftScriptCbor: this.config.threadNftScriptCbor,
        refScriptUtxo: this.config.refScriptUtxo,
      },
      threshold: synced.datum.threshold,
      txNonce: synced.datum.txNonce,
      cosignersSnapshot: synced.datum.cosigners,
      action: params.action,
      invalidBefore: params.invalidBefore,
      invalidHereafter,
      commitments: [],
      approvals: [],
    };
  }

  /**
   * Stage 1 (`commit`): Derive this cosigner's rotated `next_pk_root` at
   * `signer_nonce + 1` and append it to the `.pqtx` envelope.
   */
  static commitNextKey(
    envelope: MultisigEnvelopeV1,
    cosignerKeys: WotsKeyManager,
    signerIndex: number
  ): MultisigEnvelopeV1 {
    if (envelope.stage !== "commit") {
      throw new Error(
        `Cannot commit key after proposal is frozen at stage "${envelope.stage}"`
      );
    }
    const cosigner = envelope.cosignersSnapshot[signerIndex];
    if (!cosigner) {
      throw new Error(`Invalid signerIndex ${signerIndex} for this Multisig Vault`);
    }

    const expectedCurrent = cosignerKeys.deriveMultisigKey(
      envelope.config.nftPolicyId,
      signerIndex,
      cosigner.signerNonce
    );
    if (expectedCurrent.pkRootHex !== cosigner.pkRoot) {
      throw new Error(
        `Provided seed does not match cosigner[${signerIndex}] on-chain pk_root at signer_nonce #${cosigner.signerNonce}`
      );
    }

    const next = cosignerKeys.deriveMultisigKey(
      envelope.config.nftPolicyId,
      signerIndex,
      cosigner.signerNonce + 1
    );

    const remaining = envelope.commitments.filter(
      (c) => c.signerIndex !== signerIndex
    );
    const commitments = [
      ...remaining,
      { signerIndex, nextPkRoot: next.pkRootHex },
    ].sort((a, b) => a.signerIndex - b.signerIndex);

    return {
      ...envelope,
      commitments,
    };
  }

  private attachScriptSpendInput(
    txBuilder: MeshTxBuilder,
    utxo: UTxO,
    exUnits: Budget
  ): void {
    const ref = this.config.refScriptUtxo;
    const scriptSize = String(this.config.walletScriptCbor.length / 2);

    txBuilder
      .spendingPlutusScriptV3()
      .txIn(utxo.input.txHash, utxo.input.outputIndex)
      .txInInlineDatumPresent();

    if (ref) {
      txBuilder.spendingTxInReference(
        ref.txHash,
        ref.outputIndex,
        scriptSize,
        this.config.walletScriptHash
      );
    } else {
      txBuilder.txInScript(this.config.walletScriptCbor);
    }
    txBuilder.txInRedeemerValue(mConStr0([]), "Mesh", exUnits);
  }

  private attachWithdraw(
    txBuilder: MeshTxBuilder,
    redeemer: Data,
    exUnits: Budget,
    lovelaceAmount = "0"
  ): void {
    const ref = this.config.refScriptUtxo;
    const scriptSize = String(this.config.walletScriptCbor.length / 2);

    txBuilder
      .withdrawalPlutusScriptV3()
      .withdrawal(this.config.rewardAddress, lovelaceAmount);

    if (ref) {
      txBuilder.withdrawalTxInReference(
        ref.txHash,
        ref.outputIndex,
        scriptSize,
        this.config.walletScriptHash
      );
    } else {
      txBuilder.withdrawalScript(this.config.walletScriptCbor);
    }
    txBuilder.withdrawalRedeemerValue(redeemer, "Mesh", exUnits);
  }

  private attachCertificateWitness(
    txBuilder: MeshTxBuilder,
    exUnits: Budget
  ): void {
    const ref = this.config.refScriptUtxo;
    const scriptSize = String(this.config.walletScriptCbor.length / 2);

    if (ref) {
      txBuilder.certificateTxInReference(
        ref.txHash,
        ref.outputIndex,
        scriptSize,
        this.config.walletScriptHash,
        "V3"
      );
    } else {
      txBuilder.certificateScript(this.config.walletScriptCbor, "V3");
    }
    txBuilder.certificateRedeemerValue(mConStr0([]), "Mesh", exUnits);
  }

  private async buildTxFromEnvelopeState(params: {
    synced: MultisigSyncedState;
    action: MultisigProposalAction;
    commitments: CosignerCommitment[];
    approvals: CosignerApprovalModel[];
    selectedVaultUtxos: UTxO[];
    collateralUtxo: UTxO;
    changeAddress: string;
    budgets: FixedBudgets;
    invalidBefore?: number;
    invalidHereafter?: number;
    pinnedFee?: string;
  }): Promise<string> {
    const {
      synced,
      action,
      commitments,
      approvals,
      selectedVaultUtxos,
      collateralUtxo,
      changeAddress,
      budgets,
      invalidBefore,
      invalidHereafter,
      pinnedFee,
    } = params;

    const txBuilder = new MeshTxBuilder({
      fetcher: this.fetcher,
      submitter: this.submitter,
      evaluator: createFixedBudgetEvaluator(budgets),
    });

    if (pinnedFee) {
      txBuilder.setFee(pinnedFee);
    }

    this.attachScriptSpendInput(txBuilder, synced.stateUtxo, budgets.spend);
    for (const v of selectedVaultUtxos) {
      this.attachScriptSpendInput(txBuilder, v, budgets.spend);
    }

    if (action.type === "close") {
      const resolvedNftScriptCbor =
        action.threadNftScriptCbor ?? this.config.threadNftScriptCbor;
      if (!resolvedNftScriptCbor) {
        throw new Error(
          "threadNftScriptCbor is required to burn Thread NFT in MultisigClose"
        );
      }
      this.attachWithdraw(
        txBuilder,
        encodeMultisigCloseRedeemer(approvals),
        budgets.reward
      );
      txBuilder
        .mintPlutusScriptV3()
        .mint("-1", this.config.nftPolicyId, STATE_TOKEN_NAME_HEX)
        .mintingScript(resolvedNftScriptCbor)
        .mintRedeemerValue(
          encodeBurnStateRedeemer(),
          "Mesh",
          budgets.mint ?? DEFAULT_MSIG_MINT_BUDGET
        );
    } else {
      const withdrawAmount =
        action.type === "claimRewards" ? action.rewardsLovelace : "0";

      if (action.type === "delegate") {
        txBuilder.delegateStakeCertificate(
          this.config.rewardAddress,
          action.poolId
        );
        this.attachCertificateWitness(
          txBuilder,
          budgets.cert ?? DEFAULT_MSIG_CERT_BUDGET
        );
        if (!action.skipVoteDelegation) {
          txBuilder.voteDelegationCertificate(
            action.drep,
            this.config.rewardAddress
          );
          this.attachCertificateWitness(
            txBuilder,
            budgets.cert ?? DEFAULT_MSIG_CERT_BUDGET
          );
        }
      }

      this.attachWithdraw(
        txBuilder,
        encodeMultisigSpendAndRotateRedeemer(approvals),
        budgets.reward,
        withdrawAmount
      );

      // Compute next MultisigDatum: selective rotation only for committed signers
      const commitMap = new Map(
        commitments.map((c) => [c.signerIndex, c.nextPkRoot])
      );
      const nextCosigners: CosignerStateModel[] = synced.datum.cosigners.map(
        (cur, idx) => {
          const nextRoot = commitMap.get(idx);
          return nextRoot
            ? { pkRoot: nextRoot, signerNonce: cur.signerNonce + 1 }
            : cur;
        }
      );

      const nextDatum = encodeMultisigDatum({
        version: synced.datum.version,
        threshold: synced.datum.threshold,
        cosigners: nextCosigners,
        txNonce: synced.datum.txNonce + 1,
      });

      const preservedStateAmount: Asset[] = synced.stateUtxo.output.amount.map(
        (a) => ({ unit: a.unit, quantity: a.quantity })
      );

      txBuilder
        .txOut(this.config.walletAddress, preservedStateAmount)
        .txOutInlineDatumValue(nextDatum);

      if (action.type === "spend") {
        for (const out of action.outputs) {
          txBuilder.txOut(out.address, out.assets);
        }
      } else if (
        action.type === "claimRewards" &&
        action.destinationAddress
      ) {
        txBuilder.txOut(action.destinationAddress, [
          { unit: "lovelace", quantity: action.rewardsLovelace },
        ]);
      }
    }

    if (invalidBefore !== undefined) {
      txBuilder.invalidBefore(invalidBefore);
    }
    if (invalidHereafter !== undefined) {
      txBuilder.invalidHereafter(invalidHereafter);
    }

    txBuilder
      .txInCollateral(
        collateralUtxo.input.txHash,
        collateralUtxo.input.outputIndex,
        collateralUtxo.output.amount,
        collateralUtxo.output.address
      )
      .changeAddress(changeAddress);

    return txBuilder.complete();
  }

  /**
   * Freeze the proposal CBOR (`stage: "commit"` -> `stage: "sign"`) once `commitments.length >= threshold`.
   * Locks exact `inputs`, `outputs`, `fee` (`+2,000` lovelace safety buffer), and Scalus-fitted `ExUnits`
   * so all M cosigners can sign in parallel AND any submitter can supply collateral without invalidating `txSigHash`.
   */
  async freezeProposal(
    envelope: MultisigEnvelopeV1,
    options?: TxActionOptions
  ): Promise<MultisigEnvelopeV1> {
    if (envelope.stage !== "commit") {
      throw new Error(`Proposal is already in stage "${envelope.stage}"`);
    }
    const sortedCommits = [...envelope.commitments].sort(
      (a, b) => a.signerIndex - b.signerIndex
    );
    if (sortedCommits.length < envelope.threshold) {
      throw new Error(
        `Need at least ${envelope.threshold} commitments before freezing (have ${sortedCommits.length})`
      );
    }

    const synced = await this.syncVault();
    if (synced.datum.txNonce !== envelope.txNonce) {
      throw new Error(
        `Stale proposal txNonce #${envelope.txNonce}; on-chain Multisig Vault is now at txNonce #${synced.datum.txNonce}`
      );
    }

    const action = envelope.action;
    let selectedVaultUtxos: UTxO[];
    let changeAddress = options?.changeAddress ?? this.config.walletAddress;

    if (action.type === "spend") {
      selectedVaultUtxos = selectVaultUtxosForOutputs(
        synced.vaultUtxos,
        action.outputs,
        5_000_000n
      );
    } else if (action.type === "delegate") {
      const candidate = [...synced.vaultUtxos]
        .filter((u) => getLovelace(u) >= 3_000_000n)
        .sort((a, b) =>
          getLovelace(b) > getLovelace(a) ? 1 : getLovelace(b) < getLovelace(a) ? -1 : 0
        )[0];
      if (!candidate) {
        throw new Error(
          "Multisig Vault requires at least 1 Vault UTxO (>= 3 ADA) to self-pay Plutus fees cleanly across cosigners."
        );
      }
      selectedVaultUtxos = [candidate];
    } else if (action.type === "claimRewards") {
      const rewardsBig = BigInt(action.rewardsLovelace);
      if (rewardsBig <= 0n) {
        throw new Error("Withdrawable rewards must be > 0 lovelace");
      }
      const needsSupport = rewardsBig < 3_500_000n;
      const support = needsSupport
        ? [...synced.vaultUtxos]
            .filter((u) => getLovelace(u) >= 3_000_000n)
            .sort((a, b) =>
              getLovelace(b) > getLovelace(a) ? 1 : getLovelace(b) < getLovelace(a) ? -1 : 0
            )[0]
        : undefined;
      if (needsSupport && !support) {
        throw new Error(
          "Need a >= 3 ADA Vault UTxO when withdrawable rewards are below 3.5 ADA."
        );
      }
      selectedVaultUtxos = support ? [support] : [];
      if (action.destinationAddress && !support) {
        changeAddress = action.destinationAddress;
      }
    } else {
      selectedVaultUtxos = synced.vaultUtxos;
      changeAddress = action.destinationAddress;
    }

    let collateralUtxo = options?.collateralUtxo;
    if (!collateralUtxo) {
      const wallet = options?.fundingWallet ?? this.fundingWallet;
      if (wallet) {
        const utxos = await wallet.getUtxos();
        collateralUtxo = await resolveWalletCollateral(wallet, utxos, 5_000_000n);
      } else {
        // Synthetic collateral strictly for fee calculation during headless freezing;
        // real collateral is attached at `assembleAndSubmit`.
        collateralUtxo = {
          input: { txHash: "00".repeat(32), outputIndex: 0 },
          output: {
            address: this.config.walletAddress,
            amount: [{ unit: "lovelace", quantity: "5000000" }],
          },
        };
      }
    }

    const dummySig = "00".repeat(WOTS_SIG_LENGTH);
    const dummyApprovals: CosignerApprovalModel[] = sortedCommits.map((c) => ({
      signerIndex: c.signerIndex,
      signature: dummySig,
      nextPkRoot: action.type === "close" ? "" : c.nextPkRoot,
    }));

    const budgets: FixedBudgets = {
      spend: options?.exUnits?.spend ?? { ...DEFAULT_MSIG_SPEND_BUDGET },
      reward:
        options?.exUnits?.withdraw ??
        computeMultisigRewardBudget(sortedCommits.length),
      mint:
        action.type === "close"
          ? (options?.exUnits?.mint ?? { ...DEFAULT_MSIG_MINT_BUDGET })
          : undefined,
      cert:
        action.type === "delegate"
          ? (options?.exUnits?.cert ?? { ...DEFAULT_MSIG_CERT_BUDGET })
          : undefined,
    };

    const baseDraft = await this.buildTxFromEnvelopeState({
      synced,
      action,
      commitments: sortedCommits,
      approvals: dummyApprovals,
      selectedVaultUtxos,
      collateralUtxo,
      changeAddress,
      budgets,
      invalidBefore: envelope.invalidBefore,
      invalidHereafter: envelope.invalidHereafter,
    });

    const spentUtxos = [synced.stateUtxo, ...selectedVaultUtxos];
    const grind = grindFeeForWotsSteps({
      nftPolicyIdHex: this.config.nftPolicyId,
      nonce: envelope.txNonce,
      draftTxCborHex: baseDraft,
      resolvedInputs: spentUtxos,
      network: this.network,
      changeAddress,
      minExtraFee: 2_500n,
      maxVerifySteps: options?.maxVerifySteps ?? DEFAULT_WOTS_MAX_VERIFY_STEPS,
    });

    const computedFee = BigInt(
      Serialization.Transaction.fromCbor(baseDraft as Serialization.TxCBOR)
        .body()
        .fee()
    );
    // Small margin guarantees pinned fee >= minFee regardless of submitter collateral index encoding
    const frozenFee = grind.didGrind
      ? grind.fee.toString()
      : (computedFee + 2_500n).toString();

    const frozenDraft = await this.buildTxFromEnvelopeState({
      synced,
      action,
      commitments: sortedCommits,
      approvals: dummyApprovals,
      selectedVaultUtxos,
      collateralUtxo,
      changeAddress,
      budgets,
      invalidBefore: envelope.invalidBefore,
      invalidHereafter: envelope.invalidHereafter,
      pinnedFee: frozenFee,
    });

    const txSigHash = computeTxSigHashFromCbor(
      this.config.nftPolicyId,
      envelope.txNonce,
      frozenDraft,
      spentUtxos,
      this.network
    );
    if (grind.didGrind && txSigHash !== grind.txSigHash) {
      throw new Error(
        `Multisig fee-grinding hash mismatch: expected ${grind.txSigHash}, got ${txSigHash}`
      );
    }

    const selectedInputRefs: OutputRef[] = spentUtxos.map((u) => ({
      txHash: u.input.txHash,
      outputIndex: u.input.outputIndex,
    }));

    return {
      ...envelope,
      stage: "sign",
      commitments: sortedCommits,
      approvals: [],
      selectedInputRefs,
      resolvedInputs: spentUtxos,
      changeAddress,
      frozenFee,
      frozenBudgets: budgets,
      draftTxCbor: frozenDraft,
      txSigHash,
      verifySteps: computeWotsVerifySteps(txSigHash),
    };
  }

  /**
   * Stage 2 (`sign`): Cosigner independently recomputes `computeTxSigHashFromCbor`
   * from `envelope.draftTxCbor`, verifies match with `envelope.txSigHash`, and attaches their WOTS+ approval.
   */
  static signProposal(
    envelope: MultisigEnvelopeV1,
    cosignerKeys: WotsKeyManager,
    signerIndex: number
  ): MultisigEnvelopeV1 {
    if (
      envelope.stage !== "sign" ||
      !envelope.draftTxCbor ||
      !envelope.txSigHash ||
      !envelope.resolvedInputs
    ) {
      throw new Error(
        "Proposal must be frozen at stage \"sign\" with resolvedInputs before cosigners can sign"
      );
    }

    const commitment = envelope.commitments.find(
      (c) => c.signerIndex === signerIndex
    );
    if (!commitment && envelope.action.type !== "close") {
      throw new Error(
        `Cosigner #${signerIndex} did not commit a next_pk_root in Stage 1`
      );
    }

    const cosigner = envelope.cosignersSnapshot[signerIndex];
    if (!cosigner) {
      throw new Error(`Invalid signerIndex ${signerIndex}`);
    }

    const recomputedHash = computeTxSigHashFromCbor(
      envelope.config.nftPolicyId,
      envelope.txNonce,
      envelope.draftTxCbor,
      envelope.resolvedInputs,
      envelope.network
    );
    if (recomputedHash !== envelope.txSigHash) {
      throw new Error(
        `Integrity failure: envelope txSigHash (${envelope.txSigHash}) != frozen draft hash (${recomputedHash})`
      );
    }

    const signature = cosignerKeys.signMultisigDigest(
      envelope.config.nftPolicyId,
      signerIndex,
      cosigner.signerNonce,
      recomputedHash
    );

    const ok = verifyMultisigWotsSignature(
      envelope.config.nftPolicyId,
      signerIndex,
      cosigner.signerNonce,
      recomputedHash,
      signature,
      cosigner.pkRoot
    );
    if (!ok) {
      throw new Error(
        `Seed does not match cosigner[${signerIndex}] active pk_root (${cosigner.pkRoot.slice(0, 12)}...)`
      );
    }

    const nextPkRoot =
      envelope.action.type === "close" ? "" : commitment!.nextPkRoot;

    const others = envelope.approvals.filter(
      (a) => a.signerIndex !== signerIndex
    );
    const approvals = [
      ...others,
      { signerIndex, signature, nextPkRoot },
    ].sort((a, b) => a.signerIndex - b.signerIndex);

    return {
      ...envelope,
      approvals,
    };
  }

  /**
   * Merge two `.pqtx` envelopes exchanged out-of-band (same `proposalId`).
   */
  static mergeProposalEnvelopes(
    base: MultisigEnvelopeV1,
    incoming: MultisigEnvelopeV1
  ): MultisigEnvelopeV1 {
    if (base.proposalId !== incoming.proposalId) {
      throw new Error(
        `Cannot merge envelopes from different proposals (${base.proposalId} vs ${incoming.proposalId})`
      );
    }
    if (base.stage !== incoming.stage) {
      throw new Error(
        `Cannot merge envelopes from different stages (${base.stage} vs ${incoming.stage})`
      );
    }
    if (base.stage === "sign" && base.txSigHash !== incoming.txSigHash) {
      throw new Error("Cannot merge sign envelopes with mismatched txSigHash");
    }

    const commitMap = new Map<number, CosignerCommitment>();
    for (const c of [...base.commitments, ...incoming.commitments]) {
      commitMap.set(c.signerIndex, c);
    }

    const approvalMap = new Map<number, CosignerApprovalModel>();
    for (const a of [...base.approvals, ...incoming.approvals]) {
      approvalMap.set(a.signerIndex, a);
    }

    return {
      ...base,
      resolvedInputs: base.resolvedInputs ?? incoming.resolvedInputs,
      verifySteps: base.verifySteps ?? incoming.verifySteps,
      commitments: [...commitMap.values()].sort(
        (a, b) => a.signerIndex - b.signerIndex
      ),
      approvals: [...approvalMap.values()].sort(
        (a, b) => a.signerIndex - b.signerIndex
      ),
    };
  }

  /**
   * Assemble final Plutus V3 tx with all M WOTS+ approvals inside the `withdraw` redeemer,
   * verify digest invariance (`=== envelope.txSigHash`), optionally verify in local Scalus VM,
   * sign collateral witness via the submitter's wallet (`partialSign = true`), and submit.
   */
  async assembleAndSubmit(
    envelope: MultisigEnvelopeV1,
    options?: TxActionOptions
  ): Promise<TxBuildResult> {
    if (
      envelope.stage !== "sign" ||
      !envelope.frozenFee ||
      !envelope.frozenBudgets ||
      !envelope.selectedInputRefs ||
      !envelope.txSigHash ||
      !envelope.changeAddress
    ) {
      throw new Error("Envelope is not frozen at stage \"sign\"");
    }

    const sortedApprovals = [...envelope.approvals].sort(
      (a, b) => a.signerIndex - b.signerIndex
    );
    if (sortedApprovals.length < envelope.threshold) {
      throw new Error(
        `Quorum not reached: have ${sortedApprovals.length}/${envelope.threshold} WOTS+ signatures`
      );
    }

    for (const app of sortedApprovals) {
      const cosigner = envelope.cosignersSnapshot[app.signerIndex];
      if (!cosigner) {
        throw new Error(`Invalid signerIndex ${app.signerIndex} in approvals`);
      }
      const sigOk = verifyMultisigWotsSignature(
        envelope.config.nftPolicyId,
        app.signerIndex,
        cosigner.signerNonce,
        envelope.txSigHash,
        app.signature,
        cosigner.pkRoot
      );
      if (!sigOk) {
        throw new Error(
          `Invalid WOTS+ signature from cosigner #${app.signerIndex}`
        );
      }
    }

    const synced = await this.syncVault();
    if (synced.datum.txNonce !== envelope.txNonce) {
      throw new Error(
        `Vault already moved to txNonce #${synced.datum.txNonce} (proposal built for #${envelope.txNonce})`
      );
    }

    const matchesRef = (u: UTxO, ref: OutputRef): boolean =>
      u.input.txHash.toLowerCase() === ref.txHash.toLowerCase() &&
      u.input.outputIndex === ref.outputIndex;

    const [expectedStateRef, ...expectedVaultRefs] = envelope.selectedInputRefs;
    if (!expectedStateRef || !matchesRef(synced.stateUtxo, expectedStateRef)) {
      throw new Error("On-chain State UTxO no longer matches frozen proposal input");
    }
    const selectedVaultUtxos = expectedVaultRefs.map((ref) => {
      const found = synced.vaultUtxos.find((u) => matchesRef(u, ref));
      if (!found) {
        throw new Error(
          `Frozen Vault UTxO ${ref.txHash}#${ref.outputIndex} was already spent`
        );
      }
      return found;
    });

    let collateralUtxo = options?.collateralUtxo;
    const wallet = options?.fundingWallet ?? this.fundingWallet;
    if (!collateralUtxo) {
      if (!wallet) {
        throw new Error(
          "Connect a CIP-30 wallet (or pass collateralUtxo / fundingWallet) to attach Plutus collateral witness"
        );
      }
      const utxos = await wallet.getUtxos();
      collateralUtxo = await resolveWalletCollateral(wallet, utxos, 5_000_000n);
    }

    const unsignedTx = await this.buildTxFromEnvelopeState({
      synced,
      action: envelope.action,
      commitments: envelope.commitments,
      approvals: sortedApprovals,
      selectedVaultUtxos,
      collateralUtxo,
      changeAddress: envelope.changeAddress,
      budgets: envelope.frozenBudgets,
      invalidBefore: envelope.invalidBefore,
      invalidHereafter: envelope.invalidHereafter,
      pinnedFee: envelope.frozenFee,
    });

    const finalSigHash = computeTxSigHashFromCbor(
      this.config.nftPolicyId,
      envelope.txNonce,
      unsignedTx,
      [synced.stateUtxo, ...selectedVaultUtxos],
      this.network
    );
    if (finalSigHash !== envelope.txSigHash) {
      throw new Error(
        `Assembled tx_sig_hash (${finalSigHash}) drifted from frozen hash (${envelope.txSigHash})`
      );
    }

    if (this.preflightEvaluator) {
      const actions = await this.preflightEvaluator.evaluateTx(unsignedTx);
      const rewardAct = actions.find((a) => a.tag === "REWARD");
      if (
        rewardAct &&
        (rewardAct.budget.mem > envelope.frozenBudgets.reward.mem ||
          rewardAct.budget.steps > envelope.frozenBudgets.reward.steps)
      ) {
        throw new Error(
          `Actual REWARD ExUnits (${rewardAct.budget.mem}, ${rewardAct.budget.steps}) exceed frozen budget`
        );
      }
    }

    const signedTx = wallet
      ? await wallet.signTx(unsignedTx, true)
      : unsignedTx;

    let txHash: string | undefined;
    if (options?.submit ?? this.autoSubmit) {
      txHash = await submitSignedTransaction(signedTx, this.submitter, wallet);
    }

    return { unsignedTx, signedTx, txHash };
  }

  /**
   * Zero-state Cosigner recovery: fetch live `MultisigDatum` on-chain and identify
   * which `(signerIndex, signerNonce)` slot corresponds to the caller's 24-word seed.
   */
  async recoverCosignerFromSeed(
    cosignerKeys: WotsKeyManager,
    maxScan = 250
  ): Promise<{ synced: MultisigSyncedState; cosigner: DerivedMultisigWotsKey }> {
    const synced = await this.syncVault();
    const cosigner = cosignerKeys.findMultisigCosignerState(
      this.config.nftPolicyId,
      synced.datum.cosigners,
      maxScan
    );
    return { synced, cosigner };
  }
}
