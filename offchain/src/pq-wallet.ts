import {
  MeshTxBuilder,
  mConStr0,
  type Action,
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
  derivePqWalletScripts,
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
import {
  DEFAULT_WOTS_MAX_VERIFY_STEPS,
  PQ_VERSION,
  WOTS_SIG_LENGTH,
  WotsKeyManager,
  computeTxSigHashFromCbor,
  decodePqWalletDatum,
  encodePqCloseRedeemer,
  encodePqMigrateRedeemer,
  encodePqSpendAndRotateRedeemer,
  encodePqWalletDatum,
  grindFeeForWotsSteps,
  type DerivedWotsKey,
  type PqWalletDatumModel,
} from "./wots.js";
import type {
  DeployRefScriptResult,
  FundingWallet,
  OutputRef,
  PaymentOutput,
  PlutusBlueprint,
  TxActionOptions,
  TxBuildResult,
} from "./types.js";

const DEFAULT_PQ_SPEND_BUDGET: Budget = { mem: 65_000, steps: 25_000_000 };
const DEFAULT_PQ_WITHDRAW_BUDGET: Budget = {
  mem: 2_450_000,
  steps: 920_000_000,
};
const DEFAULT_PQ_MINT_BUDGET: Budget = { mem: 180_000, steps: 65_000_000 };
const DEFAULT_PQ_CERT_BUDGET: Budget = { mem: 65_000, steps: 25_000_000 };
const DEFAULT_PQ_STATE_LOVELACE = "2000000";
const DEFAULT_PQ_REF_SCRIPT_LOVELACE = "35000000";

const REDEEMER_TAG_NAMES: Record<number, Action["tag"]> = {
  0: "SPEND",
  1: "MINT",
  2: "CERT",
  3: "REWARD",
};

export interface FixedBudgets {
  spend: Budget;
  reward: Budget;
  mint?: Budget;
  cert?: Budget;
}

/**
 * Create a deterministic Mesh evaluator returning fixed budgets for each redeemer tag
 * instead of echoing MeshTxBuilder's provisional round-1 `maxTx / N` budgets.
 */
export function createFixedBudgetEvaluator(budgets: FixedBudgets): IEvaluator {
  return {
    evaluateTx: async (txHex: string) => {
      const parsed = Serialization.Transaction.fromCbor(
        txHex as Serialization.TxCBOR
      );
      const redeemers = parsed.witnessSet().redeemers()?.values() ?? [];
      return redeemers.map((r) => {
        const tag = REDEEMER_TAG_NAMES[Number(r.tag())] ?? "SPEND";
        const preset =
          tag === "REWARD"
            ? budgets.reward
            : tag === "MINT"
              ? (budgets.mint ?? DEFAULT_PQ_MINT_BUDGET)
              : tag === "CERT"
                ? (budgets.cert ?? DEFAULT_PQ_CERT_BUDGET)
                : budgets.spend;
        return {
          index: Number(r.index()),
          tag,
          budget: { mem: preset.mem, steps: preset.steps },
        };
      });
    },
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
  feeBufferLovelace = 4_000_000n
): UTxO[] {
  if (outputs.length === 0) return [];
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
    throw new Error("Insufficient PQ Vault UTxOs to cover outputs and fee buffer");
  }
  return selected;
}

export interface PqSyncedState {
  stateUtxo: UTxO;
  vaultUtxos: UTxO[];
  datum: PqWalletDatumModel;
  currentNonce: number;
  totalVaultLovelace: bigint;
}

export interface PqWalletOptions {
  fetcher: IFetcher;
  submitter?: ISubmitter;
  evaluator?: IEvaluator;
  useLocalEvaluator?: boolean;
  network?: Network;
  fundingWallet?: FundingWallet;
  spendExUnits?: Budget;
  withdrawExUnits?: Budget;
  submit?: boolean;
}

export interface InitPqVaultParams {
  wotsKeys: WotsKeyManager;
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

export interface InitPqVaultResult extends TxBuildResult {
  config: PqWalletScriptConfig;
  initialKey: DerivedWotsKey;
  lockAddress?: string;
}

/**
 * Off-chain controller for the Phase 4 Post-Quantum WOTS+ Smart Contract Wallet (`wallet_pq`).
 */
export class PqPreRotWallet {
  public readonly wotsKeys: WotsKeyManager;
  public readonly config: PqWalletScriptConfig;
  private readonly fetcher: IFetcher;
  private readonly submitter?: ISubmitter;
  private readonly preflightEvaluator?: IEvaluator;
  private readonly network: Network;
  private readonly fundingWallet?: FundingWallet;
  private readonly spendExUnits: Budget;
  private readonly withdrawExUnits: Budget;
  private readonly autoSubmit: boolean;

  constructor(
    wotsKeys: WotsKeyManager,
    config: PqWalletScriptConfig,
    options: PqWalletOptions
  ) {
    this.wotsKeys = wotsKeys;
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
    this.spendExUnits = options.spendExUnits ?? DEFAULT_PQ_SPEND_BUDGET;
    this.withdrawExUnits =
      options.withdrawExUnits ?? DEFAULT_PQ_WITHDRAW_BUDGET;
    this.autoSubmit = options.submit ?? false;
  }

  /**
   * Direct 1-tx Safe-style initialization of a brand-new Post-Quantum WOTS+ Vault:
   * mints the singleton Thread NFT, registers the `wallet_pq` stake credential,
   * optionally deploys its Reference Script (output 0), creates the `nonce = 0`
   * State UTxO (`PqWalletDatum`), and optionally funds an initial Vault UTxO.
   *
   * Compatible with any CIP-30 `BrowserWallet` or `MeshWallet`.
   */
  static async initVault(params: InitPqVaultParams): Promise<InitPqVaultResult> {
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
    const baseConfig = derivePqWalletScripts(nftPolicyId, networkId, blueprint);
    const initialKey = params.wotsKeys.deriveKey(0, nftPolicyId);
    const changeAddress = await params.fundingWallet.getChangeAddress();
    const stateLovelace = params.stateLovelace ?? DEFAULT_PQ_STATE_LOVELACE;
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
            quantity: params.refScriptLovelace ?? DEFAULT_PQ_REF_SCRIPT_LOVELACE,
          },
        ])
        .txOutReferenceScript(baseConfig.walletScriptCbor, "V3");
    }

    const nftUnit = assetUnit(nftPolicyId, STATE_TOKEN_NAME_HEX);
    const initialDatum = encodePqWalletDatum({
      version: PQ_VERSION,
      nextPkRoot: initialKey.pkRootHex,
      nonce: 0,
    });

    txBuilder
      .txOut(baseConfig.walletAddress, [
        { unit: "lovelace", quantity: stateLovelace },
        { unit: nftUnit, quantity: "1" },
      ])
      .txOutInlineDatumValue(initialDatum);

    if (params.initialVaultLovelace && BigInt(params.initialVaultLovelace) > 0n) {
      txBuilder.txOut(baseConfig.walletAddress, [
        { unit: "lovelace", quantity: params.initialVaultLovelace },
      ]);
    }

    txBuilder
      .txInCollateral(
        collateralUtxo.input.txHash,
        collateralUtxo.input.outputIndex,
        collateralUtxo.output.amount,
        collateralUtxo.output.address
      )
      .changeAddress(changeAddress)
      .selectUtxosFrom(selectableUtxos);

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
      initialKey,
      lockAddress,
    };
  }

  /**
   * Register the `wallet_pq` stake credential AND deploy its immutable Reference Script UTxO
   * at `ref_lock` in a single setup transaction before migrating funds from v1.
   */
  async registerStakeAndDeployRefScript(options?: {
    fundingWallet?: FundingWallet;
    lovelace?: string;
    blueprint?: PlutusBlueprint;
    certExUnits?: Budget;
    submit?: boolean;
  }): Promise<DeployRefScriptResult> {
    const wallet = options?.fundingWallet ?? this.fundingWallet;
    if (!wallet) {
      throw new Error(
        "fundingWallet is required to register PQ stake credential and deploy Reference Script"
      );
    }
    const utxos = await wallet.getUtxos();
    const collateralUtxo = await resolveWalletCollateral(
      wallet,
      utxos,
      5_000_000n
    );
    const nonCollateral = utxos.filter((u) => !sameOutRef(u, collateralUtxo));
    const selectable = nonCollateral.length > 0 ? nonCollateral : utxos;
    const changeAddress = await wallet.getChangeAddress();
    const lockAddress = getRefLockScript(
      this.config.networkId,
      options?.blueprint
    ).address;

    const txBuilder = new MeshTxBuilder({
      fetcher: this.fetcher,
      submitter: this.submitter,
    });

    txBuilder
      .registerStakeCertificate(this.config.rewardAddress)
      .certificateScript(this.config.walletScriptCbor, "V3")
      .certificateRedeemerValue(
        mConStr0([]),
        "Mesh",
        options?.certExUnits ?? { mem: 200_000, steps: 60_000_000 }
      )
      .txOut(lockAddress, [
        {
          unit: "lovelace",
          quantity: options?.lovelace ?? DEFAULT_PQ_REF_SCRIPT_LOVELACE,
        },
      ])
      .txOutReferenceScript(this.config.walletScriptCbor, "V3")
      .txInCollateral(
        collateralUtxo.input.txHash,
        collateralUtxo.input.outputIndex,
        collateralUtxo.output.amount,
        collateralUtxo.output.address
      )
      .changeAddress(changeAddress)
      .selectUtxosFrom(selectable);

    const unsignedTx = await txBuilder.complete();
    const signedTx = await wallet.signTx(unsignedTx, false);

    let txHash: string | undefined;
    if (options?.submit ?? this.autoSubmit) {
      txHash = await submitSignedTransaction(signedTx, this.submitter, wallet);
    }

    return {
      unsignedTx,
      signedTx,
      txHash,
      lockAddress,
      refScriptUtxo: txHash ? { txHash, outputIndex: 0 } : undefined,
    };
  }

  async syncWallet(): Promise<PqSyncedState> {
    const utxos = await this.fetcher.fetchAddressUTxOs(this.config.walletAddress);
    const stateMatches = utxos.filter((u) =>
      hasThreadNft(u, this.config.nftPolicyId)
    );
    if (stateMatches.length !== 1) {
      throw new Error(
        `Expected 1 PQ State UTxO at ${this.config.walletAddress}, found ${stateMatches.length}`
      );
    }
    const stateUtxo = stateMatches[0]!;
    if (!stateUtxo.output.plutusData) {
      throw new Error("PQ State UTxO is missing inline PqWalletDatum");
    }

    const datum = decodePqWalletDatum(stateUtxo.output.plutusData);
    const expectedKey = this.wotsKeys.deriveKey(
      datum.nonce,
      this.config.nftPolicyId
    );
    if (expectedKey.pkRootHex !== datum.nextPkRoot) {
      throw new Error(
        `WOTS+ key mismatch at nonce=${datum.nonce}: expected ${expectedKey.pkRootHex}, on-chain ${datum.nextPkRoot}`
      );
    }

    const vaultUtxos = utxos.filter((u) => !sameOutRef(u, stateUtxo));
    const totalVaultLovelace = vaultUtxos.reduce(
      (sum, u) => sum + getLovelace(u),
      0n
    );

    return {
      stateUtxo,
      vaultUtxos,
      datum,
      currentNonce: datum.nonce,
      totalVaultLovelace,
    };
  }

  async recoverFromSeed(maxScan = 1000): Promise<{
    syncedState: PqSyncedState;
    recoveredKey: DerivedWotsKey;
  }> {
    const utxos = await this.fetcher.fetchAddressUTxOs(this.config.walletAddress);
    const stateMatches = utxos.filter((u) =>
      hasThreadNft(u, this.config.nftPolicyId)
    );
    if (stateMatches.length !== 1) {
      throw new Error(
        `Expected 1 PQ State UTxO during recovery, found ${stateMatches.length}`
      );
    }
    const stateUtxo = stateMatches[0]!;
    if (!stateUtxo.output.plutusData) {
      throw new Error("PQ State UTxO missing inline PqWalletDatum");
    }

    const datum = decodePqWalletDatum(stateUtxo.output.plutusData);
    const recoveredKey = this.wotsKeys.findNonceForPkRoot(
      this.config.nftPolicyId,
      datum.nextPkRoot,
      datum.nonce,
      maxScan
    );
    const vaultUtxos = utxos.filter((u) => !sameOutRef(u, stateUtxo));
    const totalVaultLovelace = vaultUtxos.reduce(
      (sum, u) => sum + getLovelace(u),
      0n
    );

    return {
      syncedState: {
        stateUtxo,
        vaultUtxos,
        datum,
        currentNonce: recoveredKey.nonce,
        totalVaultLovelace,
      },
      recoveredKey,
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

  private async resolveFundingContext(options?: TxActionOptions): Promise<{
    wallet?: FundingWallet;
    collateralUtxo: UTxO;
    feeUtxos: UTxO[];
    fundingChangeAddress?: string;
  }> {
    const wallet = options?.fundingWallet ?? this.fundingWallet;
    if (options?.collateralUtxo) {
      const feeUtxos =
        options.feeUtxos ?? (wallet ? await wallet.getUtxos() : []);
      const fundingChangeAddress = wallet
        ? await wallet.getChangeAddress()
        : undefined;
      return {
        wallet,
        collateralUtxo: options.collateralUtxo,
        feeUtxos,
        fundingChangeAddress,
      };
    }
    if (!wallet) {
      throw new Error(
        "Either options.collateralUtxo or fundingWallet must be provided"
      );
    }
    const utxos = await wallet.getUtxos();
    const collateralUtxo = await resolveWalletCollateral(
      wallet,
      utxos,
      5_000_000n
    );
    const nonCollateral = utxos.filter((u) => !sameOutRef(u, collateralUtxo));
    return {
      wallet,
      collateralUtxo,
      feeUtxos:
        options?.feeUtxos ?? (nonCollateral.length > 0 ? nonCollateral : utxos),
      fundingChangeAddress: await wallet.getChangeAddress(),
    };
  }

  /**
   * Run deterministic 2-pass WOTS+ tx assembly (`draft -> grind fee <= 405 steps -> sign -> final`)
   * with tight fixed ExUnits and optional pre-flight Scalus budget verification
   * + safe auto-fit adjustment.
   */
  private async executeTwoPassWotsBuild(
    nonce: number,
    initialBudgets: FixedBudgets,
    resolvedInputs: UTxO[],
    changeAddress: string,
    options: TxActionOptions | undefined,
    buildWithSig: (
      sigHex: string,
      budgets: FixedBudgets,
      pinnedFee?: string
    ) => Promise<string>
  ): Promise<string> {
    const explicitExUnits = options?.exUnits;
    const maxVerifySteps =
      options?.maxVerifySteps ?? DEFAULT_WOTS_MAX_VERIFY_STEPS;
    let curBudgets: FixedBudgets = {
      spend: { ...initialBudgets.spend },
      reward: { ...initialBudgets.reward },
      mint: initialBudgets.mint ? { ...initialBudgets.mint } : undefined,
      cert: initialBudgets.cert ? { ...initialBudgets.cert } : undefined,
    };
    const dummySig = "00".repeat(WOTS_SIG_LENGTH);

    for (let attempt = 0; attempt < 4; attempt += 1) {
      const draftUnsignedTx = await buildWithSig(dummySig, curBudgets);
      const grind = grindFeeForWotsSteps({
        nftPolicyIdHex: this.config.nftPolicyId,
        nonce,
        draftTxCborHex: draftUnsignedTx,
        resolvedInputs,
        network: this.network,
        changeAddress,
        minExtraFee: 0n,
        maxVerifySteps,
      });

      const realSig = this.wotsKeys.signDigest(
        nonce,
        this.config.nftPolicyId,
        grind.txSigHash
      );
      const unsignedTx = await buildWithSig(
        realSig,
        curBudgets,
        grind.didGrind ? grind.fee.toString() : undefined
      );

      const finalMsgHash = computeTxSigHashFromCbor(
        this.config.nftPolicyId,
        nonce,
        unsignedTx,
        resolvedInputs,
        this.network
      );
      if (finalMsgHash !== grind.txSigHash) {
        throw new Error(
          `WOTS+ deterministic tx hash mismatch between draft (${grind.txSigHash}) and final (${finalMsgHash})`
        );
      }

      if (!this.preflightEvaluator) {
        return unsignedTx;
      }

      const actions = await this.preflightEvaluator.evaluateTx(unsignedTx);
      const maxActual: Partial<Record<Action["tag"], Budget>> = {};
      for (const act of actions) {
        const prev = maxActual[act.tag];
        maxActual[act.tag] = prev
          ? {
              mem: Math.max(prev.mem, act.budget.mem),
              steps: Math.max(prev.steps, act.budget.steps),
            }
          : { mem: act.budget.mem, steps: act.budget.steps };
      }

      const adjustTag = (
        tag: "SPEND" | "REWARD" | "MINT" | "CERT",
        allocated: Budget,
        isExplicit: boolean
      ): { budget: Budget; changed: boolean } => {
        const actual = maxActual[tag];
        if (!actual) return { budget: allocated, changed: false };
        if (actual.mem > allocated.mem || actual.steps > allocated.steps) {
          if (isExplicit) {
            throw new Error(
              `WOTS+ ${tag} ExUnits (${actual.mem} mem, ${actual.steps} steps) exceed explicit budget (${allocated.mem} mem, ${allocated.steps} steps)`
            );
          }
          return {
            budget: {
              mem: Math.ceil(Math.max(actual.mem, allocated.mem) * 1.2),
              steps: Math.ceil(Math.max(actual.steps, allocated.steps) * 1.2),
            },
            changed: true,
          };
        }
        // On first pass only, tighten loose default budgets down to actual * 1.15 to cut fees
        if (
          attempt === 0 &&
          !isExplicit &&
          (allocated.mem > actual.mem * 1.25 ||
            allocated.steps > actual.steps * 1.25)
        ) {
          return {
            budget: {
              mem: Math.ceil(actual.mem * 1.15),
              steps: Math.ceil(actual.steps * 1.15),
            },
            changed: true,
          };
        }
        return { budget: allocated, changed: false };
      };

      const nextSpend = adjustTag(
        "SPEND",
        curBudgets.spend,
        Boolean(explicitExUnits?.spend)
      );
      const nextReward = adjustTag(
        "REWARD",
        curBudgets.reward,
        Boolean(explicitExUnits?.withdraw)
      );
      const nextMint = curBudgets.mint
        ? adjustTag("MINT", curBudgets.mint, Boolean(explicitExUnits?.mint))
        : { budget: undefined, changed: false };
      const nextCert = curBudgets.cert
        ? adjustTag("CERT", curBudgets.cert, Boolean(explicitExUnits?.cert))
        : { budget: undefined, changed: false };

      if (
        !nextSpend.changed &&
        !nextReward.changed &&
        !nextMint.changed &&
        !nextCert.changed
      ) {
        return unsignedTx;
      }

      curBudgets = {
        spend: nextSpend.budget,
        reward: nextReward.budget,
        mint: nextMint.budget,
        cert: nextCert.budget,
      };
    }

    throw new Error(
      "WOTS+ ExUnits auto-fit failed to converge after 4 attempts"
    );
  }

  /**
   * Spend PQ Vault UTxOs + rotate WOTS+ commitment (`nonce -> nonce + 1`) using
   * two-pass deterministic signing (`computeTxSigHashFromCbor` -> 2,144-byte WOTS+ sig).
   * Zero Ed25519 keys are required for wallet authorization.
   */
  async spendAndRotate(
    outputs: PaymentOutput[],
    options?: TxActionOptions
  ): Promise<TxBuildResult> {
    const synced = await this.syncWallet();
    const nextKey = this.wotsKeys.deriveKey(
      synced.currentNonce + 1,
      this.config.nftPolicyId
    );
    const funding = await this.resolveFundingContext(options);

    let selectedVaults = selectVaultUtxosForOutputs(synced.vaultUtxos, outputs);
    if (
      outputs.length === 0 &&
      selectedVaults.length === 0 &&
      funding.feeUtxos.length === 0 &&
      synced.vaultUtxos.length > 0
    ) {
      const richest = [...synced.vaultUtxos].sort((a, b) =>
        getLovelace(b) > getLovelace(a) ? 1 : -1
      )[0];
      if (richest) selectedVaults = [richest];
    }

    const spendEx = options?.exUnits?.spend ?? this.spendExUnits;
    const withdrawEx = options?.exUnits?.withdraw ?? this.withdrawExUnits;
    const targetChangeAddress =
      options?.changeAddress ??
      (outputs.length === 0 && funding.fundingChangeAddress
        ? funding.fundingChangeAddress
        : this.config.walletAddress);
    const resolvedInputs = [
      synced.stateUtxo,
      ...selectedVaults,
      ...funding.feeUtxos,
      funding.collateralUtxo,
    ];

    const buildWithSig = async (
      sigHex: string,
      budgets: FixedBudgets,
      pinnedFee?: string
    ): Promise<string> => {
      // Fix exact ExUnits per tag during draft/final build so inputs, outputs & fee stay identical
      const txBuilder = new MeshTxBuilder({
        fetcher: this.fetcher,
        submitter: this.submitter,
        evaluator: createFixedBudgetEvaluator(budgets),
      });
      if (pinnedFee) {
        txBuilder.setFee(pinnedFee);
      }

      this.attachScriptSpendInput(txBuilder, synced.stateUtxo, budgets.spend);
      for (const v of selectedVaults) {
        this.attachScriptSpendInput(txBuilder, v, budgets.spend);
      }

      this.attachWithdraw(
        txBuilder,
        encodePqSpendAndRotateRedeemer(sigHex, nextKey.pkRootHex),
        budgets.reward,
        options?.withdrawLovelace ?? "0"
      );

      const nextDatum = encodePqWalletDatum({
        version: synced.datum.version,
        nextPkRoot: nextKey.pkRootHex,
        nonce: synced.datum.nonce + 1,
      });

      const preservedStateAmount: Asset[] = synced.stateUtxo.output.amount.map(
        (a) => ({ unit: a.unit, quantity: a.quantity })
      );

      txBuilder
        .txOut(this.config.walletAddress, preservedStateAmount)
        .txOutInlineDatumValue(nextDatum);

      for (const out of outputs) {
        txBuilder.txOut(out.address, out.assets);
      }

      if (outputs.length === 0 && funding.feeUtxos.length > 0) {
        txBuilder.selectUtxosFrom(funding.feeUtxos);
      }
      if (options?.invalidBefore !== undefined) {
        txBuilder.invalidBefore(options.invalidBefore);
      }
      if (options?.invalidHereafter !== undefined) {
        txBuilder.invalidHereafter(options.invalidHereafter);
      }

      txBuilder
        .txInCollateral(
          funding.collateralUtxo.input.txHash,
          funding.collateralUtxo.input.outputIndex,
          funding.collateralUtxo.output.amount,
          funding.collateralUtxo.output.address
        )
        .changeAddress(targetChangeAddress);

      return txBuilder.complete();
    };

    const unsignedTx = await this.executeTwoPassWotsBuild(
      synced.datum.nonce,
      { spend: spendEx, reward: withdrawEx },
      resolvedInputs,
      targetChangeAddress,
      options,
      buildWithSig
    );

    const signedTx = funding.wallet
      ? await funding.wallet.signTx(unsignedTx, true)
      : unsignedTx;

    let txHash: string | undefined;
    if (options?.submit ?? this.autoSubmit) {
      txHash = await submitSignedTransaction(
        signedTx,
        this.submitter,
        funding.wallet
      );
    }

    return { unsignedTx, signedTx, txHash };
  }

  async rotateOnly(options?: TxActionOptions): Promise<TxBuildResult> {
    return this.spendAndRotate([], options);
  }

  /**
   * Delegate the PQ Vault's script stake credential to an SPO pool (and optionally a
   * Conway DRep, defaulting to `alwaysAbstain` so staking rewards can be withdrawn later)
   * using a single WOTS+ signature + nonce rotation.
   */
  async delegateStake(
    poolId: string,
    drep: DRep = { alwaysAbstain: null },
    options?: TxActionOptions & { skipVoteDelegation?: boolean }
  ): Promise<TxBuildResult> {
    const synced = await this.syncWallet();
    const nextKey = this.wotsKeys.deriveKey(
      synced.currentNonce + 1,
      this.config.nftPolicyId
    );
    const funding = await this.resolveFundingContext(options);

    const richestVault = [...synced.vaultUtxos]
      .filter((u) => getLovelace(u) >= 2_500_000n)
      .sort((a, b) =>
        getLovelace(b) > getLovelace(a) ? 1 : getLovelace(b) < getLovelace(a) ? -1 : 0
      )[0];

    const spendEx = options?.exUnits?.spend ?? this.spendExUnits;
    const withdrawEx = options?.exUnits?.withdraw ?? this.withdrawExUnits;
    const certEx = options?.exUnits?.cert ?? DEFAULT_PQ_CERT_BUDGET;
    const targetChangeAddress =
      options?.changeAddress ??
      (richestVault
        ? this.config.walletAddress
        : (funding.fundingChangeAddress ?? this.config.walletAddress));
    const resolvedInputs = [
      synced.stateUtxo,
      ...(richestVault ? [richestVault] : []),
      ...funding.feeUtxos,
      funding.collateralUtxo,
    ];

    const buildWithSig = async (
      sigHex: string,
      budgets: FixedBudgets,
      pinnedFee?: string
    ): Promise<string> => {
      const txBuilder = new MeshTxBuilder({
        fetcher: this.fetcher,
        submitter: this.submitter,
        evaluator: createFixedBudgetEvaluator(budgets),
      });
      if (pinnedFee) {
        txBuilder.setFee(pinnedFee);
      }

      this.attachScriptSpendInput(txBuilder, synced.stateUtxo, budgets.spend);
      if (richestVault) {
        this.attachScriptSpendInput(txBuilder, richestVault, budgets.spend);
      }

      txBuilder.delegateStakeCertificate(this.config.rewardAddress, poolId);
      this.attachCertificateWitness(
        txBuilder,
        budgets.cert ?? DEFAULT_PQ_CERT_BUDGET
      );

      if (!options?.skipVoteDelegation) {
        txBuilder.voteDelegationCertificate(drep, this.config.rewardAddress);
        this.attachCertificateWitness(
          txBuilder,
          budgets.cert ?? DEFAULT_PQ_CERT_BUDGET
        );
      }

      this.attachWithdraw(
        txBuilder,
        encodePqSpendAndRotateRedeemer(sigHex, nextKey.pkRootHex),
        budgets.reward,
        options?.withdrawLovelace ?? "0"
      );

      const nextDatum = encodePqWalletDatum({
        version: synced.datum.version,
        nextPkRoot: nextKey.pkRootHex,
        nonce: synced.datum.nonce + 1,
      });

      const preservedStateAmount: Asset[] = synced.stateUtxo.output.amount.map(
        (a) => ({ unit: a.unit, quantity: a.quantity })
      );

      txBuilder
        .txOut(this.config.walletAddress, preservedStateAmount)
        .txOutInlineDatumValue(nextDatum);

      if (!richestVault && funding.feeUtxos.length > 0) {
        txBuilder.selectUtxosFrom(funding.feeUtxos);
      }
      if (options?.invalidBefore !== undefined) {
        txBuilder.invalidBefore(options.invalidBefore);
      }
      if (options?.invalidHereafter !== undefined) {
        txBuilder.invalidHereafter(options.invalidHereafter);
      }

      txBuilder
        .txInCollateral(
          funding.collateralUtxo.input.txHash,
          funding.collateralUtxo.input.outputIndex,
          funding.collateralUtxo.output.amount,
          funding.collateralUtxo.output.address
        )
        .changeAddress(targetChangeAddress);

      return txBuilder.complete();
    };

    const unsignedTx = await this.executeTwoPassWotsBuild(
      synced.datum.nonce,
      { spend: spendEx, reward: withdrawEx, cert: certEx },
      resolvedInputs,
      targetChangeAddress,
      options,
      buildWithSig
    );

    const signedTx = funding.wallet
      ? await funding.wallet.signTx(unsignedTx, true)
      : unsignedTx;

    let txHash: string | undefined;
    if (options?.submit ?? this.autoSubmit) {
      txHash = await submitSignedTransaction(
        signedTx,
        this.submitter,
        funding.wallet
      );
    }

    return { unsignedTx, signedTx, txHash };
  }

  /**
   * Claim accumulated staking rewards from `rewardAddress` via a WOTS+ authorized
   * withdrawal (`amount > 0`) while rotating `nonce -> nonce + 1`.
   *
   * When `destinationAddress` is omitted, rewards auto-compound back into the PQ Vault.
   */
  async claimRewards(
    destinationAddress?: string,
    options?: TxActionOptions & { rewardsLovelace?: string }
  ): Promise<TxBuildResult & { claimedLovelace: string }> {
    const accountRewards =
      options?.rewardsLovelace ??
      (await this.fetcher.fetchAccountInfo(this.config.rewardAddress)).rewards;

    const rewardsBig = BigInt(accountRewards);
    if (rewardsBig <= 0n) {
      throw new Error(
        `No withdrawable staking rewards available at ${this.config.rewardAddress}`
      );
    }

    const synced = await this.syncWallet();
    const nextKey = this.wotsKeys.deriveKey(
      synced.currentNonce + 1,
      this.config.nftPolicyId
    );
    const funding = await this.resolveFundingContext(options);

    // Rewards >= 2.5 ADA cleanly cover fee + min-UTxO change without touching Vault principal
    const needsFeeSupport = rewardsBig < 2_500_000n;
    const richestVault = needsFeeSupport
      ? [...synced.vaultUtxos]
          .filter((u) => getLovelace(u) >= 2_500_000n)
          .sort((a, b) =>
            getLovelace(b) > getLovelace(a)
              ? 1
              : getLovelace(b) < getLovelace(a)
                ? -1
                : 0
          )[0]
      : undefined;

    const spendEx = options?.exUnits?.spend ?? this.spendExUnits;
    const withdrawEx = options?.exUnits?.withdraw ?? this.withdrawExUnits;
    const targetChange =
      options?.changeAddress ??
      (destinationAddress && !richestVault
        ? destinationAddress
        : this.config.walletAddress);
    const resolvedInputs = [
      synced.stateUtxo,
      ...(richestVault ? [richestVault] : []),
      ...funding.feeUtxos,
      funding.collateralUtxo,
    ];

    const buildWithSig = async (
      sigHex: string,
      budgets: FixedBudgets,
      pinnedFee?: string
    ): Promise<string> => {
      const txBuilder = new MeshTxBuilder({
        fetcher: this.fetcher,
        submitter: this.submitter,
        evaluator: createFixedBudgetEvaluator(budgets),
      });
      if (pinnedFee) {
        txBuilder.setFee(pinnedFee);
      }

      this.attachScriptSpendInput(txBuilder, synced.stateUtxo, budgets.spend);
      if (richestVault) {
        this.attachScriptSpendInput(txBuilder, richestVault, budgets.spend);
      }

      this.attachWithdraw(
        txBuilder,
        encodePqSpendAndRotateRedeemer(sigHex, nextKey.pkRootHex),
        budgets.reward,
        rewardsBig.toString()
      );

      const nextDatum = encodePqWalletDatum({
        version: synced.datum.version,
        nextPkRoot: nextKey.pkRootHex,
        nonce: synced.datum.nonce + 1,
      });

      const preservedStateAmount: Asset[] = synced.stateUtxo.output.amount.map(
        (a) => ({ unit: a.unit, quantity: a.quantity })
      );

      txBuilder
        .txOut(this.config.walletAddress, preservedStateAmount)
        .txOutInlineDatumValue(nextDatum);

      if (destinationAddress && richestVault) {
        txBuilder.txOut(destinationAddress, [
          { unit: "lovelace", quantity: rewardsBig.toString() },
        ]);
      }

      if (needsFeeSupport && !richestVault && funding.feeUtxos.length > 0) {
        txBuilder.selectUtxosFrom(funding.feeUtxos);
      }
      if (options?.invalidBefore !== undefined) {
        txBuilder.invalidBefore(options.invalidBefore);
      }
      if (options?.invalidHereafter !== undefined) {
        txBuilder.invalidHereafter(options.invalidHereafter);
      }

      txBuilder
        .txInCollateral(
          funding.collateralUtxo.input.txHash,
          funding.collateralUtxo.input.outputIndex,
          funding.collateralUtxo.output.amount,
          funding.collateralUtxo.output.address
        )
        .changeAddress(targetChange);

      return txBuilder.complete();
    };

    const unsignedTx = await this.executeTwoPassWotsBuild(
      synced.datum.nonce,
      { spend: spendEx, reward: withdrawEx },
      resolvedInputs,
      targetChange,
      options,
      buildWithSig
    );

    const signedTx = funding.wallet
      ? await funding.wallet.signTx(unsignedTx, true)
      : unsignedTx;

    let txHash: string | undefined;
    if (options?.submit ?? this.autoSubmit) {
      txHash = await submitSignedTransaction(
        signedTx,
        this.submitter,
        funding.wallet
      );
    }

    return {
      unsignedTx,
      signedTx,
      txHash,
      claimedLovelace: rewardsBig.toString(),
    };
  }

  async closeWallet(
    destinationAddress: string,
    threadNftScriptCbor?: string,
    options?: TxActionOptions
  ): Promise<TxBuildResult> {
    const resolvedNftScriptCbor =
      threadNftScriptCbor ?? this.config.threadNftScriptCbor;
    if (!resolvedNftScriptCbor) {
      throw new Error(
        "threadNftScriptCbor is required to burn the Thread NFT on close"
      );
    }
    const synced = await this.syncWallet();
    const funding = await this.resolveFundingContext(options);
    const spendEx = options?.exUnits?.spend ?? this.spendExUnits;
    const withdrawEx = options?.exUnits?.withdraw ?? this.withdrawExUnits;
    const mintEx = options?.exUnits?.mint ?? DEFAULT_PQ_MINT_BUDGET;
    const resolvedInputs = [synced.stateUtxo, ...synced.vaultUtxos];

    const buildWithSig = async (
      sigHex: string,
      budgets: FixedBudgets,
      pinnedFee?: string
    ): Promise<string> => {
      const txBuilder = new MeshTxBuilder({
        fetcher: this.fetcher,
        submitter: this.submitter,
        evaluator: createFixedBudgetEvaluator(budgets),
      });
      if (pinnedFee) {
        txBuilder.setFee(pinnedFee);
      }
      this.attachScriptSpendInput(txBuilder, synced.stateUtxo, budgets.spend);
      for (const v of synced.vaultUtxos) {
        this.attachScriptSpendInput(txBuilder, v, budgets.spend);
      }
      this.attachWithdraw(
        txBuilder,
        encodePqCloseRedeemer(sigHex),
        budgets.reward
      );
      txBuilder
        .mintPlutusScriptV3()
        .mint("-1", this.config.nftPolicyId, STATE_TOKEN_NAME_HEX)
        .mintingScript(resolvedNftScriptCbor)
        .mintRedeemerValue(
          encodeBurnStateRedeemer(),
          "Mesh",
          budgets.mint ?? mintEx
        );

      if (options?.invalidBefore !== undefined) {
        txBuilder.invalidBefore(options.invalidBefore);
      }
      if (options?.invalidHereafter !== undefined) {
        txBuilder.invalidHereafter(options.invalidHereafter);
      }

      txBuilder
        .txInCollateral(
          funding.collateralUtxo.input.txHash,
          funding.collateralUtxo.input.outputIndex,
          funding.collateralUtxo.output.amount,
          funding.collateralUtxo.output.address
        )
        .changeAddress(destinationAddress);
      return txBuilder.complete();
    };

    const unsignedTx = await this.executeTwoPassWotsBuild(
      synced.datum.nonce,
      { spend: spendEx, reward: withdrawEx, mint: mintEx },
      resolvedInputs,
      destinationAddress,
      options,
      buildWithSig
    );

    const signedTx = funding.wallet
      ? await funding.wallet.signTx(unsignedTx, true)
      : unsignedTx;

    let txHash: string | undefined;
    if (options?.submit ?? this.autoSubmit) {
      txHash = await submitSignedTransaction(
        signedTx,
        this.submitter,
        funding.wallet
      );
    }
    return { unsignedTx, signedTx, txHash };
  }

  /**
   * Atomically migrate funds + singleton Thread NFT from this single-sig `v2`
   * `wallet_pq` Vault to another validator (such as `wallet_multisig_pq` v3)
   * using a WOTS+ `PqMigrate` proof.
   */
  async migrateWallet(
    targetScriptHash: string,
    targetAddress: string,
    targetInlineDatum: Data,
    options?: TxActionOptions
  ): Promise<TxBuildResult> {
    const synced = await this.syncWallet();
    const funding = await this.resolveFundingContext(options);
    const spendEx = options?.exUnits?.spend ?? this.spendExUnits;
    const withdrawEx = options?.exUnits?.withdraw ?? this.withdrawExUnits;
    const resolvedInputs = [synced.stateUtxo, ...synced.vaultUtxos];

    const buildWithSig = async (
      sigHex: string,
      budgets: FixedBudgets,
      pinnedFee?: string
    ): Promise<string> => {
      const txBuilder = new MeshTxBuilder({
        fetcher: this.fetcher,
        submitter: this.submitter,
        evaluator: createFixedBudgetEvaluator(budgets),
      });
      if (pinnedFee) {
        txBuilder.setFee(pinnedFee);
      }

      this.attachScriptSpendInput(txBuilder, synced.stateUtxo, budgets.spend);
      for (const v of synced.vaultUtxos) {
        this.attachScriptSpendInput(txBuilder, v, budgets.spend);
      }

      this.attachWithdraw(
        txBuilder,
        encodePqMigrateRedeemer(sigHex, targetScriptHash),
        budgets.reward
      );

      const preservedStateAmount: Asset[] = synced.stateUtxo.output.amount.map(
        (a) => ({ unit: a.unit, quantity: a.quantity })
      );

      txBuilder
        .txOut(targetAddress, preservedStateAmount)
        .txOutInlineDatumValue(targetInlineDatum);

      if (options?.invalidBefore !== undefined) {
        txBuilder.invalidBefore(options.invalidBefore);
      }
      if (options?.invalidHereafter !== undefined) {
        txBuilder.invalidHereafter(options.invalidHereafter);
      }

      txBuilder
        .txInCollateral(
          funding.collateralUtxo.input.txHash,
          funding.collateralUtxo.input.outputIndex,
          funding.collateralUtxo.output.amount,
          funding.collateralUtxo.output.address
        )
        .changeAddress(targetAddress);

      return txBuilder.complete();
    };

    const unsignedTx = await this.executeTwoPassWotsBuild(
      synced.datum.nonce,
      { spend: spendEx, reward: withdrawEx },
      resolvedInputs,
      targetAddress,
      options,
      buildWithSig
    );

    const signedTx = funding.wallet
      ? await funding.wallet.signTx(unsignedTx, true)
      : unsignedTx;

    let txHash: string | undefined;
    if (options?.submit ?? this.autoSubmit) {
      txHash = await submitSignedTransaction(
        signedTx,
        this.submitter,
        funding.wallet
      );
    }
    return { unsignedTx, signedTx, txHash };
  }
}
