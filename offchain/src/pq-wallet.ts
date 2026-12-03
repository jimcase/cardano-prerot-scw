import {
  MeshTxBuilder,
  mConStr0,
  type Action,
  type Asset,
  type Budget,
  type Data,
  type IEvaluator,
  type IFetcher,
  type ISubmitter,
  type MeshWallet,
  type Network,
  type UTxO,
} from "@meshsdk/core";
import { Serialization } from "@meshsdk/core-cst";
import { getRefLockScript, type PqWalletScriptConfig } from "./blueprint.js";
import { STATE_TOKEN_NAME_HEX, encodeBurnStateRedeemer } from "./datum.js";
import { createLocalEvaluator } from "./private-submitter.js";
import {
  WOTS_SIG_LENGTH,
  WotsKeyManager,
  computeTxSigHashFromCbor,
  decodePqWalletDatum,
  encodePqCloseRedeemer,
  encodePqSpendAndRotateRedeemer,
  encodePqWalletDatum,
  type DerivedWotsKey,
  type PqWalletDatumModel,
} from "./wots.js";
import type {
  DeployRefScriptResult,
  PaymentOutput,
  PlutusBlueprint,
  TxActionOptions,
  TxBuildResult,
} from "./types.js";

const DEFAULT_PQ_SPEND_BUDGET: Budget = { mem: 600_000, steps: 200_000_000 };
const DEFAULT_PQ_WITHDRAW_BUDGET: Budget = {
  mem: 7_500_000,
  steps: 2_500_000_000,
};
const DEFAULT_PQ_REF_SCRIPT_LOVELACE = "35000000";

const REDEEMER_TAG_NAMES: Record<number, Action["tag"]> = {
  0: "SPEND",
  1: "MINT",
  2: "CERT",
  3: "REWARD",
};

const NOOP_EVALUATOR: IEvaluator = {
  evaluateTx: async (txHex: string) => {
    const parsed = Serialization.Transaction.fromCbor(
      txHex as Serialization.TxCBOR
    );
    const redeemers = parsed.witnessSet().redeemers()?.values() ?? [];
    return redeemers.map((r) => ({
      index: Number(r.index()),
      tag: REDEEMER_TAG_NAMES[Number(r.tag())] ?? "SPEND",
      budget: {
        mem: Number(r.exUnits().mem()),
        steps: Number(r.exUnits().steps()),
      },
    }));
  },
};

function assetUnit(policyId: string, assetNameHex: string): string {
  return `${policyId.toLowerCase()}${assetNameHex.toLowerCase()}`;
}

function getLovelace(utxo: UTxO): bigint {
  const entry = utxo.output.amount.find((a) => a.unit === "lovelace");
  return entry ? BigInt(entry.quantity) : 0n;
}

function hasThreadNft(utxo: UTxO, nftPolicyId: string): boolean {
  const unit = assetUnit(nftPolicyId, STATE_TOKEN_NAME_HEX);
  return utxo.output.amount.some(
    (a) => a.unit.toLowerCase() === unit && BigInt(a.quantity) === 1n
  );
}

function sameOutRef(a: UTxO, b: UTxO): boolean {
  return (
    a.input.txHash === b.input.txHash &&
    a.input.outputIndex === b.input.outputIndex
  );
}

function pickCollateralUtxo(utxos: UTxO[]): UTxO {
  const pureAda = utxos
    .filter(
      (u) =>
        u.output.amount.length === 1 &&
        u.output.amount[0]?.unit === "lovelace" &&
        BigInt(u.output.amount[0].quantity) >= 5_000_000n
    )
    .sort((a, b) =>
      getLovelace(a) < getLovelace(b) ? -1 : getLovelace(a) > getLovelace(b) ? 1 : 0
    );
  if (pureAda[0]) return pureAda[0];
  const fallback = [...utxos]
    .filter((u) => getLovelace(u) >= 5_000_000n)
    .sort((a, b) =>
      getLovelace(a) < getLovelace(b) ? -1 : getLovelace(a) > getLovelace(b) ? 1 : 0
    );
  if (!fallback[0]) {
    throw new Error(
      "No suitable collateral UTxO (>= 5 ADA) found in funding wallet"
    );
  }
  return fallback[0];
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
  fundingWallet?: MeshWallet;
  spendExUnits?: Budget;
  withdrawExUnits?: Budget;
  submit?: boolean;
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
  private readonly fundingWallet?: MeshWallet;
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
    this.preflightEvaluator =
      options.evaluator ??
      (options.useLocalEvaluator
        ? createLocalEvaluator(options.fetcher, options.network)
        : undefined);
    this.fundingWallet = options.fundingWallet;
    this.spendExUnits = options.spendExUnits ?? DEFAULT_PQ_SPEND_BUDGET;
    this.withdrawExUnits =
      options.withdrawExUnits ?? DEFAULT_PQ_WITHDRAW_BUDGET;
    this.autoSubmit = options.submit ?? false;
  }

  /**
   * Register the `wallet_pq` stake credential AND deploy its immutable Reference Script UTxO
   * at `ref_lock` in a single setup transaction before migrating funds from v1.
   */
  async registerStakeAndDeployRefScript(options?: {
    fundingWallet?: MeshWallet;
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
    const collateralUtxo = pickCollateralUtxo(utxos);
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
      if (!this.submitter) {
        throw new Error("submit=true requested but no submitter configured");
      }
      txHash = await this.submitter.submitTx(signedTx);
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

  private attachWithdrawZero(
    txBuilder: MeshTxBuilder,
    redeemer: Data,
    exUnits: Budget
  ): void {
    const ref = this.config.refScriptUtxo;
    const scriptSize = String(this.config.walletScriptCbor.length / 2);

    txBuilder
      .withdrawalPlutusScriptV3()
      .withdrawal(this.config.rewardAddress, "0");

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

  private async resolveFundingContext(options?: TxActionOptions): Promise<{
    wallet?: MeshWallet;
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
    const collateralUtxo = pickCollateralUtxo(utxos);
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

    const buildWithSig = async (sigHex: string): Promise<string> => {
      // Disable auto-evaluation during draft/final build so fixed exUnits lock identical fee/inputs/outputs
      const txBuilder = new MeshTxBuilder({
        fetcher: this.fetcher,
        submitter: this.submitter,
        evaluator: NOOP_EVALUATOR,
      });

      this.attachScriptSpendInput(txBuilder, synced.stateUtxo, spendEx);
      for (const v of selectedVaults) {
        this.attachScriptSpendInput(txBuilder, v, spendEx);
      }

      this.attachWithdrawZero(
        txBuilder,
        encodePqSpendAndRotateRedeemer(sigHex, nextKey.pkRootHex),
        withdrawEx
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
        .changeAddress(
          options?.changeAddress ??
            (outputs.length === 0 && funding.fundingChangeAddress
              ? funding.fundingChangeAddress
              : this.config.walletAddress)
        );

      return txBuilder.complete();
    };

    // Pass 1: Draft build with 2,144-byte zero placeholder to fix inputs, outputs & fee
    const dummySig = "00".repeat(WOTS_SIG_LENGTH);
    const draftUnsignedTx = await buildWithSig(dummySig);
    const msgHash = computeTxSigHashFromCbor(
      this.config.nftPolicyId,
      synced.datum.nonce,
      draftUnsignedTx
    );

    // Pass 2: Sign fixed tx digest with WOTS+ key at currentNonce and rebuild
    const realSig = this.wotsKeys.signDigest(
      synced.datum.nonce,
      this.config.nftPolicyId,
      msgHash
    );
    const unsignedTx = await buildWithSig(realSig);

    const finalMsgHash = computeTxSigHashFromCbor(
      this.config.nftPolicyId,
      synced.datum.nonce,
      unsignedTx
    );
    if (finalMsgHash !== msgHash) {
      throw new Error(
        `WOTS+ deterministic tx hash mismatch between draft (${msgHash}) and final (${finalMsgHash})`
      );
    }

    // Optional pre-flight evaluation (local Scalus or configured evaluator) without altering signed fee
    if (this.preflightEvaluator) {
      const actions = await this.preflightEvaluator.evaluateTx(unsignedTx);
      for (const act of actions) {
        if (act.tag === "REWARD") {
          if (
            act.budget.mem > withdrawEx.mem ||
            act.budget.steps > withdrawEx.steps
          ) {
            throw new Error(
              `WOTS+ withdraw ExUnits (${act.budget.mem} mem, ${act.budget.steps} steps) exceed configured budget (${withdrawEx.mem} mem, ${withdrawEx.steps} steps)`
            );
          }
        }
      }
    }

    const signedTx = funding.wallet
      ? await funding.wallet.signTx(unsignedTx, true)
      : unsignedTx;

    let txHash: string | undefined;
    if (options?.submit ?? this.autoSubmit) {
      if (!this.submitter) {
        throw new Error("submit=true requested but no submitter configured");
      }
      txHash = await this.submitter.submitTx(signedTx);
    }

    return { unsignedTx, signedTx, txHash };
  }

  async rotateOnly(options?: TxActionOptions): Promise<TxBuildResult> {
    return this.spendAndRotate([], options);
  }

  async closeWallet(
    destinationAddress: string,
    threadNftScriptCbor: string,
    options?: TxActionOptions
  ): Promise<TxBuildResult> {
    const synced = await this.syncWallet();
    const funding = await this.resolveFundingContext(options);
    const spendEx = options?.exUnits?.spend ?? this.spendExUnits;
    const withdrawEx = options?.exUnits?.withdraw ?? this.withdrawExUnits;
    const mintEx = options?.exUnits?.mint ?? { mem: 400_000, steps: 120_000_000 };

    const buildWithSig = async (sigHex: string): Promise<string> => {
      const txBuilder = new MeshTxBuilder({
        fetcher: this.fetcher,
        submitter: this.submitter,
        evaluator: NOOP_EVALUATOR,
      });
      this.attachScriptSpendInput(txBuilder, synced.stateUtxo, spendEx);
      for (const v of synced.vaultUtxos) {
        this.attachScriptSpendInput(txBuilder, v, spendEx);
      }
      this.attachWithdrawZero(
        txBuilder,
        encodePqCloseRedeemer(sigHex),
        withdrawEx
      );
      txBuilder
        .mintPlutusScriptV3()
        .mint("-1", this.config.nftPolicyId, STATE_TOKEN_NAME_HEX)
        .mintingScript(threadNftScriptCbor)
        .mintRedeemerValue(encodeBurnStateRedeemer(), "Mesh", mintEx)
        .txInCollateral(
          funding.collateralUtxo.input.txHash,
          funding.collateralUtxo.input.outputIndex,
          funding.collateralUtxo.output.amount,
          funding.collateralUtxo.output.address
        )
        .changeAddress(destinationAddress);
      return txBuilder.complete();
    };

    const dummySig = "00".repeat(WOTS_SIG_LENGTH);
    const draft = await buildWithSig(dummySig);
    const msgHash = computeTxSigHashFromCbor(
      this.config.nftPolicyId,
      synced.datum.nonce,
      draft
    );
    const realSig = this.wotsKeys.signDigest(
      synced.datum.nonce,
      this.config.nftPolicyId,
      msgHash
    );
    const unsignedTx = await buildWithSig(realSig);
    const signedTx = funding.wallet
      ? await funding.wallet.signTx(unsignedTx, true)
      : unsignedTx;

    let txHash: string | undefined;
    if (options?.submit ?? this.autoSubmit) {
      if (!this.submitter) {
        throw new Error("submit=true requested but no submitter configured");
      }
      txHash = await this.submitter.submitTx(signedTx);
    }
    return { unsignedTx, signedTx, txHash };
  }
}
