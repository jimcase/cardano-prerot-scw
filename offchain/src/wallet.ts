import {
  MeshTxBuilder,
  mConStr0,
  type Asset,
  type Budget,
  type Data,
  type IEvaluator,
  type IFetcher,
  type ISubmitter,
  type MeshWallet,
  type UTxO,
} from "@meshsdk/core";
import { deriveWalletScripts, getRefLockScript, loadBlueprint } from "./blueprint.js";
import { PreRotKeyManager } from "./crypto.js";
import { createLocalEvaluator } from "./private-submitter.js";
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
} from "./datum.js";
import type {
  DeployRefScriptResult,
  InitWalletResult,
  OutputRef,
  PaymentOutput,
  PlutusBlueprint,
  PreRotWalletOptions,
  RecoveryResult,
  SyncedWalletState,
  TxActionOptions,
  TxBuildResult,
  WalletInstanceConfig,
} from "./types.js";

const DEFAULT_STATE_LOVELACE = "2000000";
const DEFAULT_REF_SCRIPT_LOVELACE = "15000000";

function assetUnit(policyId: string, assetNameHex: string): string {
  return `${policyId.toLowerCase()}${assetNameHex.toLowerCase()}`;
}

function getLovelace(utxo: UTxO): bigint {
  const entry = utxo.output.amount.find((a) => a.unit === "lovelace");
  return entry ? BigInt(entry.quantity) : 0n;
}

function hasThreadNft(utxo: UTxO, nftPolicyId: string): boolean {
  const unit = assetUnit(nftPolicyId, STATE_TOKEN_NAME_HEX);
  return utxo.output.amount.some((a) => a.unit.toLowerCase() === unit && BigInt(a.quantity) === 1n);
}

function pickCollateralUtxo(utxos: UTxO[]): UTxO {
  const pureAda = utxos
    .filter(
      (u) =>
        u.output.amount.length === 1 &&
        u.output.amount[0]?.unit === "lovelace" &&
        BigInt(u.output.amount[0].quantity) >= 3_000_000n
    )
    .sort((a, b) => (getLovelace(a) < getLovelace(b) ? -1 : getLovelace(a) > getLovelace(b) ? 1 : 0));
  if (pureAda[0]) return pureAda[0];
  const fallback = [...utxos]
    .filter((u) => getLovelace(u) >= 3_000_000n)
    .sort((a, b) => (getLovelace(a) < getLovelace(b) ? -1 : getLovelace(a) > getLovelace(b) ? 1 : 0));
  if (!fallback[0]) {
    throw new Error("No suitable collateral UTxO (>= 3 ADA) found in funding wallet");
  }
  return fallback[0];
}

function sameOutRef(a: UTxO, b: UTxO): boolean {
  return a.input.txHash === b.input.txHash && a.input.outputIndex === b.input.outputIndex;
}

function mergeAssetTotals(outputs: PaymentOutput[]): Map<string, bigint> {
  const totals = new Map<string, bigint>();
  for (const out of outputs) {
    for (const asset of out.assets) {
      const unit = asset.unit.toLowerCase();
      totals.set(unit, (totals.get(unit) ?? 0n) + BigInt(asset.quantity));
    }
  }
  return totals;
}

function selectVaultUtxosForOutputs(
  vaultUtxos: UTxO[],
  outputs: PaymentOutput[],
  feeBufferLovelace = 3_000_000n
): UTxO[] {
  if (outputs.length === 0) {
    return [];
  }
  const required = mergeAssetTotals(outputs);
  required.set("lovelace", (required.get("lovelace") ?? 0n) + feeBufferLovelace);

  const accumulated = new Map<string, bigint>();
  const selected: UTxO[] = [];

  // Prefer larger ADA UTxOs first for deterministic, compact coin selection
  const sorted = [...vaultUtxos].sort((a, b) => {
    const diff = getLovelace(b) - getLovelace(a);
    return diff > 0n ? 1 : diff < 0n ? -1 : 0;
  });

  const isSatisfied = () => {
    for (const [unit, need] of required.entries()) {
      if ((accumulated.get(unit) ?? 0n) < need) return false;
    }
    return true;
  };

  for (const utxo of sorted) {
    if (isSatisfied()) break;
    selected.push(utxo);
    for (const asset of utxo.output.amount) {
      const unit = asset.unit.toLowerCase();
      accumulated.set(unit, (accumulated.get(unit) ?? 0n) + BigInt(asset.quantity));
    }
  }

  if (!isSatisfied()) {
    throw new Error("Insufficient Vault UTxOs to cover requested outputs and fee buffer");
  }
  return selected;
}

export class PreRotWallet {
  public readonly keyManager: PreRotKeyManager;
  public readonly config: WalletInstanceConfig;
  private readonly fetcher: IFetcher;
  private readonly submitter?: ISubmitter;
  private readonly evaluator?: IEvaluator;
  private readonly fundingWallet?: MeshWallet;
  private readonly defaultExUnits?: Budget;
  private readonly autoSubmit: boolean;

  constructor(
    keyManager: PreRotKeyManager,
    config: WalletInstanceConfig,
    options: PreRotWalletOptions
  ) {
    this.keyManager = keyManager;
    this.config = config;
    this.fetcher = options.fetcher;
    this.submitter = options.submitter;
    this.evaluator =
      options.evaluator ??
      (options.useLocalEvaluator
        ? createLocalEvaluator(options.fetcher, options.network)
        : undefined);
    this.fundingWallet = options.fundingWallet;
    this.defaultExUnits = options.defaultExUnits;
    this.autoSubmit = options.submit ?? false;
  }

  private applyValidityBounds(
    txBuilder: MeshTxBuilder,
    options?: TxActionOptions
  ): void {
    if (options?.invalidBefore !== undefined) {
      txBuilder.invalidBefore(options.invalidBefore);
    }
    if (options?.invalidHereafter !== undefined) {
      txBuilder.invalidHereafter(options.invalidHereafter);
    }
  }

  private createTxBuilder(): MeshTxBuilder {
    return new MeshTxBuilder({
      fetcher: this.fetcher,
      submitter: this.submitter,
      evaluator: this.evaluator,
    });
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
      const fundingChangeAddress =
        wallet ? await wallet.getChangeAddress() : undefined;
      return {
        wallet,
        collateralUtxo: options.collateralUtxo,
        feeUtxos,
        fundingChangeAddress,
      };
    }

    if (!wallet) {
      throw new Error(
        "Either options.collateralUtxo or a fundingWallet must be provided to supply Plutus collateral"
      );
    }

    const utxos = await wallet.getUtxos();
    const collateralUtxo = pickCollateralUtxo(utxos);
    const nonCollateral = utxos.filter((u) => !sameOutRef(u, collateralUtxo));
    const feeUtxos =
      options?.feeUtxos ?? (nonCollateral.length > 0 ? nonCollateral : utxos);
    const fundingChangeAddress = await wallet.getChangeAddress();

    return {
      wallet,
      collateralUtxo,
      feeUtxos,
      fundingChangeAddress,
    };
  }

  private attachScriptSpendInput(
    txBuilder: MeshTxBuilder,
    utxo: UTxO,
    redeemer: Data,
    exUnits?: Budget
  ): void {
    const ref = this.config.refScriptUtxo;
    const scriptSize = String(this.config.walletScriptCbor.length / 2);

    // Omit amount & address so MeshTxBuilder resolves the full UTxO via fetcher
    // and derives datum="inline" (State UTxO) or datum="none" (datumless Vault UTxO).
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

    txBuilder.txInRedeemerValue(redeemer, "Mesh", exUnits);
  }

  private attachWithdrawZero(
    txBuilder: MeshTxBuilder,
    redeemer: Data,
    exUnits?: Budget
  ): void {
    const ref = this.config.refScriptUtxo;
    const scriptSize = String(this.config.walletScriptCbor.length / 2);

    txBuilder.withdrawalPlutusScriptV3().withdrawal(this.config.rewardAddress, "0");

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

  private async finalizeAndSign(
    unsignedTx: string,
    keyIndex: number,
    options?: TxActionOptions,
    fundingWallet?: MeshWallet
  ): Promise<TxBuildResult> {
    let signedTx = await this.keyManager.signTxWithIndex(unsignedTx, keyIndex);
    if (fundingWallet) {
      signedTx = await fundingWallet.signTx(signedTx, true);
    }
    const shouldSubmit = options?.submit ?? this.autoSubmit;
    let txHash: string | undefined;
    if (shouldSubmit) {
      if (!this.submitter) {
        throw new Error("submit=true requested but no submitter configured");
      }
      txHash = await this.submitter.submitTx(signedTx);
    }
    return { unsignedTx, signedTx, txHash };
  }

  /**
   * Phase 2: Initialize a new Pre-Rotated SCW by minting the one-shot Thread NFT,
   * registering the script stake credential, and creating the initial State UTxO (`nonce = 0`).
   */
  static async initWallet(params: {
    keyManager: PreRotKeyManager;
    fundingWallet: MeshWallet;
    fetcher: IFetcher;
    submitter?: ISubmitter;
    evaluator?: IEvaluator;
    networkId?: 0 | 1;
    seedUtxo?: UTxO;
    stateLovelace?: string;
    initialVaultLovelace?: string;
    registerStake?: boolean;
    blueprint?: PlutusBlueprint;
    exUnits?: { mint?: Budget; cert?: Budget };
    submit?: boolean;
  }): Promise<InitWalletResult> {
    const networkId = params.networkId ?? 0;
    const fundingUtxos = await params.fundingWallet.getUtxos();
    if (fundingUtxos.length === 0) {
      throw new Error("Funding wallet has no UTxOs to seed the Thread NFT");
    }

    const collateralUtxo = pickCollateralUtxo(fundingUtxos);
    const nonCollateralUtxos = fundingUtxos.filter(
      (u) => !sameOutRef(u, collateralUtxo)
    );
    const selectableUtxos =
      nonCollateralUtxos.length > 0 ? nonCollateralUtxos : fundingUtxos;

    const seedUtxo =
      params.seedUtxo ??
      selectableUtxos.find((u) => getLovelace(u) >= 50_000_000n) ??
      selectableUtxos[0]!;
    const utxoRef: OutputRef = {
      txHash: seedUtxo.input.txHash,
      outputIndex: seedUtxo.input.outputIndex,
    };

    const config = deriveWalletScripts(
      utxoRef,
      networkId,
      params.blueprint ?? loadBlueprint()
    );
    const initialKey = await params.keyManager.deriveKey(0);
    const changeAddress = await params.fundingWallet.getChangeAddress();
    const stateLovelace = params.stateLovelace ?? DEFAULT_STATE_LOVELACE;
    const nftUnit = assetUnit(config.nftPolicyId, STATE_TOKEN_NAME_HEX);

    const txBuilder = new MeshTxBuilder({
      fetcher: params.fetcher,
      submitter: params.submitter,
      evaluator: params.evaluator,
    });

    // Consume the parameterized seed UTxO so the one-shot policy succeeds.
    txBuilder.txIn(
      seedUtxo.input.txHash,
      seedUtxo.input.outputIndex,
      seedUtxo.output.amount,
      seedUtxo.output.address
    );

    txBuilder
      .mintPlutusScriptV3()
      .mint("1", config.nftPolicyId, STATE_TOKEN_NAME_HEX)
      .mintingScript(config.threadNftScriptCbor)
      .mintRedeemerValue(encodeMintStateRedeemer(), "Mesh", params.exUnits?.mint);

    if (params.registerStake ?? true) {
      txBuilder
        .registerStakeCertificate(config.rewardAddress)
        .certificateScript(config.walletScriptCbor, "V3")
        .certificateRedeemerValue(mConStr0([]), "Mesh", params.exUnits?.cert);
    }

    const initialDatum = encodeWalletDatum({
      version: CURRENT_VERSION,
      nextKeyDigest: initialKey.nextKeyDigestHex,
      nonce: 0,
    });

    txBuilder
      .txOut(config.walletAddress, [
        { unit: "lovelace", quantity: stateLovelace },
        { unit: nftUnit, quantity: "1" },
      ])
      .txOutInlineDatumValue(initialDatum);

    if (params.initialVaultLovelace && BigInt(params.initialVaultLovelace) > 0n) {
      txBuilder.txOut(config.walletAddress, [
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
      if (!params.submitter) {
        throw new Error("submit=true requested but no submitter configured");
      }
      txHash = await params.submitter.submitTx(signedTx);
    }

    return {
      unsignedTx,
      signedTx,
      txHash,
      config,
      initialKey,
    };
  }

  /**
   * Read on-chain State UTxO + Vault UTxOs and verify local HD derivation matches `nonce` & `next_key_digest`.
   */
  async syncWallet(): Promise<SyncedWalletState> {
    const utxos = await this.fetcher.fetchAddressUTxOs(this.config.walletAddress);
    const stateMatches = utxos.filter((u) =>
      hasThreadNft(u, this.config.nftPolicyId)
    );
    if (stateMatches.length !== 1) {
      throw new Error(
        `Expected exactly 1 State UTxO with Thread NFT at ${this.config.walletAddress}, found ${stateMatches.length}`
      );
    }

    const stateUtxo = stateMatches[0]!;
    if (!stateUtxo.output.plutusData) {
      throw new Error("State UTxO is missing inline WalletDatum");
    }

    const datum = decodeWalletDatum(stateUtxo.output.plutusData);
    const expectedKey = await this.keyManager.deriveKey(datum.nonce);
    if (expectedKey.nextKeyDigestHex !== datum.nextKeyDigest) {
      throw new Error(
        `Local key mismatch at nonce=${datum.nonce}: expected ${expectedKey.nextKeyDigestHex}, on-chain ${datum.nextKeyDigest}`
      );
    }

    const vaultUtxos = utxos.filter(
      (u) =>
        !(
          u.input.txHash === stateUtxo.input.txHash &&
          u.input.outputIndex === stateUtxo.input.outputIndex
        )
    );

    const totalVaultLovelace = vaultUtxos.reduce(
      (sum, u) => sum + getLovelace(u),
      0n
    );

    return {
      stateUtxo,
      vaultUtxos,
      datum,
      currentIndex: datum.nonce,
      totalVaultLovelace,
    };
  }

  /**
   * Recover wallet state & active signing key index from zero local state using only the mnemonic + on-chain State UTxO.
   */
  async recoverFromSeed(maxScan = 1000): Promise<RecoveryResult> {
    const utxos = await this.fetcher.fetchAddressUTxOs(this.config.walletAddress);
    const stateMatches = utxos.filter((u) =>
      hasThreadNft(u, this.config.nftPolicyId)
    );
    if (stateMatches.length !== 1) {
      throw new Error(
        `Expected exactly 1 State UTxO during recovery, found ${stateMatches.length}`
      );
    }

    const stateUtxo = stateMatches[0]!;
    if (!stateUtxo.output.plutusData) {
      throw new Error("State UTxO is missing inline WalletDatum");
    }

    const datum = decodeWalletDatum(stateUtxo.output.plutusData);
    const recoveredKey = await this.keyManager.findIndexForDigest(
      datum.nextKeyDigest,
      datum.nonce,
      maxScan
    );

    const vaultUtxos = utxos.filter(
      (u) =>
        !(
          u.input.txHash === stateUtxo.input.txHash &&
          u.input.outputIndex === stateUtxo.input.outputIndex
        )
    );
    const totalVaultLovelace = vaultUtxos.reduce(
      (sum, u) => sum + getLovelace(u),
      0n
    );

    return {
      syncedState: {
        stateUtxo,
        vaultUtxos,
        datum,
        currentIndex: recoveredKey.index,
        totalVaultLovelace,
      },
      recoveredKey,
    };
  }

  /**
   * Spend Vault UTxOs + State UTxO in one withdraw-zero transaction, revealing `vkh_i`,
   * signing with `sk_i`, and rotating the State UTxO to `blake2b_256(vkh_{i+1})` with `nonce + 1`.
   */
  async spendAndRotate(
    outputs: PaymentOutput[],
    options?: TxActionOptions
  ): Promise<TxBuildResult> {
    const synced = await this.syncWallet();
    const currentKey = await this.keyManager.deriveKey(synced.currentIndex);
    const nextKey = await this.keyManager.deriveKey(synced.currentIndex + 1);
    const funding = await this.resolveFundingContext(options);

    let selectedVaults = selectVaultUtxosForOutputs(synced.vaultUtxos, outputs);

    // For rotateOnly (0 outputs): if no external feeUtxos are supplied, use 1 Vault UTxO for fees if available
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

    const spendExUnits = options?.exUnits?.spend ?? this.defaultExUnits;
    const withdrawExUnits = options?.exUnits?.withdraw ?? this.defaultExUnits;

    const txBuilder = this.createTxBuilder();

    this.attachScriptSpendInput(
      txBuilder,
      synced.stateUtxo,
      mConStr0([]),
      spendExUnits
    );

    for (const vaultUtxo of selectedVaults) {
      this.attachScriptSpendInput(
        txBuilder,
        vaultUtxo,
        mConStr0([]),
        spendExUnits
      );
    }

    this.attachWithdrawZero(
      txBuilder,
      encodeSpendAndRotateRedeemer(currentKey.vkhHex, nextKey.nextKeyDigestHex),
      withdrawExUnits
    );

    txBuilder.requiredSignerHash(currentKey.vkhHex);

    const nextDatum = encodeWalletDatum({
      version: synced.datum.version,
      nextKeyDigest: nextKey.nextKeyDigestHex,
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

    this.applyValidityBounds(txBuilder, options);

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

    const unsignedTx = await txBuilder.complete();
    return this.finalizeAndSign(
      unsignedTx,
      currentKey.index,
      options,
      funding.wallet
    );
  }

  /**
   * Rotate the active key commitment (`i -> i + 1`) without moving Vault funds.
   */
  async rotateOnly(options?: TxActionOptions): Promise<TxBuildResult> {
    return this.spendAndRotate([], options);
  }

  /**
   * Close the wallet: burn the Thread NFT, spend all Vault UTxOs, optionally deregister
   * the stake credential, and sweep remaining funds to `destinationAddress`.
   */
  async closeWallet(
    destinationAddress: string,
    options?: TxActionOptions & { deregisterStake?: boolean }
  ): Promise<TxBuildResult> {
    const synced = await this.syncWallet();
    const currentKey = await this.keyManager.deriveKey(synced.currentIndex);
    const funding = await this.resolveFundingContext(options);

    const spendExUnits = options?.exUnits?.spend ?? this.defaultExUnits;
    const withdrawExUnits = options?.exUnits?.withdraw ?? this.defaultExUnits;
    const mintExUnits = options?.exUnits?.mint ?? this.defaultExUnits;
    const certExUnits = options?.exUnits?.cert ?? this.defaultExUnits;

    const txBuilder = this.createTxBuilder();

    this.attachScriptSpendInput(
      txBuilder,
      synced.stateUtxo,
      mConStr0([]),
      spendExUnits
    );
    for (const vaultUtxo of synced.vaultUtxos) {
      this.attachScriptSpendInput(
        txBuilder,
        vaultUtxo,
        mConStr0([]),
        spendExUnits
      );
    }

    this.attachWithdrawZero(
      txBuilder,
      encodeCloseRedeemer(currentKey.vkhHex),
      withdrawExUnits
    );

    txBuilder
      .mintPlutusScriptV3()
      .mint("-1", this.config.nftPolicyId, STATE_TOKEN_NAME_HEX)
      .mintingScript(this.config.threadNftScriptCbor)
      .mintRedeemerValue(encodeBurnStateRedeemer(), "Mesh", mintExUnits);

    if (options?.deregisterStake ?? true) {
      const ref = this.config.refScriptUtxo;
      const scriptSize = String(this.config.walletScriptCbor.length / 2);
      txBuilder.deregisterStakeCertificate(this.config.rewardAddress);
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
      txBuilder.certificateRedeemerValue(mConStr0([]), "Mesh", certExUnits);
    }

    this.applyValidityBounds(txBuilder, options);

    txBuilder
      .requiredSignerHash(currentKey.vkhHex)
      .txInCollateral(
        funding.collateralUtxo.input.txHash,
        funding.collateralUtxo.input.outputIndex,
        funding.collateralUtxo.output.amount,
        funding.collateralUtxo.output.address
      )
      .changeAddress(destinationAddress);

    const unsignedTx = await txBuilder.complete();
    return this.finalizeAndSign(
      unsignedTx,
      currentKey.index,
      options,
      funding.wallet
    );
  }

  /**
   * Phase 4 post-quantum migration: atomically move the State UTxO (Thread NFT) and
   * all Vault UTxOs to a next-generation validator (e.g. WOTS+ or CIP-0206 SLH-DSA).
   */
  async migrateWallet(
    targetScriptHash: string,
    targetAddress: string,
    newInlineDatum: Data,
    options?: TxActionOptions
  ): Promise<TxBuildResult> {
    const synced = await this.syncWallet();
    const currentKey = await this.keyManager.deriveKey(synced.currentIndex);
    const funding = await this.resolveFundingContext(options);

    const spendExUnits = options?.exUnits?.spend ?? this.defaultExUnits;
    const withdrawExUnits = options?.exUnits?.withdraw ?? this.defaultExUnits;

    const txBuilder = this.createTxBuilder();

    this.attachScriptSpendInput(
      txBuilder,
      synced.stateUtxo,
      mConStr0([]),
      spendExUnits
    );
    for (const vaultUtxo of synced.vaultUtxos) {
      this.attachScriptSpendInput(
        txBuilder,
        vaultUtxo,
        mConStr0([]),
        spendExUnits
      );
    }

    this.attachWithdrawZero(
      txBuilder,
      encodeMigrateRedeemer(currentKey.vkhHex, targetScriptHash),
      withdrawExUnits
    );

    const preservedStateAmount: Asset[] = synced.stateUtxo.output.amount.map(
      (a) => ({ unit: a.unit, quantity: a.quantity })
    );

    this.applyValidityBounds(txBuilder, options);

    txBuilder
      .txOut(targetAddress, preservedStateAmount)
      .txOutInlineDatumValue(newInlineDatum)
      .requiredSignerHash(currentKey.vkhHex)
      .txInCollateral(
        funding.collateralUtxo.input.txHash,
        funding.collateralUtxo.input.outputIndex,
        funding.collateralUtxo.output.amount,
        funding.collateralUtxo.output.address
      )
      .changeAddress(targetAddress);

    const unsignedTx = await txBuilder.complete();
    return this.finalizeAndSign(
      unsignedTx,
      currentKey.index,
      options,
      funding.wallet
    );
  }

  /**
   * Phase 3: Publish the parameterized wallet validator as an on-chain Reference Script UTxO
   * (locked at the immutable `ref_lock` address by default) to drastically shrink transaction sizes and fees.
   */
  async deployReferenceScript(options?: {
    fundingWallet?: MeshWallet;
    mode?: "immutable" | "owner";
    lockAddress?: string;
    lovelace?: string;
    blueprint?: PlutusBlueprint;
    submit?: boolean;
  }): Promise<DeployRefScriptResult> {
    const wallet = options?.fundingWallet ?? this.fundingWallet;
    if (!wallet) {
      throw new Error(
        "fundingWallet is required to deploy a Reference Script UTxO"
      );
    }

    const fundingUtxos = await wallet.getUtxos();
    const changeAddress = await wallet.getChangeAddress();
    const mode = options?.mode ?? "immutable";
    const lockAddress =
      options?.lockAddress ??
      (mode === "immutable"
        ? getRefLockScript(this.config.networkId, options?.blueprint).address
        : changeAddress);

    const txBuilder = this.createTxBuilder();
    txBuilder
      .txOut(lockAddress, [
        {
          unit: "lovelace",
          quantity: options?.lovelace ?? DEFAULT_REF_SCRIPT_LOVELACE,
        },
      ])
      .txOutReferenceScript(this.config.walletScriptCbor, "V3")
      .changeAddress(changeAddress)
      .selectUtxosFrom(fundingUtxos);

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
}
