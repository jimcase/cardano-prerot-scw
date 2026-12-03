import { useRef, useState } from "react";
import type { BrowserWallet } from "@meshsdk/core";
import {
  AlertTriangle,
  ArrowRightLeft,
  CheckCircle2,
  ClipboardCopy,
  Download,
  FileJson,
  KeyRound,
  Lock,
  PlusCircle,
  SearchCheck,
  Send,
  ShieldCheck,
  Unlock,
  Upload,
  Users,
} from "lucide-react";
import {
  ENVELOPE_FORMAT_V1,
  MultisigPqWallet,
  PqPreRotWallet,
  WotsKeyManager,
  computeTxSigHashFromCbor,
  deriveMultisigPqWalletScripts,
  deriveThreadNftScript,
  type MultisigEnvelopeV1,
  type MultisigProposalAction,
} from "@cardano-prerot/scw-offchain/browser";
import {
  createChainProvider,
  createTxSubmitter,
  fetchTipSlot,
  formatAda,
  formatWalletError,
  isProviderConfigured,
  shortenHash,
  type CollateralStatus,
  type LiveVaultSnapshot,
  type ProviderConfig,
} from "../lib/cardano";
import {
  decryptSeed,
  encryptSeed,
  generateWotsMnemonic,
  isValidMnemonic,
  normalizeMnemonic,
  type PendingNonceLock,
  type StoredVaultRecord,
} from "../lib/keystore";

interface MultisigPanelProps {
  activeVault: StoredVaultRecord;
  snapshot: LiveVaultSnapshot | null;
  pendingLock: PendingNonceLock | null;
  collateralStatus: CollateralStatus | null;
  providerConfig: ProviderConfig;
  cip30Wallet: BrowserWallet | null;
  cip30Address: string;
  onVaultCreatedOrRecovered: (
    record: StoredVaultRecord,
    statusMessage?: string
  ) => void;
  onTxSubmitted: (
    txHash: string,
    message: string,
    lockInfo?: { lockedNonce: number; invalidHereafter?: number }
  ) => void;
}

export function MultisigPanel({
  activeVault,
  snapshot,
  pendingLock,
  collateralStatus,
  providerConfig,
  cip30Wallet,
  cip30Address,
  onVaultCreatedOrRecovered,
  onTxSubmitted,
}: MultisigPanelProps) {
  const [subTab, setSubTab] = useState<"cosign" | "manage">(
    snapshot?.kind === "multisig" || activeVault.vaultType === "multisig"
      ? "cosign"
      : "manage"
  );

  // Shared local cosigner seed unlock state (kept strictly in React memory)
  const [passphrase, setPassphrase] = useState("");
  const [manualMnemonic, setManualMnemonic] = useState("");
  const [unlockedMnemonic, setUnlockedMnemonic] = useState<string | null>(null);
  const [unlockErr, setUnlockErr] = useState<string | null>(null);
  const [localSignerIdx, setLocalSignerIdx] = useState<number>(
    activeVault.multisigMeta?.localSignerIndex ?? 0
  );

  // Co-Sign .pqtx Coordinator state
  const [envelope, setEnvelope] = useState<MultisigEnvelopeV1 | null>(null);
  const [proposalType, setProposalType] = useState<
    "spend" | "delegate" | "claimRewards" | "close"
  >("spend");
  const [recipient, setRecipient] = useState(cip30Address);
  const [amountAda, setAmountAda] = useState("2");
  const [poolId, setPoolId] = useState(
    "pool1wn6a6f23ctq06udwhw27ravdpd6zcr7jlut3yez0wzdackz3222"
  );
  const [rewardsLovelace, setRewardsLovelace] = useState("0");
  const [closeDest, setCloseDest] = useState(cip30Address);
  const [ttlOffsetSlots, setTtlOffsetSlots] = useState("7200");
  const [currentTipSlot, setCurrentTipSlot] = useState<number | null>(null);
  const [pasteEnvelopeJson, setPasteEnvelopeJson] = useState("");
  const [copiedJson, setCopiedJson] = useState(false);
  const [cosignBusy, setCosignBusy] = useState(false);
  const [cosignStatus, setCosignStatus] = useState<string | null>(null);
  const [cosignErr, setCosignErr] = useState<string | null>(null);
  const envelopeFileRef = useRef<HTMLInputElement | null>(null);

  // Create / Migrate / Recover Multisig state
  const [threshold, setThreshold] = useState(2);
  const [cosignerCount, setCosignerCount] = useState(3);
  const [msigLabel, setMsigLabel] = useState("2-of-3 PQ Multisig Safe");
  const [localSeed, setLocalSeed] = useState(() => generateWotsMnemonic());
  const [localSlotForKeygen, setLocalSlotForKeygen] = useState(0);
  const [previewPolicyId, setPreviewPolicyId] = useState("");
  const [previewSeedUtxoJson, setPreviewSeedUtxoJson] = useState("");
  const [cosignerRoots, setCosignerRoots] = useState<string[]>([
    "",
    "",
    "",
    "",
    "",
  ]);
  const [createPassphrase, setCreatePassphrase] = useState("");
  const [initialDepositAda, setInitialDepositAda] = useState("10");
  const [manageBusy, setManageBusy] = useState(false);
  const [manageErr, setManageErr] = useState<string | null>(null);
  const [manageInfo, setManageInfo] = useState<string | null>(null);

  // Migrate v2 -> v3 extra field
  const [migrateV2Seed, setMigrateV2Seed] = useState("");
  const [migrateV2Passphrase, setMigrateV2Passphrase] = useState("");

  // Zero-state Multisig Recovery
  const [recoverPolicyId, setRecoverPolicyId] = useState("");
  const [recoverLabel, setRecoverLabel] = useState("Recovered PQ Multisig");
  const [recoverMnemonic, setRecoverMnemonic] = useState("");
  const [recoverPassphrase, setRecoverPassphrase] = useState("");

  const isActiveMultisig =
    snapshot?.kind === "multisig" ||
    activeVault.vaultType === "multisig" ||
    envelope !== null;

  const activeMsigDatum =
    snapshot?.multisigDatum ??
    (envelope
      ? {
          version: 3,
          threshold: envelope.threshold,
          cosigners: envelope.cosignersSnapshot,
          txNonce: envelope.txNonce,
        }
      : undefined);

  const handleUnlockEncrypted = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!activeVault.encryptedSeed) return;
    setUnlockErr(null);
    try {
      const m = await decryptSeed(activeVault.encryptedSeed, passphrase);
      setUnlockedMnemonic(m);
      setPassphrase("");
      if (activeMsigDatum) {
        try {
          const rec = new WotsKeyManager(m).findMultisigCosignerState(
            activeVault.config.nftPolicyId,
            activeMsigDatum.cosigners
          );
          setLocalSignerIdx(rec.signerIndex);
        } catch {
          // Keep manual index selection
        }
      }
    } catch (err) {
      setUnlockErr(err instanceof Error ? err.message : String(err));
    }
  };

  const handleUnlockManual = () => {
    setUnlockErr(null);
    const norm = normalizeMnemonic(manualMnemonic);
    if (!isValidMnemonic(norm)) {
      setUnlockErr("Invalid 24-word BIP39 mnemonic.");
      return;
    }
    setUnlockedMnemonic(norm);
    setManualMnemonic("");
    if (activeMsigDatum) {
      try {
        const rec = new WotsKeyManager(norm).findMultisigCosignerState(
          activeVault.config.nftPolicyId,
          activeMsigDatum.cosigners
        );
        setLocalSignerIdx(rec.signerIndex);
      } catch {
        // Keep manual selection
      }
    }
  };

  const handlePreviewSeedPolicy = async () => {
    setManageErr(null);
    if (!cip30Wallet) {
      setManageErr("Connect a CIP-30 wallet first to preview its Thread NFT seed UTxO.");
      return;
    }
    try {
      const utxos = await cip30Wallet.getUtxos();
      if (utxos.length === 0) {
        throw new Error("Connected CIP-30 wallet has no UTxOs.");
      }
      const seed =
        utxos.find((u) => {
          const coin = BigInt(
            u.output.amount.find((a) => a.unit === "lovelace")?.quantity ?? "0"
          );
          return coin >= 50_000_000n;
        }) ?? utxos[0]!;
      const derived = deriveThreadNftScript({
        txHash: seed.input.txHash,
        outputIndex: seed.input.outputIndex,
      });
      setPreviewPolicyId(derived.nftPolicyId);
      setPreviewSeedUtxoJson(JSON.stringify(seed));
      if (isValidMnemonic(localSeed)) {
        const myKey = new WotsKeyManager(
          normalizeMnemonic(localSeed)
        ).deriveMultisigKey(derived.nftPolicyId, localSlotForKeygen, 0);
        setCosignerRoots((prev) => {
          const next = [...prev];
          next[localSlotForKeygen] = myKey.pkRootHex;
          return next;
        });
      }
      setManageInfo(
        `Previewed Thread NFT Policy ${shortenHash(derived.nftPolicyId, 10, 8)} and filled your Cosigner #${localSlotForKeygen} pk_root.`
      );
    } catch (err) {
      setManageErr(formatWalletError(err));
    }
  };

  const handleComputeMyRoot = () => {
    setManageErr(null);
    const targetPolicy =
      previewPolicyId.trim().toLowerCase() ||
      (activeVault.vaultType !== "multisig" && !activeVault.isDemo
        ? activeVault.config.nftPolicyId
        : "");
    if (!/^[0-9a-f]{56}$/.test(targetPolicy)) {
      setManageErr(
        "Click Preview PolicyID from CIP-30 (or enter the target 56-hex Thread NFT PolicyID) first."
      );
      return;
    }
    const norm = normalizeMnemonic(localSeed);
    if (!isValidMnemonic(norm)) {
      setManageErr("Local cosigner seed must be a valid 24-word BIP39 mnemonic.");
      return;
    }
    const derived = new WotsKeyManager(norm).deriveMultisigKey(
      targetPolicy,
      localSlotForKeygen,
      0
    );
    setCosignerRoots((prev) => {
      const next = [...prev];
      next[localSlotForKeygen] = derived.pkRootHex;
      return next;
    });
    setManageInfo(
      `Computed Cosigner #${localSlotForKeygen} pk_root (${shortenHash(derived.pkRootHex, 10, 8)}) for policy ${shortenHash(targetPolicy, 8, 6)}.`
    );
  };

  const handleInitMultisigVault = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!cip30Wallet) {
      setManageErr("Connect a CIP-30 wallet to deploy the Multisig Vault.");
      return;
    }
    if (!isProviderConfigured(providerConfig)) {
      setManageErr("Configure a Preprod provider in Network Settings first.");
      return;
    }
    if (threshold < 1 || threshold > cosignerCount || cosignerCount > 5) {
      setManageErr("Require 1 <= threshold <= cosigners <= 5.");
      return;
    }
    const roots = cosignerRoots.slice(0, cosignerCount).map((r) => r.trim().toLowerCase());
    if (roots.some((r) => !/^[0-9a-f]{64}$/.test(r))) {
      setManageErr(
        `All ${cosignerCount} cosigner pk_root commitments must be valid 64-char hex strings.`
      );
      return;
    }
    if (createPassphrase.length < 6) {
      setManageErr("Enter a passphrase (min 6 chars) to encrypt your local cosigner seed.");
      return;
    }

    setManageErr(null);
    setManageBusy(true);
    try {
      const norm = normalizeMnemonic(localSeed);
      const encryptedSeed = await encryptSeed(norm, createPassphrase);
      const provider = createChainProvider(providerConfig);
      const submitter = createTxSubmitter(providerConfig, cip30Wallet);
      const seedUtxo = previewSeedUtxoJson
        ? (JSON.parse(previewSeedUtxoJson) as Parameters<
            typeof MultisigPqWallet.initMultisigVault
          >[0]["seedUtxo"])
        : undefined;
      const adaFloat = Number(initialDepositAda || "0");

      const res = await MultisigPqWallet.initMultisigVault({
        threshold,
        initialCosigners: roots.map((pkRootHex) => ({ pkRootHex })),
        seedUtxo,
        fundingWallet: cip30Wallet,
        fetcher: provider,
        submitter,
        useLocalEvaluator: true,
        network: "preprod",
        networkId: 0,
        refScriptMode: "owner",
        initialVaultLovelace:
          adaFloat > 0 ? Math.round(adaFloat * 1_000_000).toString() : undefined,
        submit: true,
      });

      const record: StoredVaultRecord = {
        id: `msig-${res.config.nftPolicyId.slice(0, 12)}`,
        label: msigLabel.trim() || `${threshold}-of-${cosignerCount} PQ Multisig`,
        createdAt: new Date().toISOString(),
        config: res.config,
        encryptedSeed,
        vaultType: "multisig",
        multisigMeta: {
          threshold,
          cosignerCount,
          localSignerIndex: localSlotForKeygen,
        },
      };
      onVaultCreatedOrRecovered(record);
      onTxSubmitted(
        res.txHash!,
        `Deployed ${threshold}-of-${cosignerCount} PQ Multisig Vault (${res.config.nftPolicyId.slice(0, 10)}...)`
      );
      setCreatePassphrase("");
      setSubTab("cosign");
    } catch (err) {
      setManageErr(formatWalletError(err));
    } finally {
      setManageBusy(false);
    }
  };

  const handleMigrateV2ToMultisig = async () => {
    if (activeVault.isDemo || activeVault.vaultType === "multisig") {
      setManageErr("Select an owned v2 single-sig PQ Vault above to migrate.");
      return;
    }
    if (!cip30Wallet) {
      setManageErr("Connect a CIP-30 wallet for collateral.");
      return;
    }
    if (!isProviderConfigured(providerConfig)) {
      setManageErr("Configure a Preprod provider first.");
      return;
    }
    const roots = cosignerRoots.slice(0, cosignerCount).map((r) => r.trim().toLowerCase());
    if (roots.some((r) => !/^[0-9a-f]{64}$/.test(r))) {
      setManageErr("All cosigner pk_root values must be 64-hex strings for this vault's nftPolicyId.");
      return;
    }

    setManageErr(null);
    setManageBusy(true);
    try {
      const v2Mnemonic = activeVault.encryptedSeed
        ? await decryptSeed(activeVault.encryptedSeed, migrateV2Passphrase)
        : normalizeMnemonic(migrateV2Seed);
      if (!isValidMnemonic(v2Mnemonic)) {
        throw new Error("Invalid v2 Vault WOTS+ seed.");
      }
      const normLocal = normalizeMnemonic(localSeed);
      const encryptedLocal =
        createPassphrase.length >= 6 && isValidMnemonic(normLocal)
          ? await encryptSeed(normLocal, createPassphrase)
          : undefined;

      const provider = createChainProvider(providerConfig);
      const submitter = createTxSubmitter(providerConfig, cip30Wallet);
      const v2Wallet = new PqPreRotWallet(
        new WotsKeyManager(v2Mnemonic),
        activeVault.config,
        {
          fetcher: provider,
          submitter,
          useLocalEvaluator: true,
          network: "preprod",
          fundingWallet: cip30Wallet,
          submit: true,
        }
      );

      const mig = await MultisigPqWallet.migrateFromSingleSig({
        singleSigWallet: v2Wallet,
        threshold,
        initialCosigners: roots.map((pkRootHex) => ({ pkRootHex })),
        fundingWallet: cip30Wallet,
        fetcher: provider,
        submitter,
        useLocalEvaluator: true,
        network: "preprod",
        registerStake: true,
        deployRefScript: true,
        refScriptMode: "owner",
        submit: true,
      });

      const record: StoredVaultRecord = {
        id: `msig-${mig.config.nftPolicyId.slice(0, 12)}`,
        label: msigLabel.trim() || `${threshold}-of-${cosignerCount} PQ Multisig`,
        createdAt: new Date().toISOString(),
        config: mig.config,
        encryptedSeed: encryptedLocal,
        vaultType: "multisig",
        multisigMeta: {
          threshold,
          cosignerCount,
          localSignerIndex: localSlotForKeygen,
        },
      };
      onVaultCreatedOrRecovered(record);
      onTxSubmitted(
        mig.migrateTx.txHash!,
        `Migrated v2 Vault atomically into ${threshold}-of-${cosignerCount} Multisig (tx ${mig.migrateTx.txHash!.slice(0, 10)}...)`
      );
      setSubTab("cosign");
    } catch (err) {
      setManageErr(formatWalletError(err));
    } finally {
      setManageBusy(false);
    }
  };

  const handleRecoverMultisig = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!isProviderConfigured(providerConfig)) {
      setManageErr("Configure a Preprod provider first.");
      return;
    }
    const policy = recoverPolicyId.trim().toLowerCase();
    if (!/^[0-9a-f]{56}$/.test(policy)) {
      setManageErr("Thread NFT Policy ID must be a 56-character hex string.");
      return;
    }
    const norm = normalizeMnemonic(recoverMnemonic);
    if (!isValidMnemonic(norm)) {
      setManageErr("Invalid 24-word BIP39 mnemonic.");
      return;
    }

    setManageErr(null);
    setManageBusy(true);
    try {
      const provider = createChainProvider(providerConfig);
      const cfg = deriveMultisigPqWalletScripts(policy, 0);
      const msig = new MultisigPqWallet(cfg, {
        fetcher: provider,
        network: "preprod",
      });
      const rec = await msig.recoverCosignerFromSeed(new WotsKeyManager(norm));
      const encryptedSeed =
        recoverPassphrase.length >= 6
          ? await encryptSeed(norm, recoverPassphrase)
          : undefined;

      const record: StoredVaultRecord = {
        id: `msig-${policy.slice(0, 12)}`,
        label:
          recoverLabel.trim() ||
          `${rec.synced.datum.threshold}-of-${rec.synced.datum.cosigners.length} PQ Multisig`,
        createdAt: new Date().toISOString(),
        config: cfg,
        encryptedSeed,
        vaultType: "multisig",
        multisigMeta: {
          threshold: rec.synced.datum.threshold,
          cosignerCount: rec.synced.datum.cosigners.length,
          localSignerIndex: rec.cosigner.signerIndex,
        },
      };
      setLocalSignerIdx(rec.cosigner.signerIndex);
      setUnlockedMnemonic(norm);
      onVaultCreatedOrRecovered(
        record,
        `Recovered Cosigner #${rec.cosigner.signerIndex} (signer_nonce #${rec.cosigner.signerNonce}) on ${rec.synced.datum.threshold}-of-${rec.synced.datum.cosigners.length} Multisig (tx_nonce #${rec.synced.datum.txNonce})!`
      );
      setRecoverMnemonic("");
      setRecoverPassphrase("");
      setSubTab("cosign");
    } catch (err) {
      setManageErr(formatWalletError(err));
    } finally {
      setManageBusy(false);
    }
  };

  // --- Stage 1 & 2 Co-Sign Actions ---
  const handleCreateProposal = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!isProviderConfigured(providerConfig)) {
      setCosignErr("Configure a Preprod provider first.");
      return;
    }
    setCosignErr(null);
    setCosignBusy(true);
    try {
      const tip = await fetchTipSlot(providerConfig);
      setCurrentTipSlot(tip);
      const offset = Math.max(300, Number.parseInt(ttlOffsetSlots, 10) || 7200);

      let action: MultisigProposalAction;
      if (proposalType === "spend") {
        const dest = recipient.trim() || cip30Address;
        if (!dest.startsWith("addr_test1")) {
          throw new Error("Enter a valid Preprod recipient address.");
        }
        const adaFloat = Number(amountAda);
        if (!Number.isFinite(adaFloat) || adaFloat < 1.2) {
          throw new Error("Amount must be at least 1.2 tADA.");
        }
        action = {
          type: "spend",
          outputs: [
            {
              address: dest,
              assets: [
                {
                  unit: "lovelace",
                  quantity: Math.round(adaFloat * 1_000_000).toString(),
                },
              ],
            },
          ],
        };
      } else if (proposalType === "delegate") {
        if (!poolId.trim().startsWith("pool1")) {
          throw new Error("Enter a valid Bech32 Stake Pool ID (pool1...).");
        }
        action = {
          type: "delegate",
          poolId: poolId.trim(),
          drep: { alwaysAbstain: null },
        };
      } else if (proposalType === "claimRewards") {
        if (BigInt(rewardsLovelace || "0") <= 0n) {
          throw new Error("Withdrawable rewards must be > 0 lovelace.");
        }
        action = {
          type: "claimRewards",
          rewardsLovelace: BigInt(rewardsLovelace).toString(),
        };
      } else {
        const dest = closeDest.trim() || cip30Address;
        if (!dest.startsWith("addr_test1")) {
          throw new Error("Enter a valid Preprod destination address for Close.");
        }
        action = {
          type: "close",
          destinationAddress: dest,
          threadNftScriptCbor: activeVault.config.threadNftScriptCbor,
        };
      }

      const provider = createChainProvider(providerConfig);
      const msig = new MultisigPqWallet(activeVault.config, {
        fetcher: provider,
        network: "preprod",
      });
      const created = await msig.createProposal({
        action,
        currentTipSlot: tip,
        invalidHereafter: tip + offset,
      });
      setEnvelope(created);
      setCosignStatus(
        `Created Stage 1 (.pqtx) proposal #${created.proposalId} at tx_nonce #${created.txNonce}.`
      );
    } catch (err) {
      setCosignErr(formatWalletError(err));
    } finally {
      setCosignBusy(false);
    }
  };

  const handleCommitNextKey = () => {
    if (!envelope || !unlockedMnemonic) {
      setCosignErr("Create or import a proposal AND unlock your cosigner seed first.");
      return;
    }
    setCosignErr(null);
    try {
      const updated = MultisigPqWallet.commitNextKey(
        envelope,
        new WotsKeyManager(unlockedMnemonic),
        localSignerIdx
      );
      setEnvelope(updated);
      setCosignStatus(
        `Committed Cosigner #${localSignerIdx} next_pk_root (${updated.commitments.length}/${updated.threshold}).`
      );
    } catch (err) {
      setCosignErr(formatWalletError(err));
    }
  };

  const handleFreezeProposal = async () => {
    if (!envelope) return;
    if (!isProviderConfigured(providerConfig)) {
      setCosignErr("Configure a Preprod provider first.");
      return;
    }
    setCosignErr(null);
    setCosignBusy(true);
    try {
      const provider = createChainProvider(providerConfig);
      const msig = new MultisigPqWallet(envelope.config, {
        fetcher: provider,
        network: envelope.network,
        fundingWallet: cip30Wallet ?? undefined,
      });
      const frozen = await msig.freezeProposal(envelope, {
        fundingWallet: cip30Wallet ?? undefined,
      });
      setEnvelope(frozen);
      setCosignStatus(
        `Froze CBOR & fee (${formatAda(frozen.frozenFee!, 6)} tADA). Ready for parallel WOTS+ signatures over txSigHash ${shortenHash(frozen.txSigHash!, 10, 8)}.`
      );
    } catch (err) {
      setCosignErr(formatWalletError(err));
    } finally {
      setCosignBusy(false);
    }
  };

  const handleSignWots = () => {
    if (!envelope || !unlockedMnemonic) {
      setCosignErr("Freeze or import a Stage 2 envelope AND unlock your cosigner seed first.");
      return;
    }
    setCosignErr(null);
    try {
      const signed = MultisigPqWallet.signProposal(
        envelope,
        new WotsKeyManager(unlockedMnemonic),
        localSignerIdx
      );
      setEnvelope(signed);
      setCosignStatus(
        `Attached WOTS+ signature from Cosigner #${localSignerIdx} (${signed.approvals.length}/${signed.threshold}).`
      );
    } catch (err) {
      setCosignErr(formatWalletError(err));
    }
  };

  const handleAssembleAndSubmit = async () => {
    if (!envelope) return;
    if (pendingLock) {
      setCosignErr(
        `tx_nonce #${pendingLock.lockedNonce} is locked awaiting confirmation of ${pendingLock.txHash.slice(0, 12)}...`
      );
      return;
    }
    if (!cip30Wallet) {
      setCosignErr("Connect a CIP-30 wallet for >= 5 tADA Plutus collateral.");
      return;
    }
    if (collateralStatus && !collateralStatus.ok) {
      setCosignErr(collateralStatus.message);
      return;
    }
    if (!isProviderConfigured(providerConfig)) {
      setCosignErr("Configure a Preprod provider first.");
      return;
    }

    setCosignErr(null);
    setCosignBusy(true);
    try {
      const provider = createChainProvider(providerConfig);
      const submitter = createTxSubmitter(providerConfig, cip30Wallet);
      const msig = new MultisigPqWallet(envelope.config, {
        fetcher: provider,
        submitter,
        useLocalEvaluator: true,
        network: envelope.network,
        fundingWallet: cip30Wallet,
        submit: true,
      });
      const res = await msig.assembleAndSubmit(envelope, {
        fundingWallet: cip30Wallet,
        submit: true,
      });
      onTxSubmitted(
        res.txHash!,
        `Submitted ${envelope.threshold}-of-${envelope.cosignersSnapshot.length} PQ Multisig tx (${envelope.approvals.length} WOTS+ signatures)`,
        {
          lockedNonce: envelope.txNonce,
          invalidHereafter: envelope.invalidHereafter,
        }
      );
      setEnvelope(null);
      setCosignStatus(null);
    } catch (err) {
      setCosignErr(formatWalletError(err));
    } finally {
      setCosignBusy(false);
    }
  };

  const importOrMergeRawEnvelope = (rawJson: string) => {
    setCosignErr(null);
    try {
      const incoming = JSON.parse(rawJson) as MultisigEnvelopeV1;
      if (incoming.format !== ENVELOPE_FORMAT_V1 || !incoming.proposalId) {
        throw new Error("Invalid .pqtx Multisig envelope JSON.");
      }
      if (incoming.draftTxCbor && incoming.txSigHash) {
        if (!incoming.resolvedInputs) {
          throw new Error(
            "Stage 2 .pqtx envelope is missing resolvedInputs for digest verification."
          );
        }
        const verified = computeTxSigHashFromCbor(
          incoming.config.nftPolicyId,
          incoming.txNonce,
          incoming.draftTxCbor,
          incoming.resolvedInputs,
          incoming.network
        );
        if (verified !== incoming.txSigHash) {
          throw new Error("Envelope txSigHash does not match frozen draftTxCbor!");
        }
      }
      if (envelope && envelope.proposalId === incoming.proposalId) {
        if (envelope.stage === "commit" && incoming.stage === "sign") {
          setEnvelope(incoming);
          setCosignStatus("Imported Stage 2 frozen envelope.");
        } else {
          const merged = MultisigPqWallet.mergeProposalEnvelopes(
            envelope,
            incoming
          );
          setEnvelope(merged);
          setCosignStatus(
            `Merged envelope cleanly (commitments: ${merged.commitments.length}/${merged.threshold}, signatures: ${merged.approvals.length}/${merged.threshold}).`
          );
        }
      } else {
        setEnvelope(incoming);
        setCosignStatus(
          `Loaded ${incoming.stage.toUpperCase()} .pqtx proposal #${incoming.proposalId}.`
        );
      }
      setPasteEnvelopeJson("");
    } catch (err) {
      setCosignErr(err instanceof Error ? err.message : String(err));
    }
  };

  const handleExportPqtx = () => {
    if (!envelope) return;
    const blob = new Blob([JSON.stringify(envelope, null, 2)], {
      type: "application/json",
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `proposal-${envelope.proposalId}-${envelope.stage}.pqtx`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const handleCopyPqtx = async () => {
    if (!envelope) return;
    await navigator.clipboard.writeText(JSON.stringify(envelope, null, 2));
    setCopiedJson(true);
    setTimeout(() => setCopiedJson(false), 1800);
  };

  const isExpiredTtl =
    Boolean(envelope?.invalidHereafter && currentTipSlot) &&
    currentTipSlot! >= envelope!.invalidHereafter!;

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-800 pb-3">
        <div className="flex flex-wrap gap-2">
          <button
            type="button"
            onClick={() => setSubTab("cosign")}
            className={`inline-flex items-center gap-1.5 rounded-lg px-3.5 py-2 text-xs font-medium transition ${
              subTab === "cosign"
                ? "bg-cyan-500/15 text-cyan-300"
                : "text-slate-400 hover:bg-slate-800 hover:text-slate-200"
            }`}
          >
            <FileJson className="h-3.5 w-3.5" />
            Co-Sign Queue (.pqtx)
          </button>
          <button
            type="button"
            onClick={() => setSubTab("manage")}
            className={`inline-flex items-center gap-1.5 rounded-lg px-3.5 py-2 text-xs font-medium transition ${
              subTab === "manage"
                ? "bg-cyan-500/15 text-cyan-300"
                : "text-slate-400 hover:bg-slate-800 hover:text-slate-200"
            }`}
          >
            <Users className="h-3.5 w-3.5" />
            Create / Recover / Migrate (2-of-3 · 3-of-5)
          </button>
        </div>

        <span className="rounded-full border border-slate-800 bg-slate-900 px-3 py-1 font-mono text-[11px] text-slate-400">
          wallet_multisig_pq · v3 O(N) Selective WOTS+
        </span>
      </div>

      {subTab === "cosign" && (
        <div className="space-y-6">
          {/* Unlock Local Cosigner Seed */}
          <div className="rounded-2xl border border-slate-800 bg-slate-900/70 p-5">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="flex items-center gap-2 text-sm font-semibold text-slate-100">
                {unlockedMnemonic ? (
                  <Unlock className="h-4 w-4 text-emerald-400" />
                ) : (
                  <Lock className="h-4 w-4 text-amber-400" />
                )}
                <span>
                  {unlockedMnemonic
                    ? `Cosigner #${localSignerIdx} WOTS+ Signer Unlocked (In Memory)`
                    : "Unlock Local Cosigner WOTS+ Seed"}
                </span>
              </div>
              <div className="flex items-center gap-2">
                <label className="text-xs text-slate-400">Cosigner Slot:</label>
                <select
                  value={localSignerIdx}
                  onChange={(e) => setLocalSignerIdx(Number(e.target.value))}
                  className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1 text-xs text-slate-100"
                >
                  {[0, 1, 2, 3, 4].map((i) => (
                    <option key={i} value={i}>
                      Cosigner #{i}
                    </option>
                  ))}
                </select>
                {unlockedMnemonic && (
                  <button
                    type="button"
                    onClick={() => setUnlockedMnemonic(null)}
                    className="rounded-lg border border-slate-700 px-2.5 py-1 text-xs text-slate-300 hover:bg-slate-800"
                  >
                    Lock
                  </button>
                )}
              </div>
            </div>

            {!unlockedMnemonic && (
              <div className="mt-4 grid gap-4 md:grid-cols-2">
                {activeVault.encryptedSeed && (
                  <form
                    onSubmit={(e) => void handleUnlockEncrypted(e)}
                    className="flex gap-2"
                  >
                    <input
                      type="password"
                      value={passphrase}
                      onChange={(e) => setPassphrase(e.target.value)}
                      placeholder="Keystore passphrase..."
                      className="flex-1 rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-100 focus:border-cyan-500 focus:outline-none"
                    />
                    <button
                      type="submit"
                      className="inline-flex items-center gap-1 rounded-lg bg-slate-800 px-3 py-2 text-xs font-medium text-cyan-300 hover:bg-slate-700"
                    >
                      <KeyRound className="h-3.5 w-3.5" />
                      Unlock
                    </button>
                  </form>
                )}
                <div className="flex gap-2">
                  <input
                    type="password"
                    value={manualMnemonic}
                    onChange={(e) => setManualMnemonic(e.target.value)}
                    placeholder="Paste your 24-word cosigner seed (stays in RAM)..."
                    className="flex-1 rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-xs text-slate-100 focus:border-cyan-500 focus:outline-none"
                  />
                  <button
                    type="button"
                    onClick={handleUnlockManual}
                    className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs font-medium text-slate-200 hover:border-cyan-500/40"
                  >
                    Load
                  </button>
                </div>
              </div>
            )}

            {unlockErr && (
              <div className="mt-3 rounded-lg border border-rose-500/35 bg-rose-500/10 px-3 py-2 text-xs text-rose-200">
                {unlockErr}
              </div>
            )}
          </div>

          <div className="grid gap-6 lg:grid-cols-2">
            {/* Left: Create Proposal or Import / Merge .pqtx */}
            <div className="space-y-6">
              <form
                onSubmit={(e) => void handleCreateProposal(e)}
                className="rounded-2xl border border-slate-800 bg-slate-900/60 p-5"
              >
                <div className="flex items-center justify-between">
                  <h3 className="text-sm font-semibold text-slate-100">
                    New Proposal (Stage 1: Commit)
                  </h3>
                  {activeMsigDatum && (
                    <span className="font-mono text-[11px] text-cyan-300">
                      {activeMsigDatum.threshold}-of-{activeMsigDatum.cosigners.length} · tx #{activeMsigDatum.txNonce}
                    </span>
                  )}
                </div>

                {!isActiveMultisig && (
                  <p className="mt-2 rounded-lg border border-amber-500/30 bg-amber-500/10 p-2.5 text-[11px] text-amber-200">
                    Active Vault is single-sig. Deploy/Recover/Migrate a Multisig Vault in the adjacent sub-tab, or import a `.pqtx` envelope below to co-sign for someone else&apos;s Vault.
                  </p>
                )}

                <div className="mt-4 grid gap-3 sm:grid-cols-2">
                  <div>
                    <label className="block text-xs font-medium text-slate-300">
                      Operation
                    </label>
                    <select
                      value={proposalType}
                      onChange={(e) =>
                        setProposalType(
                          e.target.value as
                            | "spend"
                            | "delegate"
                            | "claimRewards"
                            | "close"
                        )
                      }
                      className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-100"
                    >
                      <option value="spend">Spend ADA &amp; Rotate</option>
                      <option value="delegate">Delegate SPO + Conway DRep</option>
                      <option value="claimRewards">Claim Staking Rewards</option>
                      <option value="close">Close Multisig Vault</option>
                    </select>
                  </div>
                  <div>
                    <label className="block text-xs font-medium text-slate-300">
                      Signing Window TTL (slots)
                    </label>
                    <select
                      value={ttlOffsetSlots}
                      onChange={(e) => setTtlOffsetSlots(e.target.value)}
                      className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-100"
                    >
                      <option value="7200">+2 hours (7,200 slots)</option>
                      <option value="21600">+6 hours (21,600 slots)</option>
                      <option value="86400">+24 hours (86,400 slots)</option>
                    </select>
                  </div>
                </div>

                {proposalType === "spend" && (
                  <div className="mt-3 space-y-3">
                    <input
                      type="text"
                      value={recipient}
                      onChange={(e) => setRecipient(e.target.value)}
                      placeholder="Recipient Preprod address (addr_test1...)"
                      className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-xs text-slate-100"
                    />
                    <input
                      type="number"
                      min="1.2"
                      step="0.5"
                      value={amountAda}
                      onChange={(e) => setAmountAda(e.target.value)}
                      placeholder="Amount in tADA"
                      className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-xs text-slate-100"
                    />
                  </div>
                )}

                {proposalType === "delegate" && (
                  <div className="mt-3">
                    <input
                      type="text"
                      value={poolId}
                      onChange={(e) => setPoolId(e.target.value)}
                      placeholder="pool1..."
                      className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-xs text-slate-100"
                    />
                  </div>
                )}

                {proposalType === "claimRewards" && (
                  <div className="mt-3">
                    <input
                      type="number"
                      value={rewardsLovelace}
                      onChange={(e) => setRewardsLovelace(e.target.value)}
                      placeholder="Withdrawable lovelace"
                      className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-xs text-slate-100"
                    />
                  </div>
                )}

                {proposalType === "close" && (
                  <div className="mt-3">
                    <input
                      type="text"
                      value={closeDest}
                      onChange={(e) => setCloseDest(e.target.value)}
                      placeholder="Sweep destination address (addr_test1...)"
                      className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-xs text-slate-100"
                    />
                  </div>
                )}

                <button
                  type="submit"
                  disabled={cosignBusy || !isProviderConfigured(providerConfig)}
                  className="mt-4 flex w-full items-center justify-center gap-2 rounded-lg bg-cyan-500 px-4 py-2 text-xs font-semibold text-slate-950 hover:bg-cyan-400 disabled:opacity-50"
                >
                  <PlusCircle className="h-3.5 w-3.5" />
                  Create Stage 1 Proposal (.pqtx)
                </button>
              </form>

              {/* Import / Merge Envelope */}
              <div className="rounded-2xl border border-slate-800 bg-slate-900/60 p-5">
                <div className="flex items-center justify-between">
                  <h3 className="text-sm font-semibold text-slate-100">
                    Import / Merge Cosigner `.pqtx` Envelope
                  </h3>
                  <input
                    ref={envelopeFileRef}
                    type="file"
                    accept=".pqtx,.json,application/json"
                    onChange={(e) => {
                      const f = e.target.files?.[0];
                      e.target.value = "";
                      if (f) void f.text().then(importOrMergeRawEnvelope);
                    }}
                    className="hidden"
                  />
                  <button
                    type="button"
                    onClick={() => envelopeFileRef.current?.click()}
                    className="inline-flex items-center gap-1 rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-200 hover:border-cyan-500/40"
                  >
                    <Upload className="h-3.5 w-3.5" />
                    Load `.pqtx` File
                  </button>
                </div>
                <textarea
                  rows={3}
                  value={pasteEnvelopeJson}
                  onChange={(e) => setPasteEnvelopeJson(e.target.value)}
                  placeholder="Or paste .pqtx JSON from another cosigner to merge commitments / WOTS+ signatures..."
                  className="mt-3 w-full rounded-lg border border-slate-700 bg-slate-950 p-2.5 font-mono text-[11px] text-slate-100 focus:border-cyan-500 focus:outline-none"
                />
                <button
                  type="button"
                  disabled={!pasteEnvelopeJson.trim()}
                  onClick={() => importOrMergeRawEnvelope(pasteEnvelopeJson)}
                  className="mt-2 rounded-lg border border-slate-700 bg-slate-800 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-700 disabled:opacity-50"
                >
                  Import / Merge JSON
                </button>
              </div>
            </div>

            {/* Right: Active Envelope Coordinator & Progress */}
            <div className="rounded-2xl border border-slate-800 bg-slate-900/70 p-5">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <h3 className="text-sm font-semibold text-slate-100">
                  2-Stage Coordinator
                </h3>
                {envelope && (
                  <div className="flex items-center gap-1.5">
                    <button
                      type="button"
                      onClick={handleExportPqtx}
                      className="inline-flex items-center gap-1 rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1 text-[11px] text-slate-200 hover:border-slate-600"
                    >
                      <Download className="h-3 w-3" />
                      Export `.pqtx`
                    </button>
                    <button
                      type="button"
                      onClick={() => void handleCopyPqtx()}
                      className="inline-flex items-center gap-1 rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1 text-[11px] text-slate-200 hover:border-slate-600"
                    >
                      <ClipboardCopy className="h-3 w-3" />
                      {copiedJson ? "Copied" : "Copy"}
                    </button>
                  </div>
                )}
              </div>

              {!envelope ? (
                <div className="py-12 text-center text-xs text-slate-500">
                  No active `.pqtx` proposal loaded. Create one on the left or import a cosigner&apos;s `.pqtx` file.
                </div>
              ) : (
                <div className="mt-4 space-y-4">
                  {/* Progress Bar */}
                  <div className="grid grid-cols-3 gap-2 text-center text-[11px]">
                    <div
                      className={`rounded-lg border px-2 py-2 font-medium ${
                        envelope.commitments.length >= envelope.threshold
                          ? "border-emerald-500/40 bg-emerald-500/15 text-emerald-300"
                          : "border-cyan-500/40 bg-cyan-500/10 text-cyan-300"
                      }`}
                    >
                      1. Commit ({envelope.commitments.length}/{envelope.threshold})
                    </div>
                    <div
                      className={`rounded-lg border px-2 py-2 font-medium ${
                        envelope.stage === "sign"
                          ? "border-emerald-500/40 bg-emerald-500/15 text-emerald-300"
                          : "border-slate-800 bg-slate-950 text-slate-500"
                      }`}
                    >
                      2. Freeze CBOR
                    </div>
                    <div
                      className={`rounded-lg border px-2 py-2 font-medium ${
                        envelope.approvals.length >= envelope.threshold
                          ? "border-emerald-500/40 bg-emerald-500/15 text-emerald-300"
                          : "border-slate-800 bg-slate-950 text-slate-500"
                      }`}
                    >
                      3. Signed ({envelope.approvals.length}/{envelope.threshold})
                    </div>
                  </div>

                  {/* Verified Summary */}
                  <div className="space-y-1.5 rounded-xl border border-slate-800 bg-slate-950/70 p-3 text-xs">
                    <div className="flex justify-between">
                      <span className="text-slate-400">Proposal ID / tx_nonce:</span>
                      <span className="font-mono text-slate-200">
                        #{envelope.proposalId} · nonce {envelope.txNonce}
                      </span>
                    </div>
                    <div className="flex justify-between">
                      <span className="text-slate-400">Operation:</span>
                      <span className="font-mono text-cyan-300">
                        {envelope.action.type === "spend"
                          ? `Spend ${formatAda(envelope.action.outputs[0]?.assets[0]?.quantity ?? "0", 2)} tADA`
                          : envelope.action.type}
                      </span>
                    </div>
                    {envelope.frozenFee && (
                      <div className="flex justify-between">
                        <span className="text-slate-400">Frozen Fee:</span>
                        <span className="font-mono text-emerald-300">
                          {formatAda(envelope.frozenFee, 6)} tADA
                        </span>
                      </div>
                    )}
                    {envelope.txSigHash && (
                      <div className="flex justify-between">
                        <span className="text-slate-400">tx_sig_hash:</span>
                        <span className="font-mono text-slate-200">
                          {shortenHash(envelope.txSigHash, 10, 8)}
                        </span>
                      </div>
                    )}
                    {envelope.invalidHereafter && (
                      <div className="flex justify-between">
                        <span className="text-slate-400">TTL Slot Limit:</span>
                        <span
                          className={`font-mono ${isExpiredTtl ? "text-rose-400" : "text-slate-300"}`}
                        >
                          {envelope.invalidHereafter.toLocaleString()}
                          {isExpiredTtl ? " (EXPIRED)" : ""}
                        </span>
                      </div>
                    )}
                  </div>

                  {/* Per-Cosigner Matrix */}
                  <div className="space-y-1.5">
                    {envelope.cosignersSnapshot.map((c, idx) => {
                      const committed = envelope.commitments.some(
                        (x) => x.signerIndex === idx
                      );
                      const signed = envelope.approvals.some(
                        (x) => x.signerIndex === idx
                      );
                      return (
                        <div
                          key={idx}
                          className="flex items-center justify-between rounded-lg border border-slate-800 bg-slate-950/60 px-3 py-2 text-xs"
                        >
                          <div>
                            <span className="font-medium text-slate-200">
                              #{idx}
                            </span>{" "}
                            <span className="font-mono text-[11px] text-slate-400">
                              n={c.signerNonce} · {shortenHash(c.pkRoot, 8, 6)}
                            </span>
                          </div>
                          <div className="flex items-center gap-1.5">
                            <span
                              className={`rounded px-1.5 py-0.5 text-[10px] font-medium ${
                                committed
                                  ? "bg-emerald-500/15 text-emerald-300"
                                  : "bg-slate-800 text-slate-500"
                              }`}
                            >
                              {committed ? "Committed" : "Pending"}
                            </span>
                            <span
                              className={`rounded px-1.5 py-0.5 text-[10px] font-medium ${
                                signed
                                  ? "bg-cyan-500/20 text-cyan-300"
                                  : "bg-slate-800 text-slate-500"
                              }`}
                            >
                              {signed ? "Signed" : "Wait"}
                            </span>
                          </div>
                        </div>
                      );
                    })}
                  </div>

                  {/* Stage Action Buttons */}
                  <div className="flex flex-wrap gap-2">
                    {envelope.stage === "commit" && (
                      <>
                        <button
                          type="button"
                          disabled={!unlockedMnemonic}
                          onClick={handleCommitNextKey}
                          className="inline-flex items-center gap-1.5 rounded-lg border border-cyan-500/40 bg-cyan-500/15 px-3 py-2 text-xs font-semibold text-cyan-200 hover:bg-cyan-500/25 disabled:opacity-50"
                        >
                          <KeyRound className="h-3.5 w-3.5" />
                          Commit Next Key (#{localSignerIdx})
                        </button>
                        <button
                          type="button"
                          disabled={
                            cosignBusy ||
                            envelope.commitments.length < envelope.threshold
                          }
                          onClick={() => void handleFreezeProposal()}
                          className="inline-flex items-center gap-1.5 rounded-lg bg-cyan-500 px-3.5 py-2 text-xs font-semibold text-slate-950 hover:bg-cyan-400 disabled:opacity-50"
                        >
                          <Lock className="h-3.5 w-3.5" />
                          Freeze CBOR (`setFee`)
                        </button>
                      </>
                    )}

                    {envelope.stage === "sign" && (
                      <>
                        <button
                          type="button"
                          disabled={!unlockedMnemonic}
                          onClick={handleSignWots}
                          className="inline-flex items-center gap-1.5 rounded-lg border border-cyan-500/40 bg-cyan-500/15 px-3 py-2 text-xs font-semibold text-cyan-200 hover:bg-cyan-500/25 disabled:opacity-50"
                        >
                          <ShieldCheck className="h-3.5 w-3.5" />
                          Sign WOTS+ (#{localSignerIdx})
                        </button>
                        <button
                          type="button"
                          disabled={
                            cosignBusy ||
                            Boolean(pendingLock) ||
                            envelope.approvals.length < envelope.threshold
                          }
                          onClick={() => void handleAssembleAndSubmit()}
                          className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-500 px-3.5 py-2 text-xs font-semibold text-slate-950 hover:bg-emerald-400 disabled:opacity-50"
                        >
                          <Send className="h-3.5 w-3.5" />
                          {cosignBusy ? "Submitting..." : "Assemble & Submit"}
                        </button>
                      </>
                    )}
                  </div>
                </div>
              )}

              {cosignStatus && (
                <div className="mt-4 flex items-center gap-2 rounded-lg border border-emerald-500/35 bg-emerald-500/10 p-3 text-xs text-emerald-200">
                  <CheckCircle2 className="h-4 w-4 shrink-0 text-emerald-400" />
                  <span>{cosignStatus}</span>
                </div>
              )}
              {cosignErr && (
                <div className="mt-4 flex items-center gap-2 rounded-lg border border-rose-500/35 bg-rose-500/10 p-3 text-xs text-rose-200">
                  <AlertTriangle className="h-4 w-4 shrink-0 text-rose-400" />
                  <span>{cosignErr}</span>
                </div>
              )}
            </div>
          </div>
        </div>
      )}

      {subTab === "manage" && (
        <div className="grid gap-6 lg:grid-cols-2">
          {/* Create / Migrate Multisig Vault */}
          <form
            onSubmit={(e) => void handleInitMultisigVault(e)}
            className="space-y-4 rounded-2xl border border-slate-800 bg-slate-900/60 p-5"
          >
            <div className="flex items-center justify-between">
              <h3 className="text-sm font-semibold text-slate-100">
                Create / Migrate M-of-N Multisig Vault
              </h3>
              <div className="flex gap-1.5">
                <button
                  type="button"
                  onClick={() => {
                    setThreshold(2);
                    setCosignerCount(3);
                    setMsigLabel("2-of-3 PQ Multisig Safe");
                  }}
                  className="rounded border border-slate-700 bg-slate-950 px-2 py-1 text-[11px] text-cyan-300 hover:border-cyan-500/50"
                >
                  2-of-3
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setThreshold(3);
                    setCosignerCount(5);
                    setMsigLabel("3-of-5 PQ Treasury");
                  }}
                  className="rounded border border-slate-700 bg-slate-950 px-2 py-1 text-[11px] text-cyan-300 hover:border-cyan-500/50"
                >
                  3-of-5
                </button>
              </div>
            </div>

            <div className="grid gap-3 sm:grid-cols-3">
              <div>
                <label className="block text-[11px] text-slate-400">
                  Threshold (M)
                </label>
                <input
                  type="number"
                  min={1}
                  max={cosignerCount}
                  value={threshold}
                  onChange={(e) => setThreshold(Number(e.target.value))}
                  className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 font-mono text-xs text-slate-100"
                />
              </div>
              <div>
                <label className="block text-[11px] text-slate-400">
                  Cosigners (N, 1..5)
                </label>
                <input
                  type="number"
                  min={1}
                  max={5}
                  value={cosignerCount}
                  onChange={(e) => {
                    const n = Math.max(1, Math.min(5, Number(e.target.value)));
                    setCosignerCount(n);
                    if (threshold > n) setThreshold(n);
                  }}
                  className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 font-mono text-xs text-slate-100"
                />
              </div>
              <div>
                <label className="block text-[11px] text-slate-400">
                  My Slot Index
                </label>
                <input
                  type="number"
                  min={0}
                  max={Math.max(0, cosignerCount - 1)}
                  value={localSlotForKeygen}
                  onChange={(e) => setLocalSlotForKeygen(Number(e.target.value))}
                  className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 font-mono text-xs text-slate-100"
                />
              </div>
            </div>

            <div className="grid gap-3 sm:grid-cols-2">
              <input
                type="text"
                value={msigLabel}
                onChange={(e) => setMsigLabel(e.target.value)}
                placeholder="Vault label"
                className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-100"
              />
              <input
                type="number"
                min={0}
                step={1}
                value={initialDepositAda}
                onChange={(e) => setInitialDepositAda(e.target.value)}
                placeholder="Initial deposit tADA"
                className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-xs text-slate-100"
              />
            </div>

            <div className="rounded-xl border border-slate-800 bg-slate-950/70 p-3 text-xs">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="font-medium text-slate-300">
                  1. Precompute Local `pk_root` for PolicyID:
                </span>
                <div className="flex gap-1.5">
                  <button
                    type="button"
                    onClick={() => void handlePreviewSeedPolicy()}
                    className="rounded border border-slate-700 px-2 py-1 text-[11px] text-cyan-300 hover:border-cyan-500/50"
                  >
                    Preview CIP-30 PolicyID
                  </button>
                  <button
                    type="button"
                    onClick={handleComputeMyRoot}
                    className="rounded border border-slate-700 px-2 py-1 text-[11px] text-emerald-300 hover:border-emerald-500/50"
                  >
                    Derive My pk_root
                  </button>
                </div>
              </div>
              <input
                type="text"
                value={previewPolicyId}
                onChange={(e) => setPreviewPolicyId(e.target.value)}
                placeholder="Target 56-hex Thread NFT Policy ID"
                className="mt-2 w-full rounded-lg border border-slate-800 bg-slate-900 px-2.5 py-1.5 font-mono text-[11px] text-slate-200"
              />
              <textarea
                rows={2}
                value={localSeed}
                onChange={(e) => setLocalSeed(e.target.value)}
                placeholder="Your 24-word cosigner WOTS+ seed..."
                className="mt-2 w-full rounded-lg border border-slate-800 bg-slate-900 p-2 font-mono text-[11px] text-slate-200"
              />
            </div>

            <div className="space-y-2">
              {Array.from({ length: cosignerCount }, (_, idx) => (
                <input
                  key={idx}
                  type="text"
                  value={cosignerRoots[idx] ?? ""}
                  onChange={(e) => {
                    const val = e.target.value;
                    setCosignerRoots((prev) => {
                      const next = [...prev];
                      next[idx] = val;
                      return next;
                    });
                  }}
                  placeholder={`Cosigner #${idx} 64-hex pk_root`}
                  className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 font-mono text-[11px] text-slate-100"
                />
              ))}
            </div>

            <input
              type="password"
              value={createPassphrase}
              onChange={(e) => setCreatePassphrase(e.target.value)}
              placeholder="Passphrase to AES-256-GCM encrypt your local cosigner seed..."
              className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-100"
            />

            <button
              type="submit"
              disabled={manageBusy}
              className="flex w-full items-center justify-center gap-2 rounded-lg bg-cyan-500 px-4 py-2 text-xs font-semibold text-slate-950 hover:bg-cyan-400 disabled:opacity-50"
            >
              <PlusCircle className="h-3.5 w-3.5" />
              {manageBusy ? "Deploying..." : `Deploy ${threshold}-of-${cosignerCount} PQ Multisig (1 Tx)`}
            </button>

            {!activeVault.isDemo && activeVault.vaultType !== "multisig" && (
              <div className="space-y-2 border-t border-slate-800 pt-3">
                <div className="text-xs font-medium text-slate-300">
                  Or Upgrade Active Single-Sig Vault ({shortenHash(activeVault.config.nftPolicyId, 8, 6)}) Atomically (v2 -&gt; v3)
                </div>
                {activeVault.encryptedSeed ? (
                  <input
                    type="password"
                    value={migrateV2Passphrase}
                    onChange={(e) => setMigrateV2Passphrase(e.target.value)}
                    placeholder="Active v2 keystore passphrase..."
                    className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs text-slate-100"
                  />
                ) : (
                  <input
                    type="password"
                    value={migrateV2Seed}
                    onChange={(e) => setMigrateV2Seed(e.target.value)}
                    placeholder="Active v2 24-word WOTS+ seed..."
                    className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 font-mono text-xs text-slate-100"
                  />
                )}
                <button
                  type="button"
                  disabled={manageBusy}
                  onClick={() => void handleMigrateV2ToMultisig()}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-emerald-500/40 bg-emerald-500/15 px-3 py-2 text-xs font-semibold text-emerald-300 hover:bg-emerald-500/25 disabled:opacity-50"
                >
                  <ArrowRightLeft className="h-3.5 w-3.5" />
                  Migrate v2 Vault -&gt; {threshold}-of-{cosignerCount} Multisig
                </button>
              </div>
            )}
          </form>

          {/* Zero-State Cosigner Recovery */}
          <form
            onSubmit={(e) => void handleRecoverMultisig(e)}
            className="space-y-4 rounded-2xl border border-slate-800 bg-slate-900/60 p-5"
          >
            <h3 className="flex items-center gap-2 text-sm font-semibold text-slate-100">
              <SearchCheck className="h-4 w-4 text-cyan-400" />
              Zero-State Multisig Cosigner Recovery
            </h3>
            <p className="text-xs leading-relaxed text-slate-400">
              Enter the Multisig Vault&apos;s 56-hex Thread NFT Policy ID and your own 24-word seed. The SDK queries on-chain <code className="text-slate-300">MultisigDatum</code> and detects your exact cosigner slot and <code className="text-slate-300">signer_nonce</code> automatically.
            </p>
            <input
              type="text"
              value={recoverPolicyId}
              onChange={(e) => setRecoverPolicyId(e.target.value)}
              placeholder="56-char Thread NFT Policy ID"
              className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-xs text-slate-100"
            />
            <input
              type="text"
              value={recoverLabel}
              onChange={(e) => setRecoverLabel(e.target.value)}
              placeholder="Local label (e.g. Treasury Multisig)"
              className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-100"
            />
            <textarea
              rows={3}
              value={recoverMnemonic}
              onChange={(e) => setRecoverMnemonic(e.target.value)}
              placeholder="Your 24-word cosigner BIP39 seed..."
              className="w-full rounded-lg border border-slate-700 bg-slate-950 p-2.5 font-mono text-xs text-slate-100"
            />
            <input
              type="password"
              value={recoverPassphrase}
              onChange={(e) => setRecoverPassphrase(e.target.value)}
              placeholder="Optional passphrase to save encrypted keystore locally..."
              className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-100"
            />
            <button
              type="submit"
              disabled={manageBusy}
              className="flex w-full items-center justify-center gap-2 rounded-lg border border-cyan-500/40 bg-cyan-500/15 px-4 py-2 text-xs font-semibold text-cyan-200 hover:bg-cyan-500/25 disabled:opacity-50"
            >
              <SearchCheck className="h-3.5 w-3.5" />
              {manageBusy ? "Scanning On-Chain..." : "Recover My Multisig Cosigner Slot"}
            </button>

            {manageInfo && (
              <div className="rounded-lg border border-emerald-500/35 bg-emerald-500/10 p-3 text-xs text-emerald-200">
                {manageInfo}
              </div>
            )}
            {manageErr && (
              <div className="rounded-lg border border-rose-500/35 bg-rose-500/10 p-3 text-xs text-rose-200">
                {manageErr}
              </div>
            )}
          </form>
        </div>
      )}
    </div>
  );
}
