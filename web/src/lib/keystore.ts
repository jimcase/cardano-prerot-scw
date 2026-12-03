import * as bip39 from "bip39";
import type { PqWalletScriptConfig } from "@cardano-prerot/scw-offchain/browser";

export interface EncryptedSeedPayload {
  saltB64: string;
  ivB64: string;
  ciphertextB64: string;
  iterations: number;
}

export interface StoredVaultRecord {
  id: string;
  label: string;
  createdAt: string;
  config: PqWalletScriptConfig;
  encryptedSeed?: EncryptedSeedPayload;
  isDemo?: boolean;
  vaultType?: "single-sig" | "multisig";
  multisigMeta?: {
    threshold: number;
    cosignerCount: number;
    localSignerIndex?: number;
    cosignerLabels?: string[];
  };
}

const STORAGE_VAULTS_KEY = "pq_vault_records_v1";
const STORAGE_ACTIVE_VAULT_KEY = "pq_vault_active_id_v1";
const STORAGE_BLOCKFROST_KEY = "pq_vault_blockfrost_key_v1";
const PBKDF2_ITERATIONS = 310_000;

function toBase64(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i]!);
  }
  return btoa(binary);
}

function fromBase64(b64: string): Uint8Array {
  const binary = atob(b64);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return copy.buffer;
}

async function deriveAesKey(
  passphrase: string,
  salt: Uint8Array,
  iterations: number
): Promise<CryptoKey> {
  const enc = new TextEncoder();
  const baseKey = await crypto.subtle.importKey(
    "raw",
    enc.encode(passphrase),
    "PBKDF2",
    false,
    ["deriveKey"]
  );
  return crypto.subtle.deriveKey(
    {
      name: "PBKDF2",
      salt: toArrayBuffer(salt),
      iterations,
      hash: "SHA-256",
    },
    baseKey,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"]
  );
}

export function generateWotsMnemonic(): string {
  return bip39.generateMnemonic(256);
}

export function normalizeMnemonic(phrase: string): string {
  return phrase.trim().toLowerCase().replace(/\s+/g, " ");
}

export function isValidMnemonic(phrase: string): boolean {
  return bip39.validateMnemonic(normalizeMnemonic(phrase));
}

export async function encryptSeed(
  mnemonic: string,
  passphrase: string
): Promise<EncryptedSeedPayload> {
  const normalized = normalizeMnemonic(mnemonic);
  if (!bip39.validateMnemonic(normalized)) {
    throw new Error("Invalid 24-word BIP39 mnemonic phrase");
  }
  if (passphrase.length < 6) {
    throw new Error("Passphrase must be at least 6 characters long");
  }
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const key = await deriveAesKey(passphrase, salt, PBKDF2_ITERATIONS);
  const encoded = new TextEncoder().encode(normalized);
  const cipher = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv: toArrayBuffer(iv) },
    key,
    toArrayBuffer(encoded)
  );
  return {
    saltB64: toBase64(salt),
    ivB64: toBase64(iv),
    ciphertextB64: toBase64(new Uint8Array(cipher)),
    iterations: PBKDF2_ITERATIONS,
  };
}

export async function decryptSeed(
  payload: EncryptedSeedPayload,
  passphrase: string
): Promise<string> {
  const salt = fromBase64(payload.saltB64);
  const iv = fromBase64(payload.ivB64);
  const ciphertext = fromBase64(payload.ciphertextB64);
  const key = await deriveAesKey(passphrase, salt, payload.iterations);
  try {
    const plain = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: toArrayBuffer(iv) },
      key,
      toArrayBuffer(ciphertext)
    );
    const mnemonic = new TextDecoder().decode(plain);
    if (!bip39.validateMnemonic(mnemonic)) {
      throw new Error("Decrypted payload failed mnemonic validation");
    }
    return mnemonic;
  } catch {
    throw new Error("Incorrect passphrase or corrupted keystore");
  }
}

export function loadVaultRecords(): StoredVaultRecord[] {
  try {
    const raw = localStorage.getItem(STORAGE_VAULTS_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw) as StoredVaultRecord[];
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    return [];
  }
}

export function saveVaultRecords(records: StoredVaultRecord[]): void {
  localStorage.setItem(STORAGE_VAULTS_KEY, JSON.stringify(records));
}

export function upsertVaultRecord(record: StoredVaultRecord): StoredVaultRecord[] {
  const current = loadVaultRecords().filter(
    (r) =>
      r.id !== record.id &&
      r.config.nftPolicyId.toLowerCase() !==
        record.config.nftPolicyId.toLowerCase()
  );
  const next = [record, ...current];
  saveVaultRecords(next);
  setActiveVaultId(record.id);
  return next;
}

export function removeVaultRecord(id: string): StoredVaultRecord[] {
  const next = loadVaultRecords().filter((r) => r.id !== id);
  saveVaultRecords(next);
  return next;
}

export function getActiveVaultId(): string | null {
  return localStorage.getItem(STORAGE_ACTIVE_VAULT_KEY);
}

export function setActiveVaultId(id: string): void {
  localStorage.setItem(STORAGE_ACTIVE_VAULT_KEY, id);
}

export function loadBlockfrostApiKey(): string {
  const stored = localStorage.getItem(STORAGE_BLOCKFROST_KEY)?.trim();
  if (stored) return stored;
  const envDefault = import.meta.env.VITE_BLOCKFROST_API_KEY?.trim();
  return envDefault ?? "";
}

export function saveBlockfrostApiKey(key: string): void {
  const trimmed = key.trim();
  if (!trimmed) {
    localStorage.removeItem(STORAGE_BLOCKFROST_KEY);
  } else {
    localStorage.setItem(STORAGE_BLOCKFROST_KEY, trimmed);
  }
}

export interface PendingNonceLock {
  nftPolicyId: string;
  lockedNonce: number;
  txHash: string;
  invalidHereafter?: number;
  submittedAt: string;
}

const PENDING_LOCK_PREFIX = "pq_vault_pending_lock_v1_";

export function loadPendingLock(nftPolicyId: string): PendingNonceLock | null {
  try {
    const raw = localStorage.getItem(
      `${PENDING_LOCK_PREFIX}${nftPolicyId.toLowerCase()}`
    );
    if (!raw) return null;
    const parsed = JSON.parse(raw) as PendingNonceLock;
    if (
      typeof parsed?.txHash !== "string" ||
      typeof parsed?.lockedNonce !== "number"
    ) {
      return null;
    }
    return parsed;
  } catch {
    return null;
  }
}

export function savePendingLock(lock: PendingNonceLock): void {
  localStorage.setItem(
    `${PENDING_LOCK_PREFIX}${lock.nftPolicyId.toLowerCase()}`,
    JSON.stringify(lock)
  );
}

export function clearPendingLock(nftPolicyId: string): void {
  localStorage.removeItem(`${PENDING_LOCK_PREFIX}${nftPolicyId.toLowerCase()}`);
}

export function parseImportedVaultJson(rawJson: string): StoredVaultRecord {
  let parsed: unknown;
  try {
    parsed = JSON.parse(rawJson);
  } catch {
    throw new Error("Invalid JSON file.");
  }
  if (!parsed || typeof parsed !== "object") {
    throw new Error("Vault backup JSON must be an object.");
  }
  const obj = parsed as Record<string, unknown>;
  if ("mnemonic" in obj || "seed" in obj || "plaintextSeed" in obj) {
    throw new Error(
      "Refusing to import JSON with plaintext mnemonic/seed fields. Only AES-GCM encrypted keystores are supported."
    );
  }

  const cfg = obj.config as Record<string, unknown> | undefined;
  if (
    !cfg ||
    typeof cfg !== "object" ||
    typeof cfg.nftPolicyId !== "string" ||
    !/^[0-9a-f]{56}$/i.test(cfg.nftPolicyId) ||
    typeof cfg.walletAddress !== "string" ||
    typeof cfg.walletScriptHash !== "string" ||
    typeof cfg.rewardAddress !== "string" ||
    typeof cfg.walletScriptCbor !== "string"
  ) {
    throw new Error(
      "Invalid Vault config structure (missing nftPolicyId, addresses, or script CBOR)."
    );
  }

  let encryptedSeed: EncryptedSeedPayload | undefined;
  if (obj.encryptedSeed !== undefined) {
    const enc = obj.encryptedSeed as Record<string, unknown>;
    if (
      !enc ||
      typeof enc !== "object" ||
      typeof enc.saltB64 !== "string" ||
      typeof enc.ivB64 !== "string" ||
      typeof enc.ciphertextB64 !== "string" ||
      typeof enc.iterations !== "number"
    ) {
      throw new Error("Corrupted encryptedSeed payload in imported JSON.");
    }
    encryptedSeed = {
      saltB64: enc.saltB64,
      ivB64: enc.ivB64,
      ciphertextB64: enc.ciphertextB64,
      iterations: enc.iterations,
    };
  }

  const policy = cfg.nftPolicyId.toLowerCase();
  const vaultType =
    obj.vaultType === "multisig" ? "multisig" : obj.vaultType === "single-sig" ? "single-sig" : undefined;
  const rawMeta = obj.multisigMeta as Record<string, unknown> | undefined;
  const multisigMeta =
    rawMeta &&
    typeof rawMeta === "object" &&
    typeof rawMeta.threshold === "number" &&
    typeof rawMeta.cosignerCount === "number"
      ? {
          threshold: rawMeta.threshold,
          cosignerCount: rawMeta.cosignerCount,
          ...(typeof rawMeta.localSignerIndex === "number"
            ? { localSignerIndex: rawMeta.localSignerIndex }
            : {}),
          ...(Array.isArray(rawMeta.cosignerLabels)
            ? {
                cosignerLabels: rawMeta.cosignerLabels.map((l) => String(l)),
              }
            : {}),
        }
      : undefined;

  return {
    id:
      typeof obj.id === "string" && obj.id !== "demo-preprod-v2"
        ? obj.id
        : `vault-${policy.slice(0, 12)}`,
    label:
      typeof obj.label === "string" && obj.label.trim()
        ? obj.label.trim()
        : `Imported Vault (${policy.slice(0, 8)}...)`,
    createdAt:
      typeof obj.createdAt === "string"
        ? obj.createdAt
        : new Date().toISOString(),
    config: {
      ...(cfg as unknown as StoredVaultRecord["config"]),
      nftPolicyId: policy,
    },
    encryptedSeed,
    vaultType,
    multisigMeta,
    isDemo: false,
  };
}
