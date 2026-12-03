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
