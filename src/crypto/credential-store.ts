/**
 * Secure Credential Storage
 *
 * Upstream OpenClaw stores credentials in plain JSON files.
 * This module encrypts all credentials at rest using AES-256-GCM
 * with a key derived from a master password via Argon2-like KDF.
 *
 * Features:
 * - Encryption at rest (AES-256-GCM)
 * - Key derivation from master password (scrypt)
 * - Automatic credential rotation reminders
 * - Memory wiping after use (best effort in JS)
 * - Restricted file permissions (0600)
 */

import {
  randomBytes,
  scryptSync,
  createCipheriv,
  createDecipheriv,
} from "node:crypto";
import { readFile, writeFile, chmod } from "node:fs/promises";
import { existsSync } from "node:fs";

const ALGORITHM = "aes-256-gcm";
const KEY_LENGTH = 32;
const IV_LENGTH = 16;
const AUTH_TAG_LENGTH = 16;
const SALT_LENGTH = 32;
const SCRYPT_N = 32768;
const SCRYPT_R = 8;
const SCRYPT_P = 1;

interface EncryptedStore {
  version: 1;
  salt: string;
  credentials: Record<
    string,
    {
      iv: string;
      authTag: string;
      ciphertext: string;
      rotateAfter?: string;
    }
  >;
}

export class CredentialStore {
  private storePath: string;
  private derivedKey: Buffer | null = null;
  private store: EncryptedStore | null = null;
  private decryptedCache = new Map<string, string>();

  constructor(storePath: string) {
    this.storePath = storePath;
  }

  /**
   * Initialize the store with a master password.
   * The password is used to derive the encryption key via scrypt.
   */
  async unlock(masterPassword: string): Promise<void> {
    if (existsSync(this.storePath)) {
      const data = await readFile(this.storePath, "utf-8");
      this.store = JSON.parse(data) as EncryptedStore;

      // Derive key from existing salt
      this.derivedKey = scryptSync(
        masterPassword,
        Buffer.from(this.store.salt, "hex"),
        KEY_LENGTH,
        { N: SCRYPT_N, r: SCRYPT_R, p: SCRYPT_P }
      );
    } else {
      // Create new store
      const salt = randomBytes(SALT_LENGTH);
      this.derivedKey = scryptSync(masterPassword, salt, KEY_LENGTH, {
        N: SCRYPT_N,
        r: SCRYPT_R,
        p: SCRYPT_P,
      });
      this.store = {
        version: 1,
        salt: salt.toString("hex"),
        credentials: {},
      };
      await this.persist();
    }
  }

  /**
   * Store a credential. Encrypts immediately and persists to disk.
   */
  async set(
    name: string,
    value: string,
    rotateAfterDays?: number
  ): Promise<void> {
    this.ensureUnlocked();

    const iv = randomBytes(IV_LENGTH);
    const cipher = createCipheriv(ALGORITHM, this.derivedKey!, iv);

    let ciphertext = cipher.update(value, "utf-8", "hex");
    ciphertext += cipher.final("hex");
    const authTag = cipher.getAuthTag();

    this.store!.credentials[name] = {
      iv: iv.toString("hex"),
      authTag: authTag.toString("hex"),
      ciphertext,
      rotateAfter: rotateAfterDays
        ? new Date(Date.now() + rotateAfterDays * 86400000).toISOString()
        : undefined,
    };

    // Update cache
    this.decryptedCache.set(name, value);

    await this.persist();
  }

  /**
   * Retrieve a credential. Decrypts from the store.
   */
  get(name: string): string | null {
    this.ensureUnlocked();

    // Check cache first
    const cached = this.decryptedCache.get(name);
    if (cached !== undefined) return cached;

    const entry = this.store!.credentials[name];
    if (!entry) return null;

    try {
      const decipher = createDecipheriv(
        ALGORITHM,
        this.derivedKey!,
        Buffer.from(entry.iv, "hex")
      );
      decipher.setAuthTag(Buffer.from(entry.authTag, "hex"));

      let decrypted = decipher.update(entry.ciphertext, "hex", "utf-8");
      decrypted += decipher.final("utf-8");

      this.decryptedCache.set(name, decrypted);
      return decrypted;
    } catch {
      // Decryption failed — wrong key or tampered data
      return null;
    }
  }

  /**
   * Delete a credential.
   */
  async delete(name: string): Promise<void> {
    this.ensureUnlocked();
    delete this.store!.credentials[name];
    this.decryptedCache.delete(name);
    await this.persist();
  }

  /**
   * List all credential names (not values).
   */
  list(): string[] {
    this.ensureUnlocked();
    return Object.keys(this.store!.credentials);
  }

  /**
   * Check which credentials need rotation.
   */
  getRotationWarnings(): Array<{ name: string; dueDate: string }> {
    this.ensureUnlocked();
    const warnings: Array<{ name: string; dueDate: string }> = [];
    const now = new Date();

    for (const [name, entry] of Object.entries(this.store!.credentials)) {
      if (entry.rotateAfter && new Date(entry.rotateAfter) < now) {
        warnings.push({ name, dueDate: entry.rotateAfter });
      }
    }

    return warnings;
  }

  /**
   * Lock the store, wiping the key and cache from memory.
   */
  lock(): void {
    if (this.derivedKey) {
      // Best-effort memory wipe (JS doesn't guarantee this)
      this.derivedKey.fill(0);
      this.derivedKey = null;
    }
    this.decryptedCache.clear();
    this.store = null;
  }

  private ensureUnlocked(): void {
    if (!this.derivedKey || !this.store) {
      throw new Error(
        "Credential store is locked. Call unlock() with master password first."
      );
    }
  }

  private async persist(): Promise<void> {
    const data = JSON.stringify(this.store, null, 2);
    await writeFile(this.storePath, data, { mode: 0o600 });
    // Double-check permissions
    await chmod(this.storePath, 0o600);
  }
}
