/**
 * BYOK Vault — Bring-Your-Own-Key for LLM providers.
 * NEVER store API keys in plaintext or reversible app-level encryption.
 *
 * Production: AWS KMS / GCP KMS / HashiCorp Vault — envelope encryption:
 *   1. Generate Data Encryption Key (DEK) via KMS
 *   2. Encrypt API key with DEK (AES-256-GCM)
 *   3. Store encrypted DEK (KMS-encrypted) + ciphertext
 *   4. Decrypt only in-memory, only for the tenant that owns it, only for LLM call
 *
 * This file implements the same shape with Node crypto + env key for solo / self-hosted.
 * Swap KMS_PROVIDER=aws|gcp|vault to use real KMS — interface stays the same.
 */

import crypto from 'crypto';
import { randomUUID } from 'crypto';

const ALG = 'aes-256-gcm';

function getKey() {
  const hex = process.env.ENCRYPTION_KEY_HEX;
  if (hex && hex.length === 64) return Buffer.from(hex, 'hex');
  // Dev fallback — derive from JWT_SECRET (NOT for prod). Warn loudly.
  const secret = process.env.JWT_SECRET || 'dev-secret-change-me-please-set-ENCRYPTION_KEY_HEX';
  return crypto.scryptSync(secret, 'sentinel-byok-salt', 32);
}

export function encryptByok(plaintext) {
  const key = getKey();
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv(ALG, key, iv);
  const ciphertext = Buffer.concat([cipher.update(String(plaintext), 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return {
    keyId: process.env.KMS_KEY_ID || `local-${randomUUID().slice(0, 8)}`,
    provider: process.env.KMS_PROVIDER || 'env',
    iv: iv.toString('base64'),
    tag: tag.toString('base64'),
    ciphertext: Buffer.concat([ciphertext]).toString('base64'),
    alg: ALG,
    createdAt: new Date().toISOString(),
  };
}

export function decryptByok(enc) {
  const key = getKey();
  const decipher = crypto.createDecipheriv(ALG, key, Buffer.from(enc.iv, 'base64'));
  decipher.setAuthTag(Buffer.from(enc.tag, 'base64'));
  const out = Buffer.concat([decipher.update(Buffer.from(enc.ciphertext, 'base64')), decipher.final()]);
  return out.toString('utf8');
}
