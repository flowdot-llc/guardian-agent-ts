/**
 * Audit-log record signatures. SPEC §2.6.
 *
 * Two suites:
 *   - `ed25519:<base64url>`          classical (legacy; KeyObject keys, PEM files)
 *   - `mldsa65-ed25519:<base64url>`  hybrid post-quantum (@flowdot.ai/pq): ML-DSA-65 AND
 *                                    Ed25519 must both verify. Context `guardian/audit-record`.
 *
 * The signature is computed over the canonical bytes of the record with
 * `signature: null`. Because the canonical bytes include `prev_hash`, the
 * first hybrid-signed record also commits to every earlier record.
 */

import {
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  sign,
  verify,
  type KeyObject,
} from 'node:crypto';

import * as pq from '@flowdot.ai/pq';

import type { AuditRecord } from '../types.js';
import { canonicalizeForHash } from './chain.js';

const PREFIX = 'ed25519:';

/** Prefix of a hybrid post-quantum record signature. */
export const HYBRID_SIGNATURE_PREFIX = pq.SIG_SUITE + ':';
/** Domain-separation context for audit-record signatures. */
export const AUDIT_SIGNATURE_CONTEXT = 'guardian/audit-record';

/** Hybrid ML-DSA-65 + Ed25519 signing key (the `mldsa65-ed25519-sk:` string). */
export interface HybridSigningKey {
  readonly suite: 'mldsa65-ed25519';
  readonly secretKey: string;
}
/** Hybrid ML-DSA-65 + Ed25519 public key (the `mldsa65-ed25519:` string). */
export interface HybridPublicKey {
  readonly suite: 'mldsa65-ed25519';
  readonly publicKey: string;
}
/** Anything a writer can sign with. */
export type AuditSigningKey = KeyObject | HybridSigningKey;
/** Anything a reader can verify with. */
export type AuditVerifyKey = KeyObject | HybridPublicKey;

/** True for the hybrid key shapes (as opposed to a node KeyObject). */
export function isHybridKey(
  key: AuditSigningKey | AuditVerifyKey,
): key is HybridSigningKey | HybridPublicKey {
  return (
    typeof key === 'object' &&
    key !== null &&
    (key as { suite?: unknown }).suite === pq.SIG_SUITE
  );
}

/** Generate a fresh hybrid key pair. */
export function generateHybridKeyPair(): { signingKey: HybridSigningKey; publicKey: HybridPublicKey } {
  const kp = pq.generateSigningKeyPair();
  return {
    signingKey: { suite: 'mldsa65-ed25519', secretKey: kp.secretKey },
    publicKey: { suite: 'mldsa65-ed25519', publicKey: kp.publicKey },
  };
}

/** Load a hybrid signing key from its text form. Throws on malformed input. */
export function loadHybridSigningKey(text: string | Buffer): HybridSigningKey {
  const s = text.toString().trim();
  pq.publicKeyFromSecret(s); // throws Error('invalid secret key') on malformed input
  return { suite: 'mldsa65-ed25519', secretKey: s };
}

/** The public half of a hybrid signing key. */
export function hybridPublicKeyFor(key: HybridSigningKey): HybridPublicKey {
  return { suite: 'mldsa65-ed25519', publicKey: pq.publicKeyFromSecret(key.secretKey) };
}

/**
 * Load any verification key from text: a hybrid `mldsa65-ed25519:` public key
 * string, or a PEM ed25519 public key. Throws on malformed input.
 */
export function loadVerifyKey(text: string | Buffer): AuditVerifyKey {
  const s = text.toString().trim();
  if (s.startsWith(HYBRID_SIGNATURE_PREFIX)) {
    if (!pq.isSigningPublicKey(s)) throw new Error('invalid hybrid public key');
    return { suite: 'mldsa65-ed25519', publicKey: s };
  }
  return createPublicKey(text);
}

/** Generated key pair. */
export interface Ed25519KeyPair {
  privateKey: KeyObject;
  publicKey: KeyObject;
}

/** Generate a fresh ed25519 key pair. */
export function generateEd25519KeyPair(): Ed25519KeyPair {
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  return { privateKey, publicKey };
}

/** Load an ed25519 private key from a PEM string or Buffer. */
export function loadPrivateKey(pem: string | Buffer): KeyObject {
  return createPrivateKey(pem);
}

/** Load an ed25519 public key from a PEM string or Buffer. */
export function loadPublicKey(pem: string | Buffer): KeyObject {
  return createPublicKey(pem);
}

/**
 * Sign a record's canonical bytes. Returns `ed25519:<base64url>` for a
 * KeyObject, `mldsa65-ed25519:<base64url>` for a hybrid key. SPEC §2.6.
 *
 * The record passed in MUST have `signature: null` (canonicalizeForHash strips
 * it, but we keep the convention clean).
 */
export function signRecord(record: AuditRecord, privateKey: AuditSigningKey): string {
  const canonical = canonicalizeForHash(record);
  if (isHybridKey(privateKey)) {
    return pq.sign((privateKey as HybridSigningKey).secretKey, canonical, AUDIT_SIGNATURE_CONTEXT);
  }
  const sig = sign(null, canonical, privateKey);
  return PREFIX + base64url(sig);
}

/**
 * Verify a record's signature. Returns true iff the signature matches the
 * record's canonical bytes under the given public key.
 *
 * Records without a signature field (`null`) return false — caller must
 * decide whether to allow unsigned records (typically only at compatibility
 * boundaries).
 */
export function verifyRecord(record: AuditRecord, publicKey: AuditVerifyKey): boolean {
  if (record.signature == null) return false;
  if (typeof record.signature !== 'string') return false;
  if (isHybridKey(publicKey)) {
    // A hybrid key accepts ONLY hybrid signatures: no downgrade to ed25519.
    if (!record.signature.startsWith(HYBRID_SIGNATURE_PREFIX)) return false;
    return pq.verify(
      (publicKey as HybridPublicKey).publicKey,
      canonicalizeForHash(record),
      record.signature,
      AUDIT_SIGNATURE_CONTEXT,
    );
  }
  if (!record.signature.startsWith(PREFIX)) return false;
  const sigBytes = base64urlDecode(record.signature.slice(PREFIX.length));
  if (sigBytes === null) return false;
  const canonical = canonicalizeForHash(record);
  try {
    return verify(null, canonical, publicKey, sigBytes);
  } catch {
    return false;
  }
}

// ---- base64url helpers --------------------------------------------------

function base64url(buf: Buffer): string {
  return buf.toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function base64urlDecode(s: string): Buffer | null {
  // Validate characters — Node Buffer.from is permissive otherwise.
  if (!/^[A-Za-z0-9_-]*$/.test(s)) return null;
  const normalized = s.replace(/-/g, '+').replace(/_/g, '/');
  return Buffer.from(normalized, 'base64');
}

export { PREFIX as SIGNATURE_PREFIX };
