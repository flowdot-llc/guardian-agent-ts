/**
 * Hybrid post-quantum audit key store (ML-DSA-65 + Ed25519, @flowdot.ai/pq).
 *
 * One key per machine, shared by every FlowDot surface (CLI, MCP server,
 * desktop app) in `<keyDir>` (default `~/.flowdot/keys`):
 *   - audit.pq.key   the `mldsa65-ed25519-sk:` secret key text, mode 0o600
 *   - audit.pq.pub   the `mldsa65-ed25519:` public key text, mode 0o644
 *
 * The legacy ed25519 files (audit.key / audit.pub.pem) are left untouched so
 * logs signed before the cut-over still verify (`guardian-verify --pubkey
 * audit.pub.pem --pubkey audit.pq.pub`).
 *
 * Rules:
 *   - the secret file is created with an exclusive open ('wx'), so two
 *     surfaces starting at once cannot create two different identities;
 *   - a public file that does not match its secret is an integrity error;
 *   - a public file without its secret is an integrity error (never replaced
 *     silently by a new identity).
 */

import { chmodSync, existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

import { GuardianIntegrityError } from '../errors.js';
import {
  generateHybridKeyPair,
  hybridPublicKeyFor,
  loadHybridSigningKey,
  type HybridPublicKey,
  type HybridSigningKey,
} from './signature.js';

export const HYBRID_SECRET_FILE = 'audit.pq.key';
export const HYBRID_PUBLIC_FILE = 'audit.pq.pub';
export const LEGACY_PUBLIC_FILE = 'audit.pub.pem';

export interface HybridAuditKey {
  signingKey: HybridSigningKey;
  publicKey: HybridPublicKey;
  secretKeyPath: string;
  publicKeyPath: string;
  /** Path of the pre-cut-over ed25519 public key, when one exists. */
  legacyPublicKeyPath: string | null;
  /** True when this call created the key. */
  created: boolean;
}

function bestEffortChmod(path: string, mode: number): void {
  try {
    chmodSync(path, mode);
  } catch {
    // Windows: mode bits are not enforceable; the directory ACL applies.
  }
}

/** Load the machine's hybrid audit key, creating it on first use. */
export function loadOrCreateHybridAuditKey(keyDir: string): HybridAuditKey {
  const secretKeyPath = join(keyDir, HYBRID_SECRET_FILE);
  const publicKeyPath = join(keyDir, HYBRID_PUBLIC_FILE);
  const legacyPath = join(keyDir, LEGACY_PUBLIC_FILE);
  const legacyPublicKeyPath = existsSync(legacyPath) ? legacyPath : null;
  mkdirSync(keyDir, { recursive: true, mode: 0o700 });

  let created = false;
  if (!existsSync(secretKeyPath)) {
    if (existsSync(publicKeyPath)) {
      throw new GuardianIntegrityError(
        `${HYBRID_PUBLIC_FILE} exists without ${HYBRID_SECRET_FILE}`,
        `refusing to create a new audit identity in ${keyDir}`,
      );
    }
    const fresh = generateHybridKeyPair();
    try {
      writeFileSync(secretKeyPath, fresh.signingKey.secretKey + '\n', { mode: 0o600, flag: 'wx' });
      created = true;
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code !== 'EEXIST') throw err;
      // Another surface created it first: fall through and load theirs.
    }
    bestEffortChmod(secretKeyPath, 0o600);
  }

  const signingKey = loadHybridSigningKey(readFileSync(secretKeyPath, 'utf-8'));
  const publicKey = hybridPublicKeyFor(signingKey);

  if (existsSync(publicKeyPath)) {
    const onDisk = readFileSync(publicKeyPath, 'utf-8').trim();
    if (onDisk !== publicKey.publicKey) {
      throw new GuardianIntegrityError(
        `${HYBRID_PUBLIC_FILE} does not match ${HYBRID_SECRET_FILE}`,
        `in ${keyDir}`,
      );
    }
  } else {
    writeFileSync(publicKeyPath, publicKey.publicKey + '\n', { mode: 0o644 });
    bestEffortChmod(publicKeyPath, 0o644);
  }

  return { signingKey, publicKey, secretKeyPath, publicKeyPath, legacyPublicKeyPath, created };
}
