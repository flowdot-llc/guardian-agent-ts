#!/usr/bin/env node
/**
 * guardian-verify — log integrity verification CLI. SPEC §2.5, §2.6.
 *
 * Usage:
 *   guardian-verify <audit.jsonl>                    # verify hash chain
 *   guardian-verify <audit.jsonl> --pubkey <file>    # verify hash chain + signatures
 *   guardian-verify <audit.jsonl> --pubkey <old.pem> --pubkey <audit.pq.pub> --require-hybrid
 *
 * Exit codes:
 *   0 — all verifications passed
 *   1 — hash chain broken / signature invalid / IO error
 *   2 — usage error (bad args)
 */

import { readFileSync } from 'node:fs';

import { AuditLogReader } from '../audit/reader.js';
import { loadVerifyKey } from '../audit/signature.js';
import { GuardianIntegrityError } from '../errors.js';

export interface VerifyResult {
  recordCount: number;
  chainVerified: boolean;
  signaturesVerified: boolean;
  exitCode: 0 | 1 | 2;
  message: string;
}

export interface VerifyArgs {
  path: string | undefined;
  /** First --pubkey (kept for callers of the 0.2 API). */
  pubkeyPath: string | undefined;
  /** Every --pubkey, in order. */
  pubkeyPaths?: string[];
  /** --require-hybrid: every record must carry a post-quantum hybrid signature. */
  requireHybrid?: boolean;
}

/** Parse argv. Returns the parsed args or null on usage error. */
export function parseArgs(argv: readonly string[]): VerifyArgs | null {
  const args = argv.slice();
  let path: string | undefined;
  const pubkeyPaths: string[] = [];
  let requireHybrid = false;

  while (args.length > 0) {
    const a = args.shift();
    /* c8 ignore next */
    if (a === undefined) break;
    if (a === '--pubkey') {
      const next = args.shift();
      if (next === undefined) return null;
      pubkeyPaths.push(next);
    } else if (a === '--require-hybrid') {
      requireHybrid = true;
    } else if (a === '--help' || a === '-h') {
      return { path: undefined, pubkeyPath: undefined };
    } else if (a.startsWith('--')) {
      return null;
    } else {
      if (path !== undefined) return null; // only one positional accepted
      path = a;
    }
  }

  return { path, pubkeyPath: pubkeyPaths[0], pubkeyPaths, requireHybrid };
}

/** Run a verification given parsed args. */
export async function runVerify(args: VerifyArgs): Promise<VerifyResult> {
  if (!args.path) {
    return {
      recordCount: 0,
      chainVerified: false,
      signaturesVerified: false,
      exitCode: 2,
      message: usageString(),
    };
  }

  const reader = await AuditLogReader.open(args.path);
  try {
    let chainCount = 0;
    try {
      chainCount = await reader.verifyChain();
    } catch (err) {
      /* c8 ignore next */
      const msg = err instanceof GuardianIntegrityError ? err.message : String(err);
      return {
        recordCount: 0,
        chainVerified: false,
        signaturesVerified: false,
        exitCode: 1,
        message: `chain verification failed: ${msg}`,
      };
    }

    let signaturesVerified = false;
    const keyPaths = args.pubkeyPaths ?? (args.pubkeyPath ? [args.pubkeyPath] : []);
    if (args.requireHybrid === true && keyPaths.length === 0) {
      return {
        recordCount: chainCount,
        chainVerified: true,
        signaturesVerified: false,
        exitCode: 2,
        message: '--require-hybrid needs at least one --pubkey',
      };
    }
    if (keyPaths.length > 0) {
      const keys = keyPaths.map((p) => loadVerifyKey(readFileSync(p, 'utf-8')));
      try {
        await reader.verifySignatures(keys, { requireHybrid: args.requireHybrid === true });
        signaturesVerified = true;
      } catch (err) {
        /* c8 ignore next */
      const msg = err instanceof GuardianIntegrityError ? err.message : String(err);
        return {
          recordCount: chainCount,
          chainVerified: true,
          signaturesVerified: false,
          exitCode: 1,
          message: `signature verification failed: ${msg}`,
        };
      }
    }

    const parts = [`chain ok (${chainCount} records)`];
    if (signaturesVerified) parts.push(args.requireHybrid === true ? 'signatures ok (all post-quantum hybrid)' : 'signatures ok');
    return {
      recordCount: chainCount,
      chainVerified: true,
      signaturesVerified,
      exitCode: 0,
      message: parts.join('; '),
    };
  } finally {
    await reader.close();
  }
}

export function usageString(): string {
  return [
    'guardian-verify — verify guardian-agent audit log integrity',
    '',
    'Usage:',
    '  guardian-verify <audit.jsonl> [--pubkey <pem>]',
    '',
    'Options:',
    '  --pubkey <file>    Public key: ed25519 PEM or a hybrid `mldsa65-ed25519:` key. Repeatable.',
    '  --require-hybrid   Every record must carry a post-quantum (ML-DSA-65 + Ed25519) signature.',
    '  --help, -h       Show this message.',
  ].join('\n');
}

/* c8 ignore start */
async function main(): Promise<void> {
  const parsed = parseArgs(process.argv.slice(2));
  if (parsed === null) {
    process.stderr.write(usageString() + '\n');
    process.exit(2);
  }
  const result = await runVerify(parsed);
  if (result.exitCode === 0) {
    process.stdout.write(result.message + '\n');
  } else {
    process.stderr.write(result.message + '\n');
  }
  process.exit(result.exitCode);
}
/* c8 ignore stop */

const isMain =
  typeof process !== 'undefined' &&
  typeof process.argv !== 'undefined' &&
  process.argv[1] !== undefined &&
  /guardian-verify(\.js|\.ts)?$/.test(process.argv[1]);
/* c8 ignore start */
if (isMain) {
  void main();
}
/* c8 ignore stop */
