/**
 * AuditLogReader — iterate + verify hash chain. SPEC §2.
 */

import type { FileHandle } from 'node:fs/promises';
import { open } from 'node:fs/promises';
import { createReadStream } from 'node:fs';
import type { Interface } from 'node:readline';
import { createInterface } from 'node:readline';

import type { AuditRecord } from '../types.js';
import { GuardianIntegrityError } from '../errors.js';
import { GENESIS_HASH, computeRecordHash } from './chain.js';
import { HYBRID_SIGNATURE_PREFIX, isHybridKey, verifyRecord, type AuditVerifyKey } from './signature.js';

export class AuditLogReader {
  readonly path: string;

  private handle: FileHandle | null = null;

  private constructor(path: string) {
    this.path = path;
  }

  static async open(path: string): Promise<AuditLogReader> {
    const reader = new AuditLogReader(path);
    reader.handle = await open(path, 'r');
    return reader;
  }

  /** Async-iterate over all records. Each call returns a fresh iterator. */
  async *records(): AsyncGenerator<AuditRecord, void, void> {
    const lines = this.openLineStream();
    try {
      for await (const line of lines) {
        if (line.length === 0) continue;
        yield JSON.parse(line) as AuditRecord;
      }
    } finally {
      lines.close();
    }
  }

  /**
   * Verify every record's signature. Throws GuardianIntegrityError on the
   * first record with a missing or invalid signature. Returns the count of
   * records verified. SPEC §2.6.
   *
   * `keys` may hold several keys (e.g. the legacy ed25519 key and the hybrid
   * key of one surface). Each record is checked only against keys of its own
   * suite. Once a hybrid record has been seen, a later classical `ed25519:`
   * record is an integrity failure (no downgrade). With `requireHybrid`, any
   * classical record fails.
   */
  async verifySignatures(
    keys: AuditVerifyKey | readonly AuditVerifyKey[],
    options: { requireHybrid?: boolean } = {},
  ): Promise<number> {
    const list: readonly AuditVerifyKey[] = Array.isArray(keys) ? keys : [keys as AuditVerifyKey];
    let count = 0;
    let sawHybrid = false;
    for await (const record of this.records()) {
      if (record.signature == null) {
        throw new GuardianIntegrityError(
          `audit log record ${count + 1} has no signature`,
        );
      }
      const hybridSig =
        typeof record.signature === 'string' &&
        record.signature.startsWith(HYBRID_SIGNATURE_PREFIX);
      if (!hybridSig && (sawHybrid || options.requireHybrid === true)) {
        throw new GuardianIntegrityError(
          `audit log record ${count + 1} has a classical signature where a post-quantum (hybrid) signature is required`,
          `event_id=${record.event_id}`,
        );
      }
      if (hybridSig) sawHybrid = true;
      const candidates = list.filter((k) => isHybridKey(k) === hybridSig);
      if (!candidates.some((k) => verifyRecord(record, k))) {
        throw new GuardianIntegrityError(
          `audit log signature verification failed at record ${count + 1}`,
          `event_id=${record.event_id}`,
        );
      }
      count++;
    }
    return count;
  }

  /**
   * Verify the full hash chain. Throws GuardianIntegrityError on first break.
   * Returns the count of records verified on success.
   */
  async verifyChain(): Promise<number> {
    let expectedPrev = GENESIS_HASH;
    let count = 0;
    for await (const record of this.records()) {
      if (record.prev_hash !== expectedPrev) {
        throw new GuardianIntegrityError(
          `audit log hash chain broken at record ${count + 1}`,
          `expected prev_hash=${expectedPrev}, got ${record.prev_hash}`,
        );
      }
      expectedPrev = computeRecordHash(record);
      count++;
    }
    return count;
  }

  /** Idempotent close. */
  async close(): Promise<void> {
    if (this.handle) {
      await this.handle.close();
      this.handle = null;
    }
  }

  // ---- internal --------------------------------------------------------------

  private openLineStream(): Interface {
    // We open a fresh read stream for each iteration so consumers can re-iterate.
    const stream = createReadStream(this.path, { encoding: 'utf-8' });
    return createInterface({ input: stream, crlfDelay: Infinity });
  }
}
