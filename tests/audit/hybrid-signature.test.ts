import { mkdtemp, rm, readFile, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { AuditLogWriter } from '../../src/audit/writer.js';
import { AuditLogReader } from '../../src/audit/reader.js';
import { generateEd25519KeyPair, generateHybridKeyPair, loadHybridSigningKey, hybridPublicKeyFor, loadVerifyKey, isHybridKey, verifyRecord, signRecord, HYBRID_SIGNATURE_PREFIX } from '../../src/audit/signature.js';
import { GuardianIntegrityError } from '../../src/errors.js';
import { runVerify } from '../../src/cli/guardian-verify.js';

let tmp: string;
beforeEach(async () => { tmp = await mkdtemp(join(tmpdir(), 'guardian-hybrid-')); });
afterEach(async () => { await rm(tmp, { recursive: true, force: true }); });
async function writeLog(path: string, signWith: any, n: number, start = 0): Promise<void> {
  const w = new AuditLogWriter({ path, agentId: 'a', sessionId: 's', signWith });
  for (let i = 0; i < n; i++) {
    await w.append({ kind: 'tool_call', status: 'pending', initiator: 'agent', tool: { name: `t${start + i}`, args: {} } });
  }
  await w.close();
}
async function verify(path: string, keys: any, options?: { requireHybrid?: boolean }): Promise<number> {
  const r = await AuditLogReader.open(path);
  try { return await r.verifySignatures(keys, options); } finally { await r.close(); }
}
async function records(path: string): Promise<any[]> {
  return (await readFile(path, 'utf-8')).trim().split('\n').map((l) => JSON.parse(l));
}

describe('hybrid post-quantum audit signatures', () => {
  it('hybrid writer signs every record and the reader verifies', async () => {
    const kp = generateHybridKeyPair();
    const path = join(tmp, 'audit.jsonl');
    await writeLog(path, kp.signingKey, 3);
    for (const rec of await records(path)) {
      expect(rec.signature.startsWith(HYBRID_SIGNATURE_PREFIX)).toBe(true);
    }
    expect(await verify(path, kp.publicKey)).toBe(3);
  });

  it('hybrid key refuses a classical ed25519 record (no downgrade)', async () => {
    const ed = generateEd25519KeyPair();
    const path = join(tmp, 'audit.jsonl');
    await writeLog(path, ed.privateKey, 1);
    const [rec] = await records(path);
    expect(verifyRecord(rec, generateHybridKeyPair().publicKey)).toBe(false);
  });

  it('tampering a hybrid-signed record is detected', async () => {
    const kp = generateHybridKeyPair();
    const path = join(tmp, 'audit.jsonl');
    await writeLog(path, kp.signingKey, 2);
    const text = await readFile(path, 'utf-8');
    await writeFile(path, text.replace('"t1"', '"tX"'));
    await expect(verify(path, kp.publicKey)).rejects.toBeInstanceOf(GuardianIntegrityError);
  });

  it('classical records before the cut-over then hybrid records verify with both keys', async () => {
    const ed = generateEd25519KeyPair();
    const kp = generateHybridKeyPair();
    const path = join(tmp, 'audit.jsonl');
    await writeLog(path, ed.privateKey, 2, 0);
    await writeLog(path, kp.signingKey, 2, 2);
    expect(await verify(path, [ed.publicKey, kp.publicKey])).toBe(4);
    await expect(verify(path, [ed.publicKey, kp.publicKey], { requireHybrid: true })).rejects.toThrow(/post-quantum/);
  });

  it('a classical record after the cut-over fails', async () => {
    const kp = generateHybridKeyPair();
    const ed = generateEd25519KeyPair();
    const path = join(tmp, 'audit.jsonl');
    await writeLog(path, kp.signingKey, 1);
    await writeLog(path, ed.privateKey, 1);
    await expect(verify(path, [ed.publicKey, kp.publicKey])).rejects.toThrow(/post-quantum/);
  });

  it('a hybrid record signed by a different hybrid key fails', async () => {
    const keyA = generateHybridKeyPair();
    const keyB = generateHybridKeyPair();
    const path = join(tmp, 'audit.jsonl');
    await writeLog(path, keyA.signingKey, 1);
    await expect(verify(path, keyB.publicKey)).rejects.toBeInstanceOf(GuardianIntegrityError);
  });

  it('loadVerifyKey reads both formats and refuses malformed hybrid keys', () => {
    const kp = generateHybridKeyPair();
    expect(isHybridKey(loadVerifyKey(kp.publicKey.publicKey))).toBe(true);
    const ed = generateEd25519KeyPair();
    const pem = ed.publicKey.export({ type: 'spki', format: 'pem' }).toString();
    expect(isHybridKey(loadVerifyKey(pem))).toBe(false);
    expect(() => loadVerifyKey('mldsa65-ed25519:abc')).toThrow();
  });

  it('loadHybridSigningKey round-trips and hybridPublicKeyFor matches', () => {
    const kp = generateHybridKeyPair();
    const sk = loadHybridSigningKey('  ' + kp.signingKey.secretKey + '\n');
    expect(hybridPublicKeyFor(sk).publicKey).toBe(kp.publicKey.publicKey);
    expect(() => loadHybridSigningKey('mldsa65-ed25519-sk:short')).toThrow();
  });

  it('signRecord with a hybrid key produces a signature that verifyRecord accepts', () => {
    const kp = generateHybridKeyPair();
    const rec = { v: 1, event_id: 'e1', ts: '2026-12-06T00:00:00Z', agent_id: 'a', session_id: 's', kind: 'tool_call', status: 'pending', initiator: 'agent', prev_hash: 'sha256:0', signature: null } as any;
    rec.signature = signRecord(rec, kp.signingKey);
    expect(rec.signature.startsWith(HYBRID_SIGNATURE_PREFIX)).toBe(true);
    expect(verifyRecord(rec, kp.publicKey)).toBe(true);
  });

  it('guardian-verify --require-hybrid passes on a hybrid log and fails on a classical one', async () => {
    const kp = generateHybridKeyPair();
    const ed = generateEd25519KeyPair();
    const pathA = join(tmp, 'hybrid.jsonl');
    const pathB = join(tmp, 'classical.jsonl');
    await writeLog(pathA, kp.signingKey, 2);
    await writeLog(pathB, ed.privateKey, 2);
    const pubPath = join(tmp, 'audit.pq.pub');
    const pemPath = join(tmp, 'audit.pub.pem');
    await writeFile(pubPath, kp.publicKey.publicKey);
    await writeFile(pemPath, ed.publicKey.export({ type: 'spki', format: 'pem' }).toString());
    const okA = await runVerify({ path: pathA, pubkeyPath: undefined, pubkeyPaths: [pubPath], requireHybrid: true });
    expect(okA.exitCode).toBe(0);
    expect(okA.message).toMatch(/post-quantum/);
    const badB = await runVerify({ path: pathB, pubkeyPath: undefined, pubkeyPaths: [pemPath, pubPath], requireHybrid: true });
    expect(badB.exitCode).toBe(1);
    const noKey = await runVerify({ path: pathA, pubkeyPath: undefined, pubkeyPaths: [], requireHybrid: true });
    expect(noKey.exitCode).toBe(2);
  });
});
