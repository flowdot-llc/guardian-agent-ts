import { mkdtemp, rm, readFile, writeFile, mkdir } from 'node:fs/promises';
import { existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { loadOrCreateHybridAuditKey, HYBRID_SECRET_FILE, HYBRID_PUBLIC_FILE, LEGACY_PUBLIC_FILE } from '../../src/audit/keystore.js';
import { generateHybridKeyPair } from '../../src/audit/signature.js';
import { AuditLogWriter } from '../../src/audit/writer.js';
import { AuditLogReader } from '../../src/audit/reader.js';
import { GuardianIntegrityError } from '../../src/errors.js';

let tmp: string;
beforeEach(async () => { tmp = await mkdtemp(join(tmpdir(), 'guardian-keystore-')); });
afterEach(async () => { await rm(tmp, { recursive: true, force: true }); });

describe('hybrid audit key store', () => {
    it('creates both files on first use and reuses them after', async () => {
        const a = loadOrCreateHybridAuditKey(tmp);
        expect(a.secretKeyPath.startsWith(tmp)).toBe(true);
        expect(a.created).toBe(true);
        expect((await readFile(a.secretKeyPath, 'utf-8')).trim().startsWith('mldsa65-ed25519-sk:')).toBe(true);
        expect((await readFile(a.publicKeyPath, 'utf-8')).trim()).toBe(a.publicKey.publicKey);
        const b = loadOrCreateHybridAuditKey(tmp);
        expect(b.secretKeyPath.startsWith(tmp)).toBe(true);
        expect(b.created).toBe(false);
        expect(b.publicKey.publicKey).toBe(a.publicKey.publicKey);
    });

    it('refuses a public file without its secret', async () => {
        const a = loadOrCreateHybridAuditKey(tmp);
        expect(a.secretKeyPath.startsWith(tmp)).toBe(true);
        const dir = join(tmp, 'k');
        await mkdir(dir, { recursive: true });
        await writeFile(join(dir, HYBRID_PUBLIC_FILE), generateHybridKeyPair().publicKey.publicKey);
        expect(() => loadOrCreateHybridAuditKey(dir)).toThrow(GuardianIntegrityError);
        expect(existsSync(join(dir, HYBRID_SECRET_FILE))).toBe(false);
    });

    it('refuses a public file that does not match the secret', async () => {
        const a = loadOrCreateHybridAuditKey(tmp);
        expect(a.secretKeyPath.startsWith(tmp)).toBe(true);
        await writeFile(a.publicKeyPath, generateHybridKeyPair().publicKey.publicKey + '\n');
        expect(() => loadOrCreateHybridAuditKey(tmp)).toThrow(GuardianIntegrityError);
    });

    it('rewrites a missing public file from the secret', async () => {
        const a = loadOrCreateHybridAuditKey(tmp);
        expect(a.secretKeyPath.startsWith(tmp)).toBe(true);
        await rm(a.publicKeyPath);
        const b = loadOrCreateHybridAuditKey(tmp);
        expect(b.secretKeyPath.startsWith(tmp)).toBe(true);
        expect(b.publicKey.publicKey).toBe(a.publicKey.publicKey);
        expect((await readFile(b.publicKeyPath, 'utf-8')).trim()).toBe(a.publicKey.publicKey);
    });

    it('reports the legacy ed25519 public key path only when it exists', async () => {
        const a = loadOrCreateHybridAuditKey(tmp);
        expect(a.secretKeyPath.startsWith(tmp)).toBe(true);
        expect(a.legacyPublicKeyPath).toBe(null);
        await writeFile(join(tmp, LEGACY_PUBLIC_FILE), 'legacy');
        const b = loadOrCreateHybridAuditKey(tmp);
        expect(b.secretKeyPath.startsWith(tmp)).toBe(true);
        expect(b.legacyPublicKeyPath).toBe(join(tmp, LEGACY_PUBLIC_FILE));
    });

    it('a log signed with the stored key verifies with the stored public key', async () => {
        const k = loadOrCreateHybridAuditKey(tmp);
        expect(k.secretKeyPath.startsWith(tmp)).toBe(true);
        const path = join(tmp, 'audit.jsonl');
        const w = new AuditLogWriter({ path, agentId: 'a', sessionId: 's', signWith: k.signingKey });
        await w.append({ kind: 'tool_call', status: 'pending', initiator: 'agent', tool: { name: 't', args: {} } });
        await w.close();
        const r = await AuditLogReader.open(path);
        try {
            expect(await r.verifySignatures(k.publicKey, { requireHybrid: true })).toBe(1);
        } finally {
            await r.close();
        }
    });

    it('the secret file is created exclusively (an existing secret is never overwritten)', async () => {
        const a = loadOrCreateHybridAuditKey(tmp);
        expect(a.secretKeyPath.startsWith(tmp)).toBe(true);
        const before = await readFile(a.secretKeyPath, 'utf-8');
        await rm(a.publicKeyPath);
        const b = loadOrCreateHybridAuditKey(tmp);
        expect(b.secretKeyPath.startsWith(tmp)).toBe(true);
        expect(await readFile(a.secretKeyPath, 'utf-8')).toBe(before);
    });
});
