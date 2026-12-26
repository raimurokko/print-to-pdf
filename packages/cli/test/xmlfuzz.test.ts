/**
 * What: Fuzz test for the XML reader, canonicalisation and signature check:
 *   the real EU list of trusted lists with random byte changes.
 * Why: A forged list must never be read as genuine. Some changes are
 *   harmless on purpose (white space inside tags, the XML declaration,
 *   comments); for those the check may pass, but only if everything that
 *   is read from the list stays exactly the same.
 * Security/quality: A fixed seed makes every run repeatable; a failure
 *   prints the seed step and the changed positions.
 */
import './support/ownhome.ts';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { describe, it } from 'node:test';
import { readLotl } from '../src/trustedlist.ts';

const LOTL = new Uint8Array(readFileSync(new URL('./fixtures/eu-lotl-399.xml', import.meta.url)));
const NOW = { now: new Date('2026-12-13T10:00:00Z') };

/** Small seeded random generator (mulberry32). */
function random(seed: number): () => number {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

/** What the tool reads from a list: its facts and all pointers with keys. */
function reading(bytes: Uint8Array): string {
  const { info, pointers } = readLotl(bytes, NOW);
  return JSON.stringify({
    info: { ...info, checkedAt: '' },
    pointers: pointers.map((p) => ({ territory: p.territory, url: p.url, keys: p.keys.map((k) => k.publicKey.export({ type: 'spki', format: 'der' }).toString('base64')) })),
  });
}

describe('fuzzing the trusted-list check', () => {
  it('never reads a changed list differently from the original', () => {
    const original = reading(LOTL);
    const next = random(20261213);
    const runs = Number(process.env["FUZZ_RUNS"] ?? 400);
    let passed = 0;
    for (let i = 0; i < runs; i += 1) {
      const copy = new Uint8Array(LOTL);
      const changes: string[] = [];
      const count = 1 + Math.floor(next() * 3);
      for (let c = 0; c < count; c += 1) {
        const at = Math.floor(next() * copy.length);
        // Mostly printable ASCII, sometimes any byte.
        const value = next() < 0.8 ? 0x20 + Math.floor(next() * 0x5f) : Math.floor(next() * 256);
        changes.push(`${at}:${copy[at]}->${value}`);
        copy[at] = value;
      }
      let result: string | undefined;
      try {
        result = reading(copy);
      } catch {
        continue; // refused: fine
      }
      passed += 1;
      assert.equal(result, original, `run ${i}, changes ${changes.join(', ')}`);
    }
    // Almost every change must be refused.
    assert.ok(passed < runs / 10, `${passed} of ${runs} changed lists were accepted`);
  });
});
