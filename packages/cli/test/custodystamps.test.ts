/**
 * What: Tests for the time-stamps of chain-of-custody events: where they
 *   are written, and how "validate" judges them (valid, missing, invalid,
 *   out of order, earlier than the capture).
 * Why: The per-event time-stamp is what stops a chain from being rewritten
 *   later with earlier times; each way of getting it wrong must be caught.
 * Security/quality: Real time-stamps need the network, so the stamper and
 *   the verifier are replaced by fakes that map the SHA-256 of a line to a
 *   time. The fake verifier refuses anything it did not issue.
 */
import './support/ownhome.ts';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, it } from 'node:test';
import { custodyLateStampName, custodyStampFolder, custodyStampName, nextCustodyLine } from '@print-to-pdf/core';
import { checkCustodyStamps } from '../src/check.ts';
import { stampCustodyLine, writeLineStamps, type LineStamper } from '../src/custody.ts';

const ID = '2026-12-13_100000_a__ptp';
const CAPTURE = '11111111-2222-4333-8444-555555555555';
const SHA = 'a'.repeat(64);

/** A fake authority: the "answer" is the hex SHA-256 of the line; times come from a list. */
function fakeAuthority(times: Date[]): { stamp: LineStamper; verify: (tsr: Uint8Array, digest: Uint8Array) => Promise<Date> } {
  const issued = new Map<string, Date>();
  return {
    stamp: (line) => {
      const hex = createHash('sha256').update(line).digest('hex');
      const at = times.shift();
      if (at === undefined) return Promise.resolve(undefined);
      issued.set(hex, at);
      return Promise.resolve({ response: new TextEncoder().encode(hex), genTime: at });
    },
    verify: (tsr, digest) => {
      const claimed = new TextDecoder().decode(tsr);
      const real = Buffer.from(digest).toString('hex');
      const at = issued.get(claimed);
      if (claimed !== real || at === undefined) return Promise.reject(new Error('The time-stamp is for a different file'));
      return Promise.resolve(at);
    },
  };
}

/** Builds a chain of `n` lines (test helper). */
async function chain(n: number): Promise<string[]> {
  const lines: string[] = [];
  for (let i = 0; i < n; i += 1) {
    lines.push(await nextCustodyLine(lines[lines.length - 1], { at: `2026-12-13T10:0${i}:00+01:00`, captureId: CAPTURE, action: i === 0 ? 'captured' : 'handed-over', ...(i === 0 ? {} : { target: 'Kanzlei' }), manifestSha256: SHA }));
  }
  return lines;
}

const base = { status: 'valid' as const, events: 3, stamped: 0 };

describe('time-stamps of custody events', () => {
  it('are written as <id>_custody/<seq>.tsr and accepted in order', async () => {
    const side = await mkdtemp(join(tmpdir(), 'ptp-cs-'));
    try {
      const lines = await chain(3);
      const fake = fakeAuthority([new Date('2026-12-13T09:00:01Z'), new Date('2026-12-13T09:05:00Z'), new Date('2026-12-13T09:06:00Z')]);
      for (const [i, line] of lines.entries()) assert.ok(await stampCustodyLine(side, ID, i + 1, line, fake.stamp));
      assert.ok((await readFile(join(side, custodyStampFolder(ID), custodyStampName(2)))).length > 0);
      const result = await checkCustodyStamps(side, ID, `${lines.join('\n')}\n`, base, new Date('2026-12-13T09:00:00Z'), undefined, fake.verify);
      assert.equal(result.status, 'valid');
      assert.equal(result.stamped, 3);
      assert.equal(result.lastStampedAt?.toISOString(), '2026-12-13T09:06:00.000Z');
    } finally {
      await rm(side, { recursive: true, force: true });
    }
  });

  it('count missing stamps (older chains, offline) without refusing the chain', async () => {
    const side = await mkdtemp(join(tmpdir(), 'ptp-cs-'));
    try {
      const lines = await chain(3);
      const fake = fakeAuthority([new Date('2026-12-13T09:00:01Z')]);
      await stampCustodyLine(side, ID, 1, lines[0] as string, fake.stamp);
      assert.equal(await stampCustodyLine(side, ID, 2, lines[1] as string, fake.stamp), undefined); // authority gave nothing
      const result = await checkCustodyStamps(side, ID, lines.join('\n'), base, undefined, undefined, fake.verify);
      assert.equal(result.status, 'valid');
      assert.equal(result.stamped, 1);
    } finally {
      await rm(side, { recursive: true, force: true });
    }
  });

  it('refuse a stamp that belongs to another line (a rewritten event)', async () => {
    const side = await mkdtemp(join(tmpdir(), 'ptp-cs-'));
    try {
      const lines = await chain(2);
      const fake = fakeAuthority([new Date('2026-12-13T09:00:01Z'), new Date('2026-12-13T09:05:00Z')]);
      await stampCustodyLine(side, ID, 1, lines[0] as string, fake.stamp);
      await stampCustodyLine(side, ID, 2, lines[1] as string, fake.stamp);
      // The second line is rebuilt with other content (and a correct hash chain), but its stamp is the old one.
      const rewritten = await nextCustodyLine(lines[0], { at: '2026-12-13T10:01:00+01:00', captureId: CAPTURE, action: 'handed-over', target: 'someone else', manifestSha256: SHA });
      const result = await checkCustodyStamps(side, ID, `${lines[0]}\n${rewritten}\n`, base, undefined, undefined, fake.verify);
      assert.equal(result.status, 'invalid');
      assert.match(result.problem ?? '', /event 2: time-stamp not valid/u);
    } finally {
      await rm(side, { recursive: true, force: true });
    }
  });

  it('refuse stamps that go backwards or lie before the capture', async () => {
    const side = await mkdtemp(join(tmpdir(), 'ptp-cs-'));
    try {
      const lines = await chain(2);
      const fake = fakeAuthority([new Date('2026-12-13T09:05:00Z'), new Date('2026-12-13T09:01:00Z')]);
      await stampCustodyLine(side, ID, 1, lines[0] as string, fake.stamp);
      await stampCustodyLine(side, ID, 2, lines[1] as string, fake.stamp);
      const backwards = await checkCustodyStamps(side, ID, lines.join('\n'), base, undefined, undefined, fake.verify);
      assert.match(backwards.problem ?? '', /event 2: time-stamp earlier/u);
      const beforeCapture = await checkCustodyStamps(side, ID, lines.slice(0, 1).join('\n'), base, new Date('2026-12-13T10:00:00Z'), undefined, fake.verify);
      assert.match(beforeCapture.problem ?? '', /event 1: time-stamp earlier/u);
    } finally {
      await rm(side, { recursive: true, force: true });
    }
  });

  it('keep a stamp added later apart, so a gap filled afterwards does not break the order', async () => {
    const side = await mkdtemp(join(tmpdir(), 'ptp-cs-'));
    try {
      const lines = await chain(3);
      // Events 1 and 3 stamped at the time; event 2 was offline and gets its
      // stamp later than event 3's.
      const fake = fakeAuthority([new Date('2026-12-13T09:00:01Z'), new Date('2026-12-13T09:06:00Z'), new Date('2026-12-13T10:00:00Z')]);
      await stampCustodyLine(side, ID, 1, lines[0] as string, fake.stamp);
      await stampCustodyLine(side, ID, 3, lines[2] as string, fake.stamp);
      const late = await fake.stamp(new TextEncoder().encode(lines[1] as string));
      await writeFile(join(side, custodyStampFolder(ID), custodyLateStampName(2)), late?.response ?? new Uint8Array());
      const result = await checkCustodyStamps(side, ID, `${lines.join('\n')}\n`, base, new Date('2026-12-13T09:00:00Z'), undefined, fake.verify);
      assert.equal(result.status, 'valid', result.problem);
      assert.equal(result.late, 1);
      // A late stamp that belongs to another line is reported.
      await writeFile(join(side, custodyStampFolder(ID), custodyLateStampName(1)), late?.response ?? new Uint8Array());
      const bad = await checkCustodyStamps(side, ID, `${lines.join('\n')}\n`, base, new Date('2026-12-13T09:00:00Z'), undefined, fake.verify);
      assert.equal(bad.lateInvalid, 1);
    } finally {
      await rm(side, { recursive: true, force: true });
    }
  });

  it('skip a further stamp whose name is taken instead of failing', async () => {
    const side = await mkdtemp(join(tmpdir(), 'ptp-cs-'));
    try {
      const folder = join(side, 'stamps');
      await writeLineStamps(folder, 1, { response: Uint8Array.of(1), extra: [Uint8Array.of(2)] });
      assert.equal(await writeLineStamps(join(side, 'stamps2'), 1, { response: Uint8Array.of(1), extra: [Uint8Array.of(2), Uint8Array.of(3)] }), 2);
      await rm(join(folder, '1.tsr'));
      assert.equal(await writeLineStamps(folder, 1, { response: Uint8Array.of(9), extra: [Uint8Array.of(8)] }), 0);
      assert.deepEqual(await readFile(join(folder, '1.2.tsr')), Buffer.from([2]));
    } finally {
      await rm(side, { recursive: true, force: true });
    }
  });

  it('never write over an existing stamp', async () => {
    const side = await mkdtemp(join(tmpdir(), 'ptp-cs-'));
    try {
      const lines = await chain(1);
      const fake = fakeAuthority([new Date('2026-12-13T09:00:01Z'), new Date('2026-12-13T09:00:02Z')]);
      await stampCustodyLine(side, ID, 1, lines[0] as string, fake.stamp);
      const before = await readFile(join(side, `${ID}_custody`, '1.tsr'));
      // A second stamp for the same line is not saved and counts as not received.
      assert.equal(await stampCustodyLine(side, ID, 1, lines[0] as string, fake.stamp), undefined);
      assert.deepEqual(await readFile(join(side, `${ID}_custody`, '1.tsr')), before);
      assert.throws(() => custodyStampName(0), TypeError);
    } finally {
      await rm(side, { recursive: true, force: true });
    }
  });
});
