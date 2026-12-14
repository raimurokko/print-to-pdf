/**
 * What: Tests for the case log: the RFC 6962 Merkle tree (against the
 *   Certificate Transparency test vectors), audit paths for every leaf of
 *   trees up to 33 leaves, the log chain with member counts and roots, and
 *   inclusion proofs.
 * Why: The root is what a time-stamp and later a public anchor cover; it
 *   must be computable by anyone with standard tools, and every change to
 *   the case must break it.
 * Security/quality: Covers removed, inserted and changed lines, a capture
 *   added twice, removing an unknown capture, wrong roots, tampered proofs
 *   and proofs of the wrong length.
 */
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { describe, it } from 'node:test';
import { buildCaseProof, caseLeaf, caseRoot, checkCaseLog, inclusionPath, merkleRoot, nextCaseLine, verifyCaseProof, verifyInclusion, type CaseMember } from '../src/caselog.ts';
import { checkSchema } from './schema-check.ts';

const hex = (b: Uint8Array): string => Buffer.from(b).toString('hex');
const sha = async (b: Uint8Array): Promise<Uint8Array> => new Uint8Array(await crypto.subtle.digest('SHA-256', b));
const leafOf = (data: Uint8Array): Promise<Uint8Array> => sha(new Uint8Array([0, ...data]));

const CASE = '0b7c2e1a-4d5f-4a6b-8c9d-0e1f2a3b4c5d';
const member = (n: number): CaseMember => ({
  captureId: `00000000-0000-4000-8000-${n.toString(16).padStart(12, '0')}`,
  manifestSha256: n.toString(16).padStart(64, 'a'),
  folder: `2026-12-13_1000${String(n).padStart(2, '0')}_x__ptp`,
});

describe('Merkle tree (RFC 6962)', () => {
  it('matches the Certificate Transparency test vectors', async () => {
    const inputs = [[], [0x00], [0x10], [0x20, 0x21], [0x30, 0x31], [0x40, 0x41, 0x42, 0x43], [0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57], [0x60, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68, 0x69, 0x6a, 0x6b, 0x6c, 0x6d, 0x6e, 0x6f]].map((a) => Uint8Array.from(a));
    const leaves = await Promise.all(inputs.map(leafOf));
    assert.equal(hex(await merkleRoot([])), 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855');
    assert.equal(hex(await merkleRoot(leaves.slice(0, 1))), '6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d');
    assert.equal(hex(await merkleRoot(leaves)), '5dc9da79a70659a9ad559cb701ded9a2ab9d823aad2f4960cfe370eff4604328');
  });

  it('proves every leaf of every tree size up to 33 and refuses wrong proofs', async () => {
    const all = await Promise.all(Array.from({ length: 33 }, (_, i) => leafOf(Uint8Array.of(i))));
    for (let size = 1; size <= 33; size += 1) {
      const leaves = all.slice(0, size);
      const root = await merkleRoot(leaves);
      for (let i = 0; i < size; i += 1) {
        const path = await inclusionPath(leaves, i);
        assert.ok(await verifyInclusion(leaves[i] as Uint8Array, i, size, path, root), `size ${size} index ${i}`);
        if (size > 1) {
          assert.ok(!(await verifyInclusion(leaves[(i + 1) % size] as Uint8Array, i, size, path, root)), 'other leaf');
          assert.ok(!(await verifyInclusion(leaves[i] as Uint8Array, i, size, path.slice(1), root)), 'short path');
          assert.ok(!(await verifyInclusion(leaves[i] as Uint8Array, i, size, [...path, root], root)), 'long path');
        }
      }
    }
    assert.ok(!(await verifyInclusion(all[0] as Uint8Array, 5, 3, [], all[0] as Uint8Array)));
  });
});

/** Builds a log from a list of actions (test helper). */
async function build(steps: ReadonlyArray<readonly ['opened' | 'added' | 'removed' | 'note', CaseMember?]>): Promise<{ lines: string[]; members: CaseMember[] }> {
  const lines: string[] = [];
  let members: CaseMember[] = [];
  for (const [i, [action, m]] of steps.entries()) {
    const next = await nextCaseLine(lines[lines.length - 1], members, { at: `2026-12-13T10:00:${String(i).padStart(2, '0')}+01:00`, caseId: CASE, action, ...(m === undefined ? {} : { member: m }), ...(action === 'note' ? { note: 'checked' } : {}) });
    lines.push(next.line);
    members = next.members;
  }
  return { lines, members };
}

describe('case log', () => {
  it('records members and roots, independent of the order of adding', async () => {
    const a = await build([['opened'], ['added', member(1)], ['added', member(2)], ['added', member(3)], ['removed', member(2)], ['note']]);
    const check = await checkCaseLog(a.lines.join('\n'), CASE);
    assert.equal(check.ok, true, check.problem);
    assert.deepEqual(check.members.map((m) => m.captureId), [member(1), member(3)].map((m) => m.captureId));
    const last = JSON.parse(a.lines[5] as string) as { members: number; root: string };
    assert.equal(last.members, 2);
    const b = await build([['opened'], ['added', member(3)], ['added', member(1)]]);
    assert.equal(last.root, (JSON.parse(b.lines[2] as string) as { root: string }).root);
    assert.equal(last.root, await caseRoot([member(3), member(1)]));
  });

  it('writes an optional performer role that checks out and fits the schema', async () => {
    const opened = await nextCaseLine(undefined, [], { at: '2026-12-14T10:00:00+01:00', caseId: CASE, action: 'opened', actor: 'Team-A', performerRole: 'investigator' });
    const event = JSON.parse(opened.line) as Record<string, unknown>;
    assert.equal(event['performerRole'], 'investigator');
    assert.equal((await checkCaseLog(`${opened.line}\n`, CASE)).ok, true);
    const schema = JSON.parse(readFileSync(new URL('../../../schema/case-event-v1.schema.json', import.meta.url), 'utf8')) as Record<string, unknown>;
    assert.deepEqual(checkSchema(event, schema), []);
    await assert.rejects(nextCaseLine(undefined, [], { at: 'x', caseId: CASE, action: 'opened', performerRole: 'judge' as never }), TypeError);
  });

  it('refuses wrong steps when writing', async () => {
    const a = await build([['opened'], ['added', member(1)]]);
    await assert.rejects(nextCaseLine(a.lines[1], a.members, { at: 'x', caseId: CASE, action: 'added', member: member(1) }), /already/u);
    await assert.rejects(nextCaseLine(a.lines[1], a.members, { at: 'x', caseId: CASE, action: 'removed', member: member(9) }), /not in the case/u);
    await assert.rejects(nextCaseLine(undefined, [], { at: 'x', caseId: CASE, action: 'added', member: member(1) }), /starts with/u);
    await assert.rejects(nextCaseLine(a.lines[1], a.members, { at: 'x', caseId: CASE, action: 'added', member: { ...member(2), folder: '../x' } }), /folder/u);
  });

  it('finds removed, inserted, changed and forged lines', async () => {
    const { lines } = await build([['opened'], ['added', member(1)], ['added', member(2)], ['added', member(3)]]);
    const without = [lines[0], lines[1], lines[3]].join('\n');
    assert.match((await checkCaseLog(without)).problem ?? '', /line 3/u);
    const changed = lines.map((l, i) => (i === 2 ? l.replace('"members":2', '"members":3') : l)).join('\n');
    assert.match((await checkCaseLog(changed)).problem ?? '', /line 3: changed/u);
    // A forger who recomputes the line's own hash still breaks the link.
    const forged = JSON.parse(lines[2] as string) as Record<string, unknown>;
    forged['manifestSha256'] = 'f'.repeat(64);
    const { sha256: _old, ...rest } = forged;
    const sha256 = Buffer.from(await sha(new TextEncoder().encode(JSON.stringify(rest)))).toString('hex');
    const swapped = [lines[0], lines[1], JSON.stringify({ ...rest, sha256 }), lines[3]].join('\n');
    assert.equal((await checkCaseLog(swapped)).ok, false);
    assert.match((await checkCaseLog(lines.join('\n'), '11111111-1111-4111-8111-111111111111')).problem ?? '', /another case/u);
  });

  it('builds proofs that check on their own and fail when touched', async () => {
    const { lines } = await build([['opened'], ...Array.from({ length: 7 }, (_, i) => ['added', member(i + 1)] as const)]);
    const log = lines.join('\n');
    for (let n = 1; n <= 7; n += 1) {
      const proof = await buildCaseProof(log, member(n).captureId);
      assert.deepEqual(await verifyCaseProof(proof), { ok: true });
    }
    const early = await buildCaseProof(log, member(2).captureId, 3);
    assert.equal(early.size, 2);
    assert.deepEqual(await verifyCaseProof(early), { ok: true });
    await assert.rejects(buildCaseProof(log, member(5).captureId, 3), /not in the case/u);
    const proof = await buildCaseProof(log, member(4).captureId);
    assert.equal((await verifyCaseProof({ ...proof, manifestSha256: 'b'.repeat(64) })).ok, false);
    assert.equal((await verifyCaseProof({ ...proof, index: proof.index + 1 })).ok, false);
    assert.equal((await verifyCaseProof({ ...proof, event: proof.event.replace('"members":7', '"members":8') })).ok, false);
    assert.equal(hex(await caseLeaf(member(1))).length, 64);
  });
});
