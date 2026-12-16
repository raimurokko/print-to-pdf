/**
 * What: Tests for the events added for full provenance: hand-over and
 *   receipt pairs in chains and case logs, the new fields, the field rules
 *   per case action, and the role check.
 * Why: A receipt that does not answer a real hand-over, a hand-over
 *   answered twice, or a field that belongs to another action would let a
 *   record claim a transfer that never happened. Roles are only recorded
 *   and checked, so the check must point out every deviation and stay quiet
 *   in cases that do not use roles.
 * Security/quality: Every rule is tested both ways (accepted and refused),
 *   lines are checked against the published schemas, and older chains with
 *   receipts that name no hand-over stay valid.
 */
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { describe, it } from 'node:test';
import { checkCaseLog, nextCaseLine, roleHints, type CaseEvent, type CaseMember } from '../src/caselog.ts';
import { checkCustody, custodyStampName, nextCustodyLine, type CustodyEvent } from '../src/custody.ts';
import { sha256Hex } from '../src/evidence.ts';
import { checkSchema } from './schema-check.ts';

const schema = (name: string) => JSON.parse(readFileSync(new URL(`../../../schema/${name}.schema.json`, import.meta.url), 'utf8')) as Record<string, unknown>;
const ID = '0f8e6a2c-1b3d-4e5f-8a9b-0c1d2e3f4a5b';
const CASE = '0b7c2e1a-4d5f-4a6b-8c9d-0e1f2a3b4c5d';
const M = 'a'.repeat(64);
const at = (n: number): string => `2026-12-15T10:${String(n).padStart(2, '0')}:00+01:00`;

/** Appends custody lines one after the other (test helper). */
async function chainOf(inputs: readonly Omit<Parameters<typeof nextCustodyLine>[1], 'at' | 'captureId' | 'manifestSha256'>[]): Promise<string[]> {
  const lines: string[] = [];
  for (const [i, input] of inputs.entries()) lines.push(await nextCustodyLine(lines[lines.length - 1], { ...input, at: at(i), captureId: ID, manifestSha256: M }));
  return lines;
}

const own = (line: string): { seq: number; sha256: string } => {
  const e = JSON.parse(line) as CustodyEvent;
  return { seq: e.seq, sha256: e.sha256 };
};

describe('hand-over and receipt in a chain', () => {
  it('pairs a receipt with exactly one earlier hand-over and counts open ones', async () => {
    const lines = await chainOf([{ action: 'captured' }, { action: 'handed-over', target: 'Kanzlei', location: 'Berlin' }, { action: 'handed-over', target: 'Gericht' }]);
    const answered = [...lines, await nextCustodyLine(lines[2], { at: at(3), captureId: ID, manifestSha256: M, action: 'received', actor: 'K', answers: own(lines[1] as string) })];
    const check = await checkCustody(answered.join('\n'));
    assert.equal(check.ok, true, check.problem);
    assert.deepEqual(check.openHandovers, [3]);
    for (const l of answered) assert.deepEqual(checkSchema(JSON.parse(l), schema('custody-event-v1')), []);
    assert.equal((JSON.parse(answered[1] as string) as CustodyEvent).location, 'Berlin');
  });

  it('refuses a receipt for a line that is not a hand-over, has another hash, or was answered already', async () => {
    const lines = await chainOf([{ action: 'captured' }, { action: 'handed-over', target: 'Kanzlei' }]);
    const receipt = (ref: { seq: number; sha256: string }, after: string, seq: number) => nextCustodyLine(after, { at: at(seq), captureId: ID, manifestSha256: M, action: 'received', answers: ref });
    const toCapture = [...lines, await receipt(own(lines[0] as string), lines[1] as string, 2)];
    assert.match((await checkCustody(toCapture.join('\n'))).problem ?? '', /does not answer/u);
    const wrongHash = [...lines, await receipt({ seq: 2, sha256: 'b'.repeat(64) }, lines[1] as string, 2)];
    assert.match((await checkCustody(wrongHash.join('\n'))).problem ?? '', /does not answer/u);
    const first = await receipt(own(lines[1] as string), lines[1] as string, 2);
    const twice = [...lines, first, await receipt(own(lines[1] as string), first, 3)];
    assert.match((await checkCustody(twice.join('\n'))).problem ?? '', /already received/u);
  });

  it('demands a recipient for a hand-over and a reference for a receipt when writing', async () => {
    const [first] = await chainOf([{ action: 'captured' }]);
    const base = { at: at(1), captureId: ID, manifestSha256: M };
    await assert.rejects(nextCustodyLine(first, { ...base, action: 'handed-over' }), /recipient/u);
    await assert.rejects(nextCustodyLine(first, { ...base, action: 'received' }), /hand-over/u);
    await assert.rejects(nextCustodyLine(first, { ...base, action: 'note', answers: { seq: 1, sha256: M } }), /Only a receipt/u);
    await assert.rejects(nextCustodyLine(first, { ...base, action: 'exported', resultSha256: 'xyz' }), /Bad hash/u);
    await assert.rejects(nextCustodyLine(first, { ...base, action: 'redacted-copy', resultCaptureId: 'nope' }), /capture identifier/u);
  });

  it('keeps older chains valid: receipts without reference are counted, not refused', async () => {
    // Written the way versions before 0.25 did: no "answers" on "received".
    const [first] = await chainOf([{ action: 'captured' }]);
    const { sha256: _drop, ...rest } = JSON.parse(await nextCustodyLine(first, { at: at(1), captureId: ID, manifestSha256: M, action: 'note' })) as CustodyEvent;
    const old = { ...rest, action: 'received' as const };
    const line = JSON.stringify({ ...old, sha256: await sha256Hex(new TextEncoder().encode(JSON.stringify(old))) });
    const check = await checkCustody([first, line].join('\n'));
    assert.equal(check.ok, true, check.problem);
    assert.deepEqual(check.unlinkedReceipts, [2]);
  });

  it('refuses hand-made lines with unknown keys, unknown actions, bad formats or control characters', async () => {
    const [first] = await chainOf([{ action: 'captured' }]);
    const forge = async (changes: Record<string, unknown>): Promise<string> => {
      const { sha256: _drop, ...rest } = JSON.parse(await nextCustodyLine(first, { at: at(1), captureId: ID, manifestSha256: M, action: 'note' })) as CustodyEvent;
      const body = { ...rest, ...changes };
      return JSON.stringify({ ...body, sha256: await sha256Hex(new TextEncoder().encode(JSON.stringify(body))) });
    };
    for (const [changes, reason] of [
      [{ foo: 1 }, /unknown field foo/u],
      [{ action: 'totally-made-up' }, /unknown action/u],
      [{ inputSha256: 'xyz' }, /bad hash/u],
      [{ resultCaptureId: 'nope' }, /bad result identifier/u],
      [{ note: { x: 1 } }, /bad text in note/u],
      [{ note: 'a\u001b[31mred' }, /bad text in note/u],
      [{ answers: { seq: 1, sha256: M, extra: 1 } }, /line reference/u],
    ] as const) {
      assert.match((await checkCustody([first, await forge(changes)].join('\n'))).problem ?? '', reason);
    }
    // Hand-overs without recipient were allowed before; they still pass.
    assert.equal((await checkCustody([first, await forge({ action: 'handed-over' })].join('\n'))).ok, true);
  });

  it('names further stamps of an event <seq>.2.tsr … and refuses other numbers', () => {
    assert.equal(custodyStampName(4), '4.tsr');
    assert.equal(custodyStampName(4, 2), '4.2.tsr');
    assert.throws(() => custodyStampName(4, 10));
    assert.throws(() => custodyStampName(4, 0));
  });
});

const member = (n: number): CaseMember => ({ captureId: `${String(n).padStart(8, '0')}-1b3d-4e5f-8a9b-0c1d2e3f4a5b`, manifestSha256: String(n).repeat(64).slice(0, 64), folder: `2026-12-15_p${n}` });

/** Writes a case log from a list of inputs (test helper). */
async function logOf(inputs: readonly Omit<Parameters<typeof nextCaseLine>[2], 'at' | 'caseId'>[]): Promise<string[]> {
  const lines: string[] = [];
  let members: CaseMember[] = [];
  for (const [i, input] of inputs.entries()) {
    const next = await nextCaseLine(lines[lines.length - 1], members, { ...input, at: at(i), caseId: CASE });
    lines.push(next.line);
    members = next.members;
  }
  return lines;
}

describe('new case events', () => {
  it('records chain heads, hand-overs, exports, rekeys, shares and roles without touching the root', async () => {
    const head = { seq: 2, sha256: 'c'.repeat(64) };
    const lines = await logOf([
      { action: 'opened' },
      { action: 'added', member: member(1), custodyHead: { seq: 1, sha256: 'd'.repeat(64) } },
      { action: 'custody', captureId: member(1).captureId, custodyHead: head },
      { action: 'handed-over', target: 'Kanzlei' },
      { action: 'exported', resultSha256: 'e'.repeat(64), target: 'MISP' },
      { action: 'rekeyed', otherCase: { caseId: CASE, root: 'f'.repeat(64) } },
      { action: 'shares-created', shares: { k: 2, n: 3 } },
      { action: 'role-assigned', actor: 'A', performerRole: 'examiner' },
    ]);
    const received = await nextCaseLine(lines[lines.length - 1], [member(1)], { at: at(9), caseId: CASE, action: 'received', answers: { seq: 4, sha256: (JSON.parse(lines[3] as string) as CaseEvent).sha256 } });
    const all = [...lines, received.line];
    const check = await checkCaseLog(all.join('\n'), CASE);
    assert.equal(check.ok, true, check.problem);
    assert.equal(check.openHandovers?.length, 0);
    const roots = new Set(check.events.slice(1).map((e) => e.root));
    assert.equal(roots.size, 1, 'only "added" changes the root here');
    for (const l of all) assert.deepEqual(checkSchema(JSON.parse(l), schema('case-event-v1')), [], l);
  });

  it('refuses events that lack what their action needs or carry what belongs elsewhere', async () => {
    const [opened] = await logOf([{ action: 'opened' }]);
    const tryLine = (input: Omit<Parameters<typeof nextCaseLine>[2], 'at' | 'caseId'>, members: CaseMember[] = []) => nextCaseLine(opened, members, { ...input, at: at(1), caseId: CASE });
    await assert.rejects(tryLine({ action: 'custody', captureId: member(1).captureId, custodyHead: { seq: 1, sha256: M } }), /capture in the case/u);
    await assert.rejects(tryLine({ action: 'custody', captureId: member(1).captureId }, [member(1)]), /line of the chain/u);
    await assert.rejects(tryLine({ action: 'handed-over' }), /recipient/u);
    await assert.rejects(tryLine({ action: 'exported', answers: { seq: 1, sha256: M } }), /cannot carry answers/u);
    await assert.rejects(tryLine({ action: 'exported' }), /hash of what was written/u);
    await assert.rejects(tryLine({ action: 'rekeyed', otherCase: { caseId: 'x', root: M } }), /other case/u);
    await assert.rejects(tryLine({ action: 'shares-created', shares: { k: 3, n: 2 } }), /threshold/u);
    await assert.rejects(tryLine({ action: 'role-assigned', actor: 'A' }), /person and a role/u);
    await assert.rejects(tryLine({ action: 'note', location: 'x', target: 'y' }), /cannot carry target/u);
  });

  it('refuses hand-made case lines with unknown keys or non-text values', async () => {
    const [opened] = await logOf([{ action: 'opened' }]);
    const next = await nextCaseLine(opened, [], { at: at(1), caseId: CASE, action: 'note' });
    const { sha256: _drop, ...rest } = JSON.parse(next.line) as CaseEvent;
    for (const [changes, reason] of [[{ foo: 1 }, /unknown field foo/u], [{ note: { a: 1 } }, /bad text in note/u], [{ actor: 'x\u202ey' }, /bad text in actor/u]] as const) {
      const forged = { ...rest, ...changes };
      const line = JSON.stringify({ ...forged, sha256: await sha256Hex(new TextEncoder().encode(JSON.stringify(forged))) });
      assert.match((await checkCaseLog([opened, line].join('\n'), CASE)).problem ?? '', reason);
    }
  });

  it('refuses a hand-crafted line with a field of another action, even with a correct hash', async () => {
    const [opened] = await logOf([{ action: 'opened' }]);
    const next = await nextCaseLine(opened, [], { at: at(1), caseId: CASE, action: 'note' });
    const { sha256: _drop, ...rest } = JSON.parse(next.line) as CaseEvent;
    const forged = { ...rest, resultSha256: M };
    const line = JSON.stringify({ ...forged, sha256: await sha256Hex(new TextEncoder().encode(JSON.stringify(forged))) });
    assert.match((await checkCaseLog([opened, line].join('\n'), CASE)).problem ?? '', /cannot carry resultSha256/u);
  });
});

describe('role check (recorded, not enforced)', () => {
  const ev = (seq: number, action: string, actor?: string, performerRole?: 'investigator' | 'examiner' | 'custodian' | 'recipient', minute = seq) => ({ seq, at: at(minute), action, ...(actor === undefined ? {} : { actor }), ...(performerRole === undefined ? {} : { performerRole }) });

  it('stays quiet while a case assigns no roles', () => {
    assert.deepEqual(roleHints([ev(1, 'opened'), ev(2, 'added', 'A', 'examiner'), ev(3, 'note')]), []);
  });

  it('flags roles not held at the time, and events without a person once roles are used', () => {
    const events = [
      ev(1, 'opened'),
      ev(2, 'role-assigned', 'A', 'investigator'),
      ev(3, 'added', 'A', 'investigator'),
      ev(4, 'note', 'A', 'examiner'),
      ev(5, 'note'),
      ev(6, 'role-revoked', 'A', 'investigator'),
      ev(7, 'added', 'A', 'investigator'),
      // Written by the tool or for a key holder: never a role hint.
      ev(8, 'opened-read'),
      ev(9, 'rekeyed'),
      ev(10, 'device-added'),
    ];
    const hints = roleHints(events);
    assert.deepEqual(hints.map((h) => [h.seq, h.kind]), [[4, 'not-assigned'], [5, 'no-actor'], [7, 'not-assigned']]);
  });

  it('checks roles on lines the tool writes when a person is named', () => {
    const events = [ev(1, 'opened'), ev(2, 'role-assigned', 'A', 'investigator'), ev(3, 'added', 'B', 'examiner'), ev(4, 'opened-read', 'B', 'examiner'), ev(5, 'device-added', 'B', 'examiner'), ev(6, 'device-revoked', 'B', 'examiner'), ev(7, 'rekeyed')];
    assert.deepEqual(roleHints(events).map((h) => [h.seq, h.kind]), [[3, 'not-assigned'], [4, 'not-assigned'], [5, 'not-assigned'], [6, 'not-assigned']]);
  });

  it('checks chain events by their time against the assignments', () => {
    const caseEvents = [ev(1, 'opened'), ev(2, 'role-assigned', 'B', 'recipient', 10)];
    const chain = { captureId: ID, events: [ev(1, 'captured', 'A', 'investigator', 1), ev(2, 'received', 'B', 'recipient', 11), ev(3, 'received', 'C', 'recipient', 12)] };
    const hints = roleHints(caseEvents, [chain]);
    assert.deepEqual(hints.map((h) => [h.source, h.seq, h.kind, h.actor]), [['custody', 3, 'not-assigned', 'C']]);
  });
});
