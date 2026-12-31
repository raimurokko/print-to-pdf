/**
 * What: How making a signing key can end when a run fails, is stopped or is
 *   cut off, and what must hold in each ending.
 * Why: Failures, stop signals and cuts are tested in different files, but the
 *   same few endings are allowed after each of them.
 * Security/quality: Test fixture only. Every ending is shown by using the
 *   case again, not only by looking at its files.
 */
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { existsSync, renameSync, writeFileSync } from 'node:fs';
import { relative, sep } from 'node:path';
import { nextCaseLine } from '@print-to-pdf/core';
import { caseSign, cases, changed, contents, KEY_FILE, type Point, reasonOf, refused, ROOT_INVENTORY, type Signed, STORAGE_POINTS, TestCase } from './signing.ts';

export type Command = 'sign' | 'init';

/**
 * The endings:
 * - "before": nothing of the key is left; a case that was there is as before.
 * - "cut": the key file is there and no statement; nobody can finish that.
 * - "finish": the statement is in the case; "case sign" finishes the key.
 * - "whole": the key is made; at most this device does not remember it yet.
 */
export type Ending = 'before' | 'cut' | 'finish' | 'whole';

/** The ending after each point: when the run fails or is stopped there, and when it is cut off there. */
export const ENDINGS: Readonly<Record<Point, { readonly failed: Ending; readonly cut: Ending }>> = {
  'sign-checked': { failed: 'before', cut: 'before' },
  'sign-key-written': { failed: 'before', cut: 'cut' },
  'sign-statement-made': { failed: 'before', cut: 'cut' },
  'sign-version-moved': { failed: 'finish', cut: 'finish' },
  'sign-inventory-placed': { failed: 'finish', cut: 'finish' },
  'sign-statement-stored': { failed: 'finish', cut: 'finish' },
  'sign-case-json-written': { failed: 'finish', cut: 'finish' },
  'sign-case-json-placed': { failed: 'whole', cut: 'whole' },
  'sign-remembered': { failed: 'whole', cut: 'whole' },
};

/**
 * What: Shows that nothing of a key is left. A case that was there has the
 *   same content as before, takes a line and can be signed. A new case that
 *   was not finished has no key and is not remembered.
 * Why: Without taking the key file back, the case would be locked for good.
 * Security/quality: "before" is the whole content of the folder.
 */
async function asBefore(c: TestCase, command: Command, before: Readonly<Record<string, string>>): Promise<void> {
  assert.equal(c.hasKeyFile, false, 'the key file is gone');
  assert.equal(existsSync(c.path('casekey')), 'casekey' in before, 'the folder "casekey" is there only if it was before');
  if (command === 'init') {
    assert.equal(existsSync(caseSign.pinFile(c.env)), false, 'nothing is remembered');
    return;
  }
  assert.deepEqual(changed(before, contents(c.dir)), [], 'the case is as before');
  await usable(c);
}

/**
 * What: Shows that a case without a key passes its check, takes a line and
 *   can be signed.
 * Why: A case that only looks right could still be locked for good.
 * Security/quality: Uses the case for real: a line and a signature.
 */
export async function usable(c: TestCase): Promise<void> {
  assert.equal((await c.check()).ok, true, 'the case passes its check');
  await c.note();
  const made = await c.sign();
  assert.equal(made.created, true, 'the case gets a key now');
  await whole(c, made);
}

/**
 * What: Shows that a case is signed up to its last line.
 * Why: A key that is made must also cover the case as it is.
 * Security/quality: Asks the tool's own check.
 */
async function whole(c: TestCase, made?: Signed): Promise<void> {
  const found = await c.check();
  const { lines } = await c.state();
  assert.deepEqual([found.ok, found.signatures?.signedUpTo, found.signatures?.finding, found.signingKeyFile], [true, lines.length, undefined, undefined], JSON.stringify(found));
  if (made !== undefined) assert.deepEqual([made.fingerprint, made.seq], [found.signatures?.fingerprint, lines.length]);
}

/**
 * What: Shows that the check and signing both name a key file without any
 *   statement for what it is, and that a case with events is fine again once
 *   the file is put aside, as the advice for this ending says. A new case has
 *   no event yet; there both say that and name the key file.
 * Why: It may be a cut-off run or a removed signature, and nobody can tell.
 * Security/quality: Signing must change nothing here.
 */
async function cutShort(c: TestCase, command: Command): Promise<void> {
  const found = await c.check();
  const error = await refused(c, () => c.sign(), 'case sign');
  // The older layout writes the first line on its own, before the statement;
  // from then on it is a case like any other.
  assert.ok(found.events === 0 || command === 'sign' || c.layout === 'folder', 'a new case has no event yet');
  if (found.events === 0) {
    // Deleted files leave the same picture, so nobody may say for certain
    // that making the case was cut short.
    assert.deepEqual([found.ok, found.logMissing, found.signatures?.finding, reasonOf(error)], [false, true, 'key-without-event', 'broken']);
    assert.match(error.message, /the case log is missing or empty.*key file/u);
    return;
  }
  assert.deepEqual([found.ok, found.signatures?.finding, reasonOf(error)], [false, 'key-without-field', 'cut-short']);
  renameSync(c.path(KEY_FILE), `${c.base}-put-aside.age`);
  await usable(c);
}

/**
 * What: Shows that signing finishes the key, and that the case is whole
 *   then.
 * Why: This is what the user is told to do, so it has to work.
 * Security/quality: Only case.json may change, as nothing new is signed.
 */
async function finished(c: TestCase, point: string): Promise<void> {
  const found = await c.check();
  assert.equal(found.ok, false, 'until then the check fails');
  // A new case whose first version is not read yet has no log to look at.
  if (found.signatures !== undefined) assert.equal(found.signatures.finding, 'key-without-field');
  const before = contents(c.dir);
  const object = c.layout === 'ocfl' ? await c.logObject() : c.dir;
  const made = await c.sign();
  assert.deepEqual([made.created, made.finished], [false, true], 'case sign finishes the key');
  // A version not read yet gets its root inventory first; nothing else may change.
  const inventory = STORAGE_POINTS.some((p) => p === point) ? ROOT_INVENTORY.map((n) => `${relative(c.dir, object).split(sep).join('/')}/${n}`) : [];
  assert.deepEqual(changed(before, contents(c.dir)).filter((n) => !inventory.includes(n)), ['case.json'], 'and writes only case.json');
  await whole(c, made);
  assert.equal((await c.pin())?.fingerprint, made.fingerprint);
}

/**
 * What: Shows that a case has the ending it must have, and only that one.
 * Why: See Ending.
 * Security/quality: Locks of a run that no longer lives are made to look old
 *   first (see TestCase.later).
 */
export async function shows(ending: Ending, c: TestCase, command: Command, before: Readonly<Record<string, string>>, point = ''): Promise<void> {
  c.later();
  if (ending === 'before') return asBefore(c, command, before);
  if (ending === 'cut') return cutShort(c, command);
  if (ending === 'finish') return finished(c, point);
  await whole(c);
  const made = await c.sign();
  assert.equal(made.created, false);
  await whole(c, made);
}

/**
 * What: Shows which error the user gets for an ending of a run that failed.
 * Why: The error is all a user sees, and each ending needs another next
 *   step.
 * Security/quality: A reason that sends the user the wrong way fails the
 *   test.
 */
export function saysWhy(ending: Ending, c: TestCase, command: Command, error: Error): void {
  if (ending === 'finish' || ending === 'whole') assert.equal(reasonOf(error), 'finish-later');
  // Something is left of the new case: the user must be told to start anew.
  else if (command === 'init' && existsSync(c.path('case.json'))) assert.equal(reasonOf(error), 'init-cut-short');
  else assert.ok(!['finish-later', 'cut-short', 'key-field-removed'].includes(reasonOf(error)), `the reason is not one of a case left behind: ${reasonOf(error)}`);
}

/**
 * What: A case to sign, or an empty place for a new one, and its content.
 * Why: Both commands then run through the same tests.
 * Security/quality: Private folders and settings for each.
 */
export async function start(layout: 'folder' | 'ocfl', command: Command): Promise<{ c: TestCase; before: Record<string, string> }> {
  const c = command === 'init' ? new TestCase(layout) : await TestCase.make(layout, { lines: 2 });
  return { c, before: contents(c.dir) };
}

/**
 * What: Adds a line that registers a device, without a signature of its
 *   own.
 * Why: "case device" writes such a line only with its statement; here it
 *   has to stand alone.
 * Security/quality: The line is built by the core like every other one, so
 *   the case log stays valid.
 */
export async function putRegisterLine(c: TestCase): Promise<void> {
  const { createDevice, deviceFingerprint } = await import('../../src/device.ts');
  const record = await createDevice('geraete-passwort-123', { PRINT_TO_PDF_CONFIG_DIR: `${c.base}-device` });
  const { caseId, lines, events, members } = await c.state();
  const { input } = cases.deviceInput(events, 'add', { record, confirm: deviceFingerprint(record) });
  const next = await nextCaseLine(lines[lines.length - 1], [...members], { ...input, nonce: randomUUID().replace(/-/gu, ''), at: new Date().toISOString(), caseId });
  if (c.layout === 'ocfl') await c.putLogFiles(new Map([[`log/${lines.length + 1}.jsonl`, new TextEncoder().encode(`${next.line}\n`)]]));
  else writeFileSync(c.path('case-log.jsonl'), `${[...lines, next.line].join('\n')}\n`);
}
