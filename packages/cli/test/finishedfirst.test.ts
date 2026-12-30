/**
 * What: Tests that a command which finds a step that was cut short in an
 *   unencrypted case says that it finished this step first, once, with its
 *   number and type; in the text and as "finishedSteps" in the JSON output.
 * Why: The new line in the log is not what the user asked for just now.
 *   Whoever is not told may take it for a mistake or do the step again.
 * Security/quality: Each command runs on a copy of its own with settings of
 *   its own. The states are the ones a killed run leaves (see cutshort.ts).
 *   After each command the case is checked as a user would, and every line is
 *   compared with those before. No network.
 */
import './support/ownhome.ts';
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { basename, join } from 'node:path';
import { after, before, describe, it } from 'node:test';
import { DEVICE_ALG, DEVICE_SCHEMA, ocflObjectPath } from '@print-to-pdf/core';
import { type Begun, cutBack } from './support/cutshort.ts';
import { saveCapture } from './support/keyshares.ts';
import { useTestLibraries } from './support/testlibs.ts';
import { command, type Event, type Lang, LANGS, type Told } from './support/told.ts';

useTestLibraries('signing', 'passphrases');
// Loaded after the fast libraries are in place (see testlibs.ts).
const { addCustodyEvent } = await import('../src/custody.ts');
const { newSigningKey } = await import('../src/casesign.ts');
const { deviceFingerprint } = await import('../src/device.ts');
const { importCapture, initOcflCase, ocflDevice, ocflRemoveOrNote, ocflSign, ocflTransfer, readOcflCase } = await import('../src/ocflcase.ts');

const LIMIT = { timeout: 180_000 } as const;
const SP = 'signatur-passwort-456';
const SIGNING = ['--signing-passphrase', 'env:SP'];
/** The approved sentence up to the number. */
const SENTENCE = { de: 'Ein abgebrochener Schritt wurde zuerst fertiggestellt', en: 'An interrupted step was completed first' } as const;
const EVENT = { de: 'Ereignis', en: 'event' } as const;
/** How the types of events are called, by a part of the word the tool uses for them elsewhere. */
const TYPES: Readonly<Record<string, Readonly<Record<Lang, RegExp>>>> = {
  note: { de: /Notiz/iu, en: /note/iu },
  added: { de: /Beleg|aufgenommen|hinzugefügt/iu, en: /capture|added/iu },
  removed: { de: /Austrag|ausgetragen/iu, en: /remov/iu },
  'handed-over': { de: /Übergabe|übergeben/iu, en: /hand(?:ed)?[ -]over/iu },
  received: { de: /Empfang|empfangen/iu, en: /recei/iu },
  'role-assigned': { de: /Rolle/iu, en: /role/iu },
  'device-added': { de: /Gerät/iu, en: /device/iu },
};

const root = mkdtempSync(join(tmpdir(), 'ptp-finished-'));
after(() => rmSync(root, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 }));
let count = 0;
/** A path that does not exist yet, below the folder of this run (test helper). */
const fresh = (name: string): string => join(root, `${++count}-${name}`);

/** What "finishedSteps" says of one step. */
interface Finished {
  readonly part: string;
  readonly seq?: number;
  readonly action?: string;
  readonly captureId?: string;
}

/** A whole case, and the step that was done last in it. */
interface Case {
  readonly dir: string;
  /** Identifier of the object the step was saved in. */
  readonly object: string;
  readonly step: Finished;
  /** All lines of the log and of the chain of the first capture once the step is finished. */
  readonly log: readonly string[];
  readonly chain: readonly string[];
}

/** Captures; the first two are in the case. */
let captures: string[] = [];
let devices: { file: string; id: string; fingerprint: string }[] = [];
let start = '';
/** The case with each kind of last step. */
const CASES = new Map<string, Case>();
const KINDS = ['a line of the case log', 'a line of the chain of custody', 'a statement without a line'] as const;
const CUTS: readonly Begun[] = ['inventory and hash old', 'hash old'];

/** The folder of the first capture in a case (test helper). */
const first = (dir: string): string => join(dir, basename(captures[0] as string));

/** The lines of the log and of the first capture's chain (test helper). */
async function linesOf(dir: string): Promise<{ log: string[]; chain: string[] }> {
  const { lines, members, store } = await readOcflCase(dir);
  return { log: [...lines], chain: await store.chain(members[0]?.captureId as string) };
}

/**
 * What: Copies the case and does one more step in it.
 * Why: Cutting that step short gives the state a test starts from.
 * Security/quality: Made with the tool's own functions. "custody" and
 *   "statement" say where the step is saved, as neither is a line of the log.
 */
async function withStep(work: (dir: string) => Promise<unknown>, where: 'log' | 'custody' | 'statement' = 'log'): Promise<Case> {
  const dir = fresh('case');
  cpSync(start, dir, { recursive: true });
  await work(dir);
  const { store, members } = await readOcflCase(dir);
  const { log, chain } = await linesOf(dir);
  const captureId = members[0]?.captureId as string;
  const line = JSON.parse((where === 'custody' ? chain : log).at(-1) as string) as { seq: number; action: string };
  const step = where === 'statement' ? { part: 'log' } : { part: where, seq: line.seq, action: line.action, ...(where === 'custody' ? { captureId } : {}) };
  return { dir, object: `urn:uuid:${where === 'custody' ? captureId : store.info.logObject}`, step, log, chain };
}

/** A copy of a case, with its last step cut short if asked (test helper). */
async function copyOf(c: Case, cut?: Begun): Promise<Case> {
  const dir = fresh('copy');
  cpSync(c.dir, dir, { recursive: true });
  if (cut !== undefined) await cutBack(join(dir, 'ocfl', ...(await ocflObjectPath(c.object)).split('/')), cut);
  return { ...c, dir };
}

before(async () => {
  captures = await Promise.all([1, 2, 3, 4].map((n) => saveCapture(fresh('loose'), n)));
  devices = [0, 1].map(() => {
    // Only the public record is needed; no device key is opened here.
    const record = { schema: DEVICE_SCHEMA, schemaVersion: 1, deviceId: randomUUID(), alg: DEVICE_ALG, publicKey: newSigningKey().publicKey } as const;
    const file = fresh('device.json');
    writeFileSync(file, JSON.stringify(record));
    return { file, id: record.deviceId, fingerprint: deviceFingerprint(record) };
  });
  start = fresh('start');
  const env = { PRINT_TO_PDF_CONFIG_DIR: fresh('settings') };
  await initOcflCase(start, { env, signingPassphrase: SP });
  for (const c of captures.slice(0, 2)) await importCapture(start, c, { copied: true });
  await ocflTransfer(start, 'handed-over', { target: 'Lab' });
  await ocflDevice(start, 'add', { env, passphrase: SP, record: JSON.parse(readFileSync(devices[0]?.file as string, 'utf8')) as never, confirm: devices[0]?.fingerprint as string });
  CASES.set(KINDS[0], await withStep((d) => ocflRemoveOrNote(d, 'note', { note: 'cut short' })));
  CASES.set(KINDS[1], await withStep((d) => addCustodyEvent(first(d), { action: 'note', note: 'cut short' }), 'custody'));
  CASES.set(KINDS[2], await withStep(async (d) => {
    await ocflRemoveOrNote(d, 'note', { note: 'signed afterwards' });
    await ocflSign(d, SP, new Date(), env);
  }, 'statement'));
}, LIMIT);

/** Runs a command with settings of its own (test helper). */
const runs = (args: readonly string[], lang: Lang): Promise<Told> => command(args, fresh('settings'), { lang, env: { SP, WRONG: 'not the passphrase 123' } });

/** Every "finishedSteps" of a run, one after the other (test helper). */
const finishedIn = (events: readonly Event[]): Finished[] => events.flatMap((e) => (Object.hasOwn(e, 'finishedSteps') ? (e['finishedSteps'] as Finished[]) : []));

/** Shows that a run says nothing about a finished step, in neither language (test helper). */
function saysNothing(r: Told, why: string): void {
  for (const lang of LANGS) assert.ok(!r.text.includes(SENTENCE[lang]), `${why}: ${r.text}`);
  assert.equal(r.events.some((e) => Object.hasOwn(e, 'finishedSteps')), false, `${why}: ${JSON.stringify(r.events)}`);
}

/**
 * What: Shows that a run says once which step it finished.
 * Why: See the module comment.
 * Security/quality: For a line of the log the approved sentence is compared
 *   with its number and type. For a line of a chain both must be in the
 *   sentence. A statement is no event, so none may be claimed.
 */
function saysOnce(r: Told, c: Case, lang: Lang, where: string): void {
  const said = r.text.split('\n').filter((l) => l.includes(SENTENCE[lang]));
  assert.equal(said.length, 1, `${where}: the sentence is there once:\n${r.text}`);
  const sentence = said[0] as string;
  const { part, seq, action } = c.step;
  const event = new RegExp(`${SENTENCE[lang]}: ${EVENT[lang]} (\\d+) \\(([^)]+)\\)\\.`, 'u').exec(sentence);
  if (part === 'log' && action !== undefined) {
    assert.ok(event !== null, `${where}: ${sentence}`);
    assert.equal(Number(event[1]), seq, `${where}: the number`);
    assert.match(event[2] as string, TYPES[action]?.[lang] as RegExp, `${where}: the type`);
  } else if (part === 'custody') {
    const rest = sentence.slice(sentence.indexOf(SENTENCE[lang]) + SENTENCE[lang].length);
    assert.match(rest, new RegExp(`\\b${seq}\\b`, 'u'), `${where}: the number`);
    assert.match(rest, TYPES[action as string]?.[lang] as RegExp, `${where}: the type`);
  } else {
    assert.equal(event, null, `${where}: no event is claimed: ${sentence}`);
    assert.deepEqual(finishedIn(r.events).map((s) => [s.part, s.action]), [[part, undefined]], `${where}: ${JSON.stringify(r.events)}`);
    return;
  }
  assert.deepEqual(finishedIn(r.events), [c.step], `${where}: ${JSON.stringify(r.events)}`);
}

/** The commands that write into a case, and the events they add to its log. */
const COMMANDS: Readonly<Record<string, { args: (dir: string) => readonly string[]; adds: readonly string[] }>> = {
  'case note': { args: (d) => ['case', 'note', d, '--note', 'afterwards'], adds: ['note'] },
  'case add, two captures at once,': { args: (d) => ['case', 'add', d, captures[2] as string, captures[3] as string], adds: ['added', 'added'] },
  'case remove': { args: (d) => ['case', 'remove', d, basename(captures[1] as string)], adds: ['removed'] },
  'case hand-over': { args: (d) => ['case', 'hand-over', d, '--to', 'Court'], adds: ['handed-over'] },
  'case receive': { args: (d) => ['case', 'receive', d], adds: ['received'] },
  'case role': { args: (d) => ['case', 'role', d, '--actor', 'Kim', '--role', 'examiner'], adds: ['role-assigned'] },
  'case sign': { args: (d) => ['case', 'sign', d, ...SIGNING], adds: [] },
  'case device add': { args: (d) => ['case', 'device', d, 'add', devices[1]?.file as string, '--confirm', devices[1]?.fingerprint as string, ...SIGNING], adds: ['device-added'] },
  'case device revoke': { args: (d) => ['case', 'device', d, 'revoke', devices[0]?.id as string, '--reason', 'lost', ...SIGNING], adds: ['device-revoked'] },
  custody: { args: (d) => ['custody', first(d), '--action', 'note', '--note', 'afterwards'], adds: ['custody'] },
};

/** Shows that the case is whole: the lines there were, each once, then only the new ones (test helper). */
async function wholeWith(c: Case, adds: readonly string[], chainAdds: number, where: string): Promise<void> {
  const now = await linesOf(c.dir);
  assert.deepEqual(now.log.slice(0, c.log.length), c.log, `${where}: the finished step comes before the new event`);
  assert.deepEqual(now.log.slice(c.log.length).map((l) => (JSON.parse(l) as { action: string }).action), adds, where);
  assert.deepEqual([now.chain.slice(0, c.chain.length), now.chain.length], [c.chain, c.chain.length + chainAdds], `${where}: the chain`);
  const check = await runs(['case', 'check', c.dir], 'en');
  assert.equal(check.code, 0, `${where}: ${check.text}`);
  saysNothing(check, `${where}: the check afterwards`);
}

describe('a command that writes into a case with a step that was cut short', () => {
  for (const [name, { args, adds }] of Object.entries(COMMANDS)) {
    for (const kind of KINDS) {
      it(`${name} says once that it finished ${kind}`, LIMIT, async () => {
        for (const [i, cut] of CUTS.entries()) {
          const lang = LANGS[i] as Lang;
          const c = await copyOf(CASES.get(kind) as Case, cut);
          const where = `${cut}, ${lang}`;
          const r = await runs(args(c.dir), lang);
          assert.equal(r.code, 0, `${where}: ${r.text}`);
          await wholeWith(c, adds, name === 'custody' ? 1 : 0, where);
          saysOnce(r, c, lang, where);
        }
      });
    }

    it(`${name} says nothing when no step was cut short`, LIMIT, async () => {
      const c = await copyOf(CASES.get(KINDS[0]) as Case);
      const r = await runs(args(c.dir), 'de');
      assert.equal(r.code, 0, r.text);
      saysNothing(r, name);
      await wholeWith(c, adds, name === 'custody' ? 1 : 0, name);
    });
  }

  /** Commands that find out only after reading the case that they cannot do what was asked. */
  const FAILING: Readonly<Record<string, (dir: string) => readonly string[]>> = {
    'case add of a folder that is no capture': (d) => ['case', 'add', d, root],
    'case remove of a capture that is not there': (d) => ['case', 'remove', d, basename(captures[3] as string)],
    'case receive for a hand-over that is not there': (d) => ['case', 'receive', d, '--event', '99'],
    'case sign with a wrong passphrase': (d) => ['case', 'sign', d, '--signing-passphrase', 'env:WRONG'],
    'case device revoke of an unknown device': (d) => ['case', 'device', d, 'revoke', randomUUID(), '--reason', 'lost', ...SIGNING],
    'custody of a receipt without a hand-over': (d) => ['custody', first(d), '--action', 'received'],
  };
  for (const [name, args] of Object.entries(FAILING)) {
    it(`${name} fails, but says that the step was finished`, LIMIT, async () => {
      for (const lang of LANGS) {
        const c = await copyOf(CASES.get(KINDS[0]) as Case, 'hash old');
        const r = await runs(args(c.dir), lang);
        assert.equal(r.code, 2, r.text);
        await wholeWith(c, [], 0, lang);
        saysOnce(r, c, lang, lang);
      }
    });
  }

  it('names each type of event in the language of the output', LIMIT, async () => {
    const steps: ReadonlyArray<(dir: string) => Promise<unknown>> = [
      (d) => importCapture(d, captures[2] as string, { copied: true }),
      (d) => ocflRemoveOrNote(d, 'removed', { which: basename(captures[1] as string) }),
      (d) => ocflTransfer(d, 'handed-over', { target: 'Court' }),
      (d) => ocflTransfer(d, 'received', {}),
      (d) => ocflTransfer(d, 'role-assigned', { actor: 'Kim', performerRole: 'examiner' }),
      async (d) => ocflDevice(d, 'add', { env: { PRINT_TO_PDF_CONFIG_DIR: fresh('settings') }, passphrase: SP, record: JSON.parse(readFileSync(devices[1]?.file as string, 'utf8')) as never, confirm: devices[1]?.fingerprint as string }),
    ];
    const seen: string[] = [];
    for (const step of steps) {
      const made = await withStep(step);
      seen.push(made.step.action as string);
      for (const lang of LANGS) {
        const c = await copyOf(made, 'inventory and hash old');
        const r = await runs(['case', 'note', c.dir, '--note', 'afterwards'], lang);
        assert.equal(r.code, 0, r.text);
        saysOnce(r, c, lang, `${made.step.action}, ${lang}`);
      }
    }
    assert.deepEqual(seen, ['added', 'removed', 'handed-over', 'received', 'role-assigned', 'device-added']);
  });
});
