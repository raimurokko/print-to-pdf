/**
 * What: Tests that a command on an encrypted case tells its whole result even
 *   if case.json or the seal is gone or damaged right after the result was written, and
 *   before this device remembers the state of the case.
 * Why: The work is done then. Whoever only sees an error does not learn the
 *   fingerprint or where the key shares lie, and may do the step twice.
 * Security/quality: The file is changed at known steps of the real command,
 *   never after a wait. The output is compared with that of the same command
 *   on a case that stays whole. What this device remembers must not change by
 *   a single byte. Temporary folders and settings only, no network.
 */
import './support/ownhome.ts';
import { bases, capture, copyOf, KEY_FILE, linesIn, LOCK, place, root, SEAL, tool } from './support/journalcase.ts';
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { existsSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { describe, it } from 'node:test';
import type { RunHooks } from '../src/run.ts';
import { unpackSample } from './support/casesample.ts';
import { watched } from './support/journalfs.ts';
import { command, type Event, type Told } from './support/told.ts';

/** Longest time for one test; each takes about a second. */
const LIMIT = { timeout: 120_000 } as const;

/** What can have happened to case.json. */
const DAMAGES: Readonly<Record<string, (file: string) => void>> = {
  'is gone': (file) => rmSync(file),
  'is no JSON': (file) => writeFileSync(file, '{ "caseId": '),
  'names no case': (file) => {
    const { caseId: _caseId, ...info } = JSON.parse(readFileSync(file, 'utf8')) as Record<string, unknown>;
    writeFileSync(file, `${JSON.stringify(info, null, 2)}\n`);
  },
};

/** What can have happened to the seal while case.json stays whole, and the command it is tried on. */
const SEAL_DAMAGES = [
  ['is gone', 'open', (file: string) => rmSync(join(dirname(file), SEAL))],
  ['is empty', 'sign', (file: string) => writeFileSync(join(dirname(file), SEAL), '')],
] as const;

const opening = ['--key-file', KEY_FILE];

/** A device for the register: its record file, identifier and fingerprint (test helper). */
async function newDevice(): Promise<{ file: string; id: string; fingerprint: string }> {
  const { createDevice, deviceFingerprint } = await import('../src/device.ts');
  const record = await createDevice('passphrase of the device 123', { PRINT_TO_PDF_CONFIG_DIR: place('device') });
  const file = place('device.json');
  writeFileSync(file, JSON.stringify(record));
  return { file, id: record.deviceId, fingerprint: deviceFingerprint(record) };
}
const DEVICES = [await newDevice(), await newDevice()] as const;

/** Runs a command that prepares a case and must succeed (test helper). */
async function prepare(args: readonly string[]): Promise<void> {
  const r = await command(args, place('settings'));
  assert.equal(r.code, 0, `${args.join(' ')}\n${r.text}`);
}

/** A signed case with an open hand-over and a registered device. */
const CONFIRMED = await (async () => {
  const dir = copyOf(bases.dirs.reseal);
  await prepare(['case', 'hand-over', dir, '--to', 'Lab', ...opening]);
  await prepare(['case', 'device', dir, 'add', DEVICES[0].file, '--confirm', DEVICES[0].fingerprint, ...opening]);
  return dir;
})();

/** The same with a capture nobody confirmed yet, so that every command finds something to do. */
const SIGNED = await (async () => {
  const dir = copyOf(CONFIRMED);
  await tool.appendToEncryptedCase(dir, await capture(5), {});
  return dir;
})();

/** An unencrypted case without a signing key, to be encrypted. */
const PLAIN = await (async () => {
  const dir = place('plain');
  await prepare(['case', 'init', dir, '--title', 'Harbour']);
  await prepare(['case', 'add', dir, await capture(6)]);
  return dir;
})();

/** One run: the case whose case.json is meant, the arguments, and where the shares go. */
interface Job {
  /** The case that was just written and is to be remembered. */
  readonly written: string;
  readonly args: readonly string[];
  readonly shares?: string;
}

/** What a run of a command needs; "at" is the point at which its result is written. */
interface Step {
  readonly make: () => Job;
  readonly at: 'open-recorded' | 'place-done' | 'unlocked';
}

/** A command that works on a copy of the signed case and holds its lock while it writes (test helper). */
const onSigned = (args: (dir: string) => readonly string[], at: Step['at'] = 'unlocked'): Step => ({
  at,
  make: () => {
    const written = copyOf(SIGNED);
    return { written, args: ['case', ...args(written), ...opening] };
  },
});

/** A command that makes a new encrypted case with two key shares in plain form (test helper). */
const making = (args: (target: string) => readonly string[]): Step => ({
  at: 'place-done',
  make: () => {
    const [written, shares] = [place('new'), place('shares')];
    return { written, shares, args: ['case', ...args(written), '--shares', '2', '--plain-shares', '2', '--shares-out', shares] };
  },
});

const COMMANDS: Readonly<Record<string, Step>> = {
  open: onSigned((d) => ['open', d, place('opened')], 'open-recorded'),
  reseal: onSigned((d) => ['reseal', d]),
  sign: onSigned((d) => ['sign', d]),
  'device add': onSigned((d) => ['device', d, 'add', DEVICES[1].file, '--confirm', DEVICES[1].fingerprint]),
  'device revoke': onSigned((d) => ['device', d, 'revoke', DEVICES[0].id, '--reason', 'lost']),
  'hand-over': onSigned((d) => ['hand-over', d, '--to', 'Court']),
  receive: onSigned((d) => ['receive', d]),
  role: onSigned((d) => ['role', d, '--actor', 'Kim', '--role', 'examiner']),
  init: making((t) => ['init', t, '--title', 'Harbour']),
  encrypt: making((t) => ['encrypt', PLAIN, t]),
  // The original has no signing key, so nothing of it is to be remembered.
  rekey: making((t) => ['rekey', copyOf(bases.dirs.unsigned), t, ...opening]),
};

/** What is known of a run once it has ended. */
interface Ran extends Told {
  readonly job: Job;
  readonly settings: string;
  /** case.json as the command wrote it, before anything happened to it. */
  readonly caseId: string;
  readonly fingerprint: string;
  readonly pinsBefore: string;
}

/** The file with what a device remembers (test helper). */
const pinsIn = (settings: string): string => readFileSync(tool.pinFile({ PRINT_TO_PDF_CONFIG_DIR: settings }), 'utf8');

/**
 * What: Settings of a device that knows another case and, if the command
 *   works on one that is there, its state before the command.
 * Why: "Nothing is remembered" is only shown on a file that has content.
 * Security/quality: A folder of its own for each run.
 */
async function settingsFor(job: Job): Promise<string> {
  const settings = place('settings');
  const env = { PRINT_TO_PDF_CONFIG_DIR: settings };
  await tool.writePin(randomUUID(), [], tool.pinAt('0'.repeat(64), ['a line'], true), env);
  if (!existsSync(job.written)) return settings;
  const { signature } = await tool.checkSeal(job.written);
  assert.ok(signature?.fingerprint !== undefined, 'the case is signed');
  await tool.writePin(bases.caseId, [], tool.pinAt(signature.fingerprint, linesIn(job.written), true), env);
  return settings;
}

/**
 * What: Runs a command, and lets something happen to case.json the moment its
 *   result is written; for steps under the lock that is when the lock is
 *   free again and the seal has its new line.
 * Why: See the module comment.
 * Security/quality: The change is made synchronously within the step, so
 *   nothing of the command can come between. Fails if the point never came.
 */
async function ran(step: Step, damage: (file: string) => void = () => undefined): Promise<Ran> {
  const job = step.make();
  const settings = await settingsFor(job);
  const pinsBefore = pinsIn(settings);
  const file = join(job.written, 'case.json');
  const sealBefore = existsSync(job.written) ? readFileSync(join(job.written, SEAL), 'utf8') : '';
  let written: { caseId: string; encrypted: { signing: Parameters<typeof tool.fingerprintOf>[1] } } | undefined;
  const happens = (): void => {
    if (written !== undefined) return;
    written = JSON.parse(readFileSync(file, 'utf8')) as NonNullable<typeof written>;
    damage(file);
  };
  const hooks: RunHooks = { pause: async (point) => (point === step.at ? happens() : undefined) };
  const work = (): Promise<Told> => command(job.args, settings, { hooks });
  let told: Told;
  if (step.at !== 'unlocked') told = await work();
  else {
    const ended = await watched(job.written, {
      after: (s) => {
        if (s.path === LOCK && s.kind !== 'read' && !existsSync(join(job.written, LOCK)) && readFileSync(join(job.written, SEAL), 'utf8') !== sealBefore) happens();
      },
    }, work);
    if (ended.error !== undefined) throw ended.error;
    told = ended.value as Told;
  }
  assert.ok(written !== undefined, `the result was never written:\n${told.text}`);
  return { ...told, job, settings, pinsBefore, caseId: written.caseId, fingerprint: tool.fingerprintOf(written.caseId, written.encrypted.signing) };
}

/**
 * What: A text without what differs from run to run: folders, identifiers,
 *   hashes, fingerprints and times.
 * Why: Two runs of one command can then be compared word by word.
 * Security/quality: Only for comparing. Fingerprints and places of shares
 *   are looked for on their own, in full.
 */
function same(text: string, r: Ran): string {
  return text
    .replaceAll(r.fingerprint, '<fingerprint>')
    .replaceAll(root, '<root>')
    .replace(/<root>([\\/]+)\d+-/gu, '<root>/')
    .replace(/[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}/gu, '<id>')
    .replace(/\b[0-9a-f]{16,64}\b/gu, '<hash>')
    .replace(/\d{4}-\d\d-\d\dT[\d:.]+(?:Z|[+-]\d\d:\d\d)/gu, '<time>');
}

/** The events of a run in a form that can be compared, without the note this is about (test helper). */
const eventsOf = (r: Ran): unknown[] => r.events.map(({ notRemembered: _note, ...rest }) => JSON.parse(same(JSON.stringify(rest), r)) as unknown);

/** Whether an event says that the state is not remembered (test helper). */
const noted = (events: readonly Event[]): boolean => events.some((e) => e['notRemembered'] === true);

/** Shows that a run told everything the same run on a whole case tells (test helper). */
function toldAll(r: Ran, whole: Ran): void {
  assert.equal(r.code, whole.code, r.text);
  const lines = same(r.text, r).split('\n');
  for (const line of same(whole.text, whole).split('\n')) assert.ok(lines.includes(line), `this line is missing: ${line}\nin:\n${lines.join('\n')}`);
  const events = eventsOf(r).map((e) => JSON.stringify(e));
  for (const e of eventsOf(whole)) assert.ok(events.includes(JSON.stringify(e)), `this event is missing: ${JSON.stringify(e)}\nin:\n${events.join('\n')}`);
  if (r.job.shares === undefined) return;
  const shares = readdirSync(r.job.shares);
  assert.equal(shares.length, 2, 'the key shares were written');
  for (const name of shares) assert.ok(r.text.includes(join(r.job.shares, name)), `${name} is named`);
  assert.ok(r.text.includes(r.fingerprint), 'the fingerprint is told');
}

describe('a command whose case.json is damaged right after the result was written', () => {
  for (const [name, step] of Object.entries(COMMANDS)) {
    let known: Promise<Ran> | undefined;
    /** The run on a case that stays whole, made once. */
    const whole = (): Promise<Ran> => (known ??= ran(step));

    it(`case ${name}: remembers the state of a whole case and says nothing about it`, LIMIT, async () => {
      const r = await whole();
      assert.equal(r.code, 0, r.text);
      toldAll(r, r);
      assert.ok(r.events.some((e) => e['event'] === 'case'), JSON.stringify(r.events));
      assert.equal(r.events.some((e) => Object.hasOwn(e, 'notRemembered')), false);
      const { cases } = JSON.parse(pinsIn(r.settings)) as { cases: Record<string, { fingerprint: string; seq: number; verified: boolean }> };
      const pin = cases[r.caseId];
      assert.deepEqual([pin?.fingerprint, pin?.seq, pin?.verified], [r.fingerprint, linesIn(r.job.written).length, true]);
    });

    for (const [what, damage] of Object.entries(DAMAGES)) {
      it(`case ${name}, and it ${what}: tells the whole result, and that the state is not remembered`, LIMIT, async () => {
        const r = await ran(step, damage);
        toldAll(r, await whole());
        assert.equal(noted(r.events), true, `no event has "notRemembered": ${JSON.stringify(r.events)}`);
        assert.equal(pinsIn(r.settings), r.pinsBefore, 'what this device remembers is as before');
      });
    }
  }

  for (const [what, name, damage] of SEAL_DAMAGES) {
    it(`case ${name}, and only the seal ${what}: tells the whole result, and that the state is not remembered`, LIMIT, async () => {
      const step = COMMANDS[name] as Step;
      const r = await ran(step, damage);
      assert.equal((JSON.parse(readFileSync(join(r.job.written, 'case.json'), 'utf8')) as { caseId: string }).caseId, r.caseId, 'case.json is whole');
      assert.equal(existsSync(join(r.job.written, SEAL)) ? readFileSync(join(r.job.written, SEAL), 'utf8') : '', '', 'the seal was damaged');
      toldAll(r, await ran(step));
      assert.equal(noted(r.events), true, `no event has "notRemembered": ${JSON.stringify(r.events)}`);
      assert.equal(pinsIn(r.settings), r.pinsBefore, 'what this device remembers is as before');
    });
  }

  for (const [what, damage] of Object.entries(DAMAGES)) {
    // Here the state of the original, too, is there to be remembered, so
    // only the new case is looked at.
    it(`case rekey of a signed case, and the new one ${what}: tells the whole result, and that it is not remembered`, LIMIT, async () => {
      const step = making((t) => ['rekey', copyOf(CONFIRMED), t, ...opening]);
      const r = await ran(step, damage);
      toldAll(r, await ran(step));
      assert.equal(noted(r.events), true, JSON.stringify(r.events));
      assert.ok(!pinsIn(r.settings).includes(r.fingerprint), 'the new case is not remembered');
      assert.equal(Object.hasOwn((JSON.parse(pinsIn(r.settings)) as { cases: object }).cases, ''), false, 'nor is a case without identifier');
    });

    it(`case rekey, and the original ${what} after its note: tells the whole result, and that a state is not remembered`, LIMIT, async () => {
      const run = async (happens: (file: string) => void): Promise<Ran> => {
        const original = copyOf(CONFIRMED);
        let reached = false;
        const step = making((t) => ['rekey', original, t, ...opening]);
        const job = step.make();
        const settings = await settingsFor(job);
        const pinsBefore = pinsIn(settings);
        const told = await command(job.args, settings, {
          hooks: {
            pause: async (point) => {
              if (point !== 'place-noted') return;
              reached = true;
              happens(join(original, 'case.json'));
            },
          },
        });
        assert.equal(reached, true, 'the original got its note');
        const info = JSON.parse(readFileSync(join(job.written, 'case.json'), 'utf8')) as { caseId: string; encrypted: { signing: Parameters<typeof tool.fingerprintOf>[1] } };
        return { ...told, job, settings, pinsBefore, caseId: info.caseId, fingerprint: tool.fingerprintOf(info.caseId, info.encrypted.signing) };
      };
      const r = await run(damage);
      const whole = await run(() => undefined);
      toldAll(r, whole);
      assert.deepEqual([noted(r.events), noted(whole.events)], [true, false], JSON.stringify(r.events));
      assert.ok(pinsIn(r.settings).includes(r.fingerprint), 'the new case is whole and remembered');
    });
  }
});

describe('a case that was never signed', () => {
  /** Opens a case, lets something happen to its case.json, and wants no word about remembering (test helper). */
  async function opens(dir: string, keys: readonly string[], env: Readonly<Record<string, string>>, damage: (file: string) => void): Promise<void> {
    const settings = place('settings');
    await tool.writePin(randomUUID(), [], tool.pinAt('0'.repeat(64), ['a line'], true), { PRINT_TO_PDF_CONFIG_DIR: settings });
    const before = pinsIn(settings);
    let reached = false;
    const r = await command(['case', 'open', dir, place('opened'), ...keys], settings, {
      env,
      hooks: {
        pause: async (point) => {
          if (point !== 'open-recorded') return;
          reached = true;
          damage(join(dir, 'case.json'));
        },
      },
    });
    assert.deepEqual([r.code, reached], [0, true], r.text);
    assert.equal(r.events.some((e) => Object.hasOwn(e, 'notRemembered')), false, JSON.stringify(r.events));
    assert.equal(pinsIn(settings), before);
  }

  for (const [what, damage] of Object.entries({ 'stays whole': () => undefined, ...DAMAGES })) {
    it(`case open says nothing about remembering when case.json ${what}`, LIMIT, async () => {
      await opens(copyOf(bases.dirs.unsigned), opening, {}, damage);
      const { dir, keys } = await unpackSample('format1-passphrase', place('sample'));
      await opens(dir, ['--passphrase', 'env:OLD'], { OLD: keys.passphrase }, damage);
    });
  }

  it('case reseal says nothing about remembering either', LIMIT, async () => {
    const dir = copyOf(bases.dirs.unsigned);
    const r = await command(['case', 'reseal', dir, ...opening], place('settings'));
    assert.equal(r.code, 0, r.text);
    assert.equal(r.events.some((e) => Object.hasOwn(e, 'notRemembered')), false);
  });
});
