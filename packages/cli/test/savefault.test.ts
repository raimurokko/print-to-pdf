/**
 * What: Lets every file step fail with which "case note", "custody" and "case
 *   add" store something, and looks at what the user is told and at what
 *   happens if the command is run again as advised. Where the entry may be
 *   saved already, the words are compared as a whole.
 * Why: Once the new version is in the storage, an error no longer means that
 *   nothing was saved. Whoever then repeats the command has the entry twice,
 *   and nothing in a case can be taken back. Before that moment, or if only
 *   a working folder stays behind, such a warning would be wrong.
 * Security/quality: The steps are counted in a run without a fault, so none
 *   is forgotten; what a fault hit is read from the steps of the very run.
 *   Each run works on a copy of its own. No network.
 */
import './support/ownhome.ts';
import assert from 'node:assert/strict';
import { existsSync } from 'node:fs';
import { cp } from 'node:fs/promises';
import { basename, dirname, join } from 'node:path';
import { after, before, describe, it } from 'node:test';
import { checkEvent, type Lang, LANGS, said, type Said, times } from './support/checksaid.ts';
import { saysExactly } from './support/exacttext.ts';
import { failAt, type Fault, fullFrom, needsRoom, type Plan, skipForcing, type Step, told, watched } from './support/journalfs.ts';
import { saveCapture } from './support/keyshares.ts';
import { newPath, ocflCase, removeAll, TestCase } from './support/signing.ts';

const { addCustodyEvent } = await import('../src/custody.ts');

/** Longest time for a test that goes through every step. */
const LIMIT = { timeout: 600_000 } as const;
/** Parts of the texts that tell them apart. */
const MAYBE: Readonly<Record<Lang, string>> = { de: 'vielleicht schon gespeichert', en: 'may already be saved' };
const LEFT: Readonly<Record<Lang, string>> = { de: 'ein Arbeitsordner ließ sich nicht löschen', en: 'a working folder could not be deleted' };
const TEXT = 'only once';

let capture = '';
let captureId = '';
let base: TestCase;
/** The same case, signed, with a line after the last statement. */
let signedCase: TestCase;
before(async () => {
  skipForcing(dirname(newPath('x')));
  capture = await saveCapture(newPath('captures'), 2);
  const first = await saveCapture(newPath('captures'), 1);
  base = await TestCase.make('ocfl');
  await ocflCase.importCapture(base.dir, first, { copied: true });
  signedCase = await TestCase.make('ocfl', { signed: true });
  await ocflCase.importCapture(signedCase.dir, first, { copied: true });
  const other = await base.copy();
  await ocflCase.importCapture(other.dir, capture, { copied: true });
  captureId = (await other.state()).members.at(-1)?.captureId as string;
}, LIMIT);
after(() => {
  skipForcing(undefined);
  removeAll();
});

/** The folder of the first capture in a case (test helper). */
const firstOf = async (c: TestCase): Promise<string> => join(c.dir, (await base.state()).members[0]?.folder as string);

/** A command, and how often a case holds what it adds. */
interface Command {
  readonly args: (c: TestCase) => Promise<readonly string[]>;
  readonly count: (c: TestCase) => Promise<number>;
}
/** The number of events of the log that fit (test helper). */
const events = async (c: TestCase, fits: (e: { action: string; note?: string; captureId?: string }) => boolean): Promise<number> => (await c.state()).events.filter((e) => fits(e as never)).length;
const COMMANDS: Readonly<Record<'case note' | 'custody' | 'case add', Command>> = {
  'case note': { args: async (c) => ['case', 'note', c.dir, '--note', TEXT], count: (c) => events(c, (e) => e.note === TEXT) },
  custody: {
    args: async (c) => ['custody', await firstOf(c), '--action', 'note', '--note', TEXT],
    count: async (c) => {
      const { store, members } = await ocflCase.readOcflCase(c.dir);
      return (await store.chain(members[0]?.captureId as string)).filter((l) => (JSON.parse(l) as { note?: string }).note === TEXT).length;
    },
  },
  'case add': { args: async (c) => ['case', 'add', c.dir, capture], count: (c) => events(c, (e) => e.action === 'added' && e.captureId === captureId) },
};

const VERSION = /^ocfl\/(.+)\/v\d+$/u;
const isLock = (path: string): boolean => path.startsWith('.ptp-staging/lock-');

/**
 * What: How far storing had come when a step failed: "before" the version
 *   was in its object, "after" it but not finished, only "cleaning" up a
 *   working folder, or "done" with everything else.
 * Why: What the user must be told depends on nothing else.
 * Security/quality: Told from the steps themselves. "object" is the folder
 *   below the storage that was being written to last.
 */
function phaseOf(steps: readonly Step[], at: Step, done: boolean): { readonly phase: 'before' | 'after' | 'cleaning' | 'done'; readonly object?: string } {
  const earlier = steps.filter((s) => s.n < at.n || (done && s.n === at.n));
  const moved = earlier.findLast((s) => s.op === 'rename' && VERSION.test(s.to ?? ''));
  if (moved === undefined) return { phase: 'before' };
  const object = VERSION.exec(moved.to as string)?.[1] as string;
  const finished = earlier.find((s) => s.n > moved.n && s.op === 'rename' && s.to === `ocfl/${object}/inventory.json.sha256`);
  if (finished === undefined) return { phase: 'after', object };
  if (at.op === 'rm' && /^\.ptp-staging\/[^/]+$/u.test(at.path) && !isLock(at.path)) return { phase: 'cleaning', object };
  // A new lock starts the next version.
  return earlier.some((s) => s.n > finished.n && isLock(s.path) && s.op !== 'rm') || (isLock(at.path) && at.op !== 'rm') ? { phase: 'before', object } : { phase: 'done', object };
}

/** The ways a step can fail that are tried on it. */
function faultsFor(step: Step): ReadonlyArray<readonly [what: string, plan: Plan, done: boolean]> {
  const eio = (at: Fault['at']): Fault => ({ at, code: 'EIO' });
  return [
    ['EIO', failAt(step.n, eio('before')), false],
    // Done, but the drive reports an error all the same.
    ...(step.op === 'rename' ? [['EIO after it was done', failAt(step.n, eio('after')), true] as const] : []),
    ...(needsRoom(step) ? [['ENOSPC from here on', fullFrom(step.n), false] as const] : []),
  ];
}

/** Runs a command with a fault (test helper). */
async function runs(command: Command, c: TestCase, plan: Plan, lang: Lang): Promise<{ readonly steps: readonly Step[]; readonly r: Said }> {
  const args = await command.args(c);
  const { steps, value, error } = await watched(c.dir, plan, () => said(args, { lang }));
  if (value === undefined) throw new Error('the command must catch the error itself', { cause: error });
  return { steps, r: value };
}

/** The steps from the first lock on the storage to the last: everything a version is added with (test helper). */
async function stepsOf(command: Command): Promise<readonly Step[]> {
  const c = await base.copy();
  const { steps, r } = await runs(command, c, {}, 'en');
  assert.equal(r.code, 0, r.text);
  assert.equal(await command.count(c), 1);
  const locks = steps.filter((s) => isLock(s.path)).map((s) => s.n);
  const [from, to] = [Math.min(...locks), Math.max(...locks)];
  assert.ok(steps.filter((s) => VERSION.test(s.to ?? '')).length >= 1 && from < to);
  return steps.filter((s) => s.n >= from && s.n <= to);
}

describe('a file step that fails while something is stored', () => {
  for (const [name, command] of Object.entries(COMMANDS)) {
    it(`"${name}" says what is true at each step, and nothing gets in twice`, LIMIT, async () => {
      const log = (await base.logObject()).replaceAll('\\', '/');
      const failures: string[] = [];
      const seen = new Set<string>();
      for (const step of await stepsOf(command)) for (const [what, plan, done] of faultsFor(step)) {
        const lang = LANGS[step.n % LANGS.length] as Lang;
        const c = await base.copy();
        const { steps, r } = await runs(command, c, plan, lang);
        const at = steps.find((s) => s.n === step.n);
        const where = `${told(at)}, ${what}`;
        const wrong = (why: string): void => void failures.push(`${where}: ${why}\n   code ${r.code}: ${r.text}`);
        if (at === undefined || at.op !== step.op) {
          wrong('the run took other steps than the one without a fault');
          continue;
        }
        const { phase, object } = phaseOf(steps, at, done);
        const inLog = object !== undefined && log.endsWith(`/${object}`);
        const maybe = times(r.text, MAYBE[lang]) > 0;
        // Written by the case log after the chain line is safe: the command
        // has worked, and has to say that the case log lacks it.
        const mirror = name === 'custody' && inLog;
        const inCapture = name === 'case add' && !inLog;
        seen.add(`${phase}${mirror ? ', mirrored' : inCapture ? ', capture' : ''}`);
        const whole = async (): Promise<boolean> => (await said(['case', 'check', c.dir])).code === 0;
        if (phase === 'cleaning') {
          if (r.code !== 0 || maybe) wrong('only a working folder stays, so the command has worked');
          const folder = join(c.dir, ...at.path.split('/'));
          if (existsSync(folder) && !(r.text.includes(LEFT[lang]) && r.text.includes(folder))) wrong('the working folder is named');
        } else if (phase === 'after' && mirror) {
          // Without a word, the case log must be whole.
          if (!(await whole()) && !/case check/u.test(r.text)) wrong('the user is sent to the check');
        } else if (phase === 'after' && !inCapture) {
          // Only the list of the chain shows whether its line is there.
          const look = name === 'custody' ? /custody [^\n]+ --list/u : /case check/u;
          if (r.code === 0 ? !(await whole()) : r.code !== 2 || !maybe || !look.test(r.text)) wrong('the entry may be saved, and that is said');
        } else if (phase === 'done' && !inCapture) {
          if (r.code !== 0 && !maybe) wrong('everything is stored, so no plain error');
        } else if (maybe) wrong('nothing is saved yet, or the command is to be run again');
        if (r.code !== 0 && !maybe && !mirror) {
          // As a user a minute later, who was not told anything else.
          c.later();
          const again = await said(await command.args(c));
          if (again.code !== 0) wrong(`running it again fails: ${again.text}`);
        }
        const n = await command.count(c);
        if (n !== 1) wrong(`it is in the case ${n} times`);
      }
      assert.deepEqual(failures, []);
      const wanted = { 'case note': ['before', 'after', 'cleaning'], custody: ['before', 'after', 'cleaning', 'after, mirrored', 'cleaning, mirrored'], 'case add': ['before, capture', 'after, capture', 'cleaning, capture', 'after', 'cleaning'] }[name] as string[];
      assert.deepEqual(wanted.filter((p) => !seen.has(p)), [], `every phase was met: ${[...seen].join('; ')}`);
    });
  }

  it('says that the entry may be saved if nobody can tell whether the version was moved', LIMIT, async () => {
    for (const lang of LANGS) {
      const c = await base.copy();
      let moving: string | undefined;
      const { r } = await runs(COMMANDS['case note'], c, {
        fault: (s) => {
          if (s.op === 'rename' && VERSION.test(s.to ?? '')) moving = s.to;
          else if (s.op !== 'lstat' || s.path !== moving) return undefined;
          return { at: 'before', code: 'EIO' };
        },
      }, lang);
      assert.ok(moving !== undefined);
      assert.equal(r.code, 2, r.text);
      assert.equal(times(r.text, MAYBE[lang]), 1, r.text);
    }
  });
});

/**
 * What: Lets the rename of the inventory of any object fail, or only of the one
 *   whose path below the storage is given.
 * Why: The new version is in its object then, but not finished: its line may be
 *   saved.
 * Security/quality: The step fails before it is done, so the state is the one a
 *   full drive leaves.
 */
const beforeInventory = (object?: string): Plan => ({
  fault: (s) => (s.op === 'rename' && (object === undefined ? /^ocfl\/.+\/inventory\.json$/u.test(s.to ?? '') : s.to === `ocfl/${object}/inventory.json`) ? { at: 'before', code: 'ENOSPC' } : undefined),
});

/**
 * What: A copy of the case below a new folder with that name.
 * Why: Commands that are shown to the user hold the path of the case.
 * Security/quality: In the private folder of this file, with its settings.
 */
async function copyBelow(name: string): Promise<TestCase> {
  const to = new TestCase('ocfl', join(newPath('below'), name));
  await cp(base.base, to.base, { recursive: true });
  return to;
}

describe('what is said of an entry that may be saved already', () => {
  /** Each command that adds a line to the case log, and how that line is called. */
  const IN_LOG: Readonly<Record<string, { readonly args: (c: TestCase) => Promise<readonly string[]>; readonly action: string; readonly kind: Readonly<Record<Lang, string>> }>> = {
    'case note': { args: COMMANDS['case note'].args, action: 'note', kind: { de: 'Notiz vermerkt', en: 'note recorded' } },
    'case add': { args: COMMANDS['case add'].args, action: 'added', kind: { de: 'Beleg aufgenommen', en: 'capture taken in' } },
    'case remove': { args: async (c) => ['case', 'remove', c.dir, basename(await firstOf(c))], action: 'removed', kind: { de: 'Austragen vermerkt', en: 'removal recorded' } },
    'case hand-over': { args: async (c) => ['case', 'hand-over', c.dir, '--to', 'Court'], action: 'handed-over', kind: { de: 'Übergabe vermerkt', en: 'hand-over recorded' } },
  };
  /** Each kind of line of a chain of custody that is tried. */
  const IN_CHAIN: Readonly<Record<string, { readonly args: readonly string[]; readonly kind: Readonly<Record<Lang, string>> }>> = {
    note: { args: [], kind: { de: 'Notiz', en: 'note' } },
    'handed-over': { args: ['--to', 'Lab'], kind: { de: 'übergeben', en: 'handed over' } },
  };

  for (const [name, { args, action, kind }] of Object.entries(IN_LOG)) {
    it(`"${name}" names the event by its number and kind, and sends the user to the check`, LIMIT, async () => {
      const object = (await base.logObject()).slice(join(base.dir, 'ocfl').length + 1).replaceAll('\\', '/');
      const seq = (await base.state()).events.length + 1;
      for (const lang of LANGS) {
        const c = await base.copy();
        const { r } = await runs({ args, count: async () => 0 }, c, beforeInventory(object), lang);
        assert.equal(r.code, 2, r.text);
        saysExactly(r.text, 'ENOSPC', {
          de: `Beim Speichern ist ein Fehler aufgetreten (<reason>). Ereignis ${seq} (${kind.de}) ist vielleicht schon gespeichert. Wiederholen Sie den Befehl nicht, sonst steht es vielleicht doppelt im Protokoll. Starten Sie zuerst case check.`,
          en: `An error occurred while saving (<reason>). Event ${seq} (${kind.en}) may already be saved. Do not run the command again, or it may be in the log twice. Run case check first.`,
        }[lang]);
        // The named event is the one that is there.
        const { event } = await checkEvent(c.dir);
        assert.deepEqual(event['begunIn'], [{ part: 'log', seq, action }], JSON.stringify(event));
      }
    });
  }

  for (const [action, { args, kind }] of Object.entries(IN_CHAIN)) {
    it(`"custody" names the line by its number and kind, and the command that shows it (${action})`, LIMIT, async () => {
      const first = await base.state();
      const chain = (await ocflCase.readOcflCase(base.dir)).store.chain(first.members[0]?.captureId as string);
      const seq = (await chain).length + 1;
      for (const lang of LANGS) for (const folder of ['plain', 'with a space']) {
        const c = await copyBelow(folder);
        const capturePath = await firstOf(c);
        const { r } = await runs({ args: async () => ['custody', capturePath, '--action', action, '--note', TEXT, ...args], count: async () => 0 }, c, beforeInventory(), lang);
        assert.equal(r.code, 2, r.text);
        saysExactly(r.text, 'ENOSPC', {
          de: `Beim Speichern ist ein Fehler aufgetreten (<reason>). Zeile ${seq} der Verwahrkette (${kind.de}) ist vielleicht schon gespeichert. Wiederholen Sie den Befehl nicht, sonst steht sie vielleicht doppelt da. Sehen Sie zuerst nach: custody "${capturePath}" --list`,
          en: `An error occurred while saving (<reason>). Line ${seq} of the chain of custody (${kind.en}) may already be saved. Do not run the command again, or it may be there twice. Look first: custody "${capturePath}" --list`,
        }[lang]);
        // The comparison above leaves quotation marks out. Straight ones have
        // to stand here, or a path with a space falls apart in the shell.
        assert.equal(times(r.text, `custody "${capturePath}" --list`), 1, r.text);
        assert.equal(capturePath.includes(' '), folder !== 'plain');
        // The number of events does not tell; the named command does.
        const list = await said(['custody', capturePath, '--list'], { lang });
        assert.equal(list.code, 0, list.text);
        assert.equal(times(list.text, TEXT), 1, `the line is there, once: ${list.text}`);
      }
    });
  }

  it('the error of the functions behind them carries the same facts', LIMIT, async () => {
    const steps: ReadonlyArray<readonly [work: (c: TestCase) => Promise<unknown>, entry: (c: TestCase) => Promise<object>]> = [
      [(c) => c.note(), async (c) => ({ part: 'log', seq: (await base.state()).events.length + 1, action: 'note', capture: undefined, of: c.dir })],
      [async (c) => addCustodyEvent(await firstOf(c), { action: 'note', note: TEXT }), async (c) => ({ part: 'custody', seq: (await (await ocflCase.readOcflCase(base.dir)).store.chain((await base.state()).members[0]?.captureId as string)).length + 1, action: 'note', capture: await firstOf(c), of: c.dir })],
    ];
    for (const [work, entry] of steps) {
      const c = await base.copy();
      const { error } = await watched(c.dir, beforeInventory(), () => work(c));
      const { part, seq, action, capture: at } = ((error as { entry?: unknown } | undefined)?.entry ?? {}) as Record<string, unknown>;
      assert.deepEqual([error?.reason, { part, seq, action, capture: at, of: c.dir }], ['maybe-saved', await entry(c)]);
    }
  });
});

describe('the other commands that store an entry, failing before the new inventory is in place', () => {
  const PLAN = beforeInventory();
  const OTHERS: Readonly<Record<string, (c: TestCase) => Promise<readonly string[]>>> = {
    'case remove': async (c) => ['case', 'remove', c.dir, basename(await firstOf(c))],
    'case hand-over': async (c) => ['case', 'hand-over', c.dir, '--to', 'Court'],
  };
  for (const [name, args] of Object.entries(OTHERS)) {
    it(`"${name}" says that the entry may be saved`, LIMIT, async () => {
      for (const lang of LANGS) {
        const c = await base.copy();
        const { r } = await runs({ args, count: async () => 0 }, c, PLAN, lang);
        assert.equal(r.code, 2, r.text);
        assert.equal(times(r.text, MAYBE[lang]), 1, r.text);
        assert.match(r.text, /case check/u);
      }
    });
  }

  it('"case sign" does not say so, as signing again is right', LIMIT, async () => {
    const args = async (c: TestCase): Promise<readonly string[]> => ['case', 'sign', c.dir, '--signing-passphrase', 'env:SP'];
    for (const lang of LANGS) {
      const c = await signedCase.copy();
      const { r } = await runs({ args, count: async () => 0 }, c, PLAN, lang);
      assert.equal(r.code, 2, r.text);
      assert.equal(times(r.text, MAYBE[lang]), 0, r.text);
      const again = await said(await args(c));
      assert.equal(again.code, 0, again.text);
      const check = await said(['case', 'check', c.dir]);
      assert.equal(check.code, 0, check.text);
    }
  });
});
