/**
 * What: Tests a case with a step that was cut short while it was saved, in
 *   the case log or in a capture, before or after the new inventory took its
 *   place: every command that writes finishes the step first and then does
 *   its own; commands that only read change nothing; and a case whose
 *   inventory was changed is refused. Also a capture whose folder in the
 *   storage was made, but got no version.
 * Why: A power cut at the wrong moment must not lock a case, lose what was
 *   saved or write it twice.
 * Security/quality: Each command runs on a copy of its own and with settings
 *   of its own, so no remembered state of one reaches another. The
 *   states made by hand are compared with what a killed run leaves. No network: the late
 *   time-stamp is a stand-in, and no browser is started.
 */
import './support/ownhome.ts';
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { cp, lstat, mkdir, mkdtemp, readdir, readFile, rm, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { basename, dirname, join, relative } from 'node:path';
import { after, before, describe, it } from 'node:test';
import { setTimeout } from 'node:timers/promises';
import { DEVICE_ALG, DEVICE_SCHEMA, OCFL_OBJECT_DECLARATION, ocflObjectPath, type OcflInventory } from '@print-to-pdf/core';
import { ageLock, type Begun, cutBack, type KillAt, killedAt } from './support/cutshort.ts';
import { cli, saveCapture, treeOf } from './support/keyshares.ts';
import { useTestLibraries } from './support/testlibs.ts';

useTestLibraries('signing', 'passphrases');
// Loaded after the fast libraries are in place (see testlibs.ts).
const { guardAnyCase } = await import('../src/caseops.ts');
const { addCustodyEvent, stampMissing } = await import('../src/custody.ts');
const { newSigningKey } = await import('../src/casesign.ts');
const { deviceFingerprint } = await import('../src/device.ts');
const { checkOcflCase, importCapture, initOcflCase, ocflDevice, ocflRemoveOrNote, ocflTransfer, readOcflCase } = await import('../src/ocflcase.ts');

const SP = 'signatur-passwort-456';
const KINDS: readonly Begun[] = ['inventory and hash old', 'hash old'];
const PLACES = ['case log', 'capture'] as const;
type Place = (typeof PLACES)[number];

let root = '';
/** Captures that are in no case yet; the first two are in the base case. */
let captures: string[] = [];
/** Record files of two devices; the first is registered in the signed case. */
let devices: { file: string; id: string; fingerprint: string }[] = [];
/** Whole cases with the last step finished: signed or not, by where that step was saved. */
const bases = new Map<string, Case>();

/** A case, and the step of it that is cut short. */
interface Case {
  readonly dir: string;
  readonly place: Place;
  /** Identifier of the object the step was saved in. */
  readonly id: string;
  /** The line the step wrote. */
  readonly line: string;
}

/** A path that does not exist yet, below the folder of this run (test helper). */
const fresh = async (): Promise<string> => join(await mkdtemp(join(root, 'w-')), 'new');

/** The folder of the object with the step (test helper). */
const objectOf = async (c: Case): Promise<string> => join(c.dir, 'ocfl', ...(await ocflObjectPath(c.id)).split('/'));

/** The lines of the object with the step: the case log, or the chain of the first capture (test helper). */
async function linesOf(c: Case): Promise<readonly string[]> {
  const state = await readOcflCase(c.dir);
  return c.place === 'case log' ? state.lines : state.store.chain(c.id.replace(/^urn:uuid:/u, ''));
}

/**
 * What: Makes a whole case with two captures and an open hand-over; a signed
 *   one also has a device in its register.
 * Why: Every command needs something it can work on.
 * Security/quality: Made with the tool's own functions.
 */
async function makeCase(signed: boolean): Promise<string> {
  const dir = await fresh();
  const env = { PRINT_TO_PDF_CONFIG_DIR: await fresh() };
  await initOcflCase(dir, { env, ...(signed ? { signingPassphrase: SP } : {}) });
  for (const capture of captures.slice(0, 2)) await importCapture(dir, capture, { copied: true });
  await ocflTransfer(dir, 'handed-over', { target: 'Lab' });
  if (signed) {
    const record = JSON.parse(await readFile(devices[0]?.file as string, 'utf8')) as Parameters<typeof deviceFingerprint>[0];
    await ocflDevice(dir, 'add', { env, passphrase: SP, record: record as never, confirm: deviceFingerprint(record) });
  }
  return dir;
}

/**
 * What: Copies a case and does one more step in the given place: a note in
 *   the case log, or a line in the chain of the first capture that the case
 *   log does not name yet.
 * Why: Both are what a command writes first, so a run can stop right there.
 * Security/quality: Made with the tool's own functions; the case is whole.
 */
async function withStep(from: string, place: Place): Promise<Case> {
  const dir = await fresh();
  await cp(from, dir, { recursive: true });
  const { store, members } = await readOcflCase(dir);
  if (place === 'case log') await ocflRemoveOrNote(dir, 'note', { note: 'cut short' });
  else await addCustodyEvent(join(dir, basename(captures[0] as string)), { action: 'note', note: 'cut short' });
  const id = `urn:uuid:${place === 'case log' ? store.info.logObject : (members[0]?.captureId as string)}`;
  const made: Case = { dir, place, id, line: '' };
  const line = (await linesOf(made)).at(-1) as string;
  assert.ok(line.includes('cut short'));
  assert.equal((await checkOcflCase(dir)).ok, true);
  return { ...made, line };
}

/** A copy of a case whose last step is cut short (test helper). */
async function begunCase(place: Place, begun: Begun, signed = false): Promise<Case> {
  const base = bases.get(`${place} ${signed}`) as Case;
  const copy = { ...base, dir: await fresh() };
  await cp(base.dir, copy.dir, { recursive: true });
  await cutBack(await objectOf(copy), begun);
  return copy;
}

/**
 * What: Makes the state of a case with a begun step again, by a real run that
 *   is killed: the last version is taken away, and a process adds it.
 * Why: States made by hand are only worth something if a run leaves the same.
 * Security/quality: The version gets the same files and time, so the two
 *   storages can be compared byte for byte.
 */
async function killedCase(byHand: Case, step: KillAt['step'], lock?: 'fresh'): Promise<Case> {
  const c: Case = { ...byHand, dir: await fresh() };
  await cp(byHand.dir, c.dir, { recursive: true });
  const object = await objectOf(c);
  const count = (await readdir(object)).filter((n) => /^v\d+$/u.test(n)).length;
  const { head, versions } = JSON.parse(await readFile(join(object, `v${count}`, 'inventory.json'), 'utf8')) as OcflInventory;
  const content = await fresh();
  await cp(join(object, head, 'content'), content, { recursive: true });
  await rm(join(object, head), { recursive: true });
  for (const name of ['inventory.json', 'inventory.json.sha256']) await writeFile(join(object, name), await readFile(join(object, `v${count - 1}`, name)));
  assert.equal((await checkOcflCase(c.dir)).ok, true);
  await killedAt({ root: join(c.dir, 'ocfl'), id: c.id, staging: join(c.dir, '.ptp-staging'), content, now: versions[head]?.created as string, step }, lock);
  return c;
}

before(async () => {
  root = await mkdtemp(join(tmpdir(), 'ptp-begun-'));
  captures = await Promise.all([1, 2, 3].map(async (n) => saveCapture(await fresh(), n)));
  devices = await Promise.all([0, 1].map(async () => {
    // Only the public record is needed; no device key is opened here.
    const record = { schema: DEVICE_SCHEMA, schemaVersion: 1, deviceId: randomUUID(), alg: DEVICE_ALG, publicKey: newSigningKey().publicKey } as const;
    const file = await fresh();
    await writeFile(file, JSON.stringify(record));
    return { file, id: record.deviceId, fingerprint: deviceFingerprint(record) };
  }));
  for (const signed of [false, true]) {
    const dir = await makeCase(signed);
    for (const place of PLACES) bases.set(`${place} ${signed}`, await withStep(dir, place));
  }
});
after(async () => {
  if (root !== '') await rm(root, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
});

/** What a check says about a begun step: only the fields that are there (test helper). */
const begunOf = (check: object): object => Object.fromEntries(Object.entries(check).filter(([name]) => name === 'begunStep' || name === 'begunIn'));

/** Whether a check says the given thing of any capture (test helper). */
const names = (check: object, what: 'complete' | 'stored' | 'empty'): boolean => ((check as { begunIn?: readonly object[] }).begunIn ?? []).some((p) => Object.hasOwn(p, what));

/** Runs a command that must succeed, with settings of its own (test helper). */
async function works(args: readonly string[]): Promise<void> {
  const r = await cli(args, { PRINT_TO_PDF_CONFIG_DIR: await fresh(), SP });
  assert.equal(r.code, 0, `${args.join(' ')}\n${r.text}`);
}

const first = (dir: string): string => join(dir, basename(captures[0] as string));
const SIGNING = ['--signing-passphrase', 'env:SP'];

/** What each command that writes does, and the event it leaves in the case log (none for a late time-stamp). */
const COMMANDS: Readonly<Record<string, { does: (dir: string) => Promise<unknown>; event?: string; signed?: true }>> = {
  'case add': { does: (d) => works(['case', 'add', d, captures[2] as string]), event: 'added' },
  'case note': { does: (d) => works(['case', 'note', d, '--note', 'afterwards']), event: 'note' },
  'case remove': { does: (d) => works(['case', 'remove', d, basename(captures[1] as string)]), event: 'removed' },
  'case hand-over': { does: (d) => works(['case', 'hand-over', d, '--to', 'Court']), event: 'handed-over' },
  'case receive': { does: (d) => works(['case', 'receive', d]), event: 'received' },
  'case role': { does: (d) => works(['case', 'role', d, '--actor', 'Kim', '--role', 'examiner']), event: 'role-assigned' },
  'case device add': { does: (d) => works(['case', 'device', d, 'add', devices[1]?.file as string, '--confirm', devices[1]?.fingerprint as string, ...SIGNING]), event: 'device-added', signed: true },
  'case device revoke': { does: (d) => works(['case', 'device', d, 'revoke', devices[0]?.id as string, '--reason', 'lost', ...SIGNING]), event: 'device-revoked', signed: true },
  'case sign': { does: (d) => works(['case', 'sign', d, ...SIGNING]) },
  custody: { does: (d) => works(['custody', first(d), '--action', 'note', '--note', 'afterwards']), event: 'custody' },
  'custody --stamp-missing': {
    does: async (d) => {
      // A stand-in instead of an answer from the network; it is stored, and
      // the check only remarks that it does not fit.
      const r = await stampMissing(first(d), async () => ({ response: Uint8Array.of(0x30), genTime: new Date() }) as never);
      assert.deepEqual([r.stamped.length > 1, r.failed], [true, []]);
    },
  },
  'capturing into the case': {
    // What a run with --case does around the browser.
    does: async (d) => {
      const own = await fresh();
      await cp(captures[2] as string, join(own, basename(captures[2] as string)), { recursive: true });
      await guardAnyCase(d, { env: { PRINT_TO_PDF_CONFIG_DIR: await fresh() } });
      await importCapture(d, join(own, basename(captures[2] as string)), { copied: false });
    },
    event: 'added',
  },
};

describe('a command that writes, after a step was cut short', () => {
  for (const [name, { does, event, signed }] of Object.entries(COMMANDS)) {
    it(`${name} finishes the step and does its own`, async () => {
      for (const place of PLACES) for (const begun of KINDS) {
        const c = await begunCase(place, begun, signed === true);
        const where = `${place}, ${begun}`;
        const keyBefore = await treeOf(join(c.dir, 'casekey'));
        const caseJson = await readFile(join(c.dir, 'case.json'), 'utf8');
        const whole = (await readOcflCase((bases.get(`${place} ${signed === true}`) as Case).dir)).lines.length;
        await does(c.dir).catch((error: unknown) => assert.fail(`${where}: ${(error as Error).message}`));
        const check = await checkOcflCase(c.dir);
        assert.deepEqual([check.ok, check.storage?.problems, begunOf(check)], [true, [], {}], where);
        // The command gives the same answer; once per place is enough.
        if (begun === 'hash old') await works(['case', 'check', c.dir]);
        assert.equal((await linesOf(c)).filter((l) => l === c.line).length, 1, `${where}: the line of the step is there once`);
        const { events } = await readOcflCase(c.dir);
        assert.equal(events.filter((e) => e.note === 'cut short').length, place === 'case log' ? 1 : 0, where);
        assert.deepEqual([events.length, event === undefined ? undefined : events.at(-1)?.action], [event === undefined ? whole : whole + 1, event], where);
        if (name === 'case sign') continue;
        assert.deepEqual([await treeOf(join(c.dir, 'casekey')), await readFile(join(c.dir, 'case.json'), 'utf8')], [keyBefore, caseJson], `${where}: no key was made`);
      }
    });
  }

  it('case add takes a capture in whose own first step was cut short', async () => {
    // Stored, but the run ended before the case log named it.
    const made = await begunCase('case log', 'hash old');
    await rm(made.dir, { recursive: true });
    await cp((bases.get('case log false') as Case).dir, made.dir, { recursive: true });
    const full = await fresh();
    await cp(made.dir, full, { recursive: true });
    await importCapture(full, captures[2] as string, { copied: true });
    const added = (await readOcflCase(full)).members.at(-1)?.captureId as string;
    const path = (await ocflObjectPath(`urn:uuid:${added}`)).split('/');
    for (const begun of KINDS) {
      const dir = await fresh();
      await cp(made.dir, dir, { recursive: true });
      await cp(join(full, 'ocfl', ...path), join(dir, 'ocfl', ...path), { recursive: true });
      await cutBack(join(dir, 'ocfl', ...path), begun);
      const check = await checkOcflCase(dir);
      assert.deepEqual([check.ok, begunOf(check)], [false, { begunStep: true, begunIn: [{ part: 'capture', captureId: added, complete: true, stored: join(dir, 'ocfl', ...path, 'v1', 'content', basename(captures[2] as string)) }] }], begun);
      await works(['case', 'add', dir, captures[2] as string]);
      await works(['case', 'check', dir]);
      assert.equal((await readOcflCase(dir)).events.filter((e) => e.captureId === added).length, 1, begun);
    }
  });

  for (const place of PLACES) for (const [step, begun] of [['moved', 'inventory and hash old'], ['inventoryPlaced', 'hash old']] as const) {
    it(`goes on after a run that was really killed, which leaves the same state (${place}, ${step})`, { timeout: 60_000 }, async () => {
      const byHand = await begunCase(place, begun);
      const c = await killedCase(byHand, step);
      assert.deepEqual(await treeOf(join(c.dir, 'ocfl')), await treeOf(join(byHand.dir, 'ocfl')), 'the state made by hand is the real one');
      await works(['case', 'note', c.dir, '--note', 'afterwards']);
      await works(['case', 'check', c.dir]);
      assert.equal((await linesOf(c)).filter((l) => l === c.line).length, 1);
      assert.deepEqual((await readOcflCase(c.dir)).events.map((e) => e.note).filter((n) => n !== undefined), place === 'case log' ? ['cut short', 'afterwards'] : ['afterwards']);
    });
  }

  it('waits for the lock of a run that may still be going on, and writes nothing until then', { timeout: 60_000 }, async () => {
    const c = await killedCase(await begunCase('case log', 'hash old'), 'inventoryPlaced', 'fresh');
    const stored = await treeOf(join(c.dir, 'ocfl'));
    let done = false;
    const note = works(['case', 'note', c.dir, '--note', 'afterwards']).finally(() => {
      done = true;
    });
    // Seen at once if the test ends before the command does.
    note.catch(() => undefined);
    await setTimeout(1000);
    assert.deepEqual([done, await treeOf(join(c.dir, 'ocfl'))], [false, stored]);
    await ageLock(join(c.dir, '.ptp-staging'));
    await note;
    await works(['case', 'check', c.dir]);
  });
});

/** The object folder a capture gets that is not in the case yet, and its identifier (test helper). */
async function newObject(dir: string): Promise<{ id: string; captureId: string; folder: string }> {
  const captureId = (JSON.parse(await readFile(join(captures[2] as string, 'manifest.json'), 'utf8')) as { captureId: string }).captureId;
  const id = `urn:uuid:${captureId}`;
  return { id, captureId, folder: join(dir, 'ocfl', ...(await ocflObjectPath(id)).split('/')) };
}

/** The topmost folder on the way to an object that is not there yet, below the storage root (test helper). */
async function firstNew(dir: string, object: string): Promise<string> {
  let at = object;
  while (dirname(at) !== join(dir, 'ocfl') && (await lstat(dirname(at)).catch(() => undefined)) === undefined) at = dirname(at);
  return at;
}

/** A copy of the whole unsigned case (test helper). */
async function wholeCopy(): Promise<string> {
  const dir = await fresh();
  await cp((bases.get('case log false') as Case).dir, dir, { recursive: true });
  return dir;
}

/** A link; false where Windows does not let this user make one (test helper). */
const linked = (target: string, path: string, type?: 'junction'): Promise<boolean> =>
  symlink(target, path, type).then(
    () => true,
    (error: NodeJS.ErrnoException) => {
      if (process.platform !== 'win32' || error.code !== 'EPERM') throw error;
      return false;
    },
  );

describe('case add for a capture whose folder in the storage was made, but holds no version', () => {
  const { name: DECLARATION, text: DECLARED } = OCFL_OBJECT_DECLARATION;

  /** Makes the folder with a declaration of the given text (test helper). */
  const declaredAs = (text: string) => async (dir: string): Promise<void> => {
    const { folder } = await newObject(dir);
    await mkdir(folder, { recursive: true });
    await writeFile(join(folder, DECLARATION), text);
  };
  /** Kills a real run at the step (test helper). */
  const killed = (step: KillAt['step']) => async (dir: string): Promise<void> => {
    const { id, folder } = await newObject(dir);
    await killedAt({ root: join(dir, 'ocfl'), id, staging: join(dir, '.ptp-staging'), content: captures[2] as string, now: new Date().toISOString(), step });
    // Nothing half written is in the folder at any time.
    assert.deepEqual(await readdir(folder), step === 'folderMade' ? [] : [DECLARATION]);
    if (step === 'declared') assert.equal(await readFile(join(folder, DECLARATION), 'utf8'), DECLARED);
  };
  const UNSTARTED: Readonly<Record<string, (dir: string) => Promise<void>>> = {
    'empty, left by a killed run': killed('folderMade'),
    'only declared, left by a killed run': killed('declared'),
    'an empty declaration': declaredAs(''),
    'a declaration cut short': declaredAs(DECLARED.slice(0, 6)),
  };
  for (const [name, make] of Object.entries(UNSTARTED)) {
    it(`works: ${name}`, { timeout: 60_000 }, async () => {
      const dir = await wholeCopy();
      const { captureId, folder } = await newObject(dir);
      const top = await firstNew(dir, folder);
      const earlier = await treeOf(join(dir, 'ocfl'));
      await make(dir);
      const stored = await treeOf(dir);
      const check = await checkOcflCase(dir);
      assert.deepEqual([check.ok, begunOf(check)], [false, { begunStep: true, begunIn: [{ part: 'capture', captureId, empty: top }] }]);
      assert.deepEqual(await treeOf(dir), stored, 'the check deletes nothing');
      // Whoever has the capture no longer may delete the named folder by hand.
      const without = await fresh();
      // The times stay, or the lock of the killed run would look fresh.
      await cp(dir, without, { recursive: true, preserveTimestamps: true });
      await rm(join(without, relative(dir, top)), { recursive: true });
      assert.deepEqual(await treeOf(join(without, 'ocfl')), earlier, 'no empty folder is left over');
      await works(['case', 'check', without]);
      await works(['case', 'note', without, '--note', 'afterwards']);
      await works(['case', 'add', without, captures[2] as string]);
      await works(['case', 'check', without]);
      await works(['case', 'add', dir, captures[2] as string]);
      await works(['case', 'check', dir]);
      const { events, members } = await readOcflCase(dir);
      assert.deepEqual([events.filter((e) => e.captureId === captureId).map((e) => e.action), members.filter((x) => x.captureId === captureId).length], [['added'], 1]);
      assert.deepEqual((await checkOcflCase(dir)).storage?.problems, []);
    });
  }

  it('names only the folder below one that holds something else', async () => {
    const dir = await wholeCopy();
    const next = await ocflObjectPath(`urn:uuid:${(await readOcflCase(dir)).members[0]?.captureId as string}`);
    // An identifier whose folder starts like the one of a capture in the case.
    let id = '';
    let path = '';
    while (path.split('/')[0] !== next.split('/')[0]) {
      id = randomUUID();
      path = await ocflObjectPath(`urn:uuid:${id}`);
    }
    const object = join(dir, 'ocfl', ...path.split('/'));
    const top = await firstNew(dir, object);
    assert.notEqual(dirname(top), join(dir, 'ocfl'));
    await mkdir(object, { recursive: true });
    assert.deepEqual(begunOf(await checkOcflCase(dir)), { begunStep: true, begunIn: [{ part: 'capture', captureId: id, empty: top }] });
    await rm(top, { recursive: true });
    await works(['case', 'check', dir]);
  });

  it('names no folder if the case log names the capture, or cannot be read', async () => {
    const named = await wholeCopy();
    const { members, store } = await readOcflCase(named);
    const object = join(named, 'ocfl', ...(await ocflObjectPath(`urn:uuid:${members[0]?.captureId as string}`)).split('/'));
    for (const n of await readdir(object)) await rm(join(object, n), { recursive: true });
    const unread = await wholeCopy();
    await mkdir((await newObject(unread)).folder, { recursive: true });
    assert.equal(names(await checkOcflCase(unread), 'empty'), true, 'named while the log can be read');
    await writeFile(join(unread, 'ocfl', ...(await ocflObjectPath(`urn:uuid:${store.info.logObject}`)).split('/'), 'inventory.json'), '{}');
    for (const dir of [named, unread]) {
      const check = await checkOcflCase(dir);
      assert.deepEqual([check.ok, names(check, 'empty')], [false, false]);
    }
  });

  /** Each makes a state no stopped run leaves, and says if it could (test helper). */
  const FOREIGN: Readonly<Record<string, (folder: string) => Promise<boolean>>> = {
    'another file beside the declaration': async (f) => {
      await mkdir(f, { recursive: true });
      await writeFile(join(f, DECLARATION), DECLARED);
      await writeFile(join(f, 'other.txt'), 'x');
      return true;
    },
    'another file and no declaration': async (f) => {
      await mkdir(f, { recursive: true });
      await writeFile(join(f, 'other.txt'), 'x');
      return true;
    },
    'a wrong declaration': async (f) => {
      await mkdir(f, { recursive: true });
      await writeFile(join(f, DECLARATION), 'ocfl_object_1.0\n');
      return true;
    },
    'a link as the declaration': async (f) => {
      const target = await fresh();
      await writeFile(target, DECLARED);
      await mkdir(f, { recursive: true });
      return linked(target, join(f, DECLARATION));
    },
    'a link as the folder': async (f) => {
      const target = await fresh();
      await mkdir(target);
      await mkdir(dirname(f), { recursive: true });
      return linked(target, f, 'junction');
    },
  };
  for (const [name, make] of Object.entries(FOREIGN)) {
    it(`is refused and changes nothing: ${name}`, async (t) => {
      const dir = await wholeCopy();
      const { folder } = await newObject(dir);
      if (!(await make(folder))) return t.skip('this user may not make links');
      const [untouched, inFolder, capture] = [await treeOf(dir), await treeOf(folder), await treeOf(captures[2] as string)];
      assert.notEqual((await cli(['case', 'add', dir, captures[2] as string], { PRINT_TO_PDF_CONFIG_DIR: await fresh() })).code, 0);
      const check = await checkOcflCase(dir);
      assert.deepEqual([check.ok, names(check, 'empty')], [false, false]);
      // The folder is looked at on its own, as a link would lead out of the case.
      assert.deepEqual([await treeOf(dir), await treeOf(folder), await treeOf(captures[2] as string)], [untouched, inFolder, capture]);
    });
  }
});

describe('a capture that was saved, but not named in the case log', () => {
  const STEPS = ['moved', 'inventoryPlaced', 'done'] as const;
  /** The files of the third capture as the storage gets them. */
  let content = '';
  before(async () => {
    const full = await wholeCopy();
    await importCapture(full, captures[2] as string, { copied: true });
    content = join((await newObject(full)).folder, 'v1', 'content');
  });

  /** The state each step leaves, made once. */
  const left = new Map<string, string>();
  /** A case in which a run was killed that saved the files of the given folder (test helper). */
  async function savedOnly(step: KillAt['step'], from = content): Promise<{ dir: string; captureId: string; stored: string }> {
    const known = left.get(`${step} ${from}`);
    const dir = known === undefined ? await wholeCopy() : await fresh();
    const { id, captureId, folder } = await newObject(dir);
    const saved = { dir, captureId, stored: join(folder, 'v1', 'content', basename(captures[2] as string)) };
    if (known !== undefined) {
      // The times stay, or the lock of the killed run would look fresh.
      await cp(known, dir, { recursive: true, preserveTimestamps: true });
      return saved;
    }
    await killedAt({ root: join(dir, 'ocfl'), id, staging: join(dir, '.ptp-staging'), content: from, now: new Date().toISOString(), step });
    const kept = await fresh();
    await cp(dir, kept, { recursive: true, preserveTimestamps: true });
    left.set(`${step} ${from}`, kept);
    return saved;
  }

  for (const step of STEPS) {
    it(`can be added from the folder the check names (killed at: ${step})`, { timeout: 60_000 }, async () => {
      const { dir, captureId, stored } = await savedOnly(step);
      const check = await checkOcflCase(dir);
      assert.deepEqual([check.ok, begunOf(check)], [false, { begunStep: true, begunIn: [{ part: 'capture', captureId, complete: true, stored }] }]);
      await works(['case', 'add', dir, stored]);
      await works(['case', 'check', dir]);
      const { events, members } = await readOcflCase(dir);
      assert.deepEqual([events.filter((e) => e.captureId === captureId).map((e) => e.action), members.filter((x) => x.captureId === captureId).length], [['added'], 1]);
      assert.deepEqual((await checkOcflCase(dir)).storage?.problems, []);
    });
  }

  /** Each changes the stored folder, and says if it could (test helper). */
  const CHANGES: Readonly<Record<string, (folder: string) => Promise<boolean>>> = {
    'a file was changed': async (f) => writeFile(join(f, 'manifest.json'), `${await readFile(join(f, 'manifest.json'), 'utf8')} `).then(() => true),
    'a file is gone': async (f) => rm(join(f, 'manifest.json')).then(() => true),
    'a file was put in': async (f) => writeFile(join(f, 'other.txt'), 'x').then(() => true),
    'a file is a link to the same bytes': async (f) => {
      const target = await fresh();
      await cp(join(f, 'manifest.json'), target);
      await rm(join(f, 'manifest.json'));
      return linked(target, join(f, 'manifest.json'));
    },
  };
  for (const [name, change] of Object.entries(CHANGES)) {
    it(`is not called complete, and gets no folder named, if ${name}`, { timeout: 60_000 }, async (t) => {
      for (const step of STEPS) {
        const { dir, stored } = await savedOnly(step);
        assert.equal(names(await checkOcflCase(dir), 'stored'), true, `${step}: named while it is whole`);
        if (!(await change(stored))) return t.skip('this user may not make links');
        const check = await checkOcflCase(dir);
        assert.deepEqual([check.ok, names(check, 'complete'), names(check, 'stored')], [false, false, false], step);
      }
    });
  }

  it('is complete, but gets no folder named, if two of its files are the same, as the storage keeps only one', { timeout: 60_000 }, async () => {
    for (const step of STEPS) for (const same of [false, true]) {
      const from = await fresh();
      await cp(content, from, { recursive: true });
      const folder = join(from, basename(captures[2] as string));
      const text = await readFile(join(folder, 'manifest.json'), 'utf8');
      await writeFile(join(folder, 'zz-second.json'), same ? text : `${text} `);
      const check = await checkOcflCase((await savedOnly(step, from)).dir);
      assert.deepEqual([names(check, 'complete'), names(check, 'stored')], [true, !same], `${step}, the same: ${same}`);
    }
  });
});

/** The commands that only read (test helper). */
const reading = async (dir: string): Promise<string[][]> => [
  ['case', 'check', dir],
  // Without a browser the report ends after it has read the case.
  ['case', 'report', dir, '--out', await fresh(), '--pdfa-check', 'off', '--chrome', join(root, 'no-browser')],
  ['custody', first(dir), '--list'],
  ['validate', dir, '--pdfa-check', 'off'],
];

describe('a command that only reads, after a step was cut short', () => {
  it('changes nothing', async () => {
    for (const place of PLACES) for (const begun of KINDS) {
      const { dir } = await begunCase(place, begun);
      const untouched = await treeOf(dir);
      for (const args of await reading(dir)) {
        await cli(args, { PRINT_TO_PDF_CONFIG_DIR: await fresh() });
        assert.deepEqual(await treeOf(dir), untouched, `${place}, ${begun}: ${args.slice(0, 2).join(' ')}`);
      }
    }
  });

  it('case check says which line is already saved, and fails', async () => {
    for (const place of PLACES) for (const begun of KINDS) {
      const { dir, id, line } = await begunCase(place, begun);
      const { seq } = JSON.parse(line) as { seq: number };
      const check = await checkOcflCase(dir);
      const begunIn = [place === 'case log' ? { part: 'log', seq, action: 'note' } : { part: 'custody', captureId: id.replace(/^urn:uuid:/u, ''), seq, action: 'note' }];
      assert.deepEqual([check.ok, begunOf(check)], [false, { begunStep: true, begunIn }], `${place}, ${begun}`);
      assert.equal((await cli(['case', 'check', dir], { PRINT_TO_PDF_CONFIG_DIR: await fresh() })).code, 1);
    }
  });

  it('case check says nothing of a step for a whole case', async () => {
    for (const { dir } of bases.values()) {
      const check = await checkOcflCase(dir);
      assert.deepEqual([check.ok, begunOf(check)], [true, {}]);
    }
  });
});

describe('a case whose inventory was changed after a step was cut short', () => {
  for (const place of PLACES) for (const begun of KINDS) {
    it(`is refused and not written to (${place}, ${begun})`, async () => {
      const c = await begunCase(place, begun);
      const inventory = join(await objectOf(c), 'inventory.json');
      const text = await readFile(inventory, 'utf8');
      for (const changed of [`${text} `, text.replace(/"created": "\d{4}/u, '"created": "1999')]) {
        assert.notEqual(changed, text);
        await writeFile(inventory, changed);
        const untouched = await treeOf(c.dir);
        const check = await checkOcflCase(c.dir);
        assert.deepEqual([check.ok, begunOf(check)], [false, {}]);
        const args = place === 'case log' ? ['case', 'note', c.dir, '--note', 'afterwards'] : ['custody', first(c.dir), '--action', 'note', '--note', 'afterwards'];
        assert.notEqual((await cli(args, { PRINT_TO_PDF_CONFIG_DIR: await fresh() })).code, 0);
        assert.deepEqual(await treeOf(c.dir), untouched);
      }
    });
  }
});
