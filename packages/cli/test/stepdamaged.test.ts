/**
 * What: Tests a case with a step that was cut short and whose new version is
 *   not whole: a file of it is gone or changed, or its own inventory is. The
 *   check says so and points to a backup. In the case log it stops every
 *   command that writes; in a capture it stops only the commands that add to
 *   this capture, and the others work and leave it as it is. A command that
 *   is stopped changes nothing in the storage, and what could be read before
 *   can be read afterwards.
 * Why: Finishing such a step would make the last readable state of the case
 *   unreadable. A copy that was stopped or a synchronised folder leaves
 *   exactly this. One damaged capture must not lock the whole ones.
 * Security/quality: Each command runs on a copy of its own, and the whole
 *   case is compared before and after. That the same command works on the
 *   whole case is shown first, so a refusal cannot come from a wrong call. No
 *   network.
 */
import './support/ownhome.ts';
import assert from 'node:assert/strict';
import { appendFileSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { basename, join } from 'node:path';
import { after, before, describe, it } from 'node:test';
import { ocflDigest, ocflObjectPath, sidecarText, type OcflInventory } from '@print-to-pdf/core';
import { checkEvent, type Lang, LANGS, PASSED, said, times } from './support/checksaid.ts';
import { type Begun, cutBack } from './support/cutshort.ts';
import { saveCapture } from './support/keyshares.ts';
import { caseOps, changed, contents, failure, newPath, ocfl, ocflCase, reasonOf, removeAll, TestCase } from './support/signing.ts';

const { addCustodyEvent } = await import('../src/custody.ts');

/** Longest time for one test; each normally takes a few seconds. */
const LIMIT = { timeout: 180_000 } as const;
const KINDS: readonly Begun[] = ['inventory and hash old', 'hash old'];
const PLACES = ['case log', 'chain of custody', 'capture of the case', 'new capture'] as const;
type Place = (typeof PLACES)[number];

/** What the check and every refused command must say: what is wrong, that it cannot be finished, and where help is. */
const SAYS: Readonly<Record<Lang, readonly string[]>> = {
  de: ['nur teilweise gespeichert', 'lässt sich nicht fertigstellen', 'aus einer Sicherung', 'Legen Sie den beschädigten Akten-Ordner vorher beiseite, und kopieren Sie die Sicherung nicht darüber.'],
  en: ['only partly saved', 'cannot be completed', 'from a backup', 'Put the damaged case folder aside first, and do not copy the backup over it.'],
};
/** How the text names the place and what is wrong there, in its own language. */
const AFFECTED: Readonly<Record<Lang, { readonly start: string; readonly gone: string; readonly changed: string }>> = {
  de: { start: 'Betroffen: ', gone: '(fehlt)', changed: '(verändert)' },
  en: { start: 'Affected: ', gone: '(missing)', changed: '(changed)' },
};
/** What must never be said of such a step: that it was or will be finished, or that something is there already. */
const NEVER = /zuerst fertiggestellt|completed first|exists already|schließt den Schritt ab|completes the step/iu;

let captures: string[] = [];
/** The whole case for each place, its last step finished, and the object of that step. */
const bases = new Map<Place, { readonly c: TestCase; readonly id: string }>();

before(async () => {
  captures = await Promise.all([1, 2, 3].map((n) => saveCapture(newPath('captures'), n)));
  const start = await TestCase.make('ocfl');
  for (const capture of captures.slice(0, 2)) await ocflCase.importCapture(start.dir, capture, { copied: true });
  const { store, members } = await ocflCase.readOcflCase(start.dir);
  const log = await start.copy();
  await log.note();
  bases.set('case log', { c: log, id: `urn:uuid:${store.info.logObject}` });
  // A line of the chain that the case log does not name yet.
  const chain = await start.copy();
  await addCustodyEvent(join(chain.dir, basename(captures[0] as string)), { action: 'note', note: 'looked at' });
  bases.set('chain of custody', { c: chain, id: `urn:uuid:${members[0]?.captureId as string}` });
  // Taken in: the first version of its object, and a line in the case log.
  bases.set('capture of the case', { c: await start.copy(), id: `urn:uuid:${members[1]?.captureId as string}` });
  // Stored like the tool does it, but not named in the case log.
  const full = await start.copy();
  await ocflCase.importCapture(full.dir, captures[2] as string, { copied: true });
  const id = `urn:uuid:${(await full.state()).members.at(-1)?.captureId as string}`;
  const added = await start.copy();
  const content = join(await ocfl.objectDir(join(full.dir, ocfl.OCFL_FOLDER), id), 'v1', 'content');
  const files = new Map<string, Uint8Array>();
  for (const e of readdirSync(content, { recursive: true, withFileTypes: true })) if (e.isFile()) files.set(join(e.parentPath, e.name).slice(content.length + 1).replaceAll('\\', '/'), new Uint8Array(readFileSync(join(e.parentPath, e.name))));
  await ocfl.addVersion(join(added.dir, ocfl.OCFL_FOLDER), id, files, new Date(), join(added.dir, ocfl.STAGING_FOLDER));
  bases.set('new capture', { c: added, id });
}, LIMIT);
after(removeAll);

/** A case with a step cut short, the object of the step and its newest version. */
interface Cut {
  readonly c: TestCase;
  readonly place: Place;
  readonly object: string;
  /** Path of the object below the storage, with "/". */
  readonly path: string;
  readonly head: string;
}

/** A copy of the case for a place with its last step cut short (test helper). */
async function cutCase(place: Place, begun: Begun): Promise<Cut> {
  const base = bases.get(place) as { c: TestCase; id: string };
  const c = await base.c.copy();
  const path = await ocflObjectPath(base.id);
  const object = join(c.dir, ocfl.OCFL_FOLDER, ...path.split('/'));
  const head = `v${readdirSync(object).filter((n) => /^v\d+$/u.test(n)).length}`;
  await cutBack(object, begun);
  return { c, place, object, path, head };
}

/** The file of the newest version each damage hits (test helper). */
function contentFile({ object, head, place }: Cut): string {
  const folder = join(object, head, 'content');
  const files = readdirSync(folder, { recursive: true, withFileTypes: true }).filter((e) => e.isFile()).map((e) => join(e.parentPath, e.name));
  const found = place === 'new capture' || place === 'capture of the case' ? files.find((f) => basename(f) === 'manifest.json') : files[0];
  assert.ok(found !== undefined, 'the version holds a file');
  return found;
}

/** What can be wrong with the files of the newest version. */
const CONTENT: Readonly<Record<string, (cut: Cut) => void>> = {
  'a file is gone': (cut) => rmSync(contentFile(cut)),
  'a file was changed': (cut) => appendFileSync(contentFile(cut), ' '),
  'all its files are gone': (cut) => rmSync(join(cut.object, cut.head, 'content'), { recursive: true }),
};
/** What can be wrong with the inventory the newest version has of its own. */
const INVENTORY: typeof CONTENT = {
  'its inventory is gone': ({ object, head }) => rmSync(join(object, head, 'inventory.json')),
  'its inventory was changed': ({ object, head }) => appendFileSync(join(object, head, 'inventory.json'), ' '),
  'the hash file of its inventory is gone': ({ object, head }) => rmSync(join(object, head, 'inventory.json.sha256')),
  'the hash file of its inventory is wrong': ({ object, head }) => writeFileSync(join(object, head, 'inventory.json.sha256'), sidecarText('0'.repeat(64))),
};

/** Every command that writes into a case. */
const WRITING: Readonly<Record<string, (dir: string) => readonly string[]>> = {
  'case note': (d) => ['case', 'note', d, '--note', 'afterwards'],
  'custody of the first capture': (d) => ['custody', join(d, basename(captures[0] as string)), '--action', 'note', '--note', 'afterwards'],
  'custody of the second capture': (d) => ['custody', join(d, basename(captures[1] as string)), '--action', 'note', '--note', 'afterwards'],
  'case add': (d) => ['case', 'add', d, captures[2] as string],
  'case remove': (d) => ['case', 'remove', d, basename(captures[1] as string)],
  'case hand-over': (d) => ['case', 'hand-over', d, '--to', 'Court'],
  'case role': (d) => ['case', 'role', d, '--actor', 'Kim', '--role', 'examiner'],
  'case sign': (d) => ['case', 'sign', d, '--signing-passphrase', 'env:SP'],
};

/** The commands that add to the object with the step, by where the step is; all of them for the case log. */
const STOPPED: Readonly<Record<Exclude<Place, 'case log'>, string>> = {
  'chain of custody': 'custody of the first capture',
  'capture of the case': 'custody of the second capture',
  'new capture': 'case add',
};
/**
 * What: Whether a step that is not whole stops a command.
 * Why: Only the case log is part of every command; a capture concerns those
 *   that add to it.
 * Security/quality: Pure. A command that is not listed must work, so a lock on
 *   too much shows.
 */
const stops = (place: Place, name: string): boolean => place === 'case log' || STOPPED[place] === name;

/**
 * What: Shows that a text names the object with the step, and says in its own
 *   language whether something there is gone or changed.
 * Why: The JSON output keeps its fixed English words; a sentence for people
 *   must not end in them.
 * Security/quality: "mark" is the only one that is right, if just one is.
 */
function namesPlace(text: string, lang: Lang, path: string, mark?: 'gone' | 'changed'): void {
  const { start, ...marks } = AFFECTED[lang];
  const lines = text.replaceAll('\\', '/').split('\n').filter((l) => l.includes(SAYS[lang][1] as string));
  assert.equal(lines.length, 1, text);
  const place = (lines[0] as string).split(start)[1];
  assert.ok(place?.includes(path) === true, `the path comes last: ${lines[0]}`);
  const wanted = mark === undefined ? Object.values(marks) : [marks[mark]];
  assert.ok(wanted.some((m) => place.trimEnd().endsWith(m)), `it ends with ${wanted.join(' or ')}: ${place}`);
  assert.doesNotMatch(place, /: (?:changed|missing)|does not match/u);
}

/** Shows that a text says all of it, and nothing that promises a finished step (test helper). */
function saysDamaged(text: string, lang: Lang, why: string): void {
  for (const part of SAYS[lang]) assert.ok(times(text, part) >= 1, `${why}: "${part}" is said:\n${text}`);
  assert.doesNotMatch(text, NEVER, why);
}

/** The lines of the log and of the first chain; undefined if they cannot be read (test helper). */
async function readable(c: TestCase): Promise<unknown> {
  try {
    const { lines, members, store } = await ocflCase.readOcflCase(c.dir);
    return { lines: [...lines], chain: await store.chain(members[0]?.captureId as string) };
  } catch {
    return undefined;
  }
}

describe('the commands of these tests', () => {
  it('work on each case while it is whole, and after a step whose version is whole was cut short', LIMIT, async () => {
    for (const [name, args] of Object.entries(WRITING)) for (const place of PLACES) for (const whole of [true, false]) {
      const c = whole ? await (bases.get(place) as { c: TestCase }).c.copy() : (await cutCase(place, 'inventory and hash old')).c;
      const r = await said(args(c.dir));
      assert.equal(r.code, 0, `${name}, ${place}, whole: ${whole}: ${r.text}`);
    }
  });
});

for (const place of PLACES) for (const begun of KINDS) {
  describe(`a step cut short (${place}, ${begun}) whose version is not whole`, () => {
    for (const [what, harm] of Object.entries({ ...CONTENT, ...INVENTORY })) {
      // With the new inventory already at the top, only a damaged file of the
      // version is surely a step that cannot be finished.
      const named = what in CONTENT || begun === 'inventory and hash old';

      it(`is reported by the check, which promises nothing and only reads: ${what}`, LIMIT, async () => {
        const cut = await cutCase(place, begun);
        harm(cut);
        const before = contents(cut.c.dir);
        const { code, event } = await checkEvent(cut.c.dir);
        assert.deepEqual([code, event['ok'], Object.hasOwn(event, 'begunIn'), Object.hasOwn(event, 'begunStep')], [1, false, false, false], JSON.stringify(event));
        if (named) {
          const texts = event['damagedStep'] as readonly string[] | undefined;
          assert.equal(texts?.length, 1, `one text for the object: ${JSON.stringify(event)}`);
          assert.ok((texts[0] as string).replaceAll('\\', '/').includes(cut.path), `with its path: ${texts[0]}`);
        }
        for (const lang of LANGS) {
          const r = await said(['case', 'check', cut.c.dir], { lang });
          assert.equal(r.code, 1, r.text);
          assert.doesNotMatch(r.text, PASSED);
          if (named) {
            saysDamaged(r.text, lang, lang);
            assert.equal(times(r.text, SAYS[lang][1] as string), 1, `said once: ${r.text}`);
            namesPlace(r.text, lang, cut.path, what === 'a file was changed' ? 'changed' : what in CONTENT ? 'gone' : undefined);
          } else assert.doesNotMatch(r.text, NEVER);
        }
        assert.deepEqual(changed(before, contents(cut.c.dir)), [], 'the check only reads');
      });

      it(`is refused by ${place === 'case log' ? 'every command that writes' : `"${STOPPED[place]}" only`}, and never finished: ${what}`, LIMIT, async () => {
        const failures: string[] = [];
        for (const [i, [name, args]] of Object.entries(WRITING).entries()) {
          const lang = LANGS[i % LANGS.length] as Lang;
          const cut = await cutCase(place, begun);
          harm(cut);
          const [before, read] = [contents(cut.c.dir), await readable(cut.c)];
          const r = await said(args(cut.c.dir), { lang });
          const wrote = changed(before, contents(cut.c.dir));
          const lacks = named ? SAYS[lang].filter((part) => times(r.text, part) === 0) : [];
          if (!stops(place, name)) {
            if (wrote.some((f) => f.replaceAll('\\', '/').includes(cut.path)) || NEVER.test(r.text)) failures.push(`${name}: the object was changed: ${wrote.join(', ')}\n${r.text}`);
            const { code, event } = await checkEvent(cut.c.dir);
            const told = ((event['damagedStep'] ?? []) as readonly string[]).map((t) => t.replaceAll('\\', '/').includes(cut.path));
            if (r.code !== 0 || wrote.length === 0) failures.push(`${name}: must work, code ${r.code}: ${r.text}`);
            if (code !== 1 || event['ok'] !== false || Object.hasOwn(event, 'begunIn') || (named && (told.length !== 1 || told[0] !== true))) failures.push(`${name}: the check afterwards, code ${code}: ${JSON.stringify(event)}`);
            continue;
          }
          if (r.code !== 2 || wrote.length > 0 || lacks.length > 0 || NEVER.test(r.text)) failures.push(`${name} (${lang}): code ${r.code}, changed: ${wrote.join(', ')}, not said: ${lacks.join(', ')}\n${r.text}`);
          if (wrote.length === 0) assert.deepEqual(await readable(cut.c), read, `${name}: what could be read can still be read`);
        }
        assert.deepEqual(failures, []);
      });

      it(`gets the same answer from the functions behind them, and is refused by addVersion itself: ${what}`, LIMIT, async () => {
        const cut = await cutCase(place, begun);
        harm(cut);
        // Commands for other parts of the case may write, but not to this object.
        const kept = place === 'case log' ? cut.c.dir : cut.object;
        const before = contents(kept);
        const steps: Readonly<Record<string, () => Promise<unknown>>> = {
          note: () => cut.c.note(),
          custody: () => addCustodyEvent(join(cut.c.dir, basename(captures[0] as string)), { action: 'note', note: 'afterwards' }, new Date(), undefined, ocflCase.ocflRecordChainHead),
          add: () => ocflCase.importCapture(cut.c.dir, captures[2] as string, { copied: true }),
          'the look before a page is saved': () => caseOps.guardAnyCase(cut.c.dir, { env: cut.c.env }),
        };
        const reasons: Record<string, string> = {};
        if (named) for (const [name, step] of Object.entries(steps)) reasons[name] = await step().then(() => 'done', reasonOf);
        const touching: Readonly<Record<Place, readonly string[]>> = { 'case log': Object.keys(steps), 'chain of custody': ['custody'], 'capture of the case': [], 'new capture': ['add'] };
        if (named) assert.deepEqual(reasons, Object.fromEntries(Object.keys(steps).map((name) => [name, touching[place].includes(name) ? 'step-damaged' : 'done'])));
        const { id } = bases.get(place) as { id: string };
        const error = await failure(ocfl.addVersion(join(cut.c.dir, ocfl.OCFL_FOLDER), id, new Map([[place === 'case log' ? 'log/99.jsonl' : 'custody/99.json', new TextEncoder().encode('{}\n')]]), new Date(), join(cut.c.dir, ocfl.STAGING_FOLDER)), 'addVersion');
        assert.doesNotMatch(error.message, NEVER);
        assert.deepEqual(changed(before, contents(kept)), []);
      });
    }
  });
}

describe('the last whole state of a case whose newest version is not whole', () => {
  for (const [what, harm] of Object.entries({ ...CONTENT, ...INVENTORY })) {
    it(`is what commands that only read still show: ${what}`, LIMIT, async () => {
      const cut = await cutCase('case log', 'inventory and hash old');
      harm(cut);
      const before = contents(cut.c.dir);
      const { lines } = await (bases.get('case log') as { c: TestCase }).c.state();
      assert.deepEqual((await cut.c.state()).lines, lines.slice(0, -1), 'every line but the one of the step');
      const { event } = await checkEvent(cut.c.dir);
      assert.deepEqual([event['events'], event['members'], event['missing'], Object.hasOwn(event, 'restUnchecked')], [lines.length - 1, 2, [], false]);
      const proof = await said(['case', 'prove', cut.c.dir, basename(captures[0] as string)]);
      assert.equal(proof.code, 0, proof.text);
      assert.deepEqual(changed(before, contents(cut.c.dir)), []);
    });
  }
});

describe('a step cut short whose version leaves out a file of an earlier one, with hashes made to fit', () => {
  for (const begun of KINDS) {
    it(`is not finished: the next command is refused and writes nothing (${begun})`, LIMIT, async () => {
      const { c, object, head } = await cutCase('case log', begun);
      const own = join(object, head, 'inventory.json');
      const inventory = JSON.parse(readFileSync(own, 'utf8')) as OcflInventory;
      const state = inventory.versions[head]?.state as Record<string, string[]>;
      const digest = Object.keys(state).find((d) => state[d]?.includes('log/2.jsonl'));
      assert.ok(digest !== undefined, 'the version holds the line');
      delete state[digest];
      const text = `${JSON.stringify(inventory, null, 2)}\n`;
      writeFileSync(own, text);
      writeFileSync(`${own}.sha256`, sidecarText(await ocflDigest(text)));
      // The top fits the version, as after a real stop.
      if (begun === 'hash old') writeFileSync(join(object, 'inventory.json'), text);
      const before = contents(c.dir);
      const { code, event } = await checkEvent(c.dir);
      assert.deepEqual([code, Object.hasOwn(event, 'begunIn')], [1, false], JSON.stringify(event));
      const r = await said(['case', 'note', c.dir, '--note', 'afterwards']);
      assert.equal(r.code, 2, r.text);
      assert.doesNotMatch(r.text, NEVER);
      assert.deepEqual(changed(before, contents(c.dir)), []);
    });
  }
});
