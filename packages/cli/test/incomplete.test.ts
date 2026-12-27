/**
 * What: Tests that every command refuses an encrypted case with the marker
 *   ".incomplete" as unfinished and changes nothing in it, and that such a
 *   folder is no target for a new encrypted case.
 * Why: The marker is the only sign that a case was cut short while it was
 *   put in place. A command that overlooks it could sign, hand over or
 *   destroy half a case, or call it whole.
 * Security/quality: The marked case is otherwise a sound one, so only the
 *   marker can be the reason. Every byte is compared before and after. No
 *   network: the capture is refused before a browser is looked for.
 */
import './support/ownhome.ts';
import assert from 'node:assert/strict';
import { existsSync, mkdirSync, readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { after, before, describe, it } from 'node:test';
import { openCase } from '../src/casecrypt.ts';
import { CaseError } from '../src/caseformat.ts';
import { withCaseLock } from '../src/casejournal.ts';
import { inspectCase } from '../src/caseseal.ts';
import { deviceFingerprint } from '../src/device.ts';
import { type Bases, COMMANDS, each, makeBases, opening, Place, removeBases } from './support/place.ts';
import type { Report } from './support/placerun.ts';

/** Longest time for one test; each normally takes a few seconds. */
const LIMIT = { timeout: 120_000 } as const;
/** How the message names such a case. */
const UNFINISHED = { en: /unfinished/u, de: /unfertig/u } as const;

let bases: Bases;
before(async () => {
  bases = await makeBases();
}, LIMIT);
after(() => removeBases());

/** A folder with a sound encrypted case that carries the marker (test helper). */
async function marked(from: 'locked' | 'early' | 'handedOver' = 'locked'): Promise<Place> {
  const p = await Place.make('rekey', bases[from]);
  writeFileSync(join(p.original, '.incomplete'), '');
  return p;
}

/** The events of the JSON output (test helper). */
function eventsOf(r: Report): Array<{ event?: string; message?: string; ok?: boolean }> {
  return r.out.split('\n').filter((l) => l !== '').map((l) => JSON.parse(l) as { event?: string; message?: string; ok?: boolean });
}

/** The commands that read or change an encrypted case, each with what it needs to work on a sound one. */
const USES: ReadonlyArray<readonly [name: string, args: (p: Place) => string[], from?: 'early' | 'handedOver']> = [
  ['case check', (p) => ['case', 'check', p.original]],
  ['case open', (p) => ['case', 'open', p.original, p.target, ...opening]],
  ['case rekey', (p) => ['case', 'rekey', p.original, p.target, ...opening, '--new-passphrase', 'env:NP']],
  ['case reseal', (p) => ['case', 'reseal', p.original, ...opening]],
  ['case sign', (p) => ['case', 'sign', p.original, ...opening]],
  ['case destroy', (p) => ['case', 'destroy', p.original, '--confirm', (JSON.parse(readFileSync(join(p.original, 'case.json'), 'utf8')) as { caseId: string }).caseId, ...opening]],
  ['case hand-over', (p) => ['case', 'hand-over', p.original, '--to', 'Kim', ...opening]],
  ['case receive', (p) => ['case', 'receive', p.original, ...opening], 'handedOver'],
  ['case role', (p) => ['case', 'role', p.original, '--actor', 'Kim', '--role', 'examiner', ...opening]],
  ['case device add', (p) => ['case', 'device', p.original, 'add', bases.deviceFile, '--confirm', deviceFingerprint(JSON.parse(readFileSync(bases.deviceFile, 'utf8')) as Parameters<typeof deviceFingerprint>[0]), ...opening], 'early'],
  ['case device revoke', (p) => ['case', 'device', p.original, 'revoke', bases.deviceId, '--reason', 'lost', ...opening]],
  ['a capture with --case', (p) => {
    // An address of this computer where nothing listens, and no browser.
    writeFileSync(join(p.folder, 'list.txt'), 'http://127.0.0.1:9/\n');
    return ['--case', p.original, '--chrome', join(p.folder, 'no-browser'), '--no-adblock', '--no-time-sync', '--no-tdm-check', '--no-network-evidence', '--pdfa-check', 'off', join(p.folder, 'list.txt')];
  }],
];

describe('an encrypted case marked as unfinished', () => {
  for (const [name, args, from] of USES) {
    it(`is refused by "${name}", which changes nothing`, LIMIT, async () => {
      await each(['en', 'de'] as const, (lang) => lang, async (lang) => {
        const p = await marked(from);
        const given = args(p);
        const state = p.state();
        const r = await p.other(given, { lang });
        assert.notEqual(r.code, 0, 'refused');
        assert.match(r.err, UNFINISHED[lang]);
        assert.ok(r.err.includes('.incomplete') && r.err.includes(p.original), r.err);
        p.unchanged(state, 'no byte is changed and nothing new is made');
      });
    });
  }

  it('is refused by "case check" in the JSON output, too, and never called sound', LIMIT, async () => {
    const p = await marked();
    const state = p.state();
    const r = await p.other(['case', 'check', p.original], { json: true });
    assert.notEqual(r.code, 0);
    const events = eventsOf(r);
    assert.match(events.find((e) => e.event === 'error')?.message ?? '', UNFINISHED.en, r.out);
    assert.ok(!events.some((e) => e.ok === true), r.out);
    p.unchanged(state, 'no byte is changed');
  });

  it('would pass each of these commands without the marker', LIMIT, async () => {
    // So a refusal above is about the marker and not about the options. Only
    // a capture cannot, as there is no browser.
    const works = USES.filter(([name]) => name !== 'a capture with --case');
    assert.equal(works.length, USES.length - 1);
    await each(works, ([name]) => name, async (use) => {
      const [, args, from] = use;
      const p = await Place.make('rekey', bases[from ?? 'locked']);
      const r = await p.other(args(p));
      assert.equal(r.code, 0, r.err);
    });
  });
});

describe('the functions below the commands', () => {
  it('each refuse such a case themselves, and none makes a lock in it', LIMIT, async () => {
    // The commands look for the marker first; whoever calls these directly
    // must be as safe.
    const shares = opening.filter((x) => x !== '--share').map((file) => readFileSync(file, 'utf8'));
    let worked = 0;
    const uses: ReadonlyArray<readonly [string, (p: Place) => Promise<unknown>]> = [
      ['openCase', (p) => openCase(p.original, p.target, { shares })],
      ['inspectCase', (p) => inspectCase(p.original, { signature: 'must-hold' })],
      ['withCaseLock', (p) => withCaseLock(p.original, async () => void (worked += 1))],
    ];
    for (const [name, use] of uses) {
      const p = await marked();
      const state = p.state();
      await assert.rejects(use(p), (e: unknown) => e instanceof CaseError && e.reason === 'incomplete' && e.message.includes(p.original), name);
      p.unchanged(state, `${name}: nothing is changed or made, no lock either`);
      const sound = await Place.make('rekey', bases.locked);
      await use(sound);
      assert.equal(existsSync(join(sound.original, '.lock')), false, name);
    }
    assert.equal(worked, 1, 'the work is only done in the case without the marker');
  });
});

describe('a marked folder as the target of a new encrypted case', () => {
  for (const command of COMMANDS) {
    it(`is refused by "case ${command}" before any plain text is made`, LIMIT, async () => {
      // Empty but for the marker, and with a whole case next to it.
      await each((['en', 'de'] as const).flatMap((lang) => [false, true].map((full) => [lang, full] as const)), ([lang, full]) => `${lang} ${full ? 'with a case' : 'empty'}`, async ([lang, full]) => {
        const p = await Place.make(command, command === 'rekey' ? bases.locked : bases.plain);
        if (full) (await marked()).moveTo(p.target);
        else mkdirSync(p.target, { recursive: true });
        writeFileSync(join(p.target, '.incomplete'), '');
        const state = p.state();
        const r = await p.run({ lang });
        assert.notEqual(r.code, 0, 'refused');
        p.unchanged(state, 'no byte is changed and nothing new is made');
        assert.deepEqual(r.temporary.filter((n) => n.startsWith('ptp-')), [], 'no folder for plain text was ever made');
        assert.deepEqual(r.points.map((x) => x.name), [], 'no step was begun');
        if (!full) assert.match(r.err, UNFINISHED[lang]);
        assert.ok(r.err.includes(p.target), r.err);
        assert.ok(readdirSync(p.target).includes('.incomplete'));
      });
    });
  }
});
