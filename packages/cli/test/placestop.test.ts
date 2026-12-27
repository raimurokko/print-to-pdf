/**
 * What: Tests what "case init", "case encrypt" and "case rekey" leave behind
 *   when a stop signal (Ctrl+C, terminal closed, kill) comes at any step of
 *   putting the new encrypted case in place.
 * Why: On a signal the process ends at once, so what a failed run takes back
 *   step by step must go another way; and in the moment the marker goes, a
 *   stop must leave either nothing or the whole case, never something between.
 * Security/quality: Each run is a process of its own that holds at a known
 *   step, so no test depends on how fast the computer is. The whole folder of
 *   a run is compared before and after. Only processes started here are ended.
 */
import './support/ownhome.ts';
import assert from 'node:assert/strict';
import { chmodSync, mkdirSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { after, before, describe, it } from 'node:test';
import { checkSeal } from '../src/casecrypt.ts';
import { cliMessages } from '../src/messages.ts';
import { type Bases, type Command, COMMANDS, each, type Extra, type Further, lastStep, makeBases, NO_SIGNALS, Place, putNewer, removeBases, sealLines, SHARE_COUNT, type Stopped } from './support/place.ts';
import type { Report } from './support/placerun.ts';

/** Longest time for one test; each normally takes well under a minute. */
const LIMIT = { timeout: 300_000, skip: NO_SIGNALS } as const;

/** So much plain text that removing it takes far longer than a second signal needs. */
const MUCH_PLAIN_TEXT = { at: 'place-shares', act: { kind: 'fill-plain', count: 4000 } } as const;

let bases: Bases;
before(async () => {
  if (NO_SIGNALS === false) bases = await makeBases();
}, { timeout: LIMIT.timeout });
after(() => removeBases());

/** A folder for one run of a command, with a fresh copy of its original (test helper). */
const place = (command: Command): Promise<Place> => Place.make(command, command === 'rekey' ? bases.locked : bases.plain);

/** Shows that a run was stopped by Ctrl+C and left everything as it was (test helper). */
function takenBack(r: Stopped, p: Place, state: Record<string, string>, why: string): void {
  assert.deepEqual([r.code, r.signal], [130, null], `${why}: ${r.err}`);
  p.unchanged(state, why);
}

/** The original's part of a folder's state (test helper). */
const original = (state: Record<string, string>): Record<string, string> => Object.fromEntries(Object.entries(state).filter(([n]) => n.startsWith('original')));

/** Shows that the new case stays whole and that the original has no note, which is said (test helper). */
async function placed(r: Stopped, p: Place, state: Record<string, string>, lang: 'de' | 'en'): Promise<void> {
  assert.deepEqual([r.code, r.signal], [130, null], r.err);
  await p.finished(`stopped after placing, said: ${r.err}`);
  assert.deepEqual(original(p.state()), original(state), 'the original is as before');
  if (p.command !== 'rekey') return;
  assert.match(r.err, lang === 'de' ? /(?:alten? Akte|Original)/u : /(?:old case|original)/iu, 'the missing note is said');
  assert.match(r.err, lang === 'de' ? /Protokoll|Vermerk|vermerkt/u : /\blog\b|\bnote\b|record/u);
  assert.ok(!r.err.includes(cliMessages(lang).rekeyOldNotRecorded), 'not the words for an old case');
}

describe('a stop signal while a case is placed', () => {
  for (const command of COMMANDS) {
    it(`leaves nothing of "case ${command}" before the marker is gone and all of it from then on, at every step`, LIMIT, async () => {
      // A clean run tells the steps; the signal then comes during each.
      const done = await place(command);
      const report: Report = await done.run();
      assert.equal(report.code, 0, report.err);
      const last = lastStep(report, done);
      const least = readdirSync(done.target).length + 2 * SHARE_COUNT + 5;
      assert.ok(last >= least, `${last} steps, at least ${least} expected`);
      let retry: Place | undefined;
      await each(report.steps.slice(0, last), (s) => `step ${s.n} (${s.name} ${done.words(s.path)})`, async (s) => {
        const p = await place(command);
        const state = p.state();
        const r = await p.stop({ holdStep: s.n });
        if (s.n === last) return placed(r, p, state, 'en');
        takenBack(r, p, state, 'everything is as before');
        if (s.n === last - 1) retry = p;
      });
      const again = await (retry as Place).run();
      assert.equal(again.code, 0, again.err);
      await (retry as Place).finished('the next try');
    });

    it(`does the same at every point of "case ${command}"`, LIMIT, async () => {
      const done = await place(command);
      const names = (await done.run()).points.map((x) => x.name);
      for (const name of ['place-claimed', 'place-built', 'place-shares', 'place-ready', 'place-done']) assert.ok(names.includes(name), `${name} was reached`);
      await each(names, (name) => name, async (name) => {
        const p = await place(command);
        const state = p.state();
        const r = await p.stop({ holdPoint: name });
        if (name === 'place-done') return placed(r, p, state, 'en');
        if (name !== 'place-noted') return takenBack(r, p, state, 'everything is as before');
        assert.equal(r.code, 130, r.err);
        await p.finished(`stopped after the note, said: ${r.err}`);
        assert.equal(sealLines(p.original), sealLines(bases.locked) + 2, 'the note is there');
      });
    });
  }

  it('is not said to have kept the note from the original once it is there', LIMIT, async () => {
    await each(['en', 'de'] as const, (lang) => lang, async (lang) => {
      const p = await place('rekey');
      const r = await p.stop({ lang, holdPoint: 'place-noted' });
      assert.equal(r.code, 130, r.err);
      await p.finished(`stopped after the note, said: ${r.err}`);
      assert.equal(sealLines(p.original), sealLines(bases.locked) + 2, 'the note is there');
      for (const text of [r.out, r.err]) assert.doesNotMatch(p.words(text), lang === 'de' ? /fehlt|nicht im Protokoll/u : /no note|not in its log|missing/u);
    });
  });

  it('says in German, too, that the original has no note', LIMIT, async () => {
    const p = await place('rekey');
    const state = p.state();
    await placed(await p.stop({ lang: 'de', holdPoint: 'place-done' }), p, state, 'de');
  });

  /**
   * What: Shows that a run stopped after placing told where everything is:
   *   the new case, its fingerprint and the key shares, but nothing of what is
   *   in them (test helper).
   * Why: The usual output has not come yet, so this may be all the user gets.
   * Security/quality: The advice in it is followed, so it has to work.
   */
  async function told(r: Stopped, p: Place, lang: 'de' | 'en', noteMissing: boolean): Promise<void> {
    assert.deepEqual([r.code, r.signal], [130, null], r.err);
    await p.finished(`stopped after placing, said: ${r.err}`);
    const print = (await checkSeal(p.target)).signature?.fingerprint ?? '';
    assert.match(print, /^ptp-fp1-/u);
    assert.ok(r.err.includes(p.target), `the new case is named: ${r.err}`);
    assert.ok(r.err.includes(print), `its fingerprint is said: ${r.err}`);
    assert.match(r.err, lang === 'de' ? /ist fertig und bleibt/u : /is finished and stays/u);
    const shares = p.shareFiles();
    assert.equal(shares.length, SHARE_COUNT);
    for (const n of shares) {
      assert.ok(r.err.includes(join(p.shares, n)), `${n} is named: ${r.err}`);
      const inside = JSON.parse(readFileSync(join(p.shares, n), 'utf8')) as { share: string; caseKeySha256: string };
      for (const secret of [inside.share, inside.share.slice(0, 16), inside.caseKeySha256]) assert.ok(!(r.out + r.err).includes(secret), 'nothing of a key share is shown');
    }
    assert.equal((lang === 'de' ? /fehlt der Vermerk/u : /has no note/u).test(r.err), noteMissing, `the missing note is said only if it is missing: ${r.err}`);
    const rekeyed = p.command === 'rekey';
    // The other two make no note anywhere, and no earlier fingerprint is replaced.
    if (!rekeyed) assert.doesNotMatch(p.words(r.err), lang === 'de' ? /Vermerk|--replace-pin|bisherige|alte Akte/u : /\bnote\b|--replace-pin|old case|original/iu);
    else assert.match(r.err, /--replace-pin/u);
    const check = await p.other(['case', 'check', p.target, '--case-fingerprint', print, ...(rekeyed ? ['--replace-pin'] : [])]);
    assert.equal(check.code, 0, check.err);
    assert.equal((await p.other(['case', 'check', p.target])).code, 0);
  }
  /** Every command in both languages (test helper). */
  const both = COMMANDS.flatMap((command) => (['en', 'de'] as const).map((lang) => ({ command, lang })));

  it('tells after placing where the new case and the key shares are, and its fingerprint', LIMIT, async () => {
    await each([...both.map((x) => ({ ...x, at: 'place-done' })), ...both.filter((x) => x.command === 'rekey').map((x) => ({ ...x, at: 'place-noted' }))], ({ command, lang, at }) => `${command} at ${at}, ${lang}`, async ({ command, lang, at }) => {
      const p = await place(command);
      await told(await p.stop({ lang, holdPoint: at }), p, lang, command === 'rekey' && at === 'place-done');
    });
  });

  it('tells the same while and after the plain text is removed, and before the device remembers the case', LIMIT, async () => {
    await each(both.flatMap((x) => (['tidying', 'tidied', 'settings'] as const).map((holdLater) => ({ ...x, holdLater }))), ({ command, lang, holdLater }) => `${command} ${holdLater}, ${lang}`, async ({ command, lang, holdLater }) => {
      const p = await place(command);
      await told(await p.stop({ lang, holdLater, ...(holdLater === 'tidying' ? { acts: [MUCH_PLAIN_TEXT] } : {}) }), p, lang, false);
    });
  });

  it('says nothing of that before the new case is in place', LIMIT, async () => {
    const all = both.flatMap((x) => ['place-claimed', 'place-built', 'place-shares', 'place-ready', ...(x.command === 'rekey' ? ['place-locked'] : [])].map((at) => ({ ...x, at })));
    await each(all, ({ command, at, lang }) => `${command} at ${at}, ${lang}`, async ({ command, at, lang }) => {
      const p = await place(command);
      const state = p.state();
      const r = await p.stop({ lang, holdPoint: at });
      takenBack(r, p, state, at);
      assert.doesNotMatch(r.out + r.err, /ptp-fp1-|-share-\d+-of-/u);
      assert.doesNotMatch(r.err, lang === 'de' ? /ist fertig|Vermerk/u : /is finished|\bnote\b/u);
    });
  });

  it('says nothing of that once the command has ended, with a stop or without', LIMIT, async () => {
    await each(both, ({ command, lang }) => `${command} ${lang}`, async ({ command, lang }) => {
      const stopped = lang === 'de' ? /Abgebrochen|ist fertig und bleibt/u : /Stopped|is finished and stays/u;
      const late = await place(command);
      const r = await late.stop({ lang, holdLater: 'end' });
      assert.doesNotMatch(r.out + r.err, stopped);
      await late.finished(`stopped after the end, said: ${r.err}`);
      const p = await place(command);
      const usual = await p.run({ lang });
      assert.equal(usual.code, 0, usual.err);
      assert.doesNotMatch(usual.out + usual.err, stopped);
    });
  });

  it('is the same for a closed terminal and for kill', LIMIT, async () => {
    await each([['SIGTERM', 143], ['SIGHUP', 129]] as const, ([signal]) => signal, async ([signal, code]) => {
      const p = await place('rekey');
      const state = p.state();
      const r = await p.stop({ holdPoint: 'place-ready' }, signal);
      assert.equal(r.code, code, r.err);
      p.unchanged(state, signal);
    });
  });

  it('can come again and again, of any kind, while the first one is dealt with: nothing is left all the same', LIMIT, async () => {
    const follow: ReadonlyArray<readonly [first: NodeJS.Signals, code: number, further: Further]> = [
      ['SIGINT', 130, [['SIGINT', 3]]],
      ['SIGINT', 130, [['SIGTERM', 10]]],
      ['SIGINT', 130, [['SIGHUP', 10]]],
      ['SIGTERM', 143, [['SIGINT', 10]]],
      ['SIGHUP', 129, [['SIGTERM', 3], ['SIGINT', 6], ['SIGHUP', 10], ['SIGINT', 40]]],
    ];
    const all = COMMANDS.flatMap((command) => follow.map(([first, code, further]) => ({ command, first, code, further })));
    await each(all, ({ command, first, further }) => `${command}: ${first}, then ${further.map(([by, ms]) => `${by} after ${ms} ms`).join(', ')}`, async ({ command, first, code, further }) => {
      const p = await place(command);
      const state = p.state();
      const r = await p.stop({ acts: [MUCH_PLAIN_TEXT], holdPoint: 'place-shares', tellBack: true }, first, further);
      assert.ok(r.more > 0, 'a further signal came while the run was still taking back');
      assert.deepEqual([r.code, r.signal], [code, null], `the first signal decides how it ends: ${r.err}`);
      p.unchanged(state, 'no plain text, no key share, no case and no lock is left');
    });
  });

  it('takes the key shares away before the folder with the plain text, which can take long', LIMIT, async () => {
    await each(COMMANDS, (c) => c, async (command) => {
      const p = await place(command);
      const state = p.state();
      const r = await p.stop({ acts: [MUCH_PLAIN_TEXT], holdPoint: 'place-shares', tellBack: true });
      takenBack(r, p, state, command);
      const back = r.out.split('\n').filter((l) => l.startsWith('back unlinkSync ') && l.includes('-share-'));
      assert.equal(back.length, SHARE_COUNT, r.out);
      for (const line of back) assert.ok(Number(line.split(' ').at(-1)) >= MUCH_PLAIN_TEXT.act.count, `the plain text is still there: ${line}`);
    });
  });

  it('that comes while a failed run is taken back leaves everything as before, and names nothing that is gone', LIMIT, async () => {
    // The run made the folder for the key shares itself, so it goes, too.
    const first = await place('init');
    const failed = await first.run({ failPoint: 'place-ready' });
    assert.notEqual(failed.code, 0);
    const from = failed.points.find((x) => x.name === 'place-ready')?.after ?? Infinity;
    const back = failed.steps.filter((s) => s.n > from);
    assert.ok(back.length > SHARE_COUNT + readdirSync(join(bases.locked)).length, `${back.length} steps take it back`);
    await each(back, (s) => `step ${s.n} (${s.name} ${first.words(s.path)})`, async (s) => {
      const p = await place('init');
      const state = p.state();
      const r = await p.stop({ failPoint: 'place-ready', holdStep: s.n });
      takenBack(r, p, state, 'everything is as before');
      assert.doesNotMatch(r.err, /-share-\d+-of-|\.incomplete/u, 'no warning about something that is gone');
    });
  });

  it('that comes after a failed run was taken back leaves alone what someone else has changed or made since', LIMIT, async () => {
    // The run knows the rights and folders only from before; by now they are
    // someone else's. All is held right after the step that took them back.
    const dry = await place('init');
    const failed = await dry.run({ failPoint: 'place-ready' });
    const from = failed.points.find((x) => x.name === 'place-ready')?.after ?? Infinity;
    const removal = (path: string): string => failed.steps.find((s) => s.n > from && s.path === path && s.name.startsWith('rmdir'))?.name ?? assert.fail(`${dry.words(path)} was not removed`);
    const last = failed.steps.findLast((s) => s.name.startsWith('rmdir')) ?? assert.fail('no folder was removed');
    for (const [what, path] of [['the folder of the case', dry.target], ['the folder of the key shares', dry.shares]] as const) {
      const p = await place('init');
      const mine = what === 'the folder of the case' ? p.target : p.shares;
      // Made anew once the run has removed the folder above it, too.
      const above = join(path, '..');
      const r = await p.stop({ failPoint: 'place-ready', during: [{ when: 'after', step: removal(above), path: `${above.split(/[\\/]/u).at(-1) as string}$`, act: { kind: 'folder', path: mine } }], holdStep: what === 'the folder of the case' ? last.n : failed.steps.find((s) => s.n > from && s.path === above)?.n ?? 0 });
      assert.equal(r.code, 130, r.err);
      assert.deepEqual(readdirSync(mine), [], `${what} is still there, as someone else made it`);
    }
  });

  it('leaves a folder for key shares alone that went away before the run knew it and was made anew by someone else', LIMIT, async () => {
    const plan = (p: Place): Extra => ({
      during: [
        { when: 'after', step: 'mkdir', path: '[\\\\/]shares$', act: { kind: 'exchange', path: p.shares, to: join(p.folder, 'went') } },
        { when: 'before', step: 'rm', path: '\\.ptp-move-[0-9a-f-]+$', act: { kind: 'folder', path: p.shares } },
      ],
    });
    const dry = await place('init');
    const failed = await dry.run(plan(dry));
    assert.notEqual(failed.code, 0);
    const step = failed.steps.find((s) => s.name === 'rm' && s.path.includes('.ptp-move-')) ?? assert.fail('the working folder was not removed');
    const p = await place('init');
    const r = await p.stop({ ...plan(p), holdStep: step.n });
    assert.equal(r.code, 130, r.err);
    assert.deepEqual(readdirSync(p.shares), [], 'it is still there');
  });

  it('that comes after a failed run gave the folder of the key shares its rights back does not do so again', { ...LIMIT, skip: LIMIT.skip || process.platform === 'win32' }, async () => {
    const p = await place('init');
    mkdirSync(p.shares, { recursive: true });
    chmodSync(p.shares, 0o755);
    // Taking back this entry comes after that, and the run waits there.
    const entry = '[\\\\/]new[\\\\/]seal\\.jsonl$';
    const failed = await p.run({ failPoint: 'place-ready' });
    assert.equal(statSync(p.shares).mode & 0o777, 0o755, 'the rights are as before');
    const step = failed.steps.findLast((s) => s.name === 'unlink' && new RegExp(entry, 'u').test(s.path)) ?? assert.fail('the entry was not removed');
    const r = await p.stop({ failPoint: 'place-ready', during: [{ when: 'before', step: 'unlink', path: entry, act: { kind: 'rights', path: p.shares, mode: 0o710 } }], holdStep: step.n });
    assert.equal(r.code, 130, r.err);
    assert.equal(statSync(p.shares).mode & 0o777, 0o710, 'as someone else has set them since');
  });

  it('that comes while the lock of the original is made, or the note is signed right before, leaves no lock', LIMIT, async () => {
    await each([{ signalAtLock: true }, { signalSigningFrom: 'place-built' }] as const, (x) => Object.keys(x).join(), async (when) => {
      const p = await place('rekey');
      const state = p.state();
      const r = await p.stop(when);
      assert.match(r.out, 'signalAtLock' in when ? /^at lock$/mu : /^at signing$/mu, 'the signal came at that moment');
      takenBack(r, p, state, 'everything is as before, without a lock');
    });
  });

  it('does not hide what is new in the original, or that nobody looked again', LIMIT, async () => {
    const all = (['place-done', 'tidying', 'tidied'] as const).flatMap((at, i) => [undefined, 'EACCES'].map((lockFails, j) => ({ at, lockFails, lang: (i + j) % 2 === 0 ? 'en' as const : 'de' as const })));
    await each(all, ({ at, lockFails }) => `${at}, ${lockFails ?? 'locked'}`, async ({ at, lockFails, lang }) => {
      const p = await place('rekey');
      const acts = [{ at: 'place-ready', act: putNewer(bases.newer.role, p) }, ...(at === 'tidying' ? [MUCH_PLAIN_TEXT] : [])];
      const r = await p.stop({ lang, acts, ...(at === 'place-done' ? { holdPoint: at } : { holdLater: at }), ...(lockFails === undefined ? {} : { lockFails }) });
      assert.deepEqual([r.code, r.signal], [130, null], r.err);
      await p.finished(`stopped after placing, said: ${r.err}`);
      const m = cliMessages(lang);
      const print = (await checkSeal(p.original)).signature?.fingerprint ?? '';
      const [start = '', rest = ''] = m.rekeyOriginalChanged(p.original, '<detail>', print).split('<detail>');
      if (at === 'place-done') assert.ok(r.err.includes(m.rekeyNotCompared(p.original)), r.err);
      else {
        assert.ok(r.err.includes(start) && r.err.includes(rest), r.err);
        assert.match(r.err, new RegExp(`seal\\.jsonl:${sealLines(bases.locked) + 1} \\(role`, 'u'), 'what is new is named');
      }
    });
  });

  it('says that nobody looked again when it comes while the original is being compared', LIMIT, async () => {
    await each(['en', 'de'] as const, (lang) => lang, async (lang) => {
      const p = await place('rekey');
      const r = await p.stop({ lang, signalComparing: true, acts: [{ at: 'place-ready', act: putNewer(bases.newer.role, p) }] });
      assert.match(r.out, /^at comparing$/mu, 'the signal came at that moment');
      assert.equal(r.code, 130, r.err);
      await p.finished(`${lang}, said: ${r.err}`);
      assert.ok(r.err.includes(cliMessages(lang).rekeyNotCompared(p.original)), r.err);
    });
  });

  it('says that nobody looked again only while that is so, and never that the note is missing because another line follows it', LIMIT, async () => {
    const quiet = await place('rekey');
    const early = await quiet.stop({ holdPoint: 'place-done' });
    assert.ok(early.err.includes(cliMessages('en').rekeyNotCompared(quiet.original)), early.err);
    const p = await place('rekey');
    const r = await p.stop({ acts: [{ at: 'place-noted', act: { kind: 'append', path: join(p.original, 'seal.jsonl'), text: '{"a line":"of the next step"}\n' } }], holdLater: 'tidied' });
    assert.equal(r.code, 130, r.err);
    await p.finished(`stopped after the note, said: ${r.err}`);
    assert.doesNotMatch(r.err, /has no note|not compared|Do not delete/u);
  });

  it('leaves a key share that someone changed, tells the user, and keeps the target marked', LIMIT, async () => {
    await each([['init', 'en'], ['encrypt', 'de'], ['rekey', 'en'], ['rekey', 'de']] as const, (x) => x.join(' '), async ([command, lang]) => {
      const p = await place(command);
      const state = p.state();
      const r = await p.stop({ lang, acts: [{ at: 'place-shares', act: { kind: 'change-share', index: 2, text: 'changed by someone else' } }], holdPoint: 'place-ready' });
      assert.equal(r.code, 130, r.err);
      const [share, ...more] = p.shareFiles();
      assert.ok(share !== undefined && more.length === 0, `only the changed one stays: ${p.shareFiles().join(', ')}`);
      assert.ok(readFileSync(join(p.shares, share), 'utf8').endsWith('changed by someone else'));
      assert.deepEqual(readdirSync(p.target), ['.incomplete'], 'nothing but the marker');
      assert.deepEqual(readdirSync(p.temp), [], 'no plain text is left');
      assert.deepEqual(original(p.state()), original(state), 'the original is as before');
      for (const word of [share, p.target, '.incomplete']) assert.ok(r.err.includes(word), `${word} is named: ${r.err}`);
      assert.match(p.words(r.err).replaceAll(share, '<file>'), lang === 'de' ? /Teilschlüssel/u : /key share/u);
    });
  });

  it('tells of a key share that stays, too, when it comes after the run has failed, while the plain text is removed', LIMIT, async () => {
    await each(both, ({ command, lang }) => `${command}, ${lang}`, async ({ command, lang }) => {
      const p = await place(command);
      const r = await p.stop({ lang, acts: [{ at: 'place-shares', act: { kind: 'change-share', index: 2, text: 'changed by someone else' } }], failPoint: 'place-ready', holdLater: 'failed' });
      assert.equal(r.code, 130, r.err);
      const [share, ...more] = p.shareFiles();
      assert.ok(share !== undefined && more.length === 0, `only the changed one stays: ${p.shareFiles().join(', ')}`);
      assert.deepEqual(readdirSync(p.target), ['.incomplete']);
      assert.deepEqual(readdirSync(p.temp), [], 'no plain text is left');
      assert.equal(r.err.trim(), cliMessages(lang).encryptLeft({ target: p.target, left: [], beside: [join(p.shares, share)], stepFailed: false, marker: 'there' }, true));
    });
  });

  it('tells the same when a step of taking back had failed', LIMIT, async () => {
    await each(COMMANDS, (command) => command, async (command) => {
      const p = await place(command);
      const r = await p.stop({ fails: [{ step: '^(?:unlink|rm)$', path: '[\\\\/]new[\\\\/]seal\\.jsonl$' }], failPoint: 'place-ready', holdLater: 'failed' });
      assert.equal(r.code, 130, r.err);
      assert.ok(readdirSync(p.target).includes('.incomplete'), 'the target stays marked');
      for (const word of ['Stopped.', p.target, '.incomplete']) assert.ok(r.err.includes(word), `${word}: ${r.err}`);
    });
  });

  it('names the folder with the plain text when it cannot be removed, before and after the case is in place', LIMIT, async () => {
    await each(both.flatMap((x) => ['place-built', 'place-done'].map((holdPoint) => ({ ...x, holdPoint }))), ({ command, lang, holdPoint }) => `${command} at ${holdPoint}, ${lang}`, async ({ command, lang, holdPoint }) => {
      const p = await place(command);
      const r = await p.stop({ lang, holdPoint, plainStays: 'EBUSY' });
      assert.equal(r.code, 130, r.err);
      const [name, ...more] = readdirSync(p.temp);
      assert.ok(name !== undefined && more.length === 0, 'one folder is left');
      assert.ok(r.err.includes(cliMessages(lang).plainTextLeft(join(p.temp, name), 'EBUSY')), r.err);
      if (holdPoint === 'place-done') for (const n of p.shareFiles()) assert.ok(r.err.includes(join(p.shares, n)), r.err);
    });
  });

  it('that cannot be handled leaves the marker, and the case counts as unfinished', LIMIT, async () => {
    const p = await place('rekey');
    const r = await p.stop({ holdPoint: 'place-ready' }, 'SIGKILL');
    assert.equal(r.signal, 'SIGKILL');
    assert.ok(readdirSync(p.target).includes('.incomplete'), 'the marker is still there');
    assert.ok(readdirSync(p.target).includes('seal.jsonl'), 'next to the whole case');
    const check = await p.other(['case', 'check', p.target]);
    assert.notEqual(check.code, 0);
    assert.match(check.err, /unfinished/u);
  });
});
