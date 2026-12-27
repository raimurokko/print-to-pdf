/**
 * What: Tests what the commands say about a step that waits, was finished
 *   later or was dropped, in German and in English; and that a check next to
 *   another run never blames the case without a hint.
 * Why: The user must not delete the very files that make the case whole, and
 *   must take a real change seriously.
 * Security/quality: The whole wording is compared; only the reason and the
 *   names are left open, but must be there. Settings folders are the test's
 *   own, and nothing is loaded from the network.
 */
import './support/ownhome.ts';
import { bases, capture, cli, copyOf, crashed, doneOf, editJournal, forgeLine, JOURNAL, KEY_FILE, KEYS, type Kind, KINDS, linesIn, LOCK, lockOfOthers, otherBases, overlay, place, SEAL, stopsOf, strangersKey, tool, waitingCase, WORDS, writesNewSeal } from './support/journalcase.ts';
import assert from 'node:assert/strict';
import { chmodSync, existsSync, mkdirSync, readFileSync, renameSync, rmSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { before, describe, it } from 'node:test';
import { type Fault, type Plan, type Step, treeOf, watched } from './support/journalfs.ts';

type Lang = 'de' | 'en';
const LANGS: readonly Lang[] = ['de', 'en'];

/** The texts; "…" stands for a reason or names. */
const TEXTS = {
  own: {
    de: 'Der Schritt ist noch nicht fertig (Grund: …). Bitte löschen Sie nichts, auch nicht seal.pending.json. Sorgen Sie für freien Platz und Schreibrechte und starten Sie dann case check. Das beendet den Schritt, wenn es möglich ist. Ist danach kein Schritt mehr offen und nichts geändert, wiederholen Sie den Befehl.',
    en: 'The step is not finished yet (reason: …). Please delete nothing, not even seal.pending.json. Make sure there is free space and that you can write there, then run case check. It finishes the step if possible. If no step is left open after that and nothing has changed, run the command again.',
  },
  waits: {
    de: 'Das Journal seal.pending.json gehört zu einem Schritt, der sich gerade nicht beenden lässt (Grund: …).',
    en: 'The journal seal.pending.json belongs to a step that cannot be finished right now (reason: …).',
  },
  names: {
    de: 'Diese Dateien nennt es, bitte nicht löschen: … Prüfen Sie Platz und Rechte; ein nur lesbares Laufwerk kopieren Sie zuerst. In einem abgeglichenen Ordner warten Sie, bis der Abgleich fertig ist. Starten Sie dann case check. Legen Sie bis dahin keine Sicherung zurück. Meldet case check danach noch eine Veränderung, nehmen Sie sie ernst.',
    en: 'It names these files, please do not delete them: … Check free space and permissions; copy a read-only drive first. In a synced folder, wait until syncing is done. Then run case check. Until then, do not put back a backup. If case check still reports a change after that, take it seriously.',
  },
  blocksNothing: { de: 'Es sperrt nichts.', en: 'It blocks nothing.' },
  blocks: { de: 'Bis dahin nimmt die Akte nichts Neues an.', en: 'Until then the case accepts nothing new.' },
  keyWaits: {
    de: 'Die Akte ist heil. Beenden Sie aber zuerst diesen Schritt, bevor Sie etwas erfassen oder case reseal oder case destroy starten. Sonst meldet die Akte einen entfernten Signaturschlüssel und nimmt nichts mehr an, bis jemand mit Passphrase oder Teilen case sign --add-signing-key wiederholt. Nach case destroy geht das nicht mehr.',
    en: 'The case is whole. But finish this step first, before you capture anything or run case reseal or case destroy. Otherwise the case reports a removed signing key and accepts nothing more until someone with the passphrase or the shares runs case sign --add-signing-key again. After case destroy that is no longer possible.',
  },
  /** The start of an older, weaker wording, which must not come back. */
  keyWaitsWeakly: { de: 'Erfassen Sie aber möglichst nichts', en: 'If you can, do not capture anything' },
  keyRemoved: {
    de: 'Vermutlich kam nach dem abgebrochenen Nachrüsten eine Erfassung oder ein anderer Schritt dazu. Dann wiederholt jemand mit Passphrase oder Teilen case sign --add-signing-key. Lehnt der Befehl ab, nehmen Sie die Meldung ernst.',
    en: 'A capture or another step was probably added after adding the signing key was cut short. In that case, someone with the passphrase or the shares runs case sign --add-signing-key again. If the command refuses, take the message seriously.',
  },
  resealAgain: { de: 'Kommt die Datei nicht mehr, wiederholen Sie case reseal.', en: 'If the file will not come back, run case reseal again.' },
  keyAgain: { de: 'Kommt die Datei nicht mehr, wiederholen Sie case sign --add-signing-key.', en: 'If the file will not come back, run case sign --add-signing-key again.' },
  otherRun: { de: 'Ein anderer Lauf arbeitet gerade an der Akte. Die Akte ist heil.', en: 'Another run is working on the case right now. The case is whole.' },
  whole: { de: 'Die Akte ist heil.', en: 'The case is whole.' },
  noRights: { de: 'keine Rechte für diese Datei oder diesen Ordner', en: 'no permission for this file or folder' },
  noWriting: { de: 'keine Schreibrechte', en: 'no permission to write' },
  deleteNothing: { de: 'Bitte löschen Sie nichts.', en: 'Please delete nothing.' },
  locked: {
    de: 'Ein anderer Lauf arbeitet gerade an der Akte. Dieses Ergebnis ist vorläufig; bitte prüfen Sie später noch einmal. Eine liegen gebliebene Sperre läuft nach spätestens 15 Minuten ab.',
    en: 'Another run is working on the case. This result is preliminary; please check again later. A lock left behind expires after 15 minutes at the latest.',
  },
  replaced: {
    de: 'Beim Beenden ersetzt: … Diese Datei fehlte oder war anders als im Siegel. Können Sie das nicht erklären, nehmen Sie es ernst.',
    en: 'Replaced while finishing: … This file was missing or differed from the seal. If you cannot explain this, take it seriously.',
  },
  notConfirmed: {
    de: 'Der Fingerabdruck aus case check ist noch nicht bestätigt. Starten Sie case sign mit Ihrer Passphrase oder Ihren Teilen und notieren Sie erst den Fingerabdruck, den dieser Befehl zeigt.',
    en: 'The fingerprint shown by case check is not confirmed yet. Run case sign with your passphrase or shares, and note only the fingerprint that command shows.',
  },
  changedMeanwhile: { de: 'Die Akte wurde inzwischen verändert', en: 'The case was changed in the meantime' },
} as const;

/** What is said once a step was finished later. */
const FINISHED: Readonly<Record<Lang, RegExp>> = { de: /zu Ende geführt/u, en: /has now been finished/u };

/** An output with single spaces and without the signs that mark commands, so only the words count. */
const plain = (text: string): string => text.replaceAll('`', '').replace(/\s+/gu, ' ');

/** The pattern of a text; what stands for "…" must be at least one sign, and comes in a group. */
const pattern = (text: string): RegExp => new RegExp(text.split('…').map((t) => t.replace(/[.*+?^${}()|[\]\\]/gu, '\\$&')).join('(\\S.*?)'), 'u');

/** The output has the text; gives back what stands for its first "…". */
function says(output: string, text: Readonly<Record<Lang, string>>, lang: Lang): string {
  const m = pattern(text[lang]).exec(plain(output));
  assert.ok(m !== null, `${lang}: "${text[lang].slice(0, 60)}" is missing in:\n${output}`);
  return m[1] ?? '';
}

/** The output does not have the text, in neither language. */
function saysNot(output: string, text: Readonly<Record<Lang, string>>): void {
  for (const lang of LANGS) assert.doesNotMatch(plain(output), pattern(text[lang]));
}

/** The user is not told to move the journal: a sentence that speaks of moving says not to. */
function noAdviceToMove(output: string): void {
  for (const sentence of plain(output).split(/(?<=[.!?:;]) /u)) {
    if (/verschieb/iu.test(sentence)) assert.match(sentence, /\b(?:nicht|nie|kein\w*)\b/iu, sentence);
    if (/\bmov(?:e|ing)\b/iu.test(sentence)) assert.match(sentence, /\b(?:not|never|no)\b|n't/iu, sentence);
  }
}

/** A waiting case in which the first staged file is missing, so it cannot be finished. */
async function stuck(kind: Kind, placed = 0): Promise<{ dir: string; staged: string[] }> {
  const { dir, done } = await waitingCase(kind, placed);
  const open = done.journal.moves.slice(placed).map((m) => m.from);
  rmSync(join(dir, open[0] as string));
  return { dir, staged: open };
}

/** The arguments of a capture that gets as far as the browser, which is not there. */
function captureArgs(dir: string): string[] {
  const folder = place('capture');
  mkdirSync(folder);
  writeFileSync(join(folder, 'list.txt'), 'http://127.0.0.1:9/\n');
  return ['--case', dir, '--chrome', join(folder, 'no-browser'), '--no-adblock', '--no-time-sync', '--no-tdm-check', '--no-network-evidence', '--pdfa-check', 'off', join(folder, 'list.txt')];
}

const opening = ['--key-file', KEY_FILE];
/** The record of a device that can be added to a case. */
const DEVICE = await (async () => {
  const { createDevice, deviceFingerprint } = await import('../src/device.ts');
  const record = await createDevice('passphrase of the device 123', { PRINT_TO_PDF_CONFIG_DIR: place('device') });
  const file = place('device.json');
  writeFileSync(file, JSON.stringify(record));
  return { file, fingerprint: deviceFingerprint(record) };
})();
/** Every command that must tell of a waiting step. */
const COMMANDS: ReadonlyArray<readonly [name: string, args: (dir: string) => string[]]> = [
  ['case check', (dir) => ['case', 'check', dir]],
  ['a capture', captureArgs],
  ['case open', (dir) => ['case', 'open', dir, place('opened'), ...opening]],
  ['case sign', (dir) => ['case', 'sign', dir, ...opening]],
  ['case reseal', (dir) => ['case', 'reseal', dir, ...opening]],
  ['case rekey', (dir) => ['case', 'rekey', dir, place('rekeyed'), ...opening, '--new-passphrase', 'env:NEW_PASS']],
  ['case hand-over', (dir) => ['case', 'hand-over', dir, '--to', 'Kim', ...opening]],
  ['case receive', (dir) => ['case', 'receive', dir, ...opening]],
  ['case role', (dir) => ['case', 'role', dir, '--actor', 'Kim', '--role', 'examiner', ...opening]],
  ['case device', (dir) => ['case', 'device', dir, 'add', DEVICE.file, '--confirm', DEVICE.fingerprint, ...opening]],
  ['case destroy', (dir) => ['case', 'destroy', dir, '--confirm', bases.caseId, ...opening]],
];
process.env['NEW_PASS'] = 'burst swarm slender curve ability various';

describe('what is said about a step that waits', () => {
  for (const [name, args] of COMMANDS) {
    it(`"${name}" names the journal and its files before it does its own work`, async () => {
      for (const lang of LANGS) {
        const { dir, staged } = await stuck('reseal');
        const before = treeOf(dir);
        let unchanged: boolean | undefined;
        const r = await cli(args(dir), lang, (t) => {
          if (unchanged === undefined && t.includes(JOURNAL)) unchanged = JSON.stringify([...treeOf(dir)]) === JSON.stringify([...before]);
        });
        says(r.text, TEXTS.waits, lang);
        says(r.text, TEXTS.blocksNothing, lang);
        const named = says(r.text, TEXTS.names, lang);
        for (const file of staged) assert.ok(named.includes(file), `${file} is named`);
        saysNot(r.text, TEXTS.keyWaits);
        assert.equal(unchanged, true, 'said before anything is written');
        if (name === 'case check') assert.equal(r.code, 0, r.text);
      }
    });

    it(`"${name}" says that a new signing key is not confirmed yet`, async () => {
      for (const lang of LANGS) {
        const { dir } = await waitingCase('upgrade');
        const r = await cli(args(dir), lang);
        says(r.text, TEXTS.notConfirmed, lang);
        assert.ok(!existsSync(join(dir, JOURNAL)), 'the step was finished');
      }
    });
  }

  for (const [name, args] of COMMANDS) {
    it(`"${name}" says that a step was finished, and which file it replaced`, async () => {
      const { journal } = await doneOf('reseal');
      const [first, second] = journal.moves.map((m) => m.to) as [string, string];
      for (const lang of LANGS) {
        const { dir } = await waitingCase('reseal');
        writeFileSync(join(dir, first), 'changed by someone');
        const { text } = await cli(args(dir), lang);
        assert.match(text, FINISHED[lang]);
        const named = says(text, TEXTS.replaced, lang);
        assert.ok(named.includes(first) && !named.includes(second), named);
      }
    });
  }

  it('a new signing key that waits has its own hint for a check and a capture', async () => {
    for (const [name, args] of COMMANDS.slice(0, 2)) {
      for (const lang of LANGS) {
        const { dir } = await stuck('upgrade');
        const before = treeOf(dir);
        let unchanged: boolean | undefined;
        const r = await cli(args(dir), lang, (t) => {
          if (unchanged === undefined && plain(t).includes(TEXTS.keyWaits[lang].slice(0, 40))) unchanged = JSON.stringify([...treeOf(dir)]) === JSON.stringify([...before]);
        });
        says(r.text, TEXTS.waits, lang);
        says(r.text, TEXTS.keyWaits, lang);
        says(r.text, TEXTS.names, lang);
        saysNot(r.text, TEXTS.keyWaitsWeakly);
        saysNot(r.text, TEXTS.blocksNothing);
        assert.equal(unchanged, true, `${name}: said before anything is written`);
        if (name === 'case check') assert.equal(r.code, 0, r.text);
      }
    }
  });

  it('a case that is half changed accepts nothing new, and the check says so', async () => {
    for (const lang of LANGS) {
      const { dir } = await waitingCase('reseal', 1);
      const { journal } = await doneOf('reseal');
      rmSync(join(dir, (journal.moves[1] as { from: string }).from));
      const r = await cli(['case', 'check', dir], lang);
      assert.equal(r.code, 1);
      says(r.text, TEXTS.waits, lang);
      says(r.text, TEXTS.blocks, lang);
      says(r.text, TEXTS.names, lang);
      saysNot(r.text, TEXTS.blocksNothing);
      noAdviceToMove(r.text);
      assert.ok(r.text.includes((journal.moves[0] as { to: string }).to), 'the file that does not fit is named');
    }
  });

  it('a journal that is no JSON must not be moved', async () => {
    for (const lang of LANGS) {
      for (const placed of [0, 1]) {
        const { dir } = await waitingCase('reseal', placed);
        writeFileSync(join(dir, JOURNAL), '{"schema":"print-to-pdf/case-pend');
        const r = await cli(['case', 'check', dir], lang);
        assert.equal(r.code, placed === 0 ? 0 : 1, r.text);
        const hint = plain(r.text);
        assert.ok(hint.includes(JOURNAL), r.text);
        assert.match(hint, lang === 'de' ? /Abgleich/u : /sync/iu);
        assert.match(hint, /case check/u);
        noAdviceToMove(r.text);
        assert.ok(existsSync(join(dir, JOURNAL)));
      }
    }
  });

  it('a folder under its name must not be moved while the case is not whole', async () => {
    for (const lang of LANGS) {
      const dir = copyOf(bases.dirs.reseal);
      const { journal } = await doneOf('reseal');
      mkdirSync(join(dir, JOURNAL));
      const file = (journal.moves[0] as { to: string }).to;
      writeFileSync(join(dir, file), 'changed');
      const r = await cli(['case', 'check', dir], lang);
      assert.equal(r.code, 1);
      assert.ok(r.text.includes(file), 'the changed file is named');
      assert.ok(r.text.includes(JOURNAL), 'the folder is named');
      noAdviceToMove(r.text);
    }
  });

  it('the run that began the step says that it waits, and why', async () => {
    const { journal } = await doneOf('reseal');
    const targets = journal.moves.map((m) => m.to);
    for (const lang of LANGS) {
      for (const [kind, args] of [['reseal', ['case', 'reseal']], ['upgrade', ['case', 'sign']]] as const) {
        const dir = copyOf(bases.dirs[kind]);
        const ended = await watched(dir, { fault: (s) => (writesNewSeal(s) ? { at: 'empty', code: 'ENOSPC' } : undefined) }, () => cli([...args, dir, ...opening, ...(kind === 'upgrade' ? ['--add-signing-key'] : [])], lang));
        assert.notEqual(ended.value?.code, 0);
        assert.match(says(ended.value?.text ?? '', TEXTS.own, lang), /ENOSPC/u);
      }
      const dir = copyOf(bases.dirs.reseal);
      let came = false;
      const ended = await watched(dir, { after: (s) => {
        if (came || s.op !== 'rename' || s.to !== targets[targets.length - 1]) return;
        came = true;
        const lines = linesIn(dir);
        writeFileSync(join(dir, SEAL), `${[...lines, forgeLine(lines, {})].join('\n')}\n`);
      } }, () => cli(['case', 'reseal', dir, ...opening], lang));
      assert.ok(came);
      assert.notEqual(ended.value?.code, 0);
      assert.equal(says(ended.value?.text ?? '', TEXTS.own, lang), TEXTS.changedMeanwhile[lang]);
    }
  });
});

describe('what is said about a step that was finished or dropped later', () => {
  it('a file that was changed before is named, whatever the check then finds', async () => {
    const { journal, seq } = await doneOf('reseal');
    const [first, second] = journal.moves as unknown as [{ from: string; to: string }, { from: string; to: string }];
    for (const lang of LANGS) {
      for (const harm of ['changed', 'missing'] as const) {
        const { dir } = await waitingCase('reseal');
        if (harm === 'changed') writeFileSync(join(dir, first.to), 'changed by someone');
        else rmSync(join(dir, first.to));
        const r = await cli(['case', 'check', dir], lang);
        assert.equal(r.code, 0, r.text);
        const named = says(r.text, TEXTS.replaced, lang);
        assert.ok(named.includes(first.to), named);
        assert.ok(!named.includes(second.to), 'only the one that was changed');
      }
      const { dir: sound } = await waitingCase('reseal', 1);
      saysNot((await cli(['case', 'check', sound], lang)).text, TEXTS.replaced);
    }
    // With any other journal the check names the file, and nothing is replaced.
    const spoils: ReadonlyArray<readonly [what: string, spoil: (dir: string) => void]> = [
      ['a folder in place of the signature', (dir) => {
        rmSync(join(dir, `signatures/${seq}.json`));
        mkdirSync(join(dir, `signatures/${seq}.json`));
      }],
      ['no signature', (dir) => rmSync(join(dir, `signatures/${seq}.json`))],
      ['no other staged file', (dir) => rmSync(join(dir, second.from))],
      ['a journal cut off', (dir) => writeFileSync(join(dir, JOURNAL), '{"schema"')],
      ['a journal in another form', (dir) => editJournal(dir, (j) => ({ ...j, moves: 'none' }))],
      ['a folder in place of the journal', (dir) => {
        rmSync(join(dir, JOURNAL));
        mkdirSync(join(dir, JOURNAL));
      }],
    ];
    for (const [what, spoil] of spoils) {
      const { dir } = await waitingCase('reseal');
      writeFileSync(join(dir, first.to), 'changed by someone');
      spoil(dir);
      const r = await cli(['case', 'check', dir]);
      assert.equal(r.code, 1, what);
      assert.ok(r.text.includes(`${first.to}: missing or changed`), `${what}:\n${r.text}`);
      saysNot(r.text, TEXTS.replaced);
    }
  });

  it('"was signed" is only said of a signed case, and a dropped journal is not called unsigned', async () => {
    for (const lang of LANGS) {
      const signed = /war signiert|was signed/u;
      const texts = { reseal: '', unsigned: '' };
      for (const kind of ['reseal', 'unsigned'] as const) {
        const { dir } = await waitingCase(kind);
        texts[kind] = (await cli(['case', 'check', dir], lang)).text;
        assert.match(texts[kind], FINISHED[lang]);
      }
      assert.match(texts.reseal, signed);
      assert.doesNotMatch(texts.unsigned, signed);
      const { dir } = await waitingCase('unsigned');
      editJournal(dir, (j) => ({ ...j, moves: 'none' }));
      const dropped = (await cli(['case', 'check', dir], lang)).text;
      assert.match(dropped, lang === 'de' ? /verworfen/u : /dropped/u);
      assert.doesNotMatch(dropped, /oder war nicht signiert|or was not signed/u);
    }
  });

  it('a new signing key of a stranger is called not confirmed, and "case sign" refuses it', async () => {
    for (const lang of LANGS) {
      for (const envelope of [undefined, 'not readable']) {
        const dir = copyOf(bases.dirs.upgrade);
        await strangersKey(dir, envelope === undefined ? {} : { envelope });
        const r = await cli(['case', 'check', dir], lang);
        assert.ok(!existsSync(join(dir, JOURNAL)), 'nothing but the case\'s own key can tell, so it is finished');
        says(r.text, TEXTS.notConfirmed, lang);
        await assert.rejects(tool.signCase(dir, KEYS), { reason: 'signing-key-swapped' }, envelope ?? 'an envelope the case key does not open');
        assert.notEqual((await cli(['case', 'sign', dir, ...opening], lang)).code, 0);
      }
    }
  });
});

describe('a check next to another run', () => {
  it('that reads the seal just before the step ends looks again and finds the case whole', async () => {
    for (const kind of ['reseal', 'unsigned'] as const) {
      const { done, journal } = await doneOf(kind);
      const dir = copyOf(bases.dirs[kind]);
      let sealRead = false;
      let ended = false;
      const r = await watched(dir, {
        before: (s) => {
          if (ended || !sealRead || s.path !== (journal.moves[0] as { to: string }).to) return;
          ended = true;
          overlay(done, dir);
        },
        after: (s) => void (sealRead ||= s.path === SEAL),
      }, () => cli(['case', 'check', dir]));
      assert.ok(ended, 'the step ended between the seal and the envelopes');
      assert.equal(r.value?.code, 0, r.value?.text);
      assert.doesNotMatch(r.value?.text ?? '', /missing or changed/u);
    }
  });

  it('waits for it, and is right once it has ended', async () => {
    const { dir, done } = await waitingCase('reseal', 1);
    lockOfOthers(dir);
    const timer = setTimeout(() => {
      overlay(done.done, dir);
      for (const name of [...done.journal.moves.map((m) => m.from), JOURNAL, LOCK]) rmSync(join(dir, name), { force: true });
    }, 700);
    try {
      const r = await cli(['case', 'check', dir]);
      assert.equal(r.code, 0, r.text);
      assert.doesNotMatch(r.text, /missing or changed/u);
      saysNot(r.text, TEXTS.locked);
    } finally {
      clearTimeout(timer);
    }
  });

  it('is no reason to wait while the case is whole', async () => {
    const dir = copyOf(bases.dirs.reseal);
    lockOfOthers(dir);
    const from = performance.now();
    assert.equal((await cli(['case', 'check', dir])).code, 0);
    assert.ok(performance.now() - from < 4_000, 'it does not wait for the lock');
  });

  it('that does not end is told of after some seconds, and the change is named all the same', { timeout: 30_000 }, async () => {
    const { journal } = await doneOf('reseal');
    const file = (journal.moves[0] as { to: string }).to;
    // Side by side, as each of them waits for the lock.
    await Promise.all(LANGS.flatMap((lang) => (['half done', 'changed', 'a new key waits, and changed'] as const).map(async (what) => {
      const dir = what === 'changed' ? copyOf(bases.dirs.reseal) : what === 'half done' ? (await waitingCase('reseal', 1)).dir : (await stuck('upgrade')).dir;
      if (what !== 'half done') writeFileSync(join(dir, file), 'changed by someone');
      lockOfOthers(dir);
      const from = performance.now();
      const r = await cli(['case', 'check', dir], lang);
      const seconds = (performance.now() - from) / 1000;
      assert.equal(r.code, 1, `${what}: ${r.text}`);
      assert.ok(r.text.includes(file), `${what}: the file is named`);
      says(r.text, TEXTS.locked, lang);
      if (what !== 'changed') {
        says(r.text, TEXTS.waits, lang);
        says(r.text, TEXTS.names, lang);
      }
      for (const text of [TEXTS.otherRun, TEXTS.whole, TEXTS.keyWaits]) saysNot(r.text, text);
      assert.ok(seconds < 15, `it waits at most five seconds, not ${seconds}`);
      assert.ok(existsSync(join(dir, LOCK)), 'the lock of the other run stays');
    })));
  });
});

// Side by side, as each of them waits for the lock; the languages take turns.
describe('another run that does not end', { concurrency: true }, () => {
  for (const [i, [name, args]] of COMMANDS.slice(1).entries()) {
    it(`"${name}" says that what it found is preliminary`, { timeout: 60_000 }, async () => {
      const lang = LANGS[i % 2] as Lang;
      const { dir } = await waitingCase('reseal', 1);
      lockOfOthers(dir);
      const before = readFileSync(join(dir, SEAL), 'utf8');
      const r = await cli(args(dir), lang);
      assert.notEqual(r.code, 0, r.text);
      says(r.text, TEXTS.locked, lang);
      assert.equal(readFileSync(join(dir, SEAL), 'utf8'), before, 'nothing new came in');
    });
  }
});

/**
 * What: A case in which adding a signing key was cut short, a staged file is
 *   missing, and a capture came in afterwards.
 * Why: This is the harmless way to a "removed" signing key.
 * Security/quality: Asserts the finding itself, so no test passes on a case
 *   in another state.
 */
async function keyThenCapture(): Promise<string> {
  const { dir } = await stuck('upgrade');
  await tool.appendToEncryptedCase(dir, await capture(5), {});
  assert.equal((await tool.checkSeal(dir)).signature?.problem, 'signing-removed');
  return dir;
}

/** Changes one file the seal covers. */
const damage = (dir: string): void => writeFileSync(join(dir, 'info.age'), 'changed by someone');

/** Lets every step that fits fail with this code. */
const failing = (code: string, which: (s: Step) => boolean): Plan => ({ fault: (s): Fault | undefined => (which(s) ? { at: s.kind === 'data' ? 'empty' : 'before', code } : undefined) });

/** The advice to repeat a step whose file is missing. */
const AGAIN = { reseal: TEXTS.resealAgain, unsigned: TEXTS.resealAgain, upgrade: TEXTS.keyAgain } as const;
/** The command that repeats a step. */
const repeat = (kind: Kind, dir: string): string[] => (kind === 'upgrade' ? ['case', 'sign', dir, '--add-signing-key', ...opening] : ['case', 'reseal', dir, ...opening]);

/**
 * What: Tests the explanation for a "removed" signing key after adding one was
 *   cut short.
 * Why: The finding is true but has a harmless cause here, and a way out.
 * Security/quality: A thief of the key must not get the same excuse, so each
 *   other cause is tested to come without it.
 */
describe('a removed signing key after adding one was cut short', () => {
  for (const [name, args] of COMMANDS) {
    it(`"${name}" explains it`, async () => {
      for (const lang of LANGS) {
        const r = await cli(args(await keyThenCapture()), lang);
        // Opening only reads, so it goes on with a warning.
        if (name !== 'case open') assert.notEqual(r.code, 0, r.text);
        says(r.text, TEXTS.waits, lang);
        says(r.text, TEXTS.names, lang);
        says(r.text, TEXTS.keyRemoved, lang);
        for (const text of [TEXTS.keyWaits, TEXTS.keyAgain, TEXTS.whole]) saysNot(r.text, text);
      }
    });
  }

  it('is put right by the command it names', async () => {
    const dir = await keyThenCapture();
    const signed = await cli(repeat('upgrade', dir));
    assert.equal(signed.code, 0, signed.text);
    assert.ok(!existsSync(join(dir, JOURNAL)), 'the journal is gone');
    const r = await cli(['case', 'check', dir]);
    assert.equal(r.code, 0, r.text);
    saysNot(r.text, TEXTS.keyRemoved);
  });

  /** States in which the explanation would be wrong; each proves that it is what it is called. */
  const OTHERS: ReadonlyArray<readonly [what: string, make: () => Promise<{ dir: string; settings?: string; finds?: RegExp }>, code: 0 | 1]> = [
    ['a destroyed case', async () => {
      const { dir } = await stuck('upgrade');
      await tool.destroyCase(dir, KEYS, { confirm: bases.caseId });
      const seal = await tool.checkSeal(dir);
      assert.ok(seal.destroyed !== undefined);
      assert.equal(seal.signature?.problem, 'signing-removed');
      return { dir };
    }, 1],
    ['a case in which something else was changed, too', async () => {
      const dir = await keyThenCapture();
      damage(dir);
      return { dir, finds: /info\.age/u };
    }, 1],
    ['a case with a broken time stamp, too', async () => {
      const dir = await keyThenCapture();
      mkdirSync(join(dir, 'seal-stamps'), { recursive: true });
      writeFileSync(join(dir, 'seal-stamps', '1.tsr'), 'nonsense');
      // The signature is still looked at, and the case would fail without that finding as well.
      const seal = await tool.checkSeal(dir);
      assert.equal(seal.signature?.problem, 'signing-removed');
      assert.equal(seal.structuralOk, false);
      assert.equal(seal.stamps?.invalid, 1);
      return { dir };
    }, 1],
    ['a case that names its key but has no signature', async () => {
      const { dir, done } = await waitingCase('upgrade');
      const info = done.journal.moves.find((m) => m.to === 'case.json');
      assert.ok(info !== undefined);
      renameSync(join(dir, info.from), join(dir, info.to));
      rmSync(join(dir, `signatures/${done.seq}.json`));
      // Nothing but the signature is wrong, or the check would not get as far as that.
      const seal = await tool.checkSeal(dir);
      assert.equal(seal.structuralOk, true);
      assert.equal(seal.signature?.problem, 'signatures-missing');
      return { dir, finds: /has a signing key but no signature|hat einen Signaturschlüssel, aber keine Signatur/u };
    }, 1],
    ['a case that was rolled back', async () => {
      const settings = place('settings');
      const dir = copyOf(bases.dirs.upgrade);
      assert.equal((await cli(repeat('upgrade', dir), 'en', undefined, settings)).code, 0);
      for (const n of [6, 7]) await tool.appendToEncryptedCase(dir, await capture(n), {});
      assert.equal((await cli(['case', 'sign', dir, ...opening], 'en', undefined, settings)).code, 0);
      rmSync(dir, { recursive: true });
      renameSync(await keyThenCapture(), dir);
      return { dir, settings, finds: /rolled back|zurückgedreht/u };
    }, 1],
    ['another case at the same place', async () => {
      const others = await otherBases();
      const settings = place('settings');
      const key = place('other.key');
      writeFileSync(key, others.caseKey);
      const dir = copyOf(others.dirs.upgrade);
      assert.equal((await cli(['case', 'sign', dir, '--add-signing-key', '--key-file', key], 'en', undefined, settings)).code, 0);
      rmSync(dir, { recursive: true });
      renameSync(await keyThenCapture(), dir);
      return { dir, settings, finds: /--case-fingerprint/u };
    }, 1],
    ['a reseal that waits', async () => {
      const { dir } = await stuck('reseal');
      const info = JSON.parse(readFileSync(join(dir, 'case.json'), 'utf8')) as { encrypted: Record<string, unknown> };
      delete info.encrypted['signing'];
      writeFileSync(join(dir, 'case.json'), JSON.stringify(info));
      assert.equal((await tool.checkSeal(dir)).signature?.problem, 'signing-removed');
      return { dir };
    }, 1],
    ['a whole case', () => stuck('upgrade'), 0],
    ['a key half added, with another finding', async () => {
      const { dir } = await stuck('upgrade', 3);
      const seal = await tool.checkSeal(dir);
      assert.equal(seal.ok, false);
      assert.notEqual(seal.signature?.problem, 'signing-removed');
      return { dir };
    }, 1],
  ];
  for (const [what, make, code] of OTHERS) {
    it(`is not explained away in ${what}`, async () => {
      const { dir, settings, finds } = await make();
      for (const lang of LANGS) {
        const r = await cli(['case', 'check', dir], lang, undefined, settings);
        assert.equal(r.code, code, r.text);
        assert.ok(r.text.includes(JOURNAL), 'the waiting step is told of');
        if (finds !== undefined) assert.match(r.text, finds);
        saysNot(r.text, TEXTS.keyRemoved);
      }
    });
  }
});

/**
 * What: Tests when the user is told to finish adding a signing key first.
 * Why: Any other step in between makes the case report a removed key.
 * Security/quality: The sentence calls the case whole, so it must never come
 *   for one that is not.
 */
describe('the order to finish adding a signing key first', () => {
  for (const [i, [name, args]] of COMMANDS.slice(2).entries()) {
    it(`comes from "${name}", too`, async () => {
      const lang = LANGS[i % 2] as Lang;
      const r = await cli(args((await stuck('upgrade')).dir), lang);
      says(r.text, TEXTS.keyWaits, lang);
      saysNot(r.text, TEXTS.keyWaitsWeakly);
    });
  }

  it('does not come for a reseal, nor for a case that is not whole', async () => {
    const damaged = await stuck('upgrade');
    damage(damaged.dir);
    const states = [[(await stuck('reseal')).dir, 0], [(await stuck('unsigned')).dir, 0], [(await stuck('upgrade', 3)).dir, 1], [damaged.dir, 1]] as const;
    for (const [dir, code] of states) {
      for (const lang of LANGS) {
        const r = await cli(['case', 'check', dir], lang);
        assert.equal(r.code, code, r.text);
        says(r.text, TEXTS.waits, lang);
        saysNot(r.text, TEXTS.keyWaits);
        saysNot(r.text, TEXTS.keyWaitsWeakly);
      }
    }
  });
});

/**
 * What: Tests the advice to repeat a step whose staged file is missing.
 * Why: Without it, a file that is lost for good would leave the hint for ever.
 * Security/quality: The advice is followed for real; for a case that is not
 *   whole, or for a reason that passes, it must not come.
 */
describe('the advice to repeat a step whose file is missing', () => {
  for (const kind of KINDS) {
    it(`${WORDS[kind]}: names the right command, and that command ends the matter`, async () => {
      for (const lang of LANGS) {
        const { dir } = await stuck(kind);
        const r = await cli(['case', 'check', dir], lang);
        assert.equal(r.code, 0, r.text);
        says(r.text, AGAIN[kind], lang);
        saysNot(r.text, kind === 'upgrade' ? TEXTS.resealAgain : TEXTS.keyAgain);
        const again = await cli(repeat(kind, dir), lang);
        assert.equal(again.code, 0, again.text);
        assert.ok(!existsSync(join(dir, JOURNAL)), 'the journal is gone');
        const after = await cli(['case', 'check', dir], lang);
        assert.equal(after.code, 0, after.text);
        assert.ok(!after.text.includes(JOURNAL), after.text);
        saysNot(after.text, AGAIN[kind]);
      }
    });

    it(`${WORDS[kind]}: does not come for another reason, nor for a case that is not whole`, async () => {
      const waiting = async (): Promise<string> => (await waitingCase(kind)).dir;
      const missing = async (then: (dir: string) => void, placed = 0): Promise<string> => {
        const { dir } = await stuck(kind, placed);
        then(dir);
        return dir;
      };
      const states: ReadonlyArray<readonly [what: string, make: () => Promise<string>, plan: Plan, code: 0 | 1]> = [
        ['a full disk', waiting, failing('ENOSPC', writesNewSeal), 0],
        ['no rights', waiting, failing('EACCES', writesNewSeal), 0],
        ['another run', () => missing(lockOfOthers), {}, 0],
        ['half done', () => missing(() => undefined, 1), {}, 1],
        ['changed', () => missing(damage), {}, 1],
      ];
      for (const [what, make, plan, code] of states) {
        for (const lang of LANGS) {
          const dir = await make();
          const r = (await watched(dir, plan, () => cli(['case', 'check', dir], lang))).value;
          assert.ok(r !== undefined, what);
          assert.equal(r.code, code, `${what}: ${r.text}`);
          assert.ok(existsSync(join(dir, JOURNAL)), `${what}: the step still waits`);
          saysNot(r.text, TEXTS.resealAgain);
          saysNot(r.text, TEXTS.keyAgain);
        }
      }
    });
  }
});

/**
 * What: Tests the short hint for a whole case while another run works on it.
 * Why: Nothing is wrong and nothing is to be done, so the long hint would only
 *   alarm.
 * Security/quality: The parts of the long hint are looked for one by one, in
 *   case only some of them are left.
 */
describe('a whole case with a waiting step while another run works on it', () => {
  for (const kind of KINDS) {
    it(`${WORDS[kind]}: only the short hint comes, and nobody waits`, async () => {
      for (const made of ['nothing missing', 'a file missing'] as const) {
        for (const lang of LANGS) {
          const { dir } = made === 'a file missing' ? await stuck(kind) : await waitingCase(kind);
          lockOfOthers(dir);
          const from = performance.now();
          const r = await cli(['case', 'check', dir], lang);
          assert.ok(performance.now() - from < 4_000, 'it does not wait for the lock');
          assert.equal(r.code, 0, r.text);
          says(r.text, TEXTS.otherRun, lang);
          if (kind === 'upgrade') {
            // The order follows at once, and the sentence both texts share comes once.
            const joined = TEXTS.otherRun[lang] + TEXTS.keyWaits[lang].slice(TEXTS.whole[lang].length);
            says(r.text, { ...TEXTS.otherRun, [lang]: joined }, lang);
          } else {
            saysNot(r.text, TEXTS.keyWaits);
          }
          assert.equal(plain(r.text).split(TEXTS.whole[lang]).length - 1, 1, `said once:\n${r.text}`);
          for (const text of [TEXTS.waits, TEXTS.names, TEXTS.blocksNothing, TEXTS.blocks, TEXTS.locked]) saysNot(r.text, text);
          assert.doesNotMatch(plain(r.text), /Prüfen Sie Platz und Rechte|Check free space and permissions|Legen Sie bis dahin keine Sicherung zurück|do not put back a backup/u);
        }
      }
    });
  }

  it('is not said once that run has crashed', async () => {
    for (const lang of LANGS) {
      const { dir } = await stuck('reseal');
      lockOfOthers(dir);
      crashed(dir);
      const r = await cli(['case', 'check', dir], lang);
      says(r.text, TEXTS.waits, lang);
      says(r.text, TEXTS.names, lang);
      saysNot(r.text, TEXTS.otherRun);
    }
  });
});

/**
 * What: Tests the reason that is given when rights are missing.
 * Why: Reading can fail for want of rights as well as writing.
 * Security/quality: An unreadable journal cannot name its files, so only then
 *   the user is told to delete nothing at all.
 */
describe('missing rights', () => {
  const reads = (s: Step): boolean => s.kind === 'read' && s.op !== 'lstat' && s.op !== 'stat';
  const PLACES: ReadonlyArray<readonly [what: string, which: (s: Step) => boolean, journal: boolean]> = [
    ['the new seal', writesNewSeal, false],
    ['a staged file', (s) => reads(s) && s.path.endsWith('.tmp'), false],
    ['the journal', (s) => reads(s) && s.path === JOURNAL, true],
  ];
  for (const [what, which, journal] of PLACES) {
    it(`for ${what} are named as such${journal ? ', and nothing must be deleted' : ', with no general order to delete nothing'}`, async () => {
      for (const code of ['EACCES', 'EPERM', 'EROFS']) {
        for (const lang of LANGS) {
          const { dir } = await waitingCase('reseal');
          const r = (await watched(dir, failing(code, which), () => cli(['case', 'check', dir], lang))).value;
          assert.ok(r !== undefined);
          assert.equal(r.code, 0, r.text);
          assert.ok(says(r.text, TEXTS.waits, lang).startsWith(TEXTS.noRights[lang]), `${code}: ${r.text}`);
          saysNot(r.text, TEXTS.noWriting);
          if (journal) says(r.text, TEXTS.deleteNothing, lang);
          else saysNot(r.text, TEXTS.deleteNothing);
        }
      }
    });
  }

  it('are named by the run that began the step, too', async () => {
    for (const lang of LANGS) {
      const dir = copyOf(bases.dirs.reseal);
      const r = (await watched(dir, failing('EACCES', writesNewSeal), () => cli(repeat('reseal', dir), lang))).value;
      assert.ok(r !== undefined);
      assert.notEqual(r.code, 0);
      assert.ok(says(r.text, TEXTS.own, lang).startsWith(TEXTS.noRights[lang]), r.text);
      saysNot(r.text, TEXTS.noWriting);
    }
  });

  it('are not named for a disk that is full or broken', async () => {
    for (const code of ['ENOSPC', 'EIO']) {
      const { dir } = await waitingCase('reseal');
      const r = (await watched(dir, failing(code, writesNewSeal), () => cli(['case', 'check', dir]))).value;
      assert.ok(r !== undefined);
      says(r.text, TEXTS.waits, 'en');
      for (const text of [TEXTS.noRights, TEXTS.noWriting, TEXTS.deleteNothing]) saysNot(r.text, text);
    }
  });

  /** Rights do not hold back the administrator. */
  const NO_RIGHTS = process.platform === 'win32' || process.getuid?.() === 0 ? 'needs rights that hold' : false;

  it('are named for a journal that really cannot be read', { skip: NO_RIGHTS }, async () => {
    const { dir } = await waitingCase('reseal');
    chmodSync(join(dir, JOURNAL), 0);
    for (const lang of LANGS) {
      const r = await cli(['case', 'check', dir], lang);
      assert.equal(r.code, 0, r.text);
      assert.ok(says(r.text, TEXTS.waits, lang).startsWith(TEXTS.noRights[lang]), r.text);
      says(r.text, TEXTS.deleteNothing, lang);
    }
  });

  it('are named for a journal that cannot be read in a folder that cannot be written, and nothing must be deleted', { skip: NO_RIGHTS }, async () => {
    const { dir } = await waitingCase('reseal');
    chmodSync(join(dir, JOURNAL), 0);
    chmodSync(dir, 0o555);
    try {
      assert.throws(() => writeFileSync(join(dir, LOCK), ''), { code: 'EACCES' }, 'no lock can be taken');
      for (const lang of LANGS) {
        const r = await cli(['case', 'check', dir], lang);
        assert.equal(r.code, 0, r.text);
        assert.ok(says(r.text, TEXTS.waits, lang).startsWith(TEXTS.noRights[lang]), r.text);
        says(r.text, TEXTS.deleteNothing, lang);
        saysNot(r.text, TEXTS.noWriting);
      }
    } finally {
      // Otherwise the folder could not be removed after the tests.
      chmodSync(dir, 0o755);
    }
  });
});

/** What must not be said of a case this device has reason to doubt, in single spaces and without backticks. */
const TRUSTING = /Die Akte ist heil|The case is whole|Es sperrt nichts|It blocks nothing|Beenden Sie aber zuerst diesen Schritt|finish this step first|Vermutlich kam nach dem abgebrochenen Nachrüsten|was probably added after adding the signing key|Kommt die Datei nicht mehr|If the file will not come back/u;
/** The commands that look at the case on their way; the check has tests of its own. */
const ON_THE_WAY = COMMANDS.filter(([name]) => name !== 'case check');

/**
 * What: Runs the steps the waiting cases are copied from, one after the other.
 * Why: Only one run can be watched at a time; tests that run side by side
 *   would otherwise start both at once when their group runs alone.
 * Security/quality: No test depends on another one having run before.
 */
async function prepareWaitingCases(): Promise<void> {
  await doneOf('reseal');
  await doneOf('upgrade');
}

/** What a device remembers, and the folder it saw the case in. */
interface Memory {
  readonly seen: string;
  readonly settings: string;
}

/**
 * What: Lets a device remember a case, by the real commands: a newer state of
 *   it, or another case.
 * Why: A device only remembers signed cases, so an old one gets its key first.
 * Security/quality: The settings are the test's own, never those of the user.
 */
async function remembers(kind: 'reseal' | 'upgrade', what: 'a newer state' | 'another case'): Promise<Memory> {
  const from = what === 'another case' ? await otherBases() : bases;
  const settings = place('settings');
  const key = place('case.key');
  writeFileSync(key, from.caseKey);
  const seen = copyOf(from.dirs[kind]);
  const sign = async (...more: string[]): Promise<void> => {
    const r = await cli(['case', 'sign', seen, '--key-file', key, ...more], 'en', undefined, settings);
    assert.equal(r.code, 0, r.text);
  };
  if (kind === 'upgrade') await sign('--add-signing-key');
  for (const n of [6, 7]) await tool.appendToEncryptedCase(seen, await capture(n), {});
  await sign();
  return { seen, settings };
}

/**
 * What: The same memory once more, as if the device had seen that case in the
 *   given folder.
 * Why: The commands change the memory and wait, so each needs its own to run
 *   side by side.
 * Security/quality: Only the path is changed; each test then asserts that the
 *   device really objects.
 */
function memoryFor(dir: string, { seen, settings }: Memory): string {
  const own = place('settings');
  mkdirSync(own);
  const pins = readFileSync(join(settings, 'case-pins.json'), 'utf8');
  assert.ok(pins.includes(JSON.stringify(seen).slice(1, -1)), 'the folder is remembered');
  writeFileSync(join(own, 'case-pins.json'), pins.replaceAll(JSON.stringify(seen).slice(1, -1), JSON.stringify(dir).slice(1, -1)));
  return own;
}

/**
 * What: The time after which a test that runs many commands side by side is
 *   ended.
 * Why: These tests share one process, so the clock of each also counts the
 *   work of all the others, and a slow computer needs several times as long as
 *   a fast one. The limit is to end a test that hangs, not to measure speed.
 * Security/quality: No assertion depends on it; a hang still fails the test
 *   instead of blocking the whole run.
 */
const HANG_MS = 300_000;

/**
 * What: Tests that no command calls a case whole or its journal harmless when
 *   this device knows a newer state, or another case at this place.
 * Why: The folder may be whole in itself and still be the wrong one.
 * Security/quality: Someone who puts back an old state must not get a
 *   reassuring word for it; the real finding must still come. Side by side, as
 *   those with a lock wait.
 */
describe('a case this device has reason to doubt', { concurrency: true }, () => {
  before(prepareWaitingCases);

  const STATES: ReadonlyArray<readonly [what: string, kind: 'reseal' | 'upgrade', make: () => Promise<string>, lock: boolean]> = [
    ['a reseal waits', 'reseal', async () => (await stuck('reseal')).dir, false],
    ['a reseal waits, and another run works', 'reseal', async () => (await stuck('reseal')).dir, true],
    ['a new key waits', 'upgrade', async () => (await stuck('upgrade')).dir, false],
    ['a new key waits, and another run works', 'upgrade', async () => (await stuck('upgrade')).dir, true],
    ['a new key waits, and a capture came in', 'upgrade', keyThenCapture, false],
  ];
  const OPENED = /saw another case or a later state in this folder|eine andere Akte oder einen späteren Stand gesehen/u;
  const ROLLED_BACK = /it was rolled back or replaced|Sie wurde zurückgedreht oder ausgetauscht/u;
  const NOT_SIGNED = /not signed although a fingerprint is expected|nicht signiert, obwohl ein Fingerabdruck erwartet wird/u;
  const OTHER_CASE = /has seen another case in this folder before|hat dieses Gerät bisher eine andere Akte gesehen/u;

  for (const known of ['a newer state', 'another case'] as const) {
    const memories = new Map<string, Promise<Memory>>();
    for (const [what, kind, make, lock] of STATES) {
      it(`${known} is known, ${what}: no command reassures, and each names the finding`, { timeout: HANG_MS }, async () => {
        const memory = memories.get(kind) ?? remembers(kind, known);
        memories.set(kind, memory);
        const found: string[] = [];
        await Promise.all(ON_THE_WAY.flatMap(([name, args]) => LANGS.map(async (lang) => {
          const dir = await make();
          const settings = memoryFor(dir, await memory);
          if (lock) lockOfOthers(dir);
          const r = await cli(args(dir), lang, undefined, settings);
          const text = plain(r.text);
          const finding = name === 'case open' || (name === 'case destroy' && known === 'a newer state') ? OPENED : known === 'another case' ? OTHER_CASE : name === 'a capture' && kind === 'upgrade' ? NOT_SIGNED : ROLLED_BACK;
          // Opening only reads, so it goes on with a warning, unless it cannot note that or a key is missing;
          // destroying goes on for a state that was rolled back, but never for another case.
          const goesOn = known === 'another case' ? name === 'case open' : ['case open', 'case destroy'].includes(name) && kind === 'reseal';
          const code = goesOn && !lock ? 0 : 2;
          const wrong = TRUSTING.exec(text)?.[0];
          if (wrong !== undefined) found.push(`${name}, ${lang}: says "${wrong}"`);
          if (!finding.test(text)) found.push(`${name}, ${lang}: the finding is missing in: ${r.text}`);
          if (r.code !== code) found.push(`${name}, ${lang}: exit code ${r.code}, not ${code}`);
        })));
        assert.equal(found.length, 0, found.sort().join('\n'));
      });
    }
  }

  for (const known of ['exactly this state', 'an earlier state'] as const) {
    it(`does not mean one of which ${known} is known: the hints come as ever`, { timeout: HANG_MS }, async () => {
      const seen = copyOf(bases.dirs.reseal);
      const settings = place('settings');
      const signed = await cli(['case', 'sign', seen, ...opening], 'en', undefined, settings);
      assert.equal(signed.code, 0, signed.text);
      let waiting: string | undefined;
      if (known === 'an earlier state') {
        const later = copyOf(bases.dirs.reseal);
        await tool.appendToEncryptedCase(later, await capture(6), {});
        const { stops } = await stopsOf(later, () => tool.resealCase(later, KEYS));
        const stop = stops.find((s) => existsSync(join(s.dir, JOURNAL)));
        assert.ok(stop !== undefined, 'the reseal writes a journal');
        waiting = copyOf(stop.dir);
        rmSync(join(waiting, LOCK), { force: true });
        const { moves } = JSON.parse(readFileSync(join(waiting, JOURNAL), 'utf8')) as { moves: Array<{ from: string }> };
        rmSync(join(waiting, (moves[0] as { from: string }).from));
      }
      await Promise.all(ON_THE_WAY.flatMap(([name, args]) => LANGS.flatMap((lang) => [false, true].map(async (lock) => {
        const dir = waiting === undefined ? (await stuck('reseal')).dir : copyOf(waiting);
        const own = memoryFor(dir, { seen, settings });
        if (lock) lockOfOthers(dir);
        const r = await cli(args(dir), lang, undefined, own);
        for (const finding of [OPENED, ROLLED_BACK, NOT_SIGNED, OTHER_CASE]) assert.doesNotMatch(plain(r.text), finding, name);
        if (lock) says(r.text, TEXTS.otherRun, lang);
        else {
          says(r.text, TEXTS.blocksNothing, lang);
          says(r.text, TEXTS.resealAgain, lang);
        }
      }))));
    });
  }

  it('does not mean another case whose right fingerprint is given: the hints come as ever', { timeout: HANG_MS }, async () => {
    const memory = await remembers('reseal', 'another case');
    const right = (await tool.checkSeal(bases.dirs.reseal)).signature?.fingerprint;
    assert.ok(right !== undefined);
    // The languages take turns, with and without another run.
    await Promise.all(COMMANDS.flatMap(([name, args], i) => [false, true].map(async (lock) => {
      const lang = LANGS[(i + Number(lock)) % 2] as Lang;
      const { dir } = await stuck('reseal');
      const own = memoryFor(dir, memory);
      if (lock) lockOfOthers(dir);
      const r = await cli([...args(dir), '--case-fingerprint', right], lang, undefined, own);
      assert.doesNotMatch(plain(r.text), OTHER_CASE, name);
      if (lock) says(r.text, TEXTS.otherRun, lang);
      else {
        says(r.text, TEXTS.blocksNothing, lang);
        says(r.text, TEXTS.resealAgain, lang);
      }
    })));
  });

  it('is told of once by "case open" if the memory of the device is damaged', async () => {
    const DAMAGED = { de: 'Die Datei mit den gemerkten Fingerabdrücken ist beschädigt', en: 'the file with the stored fingerprints is damaged' } as const;
    for (const lang of LANGS) {
      for (const journal of [true, false]) {
        const dir = journal ? (await stuck('reseal')).dir : copyOf(bases.dirs.reseal);
        const settings = place('settings');
        mkdirSync(settings);
        writeFileSync(join(settings, 'case-pins.json'), '{broken');
        const r = await cli(['case', 'open', dir, place('opened'), ...opening], lang, undefined, settings);
        assert.equal(r.code, 0, r.text);
        assert.equal(plain(r.text).split(DAMAGED[lang]).length - 1, 1, r.text);
      }
    }
  });
});

/**
 * What: Tests what is said about a waiting step when the memory of this device
 *   is of no use.
 * Why: The step may be finished before the memory is read; if the command then
 *   gives up, nobody would learn that a changed file was replaced.
 * Security/quality: The trace of a change must not vanish without a word, and
 *   nothing reassuring may be said while the device cannot tell what it knew.
 */
describe('a memory of this device that is of no use', { concurrency: true }, () => {
  before(prepareWaitingCases);

  const EMPTY_ENTRY = JSON.stringify({ cases: { [bases.caseId]: null }, locations: {} });
  const NO_JSON = '{broken';
  /** Settings with this memory. */
  const settingsWith = (pins: string): string => {
    const settings = place('settings');
    mkdirSync(settings);
    writeFileSync(join(settings, 'case-pins.json'), pins);
    return settings;
  };
  const TRIED = [
    ...COMMANDS.map(([name, args]) => ({ name, args, what: 'an empty entry', pins: EMPTY_ENTRY, code: 2 })),
    ...COMMANDS.filter(([name]) => ['case check', 'a capture', 'case open', 'case sign'].includes(name)).map(([name, args]) => ({ name, args, what: 'no JSON', pins: NO_JSON, code: name === 'case open' ? 0 : 2 })),
  ];

  for (const { name, args, what, pins, code } of TRIED) {
    it(`${what}: "${name}" still says that a step was finished, and which file it replaced`, { timeout: 60_000 }, async () => {
      const { journal } = await doneOf('reseal');
      const [first, second] = journal.moves.map((m) => m.to) as [string, string];
      for (const lang of LANGS) {
        const { dir } = await waitingCase('reseal');
        writeFileSync(join(dir, first), 'changed by someone');
        const r = await cli(args(dir), lang, undefined, settingsWith(pins));
        assert.equal(r.code, code, r.text);
        if (name === 'a capture' && existsSync(join(dir, JOURNAL))) {
          // It may give up before it touches the step; then nothing was replaced.
          assert.equal(readFileSync(join(dir, first), 'utf8'), 'changed by someone');
          assert.doesNotMatch(r.text, FINISHED[lang]);
          continue;
        }
        assert.ok(!existsSync(join(dir, JOURNAL)), 'the step was finished');
        assert.match(r.text, FINISHED[lang]);
        const named = says(r.text, TEXTS.replaced, lang);
        assert.ok(named.includes(first) && !named.includes(second), named);
      }
    });

    it(`${what}: "${name}" tells of a step that waits, and does not reassure`, { timeout: 60_000 }, async () => {
      for (const lang of LANGS) {
        const { dir } = await stuck('reseal');
        const r = await cli(args(dir), lang, undefined, settingsWith(pins));
        assert.equal(r.code, code, r.text);
        assert.doesNotMatch(plain(r.text), TRUSTING);
        // A capture may give up before it looks at the step, which then still waits.
        if (name === 'a capture' && !r.text.includes(JOURNAL)) assert.ok(existsSync(join(dir, JOURNAL)));
        else says(r.text, TEXTS.waits, lang);
      }
    });
  }
});
