/**
 * What: Tests what "case check" says when the case log and the captures do
 *   not belong to the same moment, or when files of a case are lost: captures
 *   that are stored but not in the log, a log that is gone or cannot be read,
 *   captures without any file, and damage beside a step that was cut short.
 * Why: The same state can come from a run that was stopped or from an old
 *   copy of the log. Advice for the first can lose events in the second. And
 *   a finding must not hide the others.
 * Security/quality: Every state is made on a copy, by hand or by a command
 *   that is really killed. The check is shown to write nothing. Texts are
 *   looked for by parts that tell them apart, in both languages. No network.
 */
import './support/ownhome.ts';
import assert from 'node:assert/strict';
import { appendFileSync, readdirSync, readFileSync, renameSync, rmSync, writeFileSync } from 'node:fs';
import { basename, join } from 'node:path';
import { after, before, describe, it } from 'node:test';
import { OCFL_OBJECT_DECLARATION, ocflObjectPath } from '@print-to-pdf/core';
import { checkEvent, type Lang, LANGS, PASSED, said, times } from './support/checksaid.ts';
import { cutBack, cutCommand } from './support/cutshort.ts';
import { saveCapture } from './support/keyshares.ts';
import { cases, changed, contents, LAYOUTS, newPath, ocfl, ocflCase, removeAll, ROOT_INVENTORY, TestCase } from './support/signing.ts';

const { caseReportInput } = await import('../src/casereport.ts');
const { addCustodyEvent } = await import('../src/custody.ts');

/** Longest time for one test; each normally takes a few seconds. */
const LIMIT = { timeout: 180_000 } as const;
/** Parts of the texts that tell them apart. */
const SAYS = {
  stopped: { de: /Aufnahme abgebrochen/u, en: /[Aa]dding (?:it )?was interrupted/u },
  older: { de: /Protokoll (?:ist )?(?:wahrscheinlich )?älter/u, en: /case log is (?:probably )?older/u },
  backup: { de: 'aus einer Sicherung', en: 'from a backup' },
  only: { de: 'nur mit diesem Beleg', en: 'with this capture only' },
  lost: { de: 'fehlen in der Ablage', en: 'are missing in the storage' },
  rest: { de: 'Der Rest der Akte wurde nicht geprüft.', en: 'The rest of the case was not checked.' },
  wait: { de: 'Warten Sie eine Minute', en: 'Wait one minute' },
} as const;

let captures: string[] = [];
/** A case with three captures, each taken in between two notes; signed from the start, and never signed. */
let full: TestCase;
let plain: TestCase;
/** Captures of these cases, in the order they were taken in. */
let ids: string[] = [];

before(async () => {
  captures = await Promise.all([1, 2, 3].map((n) => saveCapture(newPath('captures'), n)));
  for (const signed of [true, false]) {
    const c = await TestCase.make('ocfl', { signed });
    for (const capture of captures) {
      await ocflCase.importCapture(c.dir, capture, { copied: true });
      await c.note();
    }
    if (signed) full = c;
    else plain = c;
  }
  ids = (await full.state()).members.map((m) => m.captureId);
}, LIMIT);
after(removeAll);

/** The folder of a capture's object in a case (test helper). */
const objectOf = async (c: TestCase, captureId: string): Promise<string> => join(c.dir, ocfl.OCFL_FOLDER, ...(await ocflObjectPath(`urn:uuid:${captureId}`)).split('/'));

/**
 * What: Puts the object of the case log back to an earlier version, as an old
 *   copy of it holds it.
 * Why: This is what a synchronised folder or a backup of one part leaves.
 * Security/quality: The older version is whole; only the later ones are gone.
 */
async function logBackTo(c: TestCase, version: number): Promise<void> {
  const object = await c.logObject();
  for (const name of readdirSync(object)) if (Number(/^v(\d+)$/u.exec(name)?.[1] ?? 0) > version) rmSync(join(object, name), { recursive: true });
  for (const name of ROOT_INVENTORY) writeFileSync(join(object, name), readFileSync(join(object, `v${version}`, name)));
}

/** What the check answered, once as an event and once as text in each language (test helper). */
async function answers(c: TestCase): Promise<{ readonly event: Readonly<Record<string, unknown>>; readonly text: Readonly<Record<Lang, string>> }> {
  const before = contents(c.dir);
  const { code, event } = await checkEvent(c.dir);
  assert.deepEqual([code, event['ok']], [1, false], JSON.stringify(event));
  const text = { de: '', en: '' };
  for (const lang of LANGS) {
    const r = await said(['case', 'check', c.dir], { lang });
    assert.equal(r.code, 1, r.text);
    assert.doesNotMatch(r.text, PASSED);
    text[lang] = r.text;
  }
  assert.deepEqual(changed(before, contents(c.dir)), [], 'the check only reads');
  return { event, text };
}

/** Parts of a step begun, as the JSON event names them. */
type Part = Readonly<Record<string, unknown>>;
const partsOf = (event: Readonly<Record<string, unknown>>): readonly Part[] => (event['begunIn'] ?? []) as readonly Part[];

/** The one message that names a path (test helper). */
function messageWith(text: string, path: string): string {
  const found = text.split('\n').filter((l) => l.includes(path) && l.includes('case add'));
  assert.equal(found.length, 1, `one message with the advice and ${path}:\n${text}`);
  return found[0] as string;
}

describe('captures that are stored, but not in the case log', () => {
  /** Wants both causes, the way out of each and the folder said for every such capture (test helper). */
  const bothCauses = async (c: TestCase, missing: readonly string[]): Promise<void> => {
    const { event, text } = await answers(c);
    const stored = await Promise.all(missing.map(async (id) => join(await objectOf(c, id), 'v1', 'content', basename(captures[ids.indexOf(id)] as string))));
    assert.deepEqual([...partsOf(event)].sort((a, b) => (String(a['captureId']) < String(b['captureId']) ? -1 : 1)), missing.map((captureId, i) => ({ part: 'capture', captureId, complete: true, stored: stored[i] })).sort((a, b) => (a.captureId < b.captureId ? -1 : 1)));
    for (const lang of LANGS) for (const path of stored) {
      const message = messageWith(text[lang], path);
      assert.match(message, SAYS.stopped[lang]);
      assert.match(message, SAYS.older[lang]);
      assert.ok(message.includes(SAYS.only[lang]), message);
      const backup = message.indexOf(SAYS.backup[lang]);
      assert.ok(backup >= 0, message);
      // With several, an old log is the likely cause, so its way out is first.
      if (missing.length > 1) assert.ok(backup < message.indexOf('case add'), `the backup comes first: ${message}`);
    }
  };

  for (const kind of ['signed', 'never signed'] as const) {
    it(`an older log: one capture gets both causes and its folder (${kind})`, LIMIT, async () => {
      const c = await (kind === 'signed' ? full : plain).copy();
      const own = (await c.state()).members.map((m) => m.captureId);
      assert.deepEqual(own, ids);
      // Opened, two captures and their notes.
      await logBackTo(c, 5);
      await bothCauses(c, [ids[2] as string]);
    });

    it(`an older log: with three captures the backup comes before adding them again (${kind})`, LIMIT, async () => {
      const c = await (kind === 'signed' ? full : plain).copy();
      await logBackTo(c, 1);
      await bothCauses(c, ids);
    });
  }

  it('an older log: with exactly two captures, one of them only half stored, the backup comes first, too', LIMIT, async () => {
    for (const [i, begun] of (['inventory and hash old', 'hash old'] as const).entries()) {
      const c = await plain.copy();
      // Opened, one capture and its note.
      await logBackTo(c, 3);
      await cutBack(await objectOf(c, ids[1 + i] as string), begun);
      await bothCauses(c, ids.slice(1));
    }
  });

  /**
   * What: What keeps a stored capture from being offered to be added again,
   *   although the log lacks it; each makes that state.
   * Why: Such a capture is only in the list of what the log lacks, and must
   *   count there.
   * Security/quality: Changes only the object of the one capture.
   */
  const NOT_OFFERED: Readonly<Record<string, (c: TestCase, captureId: string) => Promise<void>>> = {
    'has a second version': async (c, captureId) => {
      const { folder } = (await c.state()).members.find((m) => m.captureId === captureId) as { folder: string };
      await addCustodyEvent(join(c.dir, folder), { action: 'note', note: 'looked at' });
    },
    'has a changed file': async (c, captureId) => {
      const files = readdirSync(join(await objectOf(c, captureId), 'v1', 'content'), { recursive: true, withFileTypes: true }).filter((e) => e.isFile() && e.name === 'manifest.json');
      assert.equal(files.length, 1);
      appendFileSync(join((files[0] as { parentPath: string }).parentPath, 'manifest.json'), ' ');
    },
  };
  for (const [what, change] of Object.entries(NOT_OFFERED)) {
    it(`an older log: a second capture counts, too, if it ${what}`, LIMIT, async () => {
      const c = await plain.copy();
      const [offered, other] = ids.slice(1) as [string, string];
      await change(c, other);
      await logBackTo(c, 3);
      const { event, text } = await answers(c);
      const stored = join(await objectOf(c, offered), 'v1', 'content', basename(captures[1] as string));
      assert.deepEqual(partsOf(event), [{ part: 'capture', captureId: offered, complete: true, stored }], 'only the other one is offered');
      assert.deepEqual([...(event['unlisted'] as readonly string[])].sort(), [offered, other].map((id) => `urn:uuid:${id}`).sort());
      for (const lang of LANGS) {
        const message = messageWith(text[lang], stored);
        assert.match(message, SAYS.older[lang]);
        const backup = message.indexOf(SAYS.backup[lang]);
        assert.ok(backup >= 0 && backup < message.indexOf('case add'), `the backup comes first: ${message}`);
      }
    });
  }

  it('a "case add" that was really killed gets the same words, and following them works', LIMIT, async () => {
    const c = await TestCase.make('ocfl');
    await ocflCase.importCapture(c.dir, captures[0] as string, { copied: true });
    const path = await ocflObjectPath(`urn:uuid:${ids[2]}`);
    // Killed with the third capture stored and the log not yet written.
    await cutCommand(c.dir, ['case', 'add', c.dir, captures[1] as string, captures[2] as string], new RegExp(`^ocfl/${path.replace(/[.+]/gu, '\\$&')}/inventory\\.json\\.sha256$`, 'u'));
    await bothCauses(c, [ids[2] as string]);
    const again = await said(['case', 'add', c.dir, captures[2] as string]);
    assert.equal(again.code, 0, again.text);
    const check = await said(['case', 'check', c.dir]);
    assert.equal(check.code, 0, check.text);
    assert.deepEqual((await c.state()).events.map((e) => e.action), ['opened', 'added', 'added', 'added']);
  });
});

describe('a "case add" killed while its line was saved in the case log', () => {
  for (const [step, file] of [['moved', 'v2'], ['inventoryPlaced', 'inventory\\.json']] as const) {
    it(`gets exactly one advice, and none to add the capture again (${step})`, LIMIT, async () => {
      const c = await TestCase.make('ocfl');
      const log = (await c.logObject()).slice(c.dir.length + 1).replaceAll('\\', '/');
      await cutCommand(c.dir, ['case', 'add', c.dir, captures[0] as string], new RegExp(`^${log}/${file}$`, 'u'));
      const { event, text } = await answers(c);
      assert.deepEqual(partsOf(event), [{ part: 'log', seq: 2, action: 'added' }]);
      assert.equal(event['events'], 2, 'the saved event counts');
      for (const lang of LANGS) {
        assert.equal(times(text[lang], SAYS.wait[lang]), 1, text[lang]);
        assert.doesNotMatch(text[lang], /case add/u);
      }
      // What it says is right: the next command finishes the step.
      const note = await said(['case', 'note', c.dir, '--note', 'afterwards']);
      assert.equal(note.code, 0, note.text);
      assert.equal((await said(['case', 'check', c.dir])).code, 0);
      assert.deepEqual((await c.state()).events.map((e) => e.action), ['opened', 'added', 'note']);
    });
  }

  it('gets no advice to add the capture again if that line is not whole, either', LIMIT, async () => {
    const c = await TestCase.make('ocfl');
    const object = await c.logObject();
    const log = object.slice(c.dir.length + 1).replaceAll('\\', '/');
    await cutCommand(c.dir, ['case', 'add', c.dir, captures[0] as string], new RegExp(`^${log}/v2$`, 'u'));
    appendFileSync(join(object, 'v2', 'content', 'log', '2.jsonl'), ' ');
    const { event, text } = await answers(c);
    assert.equal((event['damagedStep'] as readonly string[] | undefined)?.length, 1, JSON.stringify(event));
    assert.deepEqual(partsOf(event), []);
    for (const lang of LANGS) assert.doesNotMatch(text[lang], /case add/u);
  });
});

/** Takes everything out of a folder but the names given (test helper). */
function emptied(folder: string, keep: readonly string[] = []): void {
  for (const name of readdirSync(folder)) if (!keep.includes(name)) rmSync(join(folder, name), { recursive: true });
}

/** What can be left of an object that has lost all its versions. */
const LOST: Readonly<Record<string, readonly string[]>> = { 'its folder is empty': [], 'only its declaration is left': [OCFL_OBJECT_DECLARATION.name] };

describe('a case log that is gone while the captures are there', () => {
  const STATES: Readonly<Record<string, (object: string) => void>> = {
    'its folder is gone': (object) => rmSync(object, { recursive: true }),
    ...Object.fromEntries(Object.entries(LOST).map(([what, keep]) => [what, (object: string) => emptied(object, keep)])),
  };
  for (const [what, lose] of Object.entries(STATES)) for (const kind of ['signed', 'never signed'] as const) {
    it(`gets no advice to add the captures again: ${what} (${kind})`, LIMIT, async () => {
      const c = await (kind === 'signed' ? full : plain).copy();
      lose(await c.logObject());
      const { event, text } = await answers(c);
      assert.deepEqual([event['logMissing'], partsOf(event), Object.hasOwn(event, 'begunStep')], [true, [], false], JSON.stringify(event));
      for (const lang of LANGS) {
        assert.doesNotMatch(text[lang], /case add/u);
        assert.equal(times(text[lang], SAYS.wait[lang]), 0, text[lang]);
      }
    });
  }
});

describe('a capture of the case that has lost its files', () => {
  for (const [what, keep] of Object.entries(LOST)) {
    it(`is named, with the advice to restore the case, and nothing is promised: ${what}`, LIMIT, async () => {
      const c = await full.copy();
      const [captureId, folder] = [ids[1] as string, basename(captures[1] as string)];
      emptied(await objectOf(c, captureId), keep);
      const { event, text } = await answers(c);
      assert.deepEqual([event['filesLost'], event['missing'], partsOf(event), Object.hasOwn(event, 'begunStep')], [[captureId], [folder], [], false], JSON.stringify(event));
      for (const lang of LANGS) {
        const line = text[lang].split('\n').filter((l) => l.includes(SAYS.lost[lang]));
        assert.equal(line.length, 1, text[lang]);
        assert.ok((line[0] as string).includes(captureId) && (line[0] as string).includes(SAYS.backup[lang]), line[0]);
        assert.equal(times(text[lang], SAYS.wait[lang]), 0, text[lang]);
      }
    });
  }

  it('is not called lost, but begun, if only the inventory at the top is missing', LIMIT, async () => {
    const c = await full.copy();
    const captureId = ids[1] as string;
    await cutBack(await objectOf(c, captureId), 'inventory and hash old');
    const { event } = await answers(c);
    assert.deepEqual([Object.hasOwn(event, 'filesLost'), partsOf(event).map((p) => [p['part'], p['captureId']])], [false, [['custody', captureId]]], JSON.stringify(event));
    const note = await said(['case', 'note', c.dir, '--note', 'afterwards']);
    assert.equal(note.code, 0, note.text);
    assert.equal((await said(['case', 'check', c.dir])).code, 0);
  });
});

describe('other damage beside a step whose hash file is still the old one', () => {
  /** A copy of the signed case with its last note cut short (test helper). */
  const cut = async (): Promise<TestCase> => {
    const c = await full.copy();
    await cutBack(await c.logObject(), 'hash old');
    return c;
  };
  /** The step as the check has to name it, too. */
  const STEP: readonly Part[] = [{ part: 'log', seq: 7, action: 'note' }];

  it('a capture that is gone is named by the check and in the report', LIMIT, async () => {
    const c = await cut();
    rmSync(await objectOf(c, ids[0] as string), { recursive: true });
    const folder = basename(captures[0] as string);
    const { event, text } = await answers(c);
    assert.deepEqual([event['missing'], partsOf(event), event['events'], Object.hasOwn(event, 'restUnchecked'), Object.hasOwn(event, 'problem')], [[folder], STEP, 7, false, false], JSON.stringify(event));
    for (const lang of LANGS) assert.ok(text[lang].includes(folder), text[lang]);
    const before = contents(c.dir);
    for (const lang of LANGS) {
      const report = await caseReportInput(c.dir, { locale: lang });
      assert.equal(report.check.ok, false);
      assert.ok(report.check.problems.some((p) => p.startsWith(`${folder}: `)), report.check.problems.join('\n'));
    }
    assert.deepEqual(changed(before, contents(c.dir)), [], 'the report only reads');
  });

  it('a signing key taken out and a changed title are named by the check and in the report', LIMIT, async () => {
    const c = await cut();
    c.dropField();
    c.json = new TextEncoder().encode(new TextDecoder().decode(c.json).replace('Hafen Nord', 'Hafen West'));
    const { event } = await answers(c);
    const { problems } = (event['signatures'] ?? { problems: [] }) as { problems: readonly string[] };
    assert.ok(problems.length > 0, JSON.stringify(event));
    assert.deepEqual(partsOf(event), STEP);
    const before = contents(c.dir);
    const report = await caseReportInput(c.dir, { locale: 'en' });
    for (const problem of problems) assert.ok(report.check.problems.some((p) => p.includes(problem)), report.check.problems.join('\n'));
    assert.deepEqual(changed(before, contents(c.dir)), [], 'the report only reads');
  });
});

describe('a case log that cannot be read', () => {
  /** Whole cases with one capture and two notes, by layout (test helper). */
  const make = async (layout: (typeof LAYOUTS)[number]): Promise<TestCase> => {
    if (layout === 'ocfl') return plain.copy();
    const c = await TestCase.make('folder', { lines: 2 });
    await cases.addToCase(c.dir, captures[0] as string);
    await c.note();
    return c;
  };
  /** Takes the second line out of the log (test helper). */
  const dropLine = async (c: TestCase): Promise<void> => {
    if (c.layout === 'ocfl') return rmSync(join(await c.logObject(), 'v2', 'content', 'log', '2.jsonl'));
    const lines = readFileSync(c.path('case-log.jsonl'), 'utf8').split('\n');
    lines.splice(1, 1);
    writeFileSync(c.path('case-log.jsonl'), lines.join('\n'));
  };

  for (const layout of LAYOUTS) {
    it(`makes the check say once that the rest was not checked (${layout})`, LIMIT, async () => {
      const c = await make(layout);
      const whole = await said(['case', 'check', c.dir]);
      assert.equal(whole.code, 0, whole.text);
      assert.equal(times(whole.text, SAYS.rest.en), 0);
      await dropLine(c);
      const { event, text } = await answers(c);
      assert.deepEqual([event['restUnchecked'], typeof event['problem']], [true, 'string'], JSON.stringify(event));
      for (const lang of LANGS) assert.equal(times(text[lang], SAYS.rest[lang]), 1, text[lang]);
    });

    it(`is not claimed for a case not written completely, or a folder that is no case (${layout})`, LIMIT, async () => {
      const STATES: Readonly<Record<string, (c: TestCase) => void>> = {
        'no case.json that can be read': (c) => writeFileSync(c.path('case.json'), '{}'),
        // The older layout has neither the marker nor a storage folder.
        ...(layout === 'ocfl' ? { 'marked as not complete': (c: TestCase) => writeFileSync(c.path('.incomplete'), ''), 'without its storage': (c: TestCase) => renameSync(c.path('ocfl'), newPath('storage')) } : {}),
      };
      for (const [what, change] of Object.entries(STATES)) {
        const c = await make(layout);
        change(c);
        for (const lang of LANGS) {
          const r = await said(['case', 'check', c.dir], { lang, json: lang === 'en' });
          assert.notEqual(r.code, 0, `${what}: ${r.text}`);
          assert.equal(times(r.text, SAYS.rest[lang]), 0, `${what}: ${r.text}`);
          assert.doesNotMatch(r.text, /restUnchecked/u, what);
        }
      }
    });
  }
});
