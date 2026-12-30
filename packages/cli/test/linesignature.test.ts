/**
 * What: Tests the check of a case in the older layout whose log has a line
 *   signed by a device, when the signature or the device's public record is no
 *   real file, is forged, or is gone.
 * Why: Something else in the place of a file must be named as that and not as
 *   missing. But this must not hide a signature that is not valid, nor one
 *   that is really gone while some other entry is no real file.
 * Security/quality: Findings are read from the JSON output and in both
 *   languages. A pipe could hold the check for ever, so it runs in a second
 *   process that can be ended. The device is invented. No network.
 */
import './support/ownhome.ts';
import assert from 'node:assert/strict';
import { readFileSync, rmSync, writeFileSync } from 'node:fs';
import { after, before, describe, it } from 'node:test';
import { LANGS, PASSED, said } from './support/checksaid.ts';
import { entriesOf, eventOf, exchange, HERE, type Instead, NO_PIPES, type Runner, sampleCase, type Sample, saysNotReal, SecondProcess } from './support/notreal.ts';
import { NO_LINKS, removeAll, type TestCase } from './support/signing.ts';

/** Longest time for one test. */
const LIMIT = { timeout: 300_000 } as const;
const SIGNATURE = 'case-log-signatures/4.dsig';

let sample: Sample;
let record = '';
before(async () => {
  sample = await sampleCase('folder', true);
  const found = entriesOf(sample.c.dir).filter((n) => /^case-log-signatures\/device-[0-9a-f-]+\.json$/u.test(n));
  assert.equal(found.length, 1);
  record = found[0] as string;
}, LIMIT);
after(removeAll);

/** What is said of a device signature: in the JSON output, and in each language. */
const SAID = {
  'not valid': { json: 'device signature not valid', de: /Gerätesignatur ungültig/u, en: /device signature not valid/u },
  missing: { json: 'device signature missing', de: /Gerätesignatur fehlt/u, en: /device signature missing/u },
  'record missing': { json: 'device record missing', de: /Geräteeintrag fehlt/u, en: /device record missing/u },
} as const;
type Finding = keyof typeof SAID;

/**
 * What: Shows that the check fails with exactly this finding about devices,
 *   or none, and names exactly these entries as not real.
 * Why: Each test asks for both: what is said, and what is not.
 * Security/quality: The other findings are looked for by their words, too.
 */
async function finds(run: Runner, c: TestCase, finding: Finding | undefined, notReal: readonly string[]): Promise<void> {
  const paths = notReal.map((n) => c.path(n));
  const r = await run(['case', 'check', c.dir], { json: true });
  const event = eventOf(r);
  assert.deepEqual([r.code, event['ok']], [1, false], r.text);
  assert.deepEqual(((event['devices'] as { problems?: readonly string[] } | undefined)?.problems ?? []).map((p) => p.replace(/^case log event 4: /u, '')), finding === undefined ? [] : [SAID[finding].json]);
  assert.deepEqual(event['notReal'] ?? [], paths);
  for (const lang of LANGS) {
    const text = await run(['case', 'check', c.dir], { lang });
    assert.equal(text.code, 1, text.text);
    assert.doesNotMatch(text.text, PASSED);
    if (paths.length > 0) saysNotReal(text.text, lang, paths);
    for (const [name, words] of Object.entries(SAID)) assert.equal(words[lang].test(text.text), name === finding, `${name}: ${text.text}`);
  }
}

/** Changes the signature itself; it still has the right form and names the right line (test helper). */
function forge(c: TestCase): void {
  change(c, (s) => ({ ...s, signature: `${s['signature']?.startsWith('A') === true ? 'B' : 'A'}${s['signature']?.slice(1)}` }));
}
/** Makes the signature one for another line (test helper). */
function forAnotherLine(c: TestCase): void {
  change(c, (s) => ({ ...s, lineSha256: '0'.repeat(64) }));
}
/** Rewrites the file of the signature (test helper). */
function change(c: TestCase, how: (s: Readonly<Record<string, string>>) => object): void {
  const file = c.path(SIGNATURE);
  writeFileSync(file, `${JSON.stringify(how(JSON.parse(readFileSync(file, 'utf8')) as Readonly<Record<string, string>>))}\n`);
}

/** Runs the work here, or in a second process if a pipe comes into the case (test helper). */
async function withRunner(instead: Instead, work: (run: Runner) => Promise<void>): Promise<void> {
  if (instead !== 'pipe') return work(HERE);
  const second = await new SecondProcess(sample.c.dir).ready();
  try {
    await work((args, how) => second.said(args, how));
  } finally {
    await second.end();
  }
}

describe('the signature of a device under a line of the log', () => {
  it('is found valid in the whole case', LIMIT, async () => {
    const r = await said(['case', 'check', sample.c.dir], { json: true });
    assert.equal(r.code, 0, r.text);
    assert.deepEqual((eventOf(r)['devices'] as { problems: unknown }).problems, []);
  });

  it('is called not valid if it is forged, and missing if it or the record is gone', LIMIT, async () => {
    for (const [make, finding] of [[forge, 'not valid'], [forAnotherLine, 'not valid'], [(c: TestCase) => rmSync(c.path(SIGNATURE)), 'missing'], [(c: TestCase) => rmSync(c.path(record)), 'record missing']] as const) {
      const c = await sample.c.copy();
      make(c);
      await finds(HERE, c, finding, []);
    }
  });

  for (const [what, make] of [['forged', forge], ['for another line', forAnotherLine]] as const) {
    it(`is called not valid also if the record of the device is a link, and the link is named: ${what}`, { ...LIMIT, skip: NO_LINKS }, async () => {
      const c = await sample.c.copy();
      make(c);
      exchange(c.path(record), 'link');
      await finds(HERE, c, 'not valid', [record]);
    });
  }

  it('is called not valid also if it is a link itself, and the link is named', { ...LIMIT, skip: NO_LINKS }, async () => {
    const c = await sample.c.copy();
    forge(c);
    exchange(c.path(SIGNATURE), 'link');
    await finds(HERE, c, 'not valid', [SIGNATURE]);
  });

  for (const instead of ['pipe', 'folder'] as const) {
    for (const [what, entry] of [['the signature', () => SIGNATURE], ['the record of the device', () => record]] as const) {
      it(`is not called missing if there is a ${instead} for ${what}; only that is named`, { ...LIMIT, skip: instead === 'pipe' ? NO_PIPES : false }, async () => {
        await withRunner(instead, async (run) => {
          const c = await sample.c.copy();
          exchange(c.path(entry()), instead);
          await finds(run, c, undefined, [entry()]);
        });
      });
    }
  }

  for (const [what, other] of [['the search terms', () => 'selectors.json'], ['a time-stamp', () => 'case-log/1.2.tsr'], ['the record of the device', () => record]] as const) {
    it(`is called missing if it is gone, also if something else is a link: ${what}`, { ...LIMIT, skip: NO_LINKS }, async () => {
      const c = await sample.c.copy();
      rmSync(c.path(SIGNATURE));
      exchange(c.path(other()), 'link');
      await finds(HERE, c, 'missing', [other()]);
    });
  }

  it('has a record that is called missing if it is gone, also if something else is a link', { ...LIMIT, skip: NO_LINKS }, async () => {
    for (const other of ['selectors.json', SIGNATURE]) {
      const c = await sample.c.copy();
      rmSync(c.path(record));
      exchange(c.path(other), 'link');
      await finds(HERE, c, 'record missing', [other]);
    }
  });
});
