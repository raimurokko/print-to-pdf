/**
 * What: Tests the words for missing signatures: in the check, and when "case
 *   sign", "custody", "case device", "case encrypt" or "case migrate" refuse
 *   such a case. Also what "case migrate" says of a case that needs no move
 *   or does not pass its check, and "case encrypt" of one without a log.
 * Why: The log is whole in these cases. Whoever reads that it is damaged
 *   restores an old backup over a good case; whoever is not warned signs a
 *   case that someone changed.
 * Security/quality: The recorded findings in the JSON output must stay as they
 *   were, as programs compare them. Every refusal must write nothing.
 *   Temporary folders and settings only, no network.
 */
import './support/ownhome.ts';
import assert from 'node:assert/strict';
import { existsSync, mkdirSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { basename, join } from 'node:path';
import { after, before, describe, it } from 'node:test';
import { checkEvent, LANGS, said, times } from './support/checksaid.ts';
import { saveCapture } from './support/keyshares.ts';
import { cases, changed, contents, failure, keyFile, type Layout, LAYOUTS, newKey, newPath, ocflCase, reasonOf, removeAll, TestCase, withField } from './support/signing.ts';

const { createDevice, deviceFingerprint } = await import('../src/device.ts');

/** Longest time for one test; each normally takes a few seconds. */
const LIMIT = { timeout: 120_000 } as const;
after(removeAll);

let capture = '';
let device: { file: string; fingerprint: string };
before(async () => {
  capture = await saveCapture(newPath('captures'));
  const record = await createDevice('geraete-passwort-123', { PRINT_TO_PDF_CONFIG_DIR: newPath('device') });
  device = { file: newPath('device.json'), fingerprint: deviceFingerprint(record) };
  writeFileSync(device.file, JSON.stringify(record));
}, LIMIT);

/** The two findings: how each is recorded, and what the user reads. */
const FINDINGS = {
  'a key without a valid signature': {
    recorded: 'the case has a signing key but no valid signature: signatures are missing or were removed',
    named: true,
    de: ['Signaturen fehlen oder wurden entfernt.', 'Nicht signieren, bevor Sie mit einer vertrauenswürdigen Kopie verglichen haben.'],
    en: ['Signatures are missing or were removed.', 'Do not sign the case before you have compared it with a trusted copy.'],
  },
  'a key file that case.json does not name': {
    recorded: 'there is a signing key file, but case.json names no signing key: the key was removed, or giving the case a key was cut short',
    named: false,
    de: ['Es gibt eine Schlüsseldatei (casekey/signing.age), aber case.json nennt keinen Signaturschlüssel.', 'Nicht signieren, bevor Sie mit einer vertrauenswürdigen Kopie verglichen haben.'],
    en: ['Do not sign the case before you have compared it with a trusted copy.'],
  },
} as const;
type Finding = (typeof FINDINGS)[keyof typeof FINDINGS];

const REFUSED = { de: 'Die Signatur der Akte stimmt nicht; es wird nichts geschrieben:', en: 'The case signature is not right; nothing is written:' } as const;
const NOT_INTACT = { de: 'Die Akte ist nicht unversehrt', en: 'The case is not intact' } as const;
const LOG_DAMAGED = { de: /protokoll ist beschädigt/iu, en: /case log is damaged/iu } as const;
const LOG_MISSING = { de: 'Das Protokoll der Akte fehlt oder ist leer', en: 'The case log is missing or empty' } as const;
const BACKUP = /sicherung|backup/iu;

/** A case with one capture and that finding (test helper). */
async function withFinding(layout: Layout, finding: Finding): Promise<TestCase> {
  const c = await TestCase.make(layout);
  // Taken in first: a case with such a finding may refuse a capture.
  if (layout === 'ocfl') await ocflCase.importCapture(c.dir, capture, { copied: true });
  else await cases.addToCase(c.dir, capture);
  const key = newKey((await c.state()).caseId);
  c.putKeyFile(await keyFile(key));
  if (finding.named) c.json = withField(c.json, key);
  return c;
}

/** Runs a command that must be refused without writing into the case, and gives its text (test helper). */
async function refusal(c: TestCase, args: readonly string[], lang: 'de' | 'en'): Promise<string> {
  const was = contents(c.dir);
  const r = await said(args, { lang, env: c.env });
  assert.equal(r.code, 2, r.text);
  assert.deepEqual(changed(was, contents(c.dir)), [], `nothing is written: ${args.join(' ')}`);
  return r.text;
}

for (const [what, finding] of Object.entries(FINDINGS)) {
  for (const layout of LAYOUTS) {
    describe(`the words for ${what} (${layout})`, () => {
      it('are said by the check with the advice to compare first; the JSON output keeps the recorded finding', LIMIT, async () => {
        const c = await withFinding(layout, finding);
        const { code, event } = await checkEvent(c.dir, { env: c.env });
        assert.equal(code, 1);
        assert.deepEqual((event['signatures'] as { problems: unknown }).problems, [finding.recorded]);
        for (const lang of LANGS) {
          const { text } = await said(['case', 'check', c.dir], { lang, env: c.env });
          for (const part of finding[lang]) assert.equal(times(text, part), 1, `${part}: ${text}`);
          assert.equal(text.includes(finding.recorded), false, `the recorded words are for programs: ${text}`);
        }
      });

      const COMMANDS: Readonly<Record<string, { readonly args: (d: string, target: string) => string[]; readonly begins: Readonly<Record<'de' | 'en', string>>; readonly only?: Layout }>> = {
        custody: { args: (d) => ['custody', join(d, basename(capture)), '--action', 'note', '--note', 'afterwards'], begins: REFUSED, only: 'ocfl' },
        device: { args: (d) => ['case', 'device', d, 'add', device.file, '--confirm', device.fingerprint, '--signing-passphrase', 'env:SP'], begins: REFUSED, only: 'ocfl' },
        encrypt: { args: (d, target) => ['case', 'encrypt', d, target, '--passphrase', 'env:PP'], begins: NOT_INTACT },
      };
      // The older layout takes no custody and no device any more, whatever its signature is.
      for (const [command, { args, begins, only }] of Object.entries(COMMANDS)) {
        if (only !== undefined && only !== layout) continue;
        it(`are said when "${command}" is refused, and the log is not called damaged`, LIMIT, async () => {
          const c = await withFinding(layout, finding);
          for (const lang of LANGS) {
            const target = newPath('target');
            const text = await refusal(c, args(c.dir, target), lang);
            assert.ok(text.includes(begins[lang]), text);
            for (const part of finding[lang]) assert.equal(times(text, part), 1, `${part}: ${text}`);
            assert.equal(text.includes(finding.recorded), false, text);
            assert.doesNotMatch(text, LOG_DAMAGED[lang]);
            assert.equal(existsSync(target), false);
          }
        });
      }

      if (layout === 'ocfl') it('are said when "sign" is refused, and the log is not called damaged', LIMIT, async () => {
        const c = await withFinding(layout, finding);
        for (const lang of LANGS) {
          const text = await refusal(c, ['case', 'sign', c.dir, '--signing-passphrase', 'env:SP'], lang);
          assert.equal(text.includes(finding.recorded), false, text);
          assert.doesNotMatch(text, LOG_DAMAGED[lang]);
          assert.match(text, lang === 'de' ? /nicht signieren, bevor sie mit einer vertrauenswürdigen kopie/iu : /do not sign .*trusted copy/iu);
          if (finding.named) for (const part of [REFUSED[lang], ...finding[lang]]) assert.equal(times(text, part), 1, `${part}: ${text}`);
        }
      });
    });
  }
}

describe('"case migrate"', () => {
  const ALREADY = { de: 'Diese Akte ist schon in der neuen Ablage. Ein Umzug ist nicht nötig', en: 'This case is already in the new storage. There is no need to move it' } as const;
  const NOT_PASSED = { de: 'Die Akte besteht ihre Prüfung nicht. Es wurde nichts umgezogen.', en: 'The case does not pass its check. Nothing was moved.' } as const;

  for (const signed of [false, true]) {
    it(`says that a case in the new storage needs no move, and never sends to a backup (${signed ? 'signed' : 'never signed'})`, LIMIT, async () => {
      const c = await TestCase.make('ocfl', { signed, lines: 2 });
      for (const passphrase of [[], ['--signing-passphrase', 'env:SP']]) {
        for (const lang of LANGS) {
          const [target, empty] = [newPath('moved'), newPath('empty')];
          mkdirSync(empty);
          for (const to of [target, empty]) {
            const text = await refusal(c, ['case', 'migrate', c.dir, to, ...passphrase], lang);
            assert.equal(times(text, ALREADY[lang]), 1, text);
            assert.ok(text.includes(c.dir), text);
            assert.doesNotMatch(text, BACKUP);
            assert.doesNotMatch(text, LOG_DAMAGED[lang]);
          }
          assert.deepEqual([existsSync(target), readdirSync(empty)], [false, []], 'no new folder, and nothing in the one that was there');
        }
      }
      assert.equal(reasonOf(await failure(ocflCase.importLegacyCase(c.dir, newPath('moved'), { env: c.env }), 'the move')), 'moved-already');
      assert.equal((await c.check()).ok, true);
    });
  }

  /** What keeps an older case from passing its check. */
  const NOT_WHOLE: Readonly<Record<string, () => Promise<TestCase>>> = {
    'a capture is gone': async () => {
      const c = await TestCase.make('folder');
      await cases.addToCase(c.dir, capture);
      rmSync(c.path(basename(capture)), { recursive: true });
      return c;
    },
    ...Object.fromEntries(Object.entries(FINDINGS).map(([what, finding]) => [what, () => withFinding('folder', finding)])),
  };
  for (const [what, make] of Object.entries(NOT_WHOLE)) {
    it(`says that nothing was moved and names "case check", and does not call the log damaged: ${what}`, LIMIT, async () => {
      const c = await make();
      for (const lang of LANGS) {
        const target = newPath('moved');
        const text = await refusal(c, ['case', 'migrate', c.dir, target, '--signing-passphrase', 'env:SP'], lang);
        assert.equal(times(text, NOT_PASSED[lang]), 1, text);
        assert.match(text, /case check/u);
        assert.doesNotMatch(text, LOG_DAMAGED[lang]);
        assert.equal(existsSync(target), false);
      }
      assert.equal(reasonOf(await failure(ocflCase.importLegacyCase(c.dir, newPath('moved'), { env: c.env }), 'the move')), 'not-passed');
    });
  }
});

describe('"case encrypt" of a case without a log', () => {
  for (const layout of LAYOUTS) {
    it(`says that the log is missing (${layout})`, LIMIT, async () => {
      const c = await TestCase.make(layout, { lines: 2 });
      if (layout === 'ocfl') rmSync(await c.logObject(), { recursive: true });
      else rmSync(c.path('case-log.jsonl'));
      for (const lang of LANGS) {
        const target = newPath('locked');
        assert.equal(times(await refusal(c, ['case', 'encrypt', c.dir, target, '--passphrase', 'env:PP'], lang), LOG_MISSING[lang]), 1);
        assert.equal(existsSync(target), false);
      }
    });
  }
});
