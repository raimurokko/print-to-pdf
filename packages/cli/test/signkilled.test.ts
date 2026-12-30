/**
 * What: Tests what every command says after "case sign" or "case init" was
 *   really killed once its statement was stored: run "case sign" again. And
 *   that nothing gives this advice for states that only look alike.
 * Why: Only "case sign" can finish such a case. Whoever is sent to a new case
 *   instead gives up a whole one; whoever signs a case whose key was taken out
 *   may confirm someone else's change.
 * Security/quality: The runs are ended by SIGKILL at known points, not after a
 *   wait. The advice is followed as it is written, before and after the
 *   refused commands. Temporary folders and settings only, no network.
 */
import './support/ownhome.ts';
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { existsSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { basename, join } from 'node:path';
import { after, before, describe, it } from 'node:test';
import { checkEvent, type Lang, LANGS, PASSED, said, times } from './support/checksaid.ts';
import { saveCapture } from './support/keyshares.ts';
import { almostSigned, changed, contents, failure, KEY_FILE, keyFile, type Layout, newKey, newPath, ocflCase, plainSign, type Point, reasonOf, refused, removeAll, STORAGE_POINTS, TestCase, withField } from './support/signing.ts';
import { type Command, putRegisterLine } from './support/signsteps.ts';
import { stoppedAt } from './support/signstop.ts';

const { createDevice, deviceFingerprint } = await import('../src/device.ts');

/** Longest time for one test; each normally takes a few seconds. */
const LIMIT = { timeout: 180_000 } as const;
after(removeAll);

const ADVICE = {
  de: 'Haben Sie gerade `case sign` oder `case init` gestartet, und wurde der Befehl abgebrochen? Dann starten Sie zuerst `case sign` mit demselben Passwort noch einmal. Das stellt den Schlüssel fertig. Sonst signieren Sie nicht, bevor Sie die Akte mit einer vertrauenswürdigen Kopie verglichen haben.',
  en: 'Did you just run `case sign` or `case init`, and was it interrupted? Then first run `case sign` again with the same passphrase. It finishes the key. Otherwise do not sign before you have compared the case with a trusted copy.',
} as const;
/** What a refused command says before the advice, word for word. An interrupted step may have been completed first, so "nothing was written" would be wrong. */
const NOT_CARRIED_OUT = {
  de: 'Der Signaturschlüssel der Akte ist nicht fertig angelegt, oder er wurde entfernt. Ihr Befehl wurde nicht ausgeführt.',
  en: 'The signing key of the case is not finished, or it was removed. Your command was not carried out.',
} as const;
const NOTHING_WRITTEN = { de: /es wurde nichts geschrieben/iu, en: /nothing was written/iu } as const;
/** Someone may as well have taken the key out, so the question stays. */
const REMOVED = { de: 'Wurde der Schlüssel entfernt?', en: 'was the key removed?' } as const;
/** What a step cut short is told here, and what it usually is told. */
const SEE_SIGNATURE = { de: 'Was Sie als Nächstes tun, steht bei „Signatur der Akte“.', en: 'What to do next is said at "Case signature".' } as const;
const NEXT_COMPLETES = { de: 'schließt den Schritt ab', en: 'completes the step' } as const;
/** The advice that would give up a whole case. */
const NEW_CASE = { de: /case init\)|neuen akte/iu, en: /case init\)|new case/iu } as const;

/** The points after the statement was moved into the storage and before case.json names the key. */
const POINTS: readonly Point[] = ['sign-version-moved', 'sign-inventory-placed', 'sign-statement-stored', 'sign-case-json-written'];

let captures: string[] = [];
let device: { file: string; fingerprint: string };
before(async () => {
  captures = await Promise.all([1, 2].map((n) => saveCapture(newPath('captures'), n)));
  const record = await createDevice('geraete-passwort-123', { PRINT_TO_PDF_CONFIG_DIR: newPath('device') });
  device = { file: newPath('device.json'), fingerprint: deviceFingerprint(record) };
  writeFileSync(device.file, JSON.stringify(record));
}, LIMIT);

/** The commands that must send the user to "case sign"; a new case has no capture yet whose chain could be written. */
const COMMANDS: Readonly<Record<string, { readonly args: (c: TestCase, target: string) => string[]; readonly capture?: true }>> = {
  note: { args: (c) => ['case', 'note', c.dir, '--note', 'afterwards'] },
  add: { args: (c) => ['case', 'add', c.dir, captures[1] as string] },
  custody: { args: (c) => ['custody', join(c.dir, basename(captures[0] as string)), '--action', 'note', '--note', 'afterwards'], capture: true },
  device: { args: (c) => ['case', 'device', c.dir, 'add', device.file, '--confirm', device.fingerprint, '--signing-passphrase', 'env:SP'] },
  encrypt: { args: (c, target) => ['case', 'encrypt', c.dir, target, '--passphrase', 'env:PP'] },
};

/** A case whose key was cut off at a point by the end of the process (test helper). */
async function killed(command: Command, point: Point): Promise<TestCase> {
  const c = command === 'init' ? new TestCase('ocfl') : await TestCase.make('ocfl', { lines: 2 });
  if (command === 'sign') await ocflCase.importCapture(c.dir, captures[0] as string, { copied: true });
  const r = await stoppedAt(c, command, point, 'SIGKILL');
  assert.ok(!r.out.includes('stop '), 'nothing could be taken back');
  assert.equal(c.hasKeyFile, true);
  c.later();
  return c;
}

/**
 * What: Shows that "case sign" with the same passphrase finishes the key and
 *   that the case then passes its check, signed up to its last line.
 * Why: An advice that does not work is worse than none.
 * Security/quality: Uses the commands, as a user does.
 */
async function signHelps(c: TestCase, lang: Lang): Promise<void> {
  const signed = await said(['case', 'sign', c.dir, '--signing-passphrase', 'env:SP'], { lang, env: c.env });
  assert.equal(signed.code, 0, signed.text);
  const check = await said(['case', 'check', c.dir], { lang, env: c.env });
  assert.equal(check.code, 0, check.text);
  assert.match(check.text, PASSED);
  assert.equal(times(check.text, ADVICE[lang]), 0, check.text);
  const { signatures } = await c.check();
  assert.deepEqual([signatures?.signedUpTo, signatures?.unsignedAfter], [(await c.state()).lines.length, 0]);
}

for (const command of ['sign', 'init'] as const) {
  describe(`after "case ${command}" was killed once its statement was stored`, () => {
    for (const point of POINTS) {
      it(`the check asks whether the key was removed, then names "case sign" (${point})`, LIMIT, async () => {
        const c = await killed(command, point);
        const was = contents(c.dir);
        const { code, event } = await checkEvent(c.dir, { env: c.env });
        const signatures = event['signatures'] as { canFinish?: unknown; finding?: unknown } | undefined;
        assert.deepEqual([code, signatures?.canFinish, signatures?.finding], [1, true, 'key-without-field'], JSON.stringify(event));
        const begun = STORAGE_POINTS.includes(point);
        assert.equal(Object.hasOwn(event, 'begunIn'), begun, JSON.stringify(event));
        for (const lang of LANGS) {
          const { code: exit, text } = await said(['case', 'check', c.dir], { lang, env: c.env });
          assert.equal(exit, 1, text);
          assert.equal(times(text, ADVICE[lang]), 1, text);
          const asks = text.indexOf(REMOVED[lang]);
          assert.ok(asks >= 0 && asks < text.replaceAll('\n', ' ').indexOf(ADVICE[lang].slice(0, 40)), `the question comes first: ${text}`);
          assert.equal(times(text, SEE_SIGNATURE[lang]), begun ? 1 : 0, text);
          assert.equal(times(text, NEXT_COMPLETES[lang]), 0, `the next command does not complete it: ${text}`);
          assert.doesNotMatch(text, NEW_CASE[lang]);
        }
        assert.deepEqual(changed(was, contents(c.dir)), [], 'the check only reads');
        await signHelps(c, 'en');
      });

      it(`every command that writes names "case sign", and that still works afterwards (${point})`, LIMIT, async () => {
        const c = await killed(command, point);
        const [json, { lines }] = [c.json, await c.state()];
        for (const [name, { args, capture }] of Object.entries(COMMANDS)) {
          if (capture === true && command === 'init') continue;
          for (const lang of LANGS) {
            // Each on the state right after the end, and all of them on one case.
            const fresh = await c.copy();
            // The copy's locks are new files; they are those of the dead run.
            fresh.later();
            for (const at of [fresh, c]) {
              const target = newPath('target');
              const r = await said(args(at, target), { lang, env: at.env });
              assert.equal(r.code, 2, `${name}: ${r.text}`);
              assert.equal(times(r.text, ADVICE[lang]), 1, `${name}: ${r.text}`);
              assert.equal(times(r.text, `${NOT_CARRIED_OUT[lang]} ${ADVICE[lang]}`), 1, `${name}: ${r.text}`);
              assert.doesNotMatch(r.text, NOTHING_WRITTEN[lang], name);
              assert.doesNotMatch(r.text, NEW_CASE[lang], name);
              assert.deepEqual([at.json, (await at.state()).lines], [json, lines], `${name}: nothing is entered`);
              assert.equal(existsSync(target), false, name);
            }
          }
        }
        assert.equal(reasonOf(await failure(c.guard(), 'capture and custody')), 'sign-first');
        assert.equal(reasonOf(await failure(c.guard({ compareOnly: true }), 'before encrypting')), 'sign-first');
        assert.equal(reasonOf(await failure(c.note(), 'case note')), 'sign-first');
        await signHelps(c, 'de');
      });
    }
  });
}

/**
 * What: A case with a key file and one genuine statement that names the wrong
 *   thing: it covers only the first "upTo" lines, names another case, or lies
 *   under the number "as" instead of its own.
 * Why: The name of the file, the case, the line and its checksum each have to
 *   fit; a check that skips one of them gives an advice that does not work.
 * Security/quality: Signed with the very key of the key file, so nothing but
 *   the changed part can give it away.
 */
async function misplaced(change: { readonly as?: number; readonly upTo?: number; readonly caseId?: string }): Promise<TestCase> {
  const { c, key, full } = await almostSigned('ocfl', { statement: false });
  const { caseId, lines } = await c.state();
  assert.equal(lines.length, 2);
  const bytes = plainSign.statementBytes(change.caseId ?? caseId, lines.slice(0, change.upTo ?? lines.length), full, key.secretKey, new Date().toISOString(), 'state');
  await c.putLogFiles(new Map([[`signatures/${change.as ?? lines.length}.json`, bytes]]));
  return c;
}

/** States that look alike, but that "case sign" cannot or must not finish. */
const OTHERS: Readonly<Record<string, () => Promise<TestCase>>> = {
  'there is no statement': async () => (await almostSigned('ocfl', { statement: false })).c,
  'a line was written after the statement': async () => {
    const { c, full } = await almostSigned('ocfl');
    await c.noteUnder(full);
    return c;
  },
  'the case has a line of the device register': async () => {
    const c = await TestCase.make('ocfl');
    await putRegisterLine(c);
    const key = newKey((await c.state()).caseId);
    c.putKeyFile(await keyFile(key));
    await c.putStatement(key, { caseJson: withField(c.json, key) });
    return c;
  },
  'there are two statements': async () => {
    const { c, key, full } = await almostSigned('ocfl');
    await c.noteUnder(full);
    await c.putStatement(key, { caseJson: full });
    return c;
  },
  'the key file is gone': async () => {
    const { c } = await almostSigned('ocfl');
    rmSync(c.path(KEY_FILE));
    return c;
  },
  'the key file is damaged': async () => {
    const { c } = await almostSigned('ocfl');
    c.putKeyFile(new Uint8Array(readFileSync(c.path(KEY_FILE))).subarray(0, 40));
    return c;
  },
  'the right statement lies under the number of an earlier line': () => misplaced({ as: 1 }),
  'the statement under the last number is about the first line': () => misplaced({ upTo: 1 }),
  'the statement names another case': () => misplaced({ caseId: randomUUID() }),
  'the statement was made for a key-holder line': async () => (await almostSigned('ocfl', { statement: 'keyholder-line' })).c,
};

describe('the advice to run "case sign" first', () => {
  it('is given for a case put together from its parts, so the cases below differ in one thing only', LIMIT, async () => {
    const { c } = await almostSigned('ocfl');
    assert.equal((((await checkEvent(c.dir)).event['signatures']) as { canFinish?: unknown }).canFinish, true);
    for (const lang of LANGS) assert.equal(times((await said(['case', 'check', c.dir], { lang })).text, ADVICE[lang]), 1);
  });

  for (const [what, make] of Object.entries(OTHERS)) {
    it(`is not given if ${what}`, LIMIT, async () => {
      const c = await make();
      const { code, event } = await checkEvent(c.dir, { env: c.env });
      assert.equal(code, 1);
      assert.equal(Object.hasOwn(event['signatures'] as object, 'canFinish'), false, JSON.stringify(event));
      for (const lang of LANGS) {
        const check = await said(['case', 'check', c.dir], { lang, env: c.env });
        assert.deepEqual([times(check.text, ADVICE[lang]), times(check.text, SEE_SIGNATURE[lang])], [0, 0], check.text);
        // Such a case has no capture; the guard below stands for custody.
        for (const name of ['device', 'encrypt']) {
          const r = await said((COMMANDS[name] as (typeof COMMANDS)[string]).args(c, newPath('target')), { lang, env: c.env });
          assert.equal(r.code, 2, r.text);
          assert.equal(times(r.text, ADVICE[lang]), 0, `${name}: ${r.text}`);
        }
      }
      for (const compareOnly of [false, true]) assert.notEqual(reasonOf(await refused(c, () => c.guard({ compareOnly }), 'the guard')), 'sign-first');
      // The advice would not work: "case sign" refuses the case.
      const was = contents(c.dir);
      const sign = await said(['case', 'sign', c.dir, '--signing-passphrase', 'env:SP'], { env: c.env });
      assert.equal(sign.code, 2, sign.text);
      assert.deepEqual(changed(was, contents(c.dir)), [], 'and writes nothing');
    });
  }

  it('is not given in the older layout, in which "case sign" does not work', LIMIT, async () => {
    const layout: Layout = 'folder';
    const { c } = await almostSigned(layout);
    assert.equal((await said(['case', 'sign', c.dir, '--signing-passphrase', 'env:SP'], { env: c.env })).code, 2, 'the command refuses this layout');
    const { event } = await checkEvent(c.dir, { env: c.env });
    assert.equal(Object.hasOwn(event['signatures'] as object, 'canFinish'), false);
    for (const lang of LANGS) assert.equal(times((await said(['case', 'check', c.dir], { lang, env: c.env })).text, ADVICE[lang]), 0);
  });
});
