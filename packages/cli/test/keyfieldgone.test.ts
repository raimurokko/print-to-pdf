/**
 * What: Tests what "case sign" says of a case with signatures whose case.json
 *   names no signing key: each of the seven reasons, in German and English,
 *   and the folder of the case, not its case.json.
 * Why: The reason holds the warning that a case was rolled back or replaced. In
 *   the other language, or not at all, it is not understood, and the case is
 *   signed later all the same.
 * Security/quality: The sentences are written out here and not taken from the
 *   tool. No refusal may write anything. Temporary folders and settings only,
 *   no network.
 */
import './support/ownhome.ts';
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { rmSync } from 'node:fs';
import { after, describe, it } from 'node:test';
import { type Lang, LANGS, said } from './support/checksaid.ts';
import { almostSigned, caseSign, changed, contents, KEY_FILE, keyFile, newKey, plainSign, removeAll, TestCase, withField } from './support/signing.ts';
import { putRegisterLine } from './support/signsteps.ts';

/** Longest time for one test; each normally takes a few seconds. */
const LIMIT = { timeout: 120_000 } as const;
after(removeAll);

/** Everything before the reason, word for word. */
const BEFORE = {
  de: (dir: string) => `Die Akte hat Signaturen, aber case.json nennt keinen Signaturschlüssel. Er wurde wahrscheinlich entfernt. Es wurde nichts signiert. Bitte mit einer vertrauenswürdigen Kopie vergleichen: ${dir}. Grund: `,
  en: (dir: string) => `The case has signatures, but case.json names no signing key. The key was probably removed. Nothing was signed. Please compare the case with a trusted copy: ${dir}. Reason: `,
} as const;

/** The seven reasons, word for word. */
const REASONS = {
  'no key file': { de: 'Auch die Schlüsseldatei fehlt.', en: 'The key file is gone, too.' },
  'other statements': { de: 'Die Erklärungen in der Akte sind nicht die eines gerade angelegten Schlüssels.', en: 'The statements in the case are not those of a key that was just made.' },
  'device register': { de: 'Im Protokoll stehen Zeilen des Geräte-Registers.', en: 'The log has device register lines.' },
  'other key': { de: 'Die Erklärung wurde nicht mit diesem Schlüssel gemacht, oder sie ist beschädigt.', en: 'The statement was not made with this key, or it is damaged.' },
  'other state': { de: 'Die Erklärung passt nicht zum Stand dieser Akte.', en: 'The statement does not fit the state of this case.' },
  'other case.json': { de: 'case.json ist nicht die Fassung, die signiert wurde.', en: 'case.json is not the version that was signed.' },
  'not continued': {
    de: 'Die Akte passt nicht zu dem Stand, den dieses Gerät zuletzt gesehen hat: Sie wurde zurückgedreht oder ersetzt, oder sie hat einen anderen Schlüssel.',
    en: 'The case does not continue the state this device saw last: it was rolled back or replaced, or it has another key.',
  },
} as const satisfies Record<string, Record<Lang, string>>;

/**
 * What: A case with a genuine statement under the last number that is about
 *   other lines or names another case.
 * Why: Neither has to do with the key or with a damaged file, so each must
 *   get the reason about the state of the case.
 * Security/quality: Signed with the key of the case; only the named part
 *   differs.
 */
async function stated(change: { readonly upTo?: number; readonly caseId?: string }): Promise<TestCase> {
  const { c, key, full } = await almostSigned('ocfl', { statement: false });
  const { caseId, lines } = await c.state();
  const bytes = plainSign.statementBytes(change.caseId ?? caseId, lines.slice(0, change.upTo ?? lines.length), full, key.secretKey, new Date().toISOString(), 'state');
  await c.putLogFiles(new Map([[`signatures/${lines.length}.json`, bytes]]));
  return c;
}

/** The states, each with the one reason it must be given. */
const STATES: Readonly<Record<string, { readonly reason: keyof typeof REASONS; readonly make: () => Promise<TestCase> }>> = {
  'the key file is gone': { reason: 'no key file', make: async () => {
    const { c } = await almostSigned('ocfl');
    rmSync(c.path(KEY_FILE));
    return c;
  } },
  'a line was written after the statement': { reason: 'other statements', make: async () => {
    const { c, full } = await almostSigned('ocfl');
    await c.noteUnder(full);
    return c;
  } },
  'there are two statements': { reason: 'other statements', make: async () => {
    const { c, key, full } = await almostSigned('ocfl');
    await c.noteUnder(full);
    await c.putStatement(key, { caseJson: full });
    return c;
  } },
  'the case has a line of the device register': { reason: 'device register', make: async () => {
    const c = await TestCase.make('ocfl');
    await putRegisterLine(c);
    const key = newKey((await c.state()).caseId);
    c.putKeyFile(await keyFile(key));
    await c.putStatement(key, { caseJson: withField(c.json, key) });
    return c;
  } },
  'the key file holds another key': { reason: 'other key', make: async () => {
    const { c, key } = await almostSigned('ocfl');
    c.putKeyFile(await keyFile(newKey(key.caseId)));
    return c;
  } },
  'the statement is damaged': { reason: 'other key', make: async () => {
    const { c } = await almostSigned('ocfl', { statement: false });
    await c.putLogFiles(new Map([[`signatures/${(await c.state()).lines.length}.json`, new TextEncoder().encode('{"cut off')]]));
    return c;
  } },
  'the statement was made for a key-holder line': { reason: 'other state', make: async () => (await almostSigned('ocfl', { statement: 'keyholder-line' })).c },
  'the statement is about an earlier line': { reason: 'other state', make: () => stated({ upTo: 1 }) },
  'the statement names another case': { reason: 'other state', make: () => stated({ caseId: randomUUID() }) },
  'case.json was changed after signing': { reason: 'other case.json', make: async () => {
    const { c } = await almostSigned('ocfl');
    const info = JSON.parse(new TextDecoder().decode(c.json)) as Record<string, unknown>;
    c.json = new TextEncoder().encode(`${JSON.stringify({ ...info, title: 'Hafen Süd' }, null, 2)}\n`);
    return c;
  } },
  'this device remembers a longer case log': { reason: 'not continued', make: async () => {
    const { c, key } = await almostSigned('ocfl');
    await c.remember(caseSign.pinAt(key.fingerprint, [...(await c.state()).lines, 'a line that is gone'], true));
    return c;
  } },
  'this device remembers another key': { reason: 'not continued', make: async () => {
    const { c, key } = await almostSigned('ocfl');
    await c.remember(caseSign.pinAt(newKey(key.caseId).fingerprint, (await c.state()).lines, true));
    return c;
  } },
};

describe('"case sign" of a case with signatures whose case.json names no key', () => {
  it('is tested with every reason', () => {
    assert.deepEqual([...new Set(Object.values(STATES).map((s) => s.reason))].sort(), Object.keys(REASONS).sort());
  });

  for (const [what, { reason, make }] of Object.entries(STATES)) {
    it(`gives the reason in the language of the user, with the folder of the case: ${what}`, LIMIT, async () => {
      const c = await make();
      const was = contents(c.dir);
      for (const lang of LANGS) {
        const want = `${BEFORE[lang](c.dir)}${REASONS[reason][lang]}`;
        const r = await said(['case', 'sign', c.dir, '--signing-passphrase', 'env:SP'], { lang, env: c.env });
        assert.equal(r.code, 2, r.text);
        // The whole line, so nothing in another language can follow it.
        assert.deepEqual(r.text.split('\n').filter((l) => l.includes(BEFORE[lang]('').split(':')[0] as string)), [want], r.text);
        assert.equal(r.text.includes(c.path('case.json')), false, r.text);
        const json = await said(['case', 'sign', c.dir, '--signing-passphrase', 'env:SP'], { lang, env: c.env, json: true });
        const errors = json.out.split('\n').filter((l) => l !== '').map((l) => JSON.parse(l) as { event?: string; message?: string }).filter((e) => e.event === 'error');
        assert.deepEqual([json.code, errors.map((e) => e.message)], [2, [want]], json.text);
      }
      assert.deepEqual(changed(was, contents(c.dir)), [], 'nothing is written');
    });
  }
});
