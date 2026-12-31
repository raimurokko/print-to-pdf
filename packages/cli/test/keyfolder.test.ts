/**
 * What: Tests a case in which something that is no folder lies at "casekey",
 *   where the locked signing key belongs: a file, a link to one or to nowhere,
 *   or a link to a real folder. With and without a signing key, in both
 *   layouts.
 * Why: Behind a file or a dead link no key file can be and none can be made,
 *   so signing fails. The check must say so while a backup still exists, and
 *   must not call it a key file or an error of the evidence. Behind a link to
 *   a real folder signing works, but a copy of the case can lack the key.
 * Security/quality: The advice is followed as it is written. Temporary folders
 *   and settings only, no network.
 */
import './support/ownhome.ts';
import assert from 'node:assert/strict';
import { chmodSync, mkdirSync, renameSync, rmSync, symlinkSync, truncateSync, writeFileSync } from 'node:fs';
import { after, describe, it } from 'node:test';
import { checkEvent, LANGS, PASSED, said, times } from './support/checksaid.ts';
import { stateOf } from './support/notreal.ts';
import { KEY_FILE, type Layout, LAYOUTS, newPath, NO_LINKS, NO_LOCKING, refused, removeAll, TestCase } from './support/signing.ts';

/** Longest time for one test; each normally takes a few seconds. */
const LIMIT = { timeout: 120_000 } as const;
after(removeAll);

const TEXT = {
  de: 'Unter `casekey` liegt etwas, das kein Ordner ist. Dort kann keine Schlüsseldatei liegen, und die Akte lässt sich nicht signieren. Legen Sie es beiseite. Hatte die Akte einen Signaturschlüssel, holen Sie `casekey/signing.age` aus einer Sicherung.',
  en: 'Something that is not a folder lies at `casekey`. No key file can be there, and the case cannot be signed. Put it aside. If the case had a signing key, restore `casekey/signing.age` from a backup.',
} as const;
/** What is said if the folder is a link to a real one, and the key file is there; as everywhere here, several blanks count as one. */
const LINKED = {
  de: 'HINWEIS `casekey` ist ein Link auf einen anderen Ordner. Der Signaturschlüssel liegt damit nicht in der Akte, und in einer Kopie der Akte kann er fehlen. Signieren geht nur, solange der andere Ordner erreichbar ist. Löschen Sie dort nichts.',
  en: 'NOTE `casekey` is a link to another folder. So the signing key is not in the case, and a copy of the case may lack it. Signing only works while the other folder can be reached. Delete nothing there.',
} as const;
/** What is said of the key file itself in a case that is unchanged. */
const MISSING = {
  de: 'HINWEIS Die Akte ist unverändert, aber der Signaturschlüssel fehlt oder ist beschädigt. Neue Signaturen sind damit nicht möglich. Holen Sie `casekey/signing.age` aus einer Sicherung.',
  en: 'NOTE The case is unchanged, but the signing key is missing or damaged. New signatures are not possible without it. Restore `casekey/signing.age` from a backup.',
} as const;
const UNREADABLE = {
  de: 'HINWEIS Die Akte ist unverändert, aber die Schlüsseldatei `casekey/signing.age` ist nicht lesbar. Neue Signaturen sind damit nicht möglich. Prüfen Sie die Leserechte, oder holen Sie die Datei aus einer Sicherung.',
  en: 'NOTE The case is unchanged, but the key file `casekey/signing.age` cannot be read. New signatures are not possible without it. Check the read permission, or restore the file from a backup.',
} as const;
/** What is said of a key file; none of it fits here. */
const KEY_FILE_WORDS = { de: /fehlt oder ist beschädigt|ist nicht lesbar|es gibt eine schlüsseldatei/iu, en: /missing or damaged|cannot be read|there is a (?:signing )?key file/iu } as const;

const THINGS: ReadonlyArray<readonly [what: string, make: (path: string) => void, skip: string | false]> = [
  ['a file', (path) => writeFileSync(path, 'no folder'), false],
  ['a link to a file', (path) => {
    const file = newPath('file');
    writeFileSync(file, 'no folder');
    symlinkSync(file, path);
  }, NO_LINKS],
  ['a link that leads nowhere', (path) => symlinkSync(newPath('nowhere'), path), NO_LINKS],
];

for (const layout of LAYOUTS) {
  for (const signed of [false, true]) {
    describe(`at "casekey" of a ${signed ? 'signed case' : 'case that was never signed'} (${layout})`, () => {
      for (const [what, make, skip] of THINGS) {
        it(`${what} is named by the check, which passes, and signing writes nothing`, { ...LIMIT, skip }, async () => {
          const c = await TestCase.make(layout, { signed });
          const kept = newPath('kept');
          if (signed) renameSync(c.path('casekey'), kept);
          make(c.path('casekey'));
          const { code, event } = await checkEvent(c.dir, { env: c.env });
          assert.deepEqual([code, event['ok'], event['signingKeyFile'], Object.hasOwn(event, 'signingKeyFolderLinked')], [0, true, 'no-folder', false]);
          for (const lang of LANGS) {
            const r = await said(['case', 'check', c.dir], { lang, env: c.env });
            assert.equal(r.code, 0, r.text);
            assert.match(r.text, PASSED);
            assert.equal(times(r.text, TEXT[lang]), 1, r.text);
            assert.equal(times(r.text, LINKED[lang]), 0, r.text);
            assert.doesNotMatch(r.text.replace(/\s+/gu, ' ').replace(TEXT[lang], ''), KEY_FILE_WORDS[lang]);
          }
          await refused(c, () => c.sign(), 'case sign');

          // The advice: put it aside, and bring back the key file if there was one.
          rmSync(c.path('casekey'));
          if (signed) renameSync(kept, c.path('casekey'));
          const after = await checkEvent(c.dir, { env: c.env });
          assert.deepEqual([after.code, Object.hasOwn(after.event, 'signingKeyFile')], [0, false]);
          assert.equal((await c.sign()).created, !signed);
        });
      }

      it('an empty folder is nothing to speak of without a key, and a missing key file with one', LIMIT, async () => {
        const c = await TestCase.make(layout, { signed });
        if (signed) rmSync(c.path(KEY_FILE));
        else mkdirSync(c.path('casekey'));
        const { code, event } = await checkEvent(c.dir, { env: c.env });
        assert.deepEqual([code, event['signingKeyFile']], [0, signed ? 'missing' : undefined]);
      });
    });
  }
}

describe('"casekey" as a link to a real folder', { skip: NO_LINKS }, () => {
  /** A case whose key folder was moved elsewhere and linked; gives the case and that place (test helper). */
  async function linked(layout: Layout, signed = true): Promise<{ readonly c: TestCase; readonly place: string }> {
    const c = await TestCase.make(layout, { signed });
    const place = newPath('elsewhere');
    if (signed) renameSync(c.path('casekey'), place);
    else mkdirSync(place);
    symlinkSync(place, c.path('casekey'), 'dir');
    return { c, place };
  }

  /** The texts that a check must show once, of these four; the others not at all (test helper). */
  async function shows(c: TestCase, texts: ReadonlyArray<typeof LINKED | typeof MISSING | typeof UNREADABLE | typeof TEXT>): Promise<void> {
    for (const lang of LANGS) {
      const r = await said(['case', 'check', c.dir], { lang, env: c.env });
      assert.equal(r.code, 0, r.text);
      assert.match(r.text, PASSED);
      for (const text of [LINKED, MISSING, UNREADABLE, TEXT]) assert.equal(times(r.text, text[lang]), texts.includes(text) ? 1 : 0, `${text[lang]}\nin: ${r.text}`);
    }
  }

  /** Ways in which the key file behind the link is no good. */
  const DAMAGED: ReadonlyArray<readonly [what: string, make: (file: string) => void, state: string, text: typeof MISSING | typeof UNREADABLE, skip: string | false]> = [
    ['missing', (f) => rmSync(f), 'missing', MISSING, false],
    ['cut short', (f) => truncateSync(f, 40), 'damaged', MISSING, false],
    ['not readable', (f) => chmodSync(f, 0), 'unreadable', UNREADABLE, NO_LOCKING],
  ];

  for (const layout of LAYOUTS) {
    it(`is named in a signed case, which passes, and signing works (${layout})`, LIMIT, async () => {
      const { c, place } = await linked(layout);
      const kept = await stateOf(place);
      const { code, event } = await checkEvent(c.dir, { env: c.env });
      assert.deepEqual([code, event['ok'], event['signingKeyFolderLinked'], Object.hasOwn(event, 'signingKeyFile'), Object.hasOwn(event, 'notReal')], [0, true, true, false, false]);
      await shows(c, [LINKED]);
      assert.equal((await c.sign()).created, false, 'the key behind the link signs');
      assert.deepEqual(await stateOf(place), kept, 'nothing changes in the other folder');
    });

    it(`says nothing of a link if the folder is a real one (${layout})`, LIMIT, async () => {
      const c = await TestCase.make(layout, { signed: true });
      const { code, event } = await checkEvent(c.dir, { env: c.env });
      assert.deepEqual([code, Object.hasOwn(event, 'signingKeyFolderLinked')], [0, false]);
      await shows(c, []);
    });

    for (const [what, make, state, text, skip] of DAMAGED) {
      it(`is named together with a key file behind it that is ${what} (${layout})`, { ...LIMIT, skip }, async () => {
        const { c } = await linked(layout);
        const file = c.path(KEY_FILE);
        make(file);
        try {
          const { code, event } = await checkEvent(c.dir, { env: c.env });
          assert.deepEqual([code, event['ok'], event['signingKeyFolderLinked'], event['signingKeyFile']], [0, true, true, state]);
          await shows(c, [LINKED, text]);
        } finally {
          if (state === 'unreadable') chmodSync(file, 0o600);
        }
      });
    }

    it(`is in the way in a case without a signing key, as none is made there (${layout})`, LIMIT, async () => {
      const { c, place } = await linked(layout, false);
      const { code, event } = await checkEvent(c.dir, { env: c.env });
      assert.deepEqual([code, event['ok'], event['signingKeyFile'], Object.hasOwn(event, 'signingKeyFolderLinked')], [0, true, 'no-folder', false]);
      await shows(c, [TEXT]);
      await refused(c, () => c.sign(), 'case sign');
      assert.deepEqual(await stateOf(place), [], 'no key was put in the other folder');
    });
  }
});
