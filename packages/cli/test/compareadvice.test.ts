/**
 * What: Tests that whoever has an encrypted case without a signing key is
 *   told to compare it with a trusted copy before adding one: by the check
 *   and by every command that needs the key.
 * Why: Adding a key signs the case as it is now. If someone exchanged it
 *   before, the signature would confirm the exchanged one, so the comparison
 *   has to come first, also in the text.
 * Security/quality: The case is made by hand like one of versions 0.19 to
 *   0.21, which had no signing key; for version 0.18 a sample that version
 *   wrote itself is used. Settings folders of the test only, no network.
 */
import './support/ownhome.ts';
import { bases, copyOf, KEY_FILE, place } from './support/journalcase.ts';
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, it } from 'node:test';
import { unpackSample } from './support/casesample.ts';
import { command, type Lang, LANGS } from './support/told.ts';

const LIMIT = { timeout: 120_000 } as const;
const COPY = { de: 'vertrauenswürdigen Kopie', en: 'trusted copy' } as const;
const ADD_KEY = '--add-signing-key';
const opening = ['--key-file', KEY_FILE];

/**
 * What: A copy of the case without a signing key that says which version made
 *   it.
 * Why: The advice depends on that version.
 * Security/quality: Only case.json of the copy is changed; the check still
 *   passes, as this field is not in the seal.
 */
function madeBy(version: string): string {
  const dir = copyOf(bases.dirs.unsigned);
  const file = join(dir, 'case.json');
  const info = JSON.parse(readFileSync(file, 'utf8')) as { tool: Record<string, unknown> };
  writeFileSync(file, `${JSON.stringify({ ...info, tool: { ...info.tool, version } }, null, 2)}\n`);
  return dir;
}

/** Shows that a text names the comparison, and before the way to add a key (test helper). */
function comparesFirst(text: string, lang: Lang, what: string): void {
  const [compare, add] = [text.indexOf(COPY[lang]), text.indexOf(ADD_KEY)];
  assert.ok(add >= 0, `${what}: the way to add a key is named:\n${text}`);
  assert.ok(compare >= 0, `${what}: "${COPY[lang]}" is missing:\n${text}`);
  assert.ok(compare < add, `${what}: the comparison comes first:\n${text}`);
}

/** The record of a device that could be registered. */
const DEVICE = await (async () => {
  const { createDevice, deviceFingerprint } = await import('../src/device.ts');
  const record = await createDevice('passphrase of the device 123', { PRINT_TO_PDF_CONFIG_DIR: place('device') });
  const file = place('device.json');
  writeFileSync(file, JSON.stringify(record));
  return { file, fingerprint: deviceFingerprint(record) };
})();

/** Every command that is refused because the case has no signing key. */
const REFUSED: Readonly<Record<string, readonly string[]>> = {
  sign: [],
  'hand-over': ['--to', 'Kim'],
  receive: [],
  role: ['--actor', 'Kim', '--role', 'examiner'],
  'device add': ['add', DEVICE.file, '--confirm', DEVICE.fingerprint],
  'device revoke': ['revoke', randomUUID(), '--reason', 'lost'],
};

describe('an encrypted case without a signing key', () => {
  for (const version of ['0.19.0', '0.20.0', '0.21.0']) {
    it(`case check names the comparison before adding a key (made by ${version})`, LIMIT, async () => {
      for (const lang of LANGS) {
        const r = await command(['case', 'check', madeBy(version)], place('settings'), { lang });
        assert.equal(r.code, 0, r.text);
        comparesFirst(r.text, lang, lang);
      }
    });
  }

  for (const [name, args] of Object.entries(REFUSED)) {
    it(`case ${name} is refused and names the comparison before adding a key`, LIMIT, async () => {
      for (const lang of LANGS) {
        const dir = madeBy('0.21.0');
        const r = await command(['case', name.split(' ')[0] as string, dir, ...args, ...opening], place('settings'), { lang });
        assert.equal(r.code, 2, r.text);
        comparesFirst(r.text, lang, lang);
      }
    });
  }

  it('case open works, and its hint about the missing record names the comparison before adding a key', LIMIT, async () => {
    for (const lang of LANGS) {
      const r = await command(['case', 'open', madeBy('0.21.0'), place('opened'), ...opening], place('settings'), { lang });
      assert.equal(r.code, 0, r.text);
      comparesFirst(r.text, lang, lang);
    }
  });
});

describe('a case of version 0.18, whose format has no signature', () => {
  /** The whole advice, word for word: it named the comparison first all along. */
  const ADVICE = {
    de: 'Hinweis: Diese Akte ist nicht signiert. Ihr Format (Version 0.18) kennt keine Signatur. Ob jemand die Akte ausgetauscht hat, ist nicht zu erkennen. Vergleichen Sie zuerst den Inhalt mit einer vertrauenswürdigen Kopie. Danach „case rekey“ nutzen: Das bringt die Akte in das neue Format und signiert, was jetzt darin steht.',
    en: 'Note: this case is not signed. Its format (version 0.18) has no signature. It cannot be told whether someone exchanged the case. Compare its content with a trusted copy first. Then use "case rekey": it moves the case into the new format and signs what is in it now.',
  } as const;

  it('keeps its advice: compare, then rekey, and nothing about adding a key', LIMIT, async () => {
    const { dir } = await unpackSample('format1', place('sample'));
    for (const lang of LANGS) {
      const r = await command(['case', 'check', dir], place('settings'), { lang });
      assert.equal(r.code, 0, r.text);
      assert.ok(r.text.split('\n').includes(ADVICE[lang]), r.text);
      assert.ok(!r.text.includes(ADD_KEY), r.text);
    }
  });
});
