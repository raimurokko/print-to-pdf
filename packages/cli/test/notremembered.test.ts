/**
 * What: Tests a command on an encrypted case that did its work, but whose
 *   device cannot store the state it saw: the command tells its result, warns,
 *   and says so as "notRemembered" in the JSON output.
 * Why: The device would otherwise not notice later that an older version was
 *   put back, and a program that reads only the JSON output would never learn
 *   it.
 * Security/quality: Only writing into the settings folder of the test fails,
 *   as on a full disk; everything else is the real thing. No network.
 */
import './support/ownhome.ts';
import assert from 'node:assert/strict';
import { existsSync, mkdirSync } from 'node:fs';
import { after, describe, it } from 'node:test';
import { watched } from './support/journalfs.ts';
import { caseSign, newPath, PP, removeAll, TestCase } from './support/signing.ts';
import { command, LANGS } from './support/told.ts';

after(removeAll);

const TELLS = { de: /nicht (?:merken|gemerkt|gespeichert)|nicht speichern/iu, en: /not (?:be )?(?:remember|stor|sav)|cannot (?:be )?(?:remember|stor|sav)/iu } as const;

describe('a device that cannot store the state of a case', () => {
  it('still gives the whole result, with a warning and "notRemembered"', { timeout: 120_000 }, async () => {
    for (const lang of LANGS) {
      for (const fails of [false, true]) {
        const c = await TestCase.make('ocfl');
        const settings = newPath('settings');
        mkdirSync(settings);
        const [target, file] = [newPath('locked'), caseSign.pinFile({ PRINT_TO_PDF_CONFIG_DIR: settings })];
        let hit = false;
        const ran = await watched(settings, { fault: (s) => {
          if (!fails || s.kind === 'read' || !s.path.endsWith('.tmp')) return undefined;
          hit = true;
          return { at: 'before', code: 'ENOSPC' };
        } }, () => command(['case', 'encrypt', c.dir, target, '--passphrase', 'env:PP'], settings, { lang, env: { PP } }));
        assert.equal(ran.error, undefined);
        const r = ran.value;
        assert.ok(r !== undefined);
        assert.equal(hit, fails, 'storing was tried');
        assert.equal(r.code, 0, r.text);
        const done = r.events.filter((e) => e['action'] === 'encrypt');
        assert.deepEqual([done.length, done[0]?.['notRemembered'], existsSync(target), existsSync(file)], [1, fails ? true : undefined, true, !fails], JSON.stringify(r.events));
        assert.equal(TELLS[lang].test(r.text), fails, r.text);
        assert.equal(r.text.includes(file), fails, `the file is named: ${r.text}`);
      }
    }
  });
});
