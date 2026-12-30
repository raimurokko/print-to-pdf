/**
 * What: Tests that "case open" warns about a key share in plain form that
 *   lies in a capture of the encrypted case, and opens the case all the same.
 * Why: Refusing would keep people from their own evidence. But the opened
 *   copy now holds the share, and whoever passes the copy on passes the share
 *   on, too, so the user has to learn in which capture it is.
 *   The share usually opens another case, so that one has to be named.
 * Security/quality: The value of the share must be in no message and no
 *   event; every output is searched for it. The share is invented and opens
 *   nothing. Temporary folders only, no network.
 */
import './support/ownhome.ts';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { basename, join } from 'node:path';
import { after, describe, it } from 'node:test';
import { times } from './support/checksaid.ts';
import { assertNoShareValue, saveCapture, share, textOf } from './support/keyshares.ts';
import { useTestLibraries } from './support/testlibs.ts';
import { command, LANGS } from './support/told.ts';

useTestLibraries('signing', 'passphrases');
// Loaded after the fast libraries are in place (see testlibs.ts).
const { addToCase, initCase } = await import('../src/case.ts');
const { encryptCase } = await import('../src/casecrypt.ts');
const { readOcflCase } = await import('../src/ocflcase.ts');

const LIMIT = { timeout: 120_000 } as const;
const PASS = 'burst swarm slender curve ability various';
const root = mkdtempSync(join(tmpdir(), 'ptp-openshares-'));
after(() => rmSync(root, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 }));

let count = 0;
/** A path that does not exist yet, below the folder of this run (test helper). */
const fresh = (name: string): string => join(root, `${++count}-${name}`);

/** The name of the file that holds the share. */
const FILE = 'notes.txt';

/**
 * What: An encrypted case with two captures; the second one holds the files
 *   "planted", by name. Gives the case and the names of the folders.
 * Why: The capture with the share must be told apart from another one.
 * Security/quality: The manifest does not list the file, which a check
 *   allows, so nothing but the search can find it.
 */
async function lockedCase(planted: Readonly<Record<string, Record<string, unknown>>> = {}): Promise<{ locked: string; clean: string; holding: string }> {
  const [plain, locked] = [fresh('plain'), fresh('locked')];
  await initCase(plain, {});
  const [clean, holding] = [await saveCapture(fresh('loose'), 1), await saveCapture(fresh('loose'), 2)];
  for (const c of [clean, holding]) await addToCase(plain, c);
  for (const [name, content] of Object.entries(planted)) writeFileSync(join(plain, basename(holding), name), textOf(content), { flag: 'wx' });
  await encryptCase(plain, locked, { recipients: [], passphrase: PASS });
  return { locked, clean: basename(clean), holding: basename(holding) };
}

describe('opening an encrypted case', () => {
  it('with a key share in a capture works and names the capture, but never the share', LIMIT, async () => {
    const { locked, clean, holding } = await lockedCase({ [FILE]: share() });
    for (const lang of LANGS) {
      const opened = fresh('opened');
      const r = await command(['case', 'open', locked, opened, '--passphrase', 'env:PP'], fresh('settings'), { lang, env: { PP: PASS } });
      assert.equal(r.code, 0, r.text);
      // The share really is in the copy, so there is something to warn of.
      const { store, members } = await readOcflCase(opened);
      assert.equal(members.length, 2);
      const member = members.find((m) => m.folder === holding);
      assert.ok(member !== undefined);
      assert.ok(Object.values((await store.captureInventory(member.captureId))?.versions ?? {}).some((v) => Object.values(v.state).flat().includes(`${holding}/${FILE}`)), 'the share is in the copy');

      const found = r.events.filter((e) => Object.hasOwn(e, 'keyShares'));
      assert.deepEqual(found.map((e) => e['action']), ['open'], `the event of the opening has "keyShares": ${JSON.stringify(r.events)}`);
      const told = JSON.stringify(found[0]?.['keyShares']);
      assert.deepEqual([told.includes(holding), told.includes(clean)], [true, false], told);
      assert.deepEqual([r.text.includes(holding), r.text.includes(clean)], [true, false], `${lang}: only the capture with the share is named:\n${r.text}`);
      assertNoShareValue(r.events);
      assertNoShareValue(r.text);
    }
  });

  it('without a key share says nothing about any', LIMIT, async () => {
    const { locked, holding } = await lockedCase();
    for (const lang of LANGS) {
      const r = await command(['case', 'open', locked, fresh('opened'), '--passphrase', 'env:PP'], fresh('settings'), { lang, env: { PP: PASS } });
      assert.equal(r.code, 0, r.text);
      assert.equal(r.events.some((e) => Object.hasOwn(e, 'keyShares')), false, JSON.stringify(r.events));
      assert.equal(r.text.includes(holding), false, r.text);
    }
  });

  /** What is said for the shares of one case, and for those that name none. */
  const SAYS = {
    de: { count: (found: number, needed: number) => `vorhanden: ${found}, nötig: ${needed}.`, rekey: (id: string) => `Bringen Sie die verschlüsselte Akte ${id} mit case rekey auf neue Schlüssel.`, unknown: 'Zu welcher Akte diese Teile gehören, ist nicht erkennbar:', ifKnown: 'Wissen Sie, zu welcher Akte sie gehören, und hat schon jemand anderes diese Akte oder den Beleg bekommen, bringen Sie die Akte, zu der die Teile gehören, mit case rekey auf neue Schlüssel.', any: /bringen sie die verschlüsselte akte/giu },
    en: { count: (found: number, needed: number) => `found: ${found}, needed: ${needed}.`, rekey: (id: string) => `Move the encrypted case ${id} to new keys with case rekey.`, unknown: 'It cannot be told which case these shares belong to:', ifKnown: 'If you know which case they belong to, and someone else already got this case or the capture, move the case the shares belong to to new keys with case rekey.', any: /move the encrypted case/giu },
  } as const;

  it('with key shares of other cases names each of them, how many shares there are, and which case needs new keys', LIMIT, async () => {
    const [one, two] = [share({ k: 2 }), share({ k: 3, n: 4 })] as const;
    const second = share({ caseId: two['caseId'], caseKeySha256: two['caseKeySha256'], k: 3, n: 4, index: 2 });
    const { locked } = await lockedCase({ 'one.txt': one, 'two-a.txt': two, 'two-b.txt': second });
    const own = (JSON.parse(readFileSync(join(locked, 'case.json'), 'utf8')) as { caseId: string }).caseId;
    for (const lang of LANGS) {
      const r = await command(['case', 'open', locked, fresh('opened'), '--passphrase', 'env:PP'], fresh('settings'), { lang, env: { PP: PASS } });
      assert.equal(r.code, 0, r.text);
      for (const [s, found, needed] of [[one, 1, 2], [two, 2, 3]] as const) {
        const id = s['caseId'] as string;
        assert.equal(times(r.text, SAYS[lang].rekey(id)), 1, r.text);
        const line = r.text.split('\n').find((l) => l.includes(id)) ?? '';
        assert.ok(line.includes((s['caseKeySha256'] as string).slice(0, 8)), `the beginning of the key: ${line}`);
        assert.ok(line.includes(SAYS[lang].count(found, needed)), line);
      }
      assert.equal(r.text.match(SAYS[lang].any)?.length, 2, 'no other case is to get new keys');
      assert.equal(r.text.includes(own), false, `the case that was opened is not named for it: ${r.text}`);
      assert.equal(r.text.includes(SAYS[lang].unknown), false, r.text);
    }
  });

  it('with a file whose details are not valid says that its case cannot be told, and names no case for new keys', LIMIT, async () => {
    const known = share();
    for (const others of [{}, { 'known.txt': known }]) {
      const { locked } = await lockedCase({ 'odd.txt': share({ k: 1 }), ...others });
      for (const lang of LANGS) {
        const r = await command(['case', 'open', locked, fresh('opened'), '--passphrase', 'env:PP'], fresh('settings'), { lang, env: { PP: PASS } });
        assert.equal(r.code, 0, r.text);
        const lines = r.text.split('\n').filter((l) => l.includes(SAYS[lang].unknown));
        assert.deepEqual([lines.length, lines[0]?.includes('odd.txt'), lines[0]?.includes('known.txt')], [1, true, false], r.text);
        assert.equal(r.text.match(SAYS[lang].any)?.length ?? 0, Object.keys(others).length, r.text);
        // For the file that names no case, only whoever knows it can act.
        assert.equal(times(r.text, SAYS[lang].ifKnown), 1, r.text);
        if (Object.keys(others).length > 0) assert.equal(times(r.text, SAYS[lang].rekey(known['caseId'] as string)), 1, r.text);
      }
    }
  });
});
