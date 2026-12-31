/**
 * What: Tests what "case sign" and "case init" say when Ctrl+C stops them
 *   while they give a case its signing key: that the new key was taken back,
 *   that it must be finished, or that its file could not be removed.
 * Why: The process ends at once, so this line is all the user ever sees. A
 *   case that needs a further step and does not say so looks damaged later.
 * Security/quality: The real command runs in a process of its own and is held
 *   by the state of the case, not by a wait. The advice is then followed to
 *   the letter. Temporary folders and settings only, a short list of
 *   variables, one process at a time; no network.
 */
import './support/ownhome.ts';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { join } from 'node:path';
import { after, describe, it } from 'node:test';
import { KEY_FILE, NO_SIGNALS, ownTemp, removeAll, SP, type TestCase } from './support/signing.ts';
import { type Command, shows, start } from './support/signsteps.ts';
import { command as runCommand, type Lang, LANGS } from './support/told.ts';

after(removeAll);

const CHILD = join(import.meta.dirname, 'support', 'sign-child.ts');
/** Longest wait for one process, so one that never ends fails instead. */
const LIMIT_MS = 60_000;
const LIMIT = { timeout: 300_000, skip: NO_SIGNALS } as const;
const temp = ownTemp();
/** What "case sign" says of a new case with a key file and no event: both parts, as deleted files look the same. */
const WITHOUT_EVENT = {
  de: ['Das Protokoll der Akte fehlt oder ist leer', 'Es gibt eine Schlüsseldatei, aber kein Ereignis'],
  en: ['The case log is missing or empty', 'There is a signing key file but no event'],
} as const;

/** How a run ended and what it said. */
interface Stopped {
  readonly code: number | null;
  readonly out: string;
  readonly err: string;
}

/**
 * What: Runs the command in a process of its own and sends SIGINT once it is
 *   held; at "never" it runs to its end.
 * Why: A signal ends the whole process, so it cannot be the one of the
 *   tests.
 * Security/quality: One that never ends is killed; one that ends without
 *   having been held fails the test.
 */
async function stopped(c: TestCase, command: Command, point: 'before' | 'after' | 'never', lang: Lang, keepsKeyFile = false): Promise<Stopped> {
  const kept = Object.fromEntries(['PATH', 'SystemRoot', 'SYSTEMROOT'].flatMap((n) => (process.env[n] === undefined ? [] : [[n, process.env[n]]])));
  const child = spawn(process.execPath, [CHILD, JSON.stringify({ base: c.base, command, point, keepsKeyFile, lang })], { env: { ...kept, HOME: temp, USERPROFILE: temp, TMPDIR: temp, TMP: temp, TEMP: temp }, stdio: ['ignore', 'pipe', 'pipe'] });
  let [out, err, held] = ['', '', false];
  const timer = setTimeout(() => child.kill('SIGKILL'), LIMIT_MS);
  child.stderr.setEncoding('utf8').on('data', (d: string) => void (err += d));
  child.stdout.setEncoding('utf8').on('data', (d: string) => {
    out += d;
    if (held || !out.includes(`at ${point}\n`)) return;
    held = true;
    child.kill('SIGINT');
  });
  try {
    const code = await new Promise<number | null>((resolve, reject) => {
      child.once('error', reject);
      child.once('close', resolve);
    });
    assert.equal(held, point !== 'never', `held at ${point}: ${out}${err}`);
    return { code, out, err };
  } finally {
    clearTimeout(timer);
  }
}

/** The one message on the error output of a run that was stopped (test helper). */
function message(r: Stopped): string {
  assert.equal(r.code, 130, r.err);
  const lines = r.err.split('\n').filter((l) => l.trim() !== '');
  assert.equal(lines.length, 1, `exactly one message is on the error output:\n${r.err}`);
  return lines[0] as string;
}

describe('Ctrl+C while a case gets its signing key', () => {
  for (const command of ['sign', 'init'] as const) {
    it(`case ${command} without a signal says nothing on the error output`, LIMIT, async () => {
      const { c, before } = await start('ocfl', command);
      const r = await stopped(c, command, 'never', 'en');
      assert.deepEqual([r.out.includes('code 0\n'), r.err], [true, ''], r.out);
      await shows('whole', c, command, before);
    });

    it(`case ${command} before the statement is stored: takes the key back and says so`, LIMIT, async () => {
      for (const lang of LANGS) {
        const { c, before } = await start('ocfl', command);
        const r = await stopped(c, command, 'before', lang);
        await shows('before', c, command, before);
        message(r);
      }
    });

    it(`case ${command} after the statement is stored: names "case sign", and that finishes the key`, LIMIT, async () => {
      for (const lang of LANGS) {
        const { c } = await start('ocfl', command);
        const r = await stopped(c, command, 'after', lang);
        assert.equal((await c.check()).ok, false, 'the key is not finished');
        // The advice is followed first, so it is known to work either way.
        c.later();
        const signed = await c.cli('case', 'sign', c.dir, '--signing-passphrase', 'env:SP');
        assert.equal(signed.code, 0, signed.text);
        const check = await c.cli('case', 'check', c.dir);
        assert.equal(check.code, 0, check.text);
        const { signatures } = await c.check();
        assert.deepEqual([signatures?.signedUpTo, signatures?.unsignedAfter], [(await c.state()).lines.length, 0]);
        assert.match(message(r), /\bcase sign\b/u);
      }
    });

    it(`case ${command} before the statement is stored, and the key file cannot be removed: names the file`, LIMIT, async () => {
      for (const lang of LANGS) {
        const { c, before } = await start('ocfl', command);
        const r = await stopped(c, command, 'before', lang, true);
        assert.equal(c.hasKeyFile, true, 'the key file is left');
        await shows('cut', c, command, before);
        if (command === 'init') {
          const again = await runCommand(['case', 'sign', c.dir, '--signing-passphrase', 'env:SP'], c.env['PRINT_TO_PDF_CONFIG_DIR'] as string, { lang, env: { SP } });
          assert.equal(again.code, 2, again.text);
          for (const part of WITHOUT_EVENT[lang]) assert.ok(again.text.includes(part), again.text);
        }
        const said = message(r);
        assert.ok(said.replaceAll('\\', '/').includes(KEY_FILE), r.err);
        // The path stands alone at the end, so nobody takes words for a part of it.
        assert.ok(said.endsWith(`: ${c.dir}`), said);
        assert.equal(said.split(c.dir).length, 2, `the folder is named once: ${said}`);
      }
    });
  }

  it('the three endings have three different messages', LIMIT, async () => {
    const said: string[] = [];
    for (const [point, keeps] of [['before', false], ['after', false], ['before', true]] as const) {
      const { c } = await start('ocfl', 'sign');
      said.push(message(await stopped(c, 'sign', point, 'en', keeps)).replaceAll(c.dir, '<case>'));
    }
    assert.equal(new Set(said).size, 3, said.join('\n'));
  });
});
