/**
 * What: Tests that no test file can reach the real settings folder: each one
 *   loads the module for an own home folder first, and that module does what
 *   it says.
 * Why: One forgotten import is enough to fill the user's real list of pinned
 *   cases with test entries, and nobody would notice.
 * Security/quality: Reads the test files as text, so a file added later is
 *   checked as well. The last test uses a process and a home folder of its
 *   own, and looks at what is really on disk.
 */
import { OWN_CONFIG_DIR, OWN_ENV, OWN_HOME, realHomeOnWindows } from './support/ownhome.ts';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync } from 'node:fs';
import { homedir, tmpdir } from 'node:os';
import { basename, dirname, join, relative, sep } from 'node:path';
import { describe, it } from 'node:test';
import { pathToFileURL } from 'node:url';
import { cacheFolder } from '../src/adblock.ts';
import { configDir, pinFile } from '../src/casesign.ts';

const HERE = import.meta.dirname;
const MODULE = join(HERE, 'support', 'ownhome.ts');
const inside = (path: string) => path.startsWith(OWN_HOME + sep);

/**
 * What: What is wrong with one test file, or nothing.
 * Why: The import must come first: modules run in the order of their
 *   imports, and a later one could already have read the real folder. A test
 *   that removes a variable instead of putting it back undoes the module.
 *   Only the browser test may ask for the real home folder on Windows, and
 *   then no run() in it may get an empty environment.
 * Security/quality: Only comments may stand before the import, and an
 *   "import type" does not count, because it loads nothing.
 */
function problem(file: string, text: string): string | undefined {
  const code = text.replace(/^(?:\s+|\/\*[\s\S]*?\*\/|\/\/[^\n]*\n)*/u, '');
  const path = relative(dirname(file), MODULE).split(sep).join('/');
  const from = path.startsWith('.') ? path : `./${path}`;
  const first = /^import (?:\{ \w+(?:, \w+)* \} from )?'([^']+)';/u.exec(code)?.[1];
  if (first !== from) return `the first import must be '${from}'`;
  const removed = Object.keys(OWN_ENV).find((name) => new RegExp(`delete process\\.env(?:\\.|\\[['"])${name}\\b`, 'u').test(code));
  if (removed !== undefined) return `removes ${removed}; put the earlier value back instead`;
  if (basename(file) === 'ownhome.test.ts' || !code.includes('realHomeOnWindows')) return undefined;
  if (basename(file) !== 'e2e.test.ts') return 'only the browser test may use the real home folder';
  return /\],\s*\{\s*\}/u.test(code) ? 'a run() with an empty environment would use the real settings folder' : undefined;
}

describe('own home folder for tests', () => {
  it('is loaded first by every test file', () => {
    const files = readdirSync(HERE, { recursive: true, encoding: 'utf8' }).filter((name) => /\.test\.[cm]?[jt]s$/u.test(name));
    assert.ok(files.includes('ownhome.test.ts') && files.length > 30, 'test files not found');
    const wrong = files.map((name) => [name, problem(join(HERE, name), readFileSync(join(HERE, name), 'utf8'))] as const).filter(([, what]) => what !== undefined);
    assert.deepEqual(wrong, []);
  });

  it('is missed when it is absent, late, only a type, only a comment, or undone', () => {
    const file = join(HERE, 'new.test.ts');
    const own = "import './support/ownhome.ts';\n";
    assert.equal(problem(file, `/** Doc. */\n// Note.\n${own}`), undefined);
    assert.equal(problem(join(HERE, 'sub', 'new.test.ts'), "import '../support/ownhome.ts';\n"), undefined);
    for (const text of ['', "import assert from 'node:assert/strict';\n", `import assert from 'node:assert/strict';\n${own}`, `// ${own}`, `/* ${own} */`, "import type { OWN_HOME } from './support/ownhome.ts';\n"]) {
      assert.match(problem(file, text) ?? '', /first import/u, text);
    }
    for (const how of ["['HOME']", '["PRINT_TO_PDF_CONFIG_DIR"]', '.USERPROFILE']) assert.match(problem(file, `${own}delete process.env${how};\n`) ?? '', /removes/u, how);
    const real = "import { realHomeOnWindows } from './support/ownhome.ts';\nrealHomeOnWindows();\n";
    assert.match(problem(file, real) ?? '', /only the browser test/u);
    const browser = join(HERE, 'e2e.test.ts');
    assert.equal(problem(browser, `${real}await run(['x'], ENV, io);\n`), undefined);
    for (const call of ["run(['x'], {}, io)", "run(\n  ['x'],\n  {},\n  io,\n)"]) assert.match(problem(browser, `${real}await ${call};\n`) ?? '', /empty environment/u, call);
  });

  it('holds the settings, with and without an environment', () => {
    assert.equal(homedir(), OWN_HOME);
    assert.equal(configDir(), OWN_CONFIG_DIR);
    for (const path of [configDir(), configDir({}), pinFile(), pinFile({}), cacheFolder({})]) assert.ok(inside(path), path);
    // On Windows the cache follows LOCALAPPDATA, which stays as it is.
    if (process.platform !== 'win32') assert.ok(inside(cacheFolder()), cacheFolder());
    // Without the settings variable, but with the rest of the environment.
    assert.ok(inside(configDir({ ...process.env, PRINT_TO_PDF_CONFIG_DIR: '' })));
  });

  it('gives the browser test the real home folder on Windows only, never the real settings', () => {
    const start = { USERPROFILE: join('C:', 'Users', 'someone'), APPDATA: join('C:', 'Users', 'someone', 'AppData', 'Roaming'), PRINT_TO_PDF_CONFIG_DIR: 'real-settings' };
    const env: NodeJS.ProcessEnv = { ...OWN_ENV, OTHER: 'kept' };
    for (const os of ['darwin', 'linux'] as const) realHomeOnWindows(env, start, os);
    assert.deepEqual(env, { ...OWN_ENV, OTHER: 'kept' });
    realHomeOnWindows(env, start, 'win32');
    // Variables that were not set at the start are gone, not empty.
    assert.deepEqual(env, { USERPROFILE: start.USERPROFILE, APPDATA: start.APPDATA, PRINT_TO_PDF_CONFIG_DIR: OWN_CONFIG_DIR, OTHER: 'kept' });
    assert.equal(configDir(env), OWN_CONFIG_DIR);
  });

  it('leaves the home folder a test was started with untouched, and removes its own', () => {
    const start = mkdtempSync(join(tmpdir(), 'ptp-start-'));
    try {
      const url = (path: string) => JSON.stringify(pathToFileURL(path).href);
      const code = `
        const { OWN_HOME, realHomeOnWindows } = await import(${url(MODULE)});
        const { pinFile, writePin } = await import(${url(join(HERE, '..', 'src', 'casesign.ts'))});
        const { existsSync } = await import('node:fs');
        const pin = { fingerprint: 'f'.repeat(64), seq: 1, lineSha256: 'e'.repeat(64), verified: false };
        for (const env of [undefined, {}]) {
          await writePin('case', [], pin, env);
          if (!existsSync(pinFile(env))) throw new Error('nothing written');
        }
        // As on Windows: the values from the start of the process come back.
        realHomeOnWindows(process.env, undefined, 'win32');
        process.stdout.write(JSON.stringify([OWN_HOME, process.env.HOME, process.env.APPDATA, pinFile()]));`;
      const env = { ...process.env, ...Object.fromEntries(Object.keys(OWN_ENV).map((name) => [name, start])) };
      const [own, home, appData, pins] = JSON.parse(execFileSync(process.execPath, ['--input-type=module', '-e', code], { env, encoding: 'utf8' })) as [string, string, string, string];
      assert.deepEqual([home, appData], [start, start]);
      assert.ok(pins.startsWith(own + sep), pins);
      assert.deepEqual(readdirSync(start), []);
      assert.equal(existsSync(own), false);
    } finally {
      rmSync(start, { recursive: true, force: true });
    }
  });
});
