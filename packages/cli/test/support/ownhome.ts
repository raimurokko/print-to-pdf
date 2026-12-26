/**
 * What: Gives the test file that loads this module a home folder and a
 *   settings folder of its own, and removes both when its process ends.
 *   Load it with the first import of every test file.
 * Why: The tool keeps its settings, its pinned cases and its cache in the
 *   user's home folder. A test that forgets to name another folder, or that
 *   calls run() with an empty environment, would read and change the real
 *   ones. The settings variable alone is not enough: with an empty
 *   environment the tool asks the system for the home folder.
 * Security/quality: The pinned cases protect real cases against an exchange
 *   or a rollback, so no test may touch them. Set per process and not in the
 *   npm script, so it also holds when one file is started alone; processes
 *   started by a test inherit it. LOCALAPPDATA stays as it is, because Chrome
 *   is looked for there on Windows. The folder for temporary files stays too.
 */
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

/** The home folder of this test process. */
export const OWN_HOME = mkdtempSync(join(tmpdir(), 'ptp-home-'));

/** The settings folder of this test process; a test that sets another one puts this one back. */
export const OWN_CONFIG_DIR = join(OWN_HOME, 'settings');

/** Every variable that leads to the home folder or the settings, on any of the three systems. */
export const OWN_ENV: Readonly<Record<string, string>> = {
  HOME: OWN_HOME,
  USERPROFILE: OWN_HOME,
  APPDATA: join(OWN_HOME, 'AppData', 'Roaming'),
  XDG_CONFIG_HOME: join(OWN_HOME, '.config'),
  XDG_CACHE_HOME: join(OWN_HOME, '.cache'),
  PRINT_TO_PDF_CONFIG_DIR: OWN_CONFIG_DIR,
};

/** What these variables held when the process started; undefined where one was not set. */
const START_ENV: Readonly<Record<string, string | undefined>> = Object.fromEntries(Object.keys(OWN_ENV).map((name) => [name, process.env[name]]));
Object.assign(process.env, OWN_ENV);

/**
 * What: On Windows, gives the process its real home folder back, but keeps
 *   the settings folder of its own. Does nothing on other systems.
 * Why: Only for the test with a real browser: Chrome does not answer on
 *   Windows when its home folder is an empty one.
 * Security/quality: PRINT_TO_PDF_CONFIG_DIR stays, so pinned cases and the
 *   device key stay apart. It must then be in the environment of every run()
 *   as well, because an empty one leads to the real folder again;
 *   ownhome.test.ts checks both, and that no other test file calls this.
 *   The parameters exist so that Windows can be tested on every system.
 */
export function realHomeOnWindows(env: NodeJS.ProcessEnv = process.env, start = START_ENV, os: NodeJS.Platform = process.platform): void {
  if (os !== 'win32') return;
  for (const name of Object.keys(OWN_ENV)) {
    if (name === 'PRINT_TO_PDF_CONFIG_DIR') continue;
    const value = start[name];
    if (value === undefined) delete env[name];
    else env[name] = value;
  }
}

// What: Removes the folder at the very end of the process.
// Why: Hooks of the test file may still use it, so a hook here could be early.
// Security/quality: Only the folder made above. A failure is said but fails
//   no test: what is left is test data in the folder for temporary files.
process.on('exit', () => {
  try {
    rmSync(OWN_HOME, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });
  } catch (error) {
    process.stderr.write(`Left behind: ${OWN_HOME} (${(error as NodeJS.ErrnoException).code ?? 'unknown'})\n`);
  }
});
