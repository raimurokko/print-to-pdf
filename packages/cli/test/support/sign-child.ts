/**
 * What: Makes a signing key in a process of its own and holds at one point:
 *   says "at <point>" there, and "stop <what>" when a stop signal has been
 *   dealt with. With "keepsKeyFile" the key file cannot be removed; with
 *   "silent" nobody listens for what a stop signal did. With "state" it holds
 *   at that state of the disk instead, or lists them all; with "during" a
 *   signal comes in the middle of a file step; with "raced" someone else has
 *   just put a file with that text there. With
 *   "lang" the whole command line runs instead of the function behind it; it
 *   says for itself what it has to say, and is held "before" or "after" the
 *   statement is stored, or never.
 * Why: A stop signal, and an end without any warning, can only be tested in a
 *   process of its own. What the user reads then is only seen on the real
 *   command.
 * Security/quality: Test fixture only, never part of the tool. It writes with
 *   the synchronous call, as the process ends right after a signal.
 */
import fs, { existsSync, readdirSync, writeSync } from 'node:fs';
import promises, { type FileHandle } from 'node:fs/promises';
import { syncBuiltinESMExports } from 'node:module';
import { basename, dirname, join, relative } from 'node:path';
import { KEY_FILE, type Layout, QUIET, REAL_FS, sha, type SignFs, TestCase, type SignHooks } from './signing.ts';

/** The synchronous file steps in the middle of which a signal can come. */
const DURING = {
  'making the folder "casekey"': ['mkdirSync', (path: string) => basename(path) === 'casekey'],
  'writing the key file': ['writeFileSync', (path: string) => basename(dirname(path)) === 'casekey'],
  'writing the new case.json': ['writeFileSync', (path: string) => basename(path).includes('case.json')],
  'putting case.json in place': ['renameSync', (path: string) => basename(path).includes('case.json')],
  'removing the key file': ['rmSync', (path: string) => basename(dirname(path)) === 'casekey'],
  'removing the folder "casekey"': ['rmdirSync', (path: string) => basename(path) === 'casekey'],
  'removing the new case.json': ['rmSync', (path: string) => basename(path).includes('case.json')],
} as const satisfies Record<string, readonly [keyof SignFs, (path: string) => boolean]>;

/** The ways on from every place where this process is held. */
const waiting: (() => void)[] = [];

/**
 * What: Waits without end, and keeps everything the held run still uses.
 * Why: Nothing else refers to a run that never goes on. The garbage
 *   collector could then take a file it has open, and Node ends the process
 *   with an error for that, before the signal is dealt with.
 * Security/quality: The run is as it is in the middle of a file step, where
 *   the system refers to it. The timer keeps the process alive.
 */
function forever(): Promise<never> {
  setInterval(() => undefined, 1000);
  return new Promise<never>((resolve) => void waiting.push(resolve as () => void));
}

/** What the test wants: the folder of the case, the command and the point. */
const { base, command, point, keepsKeyFile, lang, layout, silent, state, during, raced } = JSON.parse(process.argv[2] as string) as { base: string; command: 'sign' | 'init'; point: string; keepsKeyFile?: boolean; lang?: 'de' | 'en'; layout?: Layout; silent?: boolean; state?: number | 'list'; during?: keyof typeof DURING; raced?: string };

/**
 * What: Runs "case sign" or "case init" as a user does. The next file step
 *   that is waited for, once the key file is there and the statement is
 *   missing ("before") or stored ("after"), never happens.
 * Why: The command line has no point for tests while a key is made; what
 *   lies in the case tells just as surely how far the run is.
 * Security/quality: Only the functions of this process are replaced. Nothing
 *   is held if the state never comes; the run then ends and says "done".
 */
async function wholeCommand(c: TestCase, language: 'de' | 'en'): Promise<void> {
  const { run } = await import('../../src/run.ts');
  /** Whether a statement is stored in the case, also in a version not listed yet. */
  const stored = (): boolean => existsSync(c.path('ocfl')) && readdirSync(c.path('ocfl'), { recursive: true }).some((n) => /[\\/]content[\\/]signatures[\\/]\d+\.json$/u.test(String(n)));
  let held = false;
  const reached = (): boolean => point !== 'never' && existsSync(c.path(KEY_FILE)) && stored() === (point === 'after');
  const lib = promises as unknown as Record<string, (...args: unknown[]) => Promise<unknown>>;
  for (const name of ['mkdir', 'writeFile', 'open', 'readFile', 'readdir', 'stat', 'lstat', 'rename', 'rm']) {
    const real = lib[name] as (...args: unknown[]) => Promise<unknown>;
    lib[name] = async (...args) => {
      if (!held && reached()) {
        held = true;
        writeSync(1, `at ${point}\n`);
      }
      if (held) await forever();
      return real(...args);
    };
  }
  if (keepsKeyFile === true) {
    const busy = (real: (path: string, ...rest: never[]) => void) => (path: string, ...rest: never[]): void => {
      if (path === c.path(KEY_FILE)) throw Object.assign(new Error('EBUSY: injected'), { code: 'EBUSY' });
      real(path, ...rest);
    };
    Object.assign(fs, { rmSync: busy(fs.rmSync as never), unlinkSync: busy(fs.unlinkSync as never) });
  }
  syncBuiltinESMExports();
  const code = await run(['case', command, c.dir, '--signing-passphrase', 'env:SP', ...QUIET, '--lang', language], c.env, { out: (t) => void writeSync(1, `${t}\n`), err: (t) => void writeSync(2, `${t}\n`) });
  writeSync(1, `code ${code}\n`);
}

/** Says something and stays there until a signal ends the process (test helper). */
async function hold(what: string): Promise<never> {
  writeSync(1, `${what}\n`);
  return forever();
}

/**
 * What: Looks at the case and the settings before and after every file step
 *   that is waited for, from the moment the key file is there. Each time
 *   something on the disk is new, it counts one state; "list" names them all,
 *   a number holds the run at that one.
 * Why: A signal is only handled while the run waits. So these states,
 *   together with the points, are all a signal can meet.
 * Security/quality: The real step is always done first and whole; only this
 *   process is changed. What a state holds is read from the disk, not from
 *   what the tool believes.
 */
function watchStates(c: TestCase): void {
  const lib = promises as unknown as Record<string, unknown>;
  const { existsSync: exists, lstatSync, readdirSync: list, readFileSync } = fs;
  let [last, n, looking] = ['', 0, false];
  const look = async (where: string): Promise<void> => {
    if (looking || (n === 0 && !exists(c.path(KEY_FILE)))) return;
    looking = true;
    const files = (list(c.base, { recursive: true }) as string[]).map((f) => f.replaceAll('\\', '/')).sort();
    const now = files.map((f) => `${f} ${lstatSync(join(c.base, f)).isFile() ? sha(readFileSync(join(c.base, f))) : ''}`).join('\n');
    looking = false;
    if (now === last) return;
    last = now;
    n += 1;
    const statement = files.some((f) => /^case\/(?:ocfl\/.*\/content\/)?signatures\/\d+\.json$/u.test(f));
    const named = Object.hasOwn(JSON.parse(readFileSync(c.path('case.json'), 'utf8')) as object, 'signing');
    const said = `state ${n} ${named ? 'whole' : statement ? 'finish' : 'before'} ${where}`;
    if (state === n) await hold(said);
    if (state === 'list') writeSync(1, `${said}\n`);
  };
  const around = (name: string, path: () => string, real: (...args: unknown[]) => Promise<unknown>) => async (...args: unknown[]): Promise<unknown> => {
    const where = `${name} ${path()}`;
    await look(`before ${where}`);
    try {
      return await real(...args);
    } finally {
      await look(`after ${where}`);
    }
  };
  const shown = (path: unknown): string =>
    relative(c.base, String(path)).replaceAll('\\', '/').replace(/[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}/gu, '<id>').replace(/[0-9a-f]{64}/gu, '<hash>').replace(/(?<=ocfl\/)(?:[0-9a-f]{3}\/)+/u, '');
  for (const name of ['access', 'appendFile', 'chmod', 'copyFile', 'cp', 'link', 'lstat', 'mkdir', 'open', 'readFile', 'readdir', 'realpath', 'rename', 'rm', 'rmdir', 'stat', 'truncate', 'unlink', 'utimes', 'writeFile']) {
    const real = lib[name] as (...args: unknown[]) => Promise<unknown>;
    lib[name] = async (...args: unknown[]) => {
      const got = await around(name, () => shown(args[0]), real)(...args);
      if (name !== 'open') return got;
      const handle = got as FileHandle as unknown as Record<string, (...a: unknown[]) => Promise<unknown>>;
      for (const step of ['appendFile', 'close', 'datasync', 'sync', 'truncate', 'write', 'writeFile']) handle[step] = around(`${name}.${step}`, () => shown(args[0]), (handle[step] as (...a: unknown[]) => Promise<unknown>).bind(handle));
      return handle;
    };
  }
  syncBuiltinESMExports();
}

/**
 * What: The file steps of the key as the test wants them: the key file cannot
 *   be removed, someone else is faster, or a signal comes during one step.
 * Why: These steps cannot be held, as they are never waited for.
 * Security/quality: Everything else is the real step. The signal is a real
 *   one, sent once, by this process to itself.
 */
function steps(): SignFs {
  const own: Record<string, (...args: never[]) => void> = { ...REAL_FS };
  if (keepsKeyFile === true) own['rmSync'] = () => {
    throw Object.assign(new Error('EBUSY: injected'), { code: 'EBUSY' });
  };
  if (raced !== undefined) own['writeFileSync'] = ((path: string, data: Uint8Array, options: { flag: 'wx'; mode: number }) => {
    if (DURING['writing the key file'][1](path)) REAL_FS.writeFileSync(path, new TextEncoder().encode(raced), options);
    REAL_FS.writeFileSync(path, data, options);
  }) as never;
  if (during !== undefined) {
    const [name, is] = DURING[during];
    const real = own[name] as (...args: unknown[]) => void;
    let sent = false;
    own[name] = ((...args: unknown[]) => {
      if (!sent && is(String(args[0]))) {
        sent = true;
        writeSync(1, `during ${during}\n`);
        process.kill(process.pid, 'SIGINT');
      }
      real(...args);
    }) as never;
  }
  return own as unknown as SignFs;
}

const hooks: SignHooks = {
  pause: async (at) => {
    if (at === point) await hold(`at ${at}`);
  },
  fs: steps(),
  ...(silent === true ? {} : { onStop: (what) => void writeSync(1, `stop ${what}\n`) }),
};
const c = new TestCase(layout ?? 'ocfl', base);
if (lang !== undefined) await wholeCommand(c, lang);
else {
  if (state !== undefined) watchStates(c);
  const made = command === 'init' ? c.init({ signed: true, hooks }) : c.sign({ hooks });
  // Whoever was faster makes the run fail; it then waits for the signal, too.
  await (raced !== undefined ? made.then(() => undefined, () => hold('at the error')) : made);
}
writeSync(1, 'done\n');
