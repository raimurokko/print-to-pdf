/**
 * What: Runs the tool's own command line with a stand-in for the PDF/A
 *   validator that says when a check has begun and then waits or answers,
 *   sends the tool a real signal at a known moment, and tells how it ended
 *   and what it left behind (see stopvalidator-child.ts).
 * Why: What stays after a stop can only be seen from outside, once the
 *   process is gone; and no test may depend on how fast the computer is.
 * Security/quality: Everything lies below one private folder of the test. A
 *   run gets a short list of variables; its PATH holds nothing but the
 *   stand-in, so a real validator, Docker or Podman can never be started.
 *   No network. Only processes started here get a signal.
 */
import { spawn } from 'node:child_process';
import { chmodSync, cpSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, realpathSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { basename, join } from 'node:path';
import { pathToFileURL } from 'node:url';

/** On Windows a signal from another process ends the tool at once, so these tests cannot bring one about there. */
export const NO_SIGNALS = process.platform === 'win32' ? 'no catchable stop signals from another process on Windows' : false;
/** Whether an installed Chrome is started as well; otherwise only the stand-in for it. */
export const LIVE = process.env['PTP_E2E'] === '1';
/** How the private folders for the validator begin. */
export const PREFIX = 'ptp-verapdf-';

/** Where a run is held until the signal has come (or for good). */
export type Hold =
  /** While the validator works on its n-th file. */
  | { readonly check: number }
  /** While the PDF is being written for the validator: half of it is there. */
  | { readonly writing: true }
  /** While the validator's folder is being removed after a check: nothing is gone yet. */
  | { readonly removing: true }
  /** While the n-th page loads. */
  | { readonly load: number }
  /** Before the first step "read <name>" or "write <name>" that fits the pattern. */
  | { readonly file: string };

/** What the child process does differently from a usual run. */
export interface Plan {
  /** Folder where the run leaves its marks. */
  readonly marks: string;
  readonly browser: 'stand-in' | 'chrome';
  readonly hold?: Hold;
  /** Removing a folder of the validator fails with this code, always. */
  readonly keep?: string;
  /** Writing the PDF for the validator fails half way with this code. */
  readonly full?: string;
}

/** What a test asks for. */
export interface Asked extends Partial<Omit<Plan, 'marks'>> {
  readonly signal?: NodeJS.Signals;
  /** Which validator is there; "local" if not given. */
  readonly validator?: 'local' | 'docker' | 'podman' | 'none';
  /** What it says; "pass" if not given. "broken" is no report at all. */
  readonly answer?: 'pass' | 'fail' | 'broken';
  /** Addresses to capture; one if not given. */
  readonly urls?: readonly string[];
  /** Whether the run gives its output as JSON lines ("--json"). */
  readonly json?: boolean;
  /** Called before the run starts, with its folder for temporary files. */
  readonly prepare?: (temp: string) => void;
}

/** How a run ended and what is left of it. */
export interface Ended {
  readonly code: number | null;
  readonly signal: NodeJS.Signals | null;
  readonly out: string;
  readonly err: string;
  /** The tool's own folders still in the folder for temporary files. */
  readonly left: readonly string[];
  /** Folders ever made for the validator. */
  readonly made: readonly string[];
  /** For each check, the first line of the file the validator was given. */
  readonly checked: readonly string[];
  /** Rights of the validator's folder at the moment of the signal, if there was one. */
  readonly rights: number | undefined;
  /** What lay in the validator's folder at that moment. */
  readonly held: readonly string[];
  /** Whether a browser was started, and whether it is still there. */
  readonly browser: 'none' | 'ended' | 'running';
}

const CHILD = pathToFileURL(join(import.meta.dirname, 'stopvalidator-child.ts')).href;
const MAIN = join(import.meta.dirname, '..', '..', 'src', 'main.ts');
/** Longest wait for one run; several times what it takes. */
const RUN_LIMIT_MS = 45_000;
/** After a signal that does not end the run, the hold is let go after this time. */
const LET_GO_MS = 700;
/** How many runs go side by side. */
const SIDE_BY_SIDE = 3;
const PASSPHRASE = 'burst swarm slender curve ability various';
/** No network, no device key, and only what a PDF/A check needs. */
const QUIET = ['--no-timestamp', '--no-trusted-list'];
const QUICK = [...QUIET, '--no-device', '--no-adblock', '--no-time-sync', '--no-tdm-check', '--no-network-evidence', '--no-article', '--no-mhtml', '--no-screenshot', '--no-wacz'];
/** The stand-in for a browser never asks for this page. */
export const PAGE = 'http://127.0.0.1:9/article';

/**
 * The stand-in for "verapdf", "docker" and "podman". It notes the first line
 * of the file it was given, and holds at the check named in PTP_HOLD until
 * "go" is there, its folder is gone, or a minute is over, so none outlives
 * the tests.
 */
const STAND_IN = `#!/bin/sh
case "$1 $2" in "--version "*|"image inspect") echo 'stand-in 0.0.0'; exit 0;; esac
f=
for a; do
  case "$a" in type=bind,source=*) f=\${a#type=bind,source=}; f=\${f%%,target=*}/input.pdf;; esac
  last=$a
done
[ -n "$f" ] || f=$last
first=
read -r first < "$f"
n=1
while [ -e "$PTP_MARKS/check-$n" ]; do n=$((n + 1)); done
printf '%s\\n' "$first" > "$PTP_MARKS/new"
/bin/mv "$PTP_MARKS/new" "$PTP_MARKS/check-$n"
i=0
while [ "$n" = "$PTP_HOLD" ] && [ ! -e "$PTP_MARKS/go" ] && [ -d "$PTP_MARKS" ] && [ "$i" -lt 1200 ]; do /bin/sleep 0.05; i=$((i + 1)); done
case "$PTP_ANSWER" in
  pass) echo '{"report":{"jobs":[{"validationResult":[{"compliant":true}]}]}}';;
  fail) echo '{"report":{"jobs":[{"validationResult":[{"compliant":false}]}]}}'; exit 1;;
  *) echo 'java.lang.OutOfMemoryError'; exit 1;;
esac
`;

let root = '';
let count = 0;
let running = 0;
const waiting: Array<() => void> = [];
/** Cases and a saved capture, made once and copied for every run. */
const bases = { captures: '', plain: '', locked: '' };

/** The commands that check a PDF, each with its arguments for one run. */
const COMMANDS = {
  capture: (dir: string) => [join(dir, 'list.txt'), '--out', join(dir, 'work'), ...QUICK],
  'capture into an encrypted case': (dir: string) => [join(dir, 'list.txt'), '--case', join(dir, 'work'), ...QUICK],
  'case report': (dir: string) => ['case', 'report', join(dir, 'work'), ...QUIET],
  validate: (dir: string) => ['validate', join(dir, 'work'), ...QUIET],
} as const;
export type Command = keyof typeof COMMANDS;
export const ALL = Object.keys(COMMANDS) as Command[];
/** What each command works on; a plain capture starts from nothing. */
const FROM: Readonly<Record<Command, keyof typeof bases | undefined>> = { capture: undefined, 'capture into an encrypted case': 'locked', 'case report': 'plain', validate: 'captures' };

/** One run's own folder. */
export class Place {
  readonly dir: string;
  readonly command: Command;
  constructor(command: Command) {
    count += 1;
    this.command = command;
    this.dir = mkdtempSync(join(root, `${count}-`));
    const from = FROM[command];
    if (from !== undefined) cpSync(bases[from], this.work, { recursive: true });
  }
  /** Where the command reads or writes: output folder, case, or captures. */
  get work(): string {
    return join(this.dir, 'work');
  }
  /** Runs the command as asked, in English unless "lang" says otherwise. */
  run(asked: Asked = {}, lang: 'de' | 'en' = 'en'): Promise<Ended> {
    writeFileSync(join(this.dir, 'list.txt'), `${(asked.urls ?? [PAGE]).join('\n')}\n`);
    return start(this.dir, [...COMMANDS[this.command](this.dir), '--lang', lang, ...(asked.json === true ? ['--json'] : [])], asked);
  }
  /** Names below the work folder, without the part that holds date and time. */
  names(): string[] {
    if (!existsSync(this.work)) return [];
    return (readdirSync(this.work, { recursive: true }) as string[]).map((n) => n.replace(/\d{4}-\d{2}-\d{2}_\d{6}/gu, 'TIME')).sort();
  }
}

/** Waits until a job may run, so no more than a few go side by side. */
async function inTurn<T>(job: () => Promise<T>): Promise<T> {
  if (running >= SIDE_BY_SIDE) await new Promise<void>((go) => waiting.push(go));
  else running += 1;
  try {
    return await job();
  } finally {
    const next = waiting.shift();
    if (next === undefined) running -= 1;
    else next();
  }
}

/** Whether a process is there. */
function alive(pid: number): boolean {
  try {
    process.kill(pid, 0);
    return true;
  } catch {
    return false;
  }
}

const pause = (ms: number): Promise<void> => new Promise((go) => setTimeout(go, ms));

/**
 * What: Starts the tool, waits until it is held where the test wants it,
 *   sends the signal, waits for its end and looks at what is left.
 * Why: See the module comment.
 * Security/quality: A run that never reaches its hold, or does not end in
 *   time, fails the test and is killed. "go" is always given at the end, so
 *   no stand-in goes on waiting.
 */
function start(dir: string, args: readonly string[], asked: Asked): Promise<Ended> {
  return inTurn(async () => {
    const at = (name: string): string => join(dir, name);
    const [marks, temp, home, bin] = [at('marks'), at('temp'), at('home'), at('bin')];
    for (const f of [marks, temp, home, bin]) mkdirSync(f, { recursive: true });
    const kind = asked.validator ?? 'local';
    if (kind !== 'none') {
      const program = join(bin, kind === 'local' ? 'verapdf' : kind);
      writeFileSync(program, STAND_IN);
      chmodSync(program, 0o755);
    }
    asked.prepare?.(temp);
    const { hold } = asked;
    const plan: Plan = { marks, browser: asked.browser ?? 'stand-in', ...(hold === undefined ? {} : { hold }), ...(asked.keep === undefined ? {} : { keep: asked.keep }), ...(asked.full === undefined ? {} : { full: asked.full }) };
    const mark = hold === undefined ? undefined : join(marks, 'check' in hold ? `check-${hold.check}` : 'held');
    const env = {
      PATH: bin, HOME: home, XDG_CONFIG_HOME: join(home, '.config'), XDG_CACHE_HOME: join(home, '.cache'), PRINT_TO_PDF_CONFIG_DIR: join(home, 'settings'), TMPDIR: temp, PP: PASSPHRASE,
      PTP_TEST_PLAN: JSON.stringify(plan), PTP_MARKS: marks, PTP_HOLD: hold !== undefined && 'check' in hold ? String(hold.check) : '0', PTP_ANSWER: asked.answer ?? 'pass',
    };
    const child = spawn(process.execPath, ['--import', CHILD, MAIN, ...args], { env, stdio: ['ignore', 'pipe', 'pipe'] });
    let [out, err, late] = ['', '', false];
    let ended: readonly [number | null, NodeJS.Signals | null] | undefined;
    child.stdout.on('data', (d: Buffer) => void (out += d.toString()));
    child.stderr.on('data', (d: Buffer) => void (err += d.toString()));
    const end = new Promise<readonly [number | null, NodeJS.Signals | null]>((resolve, reject) => {
      child.once('error', reject);
      child.once('close', (code, by) => resolve((ended = [code, by])));
    });
    const limit = setTimeout(() => {
      late = true;
      child.kill('SIGKILL');
    }, RUN_LIMIT_MS);
    let rights: number | undefined;
    let held: string[] = [];
    try {
      if (mark !== undefined) {
        while (!existsSync(mark) && ended === undefined) await pause(10);
        if (ended !== undefined) throw new Error(`the run ended (${String(ended)}) before it was held at ${JSON.stringify(hold)}:\n${out}\n${err}`);
        const plain = readdirSync(temp).filter((n) => n.startsWith(PREFIX)).at(-1);
        if (plain !== undefined) {
          rights = statSync(join(temp, plain)).mode & 0o777;
          held = readdirSync(join(temp, plain));
        }
        if (asked.signal !== undefined) child.kill(asked.signal);
        // A signal that does not end the run: it goes on after a moment.
        await Promise.race([end, pause(LET_GO_MS)]);
        writeFileSync(join(marks, 'go'), '');
      }
      const [code, by] = await end;
      if (late) throw new Error(`the run did not end in time:\n${out}\n${err}`);
      const pidFile = join(marks, 'browser');
      let browser: Ended['browser'] = 'none';
      if (existsSync(pidFile)) {
        const pid = Number(readFileSync(pidFile, 'utf8'));
        for (let i = 0; i < 100 && alive(pid); i += 1) await pause(20);
        browser = alive(pid) ? 'running' : 'ended';
      }
      return {
        code, signal: by, out, err, rights, held, browser,
        left: readdirSync(temp).filter((n) => n.startsWith('ptp-')),
        made: existsSync(join(marks, 'made')) ? readFileSync(join(marks, 'made'), 'utf8').split('\n').filter((l) => l !== '').map((l) => basename(l)) : [],
        checked: readdirSync(marks).filter((n) => n.startsWith('check-')).sort().map((n) => readFileSync(join(marks, n), 'utf8').trim()),
      };
    } finally {
      clearTimeout(limit);
      writeFileSync(join(marks, 'go'), '');
      if (ended === undefined) child.kill('SIGKILL');
    }
  });
}

/**
 * What: Makes the capture and the two cases every run gets a copy of.
 * Why: Making an encrypted case takes long, copying it does not.
 * Security/quality: Made by the tool's own commands, so nothing is assumed
 *   about their files; each must have worked.
 */
export async function makeBases(): Promise<void> {
  root = realpathSync(mkdtempSync(join(tmpdir(), 'ptp-stopvalidator-')));
  const made = async (command: string, args: (dir: string) => string[]): Promise<string> => {
    const dir = mkdtempSync(join(root, 'base-'));
    writeFileSync(join(dir, 'list.txt'), `${PAGE}\n`);
    const r = await start(dir, [...args(dir), '--lang', 'en'], {});
    if (r.code !== 0) throw new Error(`${command} for the tests failed (${String(r.code)}):\n${r.out}\n${r.err}`);
    return join(dir, 'work');
  };
  [bases.captures, bases.plain, bases.locked] = await Promise.all([
    made('capture', COMMANDS.capture),
    made('case init', (dir) => ['case', 'init', join(dir, 'work'), '--title', 'Test', '--no-timestamp']),
    made('case init, encrypted', (dir) => ['case', 'init', join(dir, 'work'), '--title', 'Test', '--no-timestamp', '--passphrase', 'env:PP']),
  ]);
}

/** Removes everything the tests made. */
export function removeBases(): void {
  if (root !== '') rmSync(root, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });
}
