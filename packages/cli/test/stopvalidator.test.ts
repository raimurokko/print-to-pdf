/**
 * What: Tests what the check of PDFs with a PDF/A validator leaves behind:
 *   the private folder with an unencrypted copy of the PDF goes after every
 *   check and on every stop signal (Ctrl+C, terminal closed, kill), and one
 *   that cannot be removed is told exactly once.
 * Why: The copy can come from an encrypted case. A check takes long, so a
 *   stop often comes in the middle of one, and nobody would look for the
 *   copy in the folder for temporary files.
 * Security/quality: The real commands run as processes of their own and get
 *   real signals. Validator and browser are stand-ins, but the browser is
 *   started and ended by puppeteer's own function with its own handlers for
 *   the same signals. With PTP_E2E=1 an installed Chrome is used as well.
 *   Only what a user sees is looked at, never how the tool does it.
 */
import './support/ownhome.ts';
import assert from 'node:assert/strict';
import { mkdirSync, readdirSync, readFileSync, utimesSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:http';
import type { AddressInfo } from 'node:net';
import { join } from 'node:path';
import { after, before, describe, it } from 'node:test';
import { ALL, type Asked, type Command, type Ended, type Hold, LIVE, makeBases, NO_SIGNALS, PAGE, Place, PREFIX, removeBases } from './support/stopvalidator.ts';

/** Longest time for one test; each normally takes a few seconds. */
const LIMIT = { timeout: 180_000, skip: NO_SIGNALS } as const;
/** The stop signals and the exit code each one gives. */
const SIGNALS = [['SIGINT', 130], ['SIGTERM', 143], ['SIGHUP', 129]] as const;
const LANGUAGES = ['en', 'de'] as const;
/** Checks each command does here when every one passes. */
const CHECKS: Readonly<Record<Command, number>> = { capture: 2, 'capture into an encrypted case': 2, 'case report': 1, validate: 2 };
/** What is said of a folder that stays. */
const STAYS = {
  de: (why: string, folder: string) => `ACHTUNG Ein privater Zwischenordner ließ sich nicht löschen (${why}). Darin kann eine unverschlüsselte Kopie des PDFs liegen. Bitte löschen Sie ihn selbst: ${folder}`,
  en: (why: string, folder: string) => `WARNING A private temporary folder could not be deleted (${why}). An unencrypted copy of the PDF may be in it. Please delete it yourself: ${folder}`,
} as const;

before(async () => {
  if (NO_SIGNALS === false) await makeBases();
}, { timeout: LIMIT.timeout });
after(() => removeBases());

/** Everything a run said, for a failure message (test helper). */
const said = (r: Ended): string => `exit ${String(r.code)}, signal ${String(r.signal)}, left ${r.left.join(' ')}\n${r.out}\n${r.err}`;

/** Shows that nothing is left in the folder for temporary files and that no such folder was spoken of (test helper). */
function nothingLeft(r: Ended, why: string): void {
  assert.deepEqual(r.left, [], `${why}: ${said(r)}`);
  assert.ok(!`${r.out}${r.err}`.includes(PREFIX), `${why}, nothing is told: ${said(r)}`);
  assert.doesNotMatch(r.err, /ACHTUNG|WARNING/u, why);
}

/** Shows that the run ended by itself with the code of the signal, and no browser is left (test helper). */
function stoppedWith(r: Ended, code: number, why: string): void {
  assert.deepEqual([r.code, r.signal], [code, null], `${why}: ${said(r)}`);
  assert.notEqual(r.browser, 'running', `${why}: the browser has ended`);
}

/** Shows that each folder made for the validator is still there and was told once, in these very words (test helper). */
function eachToldOnce(r: Ended, p: Place, why: string, lang: 'de' | 'en', reason: string): void {
  assert.deepEqual([...r.left].sort(), [...r.made].sort(), `${why}, what is left: ${said(r)}`);
  const lines = r.err.split('\n').filter((l) => l.includes(PREFIX));
  assert.deepEqual(lines.sort(), r.made.map((n) => STAYS[lang](reason, join(p.dir, 'temp', n))).sort(), `${why}: ${said(r)}`);
  assert.ok(!r.out.includes(PREFIX), `${why}: only on the error output`);
}

/** The PDF/A results in the manifest of the one capture in a folder (test helper). */
function pdfaOf(folder: string): Array<string | undefined> {
  const name = readdirSync(folder).find((n) => n.endsWith('__ptp')) as string;
  const manifest = JSON.parse(readFileSync(join(folder, name, 'manifest.json'), 'utf8')) as { files: Array<{ pdfa?: { result?: string } }> };
  return manifest.files.flatMap((f) => (f.pdfa === undefined ? [] : [f.pdfa.result]));
}

/** Shows that a command did its work and used the validator's answers (test helper). */
function worked(r: Ended, p: Place, why: string): void {
  assert.equal(r.code, 0, `${why}: ${said(r)}`);
  assert.equal(r.checked.length, CHECKS[p.command], `${why}: every PDF was checked`);
  if (p.command === 'capture') assert.deepEqual(pdfaOf(p.work), ['pass', 'pass'], why);
  if (p.command === 'capture into an encrypted case') assert.match(r.out, /capture taken in|Beleg/u, why);
  if (p.command === 'case report') {
    assert.equal(p.names().filter((n) => /^case-report_.*\.pdf$/u.test(n)).length, 1, `${why}: the report is there`);
    assert.match(r.out, /PDF\/A-2a/u, why);
  }
  if (p.command === 'validate') assert.match(r.out, /^OK {6}/mu, why);
}

describe('a stop signal while the validator works', { concurrency: true }, () => {
  for (const command of ALL) {
    for (const [signal, code] of SIGNALS) {
      it(`${signal} during "${command}" removes the copy of the PDF without a word and ends with ${code}`, LIMIT, async () => {
        const p = new Place(command);
        const before = p.names();
        const r = await p.run({ hold: { check: 1 }, signal });
        assert.ok(r.held.includes('input.pdf') && r.checked[0]?.startsWith('%PDF-') === true, `a readable copy was there: ${said(r)}`);
        nothingLeft(r, signal);
        stoppedWith(r, code, signal);
        assert.deepEqual(p.names(), before, 'the command has written nothing yet');
      });
    }
  }

  it('does the same during a later check, and leaves of a half-made capture what it left before', LIMIT, async () => {
    const p = new Place('capture');
    const r = await p.run({ hold: { check: 2 }, signal: 'SIGINT' });
    nothingLeft(r, 'second check of a capture');
    stoppedWith(r, 130, 'second check of a capture');
    const folder = 'TIME_Test-page__ptp';
    assert.deepEqual(p.names(), [folder, `${folder}/Test-page.json`, `${folder}/Test-page_pdfa2a.pdf`]);
    const q = new Place('validate');
    const all = q.names();
    const s = await q.run({ hold: { check: 2 }, signal: 'SIGTERM' });
    nothingLeft(s, 'second check of a folder');
    stoppedWith(s, 143, 'second check of a folder');
    assert.deepEqual(q.names(), all);
  });

  for (const validator of ['docker', 'podman'] as const) {
    it(`does the same when the validator runs through ${validator}, with and without a browser`, LIMIT, async () => {
      await Promise.all((['capture', 'validate'] as const).map(async (command) => {
        const r = await new Place(command).run({ validator, hold: { check: 1 }, signal: 'SIGINT' });
        assert.equal(r.checked.length, 1);
        nothingLeft(r, `${validator}, ${command}`);
        stoppedWith(r, 130, `${validator}, ${command}`);
      }));
    });
  }

  for (const command of ALL) {
    it(`does the same while the PDF is still being written for the validator, in "${command}"`, LIMIT, async () => {
      const r = await new Place(command).run({ hold: { writing: true }, signal: 'SIGINT' });
      assert.deepEqual([r.held, r.checked], [['input.pdf'], []], 'half the file was there and no check had begun');
      nothingLeft(r, command);
      stoppedWith(r, 130, command);
    });
  }

  it('does the same while the folder is being removed after a check', LIMIT, async () => {
    for (const command of ['capture', 'validate'] as const) {
      const r = await new Place(command).run({ hold: { removing: true }, signal: 'SIGINT' });
      assert.deepEqual(r.held, ['input.pdf']);
      nothingLeft(r, command);
      stoppedWith(r, 130, command);
    }
  });
});

describe('the folder for the validator that cannot be removed', { concurrency: true }, () => {
  for (const command of ALL) {
    it(`is told once after a stop signal in "${command}", in both languages, before the process is gone`, LIMIT, async () => {
      await Promise.all(LANGUAGES.map(async (lang) => {
        const p = new Place(command);
        const r = await p.run({ hold: { check: 1 }, signal: 'SIGINT', keep: 'EACCES' }, lang);
        eachToldOnce(r, p, lang, lang, 'EACCES');
        assert.equal(r.made.length, 1);
        stoppedWith(r, 130, lang);
      }));
    });

    it(`is told once at the normal end of a check in "${command}", whose result stays valid`, LIMIT, async () => {
      await Promise.all(LANGUAGES.map(async (lang) => {
        const p = new Place(command);
        const r = await p.run({ keep: 'EBUSY' }, lang);
        eachToldOnce(r, p, lang, lang, 'EBUSY');
        assert.equal(r.made.length, CHECKS[command], 'one folder for each check');
        worked(r, p, lang);
      }));
    });
  }

  for (const validator of ['docker', 'podman'] as const) {
    it(`is told once when the validator runs through ${validator}, after a stop signal and at the normal end`, LIMIT, async () => {
      const p = new Place('capture');
      const r = await p.run({ validator, hold: { check: 1 }, signal: 'SIGINT', keep: 'EACCES' });
      assert.equal(r.made.length, 1);
      eachToldOnce(r, p, 'after a signal', 'en', 'EACCES');
      stoppedWith(r, 130, validator);
      const q = new Place('capture');
      const s = await q.run({ validator, keep: 'EACCES' });
      eachToldOnce(s, q, 'at the normal end', 'en', 'EACCES');
      worked(s, q, validator);
    });
  }

  it('is told on the error output with --json, so that the output stays JSON', LIMIT, async () => {
    await Promise.all(ALL.map(async (command) => {
      const p = new Place(command);
      const r = await p.run({ json: true, keep: 'EBUSY' });
      assert.equal(r.code, 0, said(r));
      assert.equal(r.made.length, CHECKS[command]);
      eachToldOnce(r, p, command, 'en', 'EBUSY');
      const lines = r.out.split('\n').filter((l) => l !== '');
      assert.ok(lines.length > 0, `${command} gives JSON: ${said(r)}`);
      for (const line of lines) assert.doesNotThrow(() => JSON.parse(line), `${command}: ${line}`);
    }));
  });

  it('is not told a second time when a stop signal comes later', LIMIT, async () => {
    const p = new Place('capture into an encrypted case');
    const r = await p.run({ keep: 'EACCES', hold: { file: '^write manifest\\.json$' }, signal: 'SIGINT' });
    assert.equal(r.made.length, 2);
    eachToldOnce(r, p, 'signal after both checks', 'en', 'EACCES');
    stoppedWith(r, 130, 'signal after both checks');
  });

  it('does not hide why writing the PDF failed, and is told as well', LIMIT, async () => {
    for (const command of ALL) {
      const p = new Place(command);
      const r = await p.run({ full: 'ENOSPC', keep: 'EACCES' });
      eachToldOnce(r, p, command, 'en', 'EACCES');
      assert.match(`${r.out}${r.err}`, /ENOSPC/u, `${command}: the reason is named: ${said(r)}`);
    }
  });
});

describe('the folder for the validator without a stop signal', { concurrency: true }, () => {
  it('goes after every check, whatever the validator says', LIMIT, async () => {
    await Promise.all(ALL.flatMap((command) => (['pass', 'fail', 'broken'] as const).map(async (answer) => {
      const p = new Place(command);
      const r = await p.run({ answer });
      nothingLeft(r, `${command}, ${answer}`);
      assert.equal(r.made.length, r.checked.length, 'one folder for each check');
      assert.ok(r.made.length > 0);
      if (answer === 'pass') worked(r, p, command);
    })));
  });

  it('goes when writing the PDF into it fails', LIMIT, async () => {
    await Promise.all(ALL.map(async (command) => {
      const r = await new Place(command).run({ full: 'ENOSPC' });
      assert.ok(r.made.length > 0 && r.checked.length === 0, 'writing failed before the check');
      nothingLeft(r, command);
      assert.match(`${r.out}${r.err}`, /ENOSPC/u, `${command}: the reason is named`);
    }));
  });

  it('can be opened by this user only', LIMIT, async () => {
    const r = await new Place('validate').run({ hold: { check: 1 } });
    assert.equal(r.rights, 0o700);
  });
});

describe('copies an earlier run left behind', { concurrency: true }, () => {
  /** The other private folders with plain text a run may have, by the word in their name. */
  const KINDS = ['work', 'rekey', 'case', 'verify'] as const;
  /** Makes a folder for temporary files as an earlier run may have left it (test helper). */
  function old(temp: string, name: string, hours: number, empty = false): void {
    const folder = join(temp, name);
    mkdirSync(folder);
    if (!empty) writeFileSync(join(folder, 'input.pdf'), '%PDF-1.7 plain');
    const then = Date.now() / 1000 - hours * 3600;
    utimesSync(folder, then, then);
  }

  it('are named when a capture goes into a case, once they are older than an hour', LIMIT, async () => {
    await Promise.all(LANGUAGES.map(async (lang) => {
      const p = new Place('capture into an encrypted case');
      const r = await p.run({
        validator: 'none',
        prepare: (temp) => {
          old(temp, `${PREFIX}old111`, 2);
          old(temp, `${PREFIX}old222`, 48);
          old(temp, `${PREFIX}young1`, 0);
          old(temp, `${PREFIX}empty1`, 2, true);
          old(temp, `${PREFIX}fresh1`, 0, true);
          old(temp, 'ptp-work-old333', 2);
          old(temp, 'ptp-work-empty2', 2, true);
          for (const kind of KINDS) old(temp, `ptp-${kind}-fresh2`, 0, true);
          old(temp, 'ptp-other-old444', 2);
        },
      }, lang);
      assert.equal(r.code, 0, said(r));
      for (const name of [`${PREFIX}old111`, `${PREFIX}old222`, 'ptp-work-old333']) assert.equal(r.err.split(join(p.dir, 'temp', name)).length, 2, `${name} is named once: ${r.err}`);
      for (const name of ['young1', 'empty1', 'empty2', 'fresh1', 'fresh2', 'old444']) assert.ok(!r.err.includes(name), `${name} is not named: ${r.err}`);
      // Only empty ones are removed; a folder with something in it may still be
      // wanted. A young empty one may belong to a run that is about to write.
      assert.deepEqual([...r.left].sort(), ['ptp-other-old444', `${PREFIX}old111`, `${PREFIX}old222`, `${PREFIX}young1`, `${PREFIX}fresh1`, 'ptp-work-old333', ...KINDS.map((kind) => `ptp-${kind}-fresh2`)].sort());
    }));
  });
});

describe('a stop signal before, between and after checks', { concurrency: true }, () => {
  /** Moments at which no copy for the validator is there, for each command. */
  const MOMENTS: ReadonlyArray<readonly [Command, string, Hold, more?: Asked]> = [
    ['capture', 'before the first check', { load: 1 }],
    ['capture', 'between two checks', { file: '^write Test-page\\.json$' }],
    ['capture', 'between two pages', { load: 2 }, { urls: [PAGE, `${PAGE}2`] }],
    ['capture', 'after the last check', { file: '^write manifest\\.json$' }],
    ['capture into an encrypted case', 'before the first check', { load: 1 }],
    ['capture into an encrypted case', 'after the last check', { file: '^write manifest\\.json$' }],
    ['case report', 'before the first check', { file: '^read case\\.json$' }],
    ['case report', 'after the last check', { file: '^write case-report_' }],
    ['validate', 'before the first check', { file: '^read manifest\\.json$' }],
    ['validate', 'between two checks', { file: '^read .*pdfa3a\\.pdf$' }],
    ['validate', 'after the last check', { file: '^read .*_custody\\.jsonl$' }],
  ];
  for (const [command, moment, hold, more] of MOMENTS) {
    it(`ends "${command}" ${moment}`, LIMIT, async () => {
      await Promise.all(SIGNALS.map(async ([signal, code]) => {
        const r = await new Place(command).run({ ...more, hold, signal });
        const why = `${signal} ${moment}`;
        nothingLeft(r, why);
        // Puppeteer alone would answer SIGTERM and SIGHUP by closing only the
        // browser, and the capture would go on without it. A stop means stop.
        stoppedWith(r, code, why);
        assert.doesNotMatch(r.out, /^Done: /mu, `${why}: ${said(r)}`);
      }));
    });
  }
});

describe('without a validator', { concurrency: true }, () => {
  it('every command works as before and makes no folder for one', LIMIT, async () => {
    await Promise.all(ALL.map(async (command) => {
      const p = new Place(command);
      const r = await p.run({ validator: 'none' });
      assert.equal(r.code, 0, said(r));
      assert.deepEqual([r.made, r.checked], [[], []], command);
      nothingLeft(r, command);
      assert.match(r.out, /PDF\/A/u, `${command} says that it did not check`);
      if (command === 'capture') assert.deepEqual(pdfaOf(p.work), [undefined, undefined]);
    }));
  });

  it('a signal has the effect it always had', LIMIT, async () => {
    // Nothing of the tool is registered here: the system or puppeteer decides.
    const held = { validator: 'none', hold: { file: '^read .*_custody\\.jsonl$' } } as const;
    const loading = { validator: 'none', hold: { load: 1 } } as const;
    await Promise.all(SIGNALS.flatMap(([signal, code]) => [
      new Place('validate').run({ ...held, signal }).then((r) => assert.deepEqual([r.code, r.signal], [null, signal], said(r))),
      new Place('capture').run({ ...loading, signal }).then((r) => {
        assert.deepEqual([r.code, r.signal, r.browser], [signal === 'SIGINT' ? code : 1, null, 'ended'], said(r));
        nothingLeft(r, signal);
      }),
    ]));
  });
});

describe('a stop signal while the validator works, with an installed Chrome', { skip: LIVE ? NO_SIGNALS : 'needs Chrome (PTP_E2E=1)' }, () => {
  it('leaves neither the copy nor the browser', LIMIT, async () => {
    const server = createServer((_req, res) => {
      res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
      res.end('<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Test page</title></head><body><p>Test</p></body></html>');
    });
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    const urls = [`http://127.0.0.1:${(server.address() as AddressInfo).port}/article`];
    try {
      const runs = (['capture', 'capture into an encrypted case', 'case report'] as const).flatMap((command) => SIGNALS.map(([signal, code]) => ({ command, signal, code })));
      const ends = await Promise.all(runs.map(async (x) => ({ ...x, r: await new Place(x.command).run({ browser: 'chrome', urls, hold: { check: 1 }, signal: x.signal }) })));
      for (const { command, signal, code, r } of ends) {
        nothingLeft(r, `${command}, ${signal}`);
        assert.equal(r.browser, 'ended', `${command}, ${signal}`);
        stoppedWith(r, code, `${command}, ${signal}`);
      }
    } finally {
      server.close();
      server.closeAllConnections();
    }
  });
});
