/**
 * What: Tests what "case rekey" writes into the original and says about it:
 *   the note at the very moment it appears, the new fingerprint and what this
 *   device remembers, a step with only a line of the seal, a case of the
 *   first format, and cases with time-stamps of the user's own authority.
 * Why: Whoever reads the original later must be able to rely on its log, and
 *   the user on what is said about it, also if the run is stopped right then.
 * Security/quality: The signature of the original is checked after every
 *   step. The time-stamp authority is made up here and nothing is asked for
 *   in the network.
 */
import './support/ownhome.ts';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash, X509Certificate } from 'node:crypto';
import fs, { appendFileSync, cpSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import promises from 'node:fs/promises';
import { syncBuiltinESMExports } from 'node:module';
import { tmpdir } from 'node:os';
import { join, relative, sep } from 'node:path';
import { after, before, describe, it } from 'node:test';
import type { OriginalAfter, PreparedRecord, SealNote } from '../src/casecrypt.ts';
import type { SealLine } from '../src/caseformat.ts';
import type { TrustedLists } from '../src/trustedlist.ts';
import type { Bases, Place as OnePlace } from './support/place.ts';
import { useTestLibraries } from './support/testlibs.ts';

// Loaded after this, so signing here is as fast as in the runs themselves.
useTestLibraries('signing');
const { initCase } = await import('../src/case.ts');
const { appendToEncryptedCase, checkSeal, encryptCase, openCase, prepareSealLines, rekeyCase, writeRecord } = await import('../src/casecrypt.ts');
const { CryptError } = await import('../src/caseformat.ts');
const { withCaseLock } = await import('../src/casejournal.ts');
const { lockFile, openWithKey } = await import('../src/casekeys.ts');
const { signStatement, statementOf, storeStatement, takeSnapshot } = await import('../src/casesign.ts');
const { cliMessages } = await import('../src/messages.ts');
const { unpackSample } = await import('./support/casesample.ts');
const places = await import('./support/place.ts');
// "opening" is not taken out here, as it is only known once the bases are made.
const { each, makeBases, NO_SIGNALS, Place, removeBases, sealLines, SECRETS, stateOf } = places;

/** Longest time for one test; each normally takes a few seconds. */
const LIMIT = { timeout: 300_000 } as const;

let bases: Bases;
let own = '';
before(async () => {
  bases = await makeBases();
  own = mkdtempSync(join(tmpdir(), 'ptp-note-'));
}, LIMIT);
after(() => {
  removeBases();
  if (own !== '') rmSync(own, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });
});

/** SHA-256 as hex (test helper). */
const sha = (data: string | Uint8Array): string => createHash('sha256').update(data).digest('hex');
/** The lines of a text file (test helper). */
const linesIn = (file: string): string[] => readFileSync(file, 'utf8').split('\n').filter((l) => l !== '');
/** A new folder name below this file's own folder (test helper). */
const fresh = (): string => join(mkdtempSync(join(own, 'w-')), 'case');
/** Matches a refusal by its reason (test helper). */
const refused = (reason: InstanceType<typeof CryptError>['reason']) => (e: unknown): boolean => e instanceof CryptError && e.reason === reason;
/** The entries of the original in a folder's state (test helper). */
const original = (state: Record<string, string>): Record<string, string> => Object.fromEntries(Object.entries(state).filter(([n]) => n.startsWith('original')));

describe('a stop signal while the note gets into the original', () => {
  it('is never followed by words that it is missing when it is there', { ...LIMIT, skip: NO_SIGNALS }, async () => {
    await each(['en', 'de'] as const, (lang) => lang, async (lang) => {
      const p = await Place.make('rekey', bases.locked);
      const r = await p.stop({ lang, signalAtSeal: true });
      assert.match(r.out, /^at seal$/mu, 'the signal came at that moment');
      assert.equal(r.code, 130, r.err);
      await p.finished(lang);
      const there = sealLines(p.original) === sealLines(bases.locked) + 2;
      const missing = lang === 'de' ? /fehlt der Vermerk/u : /has no note/u;
      assert.equal(missing.test(r.err), !there, `the note is ${there ? 'there' : 'missing'}, and this is said: ${r.err}`);
      if (there) assert.equal((await checkSeal(p.original)).ok, true, 'with its signature');
    });
  });
});

describe('what "case rekey" says and remembers', () => {
  it('is the new fingerprint, where the key shares are, and which case both folders hold', LIMIT, async () => {
    await each(['en', 'de'] as const, (lang) => lang, async (lang) => {
      const p = await Place.make('rekey', bases.locked);
      const r = await p.run({ lang });
      assert.equal(r.code, 0, r.err);
      const m = cliMessages(lang);
      const print = (await checkSeal(p.target)).signature?.fingerprint ?? '';
      assert.match(print, /^ptp-fp/u);
      assert.notEqual(print, (await checkSeal(p.original)).signature?.fingerprint, 'not that of the old case');
      assert.ok(r.out.includes(m.caseFingerprint(print)), r.out);
      assert.ok(r.out.includes(m.rekeyNewFingerprint), r.out);
      for (const n of p.shareFiles()) assert.ok(r.out.includes(m.plainShareWritten(join(p.shares, n))), n);
      const pins = JSON.parse(readFileSync(join(p.folder, 'home', 'settings', 'case-pins.json'), 'utf8')) as { cases: Record<string, { fingerprint: string; seq: number; verified: boolean }>; locations: Record<string, string[]> };
      const id = (JSON.parse(readFileSync(join(p.target, 'case.json'), 'utf8')) as { caseId: string }).caseId;
      // The new case keeps its number, so one entry stands for both; the new
      // one counts from now on.
      const pin = pins.cases[id];
      assert.deepEqual([pin?.fingerprint, pin?.seq, pin?.verified], [print, sealLines(p.target), true], 'the new case is known');
      assert.deepEqual([pins.locations[p.target], pins.locations[p.original]], [[id], [id]], 'and in which folders the case was seen');
      const check = await p.other(['case', 'check', p.target], { lang });
      assert.equal(check.code, 0, check.err);
      const old = await p.other(['case', 'check', p.original], { lang });
      assert.notEqual(old.code, 0, 'the old case is not taken for the new one');
      assert.ok(old.err.includes(m.signatureProblem('fingerprint-mismatch', undefined)), old.err);
    });
  });

  it('is the new fingerprint, too, when the user gave that of the old case to be stored', LIMIT, async () => {
    // Asked to store the fingerprint of the original, the device must not
    // forget that of the new case for it: both share one entry.
    const p = await Place.make('rekey', bases.locked);
    const old = (await checkSeal(p.original)).signature?.fingerprint ?? '';
    const r = await p.run({ open: [...places.opening, '--case-fingerprint', old, '--replace-pin'] });
    assert.equal(r.code, 0, r.err);
    const check = await p.other(['case', 'check', p.target]);
    assert.equal(check.code, 0, `the new case is known: ${check.err}`);
  });
});

/**
 * What: Makes an encrypted case that names no public recipient, with a
 *   signature that holds (test helper).
 * Why: The tool makes none itself, but reads them; there nothing new can be
 *   encrypted, and only a line of the seal can still be added.
 * Security/quality: Every hash and the signature are made anew with the
 *   case's own keys, so it passes the full check. Test cases only.
 */
async function withoutRecipients(): Promise<string> {
  const dir = fresh();
  cpSync(bases.early, dir, { recursive: true });
  const file = (name: string): string => join(dir, ...name.split('/'));
  const text = new TextDecoder();
  const caseKey = text.decode(await openWithKey(new Uint8Array(readFileSync(file('casekey/passphrase.age'))), SECRETS.PP));
  const envelope = JSON.parse(readFileSync(file('keys/casekey__signing.age.json'), 'utf8')) as { caseKey: string };
  const fileKey = text.decode(await openWithKey(new Uint8Array(Buffer.from(envelope.caseKey, 'base64')), caseKey));
  const secret = JSON.parse(text.decode(await openWithKey(new Uint8Array(readFileSync(file('casekey/signing.age'))), fileKey))) as { secretKey: string };
  const info = JSON.parse(readFileSync(file('case.json'), 'utf8')) as { caseId: string; encrypted: { recipients: unknown[] } };
  info.encrypted.recipients = [];
  const caseJson = `${JSON.stringify(info, null, 2)}\n`;
  writeFileSync(file('case.json'), caseJson);
  rmSync(file('recipients'), { recursive: true });
  rmSync(file('signatures'), { recursive: true });
  const locked = await lockFile('casekey/signing.age', new TextEncoder().encode(JSON.stringify({ ...secret, recipients: [], caseJsonSha256: sha(caseJson) })), { caseKey, recipients: [] });
  writeFileSync(file('casekey/signing.age'), locked.cipher);
  writeFileSync(file('keys/casekey__signing.age.json'), `${JSON.stringify(locked.envelope)}\n`);
  const out: string[] = [];
  for (const line of linesIn(file('seal.jsonl'))) {
    const { sha256: _old, ...body } = JSON.parse(line) as Record<string, unknown> & { files?: Record<string, string> };
    if (body.files !== undefined) body.files = Object.fromEntries(Object.entries(body.files).filter(([n]) => !n.startsWith('recipients/')).map(([n, h]) => [n, n.includes('signing') ? sha(readFileSync(file(n))) : h]));
    body['prev'] = out.length === 0 ? null : sha(out.at(-1) as string);
    out.push(JSON.stringify({ ...body, sha256: sha(JSON.stringify(body)) }));
  }
  writeFileSync(file('seal.jsonl'), `${out.join('\n')}\n`);
  await storeStatement(dir, signStatement(statementOf(info.caseId, await takeSnapshot(dir), out, '2026-12-16T10:00:00+01:00'), secret.secretKey));
  return dir;
}

describe('a step with only a line of the seal', () => {
  const keys = { passphrase: SECRETS.PP };
  /** The line: only its reason, all else comes from the seal (test helper). */
  const line = (): SealNote[] => [{ reason: 'event' }];
  /** Prepares the step and shows that this alone changes nothing (test helper). */
  async function prepare(dir: string): Promise<PreparedRecord> {
    const state = stateOf(dir);
    const made = await prepareSealLines(dir, keys, line);
    assert.ok(!('skipped' in made), JSON.stringify(made));
    assert.deepEqual(stateOf(dir), state, 'preparing changes nothing');
    return made;
  }

  it('can be written where the case names no recipient; the signature covers it, and the case still opens', LIMIT, async () => {
    const dir = await withoutRecipients();
    const was = await checkSeal(dir);
    assert.deepEqual([was.ok, was.signature?.state], [true, 'valid'], JSON.stringify(was));
    const number = sealLines(dir);
    // The usual step, with an encrypted line of the log, cannot be done here.
    const p = await Place.make('rekey', dir);
    const role = await p.other(['case', 'role', p.original, '--actor', 'Kim', '--role', 'examiner', '--passphrase', 'env:PP']);
    assert.notEqual(role.code, 0);
    assert.equal(sealLines(p.original), number);
    const step = await prepare(dir);
    await withCaseLock(dir, () => writeRecord(dir, step));
    const now = await checkSeal(dir);
    assert.deepEqual([now.ok, now.signature?.state, now.signature?.seq, sealLines(dir)], [true, 'valid', number + 1, number + 1], JSON.stringify(now));
    assert.equal(now.signature?.fingerprint, was.signature?.fingerprint);
    assert.equal((await openCase(dir, fresh(), keys)).members, was.members);
    // Without its signature the line would not count as a key holder's.
    rmSync(join(dir, 'signatures', `${number + 1}.json`));
    assert.equal((await checkSeal(dir)).ok, false, 'the signature is what makes it valid');
  });

  it('is refused when the case is in another state than the one it was made for', LIMIT, async () => {
    const dir = fresh();
    cpSync(bases.early, dir, { recursive: true });
    const [first, second] = [await prepare(dir), await prepare(dir)];
    await withCaseLock(dir, () => writeRecord(dir, first));
    const state = stateOf(dir);
    // Both have the same number, and so have their signatures: the one that
    // is there must stay.
    await assert.rejects(withCaseLock(dir, () => writeRecord(dir, second)), refused('state-changed'));
    assert.deepEqual(stateOf(dir), state, 'nothing is changed, the signature included');
  });

  it('is refused when a file in its way is not the one it saw, and removes that one otherwise', LIMIT, async () => {
    const dir = fresh();
    cpSync(bases.early, dir, { recursive: true });
    const name = 'items/left-over.age';
    writeFileSync(join(dir, name), 'arrived meanwhile');
    const made = await prepare(dir);
    const state = stateOf(dir);
    await assert.rejects(withCaseLock(dir, () => writeRecord(dir, { ...made, stale: [[name, sha('left by a run cut short')]] })), refused('state-changed'));
    assert.deepEqual(stateOf(dir), state, 'nothing is changed, nor removed');
    await withCaseLock(dir, () => writeRecord(dir, { ...made, stale: [[name, sha('arrived meanwhile')]] }));
    assert.ok(!existsSync(join(dir, name)), 'the one it saw is gone');
  });

  it('takes the state of the case from the seal and refuses a caller that gives its own', LIMIT, async () => {
    const dir = fresh();
    cpSync(bases.early, dir, { recursive: true });
    const state = stateOf(dir);
    const own: Array<Partial<SealLine>> = [{ files: {} }, { members: 99 }, { root: 'ab'.repeat(32) }, { action: 'event', eventSha256: 'cd'.repeat(32) }, { seq: 1 }];
    for (const fields of own) await assert.rejects(prepareSealLines(dir, keys, () => [{ ...fields, reason: 'event' } as SealNote]), refused('broken'), JSON.stringify(fields));
    assert.deepEqual(stateOf(dir), state, 'nothing is changed');
    const was = linesIn(join(dir, 'seal.jsonl')).map((l) => JSON.parse(l) as SealLine);
    const made = await prepare(dir);
    const now = JSON.parse(made.after.at(-1) as string) as SealLine;
    const locked = was.filter((s) => s.action === 'locked').at(-1);
    assert.deepEqual([now.action, now.members, now.root, now.files], ['locked', was.at(-1)?.members, was.at(-1)?.root, locked?.files]);
  });

  it('gives a caller only a copy of the lines, and takes only plain texts and numbers from it', LIMIT, async () => {
    const dir = fresh();
    cpSync(bases.locked, dir, { recursive: true });
    const members = (await checkSeal(dir)).members;
    const state = stateOf(dir);
    const odd: ReadonlyArray<readonly [string, unknown]> = [['toJSON', () => ({})], ['note', { toJSON: () => 'x' }], ['note', ['a list']], ['unknown', 'x']];
    for (const [name, value] of odd) await assert.rejects(prepareSealLines(dir, keys, () => [{ reason: 'event', [name]: value } as SealNote]), refused('broken'), name);
    assert.deepEqual(stateOf(dir), state, 'nothing is changed');
    // Whatever it does to the lines it was given, the case still opens. This
    // one has two lists of files; only the last one is complete.
    const made = await prepareSealLines(dir, keys, (seals) => {
      for (const s of seals) for (const name of Object.keys(s.files ?? {})) delete (s.files as Record<string, string>)[name];
      return [{ reason: 'event', note: 'a plain text' }];
    });
    assert.ok(!('skipped' in made), JSON.stringify(made));
    assert.equal(made.before.filter((l) => (JSON.parse(l) as SealLine).action === 'locked').length, 2);
    await withCaseLock(dir, () => writeRecord(dir, made));
    assert.equal((await openCase(dir, fresh(), keys)).members, members);
  });

  // What: Lets something happen when the new seal gets its name, and shows
  //   which files of the step stay.
  // Why: A step that fails takes its own files back; those the seal lists by
  //   then, or someone else has put there, would be lost for good.
  // Security/quality: Replaces one function of this process for one call
  //   only and puts the real one back whatever happens.
  it('that fails removes no file the seal lists by then, and none that is not its own any more', LIMIT, async () => {
    const real = fs.renameSync;
    const data = new TextEncoder().encode('made by this step');
    const cases: ReadonlyArray<readonly [string, string | undefined, (dir: string, move: () => void) => void]> = [
      ['a line of someone else follows at once', 'made by this step', (dir, move) => {
        move();
        appendFileSync(join(dir, 'seal.jsonl'), '{"a line":"of the next step"}\n');
      }],
      ['the file was replaced', 'made by someone else', (dir) => {
        writeFileSync(join(dir, 'log', '99.age'), 'made by someone else');
        throw new Error('no new name');
      }],
      ['nothing else happened', undefined, () => {
        throw new Error('no new name');
      }],
    ];
    for (const [what, left, act] of cases) {
      const dir = fresh();
      cpSync(bases.locked, dir, { recursive: true });
      const made = { ...(await prepare(dir)), files: { 'log/99.age': data } };
      let came = false;
      fs.renameSync = (from, to) => {
        if (String(to) !== join(dir, 'seal.jsonl')) return real(from, to);
        came = true;
        act(dir, () => real(from, to));
      };
      syncBuiltinESMExports();
      try {
        await assert.rejects(withCaseLock(dir, () => writeRecord(dir, made)), what);
      } finally {
        fs.renameSync = real;
        syncBuiltinESMExports();
      }
      assert.ok(came, what);
      const file = join(dir, 'log', '99.age');
      assert.equal(existsSync(file) ? readFileSync(file, 'utf8') : undefined, left, what);
    }
  });

  it('and one with a line of the log confirm no capture that was put in without a key and does not open', LIMIT, async () => {
    // Whoever can write to the case can work out the seal anew, but only a
    // key holder sees that the file does not open.
    const p = await Place.make('rekey', bases.newer.capture);
    const seal = join(p.original, 'seal.jsonl');
    const lines = linesIn(seal);
    const last = JSON.parse(lines.at(-1) as string) as SealLine & { files: Record<string, string> };
    const [item, ...more] = readdirSync(join(p.original, 'items')).filter((n) => !existsSync(join(bases.locked, 'items', n)));
    assert.ok(item !== undefined && more.length === 0, 'one capture without a key');
    const file = join(p.original, 'items', item);
    const data = readFileSync(file);
    data[data.length - 1] = (data[data.length - 1] as number) ^ 1;
    writeFileSync(file, data);
    const { sha256: _old, ...body } = { ...last, files: { ...last.files, [`items/${item}`]: sha(data) } };
    writeFileSync(seal, `${[...lines.slice(0, -1), JSON.stringify({ ...body, sha256: sha(JSON.stringify(body)) })].join('\n')}\n`);
    const check = await checkSeal(p.original);
    assert.deepEqual([check.ok, check.signature?.state, check.signature?.unsignedCaptures], [true, 'valid', 1], 'without a key nothing shows');
    const state = original(p.state());
    const shares = places.opening.filter((a) => a !== '--share').map((f) => readFileSync(f, 'utf8'));
    await assert.rejects(prepareSealLines(p.original, { shares }, line, { fingerprint: check.signature?.fingerprint as string }), CryptError);
    const role = await p.other(['case', 'role', p.original, '--actor', 'Kim', '--role', 'examiner', ...places.opening]);
    assert.notEqual(role.code, 0, 'no line is signed');
    assert.match(role.err, /decrypt/u, role.err);
    assert.deepEqual(original(p.state()), state, 'nothing is changed');
  });

  it('is refused without the right key, and only skipped if the caller asked for that', LIMIT, async () => {
    const dir = fresh();
    cpSync(bases.early, dir, { recursive: true });
    const state = stateOf(dir);
    for (const [given, reason] of [[{ passphrase: SECRETS.NP }, 'wrong-key'], [{}, 'not-anchored']] as const) {
      await assert.rejects(prepareSealLines(dir, given, line), refused(reason), reason);
      const skipped = await prepareSealLines(dir, given, line, { optional: true });
      assert.ok('skipped' in skipped && skipped.skipped.startsWith(reason), JSON.stringify(skipped));
    }
    await assert.rejects(prepareSealLines(dir, keys, () => []), refused('broken'), 'a step without a line');
    assert.deepEqual(stateOf(dir), state, 'nothing is changed');
  });
});

/**
 * What: Makes a time-stamp authority with openssl and gives what trusts it
 *   and what signs a hash (test helper).
 * Why: Cases with stamps of the user's own authority must go through every
 *   step that makes a new case.
 * Security/quality: The keys live for two days in this file's own folder.
 */
function authority(): { lists: TrustedLists; stamp: (hash: string, to: string) => void } | undefined {
  const work = mkdtempSync(join(own, 'tsa-'));
  const openssl = (...args: string[]): void => void execFileSync('openssl', args, { cwd: work, stdio: 'ignore' });
  try {
    openssl('version');
  } catch {
    return undefined;
  }
  writeFileSync(join(work, 'tsa.cnf'), [
    '[req]', 'distinguished_name=dn', 'prompt=no', '[dn]', 'CN=Invented time-stamp authority', '[ca]', 'basicConstraints=critical,CA:TRUE', 'keyUsage=critical,keyCertSign',
    '[unit]', 'basicConstraints=critical,CA:FALSE', 'keyUsage=critical,digitalSignature', 'extendedKeyUsage=critical,timeStamping',
    '[tsa]', 'default_tsa=t', '[t]', 'serial=serial', 'signer_digest=sha256', 'default_policy=1.2.3.4', 'digests=sha256', 'ess_cert_id_alg=sha256', '',
  ].join('\n'));
  writeFileSync(join(work, 'serial'), '01\n');
  openssl('req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', 'ca.key', '-out', 'ca.pem', '-days', '2', '-config', 'tsa.cnf', '-extensions', 'ca');
  openssl('req', '-new', '-newkey', 'rsa:2048', '-nodes', '-keyout', 'unit.key', '-out', 'unit.csr', '-subj', '/CN=Invented unit', '-config', 'tsa.cnf');
  openssl('x509', '-req', '-in', 'unit.csr', '-CA', 'ca.pem', '-CAkey', 'ca.key', '-set_serial', '2', '-days', '2', '-out', 'unit.pem', '-extfile', 'tsa.cnf', '-extensions', 'unit');
  const ca = new X509Certificate(readFileSync(join(work, 'ca.pem')));
  return {
    lists: { anchors: () => Promise.resolve({ certificates: [ca] }), check: () => Promise.reject(new Error('not asked here')) },
    stamp: (hash, to) => {
      openssl('ts', '-query', '-digest', hash, '-sha256', '-cert', '-out', 'q.tsq');
      openssl('ts', '-reply', '-config', 'tsa.cnf', '-section', 't', '-queryfile', 'q.tsq', '-signer', 'unit.pem', '-inkey', 'unit.key', '-chain', 'ca.pem', '-out', to);
    },
  };
}

/** The file functions a step uses in a case folder, as the system has them. */
const LATER = ['readFile', 'writeFile', 'rename', 'open', 'mkdir', 'rm', 'lstat', 'readdir', 'stat'] as const;
const SYNC = ['renameSync', 'readFileSync'] as const;
/** What a step does with a file it has opened, by the name it is told under. */
const OPENED = ['writeFile', 'write', 'sync', 'datasync', 'close'] as const;

/** One file step in a case folder: its number, its name and the path within the case. */
interface FileStep {
  readonly n: number;
  readonly name: string;
  readonly path: string;
}

/**
 * What: Lets something happen right before the file steps this process takes
 *   in a case folder, for the time of one call (test helper).
 * Why: What a failure leaves behind depends on the very step at which it
 *   comes, down to reading the seal back after it got its new name.
 * Security/quality: "at" is called before each step; throwing there makes
 *   the step fail. Steps taken while "at" waits are its own and not told. An
 *   open file is told of by its path, and closed even if that is to fail. The
 *   real functions are put back whatever happens.
 */
async function watched<T>(dir: string, at: (step: FileStep) => void | Promise<void>, work: () => Promise<T>): Promise<T> {
  type Call = (...args: unknown[]) => unknown;
  const real = { later: Object.fromEntries(LATER.map((n) => [n, promises[n]])), sync: Object.fromEntries(SYNC.map((n) => [n, fs[n]])) } as Record<'later' | 'sync', Record<string, Call>>;
  let [n, busy] = [0, false];
  const ask = (name: string, args: readonly unknown[]): void | Promise<void> => {
    // For a rename the new name counts.
    const path = String(name.startsWith('rename') ? args[1] : args[0]);
    if (!busy && path.startsWith(dir)) return at({ n: (n += 1), name, path: relative(dir, path).split(sep).join('/') });
  };
  const before = async (name: string, args: readonly unknown[]): Promise<void> => {
    const waits = ask(name, args);
    if (waits === undefined) return;
    busy = true;
    await waits.finally(() => (busy = false));
  };
  /** Tells of the steps with an open file, too: they name no path themselves. */
  const opened = (handle: Record<string, Call>, path: unknown): unknown => {
    for (const name of OPENED) {
      const call = (handle[name] as Call).bind(handle);
      handle[name] = async (...args: unknown[]) => {
        try {
          await before(name, [path]);
        } catch (error) {
          if (name === 'close') await call();
          throw error;
        }
        return call(...args);
      };
    }
    return handle;
  };
  Object.assign(promises, Object.fromEntries(Object.entries(real.later).map(([name, call]) => [name, async (...args: unknown[]) => {
    await before(name, args);
    const result = await call(...args);
    return name === 'open' ? opened(result as Record<string, Call>, args[0]) : result;
  }])));
  Object.assign(fs, Object.fromEntries(Object.entries(real.sync).map(([name, call]) => [name, (...args: unknown[]) => {
    void ask(name, args);
    return call(...args);
  }])));
  syncBuiltinESMExports();
  try {
    return await work();
  } finally {
    Object.assign(promises, real.later);
    Object.assign(fs, real.sync);
    syncBuiltinESMExports();
  }
}

describe('a note in the original that fails on the way', () => {
  /** An error as the system gives it when a file cannot be read or written (test helper). */
  const broken = (): Error => Object.assign(new Error('EIO: injected'), { code: 'EIO' });
  /** The files of a case, by name, with the hash of their content (test helper). */
  const filesIn = (dir: string): Record<string, string> => Object.fromEntries(Object.entries(stateOf(dir)).filter(([, v]) => v.startsWith('file')).map(([n, v]) => [n, v.split(' ')[2] as string]));

  it('leaves a valid case at every step: the whole note with its signature, or nothing of it', LIMIT, async () => {
    // A step with a file and a line, made once; every try gets a fresh copy.
    const dir = fresh();
    cpSync(bases.locked, dir, { recursive: true });
    const prepared = await prepareSealLines(dir, { passphrase: SECRETS.PP }, () => [{ reason: 'event' }]);
    assert.ok(!('skipped' in prepared));
    const step: PreparedRecord = { ...prepared, files: { 'log/99.age': new TextEncoder().encode('made by this step') } };
    const was = filesIn(dir);
    const number = sealLines(dir);
    /** Writes the note into a fresh copy while the steps that "fails" names fail; gives back the steps taken. */
    const attempt = async (fails: (s: FileStep, all: readonly FileStep[]) => boolean, mayStay: boolean): Promise<FileStep[]> => {
      rmSync(dir, { recursive: true });
      cpSync(bases.locked, dir, { recursive: true });
      const steps: FileStep[] = [];
      await withCaseLock(dir, () => watched(dir, (s) => {
        steps.push(s);
        if (fails(s, steps)) throw broken();
      }, () => writeRecord(dir, step))).catch(() => undefined);
      const check = await checkSeal(dir);
      const what = steps.map((s) => `${s.name} ${s.path}`).join(', ');
      assert.deepEqual([check.ok, check.signature?.state], [true, 'valid'], `${JSON.stringify(check)}: ${what}`);
      const now = filesIn(dir);
      const there = sealLines(dir) > number;
      assert.equal(check.signature?.seq, sealLines(dir), what);
      assert.equal(there ? now['log/99.age'] : undefined, there ? sha('made by this step') : undefined, what);
      if (there || mayStay) return steps;
      // Files with a name of their own for the moment may be left over.
      assert.deepEqual(Object.fromEntries(Object.entries(now).filter(([n]) => !n.endsWith('.tmp'))), was, what);
      return steps;
    };
    const clean = await attempt(() => false, false);
    assert.equal(sealLines(dir), number + 1, 'without a failure the note is there');
    const renamed = clean.findIndex((s) => s.name === 'renameSync');
    assert.ok(renamed > 5 && renamed < clean.length - 1, 'the seal gets its name, and is read afterwards');
    for (const { n } of clean) await attempt((s) => s.n === n, false);
    // One more failure after the first: before the seal has its new name, and after.
    for (const at of [renamed, renamed + 1]) {
      const first = clean[at]?.n as number;
      const steps = await attempt((s) => s.n === first, false);
      assert.ok(steps.length > first, 'something is taken back or looked at');
      for (const { n } of steps.slice(first)) await attempt((s) => s.n === first || s.n === n, true);
    }
  });

  /** Rekeys a fresh copy with something happening in the original once the new case is in place (test helper). */
  async function rekeyWith(at: (step: FileStep, dir: string) => void | Promise<void>): Promise<{ readonly dir: string; readonly result: Awaited<ReturnType<typeof rekeyCase>>; readonly told: OriginalAfter }> {
    const dir = fresh();
    cpSync(bases.locked, dir, { recursive: true });
    let after: (() => OriginalAfter) | undefined;
    const target = fresh();
    const result = await watched(dir, (s) => (after === undefined ? undefined : at(s, dir)), () => rekeyCase(dir, target, { passphrase: SECRETS.PP }, { recipients: [], passphrase: SECRETS.NP }, undefined, process.env, undefined, { onPlaced: (_made, original) => void (after = original) }));
    assert.equal((await checkSeal(target)).ok, true);
    assert.ok(after !== undefined);
    const told = after();
    // Whoever is stopped now learns the same as whoever is not.
    assert.deepEqual([told.noted, told.compared, told.changed], [result.oldRecorded, true, result.originalChanged]);
    return { dir, result, told };
  }

  it('only after it got there counts as made, and is not taken for a change by someone else', LIMIT, async () => {
    let failed = 0;
    let renamed = false;
    const { dir, result } = await rekeyWith((s) => {
      if (s.name === 'renameSync') renamed = true;
      else if (renamed && failed === 0 && s.path === 'seal.jsonl') {
        failed += 1;
        throw broken();
      }
    });
    assert.equal(failed, 1, 'reading the seal back failed');
    assert.deepEqual([result.oldRecorded, result.notRecorded, result.originalChanged], [true, undefined, undefined]);
    const check = await checkSeal(dir);
    assert.deepEqual([check.ok, check.signature?.state, check.signature?.seq], [true, 'valid', sealLines(bases.locked) + 2], JSON.stringify(check));
  });

  it('and cannot be read again is said to have failed, now and on a stop signal, but not taken for a change', LIMIT, async () => {
    let [renamed, later, sync] = [false, 0, 0];
    const { dir, result } = await rekeyWith((s) => {
      if (s.name === 'renameSync') renamed = true;
      else if (renamed && s.path === 'seal.jsonl' && ((s.name === 'readFile' && (later += 1) === 1) || (s.name === 'readFileSync' && (sync += 1) === 1))) throw broken();
    });
    assert.deepEqual([later > 1, sync > 0], [true, true], 'both ways of reading it failed once');
    assert.deepEqual([result.oldRecorded, result.notRecorded?.why, result.originalChanged], [false, 'failed', undefined]);
    assert.equal((await checkSeal(dir)).ok, true);
  });

  it('as someone else adds a line at once names only that line, and the case stays valid', LIMIT, async () => {
    let [renamed, added] = [false, false];
    const { dir, result } = await rekeyWith((s, original) => {
      if (s.name === 'renameSync') renamed = true;
      else if (renamed && !added && s.path === 'seal.jsonl') {
        added = true;
        // Another program that does not ask for the lock.
        const lock = join(original, '.lock');
        const held = readFileSync(lock, 'utf8');
        rmSync(lock);
        return appendToEncryptedCase(original, bases.capture, {}).then(() => writeFileSync(lock, held));
      }
    });
    assert.ok(added);
    assert.deepEqual([result.oldRecorded, result.notRecorded], [true, undefined]);
    const lines = result.originalChanged?.split(', ') ?? [];
    assert.match(lines[0] ?? '', new RegExp(`^seal\\.jsonl:${sealLines(bases.locked) + 3} \\(added `, 'u'), result.originalChanged);
    assert.doesNotMatch(result.originalChanged ?? '', /rekeyed|signatures|log\//u);
    const check = await checkSeal(dir);
    assert.deepEqual([check.ok, check.signature?.state, check.signature?.unsignedCaptures], [true, 'valid', 1], JSON.stringify(check));
  });

  it('as the step of someone else came first leaves every file of that step, its signature of the same number included', LIMIT, async () => {
    let came = false;
    const { dir, result } = await rekeyWith((s, original) => {
      if (came || s.name !== 'writeFile' || !s.path.startsWith('seal.jsonl.')) return;
      came = true;
      cpSync(bases.newer.role, original, { recursive: true, force: true });
    });
    assert.ok(came);
    assert.equal(result.oldRecorded, false);
    assert.match(result.originalChanged ?? '', new RegExp(`^seal\\.jsonl:${sealLines(bases.locked) + 1} `, 'u'));
    assert.doesNotMatch(result.originalChanged ?? '', /rekeyed/u);
    const now = filesIn(dir);
    for (const [name, hash] of Object.entries(filesIn(bases.newer.role))) assert.equal(now[name], hash, name);
    assert.equal((await checkSeal(dir)).ok, true);
  });
});

describe('a case with time-stamps of the user\'s own authority', () => {
  it('can be encrypted and rekeyed with its list, and keeps them', LIMIT, async (t) => {
    const tsa = authority();
    if (tsa === undefined) return t.skip('openssl is not available');
    const plain = fresh();
    await initCase(plain, { title: 'Hafen Nord' });
    const log = linesIn(join(plain, 'case-log.jsonl'));
    mkdirSync(join(plain, 'case-log'), { recursive: true });
    for (const [i, line] of log.entries()) tsa.stamp(sha(line), join(plain, 'case-log', `${i + 1}.tsr`));
    const stamps = log.map((_, i) => `${i + 1}.tsr`);
    const wanted = { recipients: [], passphrase: SECRETS.PP };
    const locked = fresh();
    await encryptCase(plain, locked, wanted, tsa.lists);
    const next = fresh();
    const made = await rekeyCase(locked, next, { passphrase: SECRETS.PP }, wanted, tsa.lists);
    assert.equal(made.oldRecorded, true, 'the original gets its note, too');
    for (const dir of [locked, next]) {
      const check = await checkSeal(dir, tsa.lists);
      assert.deepEqual([check.ok, check.stamps.valid, check.stamps.invalid], [true, log.length, 0], JSON.stringify(check));
      assert.deepEqual(readdirSync(join(dir, 'seal-stamps')).sort(), stamps);
    }
  });
});

describe('a case of the first format', () => {
  /** A place with such a case as the original, and the options that open it (test helper). */
  async function first(): Promise<{ p: OnePlace; use: { open: string[]; env: Record<string, string> } }> {
    const { dir, keys } = await unpackSample('format1', fresh());
    return { p: await Place.make('rekey', dir), use: { open: ['--passphrase', 'env:OLD'], env: { OLD: keys.passphrase } } };
  }

  it('can be rekeyed, stays byte for byte, and the user is told that it has no note', LIMIT, async () => {
    await each(['en', 'de'] as const, (lang) => lang, async (lang) => {
      const { p, use } = await first();
      const state = p.state();
      const r = await p.run({ ...use, lang });
      assert.equal(r.code, 0, r.err);
      await p.finished(lang);
      assert.deepEqual(original(p.state()), original(state), 'the original is as before');
      assert.ok(r.err.includes(cliMessages(lang).rekeyOldNotRecorded), r.err);
    });
  });

  it('is as before when the run fails or is stopped, before the new case is in place and after', LIMIT, async () => {
    const points = ['place-claimed', 'place-built', 'place-locked', 'place-compared', 'place-shares', 'place-ready', 'place-done'];
    const all = points.flatMap((point) => (NO_SIGNALS === false ? ['fails', 'is stopped'] : ['fails']).map((how) => [point, how] as const));
    await each(all, (x) => x.join(' '), async ([point, how]) => {
      const { p, use } = await first();
      const state = p.state();
      const code = how === 'fails' ? (await p.run({ ...use, failPoint: point })).code : (await p.stop({ ...use, holdPoint: point })).code;
      if (how !== 'fails') assert.equal(code, 130);
      if (point !== 'place-done') {
        assert.notEqual(code, 0);
        p.unchanged(state, 'everything is as before');
        return;
      }
      await p.finished('it stays');
      assert.deepEqual(original(p.state()), original(state), 'the original is as before');
    });
  });

  it('marked as unfinished is refused, with nothing changed', LIMIT, async () => {
    const { p, use } = await first();
    writeFileSync(join(p.original, '.incomplete'), '');
    const state = p.state();
    for (const lang of ['en', 'de'] as const) {
      const rekey = await p.run({ ...use, lang });
      const check = await p.other(['case', 'check', p.original], { lang });
      for (const r of [rekey, check]) {
        assert.notEqual(r.code, 0);
        assert.ok(r.err.includes(p.original) && r.err.includes('.incomplete'), r.err);
      }
    }
    assert.equal(existsSync(join(p.original, '.lock')), false);
    p.unchanged(state, 'nothing is changed');
  });
});
