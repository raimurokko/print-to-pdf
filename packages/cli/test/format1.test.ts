/**
 * What: Tests encrypted cases of the first format, which only version 0.18.0
 *   wrote: checking, opening and rekeying a fixed sample, refusing damaged
 *   ones, and refusing cases of the second format passed off as the first.
 * Why: The first format has no recipient files and no signature. Reading it
 *   again must not give anyone a way round what the second format protects.
 * Security/quality: The sample was made by version 0.18.0 itself and never
 *   changes. Everything runs in folders for temporary files; no network: the
 *   time-stamps come from an authority made here with the openssl command,
 *   and without openssl only that test is skipped, with the reason.
 */
import './support/ownhome.ts';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { X509Certificate } from 'node:crypto';
import fs, { constants, cp, mkdir, mkdtemp, readdir, readFile, rm, symlink, writeFile } from 'node:fs/promises';
import { syncBuiltinESMExports } from 'node:module';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { after, before, describe, it } from 'node:test';
import { Decrypter, Encrypter, generateHybridIdentity, identityToRecipient } from 'age-encryption';
import { buildPdfDocumentInfo, evidenceForCapture, type Capture } from '@print-to-pdf/core';
import { addToCase, checkCase, initCase } from '../src/case.ts';
import { checkSeal, CryptError, encryptCase, FORMAT_V2, openAndRecord, openCase, rekeyCase, resealCase, type SealLine, signCase } from '../src/casecrypt.ts';
import { sha, sealLine } from '../src/caseformat.ts';
import { lockFile, parseRecipient } from '../src/casekeys.ts';
import { pinAt, writePin } from '../src/casesign.ts';
import { run, type RunHooks } from '../src/run.ts';
import type { TrustedLists } from '../src/trustedlist.ts';
import { saveBundle } from '../src/writer.ts';
import { personKeys, type TestKeys, unpackSample } from './support/casesample.ts';

const FORMAT_1 = 'age-encryption.org/v1';
const CASE_ID = '00000007-0000-4000-8000-000000000001';
const ROOT = '2cd381ca19b22bd17535116125c0b4afea280b07f64df0f3dade34798d672450';
const NEXT = 'a new passphrase for the rekeyed sample';
const PASS = 'a passphrase for the case in format two';

let root = '';
before(async () => {
  root = await mkdtemp(join(tmpdir(), 'ptp-format1-'));
});
after(async () => {
  if (root !== '') await rm(root, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
});

/**
 * What: Gives a path for a new folder of this test run.
 * Why: Many commands want a target that does not exist yet.
 * Security/quality: Below the one folder that is removed at the end.
 */
const fresh = async (): Promise<string> => join(await mkdtemp(join(root, 'w-')), 'new');

/**
 * What: Unpacks a new copy of the sample with its keys.
 * Why: Most tests change the case.
 * Security/quality: The archive in the repository is only read.
 */
const sample = async (): Promise<{ dir: string; keys: TestKeys }> => unpackSample('format1', await fresh());

/**
 * What: Matches an error of the encrypted-case code by its reason and, if given,
 *   its message.
 * Why: A refusal for another reason would prove nothing.
 * Security/quality: Any other kind of error does not match.
 */
const refused = (reason: CryptError['reason'], message?: RegExp) => (e: unknown): boolean => e instanceof CryptError && e.reason === reason && (message === undefined || message.test(e.message));

/**
 * What: Tells whether a folder holds nothing or does not exist.
 * Why: A refused command must leave nothing in its target.
 * Security/quality: Files starting with a dot count, too.
 */
const empty = async (dir: string): Promise<boolean> => (await readdir(dir).catch(() => [])).length === 0;

/**
 * What: Reads the lines of a text file.
 * Why: Seal and case log are compared line by line.
 * Security/quality: Read-only.
 */
const linesIn = async (file: string): Promise<string[]> => (await readFile(file, 'utf8')).split('\n').filter((l) => l !== '');

/** case.json as far as these tests change it. */
interface Info {
  readonly caseId: string;
  encrypted: Record<string, unknown> & { recipients: Array<Record<string, unknown>> };
}

/**
 * What: Changes the part "encrypted" of a case.json, or its other fields.
 * Why: Whoever can write to a case can do this without any key.
 * Security/quality: Only on copies in the test's own folder.
 */
async function editInfo(dir: string, change: (encrypted: Info['encrypted'], info: Record<string, unknown>) => void): Promise<void> {
  const info = JSON.parse(await readFile(join(dir, 'case.json'), 'utf8')) as Info;
  change(info.encrypted, info as unknown as Record<string, unknown>);
  await writeFile(join(dir, 'case.json'), `${JSON.stringify(info, null, 2)}\n`);
}

/**
 * What: Changes the lines of a seal and makes the hash chain fit again.
 * Why: Anyone who can write to a case can do this, so a test that only
 *   changed a line would stop at the hash and prove nothing more.
 * Security/quality: Uses the tool's own function for a seal line.
 */
async function editSeal(dir: string, change: (lines: Array<Record<string, unknown>>) => Array<Record<string, unknown>> | void): Promise<void> {
  const lines = (await linesIn(join(dir, 'seal.jsonl'))).map((l) => JSON.parse(l) as Record<string, unknown>);
  const out: string[] = [];
  for (const line of change(lines) ?? lines) {
    const { sha256: _old, ...body } = line;
    out.push(sealLine({ ...body, seq: out.length + 1, prev: out.length === 0 ? null : sha(out.at(-1) as string) } as unknown as Omit<SealLine, 'sha256'>));
  }
  await writeFile(join(dir, 'seal.jsonl'), `${out.join('\n')}\n`);
}

/**
 * What: Runs the command line and returns its exit code and all text.
 * Why: Users meet the commands, not the functions behind them.
 * Security/quality: No network. Each call is a device that knows no case, unless the
 *   test names a settings folder; never the real one.
 */
async function cli(args: readonly string[], env: NodeJS.ProcessEnv = {}, lang = 'en', hooks: RunHooks = {}): Promise<{ code: number; text: string }> {
  const lines: string[] = [];
  const text = (t: string): void => void lines.push(t);
  const code = await run([...args, '--lang', lang, '--no-timestamp', '--no-trusted-list', '--no-device'], { ...process.env, PRINT_TO_PDF_CONFIG_DIR: await fresh(), ...env }, { out: text, err: text }, hooks);
  return { code, text: lines.join('\n') };
}

/**
 * What: Opens the sample, compares what comes out with fixed text and returns
 *   the case log.
 * Why: "It opens" alone would also be true for the wrong content.
 * Security/quality: The opened case must also pass the full check of a plain case.
 */
async function opens(dir: string, keys: Parameters<typeof openCase>[2], lists?: TrustedLists): Promise<string[]> {
  const target = await fresh();
  assert.deepEqual(await openCase(dir, target, keys, lists), { members: 2, root: ROOT });
  const info = JSON.parse(await readFile(join(target, 'case.json'), 'utf8')) as { caseId: string; title: string };
  assert.deepEqual([info.caseId, info.title], [CASE_ID, 'Invented sample case']);
  const names = await readdir(target, { recursive: true });
  for (const n of [1, 2]) {
    const file = names.filter((x) => x.endsWith(`Page${n}.json`));
    assert.equal(file.length, 1);
    assert.ok((await readFile(join(target, file[0] as string), 'utf8')).includes(`"https://example.org/invented/${n}"`));
  }
  const pdfs = await Promise.all(names.filter((x) => x.endsWith('.pdf')).map(async (x) => (await readFile(join(target, x))).toString('latin1')));
  assert.deepEqual(pdfs.sort(), [1, 2].map((n) => `%PDF-1.7\n% invented content ${n}\n`));
  assert.equal((await checkCase(target, lists)).ok, true);
  return linesIn(join(target, 'case-log.jsonl'));
}

/**
 * What: Rekeys the sample and checks the new case; returns its folder.
 * Why: Rekeying is the way out of the first format.
 * Security/quality: Identifier and root stay, the old log is the start of the new one,
 *   the new case is signed, and the old keys do not open it.
 */
async function rekeys(dir: string, keys: Parameters<typeof openCase>[2], lists?: TrustedLists): Promise<string> {
  const log = await opens(dir, keys, lists);
  const identity = await generateHybridIdentity();
  const target = await fresh();
  const made = await rekeyCase(dir, target, keys, { recipients: [parseRecipient(await identityToRecipient(identity))], passphrase: NEXT }, lists);
  assert.deepEqual([made.caseId, made.root, made.members, made.oldRecorded], [CASE_ID, ROOT, 2, false]);
  const check = await checkSeal(target, lists, made.fingerprint);
  assert.deepEqual([check.ok, check.problem, check.signature?.state, check.unlisted], [true, undefined, 'valid', undefined]);
  assert.equal((JSON.parse(await readFile(join(target, 'case.json'), 'utf8')) as Info).encrypted['format'], FORMAT_V2);
  for (const way of [{ passphrase: NEXT }, { identities: [identity] }]) {
    const now = await opens(target, way, lists);
    assert.deepEqual(now.slice(0, log.length), log);
    assert.deepEqual(now.slice(log.length).map((l) => (JSON.parse(l) as { action: string }).action), ['rekeyed']);
  }
  await assert.rejects(openCase(target, await fresh(), keys, lists), refused('wrong-key'));
  return target;
}

/**
 * What: Checks that a case does not pass, does not open and is not rekeyed.
 * Why: All three read the case on their own path; one that lets it pass is
 *   enough for an attacker.
 * Security/quality: The check must name the expected problem, and nothing may be left
 *   in a target.
 */
async function nothingWorks(dir: string, keys: Parameters<typeof openCase>[2], problem: RegExp, fingerprint?: string): Promise<void> {
  const check = await checkSeal(dir, undefined, fingerprint);
  assert.equal(check.ok, false);
  assert.match(check.problem ?? '', problem);
  const [opened, rekeyed] = [await fresh(), await fresh()];
  await assert.rejects(openCase(dir, opened, keys, undefined, fingerprint === undefined ? {} : { fingerprint }), refused('broken'));
  await assert.rejects(rekeyCase(dir, rekeyed, keys, { recipients: [], passphrase: NEXT }, undefined, process.env, fingerprint), refused('broken'));
  assert.deepEqual([await empty(opened), await empty(rekeyed)], [true, true]);
}

describe('encrypted case of version 0.18.0', () => {
  it('a check without any key finds it whole and unsigned', async () => {
    const { dir } = await sample();
    const seal = await checkSeal(dir);
    assert.deepEqual(seal, { ok: true, structuralOk: true, signature: { state: 'none' }, caseId: CASE_ID, events: 3, members: 2, root: ROOT, stamps: { valid: 0, invalid: 0 } });
    const encrypted = (JSON.parse(await readFile(join(dir, 'case.json'), 'utf8')) as Info).encrypted;
    assert.deepEqual([encrypted['format'], encrypted.recipients.map((r) => Object.keys(r))], [FORMAT_1, [['kind', 'sha256'], ['kind', 'sha256'], ['kind', 'sha256']]]);
  });

  it('opens with passphrase, person or two of three shares, not with less', async () => {
    const { dir, keys } = await sample();
    await opens(dir, { passphrase: keys.passphrase });
    await opens(dir, personKeys(keys.secrets[0]));
    // In this format a holder opens the share with the age program.
    const shares = await Promise.all((await readdir(join(dir, 'shares'))).map(async (file) => {
      const d = new Decrypter();
      for (const secret of keys.secrets.slice(1)) d.addIdentity(secret);
      return d.decrypt(new Uint8Array(await readFile(join(dir, 'shares', file))), 'text');
    }));
    assert.equal(shares.length, 3);
    await opens(dir, { shares: shares.slice(1) });
    await assert.rejects(openCase(dir, await fresh(), { shares: shares.slice(0, 1) }), refused('bad-share', /^1\/2$/u));
    await assert.rejects(openCase(dir, await fresh(), { passphrase: `${keys.passphrase}x` }), refused('wrong-key'));
    await assert.rejects(openCase(dir, await fresh(), personKeys(keys.secrets[1])), refused('wrong-key'));
  });

  it('is rekeyed into the second format and stays whole itself', async () => {
    const { dir, keys } = await sample();
    const old = await linesIn(join(dir, 'seal.jsonl'));
    await rekeys(dir, { passphrase: keys.passphrase });
    await rekeys(dir, personKeys(keys.secrets[0]));
    assert.equal((await checkSeal(dir)).ok, true);
    assert.deepEqual(await linesIn(join(dir, 'seal.jsonl')), old);
  });

  it('the commands check, open and rekey it', async () => {
    const { dir, keys } = await sample();
    const env = { OLD: keys.passphrase, NEW: NEXT };
    const checked = await cli(['case', 'check', dir]);
    assert.equal(checked.code, 0, checked.text);
    const [plain, next] = [await fresh(), await fresh()];
    const opened = await cli(['case', 'open', dir, plain, '--passphrase', 'env:OLD'], env);
    assert.equal(opened.code, 0, opened.text);
    assert.equal((await cli(['case', 'check', plain])).code, 0);
    const rekeyed = await cli(['case', 'rekey', dir, next, '--passphrase', 'env:OLD', '--new-passphrase', 'env:NEW'], env);
    assert.equal(rekeyed.code, 0, rekeyed.text);
    assert.match(rekeyed.text, /the rekeying is not in its log/u);
    assert.equal((await cli(['case', 'check', next])).code, 0);
  });

  it('one made with a passphrase alone is read, opened and rekeyed, too', async () => {
    const { dir, keys } = await unpackSample('format1-passphrase', await fresh());
    const seal = await checkSeal(dir);
    assert.deepEqual([seal.ok, seal.problem, seal.signature?.state, seal.members], [true, undefined, 'none', 2]);
    const pass = { passphrase: keys.passphrase };
    const [plain, next] = [await fresh(), await fresh()];
    assert.equal((await openCase(dir, plain, pass)).members, 2);
    assert.equal((await checkCase(plain)).ok, true);
    const made = await rekeyCase(dir, next, pass, { recipients: [], passphrase: NEXT });
    assert.deepEqual([made.members, (await checkSeal(next, undefined, made.fingerprint)).ok], [2, true]);
  });

  it('a recipient of the kind for hardware keys is genuine, too', async () => {
    const { dir, keys } = await sample();
    await editInfo(dir, (e) => void ((e.recipients[0] as Record<string, unknown>)['kind'] = 'tagpq'));
    assert.deepEqual([(await checkSeal(dir)).ok, (await checkSeal(dir)).problem], [true, undefined]);
    await opens(dir, { passphrase: keys.passphrase });
  });

  it('a case.json lost or broken once the copy is made does not hide what was opened', async () => {
    for (const [name, spoil] of Object.entries({ lost: (f: string) => rm(f), broken: (f: string) => writeFile(f, '{') })) {
      const { dir, keys } = await sample();
      const target = await fresh();
      let done = false;
      const r = await cli(['case', 'open', dir, target, '--passphrase', 'env:OLD'], { OLD: keys.passphrase }, 'en', { pause: async (point) => {
        if (point !== 'open-recorded') return;
        done = true;
        await spoil(join(dir, 'case.json'));
      } });
      assert.deepEqual([r.code, done], [0, true], `${name}: ${r.text}`);
      assert.match(r.text, /The opening is not in the case log\. The format of the case \(version 0\.18\)/u, name);
      assert.match(r.text, /Case opened into .*This folder is plain text/u, name);
      assert.equal((await cli(['case', 'check', target])).code, 0, name);
    }
  });

  it('a case.json lost or broken once the check is done does not hide its result', async (t) => {
    const { dir } = await sample();
    const file = join(dir, 'case.json');
    const real = { readFile: fs.readFile, open: fs.open };
    const cut = await fresh();
    await writeFile(cut, '{');
    let reads = 0;
    let failFrom = Infinity;
    let lost = false;
    // Only the reads after the check itself fail: the two that choose the
    // wording of the note, and then the search for key shares. The tool may read the file by its
    // path or through an open file; one opened to be written is no read.
    const onlyReads = (flags: unknown): boolean => (typeof flags === 'number' ? (flags & (constants.O_WRONLY | constants.O_RDWR)) === 0 : flags === undefined || flags === 'r' || flags === 'rs');
    /** The path to read instead of the one asked for (test helper). */
    const instead = (path: unknown): unknown => {
      if (path !== file) return path;
      reads += 1;
      if (reads < failFrom) return path;
      if (lost) throw Object.assign(new Error('ENOENT: injected'), { code: 'ENOENT' });
      return cut;
    };
    const watched = [
      t.mock.method(fs, 'readFile', (async (path: never, ...rest: never[]) => real.readFile(instead(path) as never, ...rest)) as typeof real.readFile),
      t.mock.method(fs, 'open', (async (path: never, flags: never, ...rest: never[]) => real.open((onlyReads(flags) ? instead(path) : path) as never, flags, ...rest)) as typeof real.open),
    ];
    syncBuiltinESMExports();
    try {
      /** The line about the missing signature (test helper). */
      const note = (text: string): string | undefined => text.split('\n').find((l) => /this case (?:is not signed|has no signature)/u.test(l));
      const whole = await cli(['case', 'check', dir]);
      assert.equal(whole.code, 0);
      const all = reads;
      // Without this, a tool that reads in another way would pass unseen.
      assert.ok(all >= 3, `the reads of case.json are seen: ${all}`);
      for (const name of ['broken', 'lost']) {
        for (const last of [3, 2, 1]) {
          [reads, failFrom, lost] = [0, all - last + 1, name === 'lost'];
          const r = await cli(['case', 'check', dir]);
          assert.deepEqual([r.code, reads], [0, all], `${name}, ${last}: ${r.text}`);
          assert.ok(note(r.text) !== undefined, `the note is there: ${r.text}`);
          // Other words show that the reads that choose them were the ones that failed.
          assert.equal(note(r.text) === note(whole.text), last === 1, `${name}, ${last}: ${r.text}`);
          assert.match(r.text, /^OK/mu);
        }
      }
    } finally {
      for (const w of watched) w.mock.restore();
      syncBuiltinESMExports();
    }
  });

  it('the advice fits the format: rekeying, no signing key and no promise of a record', async () => {
    const { dir, keys } = await sample();
    const env = { OLD: keys.passphrase };
    // Both notes say the same before they name "case rekey": it signs what is
    // there, so the content must be compared first.
    const advice = {
      en: 'It cannot be told whether someone exchanged the case. Compare its content with a trusted copy first. Then use "case rekey": it moves the case into the new format and signs what is in it now.',
      de: 'Ob jemand die Akte ausgetauscht hat, ist nicht zu erkennen. Vergleichen Sie zuerst den Inhalt mit einer vertrauenswürdigen Kopie. Danach „case rekey“ nutzen: Das bringt die Akte in das neue Format und signiert, was jetzt darin steht.',
    };
    for (const [lang, unsigned, unrecorded] of [['en', 'not signed. Its format (version 0.18) has no signature.', 'The opening is not in the case log. The format of the case (version 0.18) takes no entries.'], ['de', 'nicht signiert. Ihr Format (Version 0.18) kennt keine Signatur.', 'Das Öffnen steht nicht im Protokoll der Akte. Das Format der Akte (Version 0.18) nimmt keine Einträge auf.']] as const) {
      const checked = await cli(['case', 'check', dir], {}, lang);
      assert.ok(checked.text.includes(`${unsigned} ${advice[lang]}`), checked.text);
      assert.doesNotMatch(checked.text, /add-signing-key/u);
      const opened = await cli(['case', 'open', dir, await fresh(), '--passphrase', 'env:OLD'], env, lang);
      assert.equal(opened.code, 0, opened.text);
      assert.ok(opened.text.includes(`${unrecorded} ${advice[lang]}`), opened.text);
      assert.doesNotMatch(opened.text, /case-fingerprint|old-format/u);
    }
  });

  it('takes no change: every other command asks for a rekey first and leaves it as it was', async () => {
    const { dir, keys } = await sample();
    const pass = { passphrase: keys.passphrase };
    const state = async (): Promise<string[]> => Promise.all((await readdir(dir, { recursive: true, withFileTypes: true })).filter((e) => e.isFile()).map(async (e) => `${e.name} ${sha(await readFile(join(e.parentPath, e.name)))}`));
    const old = (await state()).sort();
    await assert.rejects(resealCase(dir, pass), refused('old-format'));
    await assert.rejects(signCase(dir, pass, undefined, process.env, undefined, true), refused('old-format'));
    assert.match((await openAndRecord(dir, await fresh(), pass, undefined, {})).notRecorded ?? '', /^old-format/u);
    const env = { OLD: keys.passphrase };
    for (const args of [['case', 'sign', dir, '--add-signing-key', '--passphrase', 'env:OLD'], ['case', 'reseal', dir, '--passphrase', 'env:OLD'], ['case', 'destroy', dir, '--confirm', CASE_ID, '--passphrase', 'env:OLD']]) {
      const r = await cli(args, env);
      assert.notEqual(r.code, 0, args[1]);
      assert.match(r.text, /needs a case in the new format/u, args[1]);
    }
    // A capture stops before any page is asked for: nothing listens at the
    // address, and only the format may be given as the reason.
    const list = join(root, 'links.txt');
    await writeFile(list, 'http://127.0.0.1:1/\n');
    const captured = await cli([list, '--case', dir, '--no-adblock', '--no-tdm-check', '--no-time-sync']);
    assert.equal(captured.code, 2, captured.text);
    assert.match(captured.text, /needs a case in the new format/u);
    assert.doesNotMatch(captured.text, /127\.0\.0\.1/u);
    assert.deepEqual((await state()).sort(), old);
  });

  it('with an expected fingerprint it is refused: it never had one', async () => {
    const { dir, keys } = await sample();
    const check = await checkSeal(dir, undefined, 'ptp-fp1-0000');
    assert.deepEqual([check.ok, check.signature?.problem], [false, 'no-signing']);
    await assert.rejects(rekeyCase(dir, await fresh(), { passphrase: keys.passphrase }, { recipients: [], passphrase: NEXT }, undefined, process.env, 'ptp-fp1-0000'), refused('signature', /^no-signing$/u));
  });

  it('with time-stamps: they are checked, kept by opening and rekeying, and refused on the wrong line', async (t) => {
    const { dir, keys } = await sample();
    const work = await mkdtemp(join(root, 'tsa-'));
    const openssl = (...args: string[]): void => void execFileSync('openssl', args, { cwd: work, stdio: 'ignore' });
    try {
      openssl('version');
    } catch {
      t.skip('openssl is not available');
      return;
    }
    await writeFile(join(work, 'tsa.cnf'), [
      '[req]', 'distinguished_name=dn', 'prompt=no', '[dn]', 'CN=Invented time-stamp authority', '[ca]', 'basicConstraints=critical,CA:TRUE', 'keyUsage=critical,keyCertSign',
      '[unit]', 'basicConstraints=critical,CA:FALSE', 'keyUsage=critical,digitalSignature', 'extendedKeyUsage=critical,timeStamping',
      '[tsa]', 'default_tsa=t', '[t]', 'serial=serial', 'signer_digest=sha256', 'default_policy=1.2.3.4', 'digests=sha256', 'ess_cert_id_alg=sha256', '',
    ].join('\n'));
    await writeFile(join(work, 'serial'), '01\n');
    openssl('req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', 'ca.key', '-out', 'ca.pem', '-days', '2', '-config', 'tsa.cnf', '-extensions', 'ca');
    openssl('req', '-new', '-newkey', 'rsa:2048', '-nodes', '-keyout', 'unit.key', '-out', 'unit.csr', '-subj', '/CN=Invented unit', '-config', 'tsa.cnf');
    openssl('x509', '-req', '-in', 'unit.csr', '-CA', 'ca.pem', '-CAkey', 'ca.key', '-set_serial', '2', '-days', '2', '-out', 'unit.pem', '-extfile', 'tsa.cnf', '-extensions', 'unit');
    // Version 0.18.0 copied the stamps of the case log beside the seal; each
    // is over the hash of its log line, which the seal names.
    const hashes = (await linesIn(join(dir, 'seal.jsonl'))).map((l) => (JSON.parse(l) as SealLine).eventSha256).filter((h) => h !== undefined);
    assert.equal(hashes.length, 3);
    await mkdir(join(dir, 'seal-stamps'));
    for (const [i, hash] of hashes.entries()) {
      openssl('ts', '-query', '-digest', hash, '-sha256', '-cert', '-out', 'q.tsq');
      openssl('ts', '-reply', '-config', 'tsa.cnf', '-section', 't', '-queryfile', 'q.tsq', '-signer', 'unit.pem', '-inkey', 'unit.key', '-chain', 'ca.pem', '-out', 'r.tsr');
      await cp(join(work, 'r.tsr'), join(dir, 'seal-stamps', `${i + 1}.tsr`));
    }
    const ca = new X509Certificate(await readFile(join(work, 'ca.pem')));
    const lists: TrustedLists = { anchors: () => Promise.resolve({ certificates: [ca] }), check: () => Promise.reject(new Error('not asked here')) };
    const good = await checkSeal(dir, lists);
    assert.deepEqual([good.ok, good.stamps.valid, good.stamps.invalid], [true, 3, 0]);
    const next = await rekeys(dir, { passphrase: keys.passphrase }, lists);
    assert.deepEqual([(await checkSeal(next, lists)).stamps.valid, (await readdir(join(next, 'seal-stamps'))).sort()], [3, ['1.tsr', '2.tsr', '3.tsr']]);
    // Without the authority's certificate they count as wrong.
    assert.deepEqual([(await checkSeal(dir)).ok, (await checkSeal(dir)).stamps.invalid], [false, 3]);
    await cp(join(dir, 'seal-stamps', '1.tsr'), join(dir, 'seal-stamps', '2.tsr'));
    const bad = await checkSeal(dir, lists);
    assert.deepEqual([bad.ok, bad.stamps.valid, bad.stamps.invalid], [false, 2, 1]);
    await assert.rejects(rekeyCase(dir, await fresh(), { passphrase: keys.passphrase }, { recipients: [], passphrase: NEXT }, lists), refused('broken'));
  });
});

describe('damaged case of version 0.18.0', () => {
  const item = 'items/00000007-0000-4000-8000-000000000004.age';
  /**
   * What: Changes one bit in the middle of a file.
   * Why: The smallest damage there is must be found.
   * Security/quality: The length stays, so only the content can tell.
   */
  const flip = async (file: string): Promise<void> => {
    const data = await readFile(file);
    data.writeUInt8(data.readUInt8(data.length >> 1) ^ 1, data.length >> 1);
    await writeFile(file, data);
  };
  const damages: Record<string, [RegExp, (dir: string) => Promise<void>]> = {
    'a changed capture': [/^items\/.*: missing or changed$/u, (d) => flip(join(d, item))],
    'a missing capture': [/^items\/.*: missing or changed$/u, (d) => rm(join(d, item))],
    'a changed log': [/^log\.age: missing or changed$/u, (d) => flip(join(d, 'log.age'))],
    'a missing passphrase file': [/^passphrase\.age: missing or changed$/u, (d) => rm(join(d, 'passphrase.age'))],
    'a changed seal line': [/^line 2: changed or out of order$/u, async (d) => writeFile(join(d, 'seal.jsonl'), (await readFile(join(d, 'seal.jsonl'), 'utf8')).replace('"members":1', '"members":2'))],
    'a missing seal line': [/^line 2: changed or out of order$/u, async (d) => writeFile(join(d, 'seal.jsonl'), `${(await linesIn(join(d, 'seal.jsonl'))).filter((_l, i) => i !== 1).join('\n')}\n`)],
    'a missing seal': [/missing or unreadable$/u, (d) => rm(join(d, 'seal.jsonl'))],
  };
  for (const [name, [problem, damage]] of Object.entries(damages)) {
    it(`${name} is an error everywhere`, async () => {
      const { dir, keys } = await sample();
      await damage(dir);
      await nothingWorks(dir, { passphrase: keys.passphrase }, problem);
      const r = await cli(['case', 'check', dir]);
      assert.notEqual(r.code, 0);
      assert.doesNotMatch(r.text, /^OK/mu);
    });
  }

  it('a seal line changed together with the hash chain is found when the case is opened', async () => {
    const { dir, keys } = await sample();
    await editSeal(dir, (lines) => void ((lines[1] as Record<string, unknown>)['eventSha256'] = '0'.repeat(64)));
    const target = await fresh();
    await assert.rejects(openCase(dir, target, { passphrase: keys.passphrase }), refused('broken', /^log does not match the seal$/u));
    await assert.rejects(rekeyCase(dir, target, { passphrase: keys.passphrase }, { recipients: [], passphrase: NEXT }), refused('broken'));
    assert.equal(await empty(target), true);
  });
});

describe('a case that only claims the first format', () => {
  // What: Adds one single sign of the second format to the genuine sample.
  // Why: A real disguise shows several at once; alone, each proves its rule.
  // Security/quality: The hash chain always fits, so only the rule can stop it.
  const plant = (name: string) => async (d: string): Promise<void> => {
    await mkdir(join(d, name));
  };
  // What: Adds a file to the folder and, with its right hash, to the seal.
  // Why: Only the name may then be the reason to refuse it.
  // Security/quality: As an attacker would do it, the hash chain fits.
  const listed = (name: string) => async (d: string): Promise<void> => {
    await mkdir(dirname(join(d, name)), { recursive: true });
    await writeFile(join(d, name), 'x');
    await editSeal(d, (l) => void ((l[3] as { files: Record<string, string> }).files[name] = sha('x')));
  };
  it('a share with the number 10 or higher is genuine: version 0.18.0 wrote up to 255', async () => {
    const { dir, keys } = await sample();
    for (const n of [10, 255]) await listed(`shares/${'a'.repeat(16)}-${n}.age`)(dir);
    assert.deepEqual([(await checkSeal(dir)).ok, (await checkSeal(dir)).problem], [true, undefined]);
    await opens(dir, { passphrase: keys.passphrase });
  });

  const signs: Record<string, [RegExp, (dir: string) => Promise<void>]> = {
    'a signing key in case.json': [/case\.json: signing/u, (d) => editInfo(d, (e) => void (e['signing'] = { alg: 'slh-dsa-sha2-128s', publicKey: Buffer.alloc(32).toString('base64') }))],
    'an unknown field in case.json': [/case\.json: extra/u, (d) => editInfo(d, (e) => void (e['extra'] = 1))],
    'an identifier beside the hash of a recipient': [/case\.json: recipients/u, (d) => editInfo(d, (e) => void ((e.recipients[1] as Record<string, unknown>)['id'] = 'a'.repeat(64)))],
    'an unknown field at the top of case.json': [/case\.json: title/u, (d) => editInfo(d, (_e, info) => void (info['title'] = 'x'))],
    'a signing key at the top of case.json': [/case\.json: signing/u, (d) => editInfo(d, (_e, info) => void (info['signing'] = {}))],
    'a recipient with one field named like both': [/case\.json: recipients/u, (d) => editInfo(d, (e) => void (e.recipients = [{ 'kind,sha256': 1 }]))],
    'a recipient whose hash is too short': [/case\.json: recipients/u, (d) => editInfo(d, (e) => void ((e.recipients[1] as Record<string, unknown>)['sha256'] = 'a'.repeat(63)))],
    'a recipient whose hash is too long': [/case\.json: recipients/u, (d) => editInfo(d, (e) => void ((e.recipients[1] as Record<string, unknown>)['sha256'] = 'a'.repeat(65)))],
    'a recipient whose hash is a list': [/case\.json: recipients/u, (d) => editInfo(d, (e) => void ((e.recipients[1] as Record<string, unknown>)['sha256'] = ['a'.repeat(64)]))],
    'a recipient with another field instead of its kind': [/case\.json: recipients/u, (d) => editInfo(d, (e) => void (e.recipients[1] = { x: 'pq', sha256: 'a'.repeat(64) }))],
    'a recipient that is null': [/case\.json: recipients/u, (d) => editInfo(d, (e) => void ((e.recipients as unknown[])[1] = null))],
    'a recipient whose hash is no hexadecimal number': [/case\.json: recipients/u, (d) => editInfo(d, (e) => void ((e.recipients[1] as Record<string, unknown>)['sha256'] = 'z'.repeat(64)))],
    'a recipient whose hash is in capital letters': [/case\.json: recipients/u, (d) => editInfo(d, (e) => void ((e.recipients[1] as Record<string, unknown>)['sha256'] = 'A'.repeat(64)))],
    'a recipient of a later kind': [/case\.json: recipients/u, (d) => editInfo(d, (e) => void ((e.recipients[1] as Record<string, unknown>)['kind'] = 'pq+mce'))],
    'a recipient whose kind is a list': [/case\.json: recipients/u, (d) => editInfo(d, (e) => void ((e.recipients[1] as Record<string, unknown>)['kind'] = ['pq']))],
    'an empty list of recipients': [/case\.json: recipients/u, (d) => editInfo(d, (e) => void (e.recipients = []))],
    'an unknown action in a seal line': [/seal line 5: action/u, (d) => editSeal(d, (l) => [...l, { ...l[3], action: 'resealed' }])],
    'a seal line without an action': [/seal line 5: action/u, (d) => editSeal(d, (l) => { const { action: _a, ...rest } = l[3] as Record<string, unknown>; return [...l, rest]; })],
    'a link that leads nowhere': [/ know keys$/u, (d) => symlink(join(d, 'nowhere'), join(d, 'keys'), 'junction')],
    'a listed file in another folder': [/seal line 4: x\/info\.age/u, listed('x/info.age')],
    'a listed file with a longer name': [/seal line 4: info\.age\.x/u, listed('info.age.x')],
    'a recipient without its hash': [/case\.json: recipients/u, (d) => editInfo(d, (e) => void delete e.recipients[1]?.['sha256'])],
    'no list of recipients': [/case\.json: recipients/u, (d) => editInfo(d, (e) => void delete (e as Record<string, unknown>)['recipients'])],
    'recipient files': [/ know recipients$/u, plant('recipients')],
    'key envelopes': [/ know keys$/u, plant('keys')],
    'the keys of the case': [/ know casekey$/u, plant('casekey')],
    'statements': [/ know signatures$/u, plant('signatures')],
    'later log files': [/ know log$/u, plant('log')],
    'a locked selector list': [/ know selectors\.age$/u, (d) => writeFile(join(d, 'selectors.age'), 'x')],
    'locked device signatures': [/ know log-signatures\.age$/u, (d) => writeFile(join(d, 'log-signatures.age'), 'x')],
    'a leaf in a seal line': [/seal line 2: captureId/u, (d) => editSeal(d, (l) => void ((l[1] as Record<string, unknown>)['captureId'] = 'x'))],
    'a reason in a seal line': [/seal line 4: reason/u, (d) => editSeal(d, (l) => void ((l[3] as Record<string, unknown>)['reason'] = 'appended'))],
    'a destruction line': [/seal line 5: action/u, (d) => editSeal(d, (l) => [...l, { ...l[3], action: 'destroyed' }])],
    'another file in the seal': [/seal line 4: keys\/log\.age\.json/u, (d) => editSeal(d, (l) => void ((l[3] as { files: Record<string, string> }).files['keys/log.age.json'] = '0'.repeat(64)))],
  };
  for (const [name, [problem, change]] of Object.entries(signs)) {
    it(`${name} is an error, also with an expected fingerprint`, async () => {
      const { dir, keys } = await sample();
      await change(dir);
      await nothingWorks(dir, { passphrase: keys.passphrase }, problem);
      assert.equal((await checkSeal(dir, undefined, 'ptp-fp1-0000')).ok, false);
      const r = await cli(['case', 'check', dir]);
      assert.notEqual(r.code, 0);
      assert.doesNotMatch(r.text, /^OK/mu);
    });
  }

  for (const format of [undefined, null, 1, '', 'age-encryption.org/v2', `${FORMAT_1} `, 'print-to-pdf/case-v3']) {
    it(`format ${JSON.stringify(format) ?? 'missing'} is not taken for the first one`, async () => {
      const { dir, keys } = await sample();
      await editInfo(dir, (e) => void (e['format'] = format));
      await nothingWorks(dir, { passphrase: keys.passphrase }, /missing or unreadable$/u);
    });
  }
});

/** A case in the second format, by who could have changed what. */
interface Second {
  readonly dir: string;
  readonly identity: string;
  readonly caseId: string;
  readonly fingerprint: string;
}

/**
 * What: Makes a signed case in the second format with one invented capture.
 * Why: The cases to be passed off as the first format.
 * Security/quality: No network; without the Classic McEliece programs, so it
 *   is the same on every computer.
 */
async function second(): Promise<Second> {
  const base = await fresh();
  const plain = join(base, 'plain');
  await initCase(plain, { title: 'Invented' });
  const at = new Date();
  const url = 'https://example.org/invented';
  const pdf = Uint8Array.of(37, 80, 68, 70);
  const c: Capture = { pdf, sha256: '', suggestedName: 'p.pdf', baseName: 'Page', url, finalUrl: url, title: 'Invented', retrievedAt: at, offsetMinutes: 0, pdfaLevel: 'U', tlp: 'TLP:CLEAR', rawPdf: pdf, notes: [], docInfo: buildPdfDocumentInfo({ url, title: 'Invented', retrievedAt: at, offsetMinutes: 0 }) };
  await mkdir(join(base, 'loose'));
  await addToCase(plain, (await saveBundle(join(base, 'loose'), c, { pdf, pdfa: { target: '2u', validated: false }, tlp: 'TLP:CLEAR', makeRecord: (id, files) => evidenceForCapture(c, { id, files, source: 'cli' }), custody: { now: () => at } })).folder);
  const identity = await generateHybridIdentity();
  const dir = join(base, 'case');
  const made = await encryptCase(plain, dir, { recipients: [parseRecipient(await identityToRecipient(identity))], passphrase: PASS }, undefined, { PATH: '' });
  return { dir, identity, caseId: made.caseId, fingerprint: made.fingerprint };
}

/**
 * What: Takes the signing key and every sign of it out of a case.
 * Why: Cases of versions 0.19 to 0.21 are like this, and today's tool makes
 *   none any more.
 * Security/quality: The hash chain fits again, so the case passes as unsigned; the
 *   record of the case's own key still tells its key holders.
 */
async function unsign(dir: string): Promise<void> {
  await editInfo(dir, (e) => void delete e['signing']);
  await rm(join(dir, 'signatures'), { recursive: true });
  for (const name of ['casekey/signing.age', 'keys/casekey__signing.age.json']) await rm(join(dir, name));
  await editSeal(dir, (lines) => {
    for (const l of lines) for (const name of ['casekey/signing.age', 'keys/casekey__signing.age.json']) delete (l['files'] as Record<string, string> | undefined)?.[name];
  });
}

describe('a case in the second format passed off as the first', () => {
  let made: Second;
  let unsigned = '';
  /** Settings folder of a device that knows the case, and of one that does not. */
  const devices: Record<'known' | 'unknown', string> = { known: '', unknown: '' };
  before(async () => {
    made = await second();
    unsigned = await fresh();
    await cp(made.dir, unsigned, { recursive: true });
    await unsign(unsigned);
    devices.known = await fresh();
    devices.unknown = await fresh();
    await writePin(made.caseId, [], pinAt(made.fingerprint, await linesIn(join(made.dir, 'seal.jsonl')), true), { PRINT_TO_PDF_CONFIG_DIR: devices.known });
  });

  /**
   * What: Checks that neither the functions nor the commands let a case pass.
   * Why: With and without a remembered state other checks come first.
   * Security/quality: No "OK" in any output, and no file in any target.
   */
  async function refusedOnEveryDevice(dir: string, label: string): Promise<void> {
    for (const keys of [{ passphrase: PASS }, { identities: [made.identity] }]) await nothingWorks(dir, keys, /./u).catch((e: unknown) => assert.fail(`${label}: ${(e as Error).message}`));
    for (const [device, settings] of Object.entries(devices)) {
      const env = { PRINT_TO_PDF_CONFIG_DIR: settings, OLD: PASS, NEW: NEXT };
      const checked = await cli(['case', 'check', dir], env);
      assert.notEqual(checked.code, 0, `${label}, ${device}`);
      assert.doesNotMatch(checked.text, /^OK/mu, `${label}, ${device}`);
      const target = await fresh();
      assert.notEqual((await cli(['case', 'rekey', dir, target, '--passphrase', 'env:OLD', '--new-passphrase', 'env:NEW'], env)).code, 0, `${label}, ${device}`);
      assert.equal(await empty(target), true, `${label}, ${device}`);
    }
  }

  it('undisguised, both cases pass, so what follows is refused for the disguise', async () => {
    assert.deepEqual([(await checkSeal(made.dir, undefined, made.fingerprint)).ok, (await checkSeal(unsigned)).ok], [true, true]);
    assert.equal((await openCase(made.dir, await fresh(), { passphrase: PASS })).members, 1);
  });

  const RECIPIENT_FILES: Record<string, (dir: string) => Promise<void>> = {
    'files kept': () => Promise.resolve(),
    'one file changed': async (d) => {
      const [name] = await readdir(join(d, 'recipients'));
      await writeFile(join(d, 'recipients', name as string), '{}\n');
    },
    'one file missing': async (d) => {
      const [name] = await readdir(join(d, 'recipients'));
      await rm(join(d, 'recipients', name as string));
    },
    'folder missing': (d) => rm(join(d, 'recipients'), { recursive: true }),
  };
  const RECIPIENT_NAMES: Record<string, (r: Record<string, unknown>) => Record<string, unknown>> = {
    'with id': (r) => r,
    'with id and hash': (r) => ({ ...r, sha256: r['id'] }),
    'without id': (r) => ({ kind: r['kind'], sha256: r['id'] }),
  };
  for (const [signing, strip] of Object.entries({
    'signing key and statements kept': () => Promise.resolve(),
    'signing key taken out': (d: string) => editInfo(d, (e) => void delete e['signing']),
    'statements removed': (d: string) => rm(join(d, 'signatures'), { recursive: true }),
    'signing key and statements removed': async (d: string) => {
      await editInfo(d, (e) => void delete e['signing']);
      await rm(join(d, 'signatures'), { recursive: true });
    },
    'never signed': undefined,
  })) {
    it(`${signing}: never "OK", never opened, never rekeyed`, async () => {
      for (const [files, changeFiles] of Object.entries(RECIPIENT_FILES)) {
        for (const [names, rename] of Object.entries(RECIPIENT_NAMES)) {
          const dir = await fresh();
          await cp(strip === undefined ? unsigned : made.dir, dir, { recursive: true });
          await strip?.(dir);
          await changeFiles(dir);
          await editInfo(dir, (e) => {
            e['format'] = FORMAT_1;
            e.recipients = e.recipients.map(rename);
          });
          await refusedOnEveryDevice(dir, `${signing}, ${files}, ${names}`);
        }
      }
    });
  }

  it('undisguised, a recipient without id or without its file stays an error', async () => {
    for (const source of [made.dir, unsigned]) {
      const [noId, noFile] = [await fresh(), await fresh()];
      for (const d of [noId, noFile]) await cp(source, d, { recursive: true });
      await editInfo(noId, (e) => void delete e.recipients[0]?.['id']);
      await (RECIPIENT_FILES['one file missing'] as (d: string) => Promise<void>)(noFile);
      for (const d of [noId, noFile]) await nothingWorks(d, { passphrase: PASS }, /missing or unreadable$/u);
    }
  });

  it('an unknown or missing format is an error, also when all files fit', async () => {
    for (const format of ['print-to-pdf/case-v3', undefined]) {
      const dir = await fresh();
      await cp(unsigned, dir, { recursive: true });
      await editInfo(dir, (e) => void (e['format'] = format));
      await refusedOnEveryDevice(dir, format ?? 'missing');
    }
  });

  it('undisguised, a seal without its public leaves is still refused when the case is opened', async () => {
    const dir = await fresh();
    await cp(unsigned, dir, { recursive: true });
    await editSeal(dir, (lines) => lines.map(({ change: _c, captureId: _i, manifestSha256: _m, ...l }) => l));
    await assert.rejects(openCase(dir, await fresh(), { passphrase: PASS }), refused('broken', /^seal line 2 does not match the log$/u));
  });

  it('undisguised, an unsigned case still gets the advice to add a signing key', async () => {
    for (const [lang, sign, record] of [['en', /not signed \(made before version 0\.22.*"case sign --add-signing-key"/u, /^WARNING The opening is not in the case log\. This case has no signing key\. Compare its content with a trusted copy first\. Then add a key with "case sign --add-signing-key"/mu], ['de', /nicht signiert \(erstellt vor Version 0\.22.*„case sign --add-signing-key“/u, /^WARNUNG Das Öffnen steht nicht im Protokoll der Akte\. Diese Akte hat keinen Signaturschlüssel\. Vergleichen Sie zuerst ihren Inhalt mit einer vertrauenswürdigen Kopie\. Danach nachrüsten mit „case sign --add-signing-key“/mu]] as const) {
      const dir = await fresh();
      await cp(unsigned, dir, { recursive: true });
      await editInfo(dir, (_e, info) => void (info['tool'] = { name: 'print-to-pdf', version: '0.21.0' }));
      assert.match((await cli(['case', 'check', dir], {}, lang)).text, sign);
      const secret = join(await fresh(), '..', 'key');
      await writeFile(secret, made.identity);
      assert.match((await cli(['case', 'open', dir, await fresh(), '--key-file', secret], {}, lang)).text, record);
    }
  });

  // What: Rebuilds the public part as version 0.18.0 would have written it and
  //   keeps the locked files.
  // Why: What a relabelling could reach at most. The first format holds no
  //   signature, so without a known fingerprint the check says "not signed".
  // Security/quality: The locked files are still in the second format, so this
  //   case opens with no key. Other content can be locked anew; see below.
  it('public part rebuilt, locked files kept: refused by a device that confirmed the case, and it opens with no key', async () => {
    const dir = await fresh();
    await cp(made.dir, dir, { recursive: true });
    for (const name of ['recipients', 'keys', 'casekey', 'signatures']) await rm(join(dir, name), { recursive: true });
    await editInfo(dir, (e) => {
      e['format'] = FORMAT_1;
      delete e['signing'];
      e.recipients = e.recipients.map((r) => ({ kind: r['kind'], sha256: r['id'] }));
    });
    await editSeal(dir, (lines) => lines.map(({ change: _c, captureId: _i, manifestSha256: _m, ...l }) => (l['files'] === undefined ? l : { ...l, files: Object.fromEntries(Object.entries(l['files'] as Record<string, string>).filter(([n]) => !/^(?:keys|casekey|recipients)\//u.test(n))) })));
    const known = await cli(['case', 'check', dir], { PRINT_TO_PDF_CONFIG_DIR: devices.known });
    assert.notEqual(known.code, 0);
    assert.doesNotMatch(known.text, /^OK/mu);
    const seal = await checkSeal(dir);
    assert.deepEqual([seal.problem, seal.signature?.state], [undefined, 'none']);
    assert.match((await cli(['case', 'check', dir], { PRINT_TO_PDF_CONFIG_DIR: devices.unknown })).text, /not signed|no signature/u);
    for (const keys of [{ passphrase: PASS }, { identities: [made.identity] }]) {
      const target = await fresh();
      await assert.rejects(openCase(dir, target, keys), refused('wrong-key'));
      await assert.rejects(rekeyCase(dir, target, keys, { recipients: [], passphrase: NEXT }), refused('wrong-key'));
      assert.equal(await empty(target), true);
    }
  });
});

/**
 * What: Rebuilds the sample in the first format with other content, locked for
 *   the given public recipients only, under the same identifier; returns its
 *   folder.
 * Why: The most someone can do who has no key but knows the recipients.
 * Security/quality: The sample's own key only supplies captures that fit the
 *   log. The forged case holds none of its locked files.
 */
async function forge(recipients: readonly string[]): Promise<string> {
  const { dir, keys } = await sample();
  const files: Record<string, string> = {};
  for (const name of ['info.age', 'log.age', ...(await readdir(join(dir, 'items'))).map((n) => `items/${n}`)]) {
    const d = new Decrypter();
    d.addIdentity(keys.secrets[0] as string);
    let plain = await d.decrypt(new Uint8Array(await readFile(join(dir, name))));
    if (name === 'info.age') plain = new TextEncoder().encode(new TextDecoder().decode(plain).replace('Invented sample case', 'Forged title'));
    const e = new Encrypter();
    for (const r of recipients) e.addRecipient(r);
    const locked = await e.encrypt(plain);
    await writeFile(join(dir, name), locked);
    files[name] = sha(locked);
  }
  for (const name of ['passphrase.age', 'shares']) await rm(join(dir, name), { recursive: true });
  await editInfo(dir, (e) => {
    e.recipients = recipients.map((r) => ({ kind: 'pq', sha256: sha(r) }));
    e['passphrase'] = false;
    delete e['shares'];
  });
  await editSeal(dir, (l) => void ((l[3] as Record<string, unknown>)['files'] = files));
  return dir;
}

/** What check, open and rekey did with a case. */
interface Attempt {
  /** Exit codes of check, open and rekey, in this order. */
  readonly codes: readonly number[];
  readonly checked: string;
  readonly openText: string;
  readonly opened: string;
  readonly rekeyed: string;
}

/**
 * What: Checks, opens and rekeys a case with a personal key on one device.
 * Why: The same three commands for every kind of memory.
 * Security/quality: The settings folder is the device's memory; rekeying comes
 *   last, as it stores a fingerprint there.
 */
async function attempt(dir: string, secret: string, settings: string, more: readonly string[] = []): Promise<Attempt> {
  const env = { PRINT_TO_PDF_CONFIG_DIR: settings, NEW: NEXT };
  const [opened, rekeyed, key] = [await fresh(), await fresh(), join(await fresh(), '..', 'key')];
  await writeFile(key, secret);
  const checked = await cli(['case', 'check', dir, ...more], env);
  const open = await cli(['case', 'open', dir, opened, '--key-file', key, ...more], env);
  const rekey = await cli(['case', 'rekey', dir, rekeyed, '--key-file', key, '--new-passphrase', 'env:NEW', ...more], env);
  return { codes: [checked.code, open.code, rekey.code], checked: checked.text, openText: open.text, opened, rekeyed };
}

/**
 * What: Reads the title of an opened case.
 * Why: The forged case has another title, so it tells the two apart.
 * Security/quality: Read-only.
 */
const titleOf = async (dir: string): Promise<string | undefined> => (JSON.parse(await readFile(join(dir, 'case.json'), 'utf8')) as { title?: string }).title;

// What: Holds down what a case without a signature can and cannot show.
// Why: These are limits, not aims. If a later version refuses more, the
//   tests may change; the text on the limit in the code must then change, too.
// Security/quality: The forger uses only public recipients, as someone with
//   access to the storage could.
describe('the limit of a case without a signature', () => {
  let forged = '';
  let identity = '';
  let fingerprint = '';
  let seal: string[] = [];
  before(async () => {
    const { dir, keys } = await sample();
    identity = await generateHybridIdentity();
    const genuine = await fresh();
    fingerprint = (await rekeyCase(dir, genuine, { passphrase: keys.passphrase }, { recipients: [parseRecipient(await identityToRecipient(identity))], passphrase: NEXT })).fingerprint;
    seal = await linesIn(join(genuine, 'seal.jsonl'));
    // The case's own recipient lies beside the person's; any of them will do.
    forged = await forge((await Promise.all((await readdir(join(genuine, 'recipients'))).map(async (n) => (JSON.parse(await readFile(join(genuine, 'recipients', n), 'utf8')) as { pq: string }).pq))).sort());
  });

  /**
   * What: Gives the settings folder of a device that remembers the signed case.
   * Why: Confirmed and first contact differ in what a command does.
   * Security/quality: Written by the tool's own function, in a new folder.
   */
  const device = async (confirmed: boolean): Promise<string> => {
    const settings = await fresh();
    await writePin(CASE_ID, [], pinAt(fingerprint, seal, confirmed), { PRINT_TO_PDF_CONFIG_DIR: settings });
    return settings;
  };

  it('nothing known: other content for the public recipients passes as "not signed" and opens', async () => {
    const r = await attempt(forged, identity, await fresh());
    assert.deepEqual(r.codes, [0, 0, 0], r.checked);
    assert.match(r.checked, /this case is not signed/u);
    assert.equal(await titleOf(r.opened), 'Forged title');
    assert.equal((await checkSeal(r.rekeyed)).signature?.state, 'valid');
  });

  it('fingerprint given: check, open and rekey refuse it on a device that knows nothing', async () => {
    const r = await attempt(forged, identity, await fresh(), ['--case-fingerprint', fingerprint]);
    assert.deepEqual(r.codes, [1, 2, 2], r.checked);
    for (const text of [r.checked, r.openText]) assert.match(text, /not signed although a fingerprint is expected/u);
    assert.deepEqual([await empty(r.opened), await empty(r.rekeyed)], [true, true]);
  });

  it('fingerprint confirmed on this device: check, open and rekey refuse it', async () => {
    const r = await attempt(forged, identity, await device(true));
    assert.deepEqual(r.codes, [1, 2, 2], r.checked);
    assert.doesNotMatch(r.checked, /^OK/mu);
    assert.deepEqual([await empty(r.opened), await empty(r.rekeyed)], [true, true]);
  });

  it('only first contact: check and rekey refuse it, open warns and goes on', async () => {
    const r = await attempt(forged, identity, await device(false));
    assert.deepEqual(r.codes, [1, 0, 2], r.checked);
    assert.match(r.openText, /Warning: this device saw another case or a later state/u);
    assert.equal(await titleOf(r.opened), 'Forged title');
    assert.equal(await empty(r.rekeyed), true);
  });

  it('never signed: no device remembers the case, so an exchanged one is not reported', async () => {
    const { dir, keys } = await sample();
    const [place, settings] = [await fresh(), await fresh()];
    const key = join(await fresh(), '..', 'key');
    await writeFile(key, keys.secrets[0] as string);
    await cp(dir, place, { recursive: true });
    const env = { PRINT_TO_PDF_CONFIG_DIR: settings, OLD: keys.passphrase };
    assert.equal((await cli(['case', 'check', place], env)).code, 0);
    assert.equal((await cli(['case', 'open', place, await fresh(), '--key-file', key], env)).code, 0);
    assert.equal(await empty(settings), true);
    await rm(place, { recursive: true });
    await cp(await forge([await identityToRecipient(keys.secrets[0] as string)]), place, { recursive: true });
    // The passphrase of the genuine case does not open the other one.
    const target = await fresh();
    assert.equal((await cli(['case', 'open', place, target, '--passphrase', 'env:OLD'], env)).code, 2);
    assert.equal(await empty(target), true);
    const r = await attempt(place, keys.secrets[0] as string, settings);
    assert.deepEqual(r.codes, [0, 0, 0], r.checked);
    assert.doesNotMatch(`${r.checked}\n${r.openText}`, /another case|fingerprint/u);
    assert.equal(await titleOf(r.opened), 'Forged title');
  });

  // Opened with the personal key only: the case is made by today's tool, whose
  // case key still tells that a signing key was taken out. Cases of versions
  // 0.19 to 0.21 have no such record.
  it('never signed, second format: an exchanged one is not reported either', async () => {
    const made = await second();
    await unsign(made.dir);
    const [place, settings, plain] = [await fresh(), await fresh(), await fresh()];
    await cp(made.dir, place, { recursive: true });
    const key = join(await fresh(), '..', 'key');
    await writeFile(key, made.identity);
    const env = { PRINT_TO_PDF_CONFIG_DIR: settings };
    assert.equal((await cli(['case', 'check', place], env)).code, 0);
    assert.equal((await cli(['case', 'open', place, plain, '--key-file', key], env)).code, 0);
    assert.equal(await empty(settings), true);
    // Another title, locked anew for the recipients that lie in the case.
    const recipients = await Promise.all((await readdir(join(place, 'recipients'))).map(async (n) => parseRecipient(await readFile(join(place, 'recipients', n), 'utf8'))));
    const info = new TextEncoder().encode((await readFile(join(plain, 'case.json'), 'utf8')).replace('"Invented"', '"Forged title"'));
    const { cipher, envelope } = await lockFile('info.age', info, { recipients }, { PATH: '' });
    const texts: Record<string, Uint8Array> = { 'info.age': cipher, 'keys/info.age.json': new TextEncoder().encode(`${JSON.stringify(envelope)}\n`) };
    for (const [name, data] of Object.entries(texts)) await writeFile(join(place, name), data);
    await editSeal(place, (lines) => {
      for (const l of lines) for (const [name, data] of Object.entries(texts)) if (l['files'] !== undefined) (l['files'] as Record<string, string>)[name] = sha(data);
    });
    const byKey = await fresh();
    const [checked, opened] = [await cli(['case', 'check', place], env), await cli(['case', 'open', place, byKey, '--key-file', key], env)];
    assert.deepEqual([checked.code, opened.code], [0, 0], `${checked.text}\n${opened.text}`);
    assert.doesNotMatch(checked.text, /another case|although a fingerprint/u);
    assert.equal(await titleOf(byKey), 'Forged title');
    assert.equal(await empty(settings), true);
  });
});
