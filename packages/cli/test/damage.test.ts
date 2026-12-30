/**
 * What: Tests that "case check" reports every damaged file of a case. Each
 *   file of an open and of an encrypted case is damaged in four ways: one
 *   bit changed, second half lost, emptied, gone. The message must fit the
 *   file. The same for whole copies of a case, where a file or a folder did
 *   not arrive well.
 * Why: The check is the promise of the tool: a case that is not whole must
 *   never pass as "complete and unchanged". Single examples do not show
 *   which files nobody looks at.
 * Security/quality: The files are listed from the disk, so new kinds of
 *   files are included. The few files that are not reported as a finding
 *   today stand in a list with the reason and the exact answer, also whether
 *   a remark comes with it; an entry that is no longer needed fails the test. The samples do not hold everything a case can:
 *   no time-stamps, device signatures or device records, private records,
 *   saved search terms, key shares, captures added without a key, removed
 *   captures or a destruction. Three checks can be reached alone only by a
 *   forgery with checksums made to fit, so nothing here shows that they
 *   work: the history in the inventory of each version, the link between
 *   the lines of the seal, and the recipients named in a signature.
 */
import './support/ownhome.ts';
import assert from 'node:assert/strict';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, before, describe, it } from 'node:test';
import { checkCommand, copyOf, damage, DAMAGES, flip, hashesOf, plainWords, sampleCases, whileChanged, type Answer, type Damage, type SampleCase } from './support/damage.ts';

type Layout = 'open' | 'encrypted';

/** The words of a check that found nothing. */
const PASSED = /^OK .*complete and unchanged/mu;
/** The words that introduce a finding; an error while reading a file does not have them. */
const FINDING = /^(?:ERROR   The case is not complete or not unchanged:|The case is not intact: )/mu;

/** The remark about the file with the signing key; the case itself still passes. */
const KEY_REMARK = /^NOTE .*signing key.*`casekey\/signing\.age`/mu;

/**
 * What: Damage that "case check" does not report as a finding today.
 * Why: The gap must be visible, with its reason, instead of being skipped.
 * Security/quality: Names one file and the exact answer, so an entry can
 *   neither hide another file nor outlive the gap. "warns" is the remark that
 *   must come with the answer and must not be there for the whole case, or
 *   false if the answer must be the same as for the whole case.
 */
interface Exception {
  readonly layout: Layout;
  readonly file: string;
  readonly damages: readonly Damage[];
  readonly code: number;
  readonly says: RegExp;
  readonly warns?: RegExp | false;
  readonly reason: string;
}

const EXCEPTIONS: readonly Exception[] = [
  {
    layout: 'open', file: 'casekey/signing.age', damages: ['half', 'empty', 'missing'], code: 0, says: PASSED, warns: KEY_REMARK,
    reason: 'No finding, but a remark: the evidence is whole, but nobody can sign the case any more.',
  },
  {
    layout: 'open', file: 'casekey/signing.age', damages: ['flipped'], code: 0, says: PASSED, warns: false,
    reason: 'The middle byte is in the encrypted part. Without the passphrase nobody can tell that it changed; it shows only at the next signature.',
  },
  {
    layout: 'open', file: 'AKTE.txt', damages: DAMAGES, code: 0, says: PASSED,
    reason: 'A fixed explanation for people who find the folder. It is no evidence and is not compared.',
  },
  {
    layout: 'open', file: 'ocfl/ocfl_layout.json', damages: ['flipped'], code: 0, says: PASSED,
    reason: 'The middle byte is in the description, which is only for people. The name of the layout is compared.',
  },
  {
    layout: 'encrypted', file: 'signatures/5.json', damages: ['half', 'empty'], code: 2, says: /^Cannot read the file "<case>": .*JSON/mu,
    reason: 'The signature file is no longer JSON, and the check stops with an error instead of a finding. The message does not name the file.',
  },
];

/**
 * What: What the check must say about one kind of file; every text must occur.
 * Why: One damaged file often fails several checks. Only the message shows
 *   that the check meant for it still works.
 * Security/quality: Holds the part of the message that tells it apart, and
 *   the file where the message names one.
 */
interface Expected {
  readonly what: string;
  readonly files: RegExp;
  readonly says: (file: string, how: Damage) => ReadonlyArray<string | RegExp>;
}

// What: The words of the storage check for content and for inventories (with
//   the file that holds their checksum), and two parts of a path.
// Why: The table below stays short enough to be read.
// Security/quality: Written out here and not taken from the tool, so a
//   changed message fails the tests.
const state = (how: Damage): string => (how === 'missing' ? 'missing' : 'changed');
const inventoryState = (file: string, how: Damage): string => (how === 'missing' && file.endsWith('inventory.json') ? 'inventory.json missing' : 'inventory.json.sha256 does not match');
// Without its hash file, the newest inventory is what a stopped run leaves: it
// is checked against its version and read, so only the storage is reported.
const likeStopped = (file: string, how: Damage): boolean => how === 'missing' && file.endsWith('.sha256');
const inObject = (file: string): string => file.replace(/^<\w+>\//u, '');
const parent = (file: string): string => file.slice(0, file.lastIndexOf('/'));

const MESSAGES: Readonly<Record<Layout, readonly Expected[]>> = {
  open: [
    { what: 'files of a capture', files: /^<capture>\/v\d+\/content\/<folder>\/(?!manifest\.json$)/u, says: (f, how) => ['fails the capture check: <folder>\n', `storage (OCFL): <capture id>: ${inObject(f)} ${state(how)}\n`] },
    { what: 'manifest of a capture', files: /^<capture>\/v\d+\/content\/<folder>\/manifest\.json$/u, says: (f, how) => ['changed since it was taken in: <folder>\n', `storage (OCFL): <capture id>: ${inObject(f)} ${state(how)}\n`] },
    { what: 'chain of custody', files: /^<capture>\/v\d+\/content\/custody\//u, says: (f, how) => ['fails the capture check: <folder>\n', `storage (OCFL): <capture id>: ${inObject(f)} ${state(how)}\n`] },
    {
      what: 'line of the case log', files: /^<log>\/v\d+\/content\/log\//u,
      says: (f, how) => [how === 'missing' ? new RegExp(`log: broken: ENOENT: .*'<case>/${f.replaceAll('.', '\\.')}'`, 'u') : `log: broken: <log id>: ${f.replace(/^.*\/content\//u, '')} changed (digest does not match the inventory)`],
    },
    { what: 'signed statement', files: /^<log>\/v\d+\/content\/signatures\//u, says: (f, how) => [`storage (OCFL): <log id>: ${inObject(f)} ${state(how)}\n`] },
    { what: 'newest inventory of the log', files: /^<log>\/inventory\.json(?:\.sha256)?$/u, says: (f, how) => [likeStopped(f, how) ? `storage (OCFL): <case>/<log>: ${inventoryState(f, how)}\n` : `log: broken: <case>/<log>: ${inventoryState(f, how)}`] },
    { what: 'newest inventory of a capture', files: /^<capture>\/inventory\.json(?:\.sha256)?$/u, says: (f, how) => [...(likeStopped(f, how) ? [] : ['missing (no removal recorded): <folder>\n']), `storage (OCFL): <case>/<capture>: ${inventoryState(f, how)}\n`] },
    { what: 'inventory of an earlier version', files: /^(?:<log>\/v[123]|<capture>\/v1)\/inventory\.json$/u, says: (f, how) => [`storage (OCFL): <case>/${parent(f)}: ${inventoryState(f, how)}\n`] },
    { what: 'inventory of the last version of the log', files: /^<log>\/v4\/inventory\.json$/u, says: () => ['log: broken: <case>/<log>: root inventory differs from v4'] },
    { what: 'inventory of the last version of a capture', files: /^<capture>\/v2\/inventory\.json$/u, says: (f, how) => ['missing (no removal recorded): <folder>\n', `storage (OCFL): <case>/<capture>/v2: ${inventoryState(f, how)}\n`] },
    { what: 'checksum of the inventory of a version', files: /^<\w+>\/v\d+\/inventory\.json\.sha256$/u, says: (f, how) => [`storage (OCFL): <case>/${parent(f)}: ${inventoryState(f, how)}\n`] },
    { what: 'mark of the storage', files: /^ocfl\/0=ocfl_1\.1$/u, says: () => ['storage (OCFL): storage root declaration missing or wrong\n'] },
    { what: 'mark of the log object', files: /^<log>\/0=ocfl_object_1\.1$/u, says: (_, how) => [how === 'missing' ? 'storage (OCFL): <case>/<log>: folder outside any object\n' : 'log: broken: <case>/<log>: bad object declaration'] },
    { what: 'mark of a capture object', files: /^<capture>\/0=ocfl_object_1\.1$/u, says: (_, how) => [`storage (OCFL): <case>/<capture>: ${how === 'missing' ? 'folder outside any object' : 'bad object declaration'}\n`] },
    { what: 'layout', files: /^ocfl\/ocfl_layout\.json$/u, says: () => ['storage (OCFL): ocfl_layout.json missing or names another layout\n'] },
    { what: 'settings of the layout', files: /^ocfl\/extensions\/.+\/config\.json$/u, says: () => ['storage (OCFL): layout configuration missing or changed\n'] },
    // The middle byte can be in a value or in a mark of JSON, depending on
    // the length of the version number. Both answers name the file; neither
    // occurs for a whole case. A chosen place has its own test below.
    { what: 'case.json', files: /^case\.json$/u, says: (_, how) => (how === 'flipped' ? [/case\.json changed after the last signature$|log: not-a-case: <case>\/case\.json$/mu] : ['log: not-a-case: <case>/case.json']) },
  ],
  encrypted: [
    // The seal is one file: where a line is cut decides the words, the
    // number of the line is always named.
    {
      what: 'seal', files: /^seal\.jsonl$/u,
      says: (_, how) => [how === 'missing' ? 'log: seal.jsonl, case.json or a recipient file missing or unreadable' : how === 'empty' ? 'log: no "locked" line' : /log: line \d+: (?:not JSON|changed or out of order)$/mu],
    },
    { what: 'capture', files: /^items\//u, says: (f) => [`log: ${f}: missing or changed`] },
    { what: 'case log and public details', files: /^(?:log|info)\.age$/u, says: (f) => [`log: ${f}: missing or changed`] },
    { what: 'key envelope', files: /^keys\//u, says: (f) => [`log: ${f}: missing or changed`] },
    { what: 'locked keys of the case', files: /^casekey\//u, says: (f) => [`log: ${f}: missing or changed`] },
    { what: 'recipient', files: /^recipients\//u, says: (f, how) => [how === 'missing' ? 'log: seal.jsonl, case.json or a recipient file missing or unreadable' : `log: ${f}: missing or changed`] },
    { what: 'signature', files: /^signatures\//u, says: (_, how) => [how === 'missing' ? 'The case has a signing key but no signature.' : 'A signature is not valid.'] },
    { what: 'case.json', files: /^case\.json$/u, says: (_, how) => (how === 'flipped' ? [/case\.json was changed after the last signature\.$|case\.json does not match the folder: /mu] : ['case.json does not match the folder: it holds files of an encrypted case.']) },
  ],
};

/** One damaged file and the answer of the check. */
interface Result extends Answer {
  readonly file: string;
  readonly how: Damage;
}

let root = '';
let samples: Awaited<ReturnType<typeof sampleCases>>;
before(async () => {
  root = await mkdtemp(join(tmpdir(), 'ptp-damage-'));
  samples = await sampleCases(root);
});
after(async () => {
  if (root !== '') await rm(root, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
});

/**
 * What: Fails unless the check finds nothing in this case.
 * Why: A finding counts only if the same case passes without the damage.
 * Security/quality: Looks at the exit code and at the words.
 */
async function assertIntact(sample: SampleCase, when: string): Promise<void> {
  const { code, text } = await checkCommand(sample);
  assert.equal(code, 0, `${when}: ${text}`);
  assert.match(text, PASSED, when);
}

/**
 * What: The exception for one damaged file, if there is one.
 * Why: Two tests leave these files out, a third one checks them.
 * Security/quality: Layout, file and damage must all fit.
 */
const exceptionFor = (layout: Layout, r: Result): Exception | undefined => EXCEPTIONS.find((e) => e.layout === layout && e.file === r.file && e.damages.includes(r.how));

for (const layout of ['open', 'encrypted'] as const) {
  describe(`every file of a case, damaged (${layout})`, () => {
    let sample: SampleCase;
    let good: Map<string, string>;
    let whole: Answer;
    const results: Result[] = [];
    // One pass over all files; the tests below look at the answers.
    before(async () => {
      sample = await copyOf(samples[layout], join(root, `${layout}-damaged`));
      good = await hashesOf(sample.dir);
      await assertIntact(sample, 'before');
      whole = await checkCommand(sample);
      for (const name of good.keys()) {
        for (const how of DAMAGES) {
          const path = join(sample.dir, name);
          const answer = await whileChanged(path, (p) => damage(p, how), () => checkCommand(sample));
          results.push({ file: plainWords(sample, name), how, ...answer });
        }
      }
    });

    it('was whole before and after, so no answer comes from the damage before', async () => {
      assert.deepEqual(await hashesOf(sample.dir), good);
      assert.deepEqual(good, await hashesOf(samples[layout].dir));
      await assertIntact(sample, 'after');
      assert.equal(results.length, good.size * DAMAGES.length);
    });

    it('is reported, whatever the damage', () => {
      const silent = results.filter((r) => exceptionFor(layout, r) === undefined && (r.code === 0 || PASSED.test(r.text) || !FINDING.test(r.text)));
      assert.deepEqual(silent.map((r) => `${r.file} ${r.how}: code ${r.code}, ${r.text}`), []);
    });

    it('is left out only where the list says so, with exactly that answer', () => {
      for (const e of EXCEPTIONS.filter((x) => x.layout === layout)) {
        for (const how of e.damages) {
          const r = results.find((x) => x.file === e.file && x.how === how);
          assert.ok(r !== undefined, `${e.file}: there is no such file any more; remove the exception`);
          assert.equal(r.code, e.code, `${e.file} ${how}: the answer is another one now; is the exception still needed? ${r.text}`);
          assert.match(r.text, e.says, `${e.file} ${how}: the answer is another one now; is the exception still needed?`);
          if (e.warns === false) assert.equal(r.text, whole.text, `${e.file} ${how}: the same answer as for the whole case`);
          else if (e.warns !== undefined) {
            assert.match(r.text, e.warns, `${e.file} ${how}: the remark is missing`);
            assert.doesNotMatch(whole.text, e.warns, `${e.file} ${how}: a whole case gets this remark, too`);
          }
        }
      }
    });

    it('is named in the message that fits this kind of file', () => {
      for (const { what, files, says } of MESSAGES[layout]) {
        const found = results.filter((r) => files.test(r.file) && exceptionFor(layout, r) === undefined);
        assert.notEqual(found.length, 0, `${what}: the case holds no such file`);
        for (const r of found) {
          for (const want of says(r.file, r.how)) {
            // The end of the text counts as the end of a line.
            const has = (text: string): boolean => (typeof want === 'string' ? `${text}\n`.includes(want) : want.test(text));
            assert.ok(has(r.text), `${what}: ${r.file} ${r.how}\nexpected: ${String(want)}\nanswer: ${r.text}`);
            assert.ok(!has(whole.text), `${what}: a whole case gets this text, too: ${String(want)}`);
          }
        }
      }
    });
  });
}

describe('one changed bit at a chosen place', () => {
  // What: A file, the text whose first letter changes, and the answer.
  // Why: In the middle of a file the change often breaks the JSON, which is
  //   easy to notice. Here the file can still be read as before.
  // Security/quality: Names of fields and fixed values only, nothing that
  //   depends on the time, on random values or on the version of the tool.
  const PLACES: ReadonlyArray<readonly [layout: Layout, file: string, text: string, says: RegExp]> = [
    ['open', 'case.json', 'createdAt"', /^ERROR   Case signature: case\.json changed after the last signature$/mu],
    ['open', 'ocfl/ocfl_layout.json', '0003-hash', /storage \(OCFL\): ocfl_layout\.json missing or names another layout$/mu],
    ['encrypted', 'case.json', 'createdAt"', /^ERROR   case\.json was changed after the last signature\.$/mu],
    // Only the first line of the seal counts no captures.
    ['encrypted', 'seal.jsonl', 'members":0', /log: line 1: changed or out of order$/mu],
  ];

  it('is reported with the file or the line it is in', async () => {
    for (const [layout, file, text, says] of PLACES) {
      const sample = await copyOf(samples[layout], await mkdtemp(join(root, 'place-')).then((d) => join(d, 'case')));
      const path = join(sample.dir, file);
      const bad = flip(await readFile(path), text);
      for (const part of file.endsWith('.jsonl') ? Buffer.from(bad).toString().trimEnd().split('\n') : [Buffer.from(bad).toString()]) assert.doesNotThrow(() => JSON.parse(part), `${layout} ${file} is still JSON`);
      const answer = await whileChanged(path, (p) => writeFile(p, bad), () => checkCommand(sample));
      assert.equal(answer.code, 1, `${layout} ${file}: ${answer.text}`);
      assert.match(answer.text, says, `${layout} ${file}`);
      await assertIntact(sample, `${layout} ${file}, put back`);
    }
  });
});

describe('a case copied to another folder', () => {
  // What: One file of evidence in each kind of case, the last file, and the
  //   folders that can be missing as a whole, each with what must be said.
  // Why: These are the ways a copy goes wrong. Folders are named one by one,
  //   so a folder that is no longer there fails the test.
  // Security/quality: "FILE" stands for the evidence. No text occurs in the
  //   answer for a whole case.
  const COPIES: Readonly<Record<Layout, { readonly evidence: RegExp; readonly changed: string; readonly missing: string; readonly last: string; readonly folders: Readonly<Record<string, string>> }>> = {
    open: {
      evidence: /^<capture>\/v1\/content\/<folder>\/.+\.pdf$/u,
      changed: 'storage (OCFL): <capture id>: FILE changed\n',
      missing: 'storage (OCFL): <capture id>: FILE missing\n',
      last: 'storage (OCFL): ocfl_layout.json missing or names another layout\n',
      folders: {
        '<capture>': 'missing (no removal recorded): <folder>\n',
        '<capture>/v1': 'storage (OCFL): <case>/<capture>: v1 missing\n',
        '<capture>/v2': 'storage (OCFL): <case>/<capture>: v2 missing\n',
        '<log>': 'not in the log (never taken in): <capture id>\n',
        '<log>/v1': '<case>/<log>/v1/content/log/1.jsonl',
        '<log>/v2': '<case>/<log>/v2/content/log/2.jsonl',
        '<log>/v3': '<case>/<log>/v3/content/log/3.jsonl',
        '<log>/v4': 'log: broken: <case>/<log>: root inventory differs from v4\n',
      },
    },
    encrypted: {
      evidence: /^items\//u,
      changed: 'log: FILE: missing or changed\n',
      missing: 'log: FILE: missing or changed\n',
      last: 'Cannot read the file "<case>": ',
      folders: {
        // The check stops at the first missing file, in the order of the seal.
        casekey: 'log: casekey/case-recipient.age: missing or changed\n',
        items: 'log: FILE: missing or changed\n',
        keys: 'log: keys/casekey__signing.age.json: missing or changed\n',
        recipients: 'log: seal.jsonl, case.json or a recipient file missing or unreadable\n',
        signatures: 'The case has a signing key but no signature.',
      },
    },
  };

  for (const layout of ['open', 'encrypted'] as const) {
    it(`passes only when everything arrived (${layout})`, async () => {
      const original = samples[layout];
      const { evidence: isEvidence, changed, missing, last: lastSays, folders } = COPIES[layout];
      const before = await hashesOf(original.dir);
      const names = [...before.keys()];
      const evidence = names.find((n) => isEvidence.test(plainWords(original, n)));
      const last = names[names.length - 1];
      assert.ok(evidence !== undefined && last !== undefined);
      const parents = new Set(names.flatMap((n) => n.split('/').slice(0, -1).map((_, i, all) => all.slice(0, i + 1).join('/'))));
      const folderOf = new Map([...parents].map((f) => [plainWords(original, f), f] as const));
      // Every object and version folder, or every folder at the top, is in
      // the list above.
      const whole = [...folderOf.keys()].filter((f) => (layout === 'open' ? /^<\w+>(?:\/v\d+)?$/u : /^[^/]+$/u).test(f));
      assert.deepEqual(whole.sort(), Object.keys(folders).sort());
      const failures: ReadonlyArray<readonly [what: string, change: (dir: string) => Promise<unknown>, says: string]> = [
        ['evidence with one changed bit', (dir) => damage(join(dir, evidence), 'flipped'), changed],
        // As after a copy that was stopped: the file is there, but not whole.
        ['evidence cut off', (dir) => damage(join(dir, evidence), 'half'), changed],
        ['evidence missing', (dir) => damage(join(dir, evidence), 'missing'), missing],
        [`the last file ${last} cut off`, (dir) => damage(join(dir, last), 'half'), lastSays],
        ...Object.entries(folders).map(([f, says]) => [`the folder ${f} missing`, (dir: string) => rm(join(dir, folderOf.get(f) as string), { recursive: true }), says] as const),
      ];
      let n = 0;
      // What: Copies the case, changes the copy and checks it.
      // Why: Every way to go wrong starts from a whole copy.
      // Security/quality: The copy is removed; the original is never changed.
      const copied = async (change?: (dir: string) => Promise<unknown>): Promise<Answer> => {
        n += 1;
        const copy = await copyOf(original, join(root, `${layout}-copy-${n}`));
        await change?.(copy.dir);
        const answer = await checkCommand(copy);
        await rm(copy.dir, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
        return answer;
      };
      const good = await copied();
      assert.equal(good.code, 0, good.text);
      assert.match(good.text, PASSED);
      for (const [what, change, says] of failures) {
        const answer = await copied(change);
        assert.notEqual(answer.code, 0, `${what}: ${answer.text}`);
        assert.doesNotMatch(answer.text, PASSED, what);
        const want = says.replace('FILE', inObject(plainWords(original, evidence)));
        assert.ok(`${answer.text}\n`.includes(want), `${what}\nexpected: ${want}\nanswer: ${answer.text}`);
        assert.ok(!`${good.text}\n`.includes(want), `${what}: a whole case gets this text, too: ${want}`);
      }
      assert.deepEqual(await hashesOf(original.dir), before, 'the original is unchanged');
      await assertIntact(original, 'the original');
    });
  }
});
