/**
 * What: Tests when "case sign" may finish making a key that was cut off: only
 *   if the one statement, the key file, case.json and what this device
 *   remembers all fit together. Each condition has a case that breaks only
 *   that one. In both layouts; and a version not yet read is finished first.
 * Why: A case whose key was taken out of case.json looks nearly the same as
 *   one whose key was not put in yet. Finishing the wrong one would hide a
 *   change behind a genuine signature.
 * Security/quality: Temporary folders and settings folders only; no network.
 */
import './support/ownhome.ts';
import { after, describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { mkdirSync, readdirSync, writeFileSync } from 'node:fs';
import { dirname } from 'node:path';
import { almostSigned, caseSign, changed, contents, type Key, KEY_FILE, keyFile, LAYOUTS, newKey, ocflCase, OTHER_SP, plainSign, REAL_FS, reasonOf, refused, removeAll, type SignHooks, TestCase, withField } from './support/signing.ts';
import { putRegisterLine } from './support/signsteps.ts';

after(removeAll);

/**
 * What: Shows that signing finishes the key and writes nothing but
 *   case.json.
 * Why: Finishing must sign nothing new and touch nothing else.
 * Security/quality: Compares the whole content of the folder, and case.json
 *   byte for byte.
 */
async function finishes(c: TestCase, key: Key, full: Uint8Array): Promise<void> {
  const before = contents(c.dir);
  const { lines } = await c.state();
  const made = await c.sign();
  assert.deepEqual({ ...made }, { fingerprint: key.fingerprint, seq: lines.length, created: false, finished: true });
  assert.deepEqual(changed(before, contents(c.dir)), ['case.json'], 'only case.json is written');
  assert.deepEqual(c.json, full, 'case.json is the one that was signed');
  const found = await c.check();
  assert.deepEqual([found.ok, found.signatures?.signedUpTo, found.signatures?.finding], [true, lines.length, undefined]);
  const pin = await c.pin();
  assert.deepEqual([pin?.fingerprint, pin?.seq, pin?.verified], [key.fingerprint, lines.length, true], 'this device remembers the state');
  const again = await c.sign();
  assert.deepEqual([again.created, again.finished], [false, undefined], 'and there is nothing left to finish');
}

/** An error of the disk during a step of finishing (test helper). */
const injected = (): never => {
  throw Object.assign(new Error('EIO: injected'), { code: 'EIO' });
};
/** The steps of finishing at which it can fail, and whether case.json names the key by then. */
const FAILS: Readonly<Record<string, readonly [hooks: SignHooks, named: boolean]>> = {
  'the new case.json cannot be written': [{ fs: { ...REAL_FS, writeFileSync: injected } }, false],
  'the new case.json is written and cannot be used': [{ pause: async (at) => (at === 'sign-case-json-written' ? injected() : undefined) }, false],
  'case.json cannot be replaced': [{ fs: { ...REAL_FS, renameSync: injected } }, false],
  'case.json is replaced and then something fails': [{ pause: async (at) => (at === 'sign-case-json-placed' ? injected() : undefined) }, true],
};

/** Each condition, broken alone: what is changed in a case that could be finished, and why signing then fails. */
const BROKEN: ReadonlyArray<{ readonly name: string; readonly reason: string; readonly passphrase?: string; readonly make: (layout: 'folder' | 'ocfl') => Promise<TestCase> }> = [
  { name: 'there is no statement', reason: 'cut-short', make: async (layout) => (await almostSigned(layout, { statement: false })).c },
  {
    name: 'there are two statements',
    reason: 'key-field-removed',
    make: async (layout) => {
      const { c, key, full } = await almostSigned(layout);
      await c.noteUnder(full);
      await c.putStatement(key, { caseJson: full });
      return c;
    },
  },
  { name: 'the statement was made for a key-holder line', reason: 'key-field-removed', make: async (layout) => (await almostSigned(layout, { statement: 'keyholder-line' })).c },
  {
    name: 'a line was written after the statement',
    reason: 'key-field-removed',
    make: async (layout) => {
      const { c, full } = await almostSigned(layout);
      await c.noteUnder(full);
      return c;
    },
  },
  {
    name: 'the case has a line of the device register',
    reason: 'key-field-removed',
    make: async (layout) => {
      const c = await TestCase.make(layout);
      await putRegisterLine(c);
      const key = newKey((await c.state()).caseId);
      c.putKeyFile(await keyFile(key));
      await c.putStatement(key, { caseJson: withField(c.json, key) });
      return c;
    },
  },
  {
    name: 'the key file holds another key than the one that signed',
    reason: 'key-field-removed',
    make: async (layout) => {
      const { c, key } = await almostSigned(layout);
      c.putKeyFile(await keyFile(newKey(key.caseId)));
      return c;
    },
  },
  { name: 'the passphrase is wrong', reason: 'wrong-passphrase', passphrase: OTHER_SP, make: async (layout) => (await almostSigned(layout)).c },
  {
    name: 'case.json was changed after signing',
    reason: 'key-field-removed',
    make: async (layout) => {
      const { c } = await almostSigned(layout);
      const info = JSON.parse(new TextDecoder().decode(c.json)) as Record<string, unknown>;
      c.json = new TextEncoder().encode(`${JSON.stringify({ ...info, title: 'Hafen Süd' }, null, 2)}\n`);
      return c;
    },
  },
  {
    name: 'this device remembers another key',
    reason: 'key-field-removed',
    make: async (layout) => {
      const { c, key } = await almostSigned(layout);
      const { lines } = await c.state();
      await c.remember(caseSign.pinAt(newKey(key.caseId).fingerprint, lines, true));
      return c;
    },
  },
  {
    name: 'this device remembers a longer case log',
    reason: 'key-field-removed',
    make: async (layout) => {
      const { c, key } = await almostSigned(layout);
      const { lines } = await c.state();
      await c.remember(caseSign.pinAt(key.fingerprint, [...lines, 'a line that is gone'], true));
      return c;
    },
  },
  {
    name: 'this device remembers another line at that place',
    reason: 'key-field-removed',
    make: async (layout) => {
      const { c, key } = await almostSigned(layout);
      await c.remember(caseSign.pinAt(key.fingerprint, ['another line'], true));
      return c;
    },
  },
];

for (const layout of LAYOUTS) {
  describe(`finishing a key that was cut off (${layout})`, () => {
    it('works on a device that remembers nothing of the case', async () => {
      const { c, key, full } = await almostSigned(layout);
      await finishes(c, key, full);
    });

    it('works on a device that remembers this key and an earlier or the same line', async () => {
      for (const upTo of [1, 2]) {
        const { c, key, full } = await almostSigned(layout);
        await c.remember(caseSign.pinAt(key.fingerprint, (await c.state()).lines.slice(0, upTo), false));
        await finishes(c, key, full);
      }
    });

    for (const { name, reason, passphrase, make } of BROKEN) {
      it(`is refused if ${name}`, async () => {
        const c = await make(layout);
        const error = await refused(c, () => c.sign(passphrase === undefined ? {} : { passphrase }), name);
        assert.ok(error instanceof plainSign.PlainSignError, `an error of signing, not ${error.name}: ${error.message}`);
        assert.equal(error.reason, reason);
      });
    }

    for (const [what, [hooks, named]] of Object.entries(FAILS)) {
      it(`fails if ${what}: says to run "case sign" again, and that works`, async () => {
        const { c, full } = await almostSigned(layout);
        const before = c.json;
        const error = await c.sign({ hooks }).then(() => undefined, (e: unknown) => e);
        assert.equal(reasonOf(error), 'finish-later');
        assert.deepEqual(c.json, named ? full : before);
        assert.equal(c.hasKeyFile, true, 'the key file stays');
        assert.deepEqual(readdirSync(c.dir).filter((n) => n.startsWith('.case.json.')), [], 'no new case.json is left beside the real one');
        const made = await c.sign();
        assert.deepEqual([made.created, made.finished], [false, named ? undefined : true]);
        assert.equal((await c.check()).ok, true);
      });
    }

    it('is refused if what this device remembers cannot be read', async () => {
      const { c } = await almostSigned(layout);
      const file = caseSign.pinFile(c.env);
      mkdirSync(dirname(file), { recursive: true });
      writeFileSync(file, 'no JSON');
      await refused(c, () => c.sign(), 'a damaged store');
    });
  });
}

describe('a file in the storage of the case log that belongs to no line', () => {
  it('keeps a key from being finished, and nothing is written', async () => {
    const { c } = await almostSigned('ocfl');
    await c.putLogFiles(new Map([['stamps/9.tsr', Uint8Array.of(1)]]));
    assert.equal(reasonOf(await refused(c, () => c.sign(), 'case sign')), 'storage-findings');
  });
});

describe('a version that was moved into the storage but not read yet', () => {
  /**
   * What: A case whose one statement lies in such a version.
   * Why: This is the state after a cut between moving a version and reading
   *   it.
   * Security/quality: Made from parts, so it does not depend on the points
   *   of a run.
   */
  const halfSigned = async (placed = false): Promise<{ c: TestCase; key: Key }> => {
    const { c, key, full } = await almostSigned('ocfl', { statement: false });
    await c.halfMoved(() => c.putStatement(key, { caseJson: full }), placed);
    return { c, key };
  };

  for (const placed of [false, true]) {
    it(`is finished by "case sign" before it looks for statements, and then the key${placed ? '; also if only the checksum of the root inventory is old' : ''}`, async () => {
      const { c, key } = await halfSigned(placed);
      assert.equal((await c.check()).ok, false);
      const made = await c.sign();
      assert.deepEqual({ ...made }, { fingerprint: key.fingerprint, seq: 2, created: false, finished: true });
      assert.equal((await c.check()).ok, true);
    });
  }

  it('is finished by the command as well, with exit code 0', async () => {
    const { c } = await halfSigned();
    const r = await c.cli('case', 'sign', c.dir, '--signing-passphrase', 'env:SP');
    assert.equal(r.code, 0, r.text);
    assert.equal((await c.cli('case', 'check', c.dir)).code, 0);
  });

  it('is never taken for a key without a statement, also with a wrong passphrase', async () => {
    const { c } = await halfSigned();
    const error = await c.sign({ passphrase: OTHER_SP }).then(() => undefined, (e: unknown) => e);
    assert.equal(reasonOf(error), 'wrong-passphrase');
    assert.equal((await c.sign()).finished, true, 'and the right one finishes it');
  });

  it('without a statement in it: the case then counts as cut short, and the line stays', async () => {
    const { c } = await almostSigned('ocfl', { statement: false });
    await c.halfMoved(() => c.note());
    const json = c.json;
    const key = contents(c.dir)[KEY_FILE];
    const error = await c.sign().then(() => undefined, (e: unknown) => e);
    assert.equal(reasonOf(error), 'cut-short');
    assert.deepEqual([c.json, contents(c.dir)[KEY_FILE]], [json, key], 'nothing of the key is changed');
    assert.equal((await ocflCase.readOcflCase(c.dir)).lines.length, 3, 'the version was finished');
  });
});
