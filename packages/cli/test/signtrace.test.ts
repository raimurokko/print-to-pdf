/**
 * What: Tests what an unencrypted case counts as when its signatures are
 *   missing: a key without a valid statement, and a key file without a key in
 *   case.json, are errors for the check and for everything that relies on it;
 *   honest cases stay as they are. In both layouts.
 * Why: Whoever takes the signatures out of a case can change it freely
 *   afterwards. The rest of the key must give that away, wherever the case is
 *   used next.
 * Security/quality: Temporary folders and settings folders only; no network.
 */
import './support/ownhome.ts';
import { after, describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { chmodSync, existsSync, mkdirSync, readdirSync, readFileSync, rmSync } from 'node:fs';
import { join } from 'node:path';
import { almostSigned, contents, failure, KEY_FILE, keyFile, LAYOUTS, type Layout, newKey, newPath, NO_LOCKING, ocflCase, reasonOf, refused, removeAll, sha, SP, TestCase, withField } from './support/signing.ts';

const { createDevice, deviceFingerprint } = await import('../src/device.ts');
const { copyCase } = await import('../src/casecopy.ts');
const { caseDevice } = await import('../src/case.ts');

after(removeAll);

/**
 * What: Fills the one statement of a signed case with a signature that does
 *   not hold.
 * Why: A file with the right name must not count as a signature.
 * Security/quality: The statement is well formed and genuinely signed, only
 *   by a key the case does not name.
 */
async function withBrokenStatement(layout: Layout): Promise<TestCase> {
  const c = await TestCase.make(layout, { lines: 2 });
  const key = newKey((await c.state()).caseId);
  const full = withField(c.json, key);
  c.putKeyFile(await keyFile(key));
  c.json = full;
  // Signed by another key: well formed, but not by the one the case names.
  await c.putStatement(newKey(key.caseId), { caseJson: full });
  return c;
}

/** The ways a case can look when signatures are missing, what a check calls them, and how each is made. */
const TRACES: ReadonlyArray<{ readonly name: string; readonly finding: string; readonly make: (layout: Layout) => Promise<TestCase> }> = [
  {
    name: 'a key in case.json and no statement at all',
    finding: 'no-statement',
    make: async (layout) => {
      const { c, full } = await almostSigned(layout, { statement: false });
      c.json = full;
      return c;
    },
  },
  { name: 'a key in case.json and only a statement that does not hold', finding: 'no-statement', make: withBrokenStatement },
  { name: 'no key in case.json, but the key file', finding: 'key-without-field', make: async (layout) => (await almostSigned(layout, { statement: false })).c },
  {
    name: 'no key in case.json, but an empty key file',
    finding: 'key-without-field',
    make: async (layout) => {
      const c = await TestCase.make(layout, { lines: 2 });
      c.putKeyFile(new Uint8Array());
      return c;
    },
  },
  {
    name: 'no key in case.json, but the key file and a statement',
    finding: 'key-without-field',
    make: async (layout) => {
      const { c, full } = await almostSigned(layout);
      await c.noteUnder(full);
      return c;
    },
  },
];

for (const layout of LAYOUTS) {
  describe(`signatures that are missing (${layout})`, () => {
    for (const { name, finding, make } of TRACES) {
      it(`${name}: the check names it, with exit code 1`, async () => {
        const c = await make(layout);
        const found = await c.check();
        assert.equal(found.ok, false, 'the check fails');
        assert.equal(found.signatures?.finding, finding);
        assert.ok((found.signatures?.problems.length ?? 0) > 0, 'and says so among the problems');
        assert.equal((await c.cli('case', 'check', c.dir)).code, 1);
      });

      it(`${name}: writing calls the case broken, encrypting calls it not intact`, async () => {
        const c = await make(layout);
        assert.equal(reasonOf(await refused(c, () => c.guard(), 'capture and custody')), 'broken');
        assert.equal(reasonOf(await refused(c, () => c.guard({ compareOnly: true }), 'before encrypting')), 'not-intact');
      });

      it(`${name}: signing, registering a device, encrypting and writing are refused`, async () => {
        const c = await make(layout);
        await refused(c, () => c.sign(), 'case sign');
        const record = await createDevice('geraete-passwort-123', { PRINT_TO_PDF_CONFIG_DIR: newPath('device') });
        const device = (layout === 'ocfl' ? ocflCase.ocflDevice : caseDevice) as typeof caseDevice;
        await refused(c, () => device(c.dir, 'add', { passphrase: SP, record, confirm: deviceFingerprint(record), env: c.env }), 'case device');
        for (const compareOnly of [false, true]) await refused(c, () => c.guard({ compareOnly }), compareOnly ? 'before encrypting' : 'capture and custody');
        const target = newPath('locked');
        await refused(
          c,
          async () => {
            const r = await c.cli('case', 'encrypt', c.dir, target, '--passphrase', 'env:PP');
            if (r.code !== 0) throw new Error(r.text);
          },
          'case encrypt',
        );
        assert.equal(existsSync(target), false, 'nothing is encrypted');
      });
    }

    it('are noticed, too, if nobody can look into the folder with the key file', { skip: NO_LOCKING }, async () => {
      const { c } = await almostSigned(layout, { statement: false });
      chmodSync(c.path('casekey'), 0o000);
      try {
        const found = await c.check();
        assert.deepEqual([found.ok, found.signatures?.finding], [false, 'key-without-field']);
        assert.equal((await c.cli('case', 'check', c.dir)).code, 1);
        assert.equal(reasonOf(await failure(c.guard(), 'capture and custody')), 'broken');
      } finally {
        chmodSync(c.path('casekey'), 0o755);
      }
    });

    it('are found in the private copy "case encrypt" works on, too', async () => {
      const { c } = await almostSigned(layout, { statement: false });
      const copy = newPath('copy');
      await copyCase(c.dir, copy);
      assert.ok(existsSync(join(copy, ...KEY_FILE.split('/'))), 'the key file goes along');
      const guard = layout === 'ocfl' ? ocflCase.guardOcflCase : (await import('../src/case.ts')).guardPlainCase;
      assert.equal(reasonOf(await failure(guard(copy, { env: c.env, copyOf: c.dir, compareOnly: true }), 'the copy')), 'not-intact');
    });
  });

  describe(`honest cases (${layout})`, () => {
    /**
     * What: Shows that the check finds nothing and that this device may
     *   write into the case.
     * Why: The new rules must not stop anyone with an honest case.
     * Security/quality: Asks the check, the command and the guard, as each
     *   has its own way to the rules.
     */
    const fine = async (c: TestCase, why: string): Promise<Awaited<ReturnType<TestCase['check']>>> => {
      const found = await c.check();
      assert.equal(found.ok, true, `${why}: ${JSON.stringify(found)}`);
      assert.equal(found.signatures?.finding, undefined, why);
      assert.equal((await c.cli('case', 'check', c.dir)).code, 0, why);
      await c.guard();
      return found;
    };

    it('never signed: the check says nothing about signatures', async () => {
      const c = await TestCase.make(layout, { lines: 2 });
      assert.equal((await fine(c, 'never signed')).signatures, undefined);
    });

    it('never signed, with an empty folder "casekey": only the key file is a trace', async () => {
      const c = await TestCase.make(layout);
      mkdirSync(c.path('casekey'));
      assert.equal((await fine(c, 'empty folder')).signatures, undefined);
    });

    it('signed at the start or later: whole, and can be signed again', async () => {
      for (const signed of [true, false]) {
        const c = await TestCase.make(layout, { signed });
        if (!signed) assert.equal((await c.sign()).created, true);
        assert.deepEqual([(await fine(c, 'signed')).signatures?.signedUpTo], [1]);
        assert.equal((await c.sign()).created, false);
      }
    });

    it('signed, and lines without a signature after it: whole, and the lines are counted', async () => {
      const c = await TestCase.make(layout, { signed: true, lines: 3 });
      const { signatures } = await fine(c, 'lines after it');
      assert.deepEqual([signatures?.signedUpTo, signatures?.unsignedAfter], [1, 2]);
    });

    it('signed and encrypted: no key file of the open case gets into the encrypted one', async () => {
      const c = await TestCase.make(layout, { signed: true });
      const own = sha(readFileSync(c.path(KEY_FILE)));
      const target = newPath('locked');
      const made = await c.cli('case', 'encrypt', c.dir, target, '--passphrase', 'env:PP');
      assert.equal(made.code, 0, made.text);
      assert.ok(!Object.values(contents(target)).includes(`file ${own}`), 'the encrypted case holds no copy of it');
      // The opened copy has no key and no trace of one.
      const opened = new TestCase('ocfl');
      const r = await opened.cli('case', 'open', target, opened.dir, '--passphrase', 'env:PP');
      assert.equal(r.code, 0, r.text);
      assert.equal(opened.hasKeyFile, false);
      assert.equal((await fine(opened, 'the opened copy')).signatures, undefined);
    });
  });
}

describe('moving an older case', () => {
  for (const { name, make } of TRACES) {
    it(`is refused with ${name}`, async () => {
      const c = await make('folder');
      const target = newPath('moved');
      const withKey = 'signing' in (JSON.parse(new TextDecoder().decode(c.json)) as object);
      await refused(
        c,
        async () => {
          const r = await c.cli('case', 'migrate', c.dir, target, ...(withKey ? ['--signing-passphrase', 'env:SP'] : []));
          if (r.code !== 0) throw new Error(r.text);
        },
        'case migrate',
      );
      assert.equal(existsSync(join(target, 'case.json')), false, 'nothing is moved');
    });
  }

  it('works for a case that is signed or was never signed, and the moved case is whole', async () => {
    for (const signed of [true, false]) {
      const c = await TestCase.make('folder', { signed, lines: 2 });
      const moved = new TestCase('ocfl', newPath('moved'));
      const r = await c.cli('case', 'migrate', c.dir, moved.dir, ...(signed ? ['--signing-passphrase', 'env:SP'] : []));
      assert.equal(r.code, 0, r.text);
      const found = await moved.check();
      assert.deepEqual([found.ok, found.signatures?.finding, found.signatures?.unsignedAfter], [true, undefined, signed ? 0 : undefined]);
      await moved.guard();
    }
  });
});

describe('the case written out for encrypting', () => {
  it('has no folder "casekey", whether the case is signed or not', async () => {
    for (const signed of [true, false]) {
      const c = await TestCase.make('ocfl', { signed });
      const out = newPath('written-out');
      await ocflCase.materialiseCase(c.dir, out);
      assert.ok(!readdirSync(out).includes('casekey'));
      rmSync(out, { recursive: true });
    }
  });
});
