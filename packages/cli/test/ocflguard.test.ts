/**
 * What: Tests that a case is not written to while its storage holds files
 *   this tool would not have written, and the rules for the target of a
 *   move or an opening (only system entries, a lock, nothing of the user's
 *   removed), each with its own case.
 * Why: A later line must never make a planted file look as if it belonged
 *   to it; two runs must never mix; a user's files must never vanish.
 * Security/quality: Each test makes its own folders; temporary folders
 *   only; no network (time-stamps are off).
 */
import './support/ownhome.ts';
import assert from 'node:assert/strict';
import { lstatSync, openSync, readdirSync, rmdirSync, rmSync, unlinkSync, writeFileSync } from 'node:fs';
import { cp, link, lstat, mkdir, mkdtemp, readdir, readFile, rm, rmdir, rename, symlink, unlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { basename, dirname, join } from 'node:path';
import { after, before, describe, it } from 'node:test';
import { buildPdfDocumentInfo, custodyFileName, custodyStampFolder, evidenceForCapture, type Capture } from '@print-to-pdf/core';
import { addToCase, initCase } from '../src/case.ts';
import { checkAnyCase } from '../src/caseops.ts';
import { caseReportInput } from '../src/casereport.ts';
import { stampMissing } from '../src/custody.ts';
import { importCapture, importLegacyCase, readOcflCase, type MoveFs } from '../src/ocflcase.ts';
import { run } from '../src/run.ts';
import { saveBundle } from '../src/writer.ts';

let root = '';
let env: NodeJS.ProcessEnv = {};
const PP = 'burst swarm slender curve ability various';
const SP = 'signatur-passwort-456';
let n = 0;

before(async () => {
  root = await mkdtemp(join(tmpdir(), 'ptp-guard-'));
  env = { PRINT_TO_PDF_CONFIG_DIR: join(root, 'cfg'), PP, SP };
});
after(async () => {
  if (root !== '') await rm(root, { recursive: true, force: true });
});

/** A fresh folder name under the test root (test helper). */
function fresh(name: string): string {
  n += 1;
  return join(root, `${name}-${n}`);
}

/** Runs the command line; exit code, standard output and error text (test helper). */
async function cli(args: string[], lang = 'en'): Promise<{ code: number; out: string; text: string }> {
  const out: string[] = [];
  const err: string[] = [];
  const code = await run([...args, '--lang', lang, '--no-timestamp', '--no-device'], env, { out: (t) => out.push(t), err: (t) => err.push(t) });
  return { code, out: out.join('\n'), text: err.join('\n') };
}

/** Saves one capture with the real writer (test helper). */
async function capture(out: string, n = 1): Promise<string> {
  await mkdir(out, { recursive: true });
  const date = new Date(Date.UTC(2026, 11, 16, 9, 0, n));
  const url = `https://example.com/${n}`;
  const c: Capture = {
    pdf: Uint8Array.of(1, 2, 3), sha256: '', suggestedName: 'p.pdf', baseName: 'Seite', url, finalUrl: url,
    title: 'Seite Hafen', retrievedAt: date, offsetMinutes: 60, pdfaLevel: 'U', tlp: 'TLP:CLEAR', rawPdf: Uint8Array.of(1, 2, 3), notes: [],
    docInfo: buildPdfDocumentInfo({ url, title: 'Seite', retrievedAt: date, offsetMinutes: 60 }),
  };
  return (await saveBundle(out, c, { pdf: c.pdf, pdfa: { target: '2u', validated: false }, tlp: 'TLP:CLEAR', makeRecord: (id, files) => evidenceForCapture(c, { id, files, source: 'cli' }), custody: { now: () => date } })).folder;
}

/** An older case with one capture, to be moved (test helper). */
async function olderCase(): Promise<string> {
  const old = fresh('older');
  await initCase(old, {});
  await addToCase(old, await capture(fresh('loose')));
  return old;
}

describe('no writing while the storage has findings', () => {
  it('refuses a note while a file for a line that does not exist lies in the log object', async () => {
    const d = fresh('orphan-log');
    assert.equal((await cli(['case', 'init', d])).code, 0);
    await (await readOcflCase(d)).store.commitLog(new Map([['device-signatures/2.dsig', new TextEncoder().encode('{}\n')]]), new Date());
    for (let i = 0; i < 2; i += 1) {
      const r = await cli(['case', 'note', d, '--note', 'x']);
      assert.notEqual(r.code, 0);
      assert.match(r.text, /holds files that belong to no line/u);
      assert.match(r.text, /new case \(case init\)/u, 'the refusal names a way to go on');
    }
    const check = await checkAnyCase(d);
    assert.equal(check.ok, false);
    assert.deepEqual(check.storage?.orphans, ['case log: device-signatures/2.dsig']);
  });

  it('finds chain files for lines a capture does not have, and refuses custody steps then', async () => {
    const d = fresh('orphan-chain');
    assert.equal((await cli(['case', 'init', d])).code, 0);
    assert.equal((await cli(['case', 'add', d, await capture(fresh('loose'))])).code, 0);
    const state = await readOcflCase(d);
    const member = state.members[0] as NonNullable<(typeof state.members)[0]>;
    await state.store.commitCapture(member.captureId, new Map([['custody/99.tsr', Uint8Array.of(0x30)], ['custody/5.late.tsr', Uint8Array.of(0x30)]]), new Date());
    const check = await checkAnyCase(d);
    assert.equal(check.ok, false);
    assert.deepEqual([...(check.storage?.orphans ?? [])].sort(), [`${member.folder}: custody/5.late.tsr`, `${member.folder}: custody/99.tsr`]);
    const r = await cli(['custody', join(d, member.folder), '--action', 'note', '--note', 'x']);
    assert.notEqual(r.code, 0);
    assert.equal((await cli(['case', 'encrypt', d, fresh('locked'), '--passphrase', 'env:PP'])).code === 0, false);
  });

  it('names the findings in German, too', async () => {
    const d = fresh('orphan-de');
    assert.equal((await cli(['case', 'init', d])).code, 0);
    await (await readOcflCase(d)).store.commitLog(new Map([['stamps/7.tsr', Uint8Array.of(0x30)]]), new Date());
    const r = await cli(['case', 'check', d], 'de');
    assert.match(r.text, /Datei, die zu keiner Zeile gehört: Akten-Protokoll: stamps\/7\.tsr/u);
    assert.doesNotMatch(r.text, /case log:/u, 'no English label in German text');
    assert.doesNotMatch(r.text, /not a file this tool writes/u);
    await writeFile(join(d, '.incomplete'), '');
    const inc = await cli(['case', 'check', d], 'de');
    assert.match(inc.text, /als unfertig markiert/u);
  });
});

describe('targets of moving and opening', () => {
  it('refuses a target holding hidden entries that are not system entries, and keeps them', async () => {
    for (const [name, isDir] of [['.ptp-staging', true], ['.env', false], ['.git', true], ['.ptp-move-notes', true]] as const) {
      const target = fresh('target');
      await mkdir(target);
      if (isDir) {
        await mkdir(join(target, name));
        await writeFile(join(target, name, 'mine.txt'), 'mine');
      } else await writeFile(join(target, name), 'SECRET=1');
      const r = await cli(['case', 'migrate', await olderCase(), target]);
      assert.notEqual(r.code, 0, name);
      assert.ok((await readdir(target)).includes(name), `${name} is kept`);
      if (isDir) assert.equal(await readFile(join(target, name, 'mine.txt'), 'utf8'), 'mine');
      assert.equal((await readdir(target)).includes('.incomplete'), false, 'no marker left');
    }
  });

  it('refuses a target named like a working folder', async () => {
    const r = await cli(['case', 'migrate', await olderCase(), join(root, '.ptp-move-mine')]);
    assert.notEqual(r.code, 0);
  });

  it('refuses a target another run has claimed, and leaves its marker alone', async () => {
    const target = fresh('claimed');
    await mkdir(target);
    await writeFile(join(target, '.incomplete'), '');
    assert.notEqual((await cli(['case', 'migrate', await olderCase(), target])).code, 0);
    assert.deepEqual(await readdir(target), ['.incomplete']);
  });

  it('does not list or write a member of an incomplete case or of a working folder', async () => {
    const d = fresh('incomplete-member');
    assert.equal((await cli(['case', 'init', d])).code, 0);
    assert.equal((await cli(['case', 'add', d, await capture(fresh('loose'))])).code, 0);
    const member = (await readOcflCase(d)).members[0]?.folder as string;
    await writeFile(join(d, '.incomplete'), '');
    assert.notEqual((await cli(['custody', join(d, member), '--list'])).code, 0);
  });

  it('does not write into a whole case lying in a folder named like a working folder', async () => {
    // A real, complete case, so only the folder's name can refuse it.
    const d = fresh('whole');
    assert.equal((await cli(['case', 'migrate', await olderCase(), d])).code, 0);
    assert.equal((await cli(['case', 'note', d, '--note', 'x'])).code, 0, 'the case itself takes notes');
    const work = join(fresh('parent'), '.ptp-move-11111111-1111-4111-8111-111111111111');
    await mkdir(dirname(work));
    await cp(d, work, { recursive: true });
    const lines = (await readOcflCase(d)).lines.length;
    const r = await cli(['case', 'note', work, '--note', 'y']);
    assert.notEqual(r.code, 0);
    assert.match(r.text, /marked as unfinished/u);
    const member = (await readOcflCase(d)).members[0]?.folder as string;
    assert.notEqual((await cli(['custody', join(work, member), '--list'])).code, 0);
    assert.equal((await readOcflCase(d)).lines.length, lines);
  });

  it('refuses stamp-missing on a capture in an encrypted case without pointing to migrate', async () => {
    const d = fresh('to-lock');
    assert.equal((await cli(['case', 'init', d])).code, 0);
    const locked = fresh('locked');
    assert.equal((await cli(['case', 'encrypt', d, locked, '--passphrase', 'env:PP'])).code, 0);
    const r = await cli(['custody', join(locked, 'x'), '--stamp-missing']);
    assert.notEqual(r.code, 0);
    assert.match(r.text, /This case is encrypted/u);
    assert.doesNotMatch(r.text, /migrate/u);
  });
});

/** Number of lines in a loose capture's chain (test helper). */
async function chainLength(captureFolder: string): Promise<number> {
  const text = await readFile(join(dirname(captureFolder), custodyFileName(basename(captureFolder))), 'utf8').catch(() => '');
  return text.split('\n').filter((l) => l !== '').length;
}

/** Puts files into a loose capture's side stamp folder (test helper). */
async function plantSide(captureFolder: string, names: readonly string[]): Promise<string> {
  const side = join(dirname(captureFolder), custodyStampFolder(basename(captureFolder)));
  await mkdir(side, { recursive: true });
  for (const name of names) await writeFile(join(side, name), Uint8Array.of(0x30));
  return side;
}

describe('leftovers of a stopped run in a capture\'s side folder', () => {
  it('are not taken by case add; the case stays whole and writable, and the files stay', async () => {
    const d = fresh('add-leftover');
    assert.equal((await cli(['case', 'init', d])).code, 0);
    const loose = await capture(fresh('loose'));
    const n = await chainLength(loose);
    const names = [`${n + 1}.dsig`, `${n + 2}.tsr`, '9.tsr'];
    const side = await plantSide(loose, names);
    const r = await cli(['case', 'add', d, loose]);
    assert.equal(r.code, 0, r.text);
    assert.match(r.text, /Not taken into the case/u);
    for (const name of names) assert.ok(r.text.includes(name), name);
    const check = await checkAnyCase(d);
    assert.equal(check.ok, true, JSON.stringify(check.storage));
    assert.equal((await cli(['case', 'note', d, '--note', 'weiter'])).code, 0, 'the case still takes notes');
    assert.deepEqual((await readdir(side)).sort(), [...names].sort(), 'the leftovers stay where they were');
  });

  it('takes a late stamp of the last real chain line', async () => {
    const d = fresh('last-line');
    assert.equal((await cli(['case', 'init', d])).code, 0);
    const loose = await capture(fresh('loose'));
    const n = await chainLength(loose);
    await plantSide(loose, [`${n}.late.tsr`]);
    const r = await cli(['case', 'add', d, loose]);
    assert.equal(r.code, 0, r.text);
    assert.doesNotMatch(r.text, /Not taken into the case/u);
    const state = await readOcflCase(d);
    const m = state.members[0] as NonNullable<(typeof state.members)[0]>;
    assert.ok((await state.store.captureNames(m.captureId)).includes(`custody/${n}.late.tsr`), 'the stamp of line n is in the case');
  });

  it('are not taken when saving into a case (no copied line); a file one line ahead included', async () => {
    const d = fresh('save-leftover');
    assert.equal((await cli(['case', 'init', d])).code, 0);
    const loose = await capture(fresh('loose'));
    const n = await chainLength(loose);
    await plantSide(loose, [`${n + 1}.dsig`]);
    const r = await importCapture(d, loose, { copied: false });
    assert.deepEqual(r.setAside, [`${custodyStampFolder(basename(loose))}/${n + 1}.dsig`]);
    assert.equal((await checkAnyCase(d)).ok, true);
    assert.equal((await cli(['case', 'note', d, '--note', 'weiter'])).code, 0);
  });

  it('are not taken by case migrate, so an older case that checks OK can always move', async () => {
    const old = await olderCase();
    const member = (await readdir(old)).find((x) => x.endsWith('__ptp')) as string;
    const n = (await readFile(join(old, custodyFileName(member)), 'utf8')).split('\n').filter((l) => l !== '').length;
    await mkdir(join(old, custodyStampFolder(member)), { recursive: true });
    await writeFile(join(old, custodyStampFolder(member), `${n + 1}.dsig`), '{}');
    assert.equal((await cli(['case', 'check', old])).code, 0, 'the older case checks OK');
    const d = fresh('moved-leftover');
    const r = await cli(['case', 'migrate', old, d]);
    assert.equal(r.code, 0, r.text);
    assert.match(r.text, new RegExp(`Not taken into the case.*${n + 1}\\.dsig`, 'u'));
    assert.equal((await checkAnyCase(d)).ok, true);
    assert.equal((await cli(['case', 'note', d, '--note', 'weiter'])).code, 0);
  });
});

describe('the write block guards every way in', () => {
  /** A case with one member and a file for a line that does not exist (test helper). */
  async function blocked(): Promise<{ d: string; member: string; captureId: string; lines: number; version: string | undefined }> {
    const d = fresh('guarded');
    assert.equal((await cli(['case', 'init', d])).code, 0);
    assert.equal((await cli(['case', 'add', d, await capture(fresh('loose'))])).code, 0);
    const state = await readOcflCase(d);
    await state.store.commitLog(new Map([['device-signatures/9.dsig', new TextEncoder().encode('{}\n')]]), new Date());
    const m = state.members[0] as NonNullable<(typeof state.members)[0]>;
    const after = await readOcflCase(d);
    return { d, member: m.folder, captureId: m.captureId, lines: after.lines.length, version: (await after.store.captureInventory(m.captureId))?.head };
  }

  it('refuses a note while a capture object holds a file this tool never writes there', async () => {
    const d = fresh('strange');
    assert.equal((await cli(['case', 'init', d])).code, 0);
    assert.equal((await cli(['case', 'add', d, await capture(fresh('loose'))])).code, 0);
    const state = await readOcflCase(d);
    const m = state.members[0] as NonNullable<(typeof state.members)[0]>;
    await state.store.commitCapture(m.captureId, new Map([['extra.txt', new TextEncoder().encode('x')]]), new Date());
    assert.deepEqual((await checkAnyCase(d)).storage?.strange, [`${m.folder}: extra.txt`]);
    const r = await cli(['case', 'note', d, '--note', 'x']);
    assert.notEqual(r.code, 0);
    assert.match(r.text, /files this tool does not write there/u);
  });

  it('refuses taking in a capture, signing and late stamps; nothing is written', async () => {
    const b = await blocked();
    const add = await cli(['case', 'add', b.d, await capture(fresh('loose'), 2)]);
    assert.notEqual(add.code, 0);
    assert.match(add.text, /belong to no line/u);
    const sign = await cli(['case', 'sign', b.d, '--signing-passphrase', 'env:SP']);
    assert.notEqual(sign.code, 0);
    await assert.rejects(
      stampMissing(join(b.d, b.member), async () => ({ response: Uint8Array.of(0x30) }) as never),
      (e: unknown) => (e as { reason?: string }).reason === 'storage-findings',
    );
    const after = await readOcflCase(b.d);
    assert.equal(after.lines.length, b.lines, 'no line was added');
    assert.equal(after.members.length, 1, 'no capture was taken in');
    assert.deepEqual((await checkAnyCase(b.d)).unlisted, [], 'no object was stored for the refused capture either');
    assert.equal((await after.store.captureInventory(b.captureId))?.head, b.version, 'no late stamp was stored');
  });
});

describe('the claim on a target', () => {
  /** The real steps; runs a hook right before the target's marker is written (test helper). */
  function beforeMarker(hook: (path: string) => Promise<void>): MoveFs {
    let first = true;
    return {
      mkdir: async (p, o) => void (await mkdir(p, o)),
      writeFile: async (p, d, o) => {
        if (first && basename(p) === '.incomplete') {
          first = false;
          await hook(p);
        }
        return writeFile(p, d, o);
      },
      rename: async (a, c) => rename(a, c),
      link: async (a, c) => link(a, c),
      rm: async (p, o) => rm(p, o),
      rmdir: async (p) => rmdir(p),
      unlink: async (p) => unlink(p),
      lstat: async (p) => lstat(p, { bigint: true }),
      readdir: async (p) => readdir(p),
      rmSync: (p, o) => rmSync(p, o),
      rmdirSync: (p) => rmdirSync(p),
      unlinkSync: (p) => unlinkSync(p),
      lstatSync: (p) => lstatSync(p, { bigint: true }),
      readdirSync: (p) => readdirSync(p),
      writeFileSync: (p, d, o) => writeFileSync(p, d, o),
      createSync: (p, mode) => openSync(p, 'wx+', mode),
      fillSync: (_p, handle, d) => writeFileSync(handle, d),
    };
  }

  it("loses to a run that made the marker first, and leaves that run's marker and folder alone", async () => {
    const target = fresh('lock');
    const fs = beforeMarker(async (p) => writeFile(p, 'other run', { flag: 'wx' }));
    const error = await importLegacyCase(await olderCase(), target, { fs }).then(() => undefined, (e: unknown) => e as { reason?: string });
    assert.equal(error?.reason, 'incomplete');
    assert.deepEqual(await readdir(target), ['.incomplete']);
    assert.equal(await readFile(join(target, '.incomplete'), 'utf8'), 'other run', 'the marker was not overwritten');
  });

  it('removes every folder it made when the marker cannot be written', async () => {
    const top = fresh('deep');
    const target = join(top, 'a', 'b', 'case');
    const fs = beforeMarker(async () => {
      const e: NodeJS.ErrnoException = new Error('ENOSPC: injected');
      e.code = 'ENOSPC';
      throw e;
    });
    const error = await importLegacyCase(await olderCase(), target, { fs }).then(() => undefined, (e: unknown) => e as { reason?: string; message: string });
    assert.equal(error?.reason, 'move-failed');
    assert.match(error?.message ?? '', /ENOSPC/u);
    assert.equal(await lstat(top).then(() => true, () => false), false, 'the parent folders made for the target are gone too');
  });

  it('moves into a link to an empty folder', async () => {
    const real = fresh('real');
    await mkdir(real);
    const link = fresh('link');
    await symlink(real, link);
    const r = await cli(['case', 'migrate', await olderCase(), link]);
    assert.equal(r.code, 0, r.text);
    assert.equal((await checkAnyCase(real)).ok, true);
  });
});

describe('files that belong to no line', () => {
  const uuid = '01234567-89ab-4cde-8f01-23456789abcd';
  const t = (x: string): Uint8Array => new TextEncoder().encode(x);

  it('reports device signatures, device records and statements in the case log that no line uses, and refuses notes', async () => {
    for (const [name, data] of [['device-signatures/1.dsig', '{}'], [`device-signatures/device-${uuid}.json`, '{"x":1}'], ['signatures/1.json', '{}']] as const) {
      const d = fresh('unused-log');
      assert.equal((await cli(['case', 'init', d])).code, 0);
      await (await readOcflCase(d)).store.commitLog(new Map([[name, t(data)]]), new Date());
      const check = await checkAnyCase(d);
      assert.equal(check.ok, false, name);
      assert.deepEqual(check.storage?.orphans, [`case log: ${name}`]);
      const r = await cli(['case', 'note', d, '--note', 'x']);
      assert.notEqual(r.code, 0, name);
      assert.match(r.text, /belong to no line/u);
    }
  });

  it('reports a device signature for a chain line without a device and a device record no chain line names', async () => {
    for (const name of ['custody/1.dsig', `custody/device-${uuid}.json`]) {
      const d = fresh('unused-chain');
      assert.equal((await cli(['case', 'init', d])).code, 0);
      assert.equal((await cli(['case', 'add', d, await capture(fresh('loose'))])).code, 0);
      const state = await readOcflCase(d);
      const m = state.members[0] as NonNullable<(typeof state.members)[0]>;
      await state.store.commitCapture(m.captureId, new Map([[name, t('{}')]]), new Date());
      const check = await checkAnyCase(d);
      assert.equal(check.ok, false, name);
      assert.deepEqual(check.storage?.orphans, [`${m.folder}: ${name}`]);
    }
  });

  it('does not take such files from a side folder when adding or moving, and names them', async () => {
    const d = fresh('add-unused');
    assert.equal((await cli(['case', 'init', d])).code, 0);
    const loose = await capture(fresh('loose'));
    await plantSide(loose, ['1.dsig', `device-${uuid}.json`]);
    const r = await cli(['case', 'add', d, loose]);
    assert.equal(r.code, 0, r.text);
    assert.match(r.text, /Not taken into the case/u);
    assert.match(r.text, /1\.dsig/u);
    assert.match(r.text, new RegExp(`device-${uuid}\\.json`, 'u'));
    assert.equal((await checkAnyCase(d)).ok, true);
    const old = await olderCase();
    const member = (await readdir(old)).find((x) => x.endsWith('__ptp')) as string;
    await mkdir(join(old, custodyStampFolder(member)), { recursive: true });
    await writeFile(join(old, custodyStampFolder(member), '1.dsig'), '{}');
    const moved = fresh('moved-unused');
    const m = await cli(['case', 'migrate', old, moved]);
    assert.equal(m.code, 0, m.text);
    assert.match(m.text, /Not taken into the case.*1\.dsig/u);
    assert.equal((await checkAnyCase(moved)).ok, true);
  });

  it('reports a junk stamp named after an existing chain line', async () => {
    const d = fresh('junk-stamp');
    assert.equal((await cli(['case', 'init', d])).code, 0);
    assert.equal((await cli(['case', 'add', d, await capture(fresh('loose'))])).code, 0);
    const state = await readOcflCase(d);
    const m = state.members[0] as NonNullable<(typeof state.members)[0]>;
    await state.store.commitCapture(m.captureId, new Map([['custody/1.late.tsr', Uint8Array.of(0x30)]]), new Date());
    // Reported like further stamps in the case log; the main stamps decide.
    const check = await checkAnyCase(d);
    assert.equal(check.stamps.chainInvalid, 1, 'the stamp that does not fit is counted');
    assert.equal(check.ok, true);
    const r = await cli(['case', 'check', d]);
    assert.match(r.text, /1 extra or later time-stamp in the chains of custody does not fit its line\./u);
    assert.match((await cli(['case', 'check', d], 'de')).text, /1 weiterer oder nachträglicher Zeitstempel in den Verwahrketten passt nicht zu seiner Zeile\./u);
    // A further authority's stamp counts too: both kinds add up, in the
    // text (plural), the JSON output and the case report, in both languages.
    await (await readOcflCase(d)).store.commitCapture(m.captureId, new Map([['custody/1.2.tsr', Uint8Array.of(0x30)]]), new Date());
    const both = await checkAnyCase(d);
    assert.equal(both.stamps.chainInvalid, 2);
    assert.equal(both.ok, true, 'the main stamps still decide');
    const en = await cli(['case', 'check', d, '--json']);
    assert.equal(en.code, 0, en.text);
    assert.match(en.text, /2 extra or later time-stamps in the chains of custody do not fit their line\./u);
    const event = en.out.split('\n').map((l) => JSON.parse(l) as { event: string; ok?: boolean; stamps?: { chainInvalid?: number } }).find((e) => e.event === 'case');
    assert.equal(event?.stamps?.chainInvalid, 2);
    assert.equal(event?.ok, true);
    assert.match((await cli(['case', 'check', d], 'de')).text, /2 weitere oder nachträgliche Zeitstempel in den Verwahrketten passen nicht zu ihrer Zeile\./u);
    assert.ok((await caseReportInput(d, { locale: 'en' })).check.problems.includes('2 extra or later time-stamps in chains of custody do not fit their line'));
    assert.ok((await caseReportInput(d, { locale: 'de' })).check.problems.includes('2 weitere oder nachträgliche Zeitstempel in Verwahrketten passen nicht zu ihrer Zeile'));
  });
});
