/**
 * What: Tests a stop signal at everything the disk looks like while a signing
 *   key is made, from the key file on, as one whole run shows it. A statement
 *   that is stored, and case.json with the key, decide the ending.
 * Why: The points at which a test can hold a run leave gaps, and a signal can
 *   come in any of them.
 * Security/quality: Temporary folders and settings folders only; no network.
 *   At most two processes at a time. In a file of its own, as it takes most of
 *   the time of these tests.
 */
import './support/ownhome.ts';
import { after, describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { LAYOUTS, NO_SIGNALS, removeAll } from './support/signing.ts';
import { type Ending, shows, start } from './support/signsteps.ts';
import { CODES, ended, RUNS, stopped, told } from './support/signstop.ts';

after(removeAll);

describe('a stop signal while a key is made', { concurrency: 2, skip: NO_SIGNALS }, () => {
  for (const layout of LAYOUTS) {
    for (const [command, signal] of RUNS) {
      // Whether somebody listens is told apart at the points; that is enough.
      it(`case ${command} (${layout}) at every state of the disk`, async (t) => {
        const { c: model } = await start(layout, command);
        const whole = await stopped(model, command, { state: 'list' }, 'done');
        ended(whole, 0);
        const { out } = whole;
        const states = [...out.matchAll(/^state (\d+) (before|finish|whole) (.*)$/gmu)].map((m) => ({ line: m[0], n: Number(m[1]), ending: m[2] as Ending, where: m[3] as string }));
        // A layout may store the statement and case.json without waiting in
        // between; then no signal can come there.
        assert.deepEqual([...new Set(states.map((s) => s.ending))].filter((e) => e !== 'finish'), ['before', 'whole'], out);
        for (const { line, n, ending, where } of states) {
          await t.test(`${n}, ${where}: ends as "${ending}"`, async () => {
            const { c, before } = await start(layout, command);
            const r = await stopped(c, command, { state: n }, line, signal);
            ended(r, CODES[signal]);
            told(r, ending, false);
            // The storage may still have to renew its root inventory.
            await shows(ending, c, command, before, layout === 'ocfl' ? 'sign-version-moved' : '');
          });
        }
      });
    }
  }
});
