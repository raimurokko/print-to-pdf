/**
 * What: Runs one command line in a process of its own and ends that process
 *   for good right after a chosen rename in a case was done. The argument is
 *   one JSON text: the command, the case and the pattern of the new name.
 * Why: Only a run that is really ended shows what a command leaves behind; an
 *   error thrown into it would still tidy up.
 * Security/quality: Test fixture only, never part of the tool. The process
 *   ends inside the step, so nothing the command does can follow it. It says
 *   so first; without that the rename never came.
 */
import './ownhome.ts';
import { writeSync } from 'node:fs';
import { watched } from './journalfs.ts';

const { args, dir, to } = JSON.parse(process.argv[2] as string) as { args: string[]; dir: string; to: string };
const { run } = await import('../../src/run.ts');
const place = new RegExp(to, 'u');
await watched(dir, {
  after: (step) => {
    if (step.op !== 'rename' || step.to === undefined || !place.test(step.to)) return;
    writeSync(1, 'at step\n');
    process.kill(process.pid, 'SIGKILL');
  },
}, () => run(args, process.env, { out: () => undefined, err: (t) => void writeSync(2, `${t}\n`) }));
