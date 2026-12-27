/**
 * What: Starts planned runs of placerun.ts: as a worker it does one after the
 *   other and sends each report back, as a process of its own it does one and
 *   prints what the command says and "at …" once it holds for a signal.
 * Why: Failures are tested in workers of the test process; a stop signal can
 *   only be tested in a process of its own.
 * Security/quality: Test fixture only, never part of the tool.
 */
import { isMainThread, parentPort } from 'node:worker_threads';
import { follow, type Plan } from './placerun.ts';

if (isMainThread) {
  const report = await follow(JSON.parse(process.argv[2] as string) as Plan);
  process.stdout.write(`done ${report.code}\n`);
} else parentPort?.on('message', (plan: Plan) => void follow(plan).then((report) => parentPort?.postMessage(report)));
