/**
 * What: Runs one command line in a process of its own; the arguments come
 *   as one JSON text.
 * Why: Opening a pipe that nobody writes to can hold a whole process for
 *   good. Such a process can be ended from outside, the test process not.
 * Security/quality: Test fixture only; the settings folder and the home
 *   folder are the test's own.
 */
import './ownhome.ts';
import { run } from '../../src/run.ts';

process.exitCode = await run(JSON.parse(process.argv[2] as string) as string[], process.env, { out: (t) => process.stdout.write(`${t}\n`), err: (t) => process.stderr.write(`${t}\n`) });
