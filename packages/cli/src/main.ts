#!/usr/bin/env node
/**
 * What: Entry point of the command-line tool.
 * Why: Connects the run to the real process: arguments, environment, output
 *   and exit code.
 * Security/quality: Unexpected errors end the process with a short message
 *   and a non-zero exit code instead of an unhandled rejection. Control
 *   characters in it are replaced, so no name can steer the terminal.
 */
import { run } from './run.ts';
import { shown } from './showntext.ts';

run(process.argv.slice(2), process.env, {
  out: (line) => process.stdout.write(`${line}\n`),
  err: (line) => process.stderr.write(`${line}\n`),
}).then(
  (code) => {
    process.exitCode = code;
  },
  (error: unknown) => {
    // An error of the system names paths, which may come from a case.
    const text = error instanceof Error ? error.message : String(error);
    process.stderr.write(`${typeof (error as NodeJS.ErrnoException).code === 'string' ? shown(text) : text.split('\n').map(shown).join('\n')}\n`);
    process.exitCode = 1;
  },
);
