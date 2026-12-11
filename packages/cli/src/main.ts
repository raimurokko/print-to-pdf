#!/usr/bin/env node
/**
 * What: Entry point of the command-line tool.
 * Why: Connects the run to the real process: arguments, environment, output
 *   and exit code.
 * Security/quality: Unexpected errors end the process with a short message
 *   and a non-zero exit code instead of an unhandled rejection.
 */
import { run } from './run.ts';

run(process.argv.slice(2), process.env, {
  out: (line) => process.stdout.write(`${line}\n`),
  err: (line) => process.stderr.write(`${line}\n`),
}).then(
  (code) => {
    process.exitCode = code;
  },
  (error: unknown) => {
    process.stderr.write(`${error instanceof Error ? error.message : String(error)}\n`);
    process.exitCode = 1;
  },
);
