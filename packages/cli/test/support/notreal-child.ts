/**
 * What: Reads one piece of work per line, as JSON, does it and answers with
 *   one line: what a command said, or whether a case report would show the
 *   case as whole, with its findings.
 * Why: A named pipe that nobody writes to can hold a process for good. This
 *   one can be ended from outside; the test process could not.
 * Security/quality: Test fixture only. It has a home folder and settings of
 *   its own. An error nobody caught is answered as one, so it cannot pass for
 *   an answer of the command.
 */
import './ownhome.ts';
import { createInterface } from 'node:readline';
import { said } from './checksaid.ts';
import { type Answer, type Job, saidStamping } from './notreal.ts';

const { caseReportInput } = await import('../../src/casereport.ts');

/** Does one piece of work (test helper). */
async function answerTo(job: Job): Promise<Answer> {
  if ('args' in job) return { said: await said(job.args, job.how) };
  if ('stamping' in job) return { said: await saidStamping(job.stamping, job.lang, job.authority) };
  const { check } = await caseReportInput(job.report, { locale: job.lang });
  return { report: { ok: check.ok, problems: check.problems } };
}

for await (const line of createInterface({ input: process.stdin })) {
  const answer = await answerTo(JSON.parse(line) as Job).catch((error: unknown): Answer => ({ failed: String(error) }));
  process.stdout.write(`${JSON.stringify(answer)}\n`);
}
