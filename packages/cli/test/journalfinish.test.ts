/**
 * What: Tests that finishing a step that was cut short may fail as well, at
 *   any file step, once or for good, and still nothing is lost.
 * Why: The cause that stopped the first run is often still there when the
 *   next command comes.
 * Security/quality: See support/journalsweeps.ts; temporary folders only.
 */
import './support/ownhome.ts';
import './support/journalcase.ts';
import { describe } from 'node:test';
import { finishingTests } from './support/journalsweeps.ts';

describe('finishing a step that was cut short', () => {
  finishingTests('reseal');
  finishingTests('unsigned');
  finishingTests('upgrade');
});
