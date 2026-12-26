/**
 * What: Runs the tests of the remembered state for the folder layout.
 * Why: See support/casepin.ts.
 * Security/quality: Temporary folders only; no network.
 */
import './support/ownhome.ts';
import { casePinTests } from './support/casepin.ts';

casePinTests('folder');
