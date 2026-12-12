/**
 * What: The web archive writer for the command line.
 * Why: The writer lives in the shared core (it also runs in the browser
 *   extension); this module keeps the command line's import path stable.
 * Security/quality: See core/src/webarchive.ts.
 */
export {
  buildWacz, buildWarc, headerPairs, NetworkRecorder, surt, utf8Headers, withoutCredentials,
  type EventSession, type Exchange, type WarcResult,
} from '@print-to-pdf/core';
