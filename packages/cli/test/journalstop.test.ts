/**
 * What: Tests that a key holder's step that fails or stops at any file step
 *   never harms the case: a reseal (signed and unsigned) and adding a
 *   signing key.
 * Why: A full disk or a pulled stick in the wrong moment must not cost
 *   anyone their evidence.
 * Security/quality: See support/journalsweeps.ts; temporary folders only.
 */
import './support/ownhome.ts';
import './support/journalcase.ts';
import { describe } from 'node:test';
import { stepTests } from './support/journalsweeps.ts';

describe('a reseal that is cut short', () => {
  stepTests('reseal');
  stepTests('unsigned');
});

describe('adding a signing key that is cut short', () => {
  stepTests('upgrade');
});
