/**
 * What: What "case encrypt" compares and remembers for a signed case,
 *   in the folder layout; see support/encryptpin.ts.
 * Why: One file per layout, so the slow signing runs side by side.
 * Security/quality: Temporary folders only; no network.
 */
import './support/ownhome.ts';
import { encryptPinTests } from './support/encryptpin.ts';

encryptPinTests('folder');
