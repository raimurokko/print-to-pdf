/**
 * What: What "case encrypt" takes from a signed case that is exchanged
 *   meanwhile, in the folder layout; see support/encryptsigned.ts.
 * Why: One file per layout, so the slow signing runs side by side.
 * Security/quality: Temporary folders only; no network.
 */
import './support/ownhome.ts';
import { signedEncryptTests } from './support/encryptsigned.ts';

signedEncryptTests('folder');
