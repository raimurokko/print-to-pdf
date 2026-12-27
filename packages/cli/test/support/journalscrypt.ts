/**
 * What: scrypt with a memory: the same password, salt and settings give the
 *   key worked out before.
 * Why: Every run opens the same files. See journalsame.ts.
 * Security/quality: Test fixture only; every key was worked out by the real
 *   library.
 */
import { scrypt as real } from '@noble/hashes/scrypt.js';
import { remembering } from './journalsame.ts';

export * from '@noble/hashes/scrypt.js';

const known = remembering<Uint8Array>();

/** The function under the name the libraries import. */
export const scrypt: typeof real = (password, salt, options) => known([password, salt, JSON.stringify(options)], () => real(password, salt, options)) as ReturnType<typeof real>;
