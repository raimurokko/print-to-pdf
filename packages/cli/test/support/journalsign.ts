/**
 * What: The signature library with a memory: the same key and the same text
 *   give the signature made before, and a signature is checked once.
 * Why: See journalsame.ts.
 * Security/quality: Test fixture only. Keys, signatures and verdicts are
 *   those of fastslh.ts and of the real library. While random numbers
 *   repeat, every run gets the same new key; otherwise each key is another.
 */
import { slh_dsa_sha2_128s as fast } from './fastslh.ts';
import { remembering, repeating } from './journalsame.ts';

export * from './fastslh.ts';

const signed = remembering<Uint8Array>();
const checked = remembering<boolean>();
/** The one key pair that is new in every run with repeated numbers. */
let pair: ReturnType<typeof fast.keygen> | undefined;

/** The method under the name the tool imports. */
export const slh_dsa_sha2_128s: typeof fast = {
  ...fast,
  keygen: (seed?: Uint8Array) => {
    if (seed !== undefined || !repeating()) return fast.keygen(seed);
    pair ??= fast.keygen();
    return { publicKey: Uint8Array.from(pair.publicKey), secretKey: Uint8Array.from(pair.secretKey) };
  },
  sign: (...args: Parameters<typeof fast.sign>) => (args[2] === undefined ? signed([args[0], args[1]], () => fast.sign(...args)) : fast.sign(...args)),
  verify: (...args: Parameters<typeof fast.verify>) => (args[3] === undefined ? checked([args[0], args[1], args[2]], () => fast.verify(...args)) : fast.verify(...args)),
};
