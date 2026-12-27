/**
 * What: The signature library the tool uses, with the two slow steps of
 *   SLH-DSA-SHA2-128s (making a key, signing) done by the system's own
 *   cryptography where Node.js offers it.
 * Why: The tests of placing a case run a command once per file step. Signing
 *   takes seconds in plain JavaScript and a tenth of one here; what is
 *   signed, and when, stays the same.
 * Security/quality: Test fixture only, never part of the tool; loaded by
 *   placerun.ts alone. The keys and signatures are real ones: the tests check
 *   the finished cases with the tool's own library. Deriving a key from its
 *   seed and checking a signature are left to that library; a key derived
 *   once is handed to the next run (see DERIVED). Without the system's method
 *   everything is left to it, and the tests only take longer. Only a run that
 *   asks for it gets wrong signatures or none (see FAULT).
 */
import { createPrivateKey, generateKeyPairSync, sign } from 'node:crypto';
import { slh_dsa_sha2_128s as real } from '@noble/post-quantum/slh-dsa.js';

export * from '@noble/post-quantum/slh-dsa.js';

const SECRET_BYTES = 64;
const PUBLIC_BYTES = 32;

/**
 * What: Keys the library derived from a seed, as Base64, by that seed.
 * Why: Every run opens the same original, and deriving its key takes longer
 *   than all the rest.
 * Security/quality: Keys of test cases only. An entry is only ever what the
 *   library itself derived, in this run or in an earlier one.
 */
export const DERIVED = new Map<string, readonly [publicKey: string, secretKey: string]>();

const b64 = (bytes: Uint8Array): string => Buffer.from(bytes).toString('base64');
const unb64 = (text: string): Uint8Array => new Uint8Array(Buffer.from(text, 'base64'));

/** The key of a seed, derived by the library the first time (see DERIVED). */
function derive(seed: Uint8Array): ReturnType<typeof real.keygen> {
  const known = DERIVED.get(b64(seed));
  if (known !== undefined) return { publicKey: unb64(known[0]), secretKey: unb64(known[1]) };
  const made = real.keygen(seed);
  DERIVED.set(b64(seed), [b64(made.publicKey), b64(made.secretKey)]);
  return made;
}

/** A new key pair of the system, as bytes, and what stands before the secret in its file form (test helper). */
function systemKey(): { publicKey: Uint8Array; secretKey: Uint8Array; head: Buffer } {
  // The type names of this method are newer than some of the type files.
  const pair = (generateKeyPairSync as unknown as (type: string) => { privateKey: { export(o: { format: 'der'; type: 'pkcs8' }): Buffer } })('slh-dsa-sha2-128s');
  const der = pair.privateKey.export({ format: 'der', type: 'pkcs8' });
  const secretKey = new Uint8Array(der.subarray(der.length - SECRET_BYTES));
  // The public key is the second half of the secret one (FIPS 205).
  return { publicKey: secretKey.slice(SECRET_BYTES - PUBLIC_BYTES), secretKey, head: Buffer.from(der.subarray(0, der.length - SECRET_BYTES)) };
}

/** What stands before the secret in its file form, or nothing if the system does not know the method. */
const HEAD = ((): Buffer | undefined => {
  try {
    return systemKey().head;
  } catch {
    return undefined;
  }
})();

/** Whether signatures come out wrong, or signing fails, for tests that the tool notices; "during" is called once, while the next signature is made. */
export const FAULT: { signing: 'works' | 'wrong' | 'fails'; during?: (() => void) | undefined } = { signing: 'works' };

/** The method with its slow steps done by the system, where it can. */
const fast: typeof real =
  HEAD === undefined
    ? real
    : {
        ...real,
        keygen: (seed?: Uint8Array) => {
          if (seed !== undefined) return derive(seed);
          const { publicKey, secretKey } = systemKey();
          return { publicKey, secretKey };
        },
        sign: (...args: Parameters<typeof real.sign>) => {
          const [message, secretKey, options] = args;
          if (options !== undefined) return real.sign(...args);
          return new Uint8Array(sign(null, message, createPrivateKey({ key: Buffer.concat([HEAD, secretKey]), format: 'der', type: 'pkcs8' })));
        },
      };

/** The method under the name the tool imports. */
export const slh_dsa_sha2_128s: typeof real = {
  ...fast,
  sign: (...args: Parameters<typeof real.sign>) => {
    const { during } = FAULT;
    FAULT.during = undefined;
    during?.();
    if (FAULT.signing === 'fails') throw new Error('injected: no signature');
    const made = fast.sign(...args);
    if (FAULT.signing === 'wrong') made[0] = (made[0] as number) ^ 1;
    return made;
  },
};
