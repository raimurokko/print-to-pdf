/**
 * What: Lets runs of the same command do the same sums, and does each sum
 *   only once: random numbers that repeat in every run, and a memory for
 *   the results of signing, checking a signature and scrypt.
 * Why: The tests of steps that are cut short run one command thousands of
 *   times, each time with another file step failing. Up to that step the
 *   runs are the same, and signing alone takes longer than all the rest.
 * Security/quality: Test fixture only, never part of the tool. Every result
 *   was really worked out by the library once, for exactly that input; any
 *   other input, a changed file for example, is worked out anew. Repeated
 *   random numbers are only used inside "sameNumbers", on copies of test
 *   cases. Load this module before the tool.
 */
import crypto, { createHash } from 'node:crypto';
import { registerHooks, syncBuiltinESMExports } from 'node:module';

/** The libraries that get a memory, and the module that gives it to them. */
const REMEMBERED = new Map([['@noble/post-quantum/slh-dsa.js', './journalsign.ts'], ['@noble/hashes/scrypt.js', './journalscrypt.ts']]);
/** The modules that must get the real library. */
const REAL_FOR = ['/fastslh.ts', '/journalsign.ts', '/journalscrypt.ts'];

registerHooks({
  resolve: (specifier, context, next) => {
    const by = REMEMBERED.get(specifier);
    return by === undefined || REAL_FOR.some((n) => context.parentURL?.endsWith(n) === true) ? next(specifier, context) : next(by, { ...context, parentURL: import.meta.url });
  },
});

/**
 * What: A function that works out each result once and then remembers it.
 * Why: See above.
 * Security/quality: The key is a hash over the length and the bytes of every
 *   part, so two different inputs never share a result. An error is not
 *   remembered. Bytes are handed out as a copy: the tool wipes secrets.
 */
export function remembering<T extends Uint8Array | boolean>(): (parts: ReadonlyArray<Uint8Array | string>, make: () => T) => T {
  const known = new Map<string, T>();
  const own = (value: T): T => (value instanceof Uint8Array ? (Uint8Array.from(value) as T) : value);
  return (parts, make) => {
    const hash = createHash('sha256');
    for (const p of parts) {
      const bytes = typeof p === 'string' ? Buffer.from(p) : p;
      hash.update(`${typeof p} ${bytes.length}:`).update(bytes);
    }
    const key = hash.digest('hex');
    const found = known.get(key);
    if (found !== undefined) return own(found);
    const made = make();
    known.set(key, own(made));
    return made;
  };
}

/** The place in the row of repeated numbers; undefined while they are really random. */
let drawn: number | undefined;
/** Fills bytes with the next repeated numbers (helper). */
function fill(out: Uint8Array, from: number): void {
  let n = from;
  for (let at = 0; at < out.length; at += 32) out.set(createHash('sha256').update(`repeated ${n++}`).digest().subarray(0, out.length - at), at);
  drawn = n;
}

const realRandom = globalThis.crypto.getRandomValues.bind(globalThis.crypto);
Object.defineProperty(globalThis.crypto, 'getRandomValues', {
  configurable: true,
  value: <T extends NodeJS.ArrayBufferView>(array: T): T => {
    if (drawn === undefined) return realRandom(array as never) as T;
    fill(new Uint8Array(array.buffer, array.byteOffset, array.byteLength), drawn);
    return array;
  },
});
// The seal takes its numbers from here. Names of files stay really random.
const realBytes = crypto.randomBytes;
Object.assign(crypto, {
  randomBytes: (size: number, callback?: (error: Error | null, bytes: Buffer) => void): Buffer | void => {
    if (drawn === undefined || callback !== undefined) return callback === undefined ? realBytes(size) : realBytes(size, callback);
    const out = Buffer.alloc(size);
    fill(out, drawn);
    return out;
  },
});
syncBuiltinESMExports();

/** Whether random numbers repeat right now. */
export const repeating = (): boolean => drawn !== undefined;

/** Runs a command with the same random numbers as every other command that is run with this. */
export async function sameNumbers<T>(work: () => Promise<T>): Promise<T> {
  if (drawn !== undefined) throw new Error('only one such run at a time');
  drawn = 0;
  try {
    return await work();
  } finally {
    drawn = undefined;
  }
}
