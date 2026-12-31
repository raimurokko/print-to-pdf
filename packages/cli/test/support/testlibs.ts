/**
 * What: Puts the test's own versions of libraries in the place of the ones
 *   the tool asks for: fast signing (see fastslh.ts), key shares that can
 *   come out wrong (see badshares.ts) and passphrases that open quickly (see
 *   fastage.ts).
 * Why: Workers, processes and test files need the same, in one way.
 * Security/quality: Test fixture only, never part of the tool. Counts for
 *   what is loaded afterwards in this worker or process, so a test file must
 *   load the tool with "await import" after it.
 */
import { registerHooks } from 'node:module';

const LIBRARIES = { signing: ['@noble/post-quantum/slh-dsa.js', './fastslh.ts'], shares: ['shamir-secret-sharing', './badshares.ts'], passphrases: ['age-encryption', './fastage.ts'] } as const;

/** Replaces the named libraries in everything that is loaded from now on. */
export function useTestLibraries(...names: ReadonlyArray<keyof typeof LIBRARIES>): void {
  const replaced = new Map<string, string>(names.map((n) => LIBRARIES[n]));
  registerHooks({
    resolve: (specifier, context, next) => {
      const by = replaced.get(specifier);
      return by === undefined || context.parentURL?.endsWith(by.slice(1)) === true ? next(specifier, context) : next(by, { ...context, parentURL: import.meta.url });
    },
  });
}
