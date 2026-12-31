/**
 * What: The encryption library the tool uses, with little work per
 *   passphrase instead of the usual amount.
 * Why: Turning a passphrase into a key takes about a second each time, on
 *   purpose. The tests of making a signing key do it more than a hundred
 *   times, and none of them is about that work.
 * Security/quality: Test fixture only, never part of the tool; loaded through
 *   testlibs.ts alone. The files have the same form and the same length as
 *   real ones, only the work factor in their header differs.
 */
import { Encrypter as RealEncrypter } from 'age-encryption';

export * from 'age-encryption';

/** The smallest work factor the tool itself uses anywhere. */
const LITTLE_WORK = 10;

/**
 * What: The library's encrypter with a small work factor as its default.
 * Why: See the module comment.
 * Security/quality: A factor the caller sets later still counts.
 */
export class Encrypter extends RealEncrypter {
  constructor() {
    super();
    this.setScryptWorkFactor(LITTLE_WORK);
  }
}
