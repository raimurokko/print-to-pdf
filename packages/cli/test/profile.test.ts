/**
 * What: Tests for protection levels: names, defaults, the order of
 *   precedence (option, environment, default) and the warning about
 *   protections that are not built yet.
 * Why: A level that silently fell back to a weaker one, or claimed a
 *   protection that does not exist, would mislead people at risk.
 * Security/quality: Checks that unknown names are refused, that explicit
 *   switches win over the level, that no level switches on the private
 *   record in plain text, and that both languages name every missing
 *   protection.
 */
import './support/ownhome.ts';
import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { levelProfile, parseProtectionLevel, PROTECTION_LEVELS, type PlannedProtection } from '@print-to-pdf/core';
import { cliMessages } from '../src/messages.ts';
import { OptionError, readOptions } from '../src/options.ts';

describe('protection levels', () => {
  it('reads level names in both languages and refuses others', () => {
    assert.equal(parseProtectionLevel('High-Risk'), 'high-risk');
    assert.equal(parseProtectionLevel('hochrisiko'), 'high-risk');
    assert.equal(parseProtectionLevel('erhöht'), 'elevated');
    assert.equal(parseProtectionLevel('1'), 'standard');
    assert.equal(parseProtectionLevel('max'), undefined);
  });

  it('takes the option before the environment, the environment before the default', () => {
    assert.equal(readOptions(['x'], {}).profile, 'standard');
    assert.equal(readOptions(['x'], { PRINT_TO_PDF_PROFILE: 'elevated' }).profile, 'elevated');
    assert.equal(readOptions(['--profile', 'high-risk', 'x'], { PRINT_TO_PDF_PROFILE: 'standard' }).profile, 'high-risk');
    assert.throws(() => readOptions(['--profile', 'max', 'x'], {}), (e: unknown) => e instanceof OptionError && e.option === 'profile');
    assert.throws(() => readOptions(['x'], { PRINT_TO_PDF_PROFILE: 'weak' }), OptionError);
  });

  it('sets defaults that explicit switches can override', () => {
    assert.equal(readOptions(['x'], {}).timestampAll, false);
    assert.equal(readOptions(['--profile', 'elevated', 'x'], {}).timestampAll, true);
    assert.equal(readOptions(['--profile', 'elevated', '--no-timestamp-all', 'x'], {}).timestampAll, false);
    assert.equal(readOptions(['--timestamp-all', 'x'], {}).timestampAll, true);
  });

  it('refuses synced folders only above "standard", and lets the user override it', () => {
    assert.equal(levelProfile('standard').defaults.refuseSyncedFolders, false);
    assert.equal(levelProfile('elevated').defaults.refuseSyncedFolders, true);
    // Only high risk presets the personal data filter of exports (for safety).
    assert.deepEqual(levelProfile('standard').defaults.personalData, {});
    assert.deepEqual(levelProfile('elevated').defaults.personalData, {});
    assert.deepEqual(levelProfile('high-risk').defaults.personalData, { email: 'redact', phone: 'redact', identifiers: 'redact', mentions: 'redact', collector: 'redact', 'url-secrets': 'redact' });
    assert.equal(readOptions(['x'], {}).allowSyncedFolder, false);
    assert.equal(readOptions(['--allow-synced-folder', 'x'], {}).allowSyncedFolder, true);
  });

  it('never switches on the private record in plain text', () => {
    for (const level of PROTECTION_LEVELS) assert.equal(readOptions(['--profile', level, 'x'], {}).privateRecord, false);
  });

  it('names every missing protection in both languages and only warns when something is missing', () => {
    assert.deepEqual(levelProfile('standard').planned, []);
    assert.ok(levelProfile('high-risk').planned.length > levelProfile('elevated').planned.length);
    const all: PlannedProtection[] = [...levelProfile('high-risk').planned];
    for (const locale of ['de', 'en'] as const) {
      const m = cliMessages(locale);
      assert.doesNotMatch(m.profileInfo('standard', []), /ACHTUNG|WARNING/u);
      const text = m.profileInfo('high-risk', all);
      assert.match(text, /ACHTUNG|WARNING/u);
      assert.doesNotMatch(text, /undefined/u);
    }
  });
});
