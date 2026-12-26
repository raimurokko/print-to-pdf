/**
 * What: Tests for the --topic and --tag options.
 * Why: A wrong topic must stop the run with a clear message instead of
 *   being dropped silently.
 * Security/quality: Only option parsing; no browser.
 */
import './support/ownhome.ts';
import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { OptionError, readOptions } from '../src/options.ts';

describe('--topic and --tag', () => {
  it('reads repeated topics and tags, without duplicates', () => {
    const o = readOptions(['links.txt', '--topic', 'gitoc-oci:arms-trafficking', '--topic', 'ptp-topic:drones', '--topic', 'ptp-topic:drones', '--tag', 'Sahel', '--tag', 'sahel'], {});
    assert.deepEqual(o.topics.map((t) => `${t.scheme}:${t.code}`), ['gitoc-oci:arms-trafficking', 'ptp-topic:drones']);
    assert.deepEqual(o.tags, ['Sahel']);
  });

  it('has none by default', () => {
    const o = readOptions(['links.txt'], {});
    assert.deepEqual([o.topics, o.tags], [[], []]);
  });

  it('refuses unknown topics and bad tags', () => {
    assert.throws(() => readOptions(['links.txt', '--topic', 'gitoc-oci:drones'], {}), (e: unknown) => e instanceof OptionError && e.option === 'topic');
    assert.throws(() => readOptions(['links.txt', '--tag', 'a"b'], {}), (e: unknown) => e instanceof OptionError && e.option === 'tag');
  });
});
