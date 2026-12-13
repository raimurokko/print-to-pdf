/**
 * What: Tests the removal of the user's IP address from page addresses.
 * Why: A leaked IP address in shared evidence reveals who captured it.
 * Security/quality: Made-up addresses from documentation ranges only.
 */
import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { REDACTED_ADDRESS, redactClientAddress } from '../src/clientaddress.ts';
import { redactUrlSecrets } from '../src/webarchive.ts';

describe('redactClientAddress', () => {
  it('removes IP values and IP-named parameters, nothing else', () => {
    const r = redactClientAddress('https://news.example/check/?back_location=https%3A%2F%2Fnews.example%2Fa%2F1&hcheck=abc&request_ip=203.0.113.7&request_datetime=2026-12-13');
    assert.equal(r.changed, true);
    const u = new URL(r.url);
    assert.equal(u.searchParams.get('request_ip'), REDACTED_ADDRESS);
    assert.equal(u.searchParams.get('back_location'), 'https://news.example/a/1');
    assert.equal(u.searchParams.get('hcheck'), 'abc');
    assert.equal(u.searchParams.get('request_datetime'), '2026-12-13');
    assert.equal(new URL(redactClientAddress('https://x.example/?from=2001:db8::1').url).searchParams.get('from'), REDACTED_ADDRESS);
    assert.equal(new URL(redactClientAddress('https://x.example/?ip=somewhere').url).searchParams.get('ip'), REDACTED_ADDRESS);
  });

  it('leaves ordinary addresses exactly as they are', () => {
    for (const url of ['https://news.example/2026/12/12/story-1.html?ref=rss', 'https://x.example/v/1.2.3', 'https://x.example/?id=1234567890', 'https://x.example/?t=12:30:45']) {
      assert.deepEqual(redactClientAddress(url), { url, changed: false });
    }
  });

  it('is part of the web archive clean-up together with secrets', () => {
    const r = redactUrlSecrets('https://x.example/?token=abc&request_ip=198.51.100.2&page=2');
    const u = new URL(r.url);
    assert.equal(u.searchParams.get('request_ip'), REDACTED_ADDRESS);
    assert.equal(u.searchParams.get('token'), 'REDACTED');
    assert.equal(u.searchParams.get('page'), '2');
  });
});
