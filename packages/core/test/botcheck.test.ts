/**
 * What: Tests the recognition of bot check pages.
 * Why: A false "saved" on a CAPTCHA page gives worthless evidence; a false
 *   alarm on a real article would confuse users.
 * Security/quality: Uses short, made-up page texts only.
 */
import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { looksLikeBotCheck } from '../src/botcheck.ts';

describe('looksLikeBotCheck', () => {
  it('recognises typical check pages by title or text', () => {
    assert.equal(looksLikeBotCheck('Just a moment...', ''), true);
    assert.equal(looksLikeBotCheck('Client Challenge', 'A required part of this site couldn’t load.'), true);
    assert.equal(looksLikeBotCheck('www.example.org', 'Enter the characters seen in the image below'), true);
    assert.equal(looksLikeBotCheck('Example', 'Performance & security by Cloudflare. Ray ID: 1234'), true);
    assert.equal(looksLikeBotCheck('Подождите', ''), true);
    assert.equal(looksLikeBotCheck('', 'Зачем потребовалась эта проверка? Что-то в поведении вашего браузера привлекло наше внимание.'), true);
  });

  it('does not flag real articles, even about CAPTCHAs', () => {
    const article = `${'Attackers now use fake CAPTCHA pages that say verify you are human to trick users. '.repeat(30)}`;
    assert.equal(looksLikeBotCheck('Fake CAPTCHA pages spread malware', article), false);
    assert.equal(looksLikeBotCheck('Just a moment in history', 'word '.repeat(400)), false);
    assert.equal(looksLikeBotCheck('Ransomware hits hospital', 'The hospital said on Monday that systems were down.'), false);
  });
});
