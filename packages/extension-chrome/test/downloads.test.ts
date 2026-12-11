/**
 * What: Tests for the pure download helpers of the extension.
 * Why: The data URL must carry the exact PDF bytes, or the stored checksum
 *   would not match the saved file.
 * Security/quality: Includes a payload larger than one encoding chunk.
 */
import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { baseName, dataUrl } from '../src/downloads.ts';

describe('dataUrl', () => {
  it('round-trips bytes larger than one chunk', () => {
    const bytes = new Uint8Array(100_000).map((_, i) => (i * 7) % 256);
    const url = dataUrl('application/pdf', bytes);
    assert.ok(url.startsWith('data:application/pdf;base64,'));
    assert.deepEqual(new Uint8Array(Buffer.from(url.split(',')[1] ?? '', 'base64')), bytes);
  });
});

describe('baseName', () => {
  it('handles both separators', () => {
    assert.equal(baseName('/var/data/Downloads/a (1).pdf'), 'a (1).pdf');
    assert.equal(baseName('C:\\Data\\a.pdf'), 'a.pdf');
    assert.equal(baseName('a.pdf'), 'a.pdf');
  });
});

describe('downloadPath', () => {
  it('joins subfolder and file name', async () => {
    const { downloadPath } = await import('../src/settings.ts');
    assert.equal(downloadPath('', 'a.pdf'), 'a.pdf');
    assert.equal(downloadPath('Belege/Cyber', 'a (1).pdf'), 'Belege/Cyber/a (1).pdf');
  });
});
