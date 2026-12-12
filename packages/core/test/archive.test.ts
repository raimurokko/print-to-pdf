/**
 * What: Tests for MHTML and screenshot capture.
 * Why: Both must hand over the browser's bytes unchanged and refuse odd
 *   answers.
 * Security/quality: Uses a fake protocol connection; no browser needed.
 */
import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { captureFullScreenshot, captureMhtml, MAX_SCREENSHOT_HEIGHT } from '../src/archive.ts';

describe('captureMhtml', () => {
  it('returns the snapshot bytes', async () => {
    const bytes = await captureMhtml(async (method, params) => {
      assert.equal(method, 'Page.captureSnapshot');
      assert.deepEqual(params, { format: 'mhtml' });
      return { data: 'MIME-Version: 1.0\r\n' };
    });
    assert.equal(new TextDecoder().decode(bytes), 'MIME-Version: 1.0\r\n');
  });

  it('refuses empty answers and unexpected characters', async () => {
    await assert.rejects(captureMhtml(async () => ({})));
    await assert.rejects(captureMhtml(async () => ({ data: 'x€' })));
  });
});

describe('captureFullScreenshot', () => {
  it('captures the whole page and caps the height', async () => {
    let clip: Record<string, unknown> | undefined;
    const send = async (method: string, params?: Record<string, unknown>) => {
      if (method === 'Page.getLayoutMetrics') return { cssContentSize: { width: 800, height: 50_000 } };
      clip = params?.['clip'] as Record<string, unknown>;
      assert.equal(params?.['captureBeyondViewport'], true);
      return { data: Buffer.from([0x89, 0x50, 0x4e, 0x47]).toString('base64') };
    };
    const shot = await captureFullScreenshot(send);
    assert.equal(shot.cut, true);
    assert.equal(clip?.['height'], MAX_SCREENSHOT_HEIGHT);
    assert.deepEqual([...shot.png], [0x89, 0x50, 0x4e, 0x47]);
  });

  it('refuses an unknown page size', async () => {
    await assert.rejects(captureFullScreenshot(async () => ({ cssContentSize: { width: 0, height: 'x' } })));
  });
});
