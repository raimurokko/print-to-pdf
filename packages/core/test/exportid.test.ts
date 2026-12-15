/**
 * What: Tests for the fixed export identifiers (UUIDv5).
 * Why: These values must never change: platforms merge imported objects by
 *   identifier, so a change would create duplicates everywhere. The tests
 *   pin the constants and derived values computed independently with
 *   another UUID implementation.
 * Security/quality: Also checks that keys made from free text (titles,
 *   addresses) are refused.
 */
import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { EXPORT_NAMESPACE, exportName, exportUuid, STIX_EXTENSION_DEFINITION_ID, stixId, uuidV5 } from '../src/index.ts';

const CAPTURE = '0b6c1f0e-2d3a-4c5b-9e8f-7a6b5c4d3e2f';

describe('export identifiers', () => {
  it('computes UUIDv5 as RFC 9562 shows it', async () => {
    // RFC 9562, appendix A.4: DNS namespace and "www.example.com".
    assert.equal(await uuidV5('6ba7b810-9dad-11d1-80b4-00c04fd430c8', 'www.example.com'), '2ed6657d-e927-568b-95e1-2665a8aea6a2');
  });

  it('keeps namespace and extension identifier fixed for good', () => {
    assert.equal(EXPORT_NAMESPACE, '6e4ede4f-b7ec-4bb6-8a4f-193fe70f159a');
    assert.equal(STIX_EXTENSION_DEFINITION_ID, 'extension-definition--20ccee7d-ba57-4615-a80c-d76ed1e825b0');
  });

  it('derives the same identifiers as an independent implementation', async () => {
    assert.equal(await stixId('report', [CAPTURE]), 'report--b8c26695-f36d-5be8-9dcd-9fa66b5133a6');
    assert.equal(await exportUuid('ftm', 'Document', [CAPTURE]), 'dfdbfce0-9fff-5fc8-bd85-f0277473672a');
    assert.equal(await exportUuid('case', 'InvestigativeAction', [CAPTURE, '3']), '2faea0c5-4c5c-5da2-b20b-166142f7629d');
  });

  it('gives different objects of one capture different identifiers', async () => {
    const a = await stixId('report', [CAPTURE]);
    const b = await stixId('observed-data', [CAPTURE]);
    assert.notEqual(a.split('--')[1], b.split('--')[1]);
  });

  it('refuses keys made from free text and unknown formats', () => {
    assert.equal(exportName('misp', 'event', [CAPTURE, 'a'.repeat(64), '0']), `misp/event/${CAPTURE}/${'a'.repeat(64)}/0`);
    for (const key of [['https://example.org/'], ['Some title'], [], [CAPTURE.toUpperCase()], ['01']]) {
      assert.throws(() => exportName('stix', 'report', key), TypeError);
    }
    assert.throws(() => exportName('stix', 'a/b', [CAPTURE]), TypeError);
    assert.throws(() => exportName('csv' as never, 'row', [CAPTURE]), TypeError);
  });
});
