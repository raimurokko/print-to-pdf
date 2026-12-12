/**
 * What: Tests for capture folders (names, manifest, index lines) and markings
 *   (TLP labels, Admiralty Code ratings).
 * Why: Folder names and manifests are how people and programs find and check
 *   captures; markings decide how captures may be shared and trusted.
 * Security/quality: Checks that bad file entries are refused and that a page
 *   title cannot break the one-line-per-capture index.
 */
import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import {
  buildManifest, buildMarking, bundleFileName, bundleFolderName, indexLine, isBundleFolderName, manifestToJson, parseRating, parseTlp,
} from '../src/index.ts';

const SHA = 'a'.repeat(64);
const date = new Date('2026-12-12T09:30:15Z');

describe('bundleFolderName', () => {
  it('puts local date and time first and the marker last', () => {
    assert.equal(bundleFolderName('Jugendherbergen-warnen', date, 60), '2026-12-12_103015_Jugendherbergen-warnen__ptp');
    assert.equal(bundleFolderName('a', date, -300), '2026-12-12_043015_a__ptp');
  });
  it('adds a counter before the marker', () => {
    assert.equal(bundleFolderName('a', date, 60, 2), '2026-12-12_103015_a (2)__ptp');
  });
  it('keeps the name below the file system limit', () => {
    const name = bundleFolderName('ä'.repeat(300), date, 60, 9999);
    assert.ok(new TextEncoder().encode(name).length <= 255);
    assert.ok(name.endsWith('__ptp'));
  });
  it('is recognised, other folders are not', () => {
    assert.equal(isBundleFolderName(bundleFolderName('a', date, 60)), true);
    assert.equal(isBundleFolderName('Belege'), false);
    assert.equal(isBundleFolderName('2026-12-12_103015_a'), false);
  });
});

describe('bundleFileName', () => {
  it('keeps the readable name and adds the role ending', () => {
    assert.equal(bundleFileName('x', 'evidence-pdf'), 'x_pdfa2u.pdf');
    assert.equal(bundleFileName('x', 'evidence-pdf', '2a'), 'x_pdfa2a.pdf');
    assert.equal(bundleFileName('x', 'evidence-pdfa3', '3b'), 'x_pdfa3b.pdf');
    assert.equal(bundleFileName('x', 'evidence-pdfa3'), 'x_pdfa3u.pdf');
    assert.throws(() => bundleFileName('x', 'evidence-pdf', '../a'), TypeError);
    assert.equal(bundleFileName('x', 'article-markdown'), 'x.md');
    assert.equal(bundleFileName('x', 'wacz'), 'x.wacz');
  });
});

describe('buildManifest', () => {
  const id = bundleFolderName('x', date, 60);
  const file = { path: 'x.pdf', sha256: SHA, sizeBytes: 10, mediaType: 'application/pdf', role: 'evidence-pdf' as const };
  it('lists files with checksums and is frozen', () => {
    const m = buildManifest({ id, createdAt: date, offsetMinutes: 60, tlp: 'TLP:CLEAR', files: [file] });
    assert.equal('privateViewCapture' in m, false);
    assert.equal(buildManifest({ id, createdAt: date, offsetMinutes: 60, tlp: 'TLP:CLEAR', files: [file], privateViewCapture: true }).privateViewCapture, true);
    assert.equal(m.schema, 'print-to-pdf/bundle');
    assert.equal(m.createdAt, '2026-12-12T10:30:15+01:00');
    assert.equal(m.files.length, 1);
    assert.ok(Object.isFrozen(m) && Object.isFrozen(m.files));
    assert.deepEqual(JSON.parse(manifestToJson(m)), JSON.parse(JSON.stringify(m)));
  });
  it('refuses bad entries', () => {
    const make = (files: (typeof file)[], folder = id) => () => buildManifest({ id: folder, createdAt: date, offsetMinutes: 60, tlp: 'TLP:CLEAR', files });
    assert.throws(make([file, { ...file, path: 'X.PDF' }]), /Duplicate/);
    assert.throws(make([{ ...file, path: '../x.pdf' }]), TypeError);
    assert.throws(make([{ ...file, path: 'a\nb' }]), TypeError);
    assert.throws(make([{ ...file, sha256: 'xyz' }]), TypeError);
    assert.throws(make([{ ...file, sizeBytes: -1 }]), TypeError);
    assert.throws(make([file], 'Belege'), TypeError);
  });
});

describe('indexLine', () => {
  it('writes exactly one line, even for titles with line breaks', () => {
    const line = indexLine({ id: 'x__ptp', retrievedAt: 't', url: 'https://e.com', title: 'a\nb\u2028c', tlp: 'TLP:CLEAR' });
    assert.equal(line.split('\n').length, 2);
    assert.equal(JSON.parse(line).title, 'a\nb\u2028c');
  });
});

describe('markings', () => {
  it('reads TLP labels as people type them', () => {
    assert.equal(parseTlp('amber'), 'TLP:AMBER');
    assert.equal(parseTlp('TLP:AMBER+STRICT'), 'TLP:AMBER+STRICT');
    assert.equal(parseTlp(' white '), 'TLP:CLEAR');
    assert.equal(parseTlp('green'), 'TLP:GREEN');
    assert.equal(parseTlp('orange'), undefined);
  });
  it('reads Admiralty ratings', () => {
    assert.deepEqual(parseRating('b2'), { sourceReliability: 'B', informationCredibility: 2, assessedBy: 'human' });
    assert.deepEqual(parseRating('F/6')?.informationCredibility, 6);
    assert.equal(parseRating('G1'), undefined);
    assert.equal(parseRating('A7'), undefined);
  });
  it('defaults to TLP:CLEAR, F6 and untrusted content', () => {
    const m = buildMarking();
    assert.equal(m.tlp, 'TLP:CLEAR');
    assert.equal(m.rating.sourceReliability, 'F');
    assert.equal(m.contentTrust, 'untrusted-external');
    assert.throws(() => buildMarking({ tlp: 'TLP:PURPLE' as never }), TypeError);
  });
});
