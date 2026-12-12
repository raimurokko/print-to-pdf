/**
 * What: Tests for the identifier rules.
 * Why: The rules must find real identifiers, avoid obvious false hits and
 *   always defang network indicators.
 * Security/quality: Includes a long hostile input to show matching stays
 *   fast.
 */
import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { defang, findIdentifiers } from '../src/identifiers.ts';

describe('findIdentifiers', () => {
  it('finds CVE, CWE and ATT&CK IDs', () => {
    const ids = findIdentifiers('Lücke cve-2026-12345 (CWE-079) und CVE-2026-12345; Technik T1059.001, Taktik TA0001, Modell T1000.');
    assert.deepEqual(ids.cve, ['CVE-2026-12345']);
    assert.deepEqual(ids.cwe, ['CWE-79']);
    assert.deepEqual(ids.attack, ['T1059.001', 'TA0001', 'T1000']);
  });

  it('finds hashes but not plain numbers or repeated characters', () => {
    const sha256 = '3a977446ed70b02864ef8cfa3135d8b134c93ef868a4cc0aa5d3c2a74545725b';
    const ids = findIdentifiers(`Hash ${sha256.toUpperCase()} md5 b69e23cd45c8ac71652737ef44e15a34 ${'0'.repeat(32)} ${'1234567890'.repeat(4)} ${sha256}ff`);
    assert.deepEqual(ids.hashes, [sha256, 'b69e23cd45c8ac71652737ef44e15a34']);
  });

  it('finds and defangs IP addresses, also when the source defanged them', () => {
    const ids = findIdentifiers('C2 bei 185.104.194[.]24 und 10.0.0.1. Version 1.2.3.4.5 und 999.1.1.1 nicht. IPv6 2001:db8::1, Zeit 10:30:15.');
    assert.deepEqual(ids.ips, ['185[.]104[.]194[.]24', '10[.]0[.]0[.]1', '2001[:]db8[:][:]1']);
  });

  it('finds domains with common endings or defanged ones, not file names', () => {
    const ids = findIdentifiers('Siehe evil-update.com und hxxps://zoom[.]voyage/x, Datei report.pdf, z.B. hier, Mail an a@b.de, Node.js.');
    assert.deepEqual(ids.domains, ['evil-update[.]com', 'zoom[.]voyage']);
  });

  it('leaves out empty kinds', () => {
    assert.deepEqual(findIdentifiers('Nichts davon hier.'), {});
  });

  it('stays fast on hostile input', () => {
    const start = performance.now();
    findIdentifiers(`${'a.'.repeat(200_000)}x ${'1.'.repeat(100_000)} ${'a:'.repeat(100_000)} ${'f'.repeat(100_000)}`);
    assert.ok(performance.now() - start < 3000);
  });
});

describe('defang', () => {
  it('replaces dots and colons', () => {
    assert.equal(defang('a.b.c'), 'a[.]b[.]c');
    assert.equal(defang('2001:db8::1'), '2001[:]db8[:][:]1');
  });
});
