/**
 * What: Tests for the EU trusted lists: reading and checking the list of
 *   lists, finding a service's status at a time, anchoring a qualified
 *   time-stamp to a listed certificate, caching, and the qualification
 *   record.
 * Why: These parts decide whether a capture may say "qualified time-stamp,
 *   confirmed by the EU trusted list". Every path that must not lead to
 *   that statement is tested.
 * Security/quality: No network: downloads are replaced by a function that
 *   serves the real list of lists (fixture) or fails. The real qualified
 *   time-stamp (fixture) was taken over SHA-256("print-to-pdf probe") from
 *   a public qualified authority.
 */
import './support/ownhome.ts';
import assert from 'node:assert/strict';
import { createHash, X509Certificate } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, it } from 'node:test';
import { readTimeStampResponse } from '@print-to-pdf/core';
import { checkSchema } from '../../core/test/schema-check.ts';
import { qualificationRecord, qualifiedLevel } from '../src/qualification.ts';
import { verifyTimeStamp } from '../src/timestamp.ts';
import { gunzipSync } from 'node:zlib';
import { computedKeyId, countriesOf, followPivots, LOTL_SIGNER_SHA256, LOTL_URL, pivotsAfter, readLotl, readNationalList, statusAt, trustedLists, type Service } from '../src/trustedlist.ts';

const LOTL = new Uint8Array(readFileSync(new URL('./fixtures/eu-lotl-399.xml', import.meta.url)));
const TSR = new Uint8Array(readFileSync(new URL('./fixtures/sectigo-qualified-probe.tsr', import.meta.url)));
const DIGEST = createHash('sha256').update('print-to-pdf probe').digest();
const SCHEMA = JSON.parse(readFileSync(new URL('../../../schema/timestamp-check-v1.schema.json', import.meta.url), 'utf8')) as Record<string, unknown>;
const QTST = 'http://uri.etsi.org/TrstSvc/Svctype/TSA/QTST';
const GRANTED = 'http://uri.etsi.org/TrstSvc/TrustedList/Svcstatus/granted';
const WITHDRAWN = 'http://uri.etsi.org/TrstSvc/TrustedList/Svcstatus/withdrawn';

/** Certificates of the real qualified time-stamp: signer, then CA. */
function stampChain(): Promise<{ chain: X509Certificate[]; genTime: Date }> {
  const token = readTimeStampResponse(TSR);
  const certs = token.certificates.map((d) => new X509Certificate(d));
  const signer = certs.find((c) => !c.ca) as X509Certificate;
  return Promise.resolve({ chain: [signer, ...certs.filter((c) => c !== signer)], genTime: token.genTime });
}

describe('EU list of trusted lists', () => {
  it('checks out with the keys from the Official Journal and lists the national lists', () => {
    const { info, pointers } = readLotl(LOTL);
    assert.equal(info.territory, 'EU');
    assert.equal(info.sequence, 399);
    assert.match(info.signer, /EUROPEAN COMMISSION/u);
    assert.ok(pointers.length >= 30);
    const de = pointers.find((p) => p.territory === 'DE');
    assert.equal(de?.url, 'https://tl.bundesnetzagentur.de/TL-DE.xml');
    assert.ok((de?.keys.length ?? 0) > 0);
    assert.ok(pointers.every((p) => p.url.startsWith('https://')));
  });

  it('is refused when none of its keys is in the Official Journal list', () => {
    assert.throws(() => readLotl(LOTL, {}, ['0'.repeat(64)]), /needs an update/u);
    assert.equal(LOTL_SIGNER_SHA256.length, 6);
  });

  it('is refused as a national list for the wrong country', () => {
    // Signed by the Commission, but the German pointer names other keys.
    const keys = readLotl(LOTL).pointers.find((p) => p.territory === 'DE')?.keys ?? [];
    assert.throws(() => readNationalList(LOTL, { territory: 'DE', url: 'https://example.org/', keys }), /trusted key/u);
    // With the right keys, the territory inside must still match.
    const own = readLotl(LOTL).pointers.find((p) => p.territory === 'UK')?.keys ?? [];
    assert.throws(() => readNationalList(LOTL, { territory: 'UK', url: 'https://example.org/', keys: own }), /The list is for EU, not UK/u);
  });
});

describe('service status at the stamped time', () => {
  it('is "granted" only for a qualified time-stamp service granted at that time', async () => {
    const { chain } = await stampChain();
    const ca = chain[1] as X509Certificate;
    const service = (periods: Service['periods']): Service[] => [{ provider: 'P', name: 'S', certificates: [ca], periods }];
    const granted = service([{ type: QTST, status: GRANTED, from: new Date('2021-05-05T00:00:00Z') }]);
    assert.equal(statusAt(granted, chain, new Date('2026-12-13T00:00:00Z')).outcome, 'granted');
    assert.equal(statusAt(granted, chain, new Date('2020-01-01T00:00:00Z')).outcome, 'not-granted');
    const withdrawn = service([
      { type: QTST, status: WITHDRAWN, from: new Date('2025-01-01T00:00:00Z') },
      { type: QTST, status: GRANTED, from: new Date('2021-05-05T00:00:00Z') },
    ]);
    assert.equal(statusAt(withdrawn, chain, new Date('2024-06-01T00:00:00Z')).outcome, 'granted');
    assert.equal(statusAt(withdrawn, chain, new Date('2026-12-13T00:00:00Z')).outcome, 'not-granted');
    const otherType = service([{ type: 'http://uri.etsi.org/TrstSvc/Svctype/CA/QC', status: GRANTED, from: new Date('2021-05-05T00:00:00Z') }]);
    assert.equal(statusAt(otherType, chain, new Date('2026-12-13T00:00:00Z')).outcome, 'not-granted');
    assert.equal(statusAt(granted, [chain[0] as X509Certificate].slice(0, 0), new Date()).outcome, 'not-listed');
  });

  it('takes the countries from the certificates', async () => {
    assert.deepEqual(countriesOf((await stampChain()).chain), ['ES']);
  });
});

describe('qualified time-stamps anchored to the trusted list', () => {
  it('are refused without the list, with a hint', async () => {
    await assert.rejects(verifyTimeStamp(TSR, DIGEST), /EU trusted lists were not asked/u);
  });

  it('are accepted when the list names the issuing CA, and name it as anchor', async () => {
    const { chain } = await stampChain();
    const result = await verifyTimeStamp(TSR, DIGEST, undefined, () => Promise.resolve({ certificates: [chain[1] as X509Certificate] }));
    assert.match(result.root, /^EU trusted list: .*Sectigo Qualified Time Stamping CA R35/u);
    assert.equal(result.token.qualifiedStatement, true);
    assert.ok(result.anchor?.raw.equals((chain[1] as X509Certificate).raw));
  });

  it('are refused when the list names something else, with the list problem', async () => {
    await assert.rejects(
      verifyTimeStamp(TSR, DIGEST, undefined, () => Promise.resolve({ certificates: [], problem: 'Trusted list ES: HTTP 503' })),
      /Trusted list ES: HTTP 503/u,
    );
  });
});

describe('loading and caching', () => {
  it('reports a national list that cannot be loaded as "unavailable", never as granted', async () => {
    const folder = mkdtempSync(join(tmpdir(), 'tl-'));
    try {
      const fetcher = (url: string): Promise<Uint8Array> => (url === LOTL_URL ? Promise.resolve(LOTL) : Promise.reject(new Error('HTTP 503')));
      const lists = trustedLists({ folder, fetcher });
      const { chain, genTime } = await stampChain();
      const check = await lists.check(chain, genTime);
      assert.equal(check.outcome, 'unavailable');
      assert.match(check.problem ?? '', /Trusted list ES: HTTP 503/u);
      const anchors = await lists.anchors(chain);
      assert.equal(anchors.certificates.length, 0);
    } finally {
      rmSync(folder, { recursive: true, force: true });
    }
  });

  it('uses the cache for a day, then an older copy if the download fails (marked stale)', async () => {
    const folder = mkdtempSync(join(tmpdir(), 'tl-'));
    try {
      let calls = 0;
      const first = trustedLists({ folder, fetcher: () => { calls += 1; return Promise.resolve(LOTL); }, now: () => new Date('2026-12-13T10:00:00Z') });
      const { chain, genTime } = await stampChain();
      assert.equal((await first.check(chain, genTime)).lotl?.stale, false);
      const sameDay = trustedLists({ folder, fetcher: () => Promise.reject(new Error('offline')), now: () => new Date('2026-12-13T20:00:00Z') });
      assert.equal((await sameDay.check(chain, genTime)).lotl?.stale, false);
      const later = trustedLists({ folder, fetcher: (url) => (url === LOTL_URL ? Promise.reject(new Error('offline')) : Promise.reject(new Error('x'))), now: () => new Date('2026-12-16T10:00:00Z') });
      assert.equal((await later.check(chain, genTime)).lotl?.stale, true);
      assert.equal(calls, 2); // the LOTL and the Spanish list, once each
    } finally {
      rmSync(folder, { recursive: true, force: true });
    }
  });

  it('refuses a changed list in the cache', async () => {
    const folder = mkdtempSync(join(tmpdir(), 'tl-'));
    try {
      const forged = new TextEncoder().encode(new TextDecoder().decode(LOTL).replace('https://tl.bundesnetzagentur.de/TL-DE.xml', 'https://evil.example/TL-DE.xml'));
      const lists = trustedLists({ folder, fetcher: () => Promise.resolve(forged) });
      const check = await lists.check((await stampChain()).chain, new Date());
      assert.equal(check.outcome, 'unavailable');
      assert.match(check.problem ?? '', /digest does not match/u);
    } finally {
      rmSync(folder, { recursive: true, force: true });
    }
  });
});

describe('qualification record', () => {
  it('ranks the trusted list above the authority and the user', () => {
    assert.equal(qualifiedLevel({ outcome: 'granted' }, false, false), 'verified-by-trusted-list');
    assert.equal(qualifiedLevel({ outcome: 'not-granted' }, true, true), 'stated-by-authority');
    assert.equal(qualifiedLevel({ outcome: 'unavailable' }, false, true), 'stated-by-user');
    assert.equal(qualifiedLevel(undefined, false, false), 'no');
    // An out-of-date list never counts as verified.
    assert.equal(qualifiedLevel({ outcome: 'list-expired' }, true, false), 'stated-by-authority');
  });

  it('marks a list past its NextUpdate as expired, with fetch and check times', () => {
    const fresh = readLotl(LOTL, { now: new Date('2026-12-13T10:00:00Z'), fetchedAt: '2026-12-13T09:00:00.000Z' }).info;
    assert.equal(fresh.expired, false);
    assert.equal(fresh.nextUpdate, '2027-05-26T11:50:51Z');
    assert.equal(fresh.fetchedAt, '2026-12-13T09:00:00.000Z');
    assert.equal(fresh.checkedAt, '2026-12-13T10:00:00.000Z');
    assert.equal(readLotl(LOTL, { now: new Date('2027-06-01T00:00:00Z') }).info.expired, true);
  });

  it('states the date of the built-in anchor and of its last check', async () => {
    const { genTime } = await stampChain();
    const record = qualificationRecord({ genTime, serial: 'ab', root: 'r', qualifiedStatement: false, authority: 'a' }, { outcome: 'unavailable' }, false, new Date());
    const list = record['trustedList'] as Record<string, unknown>;
    assert.equal(list['anchorPublished'], '2026-04-15');
    assert.match(String(list['anchorCheckedAt']), /^\d{4}-\d{2}-\d{2}$/u);
  });

  it('fits the published schema, with and without a list check', async () => {
    const { chain, genTime } = await stampChain();
    const stamp = { genTime, serial: 'ab', root: 'EU trusted list: X', qualifiedStatement: true, anchor: chain[1] as X509Certificate, authority: 'tsa.example' };
    const full = qualificationRecord(
      stamp,
      {
        outcome: 'granted',
        lotl: { territory: 'EU', sequence: 399, issued: 'x', nextUpdate: 'y', url: LOTL_URL, signer: 'EC', stale: false, fetchedAt: 'z', checkedAt: 'z', expired: false },
        list: { territory: 'ES', sequence: 1, issued: 'x', url: 'https://example.org', signer: 'S', stale: false, checkedAt: 'z', expired: false },
        provider: 'P',
        service: 'S',
        status: GRANTED,
        statusSince: 'x',
      },
      false,
      new Date(),
    );
    assert.deepEqual(checkSchema(full, SCHEMA), []);
    assert.equal(full['qualified'], 'verified-by-trusted-list');
    const { anchor: _anchor, ...withoutAnchor } = stamp;
    assert.deepEqual(checkSchema(qualificationRecord(withoutAnchor, undefined, true, new Date()), SCHEMA), []);
  });
});

/** Keys announced by pivot 341 (the set before the current one). */
const KEYS_341 = [
  'd2064fdd70f6982dcc516b86d9d5c56aea939417c624b2e478c0b29de54f8474',
  'e0a620fbb6747362bb933ac44169d676a553444716cf5f31605f12a22b8396b1',
  '87905c2c9051ce2d45ddbe3822838fa705bf3a3a607364933b8d1f7a701553de',
  'd3238ed284dc478f862c285b005f72e9be61e076d077aec513dac9a2bfb69341',
  '9c012783969247ad302f0584797e1743ed2305ef76bdb7a8311c5fef6387a0ed',
  'df7e29360c34b2b8d6d5f40325c1d4d12c9922cecd33b7407674a74b2b3ca1e5',
  'b63d416744e7098bf9ec2caa596a93bc2468e37f8284ba65ecc061711bcbaa18',
];
const PIVOT_378 = new Uint8Array(gunzipSync(readFileSync(new URL('./fixtures/eu-lotl-pivot-378.xml.gz', import.meta.url))));
const PIVOT_URL_378 = 'https://ec.europa.eu/tools/lotl/eu-lotl-pivot-378.xml';

describe('key changes of the Commission (pivot LOTLs)', () => {
  it('lists only newer pivots at the Commission address, oldest first', () => {
    assert.deepEqual(pivotsAfter(LOTL, 300).map((p) => p.sequence), [335, 341, 378]);
    assert.deepEqual(pivotsAfter(LOTL, 378), []);
  });

  it('walks from the older keys to the keys of the Official Journal', async () => {
    const fetched: string[] = [];
    const walk = await followPivots(LOTL, (url) => (fetched.push(url), url === PIVOT_URL_378 ? Promise.resolve(PIVOT_378) : Promise.reject(new Error('x'))), KEYS_341, 341);
    assert.deepEqual(fetched, [PIVOT_URL_378]);
    assert.deepEqual(walk.pivots, [378]);
    assert.deepEqual([...walk.keys].sort(), [...LOTL_SIGNER_SHA256].sort());
  });

  it('stops at a changed pivot, a pivot signed by other keys or a wrong sequence number', async () => {
    const original = new TextDecoder().decode(PIVOT_378);
    const changed = original.replace('<Name xml:lang="en">European Commission</Name>', '<Name xml:lang="en">European Commissiom</Name>');
    assert.notEqual(changed, original);
    const forged = new TextEncoder().encode(changed);
    await assert.rejects(followPivots(LOTL, () => Promise.resolve(forged), KEYS_341, 341), /digest does not match/u);
    await assert.rejects(followPivots(LOTL, () => Promise.resolve(PIVOT_378), ['0'.repeat(64)], 341), /trusted key/u);
    const renamed = new TextEncoder().encode(new TextDecoder().decode(LOTL).replace('eu-lotl-pivot-378.xml', 'eu-lotl-pivot-390.xml'));
    await assert.rejects(followPivots(renamed, () => Promise.resolve(PIVOT_378), KEYS_341, 341), /another sequence number/u);
  });
});

describe('matching by key identifier', () => {
  it('finds a service the list names only by its key identifier', async () => {
    const { chain } = await stampChain();
    const id = computedKeyId(chain[1] as X509Certificate) as string;
    const services: Service[] = [{ provider: 'P', name: 'S', certificates: [], keyIds: [id], periods: [{ type: QTST, status: GRANTED, from: new Date('2021-01-01T00:00:00Z') }] }];
    assert.equal(statusAt(services, chain, new Date('2026-12-13T00:00:00Z')).outcome, 'granted');
    assert.equal(statusAt([{ ...services[0] as Service, keyIds: ['00'.repeat(20)] }], chain, new Date('2026-12-13T00:00:00Z')).outcome, 'not-listed');
  });
});
