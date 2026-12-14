/**
 * What: The private record of a capture (<id>_private.json next to the
 *   folder): who captured on which computer, with which network settings,
 *   plus a random salt. Only its SHA-256 goes into the manifest.
 * Why: The Berkeley Protocol expects collector name, collector IP and
 *   environment. Putting them into the capture would endanger the person
 *   when the capture is handed over. Sealing them – a salted hash in the
 *   time-stamped manifest, the file itself kept apart – keeps both: the
 *   capture can be shared safely, and the private record can later be shown
 *   to a court and proven unchanged.
 * Security/quality: Written only when asked for (--private-record), with
 *   file mode 0600, never inside the capture folder. The 32-byte random salt
 *   makes the hash impossible to guess even for short values such as an
 *   IPv4 address. The public IP is never looked up (no new network target);
 *   it is stored only if the user gives it.
 */
import { randomBytes } from 'node:crypto';
import { getServers } from 'node:dns';
import { hostname, networkInterfaces, platform, release, userInfo } from 'node:os';
import { formatIsoWithOffset, localOffsetMinutes, TOOL_NAME, TOOL_VERSION } from '@print-to-pdf/core';

export const PRIVATE_RECORD_SCHEMA = 'print-to-pdf/private-record';

/** What the user may add by hand. */
export interface PrivateInput {
  readonly collectorName?: string;
  readonly collectorIp?: string;
  readonly outDir: string;
  /** The proxy the capture went through (address and port), if any. */
  readonly proxy?: string;
}

/** Local addresses of the network interfaces (no loopback). */
function localAddresses(): string[] {
  const out: string[] = [];
  for (const list of Object.values(networkInterfaces())) {
    for (const a of list ?? []) if (!a.internal) out.push(a.address);
  }
  return out;
}

/**
 * What: Builds the private record as JSON bytes.
 * Why: See the module comment.
 * Security/quality: Each value is read defensively; a missing value is
 *   left out, never guessed.
 */
export function buildPrivateRecord(id: string, captureId: string, input: PrivateInput, now: Date = new Date()): Uint8Array {
  let user = '';
  try {
    user = userInfo().username;
  } catch {
    user = '';
  }
  const record = {
    schema: PRIVATE_RECORD_SCHEMA,
    schemaVersion: 1,
    note: 'Private record of the person capturing. Keep it apart from the capture; its SHA-256 is in manifest.json (privateRecord) and time-stamped.',
    id,
    captureId,
    createdAt: formatIsoWithOffset(now, localOffsetMinutes(now)),
    tool: `${TOOL_NAME} ${TOOL_VERSION}`,
    salt: randomBytes(32).toString('base64'),
    collector: {
      ...(input.collectorName === undefined ? {} : { name: input.collectorName }),
      ...(input.collectorIp === undefined ? {} : { ipAddress: input.collectorIp }),
    },
    computer: { hostname: hostname(), user, os: `${platform()} ${release()}` },
    outDir: input.outDir,
    network: { localAddresses: localAddresses(), dnsServers: getServers(), ...(input.proxy === undefined ? {} : { proxy: input.proxy }) },
    timeZone: Intl.DateTimeFormat().resolvedOptions().timeZone,
  };
  return new TextEncoder().encode(`${JSON.stringify(record, null, 2)}\n`);
}
