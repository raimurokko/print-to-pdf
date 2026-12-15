/**
 * What: Fixed identifiers for exports to other formats (STIX 2.1,
 *   FollowTheMoney, CASE/UCO, MISP): this tool's own UUIDv5 namespace, the
 *   fixed identifier of its STIX extension definition, and the rule that
 *   turns a stable key into an object identifier.
 * Why: Platforms such as OpenCTI and MISP merge objects by identifier. If
 *   the same capture got a new identifier with every export or every
 *   version of this tool, each import would create duplicates. Deriving
 *   identifiers by UUIDv5 from a fixed namespace and a fixed key gives the
 *   same identifier every time, on every computer, without storing it.
 * Security/quality: The constants below must never change; the tests pin
 *   them and a set of derived values. Keys are built only from identifiers
 *   that are already fixed and carry no content (capture and case UUIDs,
 *   SHA-256 values, sequence numbers), never from titles or addresses: those
 *   could change, and a UUIDv5 does not hide its input from anyone who can
 *   guess it. STIX cyber observables (url, file, domain-name …) keep the
 *   namespace and rules of the STIX specification itself, so they match
 *   objects made by other tools; this namespace is for our own objects.
 *   Pure functions apart from Web Crypto; no I/O.
 */

/**
 * This tool's UUIDv5 namespace for all export identifiers. Chosen once at
 * random (UUIDv4); fixed for good.
 */
export const EXPORT_NAMESPACE = '6e4ede4f-b7ec-4bb6-8a4f-193fe70f159a';

/**
 * Identifier of this tool's STIX 2.1 extension definition (a property
 * extension that carries capture facts such as the manifest checksum and
 * time-stamps). Chosen once at random; fixed for good, because readers find
 * the extension by this identifier.
 */
export const STIX_EXTENSION_DEFINITION_ID = 'extension-definition--20ccee7d-ba57-4615-a80c-d76ed1e825b0';

/** Export formats that use identifiers from this namespace. */
export const EXPORT_FORMATS = ['stix', 'ftm', 'case', 'misp'] as const;
/** One export format. */
export type ExportFormat = (typeof EXPORT_FORMATS)[number];

/** A UUID in its usual lower-case text form. */
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/u;
/** Object type names as the formats write them (report, Document, InvestigativeAction). */
const OBJECT_TYPE = /^[A-Za-z][A-Za-z0-9-]{0,63}$/u;
/**
 * One part of a key: a UUID, a SHA-256 value or a small whole number. Other
 * text is refused so that no title or address can end up in a key.
 */
const KEY_PART = /^(?:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|[0-9a-f]{64}|0|[1-9][0-9]{0,15})$/u;

/**
 * What: Turns a UUID's text form into its 16 bytes.
 * Why: UUIDv5 hashes the namespace as bytes, not as text.
 * Security/quality: Refuses anything but a lower-case UUID.
 */
function uuidBytes(uuid: string): Uint8Array {
  if (!UUID.test(uuid)) throw new TypeError('namespace must be a lower-case UUID');
  const hex = uuid.replace(/-/gu, '');
  const out = new Uint8Array(16);
  for (let i = 0; i < 16; i += 1) out[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}

/**
 * What: Computes a name-based UUID, version 5 (RFC 9562, section 5.5).
 * Why: The standard way to get the same UUID from the same name; other
 *   tools (for example the STIX libraries) compute the same value.
 * Security/quality: SHA-1 is used here only as the standard prescribes, to
 *   spread names over the UUID space; it protects nothing. The result is
 *   checked against published test values in the tests.
 */
export async function uuidV5(namespace: string, name: string): Promise<string> {
  const ns = uuidBytes(namespace);
  const text = new TextEncoder().encode(name);
  const input = new Uint8Array(ns.length + text.length);
  input.set(ns, 0);
  input.set(text, ns.length);
  const hash = new Uint8Array(await globalThis.crypto.subtle.digest('SHA-1', input));
  const b = hash.slice(0, 16);
  b[6] = ((b[6] as number) & 0x0f) | 0x50;
  b[8] = ((b[8] as number) & 0x3f) | 0x80;
  const hex = [...b].map((x) => x.toString(16).padStart(2, '0')).join('');
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}

/**
 * What: The name hashed for an export object: "<format>/<objectType>/<key
 *   parts joined by '/'>", for example
 *   "stix/report/0b6c…" or "case/InvestigativeAction/0b6c…/3".
 * Why: Format and object type are part of the name, so the report and the
 *   observed-data made from the same capture get different identifiers,
 *   while the same object always gets the same one.
 * Security/quality: Every part is checked (see KEY_PART); a wrong part
 *   throws instead of producing an identifier that could clash later.
 */
export function exportName(format: ExportFormat, objectType: string, key: readonly string[]): string {
  if (!EXPORT_FORMATS.includes(format)) throw new TypeError('unknown export format');
  if (!OBJECT_TYPE.test(objectType)) throw new TypeError('objectType must be a plain type name');
  if (key.length === 0) throw new TypeError('the key needs at least one part');
  for (const part of key) {
    if (!KEY_PART.test(part)) throw new TypeError('key parts must be UUIDs, SHA-256 values or whole numbers');
  }
  return `${format}/${objectType}/${key.join('/')}`;
}

/**
 * What: The fixed UUID of one export object.
 * Why: Entry point for all exporters; see the module comment.
 * Security/quality: Pure; same input, same output, on every computer and in
 *   every version of this tool.
 */
export async function exportUuid(format: ExportFormat, objectType: string, key: readonly string[]): Promise<string> {
  return uuidV5(EXPORT_NAMESPACE, exportName(format, objectType, key));
}

/**
 * What: A STIX 2.1 identifier ("<type>--<uuid>") for one of our own STIX
 *   objects (report, observed-data, grouping, note …).
 * Why: STIX identifiers carry the object type in front of the UUID.
 * Security/quality: For STIX cyber observables use the rules of the STIX
 *   specification instead (see the module comment); this function refuses
 *   no type, so exporters must choose correctly.
 */
export async function stixId(objectType: string, key: readonly string[]): Promise<string> {
  return `${objectType}--${await exportUuid('stix', objectType, key)}`;
}
