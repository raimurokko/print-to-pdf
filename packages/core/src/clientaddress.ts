/**
 * What: Removes the user's own network address (IP) from a page address
 *   before it is shown in the evidence.
 * Why: Some sites, mostly bot checks, forward the browser to an address that
 *   contains the visitor's IP address (for example "?request_ip=…"). Printed
 *   in the PDF header, the file name and the JSON record, it would reveal who
 *   made the capture and from where to everyone the evidence is passed to.
 * Security/quality: Privacy protection. Only query values are changed, and
 *   only if the parameter name says "IP" or the value is an IP address; the
 *   rest of the address stays exactly as the browser had it. The record says
 *   that something was removed, so the change is never silent.
 */

/** Parameter names that carry a client's network address. */
const IP_NAME = /^(ip|ipaddr|ip_?address|addr|remote_?addr|remote_?ip|client_?ip|user_?ip|request_?ip|visitor_?ip|real_?ip|x[-_]?forwarded[-_]?for)$/iu;

/** An IPv4 address, standing alone within the value. */
const IPV4 = /(^|[^\d.])((25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(25[0-5]|2[0-4]\d|1?\d?\d)(?![\d.])/u;

/** An IPv6 address (at least three groups with "::" or seven colons). */
const IPV6 = /(^|[^0-9a-f:])(([0-9a-f]{1,4}:){7}[0-9a-f]{1,4}|([0-9a-f]{1,4}:){1,6}:([0-9a-f]{1,4}:?){1,6})(?![0-9a-f:])/iu;

/** Marker put in place of a removed value. */
export const REDACTED_ADDRESS = 'REDACTED-IP';

/**
 * What: Returns the address with client IP values replaced.
 * Why: See the module comment.
 * Security/quality: Never throws; an unparsable address is returned as it
 *   is (callers only pass addresses the browser has already accepted).
 */
export function redactClientAddress(url: string): { url: string; changed: boolean } {
  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    return { url, changed: false };
  }
  let changed = false;
  for (const [name, value] of [...parsed.searchParams.entries()]) {
    if (value === REDACTED_ADDRESS) continue;
    if ((IP_NAME.test(name) && value !== '') || IPV4.test(value) || IPV6.test(value)) {
      parsed.searchParams.set(name, REDACTED_ADDRESS);
      changed = true;
    }
  }
  return changed ? { url: parsed.href, changed } : { url, changed };
}
