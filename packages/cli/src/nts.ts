/**
 * What: A small client for Network Time Security (NTS, RFC 8915) and, as a
 *   fallback, plain NTP (RFC 5905). It measures how far the computer clock is
 *   from a reference time server.
 * Why: The retrieval time of a capture should come from a reliable clock,
 *   such as the national time of Germany's metrology institute (PTB). NTS
 *   protects the answer, so nobody on the way can shift the time unnoticed.
 * Security/quality: The key exchange runs over TLS 1.3 with full certificate
 *   and host name checks. Every NTP answer must echo our random request id
 *   and transmit time and carry a valid AES-SIV tag made with the key from
 *   the exchange; anything else is refused. Our transmit time is random, so
 *   requests do not reveal the computer clock. Sockets are always closed and
 *   every step has a time limit. Plain NTP is not protected; results from it
 *   are marked as such.
 */
import { createCipheriv, createDecipheriv, randomBytes, type CipherGCM, type DecipherGCM } from 'node:crypto';
import { createSocket } from 'node:dgram';
import { connect } from 'node:tls';

/** NTS-KE record types (RFC 8915, section 4). */
const REC = { end: 0, nextProtocol: 1, error: 2, warning: 3, aead: 4, cookie: 5, server: 6, port: 7 } as const;
/** NTP extension field types used by NTS (RFC 8915, section 5). */
const EXT = { uniqueId: 0x0104, cookie: 0x0204, authenticator: 0x0404 } as const;
/** AEAD_AES_SIV_CMAC_256, the algorithm every NTS server supports. */
const AEAD_AES_SIV_CMAC_256 = 15;
/** Seconds between 1900 (NTP era) and 1970 (Unix). */
const NTP_UNIX_OFFSET = 2_208_988_800;
const NTS_KE_PORT = 4460;
const NTP_PORT = 123;

/** What the key exchange hands over for the NTP step. */
export interface NtsSession {
  readonly c2s: Buffer;
  readonly s2c: Buffer;
  readonly cookies: Buffer[];
  readonly host: string;
  readonly port: number;
}

/** One measurement: computer clock minus server time, and round trip. */
export interface Measurement {
  readonly offsetMs: number;
  readonly roundTripMs: number;
}

/**
 * What: Encodes one NTS-KE record.
 * Why: The request is three short records.
 * Security/quality: The critical bit is set where RFC 8915 requires it.
 */
function record(type: number, body: Buffer, critical = true): Buffer {
  const head = Buffer.alloc(4);
  head.writeUInt16BE((critical ? 0x8000 : 0) | type, 0);
  head.writeUInt16BE(body.length, 2);
  return Buffer.concat([head, body]);
}

/**
 * What: The NTS-KE request: NTPv4, AES-SIV-CMAC-256, end of message.
 * Why: Fixed content, the same for every server.
 * Security/quality: Asks for nothing else, so the server learns nothing.
 */
export function keRequest(): Buffer {
  const u16 = (v: number) => {
    const b = Buffer.alloc(2);
    b.writeUInt16BE(v);
    return b;
  };
  return Buffer.concat([record(REC.nextProtocol, u16(0)), record(REC.aead, u16(AEAD_AES_SIV_CMAC_256)), record(REC.end, Buffer.alloc(0))]);
}

/**
 * What: Reads the server's NTS-KE answer.
 * Why: Collects cookies and an optional other NTP host and port.
 * Security/quality: Refuses errors, a wrong protocol or algorithm, unknown
 *   critical records, missing cookies and a missing end record.
 */
export function parseKeResponse(data: Buffer, defaultHost: string): Omit<NtsSession, 'c2s' | 's2c'> {
  let offset = 0;
  let protocolOk = false;
  let aeadOk = false;
  let ended = false;
  let host = defaultHost;
  let port = NTP_PORT;
  const cookies: Buffer[] = [];
  while (offset + 4 <= data.length && !ended) {
    const head = data.readUInt16BE(offset);
    const type = head & 0x7fff;
    const length = data.readUInt16BE(offset + 2);
    const body = data.subarray(offset + 4, offset + 4 + length);
    if (body.length !== length) throw new Error('NTS-KE: record cut short');
    offset += 4 + length;
    switch (type) {
      case REC.end: ended = true; break;
      case REC.nextProtocol: protocolOk = length === 2 && body.readUInt16BE(0) === 0; break;
      case REC.aead: aeadOk = length === 2 && body.readUInt16BE(0) === AEAD_AES_SIV_CMAC_256; break;
      case REC.cookie: if (length > 0 && length <= 1024) cookies.push(Buffer.from(body)); break;
      case REC.server: host = body.toString('ascii'); break;
      case REC.port: if (length === 2) port = body.readUInt16BE(0); break;
      case REC.error: throw new Error(`NTS-KE: server error ${length >= 2 ? body.readUInt16BE(0) : ''}`);
      case REC.warning: throw new Error('NTS-KE: server warning');
      default: if (head & 0x8000) throw new Error(`NTS-KE: unknown critical record ${type}`);
    }
  }
  if (!ended) throw new Error('NTS-KE: no end of message');
  if (!protocolOk || !aeadOk) throw new Error('NTS-KE: server does not offer NTPv4 with AES-SIV');
  if (cookies.length === 0) throw new Error('NTS-KE: no cookies');
  if (!/^[A-Za-z0-9.-]{1,253}$|^[0-9a-fA-F:]{2,39}$/u.test(host)) throw new Error('NTS-KE: bad server name');
  return { cookies, host, port };
}

/**
 * What: Runs the NTS key exchange with one server.
 * Why: Gives the keys and cookies for the protected NTP request.
 * Security/quality: TLS 1.3 only, ALPN "ntske/1", certificate and host name
 *   checked by Node; the keys come from the TLS exporter, never the wire.
 */
export function keyExchange(host: string, timeoutMs: number, port = NTS_KE_PORT): Promise<NtsSession> {
  return new Promise((resolve, reject) => {
    const socket = connect({ host, port, servername: host, ALPNProtocols: ['ntske/1'], minVersion: 'TLSv1.3' });
    const chunks: Buffer[] = [];
    let size = 0;
    const timer = setTimeout(() => socket.destroy(new Error('NTS-KE: no answer in time')), timeoutMs);
    socket.on('secureConnect', () => {
      if (socket.alpnProtocol !== 'ntske/1') socket.destroy(new Error('NTS-KE: server does not speak NTS'));
      else socket.write(keRequest());
    });
    socket.on('data', (chunk: Buffer) => {
      size += chunk.length;
      if (size > 65536) socket.destroy(new Error('NTS-KE: answer too large'));
      else chunks.push(chunk);
    });
    socket.on('error', (error) => {
      clearTimeout(timer);
      reject(error);
    });
    socket.on('end', () => {
      clearTimeout(timer);
      try {
        const parsed = parseKeResponse(Buffer.concat(chunks), host);
        const context = (direction: number) => Buffer.from([0, 0, 0, AEAD_AES_SIV_CMAC_256, direction]);
        const c2s = socket.exportKeyingMaterial(32, 'EXPORTER-network-time-security', context(0));
        const s2c = socket.exportKeyingMaterial(32, 'EXPORTER-network-time-security', context(1));
        resolve({ ...parsed, c2s, s2c });
      } catch (error) {
        reject(error);
      } finally {
        socket.destroy();
      }
    });
  });
}

/**
 * What: Encodes one NTP extension field, padded to four bytes.
 * Why: NTS data travels in extension fields.
 * Security/quality: Length always includes the four-byte header.
 */
function extension(type: number, body: Buffer): Buffer {
  const padded = Buffer.alloc(Math.ceil(body.length / 4) * 4);
  body.copy(padded);
  const head = Buffer.alloc(4);
  head.writeUInt16BE(type, 0);
  head.writeUInt16BE(4 + padded.length, 2);
  return Buffer.concat([head, padded]);
}

/**
 * What: The 48-byte NTP client header with a random transmit time.
 * Why: The server copies our transmit time back, which ties the answer to
 *   the request; a random value hides the computer clock.
 * Security/quality: Version 4, client mode, everything else zero.
 */
function ntpHeader(transmit: Buffer): Buffer {
  const header = Buffer.alloc(48);
  header[0] = (4 << 3) | 3;
  transmit.copy(header, 40);
  return header;
}

/**
 * What: Builds an NTS-protected NTP request.
 * Why: Carries a request id, one cookie and the authenticator.
 * Security/quality: The tag covers header and all fields before it
 *   (AES-SIV-CMAC-256 with the client-to-server key).
 */
export function buildNtsRequest(c2s: Buffer, cookie: Buffer, uniqueId: Buffer, transmit: Buffer, nonce: Buffer): Buffer {
  const signed = Buffer.concat([ntpHeader(transmit), extension(EXT.uniqueId, uniqueId), extension(EXT.cookie, cookie)]);
  // Node's type list has no SIV entry; the AEAD calls match the GCM interface.
  const cipher = createCipheriv('aes-128-siv', c2s, null) as unknown as CipherGCM;
  cipher.setAAD(signed);
  cipher.setAAD(nonce);
  // Node needs one update call even when, as here, nothing is encrypted.
  cipher.update(Buffer.alloc(0));
  cipher.final();
  const ciphertext = cipher.getAuthTag();
  const lengths = Buffer.alloc(4);
  lengths.writeUInt16BE(nonce.length, 0);
  lengths.writeUInt16BE(ciphertext.length, 2);
  return Buffer.concat([signed, extension(EXT.authenticator, Buffer.concat([lengths, nonce, ciphertext]))]);
}

/**
 * What: Converts a 64-bit NTP timestamp to Unix milliseconds.
 * Why: Server receive and transmit times come in NTP format.
 * Security/quality: Handles the 2036 era change by picking the era closest
 *   to the computer clock.
 */
export function ntpToMs(packet: Buffer, offset: number, nearMs = Date.now()): number {
  const seconds = packet.readUInt32BE(offset);
  const fraction = packet.readUInt32BE(offset + 4);
  let unix = seconds - NTP_UNIX_OFFSET;
  const era = 2 ** 32;
  while (unix * 1000 < nearMs - (era / 2) * 1000) unix += era;
  return unix * 1000 + (fraction * 1000) / era;
}

/**
 * What: Checks the fixed part of an NTP answer.
 * Why: Shared by the NTS and plain NTP paths.
 * Security/quality: Refuses wrong mode, "kiss of death" (stratum 0),
 *   unsynchronised servers and answers to other requests.
 */
function checkHeader(packet: Buffer, transmit: Buffer): void {
  if (packet.length < 48) throw new Error('NTP: answer too short');
  const first = packet[0] as number;
  if ((first & 0x07) !== 4) throw new Error('NTP: not a server answer');
  if (first >> 6 === 3) throw new Error('NTP: server clock not synchronised');
  if (packet[1] === 0 || (packet[1] as number) > 15) throw new Error('NTP: server refused or not synchronised');
  if (!packet.subarray(24, 32).equals(transmit)) throw new Error('NTP: answer belongs to another request');
}

/**
 * What: Checks an NTS-protected answer.
 * Why: Only an answer with our request id and a valid tag from the server
 *   key may be used.
 * Security/quality: Fields after the authenticator are not covered by the
 *   tag and are ignored. A bad tag throws inside the decipher.
 */
export function checkNtsResponse(packet: Buffer, s2c: Buffer, uniqueId: Buffer, transmit: Buffer): void {
  checkHeader(packet, transmit);
  let offset = 48;
  let idOk = false;
  while (offset + 4 <= packet.length) {
    const type = packet.readUInt16BE(offset);
    const length = packet.readUInt16BE(offset + 2);
    if (length < 4 || length % 4 !== 0 || offset + length > packet.length) throw new Error('NTS: bad extension field');
    const body = packet.subarray(offset + 4, offset + length);
    if (type === EXT.uniqueId) idOk = body.subarray(0, uniqueId.length).equals(uniqueId);
    if (type === EXT.authenticator) {
      if (!idOk) throw new Error('NTS: answer belongs to another request');
      const nonceLength = body.readUInt16BE(0);
      const cipherLength = body.readUInt16BE(2);
      const nonceEnd = 4 + Math.ceil(nonceLength / 4) * 4;
      const nonce = body.subarray(4, 4 + nonceLength);
      const ciphertext = body.subarray(nonceEnd, nonceEnd + cipherLength);
      if (nonce.length !== nonceLength || ciphertext.length !== cipherLength || cipherLength < 16) throw new Error('NTS: bad authenticator');
      const decipher = createDecipheriv('aes-128-siv', s2c, null) as unknown as DecipherGCM;
      decipher.setAAD(packet.subarray(0, offset));
      decipher.setAAD(nonce);
      decipher.setAuthTag(ciphertext.subarray(0, 16));
      decipher.update(ciphertext.subarray(16));
      decipher.final();
      return;
    }
    offset += length;
  }
  throw new Error('NTS: answer is not protected');
}

/**
 * What: Sends one UDP packet and waits for one answer.
 * Why: NTP is a single request and answer.
 * Security/quality: The socket is "connected", so only the server's address
 *   is accepted; it is closed on every path.
 */
function exchange(host: string, port: number, packet: Buffer, timeoutMs: number): Promise<{ answer: Buffer; sentAt: number; sentPerf: number; gotPerf: number }> {
  return new Promise((resolve, reject) => {
    const socket = createSocket(host.includes(':') ? 'udp6' : 'udp4');
    const timer = setTimeout(() => finish(new Error('NTP: no answer in time')), timeoutMs);
    let sentAt = 0;
    let sentPerf = 0;
    let done = false;
    const finish = (error: Error | undefined, answer?: Buffer, gotPerf = 0) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      socket.close();
      if (error !== undefined || answer === undefined) reject(error ?? new Error('NTP: no answer'));
      else resolve({ answer, sentAt, sentPerf, gotPerf });
    };
    socket.on('error', (error) => finish(error));
    socket.on('message', (answer) => finish(undefined, answer, performance.now()));
    // The callback also runs when the name cannot be resolved; it then gets
    // the error, and sending must not be tried.
    socket.connect(port, host, (error?: Error) => {
      if (error) {
        finish(error);
        return;
      }
      sentAt = Date.now();
      sentPerf = performance.now();
      socket.send(packet, (sendError) => {
        if (sendError) finish(sendError);
      });
    });
  });
}

/**
 * What: Turns the four NTP times into offset and round trip.
 * Why: Standard NTP calculation (RFC 5905, section 8).
 * Security/quality: The computer's own times use a monotonic clock for the
 *   round trip, so a clock jump during the request cannot distort it.
 */
function measure(answer: Buffer, sentAt: number, sentPerf: number, gotPerf: number): Measurement {
  const t1 = sentAt;
  const t4 = sentAt + (gotPerf - sentPerf);
  const t2 = ntpToMs(answer, 32, sentAt);
  const t3 = ntpToMs(answer, 40, sentAt);
  const serverMinusLocal = (t2 - t1 + (t3 - t4)) / 2;
  return { offsetMs: -serverMinusLocal, roundTripMs: Math.max(0, t4 - t1 - (t3 - t2)) };
}

/**
 * What: One NTS-protected measurement with a fresh key exchange.
 * Why: The usual path. Several cookies come back, so a few measurements are
 *   taken and the one with the shortest round trip is kept (most accurate).
 * Security/quality: Each request uses its own cookie, id and nonce.
 */
export async function ntsMeasure(host: string, timeoutMs: number, samples = 3): Promise<Measurement> {
  const session = await keyExchange(host, timeoutMs);
  let best: Measurement | undefined;
  let lastError: unknown;
  for (const cookie of session.cookies.slice(0, samples)) {
    const uniqueId = randomBytes(32);
    const transmit = randomBytes(8);
    const request = buildNtsRequest(session.c2s, cookie, uniqueId, transmit, randomBytes(16));
    try {
      const { answer, sentAt, sentPerf, gotPerf } = await exchange(session.host, session.port, request, timeoutMs);
      checkNtsResponse(answer, session.s2c, uniqueId, transmit);
      const m = measure(answer, sentAt, sentPerf, gotPerf);
      if (best === undefined || m.roundTripMs < best.roundTripMs) best = m;
    } catch (error) {
      lastError = error;
    }
  }
  if (best === undefined) throw lastError instanceof Error ? lastError : new Error('NTS: no answer');
  return best;
}

/**
 * What: One plain, unprotected NTP measurement.
 * Why: Fallback when NTS is blocked (for example by a firewall on port
 *   4460); still better than the computer clock alone.
 * Security/quality: Same checks as NTS except the tag; the caller records
 *   that the result is unprotected.
 */
export async function ntpMeasure(host: string, timeoutMs: number): Promise<Measurement> {
  const transmit = randomBytes(8);
  const { answer, sentAt, sentPerf, gotPerf } = await exchange(host, NTP_PORT, ntpHeader(transmit), timeoutMs);
  checkHeader(answer, transmit);
  return measure(answer, sentAt, sentPerf, gotPerf);
}
