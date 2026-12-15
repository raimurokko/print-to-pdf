/**
 * What: A small SOCKS5 server for tests (RFC 1928, CONNECT without log-in).
 *   It records every request with its address type and hands the
 *   connection to a target chosen by the test.
 * Why: The proxy tests must show what reaches the proxy (names, not
 *   addresses) and that nothing goes anywhere else, without Tor installed.
 * Security/quality: Listens on 127.0.0.1 only, on a free port; connects
 *   only to targets the test maps (normally local test servers). A name the
 *   test does not map is refused with "host unreachable", as a real proxy
 *   would.
 */
import { createServer, connect, type Socket } from 'node:net';
import type { AddressInfo } from 'node:net';

/** One CONNECT request as the proxy saw it. */
export interface SocksRequest {
  /** 1 = IPv4, 3 = name, 4 = IPv6. */
  readonly addressType: number;
  readonly host: string;
  readonly port: number;
}

/** A running test proxy. */
export interface TestProxy {
  readonly port: number;
  readonly requests: SocksRequest[];
  close(): Promise<void>;
}

/** Reads bytes from a socket until `need` says the message is complete. */
function reader(socket: Socket): (need: (have: Buffer) => number | undefined) => Promise<Buffer> {
  let buffered = Buffer.alloc(0);
  let wake: (() => void) | undefined;
  socket.on('data', (chunk: Buffer) => {
    buffered = Buffer.concat([buffered, chunk]);
    wake?.();
  });
  return async (need) => {
    for (;;) {
      const n = need(buffered);
      if (n !== undefined && buffered.length >= n) {
        const out = buffered.subarray(0, n);
        buffered = buffered.subarray(n);
        return out;
      }
      await new Promise<void>((resolve, reject) => {
        wake = resolve;
        socket.once('close', () => reject(new Error('closed')));
      });
    }
  };
}

/**
 * What: Starts the test proxy.
 * Why: See the module comment.
 * Security/quality: Each connection is closed on any error.
 */
export async function startSocksServer(route: (host: string, port: number) => { host: string; port: number } | undefined): Promise<TestProxy> {
  const requests: SocksRequest[] = [];
  const sockets = new Set<Socket>();
  const server = createServer((client) => {
    sockets.add(client);
    client.on('close', () => sockets.delete(client));
    client.on('error', () => client.destroy());
    const read = reader(client);
    void (async () => {
      const hello = await read((b) => (b.length < 2 ? undefined : 2 + (b[1] as number)));
      if (hello[0] !== 5) return client.destroy();
      client.write(Buffer.from([5, 0]));
      const req = await read((b) => {
        if (b.length < 5) return undefined;
        if (b[3] === 1) return 10;
        if (b[3] === 4) return 22;
        if (b[3] === 3) return 7 + (b[4] as number);
        return 5;
      });
      const type = req[3] as number;
      let host = '';
      if (type === 1) host = [...req.subarray(4, 8)].join('.');
      else if (type === 3) host = req.subarray(5, 5 + (req[4] as number)).toString('utf8');
      else if (type === 4) host = Array.from({ length: 8 }, (_, i) => req.readUInt16BE(4 + i * 2).toString(16)).join(':');
      const port = req.readUInt16BE(req.length - 2);
      requests.push({ addressType: type, host, port });
      const target = route(host, port);
      if (target === undefined) {
        client.end(Buffer.from([5, 4, 0, 1, 0, 0, 0, 0, 0, 0]));
        return;
      }
      client.removeAllListeners('data');
      const upstream = connect(target.port, target.host, () => {
        client.write(Buffer.from([5, 0, 0, 1, 127, 0, 0, 1, 0, 0]));
        upstream.pipe(client);
        client.pipe(upstream);
      });
      sockets.add(upstream);
      upstream.on('close', () => sockets.delete(upstream));
      upstream.on('error', () => client.destroy());
    })().catch(() => client.destroy());
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  return {
    port: (server.address() as AddressInfo).port,
    requests,
    close: () =>
      new Promise<void>((resolve) => {
        for (const s of sockets) s.destroy();
        server.close(() => resolve());
      }),
  };
}
