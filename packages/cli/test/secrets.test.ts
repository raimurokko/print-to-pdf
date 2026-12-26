/**
 * What: Tests for log-in to a time-stamp authority: secret references, the
 *   keychain and Secret Service readers (simulated), the log-in options,
 *   and requests with Basic, Bearer and client certificate against local
 *   test servers.
 * Why: Log-in data is the most sensitive input of the tool. These tests
 *   make sure it reaches only the chosen authority, in the right form, and
 *   never shows up in options, messages or errors.
 * Security/quality: Everything runs on 127.0.0.1. Test certificates are
 *   made with the openssl command in a temporary folder; without openssl
 *   the certificate test is skipped, not failed.
 */
import './support/ownhome.ts';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { createServer as createHttpServer, type IncomingMessage, type ServerResponse } from 'node:http';
import { createServer as createHttpsServer } from 'node:https';
import type { AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, it } from 'node:test';
import { OptionError, parseAuthority, readOptions } from '../src/options.ts';
import { run } from '../src/run.ts';
import {
  keychainAccount,
  parseSecretRef,
  readSecret,
  resolveCredentials,
  scrubSecret,
  SecretError,
  type ProgramRunner,
} from '../src/secrets.ts';
import { postRequest, stampBytes, type Authority } from '../src/timestamp.ts';

const SECRET = 'S3cr3t-pa55!word';

/** Keychain output of "security find-generic-password -s name" (shortened). */
const KEYCHAIN_ATTRIBUTES = [
  'keychain: "login.keychain-db"',
  'class: "genp"',
  'attributes:',
  '    "acct"<blob>="alice@example.org"',
  '    "svce"<blob>="Example TSA"',
].join('\n');

/** A fake keychain tool: knows one entry called "Example TSA". */
const fakeKeychain: ProgramRunner = (command, args) => {
  assert.equal(command, 'security');
  if (args[2] !== 'Example TSA') return Promise.resolve({ code: 44, stdout: '', stderr: 'could not be found' });
  return Promise.resolve(args.includes('-w') ? { code: 0, stdout: `${SECRET}\n`, stderr: '' } : { code: 0, stdout: KEYCHAIN_ATTRIBUTES, stderr: '' });
};

/** Starts a server on 127.0.0.1 and returns its base URL. */
async function listen(server: ReturnType<typeof createHttpServer>, scheme: 'http' | 'https'): Promise<string> {
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  return `${scheme}://127.0.0.1:${(server.address() as AddressInfo).port}/`;
}

/** Answers like a time-stamp authority with a fixed body. */
function tsaAnswer(res: ServerResponse): void {
  res.writeHead(200, { 'content-type': 'application/timestamp-reply' });
  res.end(Buffer.from([0x30, 0x03, 0x02, 0x01, 0x00]));
}

describe('secret references', () => {
  it('accepts keychain, secret-service and env references', () => {
    assert.deepEqual(parseSecretRef('keychain:Example TSA'), { source: 'keychain', name: 'Example TSA' });
    assert.deepEqual(parseSecretRef('secret-service:tsa'), { source: 'secret-service', name: 'tsa' });
    assert.deepEqual(parseSecretRef('env:TSA_TOKEN'), { source: 'env', name: 'TSA_TOKEN' });
  });

  it('refuses anything else, so a pasted secret is not used as a name', () => {
    for (const bad of ['', 'keychain:', 'file:/etc/passwd', SECRET, 'env:1BAD', 'env:A B', 'keychain:a\nb', `keychain:${'x'.repeat(201)}`]) {
      assert.equal(parseSecretRef(bad), undefined, bad);
    }
  });

  it('reads the account of a keychain entry, not the password', () => {
    assert.equal(keychainAccount(KEYCHAIN_ATTRIBUTES), 'alice@example.org');
    assert.equal(keychainAccount('attributes:\n    "acct"<blob>=<NULL>'), undefined);
  });
});

describe('reading secrets', () => {
  it('reads from the keychain (simulated) with the account', async () => {
    const value = await readSecret({ source: 'keychain', name: 'Example TSA' }, {}, fakeKeychain, 'darwin');
    assert.deepEqual(value, { value: SECRET, account: 'alice@example.org' });
  });

  it('reports a missing keychain entry by its name only', async () => {
    await assert.rejects(readSecret({ source: 'keychain', name: 'Other' }, {}, fakeKeychain, 'darwin'), (e: unknown) => e instanceof SecretError && e.reason === 'not-found' && e.message === 'keychain:Other');
  });

  it('refuses the keychain outside macOS and the Secret Service on macOS', async () => {
    await assert.rejects(readSecret({ source: 'keychain', name: 'x' }, {}, fakeKeychain, 'linux'), (e: unknown) => e instanceof SecretError && e.reason === 'unsupported');
    await assert.rejects(readSecret({ source: 'secret-service', name: 'x' }, {}, fakeKeychain, 'darwin'), (e: unknown) => e instanceof SecretError && e.reason === 'unsupported');
  });

  it('reads from the Secret Service (simulated) and from the environment', async () => {
    const tool: ProgramRunner = (command, args) => {
      assert.deepEqual([command, ...args], ['secret-tool', 'lookup', 'service', 'tsa']);
      return Promise.resolve({ code: 0, stdout: SECRET, stderr: '' });
    };
    assert.deepEqual(await readSecret({ source: 'secret-service', name: 'tsa' }, {}, tool, 'linux'), { value: SECRET });
    assert.deepEqual(await readSecret({ source: 'env', name: 'TSA_TOKEN' }, { TSA_TOKEN: SECRET }), { value: SECRET });
    await assert.rejects(readSecret({ source: 'env', name: 'TSA_TOKEN' }, { TSA_TOKEN: '' }), SecretError);
  });

  it('reads the Windows Credential Manager (simulated) without putting the name into the script', async () => {
    let seen: { command: string; args: readonly string[]; target?: string } | undefined;
    const tool: ProgramRunner = (command, args, env) => {
      seen = { command, args, ...(env?.['PRINT_TO_PDF_CRED_TARGET'] === undefined ? {} : { target: env['PRINT_TO_PDF_CRED_TARGET'] }) };
      return Promise.resolve(env?.['PRINT_TO_PDF_CRED_TARGET'] === 'Example TSA' ? { code: 0, stdout: `alice\n${SECRET}`, stderr: '' } : { code: 44, stdout: '', stderr: '' });
    };
    const name = 'Example TSA"; Remove-Item x; "';
    await assert.rejects(readSecret({ source: 'wincred', name }, {}, tool, 'win32'), (e: unknown) => e instanceof SecretError && e.reason === 'not-found');
    assert.equal(seen?.command, 'powershell.exe');
    assert.equal(seen?.target, name);
    assert.ok(!seen?.args.join(' ').includes('Remove-Item'));
    assert.deepEqual(await readSecret({ source: 'wincred', name: 'Example TSA' }, {}, tool, 'win32'), { value: SECRET, account: 'alice' });
    await assert.rejects(readSecret({ source: 'wincred', name: 'x' }, {}, tool, 'darwin'), (e: unknown) => e instanceof SecretError && e.reason === 'unsupported');
    assert.deepEqual(parseSecretRef('wincred:My TSA'), { source: 'wincred', name: 'My TSA' });
  });

  it('builds Basic and Bearer headers', async () => {
    const basic = await resolveCredentials({ kind: 'basic', secret: { source: 'keychain', name: 'Example TSA' } }, {}, fakeKeychain, 'darwin');
    assert.equal(basic.kind, 'header');
    assert.equal(basic.kind === 'header' ? basic.header : '', `Basic ${Buffer.from(`alice@example.org:${SECRET}`).toString('base64')}`);
    const bearer = await resolveCredentials({ kind: 'bearer', secret: { source: 'env', name: 'T' } }, { T: 'abc.def' });
    assert.equal(bearer.kind === 'header' ? bearer.header : '', 'Bearer abc.def');
  });

  it('refuses user names with a colon and tokens with line breaks', async () => {
    await assert.rejects(resolveCredentials({ kind: 'basic', user: 'a:b', secret: { source: 'env', name: 'T' } }, { T: 'x' }), (e: unknown) => e instanceof SecretError && e.reason === 'bad-user');
    await assert.rejects(resolveCredentials({ kind: 'bearer', secret: { source: 'env', name: 'T' } }, { T: 'a\r\nX-Evil: 1' }), SecretError);
  });

  it('scrubs the secret and its Base64 form from texts', () => {
    const credentials = { kind: 'header' as const, header: `Basic ${Buffer.from(`u:${SECRET}`).toString('base64')}`, secret: SECRET };
    const text = `server said ${SECRET} and ${credentials.header}`;
    const clean = scrubSecret(text, credentials);
    assert.ok(!clean.includes(SECRET));
    assert.ok(!clean.includes(credentials.header.slice(6)));
  });
});

describe('log-in options', () => {
  const base = ['https://example.org/', '--tsa', 'https://tsa.example.org/tsr'];

  it('reads a complete Basic log-in and keeps only the reference', () => {
    const options = readOptions([...base, '--tsa-auth', 'basic', '--tsa-user', 'alice', '--tsa-secret', 'env:TSA_PASSWORD'], {});
    assert.deepEqual(options.tsa?.auth, { kind: 'basic', user: 'alice', secret: { source: 'env', name: 'TSA_PASSWORD' } });
  });

  it('lets the keychain entry supply the user name', () => {
    const options = readOptions([...base, '--tsa-auth', 'basic', '--tsa-secret', 'keychain:Example TSA'], {});
    assert.deepEqual(options.tsa?.auth, { kind: 'basic', secret: { source: 'keychain', name: 'Example TSA' } });
  });

  it('refuses log-in over http, half-given log-ins and parts without --tsa-auth', () => {
    const cases = [
      ['https://example.org/', '--tsa', 'http://tsa.example.org/', '--tsa-auth', 'bearer', '--tsa-secret', 'env:T'],
      ['https://example.org/', '--tsa-auth', 'bearer', '--tsa-secret', 'env:T'],
      [...base, '--tsa-auth', 'bearer'],
      [...base, '--tsa-auth', 'basic', '--tsa-secret', 'env:T'],
      [...base, '--tsa-auth', 'p12', '--tsa-secret', 'env:T'],
      [...base, '--tsa-auth', 'digest', '--tsa-secret', 'env:T'],
      [...base, '--tsa-secret', 'env:T'],
      [...base, '--tsa-auth', 'bearer', '--tsa-secret', SECRET],
    ];
    for (const argv of cases) assert.throws(() => readOptions(argv, {}), (e: unknown) => e instanceof OptionError && e.option === 'tsa-auth', argv.join(' '));
  });

  it('still refuses a user name or password inside the address', () => {
    assert.equal(parseAuthority(`https://alice:${SECRET}@tsa.example.org/`, true), undefined);
  });

  it('stops the run with a clear message when the secret is missing, without saving anything', async () => {
    const out: string[] = [];
    const err: string[] = [];
    const dir = mkdtempSync(join(tmpdir(), 'tsa-run-'));
    const links = join(dir, 'links.txt');
    writeFileSync(links, 'https://example.org/\n');
    const code = await run(
      [links, '--lang', 'en', '--no-time-sync', '--no-adblock', '--pdfa-check', 'off', '--out', dir, '--tsa', 'https://tsa.example.org/', '--tsa-auth', 'bearer', '--tsa-secret', 'env:NOT_SET_FOR_TEST'],
      {},
      { out: (t) => out.push(t), err: (t) => err.push(t) },
    );
    rmSync(dir, { recursive: true, force: true });
    assert.equal(code, 2);
    assert.ok(err.some((line) => line.includes('No log-in data found at env:NOT_SET_FOR_TEST')), err.join('\n'));
  });
});

describe('requests with log-in', () => {
  it('sends the Authorization header only to the chosen authority', async () => {
    const seen: Array<string | undefined> = [];
    const server = createHttpServer((req: IncomingMessage, res) => {
      seen.push(req.headers.authorization);
      req.resume();
      tsaAnswer(res);
    });
    const url = await listen(server, 'http');
    try {
      const credentials = { kind: 'header' as const, header: 'Bearer abc', secret: 'abc' };
      await postRequest(url, new Uint8Array([1]), 5000, credentials);
      assert.deepEqual(seen, ['Bearer abc']);
      // stampBytes gives the credentials only to an authority with "auth".
      const builtIn: Authority = { name: 'built-in', url, qualified: false };
      const own: Authority = { name: 'own', url, qualified: true, auth: { kind: 'bearer', secret: { source: 'env', name: 'T' } } };
      await stampBytes(new Uint8Array([1]), [builtIn, own], { credentials });
      assert.deepEqual(seen, ['Bearer abc', undefined, 'Bearer abc']);
    } finally {
      server.close();
    }
  });

  it('keeps the secret out of error texts', async () => {
    const server = createHttpServer((req, res) => {
      req.resume();
      res.writeHead(401, { 'content-type': 'text/plain' });
      res.end(`bad ${SECRET}`);
    });
    const url = await listen(server, 'http');
    try {
      const own: Authority = { name: 'own', url, qualified: true, auth: { kind: 'bearer', secret: { source: 'env', name: 'T' } } };
      const credentials = { kind: 'header' as const, header: `Bearer ${SECRET}`, secret: SECRET };
      const failingPost: typeof postRequest = () => Promise.reject(new Error(`echo ${SECRET}`));
      const result = await stampBytes(new Uint8Array([1]), [own], { credentials, post: failingPost });
      assert.equal(result.errors.length, 1);
      assert.ok(!result.errors[0]?.includes(SECRET));
      await assert.rejects(postRequest(url, new Uint8Array([1]), 5000, credentials), (e: Error) => e.message === 'HTTP 401');
    } finally {
      server.close();
    }
  });

  it('presents a client certificate (PKCS #12) over HTTPS', async (t) => {
    const dir = mkdtempSync(join(tmpdir(), 'tsa-p12-'));
    const ssl = (...args: string[]): void => {
      execFileSync('openssl', args, { cwd: dir, stdio: 'ignore' });
    };
    try {
      try {
        ssl('req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-keyout', 'ca.key', '-out', 'ca.pem', '-days', '2', '-subj', '/CN=Test CA');
      } catch {
        t.skip('openssl is not available');
        return;
      }
      writeFileSync(join(dir, 'server.ext'), 'subjectAltName=IP:127.0.0.1\n');
      ssl('req', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-keyout', 'server.key', '-out', 'server.csr', '-subj', '/CN=127.0.0.1');
      ssl('x509', '-req', '-in', 'server.csr', '-CA', 'ca.pem', '-CAkey', 'ca.key', '-CAcreateserial', '-out', 'server.pem', '-days', '2', '-extfile', 'server.ext');
      ssl('req', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-keyout', 'client.key', '-out', 'client.csr', '-subj', '/CN=Test Client');
      ssl('x509', '-req', '-in', 'client.csr', '-CA', 'ca.pem', '-CAkey', 'ca.key', '-CAcreateserial', '-out', 'client.pem', '-days', '2');
      ssl('pkcs12', '-export', '-inkey', 'client.key', '-in', 'client.pem', '-out', 'client.p12', '-passout', `pass:${SECRET}`);
      const ca = readFileSync(join(dir, 'ca.pem'), 'utf8');
      const clients: string[] = [];
      const server = createHttpsServer(
        { key: readFileSync(join(dir, 'server.key')), cert: readFileSync(join(dir, 'server.pem')), ca, requestCert: true, rejectUnauthorized: true },
        (req, res) => {
          const peer = (req.socket as import('node:tls').TLSSocket).getPeerCertificate();
          clients.push(String(peer.subject?.CN ?? ''));
          req.resume();
          tsaAnswer(res);
        },
      );
      const url = await listen(server as unknown as ReturnType<typeof createHttpServer>, 'https');
      try {
        const credentials = await resolveCredentials({ kind: 'p12', certPath: join(dir, 'client.p12'), secret: { source: 'env', name: 'P' } }, { P: SECRET });
        const answer = await postRequest(url, new Uint8Array([1]), 5000, credentials, ca);
        assert.equal(answer.length, 5);
        assert.deepEqual(clients, ['Test Client']);
        await assert.rejects(
          resolveCredentials({ kind: 'p12', certPath: join(dir, 'client.p12'), secret: { source: 'env', name: 'P' } }, { P: 'wrong' }),
          (e: unknown) => e instanceof SecretError && e.reason === 'bad-cert' && !e.message.includes('wrong'),
        );
        // Without the client certificate (and the test root) the connection fails.
        await assert.rejects(postRequest(url, new Uint8Array([1]), 5000, undefined));
      } finally {
        server.close();
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
