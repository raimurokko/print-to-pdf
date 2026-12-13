/**
 * What: Reads the log-in data for a time-stamp authority from a place the
 *   user names: the macOS keychain, the Secret Service of Linux desktops
 *   (through "secret-tool") or an environment variable. Turns it into what
 *   the request needs: an "Authorization" header or a client certificate.
 *   On Windows, the Credential Manager is read through PowerShell.
 * Why: Qualified (eIDAS) time-stamp authorities almost always want an
 *   account. Users should be able to keep that secret where they already
 *   keep secrets, not in a file of this tool.
 * Security/quality: Only a reference ("keychain:name", "env:NAME") is ever
 *   on the command line; the secret itself is read once per run and only
 *   kept in memory. Programs are started without a shell, with a time limit
 *   and an output cap. Error messages name the reference, never the value,
 *   and scrubSecret() removes the value from any text before it is shown.
 */
import { execFile } from 'node:child_process';
import { readFile, stat } from 'node:fs/promises';
import { createSecureContext } from 'node:tls';

/** Where a secret is kept. */
export type SecretSource = 'keychain' | 'secret-service' | 'wincred' | 'env';

/** A reference to a secret, as given on the command line. */
export interface SecretRef {
  readonly source: SecretSource;
  readonly name: string;
}

/** How the authority wants the user to log in. */
export type AuthKind = 'basic' | 'bearer' | 'p12';

/** Log-in settings from the command line; holds no secret. */
export interface AuthSpec {
  readonly kind: AuthKind;
  readonly secret: SecretRef;
  /** User name for "basic"; may also come from the keychain entry. */
  readonly user?: string;
  /** Path of the PKCS #12 file for "p12". */
  readonly certPath?: string;
}

/**
 * Ready-to-use log-in data. Kept apart from the authority so that printing
 * or logging an authority can never show a secret.
 */
export type Credentials =
  | { readonly kind: 'header'; readonly header: string; readonly secret: string }
  | { readonly kind: 'p12'; readonly pfx: Uint8Array; readonly passphrase: string; readonly secret: string };

/** Why a secret could not be read; the message never holds the secret. */
export class SecretError extends Error {
  readonly reason: 'not-found' | 'unsupported' | 'failed' | 'bad-user' | 'bad-cert';
  constructor(reason: SecretError['reason'], message: string) {
    super(message);
    this.name = 'SecretError';
    this.reason = reason;
  }
}

/** Largest PKCS #12 file accepted; real ones are a few KiB. */
const MAX_P12_BYTES = 1024 * 1024;
/** Time allowed for the keychain, which may ask the user to allow access. */
const PROGRAM_TIMEOUT_MS = 120_000;

/**
 * What: Checks and splits a reference such as "keychain:My TSA".
 * Why: The command line names where the secret is, not the secret itself.
 * Security/quality: Names are limited in length and may not hold control
 *   characters; variable names follow the usual shell rules. A value that
 *   does not fit is refused, so a pasted secret is not silently used as a
 *   name and echoed back.
 */
export function parseSecretRef(value: string): SecretRef | undefined {
  const colon = value.indexOf(':');
  if (colon < 1) return undefined;
  const source = value.slice(0, colon);
  const name = value.slice(colon + 1);
  if (name.length === 0 || name.length > 200 || /\p{Cc}/u.test(name)) return undefined;
  if (source === 'env') return /^[A-Za-z_][A-Za-z0-9_]*$/u.test(name) ? { source, name } : undefined;
  if (source === 'keychain' || source === 'secret-service' || source === 'wincred') return { source, name };
  return undefined;
}

/** Text form of a reference for messages, e.g. "keychain:My TSA". */
export function describeRef(ref: SecretRef): string {
  return `${ref.source}:${ref.name}`;
}

/** Runs a program; resolves with its exit code and outputs. */
export type ProgramRunner = (command: string, args: readonly string[], env?: NodeJS.ProcessEnv) => Promise<{ code: number; stdout: string; stderr: string }>;

/**
 * What: Starts a program and collects its output.
 * Why: The keychain and the Secret Service are reached through their own
 *   command-line tools, which every system with them ships.
 * Security/quality: No shell (arguments as a list), time limit, output cap.
 */
const runProgram: ProgramRunner = (command, args, env) =>
  new Promise((resolve) => {
    execFile(command, [...args], { timeout: PROGRAM_TIMEOUT_MS, maxBuffer: 64 * 1024, windowsHide: true, ...(env === undefined ? {} : { env }) }, (error, stdout, stderr) => {
      const code = error === null ? 0 : typeof (error as { code?: unknown }).code === 'number' ? (error as { code: number }).code : -1;
      resolve({ code, stdout: String(stdout), stderr: String(stderr) });
    });
  });

/** Environment variable that carries the entry name to PowerShell. */
const WINCRED_TARGET_ENV = 'PRINT_TO_PDF_CRED_TARGET';

/**
 * PowerShell script that reads one generic entry of the Windows Credential
 * Manager (CredReadW) and prints the user name, a line break and the
 * secret. The entry name comes from an environment variable, never from
 * the script text, so it cannot inject code. Exit code 44 = not found.
 */
export const WINCRED_SCRIPT = [
  '$ErrorActionPreference = "Stop"',
  '[Console]::OutputEncoding = [Text.Encoding]::UTF8',
  'Add-Type -TypeDefinition @"',
  'using System; using System.Runtime.InteropServices;',
  'public static class PtpCred {',
  '  [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]',
  '  public struct CREDENTIAL { public int Flags; public int Type; public string TargetName; public string Comment;',
  '    public System.Runtime.InteropServices.ComTypes.FILETIME LastWritten; public int CredentialBlobSize; public IntPtr CredentialBlob;',
  '    public int Persist; public int AttributeCount; public IntPtr Attributes; public string TargetAlias; public string UserName; }',
  '  [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)] public static extern bool CredRead(string target, int type, int flags, out IntPtr cred);',
  '  [DllImport("advapi32.dll")] public static extern void CredFree(IntPtr cred);',
  '}',
  '"@',
  `$target = $env:${WINCRED_TARGET_ENV}`,
  '$p = [IntPtr]::Zero',
  'if (-not [PtpCred]::CredRead($target, 1, 0, [ref]$p)) { exit 44 }',
  'try {',
  '  $c = [Runtime.InteropServices.Marshal]::PtrToStructure($p, [type][PtpCred+CREDENTIAL])',
  '  $s = [Runtime.InteropServices.Marshal]::PtrToStringUni($c.CredentialBlob, [int]($c.CredentialBlobSize / 2))',
  '  [Console]::Out.Write([string]$c.UserName + "`n" + $s)',
  '} finally { [PtpCred]::CredFree($p) }',
].join('\n');

/**
 * What: Reads the account name from the attribute list that
 *   "security find-generic-password" prints.
 * Why: Lets a keychain entry hold both the user name and the password, so
 *   "basic" log-in needs no extra option.
 * Security/quality: Only the "acct" attribute is read; the password is not
 *   part of this output.
 */
export function keychainAccount(attributes: string): string | undefined {
  const match = /^\s*"acct"<blob>="((?:[^"\\]|\\.)*)"\s*$/mu.exec(attributes);
  return match?.[1] === undefined || match[1] === '' ? undefined : match[1];
}

/** A secret and, for keychain entries, the account stored with it. */
export interface SecretValue {
  readonly value: string;
  readonly account?: string;
}

/**
 * What: Reads one secret from where the reference points.
 * Why: One place for all sources, so each is handled the same way.
 * Security/quality: The value is checked to be non-empty; a missing entry
 *   is reported by its reference. Output of the tools other than the value
 *   is not shown, as it could contain parts of the entry.
 */
export async function readSecret(ref: SecretRef, env: NodeJS.ProcessEnv, run: ProgramRunner = runProgram, platform = process.platform): Promise<SecretValue> {
  const where = describeRef(ref);
  if (ref.source === 'env') {
    const value = env[ref.name];
    if (value === undefined || value === '') throw new SecretError('not-found', where);
    return { value };
  }
  if (ref.source === 'keychain') {
    if (platform !== 'darwin') throw new SecretError('unsupported', where);
    const found = await run('security', ['find-generic-password', '-s', ref.name, '-w']);
    if (found.code !== 0) throw new SecretError(found.code === 44 ? 'not-found' : 'failed', where);
    const value = found.stdout.replace(/\r?\n$/u, '');
    if (value === '') throw new SecretError('not-found', where);
    const attributes = await run('security', ['find-generic-password', '-s', ref.name]);
    const account = attributes.code === 0 ? keychainAccount(attributes.stdout) : undefined;
    return account === undefined ? { value } : { value, account };
  }
  if (ref.source === 'wincred') {
    if (platform !== 'win32') throw new SecretError('unsupported', where);
    const found = await run('powershell.exe', ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-Command', WINCRED_SCRIPT], { ...process.env, [WINCRED_TARGET_ENV]: ref.name });
    if (found.code !== 0) throw new SecretError(found.code === 44 ? 'not-found' : 'failed', where);
    const cut = found.stdout.indexOf('\n');
    const account = cut < 0 ? '' : found.stdout.slice(0, cut);
    const value = cut < 0 ? found.stdout : found.stdout.slice(cut + 1);
    if (value === '') throw new SecretError('not-found', where);
    return account === '' ? { value } : { value, account };
  }
  if (ref.source !== 'secret-service' || (platform !== 'linux' && platform !== 'freebsd' && platform !== 'openbsd')) throw new SecretError('unsupported', where);
  const found = await run('secret-tool', ['lookup', 'service', ref.name]);
  if (found.code === -1 && found.stderr === '') throw new SecretError('unsupported', where);
  if (found.code !== 0 || found.stdout === '') throw new SecretError('not-found', where);
  return { value: found.stdout.replace(/\r?\n$/u, '') };
}

/**
 * What: Builds the ready-to-use log-in data from the settings.
 * Why: Done once at the start of a run, so a wrong entry stops the run
 *   before any page is saved, and the keychain asks only once.
 * Security/quality: User names with ":" or control characters and tokens
 *   with spaces or control characters are refused (they would break or
 *   inject into the header). The PKCS #12 file is size-limited and opened
 *   once with the passphrase, so a wrong passphrase shows up here, with a
 *   message that does not contain it.
 */
export async function resolveCredentials(spec: AuthSpec, env: NodeJS.ProcessEnv, run: ProgramRunner = runProgram, platform = process.platform): Promise<Credentials> {
  const secret = await readSecret(spec.secret, env, run, platform);
  if (spec.kind === 'bearer') {
    if (/[\s\p{Cc}]/u.test(secret.value)) throw new SecretError('failed', describeRef(spec.secret));
    return { kind: 'header', header: `Bearer ${secret.value}`, secret: secret.value };
  }
  if (spec.kind === 'basic') {
    const user = spec.user ?? secret.account;
    if (user === undefined || user === '' || user.includes(':') || /\p{Cc}/u.test(user)) throw new SecretError('bad-user', describeRef(spec.secret));
    if (/\p{Cc}/u.test(secret.value)) throw new SecretError('failed', describeRef(spec.secret));
    const token = Buffer.from(`${user}:${secret.value}`, 'utf8').toString('base64');
    return { kind: 'header', header: `Basic ${token}`, secret: secret.value };
  }
  const path = spec.certPath ?? '';
  let pfx: Uint8Array;
  try {
    const info = await stat(path);
    if (!info.isFile() || info.size > MAX_P12_BYTES) throw new Error('size');
    pfx = new Uint8Array(await readFile(path));
  } catch {
    throw new SecretError('bad-cert', path);
  }
  try {
    createSecureContext({ pfx: Buffer.from(pfx), passphrase: secret.value });
  } catch {
    throw new SecretError('bad-cert', path);
  }
  return { kind: 'p12', pfx, passphrase: secret.value, secret: secret.value };
}

/**
 * What: Removes a secret (and its Base64 form) from a text.
 * Why: Error texts of libraries or servers are shown to the user and may be
 *   written to the JSON events; a secret must never end up there.
 * Security/quality: Very short secrets are still replaced; the Base64 form
 *   covers "Basic" headers echoed back by a server.
 */
export function scrubSecret(text: string, credentials: Credentials | undefined): string {
  if (credentials === undefined || credentials.secret === '') return text;
  let out = text.split(credentials.secret).join('[secret]');
  if (credentials.kind === 'header') {
    const encoded = credentials.header.replace(/^\S+ /u, '');
    if (encoded !== '') out = out.split(encoded).join('[secret]');
  }
  return out;
}
