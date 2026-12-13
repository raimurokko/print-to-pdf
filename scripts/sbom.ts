/**
 * What: Writes the software bill of materials (SBOM) of this project as
 *   CycloneDX 1.6 and SPDX 2.3 (JSON), and the readable list of third-party
 *   components with their licences (THIRD-PARTY-LICENSES.md).
 * Why: Users and reviewers should see exactly which components ship with
 *   the tool and under which licence. "npm sbom" leaves out components that
 *   a workspace also lists as a development dependency, so this script walks
 *   the real installed tree ("npm ls") instead.
 * Security/quality: No network access and no extra dependencies; it only
 *   reads the installed packages. Output is sorted and free of timestamps
 *   and random IDs, so the same tree always gives the same files and
 *   "--check" can tell whether they are up to date (for example before a
 *   release). Development-only tools (TypeScript, esbuild, type packages)
 *   are not shipped and therefore not listed.
 */
import { execFile } from 'node:child_process';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { readFile, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';

// fileURLToPath gives a correct path on Windows too ("C:\\…", not "/C:/…").
const root = fileURLToPath(new URL('..', import.meta.url));
const run = promisify(execFile);

/** One node of "npm ls --json --long". */
interface LsNode {
  readonly version?: string;
  readonly license?: unknown;
  readonly path?: string;
  readonly homepage?: string;
  readonly dependencies?: Record<string, LsNode>;
}

/** One third-party component. */
interface Component {
  readonly name: string;
  readonly version: string;
  readonly license: string;
  readonly homepage: string;
  readonly usedBy: Set<string>;
  readonly dependsOn: Set<string>;
}

/**
 * What: Runs "npm ls" for the shipped (non-development) dependency tree.
 * Why: The installed tree is the truth about what ships.
 * Security/quality: Uses the npm that started this script when there is
 *   one (works on Windows too), without a shell.
 */
async function npmTree(): Promise<LsNode> {
  const npm = process.env['npm_execpath'];
  const args = ['ls', '--omit', 'dev', '--all', '--json', '--long'];
  const { stdout } = npm !== undefined
    ? await run(process.execPath, [npm, ...args], { cwd: root, maxBuffer: 64 * 1024 * 1024 })
    : await run('npm', args, { cwd: root, maxBuffer: 64 * 1024 * 1024 });
  return JSON.parse(stdout) as LsNode;
}

/**
 * What: Reads a licence field into an SPDX expression.
 * Why: Old packages use objects or arrays instead of a string.
 * Security/quality: Unknown forms become "NOASSERTION", never a guess.
 */
function licenceOf(value: unknown): string {
  if (typeof value === 'string' && value.trim() !== '') return value.trim();
  if (typeof value === 'object' && value !== null && typeof (value as { type?: unknown }).type === 'string') return (value as { type: string }).type;
  return 'NOASSERTION';
}

/** Package URL of an npm package. */
function purl(name: string, version: string): string {
  return `pkg:npm/${name.replace(/^@/u, '%40')}@${version}`;
}

/**
 * What: Collects all third-party components and which part of the tool
 *   uses them.
 * Why: The list says for each component whether it ships with the command
 *   line, the extension or the shared core.
 * Security/quality: Workspace packages (this project) are the products,
 *   not third-party components.
 */
function collect(tree: LsNode): { products: Map<string, string>; components: Map<string, Component> } {
  const products = new Map<string, string>();
  const components = new Map<string, Component>();
  const visit = (name: string, node: LsNode, product: string, parent: string | undefined): void => {
    const version = node.version ?? '0.0.0';
    if (name.startsWith('@print-to-pdf/')) {
      products.set(name, version);
      for (const [child, sub] of Object.entries(node.dependencies ?? {})) visit(child, sub, product === '' ? name : product, purl(name, version));
      return;
    }
    const key = purl(name, version);
    let component = components.get(key);
    if (component === undefined) {
      // Licence and website come from the installed package.json itself:
      // "npm ls" does not always fill these fields, which made the output
      // differ between runs.
      let own: { license?: unknown; homepage?: unknown } = {};
      try {
        own = node.path === undefined ? {} : (JSON.parse(readFileSync(join(node.path, 'package.json'), 'utf8')) as typeof own);
      } catch {
        own = {};
      }
      const homepage = typeof own.homepage === 'string' && /^https:\/\//u.test(own.homepage) ? own.homepage : `https://www.npmjs.com/package/${name}`;
      component = { name, version, license: licenceOf(own.license ?? node.license), homepage, usedBy: new Set(), dependsOn: new Set() };
      components.set(key, component);
    }
    component.usedBy.add(product);
    if (parent !== undefined) components.get(parent)?.dependsOn.add(key);
    for (const [child, sub] of Object.entries(node.dependencies ?? {})) {
      if (sub.version !== undefined) visit(child, sub, product, key);
    }
  };
  for (const [name, node] of Object.entries(tree.dependencies ?? {})) visit(name, node, '', undefined);
  return { products, components };
}

/** Sorted list of components. */
function sorted(components: Map<string, Component>): Array<[string, Component]> {
  return [...components.entries()].sort(([a], [b]) => a.localeCompare(b));
}

/**
 * What: Builds the CycloneDX 1.6 document.
 * Why: CycloneDX is the SBOM format most security tools read.
 * Security/quality: The serial number is derived from the content, so it
 *   changes exactly when the content changes.
 */
function cyclonedx(version: string, components: Map<string, Component>): string {
  const list = sorted(components);
  const body = {
    bomFormat: 'CycloneDX',
    specVersion: '1.6',
    version: 1,
    metadata: {
      component: { type: 'application', 'bom-ref': 'print-to-pdf', name: 'print-to-pdf', version, licenses: [{ license: { id: 'MIT' } }] },
    },
    components: list.map(([ref, c]) => ({
      type: 'library',
      'bom-ref': ref,
      name: c.name,
      version: c.version,
      purl: ref,
      licenses: /\s(AND|OR|WITH)\s|^\(/u.test(c.license) ? [{ expression: c.license }] : [{ license: c.license === 'NOASSERTION' ? { name: 'NOASSERTION' } : { id: c.license } }],
      externalReferences: [{ type: 'website', url: c.homepage }],
      properties: [{ name: 'print-to-pdf:usedBy', value: [...c.usedBy].sort().join(', ') }],
    })),
    dependencies: list.map(([ref, c]) => ({ ref, dependsOn: [...c.dependsOn].sort() })),
  };
  const serial = createHash('sha256').update(JSON.stringify(body)).digest('hex');
  const uuid = `${serial.slice(0, 8)}-${serial.slice(8, 12)}-5${serial.slice(13, 16)}-a${serial.slice(17, 20)}-${serial.slice(20, 32)}`;
  const { bomFormat, specVersion, ...rest } = body;
  return `${JSON.stringify({ bomFormat, specVersion, serialNumber: `urn:uuid:${uuid}`, ...rest }, null, 2)}\n`;
}

/**
 * What: Builds the SPDX 2.3 document.
 * Why: SPDX is the ISO standard (ISO/IEC 5962) for licence information.
 * Security/quality: The creation time is the package version's fixed
 *   marker, not the clock, so the file only changes with the content.
 */
function spdx(version: string, components: Map<string, Component>): string {
  const list = sorted(components);
  const id = (ref: string) => `SPDXRef-${ref.replace(/[^A-Za-z0-9.-]/gu, '-')}`;
  const hash = createHash('sha256').update(JSON.stringify(list.map(([ref, c]) => [ref, c.license]))).digest('hex').slice(0, 16);
  const doc = {
    spdxVersion: 'SPDX-2.3',
    dataLicense: 'CC0-1.0',
    SPDXID: 'SPDXRef-DOCUMENT',
    name: `print-to-pdf-${version}`,
    documentNamespace: `https://github.com/raimurokko/print-to-pdf/sbom/${version}-${hash}`,
    creationInfo: { creators: ['Tool: print-to-pdf scripts/sbom.ts'], created: '1970-01-01T00:00:00Z' },
    packages: [
      { SPDXID: 'SPDXRef-print-to-pdf', name: 'print-to-pdf', versionInfo: version, downloadLocation: 'https://github.com/raimurokko/print-to-pdf', licenseConcluded: 'MIT', licenseDeclared: 'MIT', copyrightText: 'NOASSERTION' },
      ...list.map(([ref, c]) => ({
        SPDXID: id(ref),
        name: c.name,
        versionInfo: c.version,
        downloadLocation: `https://registry.npmjs.org/${c.name}/-/${c.name.split('/').pop()}-${c.version}.tgz`,
        licenseConcluded: 'NOASSERTION',
        licenseDeclared: c.license,
        copyrightText: 'NOASSERTION',
        externalRefs: [{ referenceCategory: 'PACKAGE-MANAGER', referenceType: 'purl', referenceLocator: ref }],
      })),
    ],
    relationships: [
      { spdxElementId: 'SPDXRef-DOCUMENT', relationshipType: 'DESCRIBES', relatedSpdxElement: 'SPDXRef-print-to-pdf' },
      ...list.map(([ref]) => ({ spdxElementId: 'SPDXRef-print-to-pdf', relationshipType: 'DEPENDS_ON', relatedSpdxElement: id(ref) })),
    ],
  };
  return `${JSON.stringify(doc, null, 2)}\n`;
}

/**
 * What: Builds THIRD-PARTY-LICENSES.md.
 * Why: People read a table, tools read the SBOM files.
 * Security/quality: Says how the file is made, so nobody edits it by hand.
 */
function licenceList(version: string, components: Map<string, Component>): string {
  const list = sorted(components);
  const counts = new Map<string, number>();
  for (const [, c] of list) counts.set(c.license, (counts.get(c.license) ?? 0) + 1);
  const part = (p: string) => p.replace('@print-to-pdf/', '').replace('extension-chrome', 'extension');
  return [
    '# Third-party components · Bausteine von Dritten',
    '',
    `print-to-pdf ${version} itself is under the MIT licence (see LICENSE). It ships with the following components of other authors. · print-to-pdf ${version} selbst steht unter der MIT-Lizenz (siehe LICENSE). Mitgeliefert werden die folgenden Bausteine anderer Urheberinnen und Urheber.`,
    '',
    'Machine-readable: [`sbom/print-to-pdf.cdx.json`](sbom/print-to-pdf.cdx.json) (CycloneDX 1.6) and [`sbom/print-to-pdf.spdx.json`](sbom/print-to-pdf.spdx.json) (SPDX 2.3). Made with `npm run sbom`; do not edit by hand. · Maschinenlesbar in den zwei Dateien oben. Erzeugt mit `npm run sbom`; bitte nicht von Hand ändern.',
    '',
    '## Licences · Lizenzen',
    '',
    '| Licence | Components |',
    '|---|---|',
    ...[...counts.entries()].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0])).map(([l, n]) => `| ${l} | ${n} |`),
    '',
    '## Components · Bausteine',
    '',
    '| Component | Version | Licence | Used by | Website |',
    '|---|---|---|---|---|',
    ...list.map(([, c]) => `| ${c.name} | ${c.version} | ${c.license} | ${[...c.usedBy].map(part).sort().join(', ')} | ${c.homepage} |`),
    '',
    'Development tools (TypeScript, esbuild, type definitions) are used to build and test but are not shipped, so they are not listed. · Entwicklungswerkzeuge werden nicht mitgeliefert und sind daher nicht aufgeführt.',
    '',
  ].join('\n');
}

const tree = await npmTree();
const version = JSON.parse(await readFile(join(root, 'package.json'), 'utf8')).version as string;
const { components } = collect(tree);
// The Classic McEliece programs are built from pinned C sources for the
// release archives (scripts/build-mceliece.sh); they are listed here with
// a generic package URL, so the bill of materials stays complete.
const mce = JSON.parse(readFileSync(join(root, 'third_party', 'mceliece', 'sources.json'), 'utf8')) as { sources: Array<{ name: string; version: string; url: string; license: string; homepage: string }> };
for (const src of mce.sources) {
  components.set(`pkg:generic/${src.name}@${src.version}?download_url=${encodeURIComponent(src.url)}`, { name: src.name, version: src.version, license: src.license, homepage: src.homepage, usedBy: new Set(['mceliece-tools']), dependsOn: new Set() });
}
const outputs: Array<[string, string]> = [
  ['THIRD-PARTY-LICENSES.md', licenceList(version, components)],
  ['sbom/print-to-pdf.cdx.json', cyclonedx(version, components)],
  ['sbom/print-to-pdf.spdx.json', spdx(version, components)],
];
if (process.argv.includes('--check')) {
  const stale: string[] = [];
  for (const [file, text] of outputs) {
    const current = await readFile(join(root, file), 'utf8').catch(() => '');
    if (current !== text) {
      stale.push(file);
      // Show where the files differ, so a failure in continuous integration
      // can be understood without rerunning it.
      const have = current.split('\n');
      const want = text.split('\n');
      const at = want.findIndex((line, i) => have[i] !== line);
      console.error(`${file}: first difference in line ${at + 1}${current.includes('\r') ? ' (file has Windows line ends)' : ''}`);
      console.error(`  file:     ${JSON.stringify(have[at] ?? '')}`);
      console.error(`  expected: ${JSON.stringify(want[at] ?? '')}`);
    }
  }
  if (stale.length > 0) {
    console.error(`Out of date: ${stale.join(', ')}. Run: npm run sbom`);
    process.exit(1);
  }
  console.log(`SBOM up to date (${components.size} components).`);
} else {
  const { mkdir } = await import('node:fs/promises');
  await mkdir(join(root, 'sbom'), { recursive: true });
  for (const [file, text] of outputs) await writeFile(join(root, file), text);
  console.log(`Wrote ${outputs.map(([f]) => f).join(', ')} (${components.size} components).`);
}
