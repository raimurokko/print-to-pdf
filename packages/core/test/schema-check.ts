/**
 * What: A small JSON Schema checker for the keywords our schemas use
 *   (type, required, properties, additionalProperties, enum, const,
 *   pattern, items, minimum, maximum, maxItems, $ref within the file, allOf,
 *   oneOf, if/then).
 * Why: The published schemas must match what the code writes. A full
 *   validator would be a new dependency for tests only; these keywords are
 *   enough, and an unknown keyword makes the check fail loudly instead of
 *   being ignored.
 * Security/quality: Test helper only; never shipped.
 */
type Schema = Record<string, unknown>;

const KNOWN = new Set([
  '$schema', '$id', '$defs', '$ref', 'title', 'description', 'type', 'required', 'properties', 'additionalProperties',
  'enum', 'const', 'pattern', 'items', 'minimum', 'maximum', 'maxItems', 'allOf', 'oneOf', 'if', 'then',
]);

/** Type name of a JSON value as JSON Schema sees it. */
function typeOf(value: unknown): string {
  if (value === null) return 'null';
  if (Array.isArray(value)) return 'array';
  if (typeof value === 'number') return Number.isInteger(value) ? 'integer' : 'number';
  return typeof value;
}

/**
 * What: Returns a list of problems; empty means the value fits the schema.
 * Why: Lists every problem with its path, which makes failures easy to fix.
 */
export function checkSchema(value: unknown, schema: Schema, root: Schema = schema, path = '$'): string[] {
  const problems: string[] = [];
  for (const key of Object.keys(schema)) if (!KNOWN.has(key)) problems.push(`${path}: unsupported keyword ${key}`);
  if (typeof schema['$ref'] === 'string') {
    const ref = schema['$ref'];
    if (!ref.startsWith('#/$defs/')) return [`${path}: unsupported $ref ${ref}`];
    const target = (root['$defs'] as Record<string, Schema>)[ref.slice('#/$defs/'.length)];
    return target === undefined ? [`${path}: unknown $ref ${ref}`] : checkSchema(value, target, root, path);
  }
  const type = schema['type'];
  if (type !== undefined) {
    const actual = typeOf(value);
    const allowed = Array.isArray(type) ? type : [type];
    if (!allowed.includes(actual) && !(actual === 'integer' && allowed.includes('number'))) {
      return [...problems, `${path}: expected ${allowed.join('|')}, got ${actual}`];
    }
  }
  if ('const' in schema && JSON.stringify(schema['const']) !== JSON.stringify(value)) problems.push(`${path}: expected ${JSON.stringify(schema['const'])}`);
  if (Array.isArray(schema['enum']) && !schema['enum'].some((e) => JSON.stringify(e) === JSON.stringify(value))) problems.push(`${path}: ${JSON.stringify(value)} not in enum`);
  if (typeof schema['pattern'] === 'string' && typeof value === 'string' && !new RegExp(schema['pattern'], 'u').test(value)) problems.push(`${path}: does not match ${schema['pattern']}`);
  if (typeof schema['minimum'] === 'number' && typeof value === 'number' && value < schema['minimum']) problems.push(`${path}: below minimum`);
  if (typeof schema['maximum'] === 'number' && typeof value === 'number' && value > schema['maximum']) problems.push(`${path}: above maximum`);
  if (typeof schema['maxItems'] === 'number' && Array.isArray(value) && value.length > schema['maxItems']) problems.push(`${path}: more than ${schema['maxItems']} items`);
  if (typeOf(value) === 'object') {
    const obj = value as Record<string, unknown>;
    for (const name of (schema['required'] as string[] | undefined) ?? []) if (!(name in obj)) problems.push(`${path}: missing ${name}`);
    const props = (schema['properties'] as Record<string, Schema> | undefined) ?? {};
    for (const [name, sub] of Object.entries(obj)) {
      if (props[name] !== undefined) problems.push(...checkSchema(sub, props[name] as Schema, root, `${path}.${name}`));
      else if (schema['additionalProperties'] === false) problems.push(`${path}: unexpected property ${name}`);
    }
  }
  if (Array.isArray(value) && typeof schema['items'] === 'object') {
    value.forEach((item, i) => problems.push(...checkSchema(item, schema['items'] as Schema, root, `${path}[${i}]`)));
  }
  for (const part of (schema['allOf'] as Schema[] | undefined) ?? []) problems.push(...checkSchema(value, part, root, path));
  // oneOf: exactly one branch must fit, as JSON Schema requires.
  if (Array.isArray(schema['oneOf'])) {
    const fitting = (schema['oneOf'] as Schema[]).filter((part) => checkSchema(value, part, root, path).length === 0).length;
    if (fitting !== 1) problems.push(`${path}: fits ${fitting} oneOf branches, expected exactly 1`);
  }
  if (typeof schema['if'] === 'object' && checkSchema(value, schema['if'] as Schema, root, path).length === 0 && typeof schema['then'] === 'object') {
    problems.push(...checkSchema(value, schema['then'] as Schema, root, path));
  }
  return problems;
}
