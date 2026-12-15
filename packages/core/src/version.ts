/**
 * What: Name and version of this tool, written into every evidence record and
 *   PDF.
 * Why: A later reader must know which version produced a file, for example to
 *   judge a known bug. A constant works in Node and in a browser extension,
 *   where package.json cannot be read at run time.
 * Security/quality: A test keeps this value equal to package.json.
 */
export const TOOL_NAME = 'print-to-pdf';
export const TOOL_VERSION = '0.22.2';
