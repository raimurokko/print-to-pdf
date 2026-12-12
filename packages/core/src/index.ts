/**
 * What: Public entry point of the core module.
 * Why: Command-line tool and browser extension import everything from here,
 *   so internal file layout can change without breaking them.
 * Security/quality: Re-exports only; no side effects on import.
 */
export { baseNameFromUrl, filenameFromUrl, MAX_BASE_BYTES, sanitizeBaseName, sanitizeSubfolder, sidecarFilename, stripSiteSuffix, truncateUtf8, uniqueFilename } from './filename.ts';
export { escapeHtml, footerTemplate, headerTemplate, type FooterInput, type HeaderInput } from './template.ts';
export { buildPrintSettings, type PrintInput, type PrintSettings, type PrintToPdfParams } from './print-options.ts';
export {
  buildEvidenceRecord, buildPdfDocumentInfo, EVIDENCE_SCHEMA, EVIDENCE_SCHEMA_VERSION, evidenceToJson, sha256Hex,
  type AdBlocking, type CaptureSource, type EvidenceInput, type EvidenceRecord, type PdfDocumentInfo,
} from './evidence.ts';
export { formatIsoWithOffset, formatPdfDate, localOffsetMinutes } from './time.ts';
export { localeFromTag, messagesFor, type Locale, type Messages } from './messages.ts';
export { cleanText, parseWebUrl, redactUrl } from './text.ts';
export { TOOL_NAME, TOOL_VERSION } from './version.ts';
export { capturePage, evidenceForCapture, type Capture, type CaptureOptions, type CdpSend } from './capture.ts';
export { applyPdfMetadata, pdfTextString, UnsupportedPdfError } from './pdf-metadata.ts';
