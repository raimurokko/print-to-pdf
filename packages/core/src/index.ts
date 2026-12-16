/**
 * What: Public entry point of the core module.
 * Why: Command-line tool and browser extension import everything from here,
 *   so internal file layout can change without breaking them.
 * Security/quality: Re-exports only; no side effects on import.
 */
export { baseNameFromUrl, filenameFromUrl, MAX_BASE_BYTES, sanitizeBaseName, sanitizeSubfolder, sidecarFilename, stripSiteSuffix, truncateUtf8, uniqueFilename } from './filename.ts';
export { escapeHtml, footerTemplate, headerTemplate, tlpBadge, type FooterInput, type HeaderInput } from './template.ts';
export { buildPrintSettings, type PrintInput, type PrintSettings, type PrintToPdfParams } from './print-options.ts';
export {
  buildEvidenceRecord, buildPdfDocumentInfo, EVIDENCE_SCHEMA, EVIDENCE_SCHEMA_VERSION, evidenceToJson, sha1Hex, sha256Hex,
  type AdBlocking, type CaptureSource, type ClockInfo, type EvidenceFile, type PdfAStatus, type EvidenceInput, type EvidenceRecord, type PageRecord, type WebArchiveInfo, type PdfDocumentInfo,
} from './evidence.ts';
export { formatIsoWithOffset, formatPdfDate, localOffsetMinutes } from './time.ts';
export { looksLikeBotCheck } from './botcheck.ts';
export { REDACTED_ADDRESS, redactClientAddress } from './clientaddress.ts';
export { localeFromTag, messagesFor, type Locale, type Messages } from './messages.ts';
export { cleanText, parseWebUrl, redactUrl } from './text.ts';
export { TOOL_NAME, TOOL_VERSION } from './version.ts';
export { subjectKeyIdentifier, subjectPublicKeyBits } from './der.ts';
export { articleFileFor, capturePage, PageChangedError, evidenceForCapture, pdfa3Copy, pdfaVariant, type Capture, type CaptureNote, type CaptureOptions, type CdpSend } from './capture.ts';
export {
  applyPdfMetadata, pdfTextString, toPdfA, UnsupportedPdfError, type PdfALevel, type PdfAOptions, type PdfAPart, type PdfAttachment,
} from './pdf-metadata.ts';
export { buildSrgbIcc, SRGB_DESCRIPTION } from './icc.ts';
export {
  BUNDLE_SUFFIX, buildManifest, bundleFileName, bundleFolderName, INDEX_NAME, indexLine, isBundleFolderName, MANIFEST_NAME,
  MANIFEST_SCHEMA, MANIFEST_SCHEMA_VERSION, manifestToJson, mediaTypeOf, TIMESTAMP_CHECK_NAME, TIMESTAMP_NAME, LEGACY_TIMESTAMP_NAME, EXTRA_TIMESTAMP, extraTimestampName, FILE_ROLES, validateBundleFile,
  type BundleFile, type FileRole, type IndexEntry, type Manifest,
} from './bundle.ts';
export {
  buildMarking, CONTENT_TRUST, DEFAULT_RATING, DEFAULT_RIGHTS, DEFAULT_TLP, machineTagsOf, parseRating, parseTlp, TLP_LABELS,
  type InformationCredibility, type Marking, type Rating, type SourceReliability, type TlpLabel,
} from './marking.ts';
export {
  buildTimeStampRequest, checkTimeStamp, hasQtstStatement, OID_QTST_STATEMENT, readTimeStampResponse, readTstInfo, TimeStampError, TSA_OID, toHex,
  verifyTokenSignature,
  type TimeStampSigner, type TimeStampToken,
} from './tsa.ts';
export {
  articleMarkdown, buildExtractorScript, cleanLongText, extractPage, normaliseDate, pageFacts,
  type ArticleHeader, type ArticleLink, type DatedValue, type PageExtract, type PageFacts,
} from './extract.ts';
export { defang, findIdentifiers, type Identifiers } from './identifiers.ts';
export { captureFullScreenshot, captureMhtml, MAX_MHTML_BYTES, MAX_SCREENSHOT_HEIGHT } from './archive.ts';
export { buildZip, compress, concatBytes, crc32, safeEntryName, type ZipEntry } from './zipwrite.ts';
export {
  buildWacz, buildWarc, headerPairs, NetworkRecorder, WACZ_AUTH_VERSION, type WaczSigner, redactUrlSecrets, surt, utf8Headers, withoutCredentials,
  type EventSession, type Exchange, type RecorderOptions, type WarcResult,
} from './webarchive.ts';
export { CLEANING_RULES_VERSION, cleanMarkdown, type CleanResult } from './mdclean.ts';
export {
  attributeOf, childElements, DEFAULT_XML_LIMITS, onlyChild, parseXml, textOf, XML_NAMESPACE, XmlError,
  type XmlAttribute, type XmlComment, type XmlDocument, type XmlElement, type XmlLimits, type XmlNode, type XmlText,
} from './xml.ts';
export { exclusiveC14n, type C14nOptions } from './c14n.ts';
export {
  MAX_ROBOTS_BYTES, MAX_TDMREP_BYTES, parseRobots, pathMatches, readTdmrepFile, reservationValue, robotsAllows, robotsFinding, summariseTdm, tdmFromHeaders, tdmFromMetas, tdmLine,
  type RobotsGroup, type TdmCheck, type TdmCheckOutcome, type TdmClaim, type TdmEvidence, type TdmFinding, type TdmSourceKind, type TdmStatus,
} from './tdm.ts';
export {
  buildNetworkEvidence, isPrivateAddress, REDACTED_PRIVATE, redactResponseHeaders,
  type DnsInfo, type NetworkEvidence, type NetworkHop, type RawNetwork, type TlsCertificate, type TlsInfo,
} from './network.ts';
export {
  buildCaptureLog, CAPTURE_LOG_NAME, CAPTURE_LOG_SCHEMA, CAPTURE_LOG_SCHEMA_VERSION, StepLog,
  type CaptureLog, type LogEnvironment, type LogStep,
} from './capturelog.ts';
export {
  MAX_TAGS, MAX_TOPICS, parseTag, parseTopic, TOPIC_SCHEMES, topicText, uniqueTags, uniqueTopics, type Topic,
} from './classification.ts';
export { ASSESSMENT_KINDS, CAPTURE_ID, captureEffectsFor, FILE_ORIGINS, type Assessment, type CaptureEffect, type Collector, type OriginalNote } from './evidence.ts';
export { statedManifestHash, TIMESTAMP_REPORT_NAME, timestampReport, type StampReportEntry } from './stampreport.ts';
export { addSectionIds, MAX_LISTED_SECTIONS, SECTION_KINDS, normaliseSectionText, SECTION_ID, stripSectionIds, type ArticleSection, type SectionKind } from './sections.ts';
export { INDEX_SCHEMA, INDEX_SCHEMA_VERSION } from './bundle.ts';
export {
  checkCustody, checkLineRef, checkPairs, checkPerformerRole, CUSTODY_ACTIONS, PERFORMER_ROLES, CUSTODY_SCHEMA, CUSTODY_SCHEMA_VERSION, custodyFileName, custodyLateStampName, custodyShapeProblem, custodyStampFolder, custodyStampName, MAX_EVENT_STAMPS, nextCustodyLine,
  type CustodyAction, type CustodyCheck, type PerformerRole, type CustodyEvent, type CustodyInput, type LineRef,
} from './custody.ts';
export { CAPTURE_REPORT_NAME, captureReport } from './report.ts';
export { levelProfile, parseProtectionLevel, PROTECTION_LEVELS, type LevelDefaults, type LevelProfile, type PlannedProtection, type ProtectionLevel } from './profile.ts';
export { buildCaseProof, CASE_ACTIONS, CASE_EVENT_SCHEMA, CASE_EVENT_SCHEMA_VERSION, CASE_FILE, CASE_LOG_FILE, CASE_PROOF_SCHEMA, CASE_STAMP_FOLDER, caseLeaf, caseRoot, checkCaseLog, inclusionPath, merkleRoot, nextCaseLine, nextCaseLineAfter, roleHints, sortedMembers, verifyCaseProof, verifyInclusion, type CaseAction, type OtherCase, type RoleHint, type ShareCount, type CaseEvent, type CaseInput, type CaseLogCheck, type CaseMember, type CaseProof, type CaseProofProblem } from './caselog.ts';
export {
  addSelectors, classifySelector, displaySelector, ftsPhrase, ftsQuery, MARK_END, MARK_START, MAX_QUERY_LENGTH, MAX_QUERY_TERMS, MAX_SELECTOR_LENGTH, MAX_SELECTORS, parseSearchQuery,
  parseSelectorsFile, removeSelectors, SELECTOR_KINDS, SelectorError, selectorQuery, SELECTORS_FILE, SELECTORS_SCHEMA, SELECTORS_SCHEMA_VERSION, selectorsToJson,
  type QueryTerm, type Selector, type SelectorKind, type SelectorsFile,
} from './selectors.ts';
export { caseReportFrame, caseReportHtml, strictestTlp, type CaseReportCapture, type CaseReportEvent, type CaseReportInput, type CaseReportSelector } from './casereport.ts';
export { EXPORT_FORMATS, EXPORT_NAMESPACE, exportName, exportUuid, STIX_EXTENSION_DEFINITION_ID, stixId, uuidV5, type ExportFormat } from './exportid.ts';
export {
  buildPersonalDataChoice, decidedPolicy, exportCollector, exportUrl, findPersonalData, openQuestions, parsePersonalDataSetting, PERSONAL_DATA_ACTIONS, PERSONAL_DATA_CHOICE_SCHEMA, PERSONAL_DATA_CHOICE_SCHEMA_VERSION,
  PERSONAL_DATA_KINDS, REDACTED_MARKS, redactPersonalData, resolvePersonalDataPolicy,
  type ChoiceFramework, type DecidedPolicy, type KnownValues, type PersonalDataAction, type PersonalDataChoice, type PersonalDataFinding, type PersonalDataKind, type PersonalDataPolicy, type PolicySource, type ResolvedPolicy,
} from './personaldata.ts';
export {
  BUNDLED_LEGAL_FRAMEWORKS, LEGAL_FRAMEWORK_SCHEMA, LEGAL_FRAMEWORK_SCHEMA_VERSION, legalFrameworkAge, LegalFrameworkError, legalFrameworkNotice, legalFrameworkProblems, NO_LEGAL_FRAMEWORK, parseLegalFramework,
  type LegalCheckStatus, type LegalFramework, type LegalFrameworkAge, type LegalSource, type TwoLanguageText,
} from './legalframework.ts';
export { DEVICE_ALG, DEVICE_KINDS, DEVICE_SCHEMA, DEVICE_SIGNATURE_BYTES, DEVICE_SIGNATURE_SCHEMA, deviceEntryProblem, deviceRecordProblem, deviceRegister, deviceSignatureProblem, deviceSignedText, deviceStanding, isDeviceId, REVOKE_REASONS, type DeviceKind, type DeviceRecord, type DeviceSignature, type DeviceStanding, type RegisteredDevice, type RegisteredDeviceEntry, type RevokeReason } from './device.ts';
export { encodeObjectId, headFiles, inventoryProblems, inventoryText, isLogicalPath, nextInventory, OCFL_INVENTORY_TYPE, OCFL_LAYOUT_CONFIG, OCFL_LAYOUT_EXTENSION, OCFL_LAYOUT_FILE, OCFL_OBJECT_DECLARATION, OCFL_ROOT_DECLARATION, OCFL_USER, ocflDigest, ocflObjectPath, sidecarText, versionName, versionNumber, versionChanges, versionTime, type OcflInventory, type OcflVersion, type VersionFiles } from './ocfl.ts';
