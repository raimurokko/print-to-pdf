/**
 * What: Reads a publication date (and a date of change) from the visible
 *   text at the start of an article, for pages that state their date only
 *   as text ("Datum 10.08.2022", "Published on 11 December 2026",
 *   "Date de la première version 19 novembre 2026").
 * Why: Many authority and CERT pages carry no machine-readable date at all,
 *   yet for evidence and for incident timelines the date matters.
 * Security/quality: Used only when no machine-readable date exists, and
 *   always marked as low confidence, so nobody mistakes it for a stated
 *   value. Labelled dates are preferred; an unlabelled date is only taken
 *   near the very start of the text. Dates outside 1990 to tomorrow are
 *   refused. The input is capped; the regular expressions have no nested
 *   repetition.
 */

/** Month names in the supported languages, mapped to month numbers. */
const MONTHS: ReadonlyMap<string, number> = new Map(
  [
    ['january jan januar jän jänner janvier janv enero ene janeiro jan января январь', 1],
    ['february feb februar feber février févr fevrier febrero fevereiro fev февраля февраль', 2],
    ['march mar märz maerz mars marzo março marco марта март', 3],
    ['april apr avril abril апреля апрель', 4],
    ['may mai mayo maio мая май', 5],
    ['june jun juni juin junio junho июня июнь', 6],
    ['july jul juli juillet juil julio julho июля июль', 7],
    ['august aug août aout agosto ago августа август', 8],
    ['september sep sept septembre septiembre setembro set сентября сентябрь', 9],
    ['october oct oktober octobre octubre outubro out октября октябрь', 10],
    ['november nov novembre noviembre novembro ноября ноябрь', 11],
    ['december dec dezember dez décembre déc decembre diciembre dic dezembro декабря декабрь', 12],
  ].flatMap(([names, n]) => (names as string).split(' ').map((name) => [name, n as number] as const)),
);

const MONTH = [...MONTHS.keys()].sort((a, b) => b.length - a.length).join('|');

/** Date forms, each with named groups y, m, d (m may be a month name). */
const FORMS: readonly RegExp[] = [
  /(?<y>(?:19|20)\d{2})-(?<m>\d{1,2})-(?<d>\d{1,2})(?!\d)/u,
  /(?<y>(?:19|20)\d{2})[ /.](?<m>\d{1,2})\/(?<d>\d{1,2})(?!\d)/u,
  /(?<!\d)(?<d>\d{1,2})\.(?<m>\d{1,2})\.(?<y>(?:19|20)\d{2})(?!\d)/u,
  new RegExp(`(?<!\\d)(?<d>\\d{1,2})(?:er)?\\.?\\s+(?:de\\s+)?(?<m>${MONTH})\\.?\\s+(?:de\\s+)?(?<y>(?:19|20)\\d{2})(?!\\d)`, 'iu'),
  new RegExp(`(?<![\\p{L}])(?<m>${MONTH})\\.?\\s+(?<d>\\d{1,2}),?\\s+(?<y>(?:19|20)\\d{2})(?!\\d)`, 'iu'),
  /(?<y>(?:19|20)\d{2})\s*年\s*(?<m>\d{1,2})\s*月\s*(?<d>\d{1,2})\s*日/u,
];

/** Words before a date that say it is the publication date. */
const LABEL_PUBLISHED = /(?<![\p{L}])(veröffentlicht|erschienen|erstellt|datum|published|posted|publication|release date|date de (la )?première version|publié|date|publicado|publicação|fecha|data|опубликовано|дата публикации|дата|发布时间|发布日期|日期|公開日|تاريخ النشر|نشر)( (am|on|le|el|em|в))?\s*[:：\-–|]?\s*$/iu;

/** Words before a date that say it is the date of the last change. */
const LABEL_MODIFIED = /(?<![\p{L}])(aktualisiert|zuletzt geändert|geändert|stand|update[d]?|last update[d]?|modified|mis à jour|date de (la )?dernière version|dernière mise à jour|actualizado|atualizado|обновлено|更新时间|更新日期|更新日)( (am|on|le|el|em|в))?\s*[:：\-–|]?\s*$/iu;

/** Words before a number that make it something other than a date. */
const NOT_A_DATE = /(?<![\p{L}])(version|ver\.?|v|release|build|nr\.?|no\.?|§)\s*$/iu;

/** Words right after a date ("2026-12-01 (Initial)"). */
const AFTER_PUBLISHED = /^\s*\(?\s*(initial|first|erstveröffentlichung)\b/iu;
const AFTER_MODIFIED = /^\s*\(?\s*(update[d]?|revised|aktualisiert)\b/iu;

/** Text looked at, and how far into it an unlabelled date may stand. */
const MAX_TEXT = 3000;
const MAX_UNLABELLED_OFFSET = 600;

/** One date found in the text. */
interface Found {
  readonly at: number;
  readonly end: number;
  readonly value: string;
}

/**
 * What: Turns the matched parts into an ISO date, if it is a real date.
 * Why: "31.02.2026" or a month name typo must not become a date.
 * Security/quality: Range checks for day, month and year.
 */
function toIso(y: string, m: string, d: string, latest: number): string | undefined {
  const year = Number(y);
  const month = /^\d+$/u.test(m) ? Number(m) : MONTHS.get(m.toLowerCase().replace(/\.$/u, ''));
  const day = Number(d);
  if (month === undefined || month < 1 || month > 12 || day < 1 || day > 31 || year < 1990) return undefined;
  const check = new Date(Date.UTC(year, month - 1, day));
  if (check.getUTCMonth() !== month - 1 || check.getTime() > latest) return undefined;
  return `${y}-${String(month).padStart(2, '0')}-${String(day).padStart(2, '0')}`;
}

/**
 * What: Lists every date in the text with its position.
 * Why: Labels are judged by what stands right before or after each date.
 * Security/quality: Overlapping matches of different forms are dropped.
 */
function allDates(text: string, latest: number): Found[] {
  const found: Found[] = [];
  for (const form of FORMS) {
    const global = new RegExp(form.source, `${form.flags}g`);
    for (const m of text.matchAll(global)) {
      const g = m.groups ?? {};
      const value = toIso(g['y'] ?? '', g['m'] ?? '', g['d'] ?? '', latest);
      const at = m.index ?? 0;
      const end = at + m[0].length;
      if (value !== undefined && !found.some((f) => at < f.end && end > f.at)) found.push({ at, end, value });
    }
  }
  return found.sort((a, b) => a.at - b.at);
}

/** Result: dates and whether a label backed them. */
export interface TextDates {
  readonly published?: { readonly value: string; readonly labelled: boolean };
  readonly modified?: { readonly value: string };
}

/**
 * What: Finds the publication and change dates in the start of a text.
 * Why: See the module comment.
 * Security/quality: Pure function; `now` is passed in for tests.
 */
export function datesFromText(text: string, now: Date = new Date()): TextDates {
  const sample = text.replace(/\s+/gu, ' ').slice(0, MAX_TEXT);
  const latest = now.getTime() + 24 * 60 * 60 * 1000;
  let published: TextDates['published'];
  let modified: TextDates['modified'];
  let firstFree: Found | undefined;
  for (const f of allDates(sample, latest)) {
    const before = sample.slice(Math.max(0, f.at - 45), f.at);
    const after = sample.slice(f.end, f.end + 25);
    const isModified = LABEL_MODIFIED.test(before) || AFTER_MODIFIED.test(after);
    const isPublished = !isModified && (LABEL_PUBLISHED.test(before) || AFTER_PUBLISHED.test(after));
    // "version 1.2.2026" is a version number, unless a label says otherwise
    // ("Date de la première version 19 novembre 2026").
    if (!isModified && !isPublished && NOT_A_DATE.test(before)) continue;
    if (isModified && modified === undefined) modified = { value: f.value };
    else if (isPublished && published === undefined) published = { value: f.value, labelled: true };
    else if (!isModified && firstFree === undefined && f.at <= MAX_UNLABELLED_OFFSET) firstFree = f;
  }
  if (published === undefined && firstFree !== undefined) published = { value: firstFree.value, labelled: false };
  return { ...(published === undefined ? {} : { published }), ...(modified === undefined ? {} : { modified }) };
}
