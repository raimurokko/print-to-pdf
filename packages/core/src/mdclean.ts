/**
 * What: Removes leftover page noise from the article Markdown with fixed
 *   rules: advert markers, newsletter and subscription boxes, broken
 *   fragments, leading navigation link lists, paging links, the controls of
 *   embedded video players, decorative or advert images, mail links,
 *   promotion texts found on many news sites, lone video durations, and
 *   screen-reader hints such as "(link is external)" in links.
 * Why: Readability finds the article, but news pages often leave parts of
 *   adverts, players and boxes inside it. Clean text is what later readers
 *   and language models need. No language model is used: every rule is
 *   predictable, testable and explainable.
 * Security/quality: Only removes, never adds or rewrites words (except
 *   turning mail links into plain text). Code blocks are never touched;
 *   tables, quotes and lists with content are kept. Every pattern is linear
 *   (no nested quantifiers). The number of removed blocks is reported, so a
 *   reader can see that cleaning happened; the PDF stays the evidence.
 */

/** Result of cleaning. */
export interface CleanResult {
  readonly markdown: string;
  /** Number of blocks (paragraphs, list items, images …) removed. */
  readonly removed: number;
}

/** Version of the rule set, written into the file so results can be traced. */
export const CLEANING_RULES_VERSION = 3;

/**
 * Whole blocks that are page furniture, not article text (German and
 * English). Compared after removing emphasis marks, case-insensitive.
 */
const BOILERPLATE = new Set([
  'anzeige', 'werbung', 'eigenwerbung', 'advertisement', 'advertising', 'ad', 'ads', 'reg ad', 'sponsored', 'gesponsert',
  'sponsored content', 'promoted', 'weiterlesen nach der anzeige', 'artikel geht nach der anzeige weiter', 'continue reading below',
  'story continues below advertisement', 'lesen sie auch', 'lesen sie auch:', 'mehr zum thema', 'mehr zum thema:', 'das könnte sie auch interessieren',
  'empfohlener redaktioneller inhalt', 'externer inhalt', 'related', 'related articles', 'read more', 'read more:', 'more on this',
  'you might also like', 'teilen', 'artikel teilen', 'share', 'share this', 'share this article', 'jetzt teilen', 'drucken', 'print',
  'jetzt abonnieren', 'abonnieren', 'subscribe', 'newsletter', 'zum newsletter', 'newsletter abonnieren', 'kommentare', 'kommentieren',
  'comments', 'zu den kommentaren', 'back', 'zurück', 'weiter', 'next', 'next →', '← previous', 'previous', 'mehr anzeigen', 'mehr laden',
  'load more', 'show more', 'zum artikel', 'video abspielen', 'play video', 'audio abspielen', 'artikel anhören', 'listen to this article',
  'schließen', 'close', 'menü', 'menu', 'suche', 'search', 'anmelden', 'sign in', 'log in', 'registrieren',
  // Call-to-action links standing alone.
  'jetzt aktivieren', 'mehr erfahren', 'hier klicken', 'zum angebot', 'jetzt testen', 'jetzt lesen', 'weiterlesen', 'learn more',
  'click here', 'sign up', 'try it now', 'get the app', 'app herunterladen', 'jetzt herunterladen',
  // French.
  'publicité', 'pub', 'contenu sponsorisé', 'lire aussi', 'à lire aussi', 'lire la suite', 'voir aussi', 'sur le même sujet',
  'partager', 'partager cet article', "s'abonner", 'abonnez-vous', 'commentaires', 'en savoir plus', 'cliquez ici', 'fermer',
  'rechercher', 'se connecter', 'retour', 'suivant', 'précédent', 'les plus lus',
  // Spanish.
  'publicidad', 'anuncio', 'contenido patrocinado', 'lee también', 'lea también', 'leer más', 'te puede interesar', 'noticias relacionadas',
  'compartir', 'suscríbete', 'suscribirse', 'comentarios', 'más información', 'haz clic aquí', 'cerrar', 'buscar', 'iniciar sesión',
  'volver', 'siguiente', 'anterior', 'ver más', 'lo más leído',
  // Portuguese.
  'publicidade', 'anúncio', 'conteúdo patrocinado', 'leia também', 'leia mais', 'veja também', 'compartilhar', 'partilhar', 'assine',
  'comentários', 'saiba mais', 'clique aqui', 'fechar', 'entrar', 'voltar', 'próximo', 'mais lidas',
  // Hebrew.
  'פרסומת', 'קראו עוד', 'קראו גם', 'שתפו', 'תגובות', 'כתבות נוספות', 'לכתבה המלאה',
  // Arabic.
  'إعلان', 'اعلان', 'إعلانات', 'اقرأ أيضا', 'اقرأ أيضاً', 'اقرأ ايضا', 'شارك', 'مشاركة', 'تابعنا', 'اشترك', 'التعليقات', 'المزيد',
  'اقرأ المزيد', 'أخبار ذات صلة', 'الأكثر قراءة', 'إغلاق', 'بحث', 'رجوع',
  // Chinese.
  '广告', '廣告', '相关阅读', '相关新闻', '相關新聞', '延伸阅读', '分享', '分享到', '返回顶部', '更多', '点击查看', '订阅', '评论', '热门推荐',
  // Russian.
  'реклама', 'читайте также', 'читать также', 'поделиться', 'подписывайтесь', 'подписаться', 'комментарии', 'подробнее', 'новости партнеров',
  'самое читаемое', 'закрыть', 'поиск', 'назад',
  // Ukrainian.
  'читайте також', 'поділитися', 'підписуйтесь', 'підписатися', 'коментарі', 'детальніше', 'новини партнерів', 'найпопулярніше', 'закрити',
  'пошук',
]);

/**
 * Promotion and screen-reader texts that appear on many news sites, matched
 * anywhere in a short block (for example "Klicken Sie hier, um sich Artikel
 * von … in der Google-Suche bevorzugt anzeigen zu lassen").
 */
const PROMO_BLOCK = /(in der google-suche bevorzugt|als bevorzugte quelle|preferred source on google|^\[?follow us on \**google\**\]?|add .{1,40} as a preferred source|^player: ?(video|audio)|^(video|audio)-?player\b|^lesedauer: ?\d+ ?min|^reading time: ?\d+ ?min|^temps de lecture ?: ?\d+ ?min|^lecture ?: ?\d+ ?min|^tiempo de lectura ?: ?\d+ ?min|^tempo de leitura ?: ?\d+ ?min|^время чтения:? ?\d+ ?мин|^час читання:? ?\d+ ?хв|^责任编辑[:：])/iu;

/** Lone time code (duration of an embedded video or audio). */
const TIME_CODE = /^\d{1,2}:\d{2}(:\d{2})?$/u;

/** Screen-reader hints inside link texts and link titles. */
const LINK_HINT = /\s*\((link is external|external link|opens in a new (window|tab)|öffnet (sich )?in (einem )?neuen (fenster|tab)|externer link)\)/giu;
const LINK_TITLE_HINT = /\s+"(link wird in einem neuen tab geöffnet|link öffnet in neuem fenster|opens in a new (window|tab)|external link|externer link)"\)/giu;

/**
 * Headings that are form labels of newsletter or sign-in boxes. Only removed
 * as headings: the same words in bold can be a table header with content.
 */
const BOILERPLATE_HEADINGS = new Set(['e-mail-adresse', 'email address', 'e-mail', 'email', 'passwort', 'password']);

/** Headings that start a box to be removed with its content. */
const BOX_HEADING = /(abonnieren|newsletter|subscribe|sign up for|jetzt bestellen|angebot sichern|ihr experten-paket|winterangebot|sommerangebot|weitere artikel|mehr artikel|meistgelesen|most read|empfehlungen|recommended|abonnez-vous|les plus lus|suscríbete|boletín|lo más leído|assine|mais lidas|النشرة البريدية|الأكثر قراءة|热门|相关阅读|подписк|самое читаемое|рассылк|розсилк|найпопулярніше)/iu;

/** Alternative texts of images that are controls, adverts or decoration. */
const NOISE_IMAGE_ALT = /^(|video abspielen|play|play video|abspielen|werbung|anzeige|ad|advertisement|banner|logo|icon|bild|image|foto|photo|placeholder|loading)$/iu;

/**
 * What: Splits Markdown into blocks (separated by blank lines), keeping
 *   fenced code blocks whole.
 * Why: Rules work on blocks; code must never be split or changed.
 * Security/quality: Pure helper.
 */
function blocks(markdown: string): string[] {
  const out: string[] = [];
  let current: string[] = [];
  let fence = false;
  for (const line of markdown.split('\n')) {
    if (/^\s*(```|~~~)/u.test(line)) fence = !fence;
    if (!fence && line.trim() === '') {
      if (current.length > 0) out.push(current.join('\n'));
      current = [];
    } else {
      current.push(line);
    }
  }
  if (current.length > 0) out.push(current.join('\n'));
  return out;
}

/**
 * What: Plain text of a block for comparing: no emphasis, link targets or
 *   heading marks.
 * Why: "**Anzeige**" and "Anzeige" are the same marker.
 * Security/quality: Pure helper.
 */
function plain(block: string): string {
  return block
    .replace(/!\[([^\]]*)\]\([^)]*\)/gu, '$1')
    .replace(/\[([^\]]*)\]\([^)]*\)/gu, '$1')
    .replace(/^#{1,6}\s*/gu, '')
    .replace(/[*_`]/gu, '')
    .replace(/\s+/gu, ' ')
    .trim()
    .toLowerCase();
}

/** Kinds of block that are always kept as they are. */
function isProtected(block: string): boolean {
  return /^\s*(```|~~~|\||>)/u.test(block) || /^ {4}\S/u.test(block);
}

/** A block that is a heading; returns its level, or 0. */
function headingLevel(block: string): number {
  const m = /^(#{1,6})\s/u.exec(block);
  return m === null ? 0 : (m[1] as string).length;
}

/**
 * What: Tells whether a block is a broken fragment: a lone bracket, an empty
 *   heading, a separator line, an empty link.
 * Why: Leftovers of removed boxes.
 */
function isFragment(block: string): boolean {
  const t = block.trim();
  return /^[[\]()|]$/u.test(t) || /^#{1,6}\s*$/u.test(t) || /^(\* ?\* ?\*|- ?- ?-|_ ?_ ?_)$/u.test(t) || /^\[\]\([^)]*\)$/u.test(t);
}

/**
 * What: Tells whether a block holds only images (possibly linked) whose
 *   alternative texts are empty, controls or adverts.
 * Why: Video placeholders and advert banners; images with a real
 *   description are kept.
 */
function isNoiseImageBlock(block: string): boolean {
  const images = [...block.matchAll(/!\[([^\]]*)\]\([^)]*\)/gu)];
  if (images.length === 0) return false;
  const rest = block.replace(/\[?!\[[^\]]*\]\([^)]*\)(\]\([^)]*\))?/gu, '').trim();
  return rest === '' && images.every((m) => NOISE_IMAGE_ALT.test((m[1] as string).trim()));
}

/** Words and values of media player controls (time codes, quality, speed …). */
const PLAYER_CONTROL = /^(\d{1,2}:\d{2}(:\d{2})?|\/|\d{3,4}p|(qualit(ät|y|é)|qualidade|calidad|wiedergabegeschwindigkeit|playback ?speed|speed|geschwindigkeit|vitesse|velocidad|velocidade)\w*|normal|auto|aus|off|an|on|back|zurück|retour|volver|voltar|untertitel\w*|subtitles?|captions?|sous-titres|subtítulos|legendas|audio|vollbild|fullscreen|stumm|mute|play|pause|0?[.,]\d{1,2}|[1-4]([.,]\d{1,2})?x?)$/iu;

/**
 * What: Tells whether a block is a short "control fragment": a few words or
 *   numbers without sentence punctuation.
 * Why: Candidates for the remains of embedded players.
 */
function isShortFragment(block: string): boolean {
  if (headingLevel(block) > 0 || /^\s*([-*+]|\d+\.)\s/u.test(block) || block.includes('\n') || /^\s*`/u.test(block)) return false;
  const t = plain(block);
  return t.length <= 40 && !/[.!?:;"“”»«)]$/u.test(t);
}

/** A list block whose items are all only links (navigation). */
function isLinkList(block: string): boolean {
  const items = block.split('\n').filter((l) => l.trim() !== '');
  return items.length > 0 && items.every((l) => /^\s*([-*+]|\d+\.)\s+\[[^\]]*\]\([^)]*\)\s*$/u.test(l));
}

/**
 * What: Cleans article Markdown with the fixed rules described above.
 * Why: See module comment.
 * Security/quality: Never throws; returns the original text if nothing
 *   applies.
 */
export function cleanMarkdown(markdown: string): CleanResult {
  const input = blocks(markdown);
  const keep: boolean[] = input.map(() => true);
  // 1. Single blocks: markers, fragments, noise images, paging links.
  input.forEach((block, i) => {
    if (isProtected(block)) return;
    const text = plain(block);
    if (BOILERPLATE.has(text.replace(/[:.]$/u, '')) || BOILERPLATE.has(text) || isFragment(block) || isNoiseImageBlock(block)) keep[i] = false;
    if ((text.length <= 200 && PROMO_BLOCK.test(text)) || TIME_CODE.test(text)) keep[i] = false;
    if (headingLevel(block) > 0 && BOILERPLATE_HEADINGS.has(text)) keep[i] = false;
  });
  // 2. Boxes: a heading such as "… abonnieren" and its content up to the
  //    next heading of the same or a higher level.
  for (let i = 0; i < input.length; i += 1) {
    const level = headingLevel(input[i] as string);
    if (level === 0 || !BOX_HEADING.test(plain(input[i] as string))) continue;
    keep[i] = false;
    for (let j = i + 1; j < input.length; j += 1) {
      const next = headingLevel(input[j] as string);
      if (next > 0 && next <= level) break;
      keep[j] = false;
    }
  }
  // 3. Runs of three or more short fragments that are mostly player
  //    controls (time codes, quality, speed). Short fragments alone are not
  //    enough: flattened data tables (for example lists of IP addresses or
  //    hashes) look just as short and must stay.
  //    Blocks already removed by rule 1 (such as time codes) do not break
  //    a run; they count as controls.
  for (let i = 0; i < input.length; ) {
    let j = i;
    while (j < input.length && (keep[j] === false || isShortFragment(input[j] as string))) j += 1;
    const run = input.slice(i, j);
    const controls = run.filter((block, k) => keep[i + k] === false || PLAYER_CONTROL.test(plain(block))).length;
    if (run.length >= 3 && controls / run.length >= 0.6) for (let k = i; k < j; k += 1) keep[k] = false;
    i = Math.max(j, i + 1);
  }
  // 4. Navigation link lists before the first real paragraph.
  for (let i = 0; i < input.length; i += 1) {
    const block = input[i] as string;
    if (keep[i] === false) continue;
    if (isLinkList(block)) {
      keep[i] = false;
      continue;
    }
    if (headingLevel(block) === 0 && plain(block).length >= 80) break;
  }
  // 5. A tiny fragment at the very end (for example "lay", left over from
  //    a removed layer) is not article text.
  for (let i = input.length - 1; i >= 0; i -= 1) {
    if (keep[i] === false) continue;
    const text = plain(input[i] as string);
    if (!isProtected(input[i] as string) && text.length <= 4 && !/[.!?)"“”»]$/u.test(text)) keep[i] = false;
    break;
  }
  const kept = input.filter((_, i) => keep[i] !== false).map((block) =>
    isProtected(block)
      ? block
      : block.replace(/\[([^\]]*)\]\(mailto:[^)]*\)/giu, '$1').replace(LINK_HINT, '').replace(LINK_TITLE_HINT, ')'),
  );
  return { markdown: kept.join('\n\n'), removed: input.length - kept.length };
}
