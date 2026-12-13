/**
 * What: Recognises pages that show a bot check ("Just a moment…", a CAPTCHA,
 *   "Access denied") instead of the requested content.
 * Why: Some sites answer automated browsers with such a page. Saved as
 *   evidence it proves nothing about the article, so the user must be told
 *   clearly instead of getting a quiet "saved".
 * Security/quality: Detection only. The tool never solves, clicks through or
 *   works around such checks; it reports them. Short texts only, so that an
 *   article that merely writes about CAPTCHAs is not flagged.
 */

/**
 * Titles typical of challenge and block pages. The end check uses Unicode
 * letters, since \b only knows Latin word characters.
 */
const TITLE = /^(just a moment|client challenge|attention required|access denied|access to this page has been denied|security check|are you a robot|are you human|checking your browser|ddos-guard|verifying|one more step|pardon our interruption|request rejected|bot verification|un instant|einen moment|un momento|um momento|подождите|请稍候|請稍候)(?![\p{L}\p{N}])/iu;

/** Phrases typical of challenge and block pages. */
const TEXT = /(verify (that )?you are (a )?human|checking if the site connection is secure|checking your browser before accessing|enable javascript and cookies to continue|enter the characters (seen|you see) in the image|press (&|and) hold|performance (&|and) security by cloudflare|cloudflare ray id|incapsula incident id|ddos protection by|pardon our interruption|access to this page has been denied|px-captcha|why have i been blocked|request unsuccessful\. incapsula|you have been blocked|bestätigen sie, dass sie ein mensch sind|vérifiez que vous êtes un humain|verifica que eres humano|confirme que você é humano|подтвердите, что вы не робот|зачем потребовалась эта проверка|что-то в поведении вашего браузера|вы не робот|я не робот)/iu;

/** Above this many words a page is treated as real content. */
const MAX_WORDS = 300;

/**
 * What: Says whether title and visible text look like a bot check page.
 * Why: Lets the command line and the extension warn the user.
 * Security/quality: Pure function on untrusted page text; linear regular
 *   expressions without nested repetition, input length is capped.
 */
export function looksLikeBotCheck(title: string, text: string): boolean {
  const sample = text.slice(0, 20_000);
  const words = sample.split(/\s+/u).filter((w) => w.length > 0).length;
  if (words > MAX_WORDS) return false;
  return TITLE.test(title.trim().slice(0, 200)) || TEXT.test(sample);
}
