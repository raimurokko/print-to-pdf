/**
 * What: Script of the options page: shows and saves the download subfolder.
 * Why: Users want evidence sorted into a folder such as "Belege/Cyber".
 * Security/quality: Texts come from the extension's own language files and
 *   are set with textContent, never as HTML.
 */
import { loadSubfolder, saveSubfolder } from './settings.ts';

/**
 * What: Returns an element by id or fails loudly.
 * Why: The page is fixed; a missing element is a build error.
 * Security/quality: Avoids silent null access.
 */
function element<T extends HTMLElement>(id: string): T {
  const found = document.getElementById(id);
  if (found === null) throw new Error(`Missing element #${id}`);
  return found as T;
}

/**
 * What: Fills in texts and the current value, and handles saving.
 * Why: One small function keeps the page easy to follow.
 * Security/quality: The saved value is shown back in its cleaned form.
 */
async function init(): Promise<void> {
  const t = (key: string, subs?: string[]) => chrome.i18n.getMessage(key, subs);
  document.documentElement.lang = chrome.i18n.getUILanguage();
  document.title = t('optionsTitle');
  element('title').textContent = t('optionsTitle');
  element('folder-label').textContent = t('optionsFolderLabel');
  element('folder-hint').textContent = t('optionsFolderHint');
  element('save').textContent = t('optionsSave');
  const input = element<HTMLInputElement>('folder');
  const status = element('status');
  input.value = await loadSubfolder();
  element<HTMLFormElement>('form').addEventListener('submit', (event) => {
    event.preventDefault();
    void saveSubfolder(input.value).then((cleaned) => {
      input.value = cleaned;
      status.textContent = cleaned === '' ? t('optionsSavedRoot') : t('optionsSaved', [cleaned]);
    });
  });
}

void init();
