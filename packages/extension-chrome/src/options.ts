/**
 * What: Script of the options page: shows and saves the download subfolder
 *   and the TLP label.
 * Why: Users want evidence sorted into a folder such as "Belege/Cyber", and
 *   marked with who may receive it.
 * Security/quality: Texts come from the extension's own language files and
 *   are set with textContent, never as HTML.
 */
import { TLP_LABELS } from '@print-to-pdf/core';
import { loadSubfolder, loadTlp, saveSubfolder, saveTlp } from './settings.ts';

/** Message key with the plain-language meaning of each label. */
const TLP_TEXT_KEYS = {
  'TLP:CLEAR': 'tlpClear',
  'TLP:GREEN': 'tlpGreen',
  'TLP:AMBER': 'tlpAmber',
  'TLP:AMBER+STRICT': 'tlpAmberStrict',
  'TLP:RED': 'tlpRed',
} as const;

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
  element('tlp-label').textContent = t('optionsTlpLabel');
  element('tlp-hint').textContent = t('optionsTlpHint');
  element('save').textContent = t('optionsSave');
  const input = element<HTMLInputElement>('folder');
  const select = element<HTMLSelectElement>('tlp');
  for (const label of TLP_LABELS) {
    const option = document.createElement('option');
    option.value = label;
    option.textContent = `${label} – ${t(TLP_TEXT_KEYS[label])}`;
    select.append(option);
  }
  const status = element('status');
  input.value = await loadSubfolder();
  select.value = await loadTlp();
  element<HTMLFormElement>('form').addEventListener('submit', (event) => {
    event.preventDefault();
    void Promise.all([saveSubfolder(input.value), saveTlp(select.value)]).then(([cleaned, tlp]) => {
      input.value = cleaned;
      select.value = tlp;
      const where = cleaned === '' ? t('optionsSavedRoot') : t('optionsSaved', [cleaned]);
      status.textContent = `${where}\n${t('optionsSavedTlp', [tlp])}`;
    });
  });
}

void init();
