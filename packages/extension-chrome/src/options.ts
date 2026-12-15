/**
 * What: Script of the options page: shows and saves the download subfolder,
 *   the TLP label, and the pseudonym and virtual identity of the person
 *   capturing.
 * Why: Users want evidence sorted into a folder such as "Belege/Cyber", and
 *   marked with who may receive it.
 * Security/quality: Texts come from the extension's own language files and
 *   are set with textContent, never as HTML.
 */
import { TLP_LABELS } from '@print-to-pdf/core';
import { loadCollector, loadFullCapture, loadSubfolder, loadTimestamp, loadTlp, saveCollector, saveFullCapture, saveSubfolder, saveTimestamp, saveTlp } from './settings.ts';
import { AUTHORITY_ORIGINS } from './timestamp.ts';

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
  element('pseudonym-label').textContent = t('optionsPseudonymLabel');
  element('pseudonym-hint').textContent = t('optionsPseudonymHint');
  element('persona-label').textContent = t('optionsPersonaLabel');
  element('persona-hint').textContent = t('optionsPersonaHint');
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
  const pseudonym = element<HTMLInputElement>('pseudonym');
  const persona = element<HTMLInputElement>('persona');
  const collector = await loadCollector();
  pseudonym.value = collector.pseudonym ?? '';
  persona.value = collector.persona ?? '';
  element<HTMLFormElement>('form').addEventListener('submit', (event) => {
    event.preventDefault();
    void Promise.all([saveSubfolder(input.value), saveTlp(select.value), saveCollector(pseudonym.value, persona.value)]).then(([cleaned, tlp, who]) => {
      input.value = cleaned;
      select.value = tlp;
      pseudonym.value = who.pseudonym ?? '';
      persona.value = who.persona ?? '';
      const where = cleaned === '' ? t('optionsSavedRoot') : t('optionsSaved', [cleaned]);
      const named = who.pseudonym === undefined && who.persona === undefined ? t('optionsSavedNoCollector') : t('optionsSavedCollector', [who.pseudonym ?? '–', who.persona ?? '–']);
      status.textContent = `${where}\n${t('optionsSavedTlp', [tlp])}\n${named}`;
    });
  });
}

/**
 * What: The switch for MHTML and screenshot, with the confirmation dialog.
 * Why: These files contain the user's own view of the page (name, account
 *   and subscription details). They are only switched on after a double
 *   opt-in: the switch, then a dialog whose button works only after the
 *   user ticks "I understand". While on, a banner stays at the top.
 * Security/quality: Switching off needs no confirmation and takes effect at
 *   once. The stored state is read back after every change, so the page
 *   always shows what is really stored.
 */
async function initFullCapture(t: (key: string) => string): Promise<void> {
  element('full-heading').textContent = t('optionsFullHeading');
  element('full-label').textContent = t('optionsFullSwitch');
  element('full-hint').textContent = t('optionsFullHint');
  element('full-archive-hint').textContent = t('optionsFullArchiveHint');
  element('full-banner').textContent = t('optionsFullBanner');
  element('full-dialog-title').textContent = t('optionsFullDialogTitle');
  element('full-dialog-text').textContent = t('optionsFullDialogText');
  element('full-dialog-text2').textContent = t('optionsFullDialogText2');
  element('full-ack-label').textContent = t('optionsFullAck');
  element('full-confirm').textContent = t('optionsFullConfirm');
  element('full-cancel').textContent = t('optionsFullCancel');
  const toggle = element<HTMLInputElement>('full');
  const dialog = element<HTMLDialogElement>('full-dialog');
  const ack = element<HTMLInputElement>('full-ack');
  const confirm = element<HTMLButtonElement>('full-confirm');
  const status = element('full-status');
  const show = async (message?: string) => {
    const on = await loadFullCapture();
    toggle.checked = on;
    element('full-banner').hidden = !on;
    if (message !== undefined) status.textContent = message;
  };
  toggle.addEventListener('change', () => {
    if (toggle.checked) {
      toggle.checked = false;
      ack.checked = false;
      confirm.disabled = true;
      dialog.showModal();
    } else {
      void saveFullCapture(false).then(() => show(t('optionsFullOff')));
    }
  });
  ack.addEventListener('change', () => {
    confirm.disabled = !ack.checked;
  });
  confirm.addEventListener('click', () => {
    if (!ack.checked) return;
    dialog.close();
    void saveFullCapture(true).then(() => show(t('optionsFullOn')));
  });
  element('full-cancel').addEventListener('click', () => dialog.close());
  await show();
}

/**
 * What: The switch for time-stamps.
 * Why: Time-stamps need network access to two time-stamp authorities;
 *   Chrome asks the user for that permission when the switch is turned on.
 * Security/quality: Without the user's "Allow" in Chrome's own prompt the
 *   switch stays off. Switching off also gives the permission back.
 */
async function initTimestamp(t: (key: string) => string): Promise<void> {
  element('stamp-heading').textContent = t('optionsStampHeading');
  element('stamp-label').textContent = t('optionsStampSwitch');
  element('stamp-hint').textContent = t('optionsStampHint');
  const toggle = element<HTMLInputElement>('stamp');
  const status = element('stamp-status');
  toggle.checked = await loadTimestamp(AUTHORITY_ORIGINS);
  toggle.addEventListener('change', () => {
    if (toggle.checked) {
      void chrome.permissions.request({ origins: AUTHORITY_ORIGINS }).then(async (granted) => {
        await saveTimestamp(granted);
        toggle.checked = granted;
        status.textContent = t(granted ? 'optionsStampOn' : 'optionsStampDenied');
      });
    } else {
      void saveTimestamp(false)
        .then(() => chrome.permissions.remove({ origins: AUTHORITY_ORIGINS }))
        .then(() => {
          status.textContent = t('optionsStampOff');
        });
    }
  });
}

void init()
  .then(() => initFullCapture((key) => chrome.i18n.getMessage(key)))
  .then(() => initTimestamp((key) => chrome.i18n.getMessage(key)));
