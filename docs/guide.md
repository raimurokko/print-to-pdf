<img src="../packages/extension-chrome/static/icons/icon-128.png" alt="" width="64" align="right">

# Guide

[Deutsch](anleitung.md) · **English**

print-to-pdf saves web pages as **evidence PDFs**. Each PDF shows the page title and the retrieval time at the top, and the full address and page number at the bottom. Next to it is a JSON file with the same details and a checksum. This lets you show later what a page said, and when.

There are two ways to use it:

| | **Chrome extension** | **Command line** |
|---|---|---|
| Best for | single pages you are reading | many addresses at once (link list) |
| Cookies and sign-in | yes – as in your Chrome | no |
| Cookie banners, paywalls | already dismissed or signed in | may appear in the PDF |
| Saved to | Chrome's download folder, optionally a subfolder | `~/Downloads` or a folder you choose |

**Rule of thumb:** Use the command line for link lists. If a PDF only shows a cookie banner or a paywall, save the same page with the extension.

---

## Contents

1. [Setup (once)](#1-setup-once)
2. [Chrome extension](#2-chrome-extension)
3. [Command line](#3-command-line)
4. [What is saved](#4-what-is-saved)
5. [Troubleshooting](#5-troubleshooting)

---

## 1. Setup (once)

You need:

- **Google Chrome** (current version)
- **Node.js 24 or newer** – check with `node --version`, otherwise install it from [nodejs.org](https://nodejs.org)
- this project folder on your computer (for example with `git clone` or as a ZIP from GitHub)

Open a terminal in the project folder (where `README.md` is) and install the building blocks:

```bash
npm install
```

You only need to do this once – and again when you get a new version of the project.

---

## 2. Chrome extension

### 2.1 Build the extension

In the project folder:

```bash
npm run build
```

This creates the folder `packages/extension-chrome/dist`. Chrome loads this folder in the next step.

### 2.2 Load it into Chrome

1. Open the address **`chrome://extensions`** in Chrome.
2. Turn on **Developer mode** (switch in the top right corner).
3. Click **Load unpacked** (top left).
4. Select the folder **`packages/extension-chrome/dist`** and confirm.
5. The extension **Evidence PDF** appears in the list.
6. To pin it: click the **puzzle icon** in the toolbar and the **pin** next to "Evidence PDF". The icon (a document with a green tick) is now always visible.

> Chrome may remind you at start-up that developer mode extensions are active. This is normal for extensions you load yourself.

### 2.3 Save a page

1. Open the page. Dismiss cookie banners and sign in if needed, until you can read the article.
2. Click the **Evidence PDF** icon.
3. A yellow bar appears briefly: *"Evidence PDF" started debugging this browser*. This is **expected**: the extension uses this access to print the page as PDF. The bar goes away by itself. Please do not click "Cancel" while saving.
4. The icon shows the status:
   - **…** – saving
   - **OK** (green) – done; point at the icon to see the file name
   - **!** (red) – error; point at the icon to see the reason

PDF and JSON go to **Chrome's download folder**.

### 2.4 Choose a subfolder (optional)

1. Right-click the **Evidence PDF** icon → **Options**.
2. Enter a subfolder, for example `Evidence/Cyber`, and click **Save**.

Chrome only allows folders **inside** the download folder. Leave the field empty to save directly in the download folder.

### 2.5 Update and remove

- **New version:** run `npm install` and `npm run build` in the project folder, then click the **circular arrow** (Reload) next to "Evidence PDF" at `chrome://extensions`.
- **Remove:** click **Remove** next to "Evidence PDF" at `chrome://extensions`.

---

## 3. Command line

### 3.1 Create a link list

A text file, for example `links.txt`, with **one address per line**. Empty lines and lines starting with `#` are skipped:

```text
# Cyber incidents December
https://www.heise.de/news/Jugendherbergen-warnen-nach-Cyberangriff-vor-WhatsApp-Phishing-11558144.html
https://netzpolitik.org/2026/oeffentliche-verwaltung-bund-weicht-rechtliche-huerden-fuer-ki-einsatz-auf/
```

### 3.2 Run it

In the project folder:

```bash
node packages/cli/src/main.ts links.txt
```

The pages are loaded and saved one after another. You see the progress and, at the end, a summary:

```text
Ad filter: on (lists from 2026-12-12T00:46:44+01:00)
[1/2] https://www.heise.de/news/…
      saved: Jugendherbergen-warnen-nach-Cyberangriff-vor-WhatsApp-Phishing.pdf
      Adverts/trackers blocked: 3
[2/2] https://netzpolitik.org/2026/…
      saved: oeffentliche-verwaltung-bund-weicht-rechtliche-huerden-fuer-ki-einsatz-auf.pdf

Done: 2 saved, 0 failed. Folder: ~/Downloads
```

If something went wrong, every affected address is listed under **Failed:** with the reason. You can copy these addresses into a new list and try again – or save them with the extension.

### 3.3 Options

| Option | Meaning | Example |
|---|---|---|
| `--out <folder>` or `-o` | output folder (created if needed) | `--out ~/Evidence/Cyber` |
| `--timeout <seconds>` | time limit per page, 5–600 (default 60) | `--timeout 120` |
| `--lang de` / `--lang en` | language of the output and in the PDF | `--lang en` |
| `--no-adblock` | do **not** filter out adverts – save the page as delivered | `--no-adblock` |
| `--chrome <path>` | use a different Chrome | `--chrome "/Applications/Google Chrome Beta.app/Contents/MacOS/Google Chrome Beta"` |
| `--help` | show help | |
| `--version` | show the version | |

**Set the output folder permanently:** Instead of passing `--out` every time, set the variable `PRINT_TO_PDF_OUT`, for example in `~/.zshrc`:

```bash
export PRINT_TO_PDF_OUT=~/Evidence/Cyber
```

Order: `--out` before `PRINT_TO_PDF_OUT` before `~/Downloads`.

**List from another program:** Pass `-` instead of a file name to read the list from standard input:

```bash
pbpaste | node packages/cli/src/main.ts -
```

### 3.4 Good to know

- Chrome runs **invisibly and without your sign-ins and cookies**. Each address opens in a fresh, empty environment.
- That is why some pages (for example heise online) may show **only the cookie banner** in the PDF. Save those pages with the extension.
- **Ad filter:** By default the command line blocks adverts and trackers while loading and hides leftover ad boxes. It uses the same public lists as ad blockers like uBlock Origin (EasyList, EasyPrivacy and others). The lists are downloaded at most once a week and kept on your computer (macOS: `~/Library/Caches/print-to-pdf`). Without internet the last copy is used; if there is none, the page is saved without filter. The filter adds **no scripts** to the page; it only hides things. It **never accepts cookies**; many cookie pop-ups still disappear because they come from ad servers. The JSON file says under `adBlocking` whether and how the page was filtered.
- Pages you may only read **with consent or a subscription** (for example Spiegel, t-online) still show that choice. Save those pages with the extension.
- Pages that report an error (for example "404 not found") are **not** saved as PDF; they are listed as failed.
- Exit codes for scripts: `0` = everything saved, `1` = at least one page failed, `2` = wrong use.

---

## 4. What is saved

Each page gives two files with the same name:

| File | Content |
|---|---|
| `title-from-the-address.pdf` | print layout of the page, A4, without background colours and images; header with title and retrieval time, footer with address and "Page x of y" |
| `title-from-the-address.json` | evidence data for processing by software |

**File name:** taken from the address, without article number and extension. If the name exists, " (1)", " (2)" … is added. **Nothing is ever overwritten.**

**Example JSON file:**

```json
{
  "schema": "print-to-pdf/evidence",
  "schemaVersion": 1,
  "url": "https://www.heise.de/news/…-11558144.html",
  "finalUrl": "https://www.heise.de/news/…-11558144.html",
  "redirected": false,
  "title": "Jugendherbergen warnen nach Cyberangriff vor WhatsApp-Phishing | heise online",
  "retrievedAt": "2026-12-11T23:01:46+01:00",
  "pdf": {
    "fileName": "Jugendherbergen-warnen-nach-Cyberangriff-vor-WhatsApp-Phishing.pdf",
    "sha256": "870f609d…",
    "sizeBytes": 1043552,
    "media": "print",
    "printBackground": false,
    "paper": "A4"
  },
  "tool": { "name": "print-to-pdf", "version": "0.1.0", "source": "cli" },
  "adBlocking": {
    "mode": "filter-lists",
    "lists": ["easylist/easylist.txt", "easylist/easyprivacy.txt", "…"],
    "listsFetchedAt": "2026-12-12T00:46:44+01:00",
    "blockedRequests": 3,
    "hiddenElements": true
  }
}
```

`adBlocking.mode` means: `filter-lists` = with ad filter (command line), `off` = no filter (`--no-adblock`), `unavailable` = filter wanted but lists could not be loaded, `browser` = printed as the page looked in your Chrome – with any ad blocker you may have installed there (extension).

- `url` – address asked for; `finalUrl` – address after redirects
- `retrievedAt` – retrieval time with time zone
- `pdf.fileName` – the **actual** file name of the PDF (including " (1)")
- `pdf.sha256` – checksum of the PDF

**Check that a PDF is unchanged** (macOS/Linux):

```bash
shasum -a 256 "title-from-the-address.pdf"
```

If the value matches `pdf.sha256` in the JSON file, the PDF has not changed since it was saved.

Title, address and retrieval time are also in the PDF's **document properties** (in Preview: *Tools → Show Inspector*).

---

## 5. Troubleshooting

| Problem | Solution |
|---|---|
| Extension: red **!** with "No access to this page" | Another tool is using the tab (developer tools, another extension). Close it and click again; reload the tab if needed. |
| Extension: "This page cannot be saved" | Only pages with `http` or `https` work – not `chrome://…`, new tabs or local files. |
| Extension: clicking does nothing | Check at `chrome://extensions` that "Evidence PDF" is turned on; reload it if needed. |
| Command line: "Could not start Chrome" | Is Google Chrome installed? Otherwise give the path with `--chrome`. |
| Command line: "Time limit … exceeded" | Slow page: try `--timeout 120`. |
| An image that belongs to the article is missing | Rarely the ad filter blocks too much. Save the same page with `--no-adblock`. |
| PDF only shows a cookie banner or paywall | Open the page in your own Chrome, dismiss the banner or sign in, then save it with the extension. |
| `node: command not found` or errors with `.ts` files | Install Node.js 24 or newer (`node --version`). |
