# THREATIFY

A Windows desktop app that warns about phishing links, scam messages,
suspicious emails, screenshots or QR codes of scams, and break-in attempts
on the PC's own Windows sign-in. A C++ rule engine always decides the base
score. Gemini, or a phishing model that runs on the PC, adds a second
opinion. Warnings can sync to a Supabase account.

## What it checks

| Screen | How |
|---|---|
| Link | Lookalikes of 12 brands by edit distance (`paypa1.com`, `micros0ft-login.com`), brand names inside other domains (`appleid.apple.com.verify.cn`, `pay-pal-login.com`, `paypal-verify.s3.amazonaws.com`), short brands glued to scam words (`appleid-locked.com`, `hblmobile.com`), `rn` for `m` (`rnicrosoft-login.com`), a real-looking address before `@` or after a backslash, raw IP addresses in any form browsers accept (`010.010.010.010`, `0x7f000001`), punycode and non-Latin letters (`аррӏе.com`). Also checks a blocklist of known phishing links (OpenPhish, plus URLhaus with a free key) held in a C++ hash table, and the domain's age from the registry's RDAP service (found through IANA's bootstrap list): under 30 days is suspicious. Registries without RDAP, such as `.pk`, and zones run by someone else, such as `.ac.uk`, give "age unknown" and no points. The brands' own country domains (`amazon.de`, `google.co.uk`, `blog.google`) are trusted, except typo and free endings such as `.co`, `.cm` and `.tk`. Brands outside the 12, brand names only in the path (`sites.google.com/view/paypal-login`) and open redirects on real sites are not caught by the rules; ordinary words that contain a brand (`amazonia.org`) score Medium. |
| Message | 40 pressure/money phrases (24 English, 16 Roman Urdu such as "otp bhej", "account band ho", "verify karein"), plus every link inside, also links written without `http` (`paypa1.com/login`) when they end in a common domain ending. Urdu script needs Gemini. |
| Email (`.eml`) | Display-name spoofing, lookalike sender domain, Reply-To mismatch, a second From or Content-Type header, SPF/DKIM/DMARC results, link text that hides a different link, `invoice.pdf.exe` double extensions, risky attachments (programs, scripts, `.html`, `.svg`, OneNote `.one`, disk images; a trailing dot or space is ignored, as Windows does). Every different link is checked (up to 5,000; more adds a Medium warning), and a dangerous attachment is listed even after 20 harmless ones. |
| Screenshot / QR | QR codes decoded on the PC (jsQR) and their link checked; a QR with a sentence in it is checked like a message. Text read by Gemini, or by tesseract.js offline, then checked like a message. |
| Logins on this PC | Windows Security log events 4624/4625: 5+ wrong passwords in 10 minutes, password spraying (5+ user names from one address), remote desktop attempts, success right after failures. The scan and `.evtx` import read the newest 2,000 logon events (service logons count too) and say so when that limit was reached; `.xml` files are read up to 5,000 events. |
| Clipboard watcher | Optional. Notifies about copied links, text or images that score Medium or High. |

Data structures written by hand in `src/core`: a hash map (separate
chaining, FNV-1a, rehash above load factor 0.75), a queue for the
10-minute window, a stack for undo, and the report linked list with
linear search and bubble sort (History's search and sort run on it).

## Requirements

- Windows 10 or 11
- Node.js 22.9+
- g++ with C++14 (MinGW; `build.bat` builds a static `threatify.exe`)

## Run it

```powershell
npm install
npm run build      # threatify.exe and tests.exe
npm run dev        # opens the desktop app
```

Closing the window keeps THREATIFY in the tray; use the tray menu's Quit.

### New PC: `npm run setup`

The secrets are not in the repository. `npm run setup` asks for a Supabase
personal access token (make one at supabase.com/dashboard/account/tokens,
or set `SUPABASE_ACCESS_TOKEN`), finds the project named THREATIFY and
writes `threatify.conf` (project URL and publishable key) and `.env`
(the Gemini key, kept in the project's Supabase Vault as
`threatify_gemini_api_key`). It also saves the Gemini key as the Windows
user variable `THREATIFY_GEMINI_API_KEY` for the app (`--no-user-env`
skips that). The token is not saved, nothing secret is printed, and
existing files are kept unless `--force` is given. A token can manage
every project in the account: revoke it after setup if it was made for
this.

To change the stored Gemini key, run in the Supabase SQL editor:
`select vault.update_secret((select id from vault.secrets where name = 'threatify_gemini_api_key'), 'NEW-KEY');`

### Gemini key

Settings → *Gemini API key*: paste a free key from aistudio.google.com.
It is stored encrypted for the Windows user (Electron `safeStorage`).
Without one, `THREATIFY_GEMINI_API_KEY` or `gemini_api_key` from the
environment or `.env` is used (`.env` is read by `npm run eval` only).

### AI modes (Settings)

- **Gemini first**: Gemini, then the model on this PC if Gemini fails or
  hits its limit, then rules only. The result says which one answered.
- **This PC only**: the local `models\bert-small-phishing` model; nothing
  leaves the PC. Screenshots are read with tesseract.js.
- **Rules only**: no AI.

The local model and the OCR data are in `models\` and are loaded from
there; nothing is downloaded at runtime.

## Supabase (optional cloud history)

1. Create a Supabase project. In the SQL Editor, run
   `supabase\schema.sql` (safe to run more than once; it also upgrades the
   console version's table).
2. Copy `threatify.conf.example` to `threatify.conf` and fill in the
   project URL and the **publishable** key.
3. Restart the app, then Settings → Account → create an account or sign in.

Warnings are saved on the PC first (`%APPDATA%\threatify\reports.json`)
and uploaded every minute and after the PC wakes. Retries can't duplicate
a row (`client_id` is unique). Row-level security limits every user to
their own rows. Text the clipboard watcher checks is kept on this PC
unless you allow cloud use in Settings; without it, its link domains are
also kept out of Supabase (they are still looked up in the public
registry to get their age). Each Supabase account sees only its own
history, also when two people use the same PC. Warnings made while nobody
is signed in belong to no account: they are uploaded to the first account
that signs in on that PC.

Never put a Supabase service-role key in this app or in `threatify.conf`.

## Tests

- `tests.exe`: C++ unit tests and labelled data sets (URLs, emails,
  sample Windows logs). Exits 1 on any failure.
- `npm run test:sync`: the sync logic in `app/main/store.js` against a
  stand-in cloud (retries, deletes on two PCs, refused rows, sign-out and
  account switch during a sync).
- `npm run smoke`: runs the desktop modules inside Electron without a
  window. Covers the engine, blocklist, email, QR, screenshot OCR, event
  log, and history search and sort.
- `npm run eval`: rules only vs rules + local model vs rules + Gemini.
  Gemini calls are spaced 4.5 s apart to stay under the free tier's
  per-minute limit, and each row prints which AI actually answered.
- `tests\MANUAL.md`: the checks that need an administrator prompt, the
  tray, a second PC or the installer.

### Evaluation (`npm run eval`, 20 Dec 2026)

A warning counts as a flag at score 4 or more (Medium); for messages and
URLs with rules only, any score above 0 counts.

| Data set | Mode | Precision | Recall | Who answered |
|---|---|---:|---:|---|
| 50 messages | Rules only | 77.8% | 70.0% | — |
| | Rules + local model | 65.6% | 70.0% | local 50 |
| | Rules + Gemini | 90.3% | 93.3% | Gemini 45, local 5 |
| 32 URLs | Rules only | 100% | 100% | — |
| | Rules + local model | 100% | 100% | local 32 |
| | Rules + Gemini | 100% | 100% | Gemini 30, local 2 |
| 18 emails | Rules only | 100% | 100% | — |
| | Rules + local model | 100% | 100% | local 18 |
| | Rules + Gemini | 90.9% | 100% | Gemini 18 |

The message rows with AI were measured before the 16 Roman Urdu phrases
were added; rules only went from 63.3% to 70.0% recall with them. On the
separate `tests\data\messages_roman_urdu_heldout.txt` (16 messages not
used to pick the phrases), rules catch 6 of 8 scams with no false alarms,
up from 1 of 8.

The local model was trained on English text. It does not understand Roman
Urdu, and it flags ordinary sentences that mention a bank, account or
password. That is why the app asks Gemini first and caps the local model
at 2 points for URLs and emails. Examples from the model on this PC:
a genuine "Your OTP for HBL login is 482913. Do not share it" comes out
Medium, while an Urdu-script JazzCash PIN scam and a "Hi mom, new number,
send Rs 20000 via JazzCash" message come out clean. The clipboard
watcher uses this model whenever cloud use is off in Settings, so a
copied bank OTP message can raise a notification there. Gemini's one email false alarm is the
real Fiverr payment notice (`safe_fiverr_real.eml`).

## Installer

```powershell
npm run dist
```

This builds `dist\THREATIFY Setup <version>.exe`. The installer contains
`threatify.exe`, the local model, the OCR data and `threatify.conf` if it
exists. The publishable key in that file is meant to be public; RLS
protects the data.

## Console application

`threatify.exe` without arguments starts the original menu: URL, message
and email checks, login logs, Windows logon events
(`wevtutil qe Security ... /f:xml` output), and reports. `threatify.exe
--serve` is the helper the desktop app talks to (one request per line, one
JSON line back).

## Credits

- Local model: `bert-small-phishing`, based on
  [David-Egea/bert-small-phishing](https://huggingface.co/David-Egea/bert-small-phishing),
  with ONNX conversion by
  [onnx-community](https://huggingface.co/onnx-community/bert-small-phishing-ONNX).
  License: `models\bert-small-phishing\LICENSE.md`.
- OCR data: tesseract `eng.traineddata` (Apache 2.0), see
  `models\tessdata\README.md`.
- Blocklists: [OpenPhish](https://openphish.com) community feed and
  [URLhaus](https://urlhaus.abuse.ch) by abuse.ch.
- Font: see `app\renderer\OFL.txt`.
