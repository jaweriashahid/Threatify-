# THREATIFY desktop app: plan
Electron with a C++ engine, Supabase as the database, plus Screenshot/QR, link reputation, the real event log and the clipboard watcher.

This plan replaces the website parts of `AI_FALLBACK_PLAN.md`. Everything else in that plan still applies, but the AI code runs in Electron's main process instead of `server.js`:
- the Email module replacing USB;
- the local classifier in `models/bert-small-phishing/`;
- Gemini first, with the local model as fallback;
- the scoring rules and the eval script.

## Decisions
- **Desktop framework: Electron.**
  - It reuses the existing `public/` HTML/CSS/JS and the Node code for AI and Supabase.
  - It has built-in tray, notifications, clipboard access and start-with-Windows.
  - Why not Tauri: it would add Rust. Why not Qt: the whole UI would need rewriting in C++.
- **The C++ engine stays the core,** and that's where the DSA marks come from:
  - the detection modules;
  - the sliding-window queue;
  - the new hash table;
  - the linked list for report history, with search and sort.
- **Supabase is the database of record.** The app also keeps a local cache, so it works offline and catches up when it's back online.
- **Windows only.** Event log reading and Defender are Windows features.

## Step 1: project layout
- Add these folders:
  - `app/main/`: Electron main process, IPC, AI, Supabase, watchers;
  - `app/preload/`: a small, safe bridge between the window and the main process;
  - `app/renderer/`: the UI, moved from `public/`.
- Delete `server.js` and `public/`; IPC calls replace the HTTP routes.
- Install: `npm i -D electron electron-builder`, then `npm i @huggingface/transformers @supabase/supabase-js jsqr tesseract.js`.
- Window security settings:
  - `contextIsolation: true`, `nodeIntegration: false`, `sandbox: true`;
  - the preload script exposes only named functions through `contextBridge`;
  - a strict Content-Security-Policy, with no remote scripts.

## Step 2: C++ engine as a long-running helper
- Add a `threatify.exe --serve` mode that reads one request per line from stdin and writes one JSON line to stdout. Request format: `id<TAB>command<TAB>input`, with `\n` and `\t` escaped in the input.
- Commands:
  - `analyze url|message|email`;
  - `analyze login-events <path to XML>`;
  - `blocklist-load <folder>` and `blocklist-check <url>`;
  - `reports-load <file>`, `reports-search <text>`, `reports-sort risk|id`.
- The main process starts it once (`spawn`), matches answers by `id`, and restarts it if it crashes.
- The `--json` mode and the console menu stay as they are, so the console version still runs for the viva.
- Build with MSYS2 g++ (C++17). Electron-builder includes `threatify.exe` as an extra resource.

## Step 3: link reputation, with the hash table (C++)
- Add `src/core/HashTable.h`, written by hand:
  - separate chaining, using your own singly linked buckets;
  - FNV-1a hash on strings;
  - start with 65,536 buckets and double when the load factor goes above 0.75 (rehash);
  - `insert`, `contains`, `size`, `loadFactor`.
- Feeds, which Node downloads once a day into `data/feeds/`:
  - OpenPhish community feed: `https://openphish.com/feed.txt`;
  - URLhaus online list: `https://urlhaus.abuse.ch/downloads/text_online/`. Check the current terms; abuse.ch may ask for a free account.
- Keep the last good copy if a download fails, and show "feed updated <date>" in the UI.
- Before inserting, normalise each URL: lowercase the host, strip `www.`, drop a trailing `/` and the fragment.
- Store the full URL and the host as two separate keys.
- Points: exact URL on a blocklist +8 (High on its own); host on a blocklist +5.
- Domain age (Node, before calling the URL rules):
  - `GET https://rdap.org/domain/<registered domain>` and read the `events[]` entry whose `eventAction` is `registration`;
  - under 30 days +4, under 180 days +1;
  - cache results for 7 days in Supabase table `domain_age_cache`;
  - some country domains (including `.pk`) may not answer RDAP, which shows as "age unknown" with no points.
- C++ tests:
  - inserting 100,000 strings, then checking all of them are found;
  - checking 1,000 absent strings returns false;
  - a resize keeps every entry;
  - deliberately colliding keys;
  - normalisation cases.

## Step 4: screenshot and QR check
- New UI tab, "Screenshot / QR": drag and drop, paste with Ctrl+V, or pick an image.
- QR first:
  - in the renderer, draw the image on a canvas and run `jsQR`;
  - try it at 1x, 0.5x and greyscale;
  - every decoded payload that's a URL goes to the URL check, which also runs the blocklist and domain-age checks.
  - UPI/Raast-style payment QR text is shown as plain text, with no URL rules applied.
- Then the text in the image:
  - **Gemini first.** Send the image as `inline_data`, base64 PNG or JPEG under 4 MB, asking for `{ extractedText, verdict, confidence, reasons, urls[] }`.
  - **Local fallback.** `tesseract.js` reads the text, with `eng.traineddata` bundled in `models/tessdata/` and `langPath` set to it so it never downloads. The text then goes to the Message module and the local classifier.
  - Every URL found in the image text also goes through the URL check.
- Final score: the highest of the QR result and the text result, with every indicator listed.
- Don't upload screenshots to Supabase. Store only the verdict, the extracted text up to 300 characters, and the URLs.

## Step 5: Login module from the real Windows event log
- In the main process, run `wevtutil qe Security /q:"*[System[(EventID=4624 or EventID=4625)]]" /f:xml /rd:true /c:500` and save the result to a temp file.
- Reading the Security log needs administrator rights. The "Scan logins" button runs this one command through `powershell Start-Process -Verb RunAs` (one Windows permission prompt). The whole app doesn't run as admin.
- C++ `analyze login-events` parses the XML by hand. For each `<Event>` it reads:
  - `EventID`, `TimeCreated SystemTime`;
  - `TargetUserName`, `IpAddress`;
  - `LogonType` (2 = at the keyboard, 3 = network, 10 = RDP);
  - `Status` / `SubStatus` (why the failure happened).
- Rules:
  - the existing queue window: 5+ failures within 10 minutes, counted separately for each user and IP, +4;
  - any failed RDP (type 10) or network (type 3) logon from a non-local IP: +3;
  - a success straight after 3+ failures from the same IP: +4;
  - a successful login between 00:00 and 05:00: +2;
  - failures against many different usernames from one IP (password spraying): +4.
- Show the result as a timeline grouped by IP. Each finding becomes one report.
- If failed-logon auditing is switched off (check with `auditpol /get /subcategory:"Logon"`), show how to turn it on rather than reporting "clean".
- Keep an "Import .evtx/.xml file" option for testing on sample logs. Put `tests/data/security_*.xml` samples in the repo, with usernames and IPs made up.

## Step 6: Supabase as the database
- Update `supabase/schema.sql`. Table `incidents` with these columns:
  - `id`, `user_id` (default `auth.uid()`), `device_name`;
  - `module` (url, message, email, login, image), `source` (manual, clipboard, eventlog, qr, screenshot);
  - `rule_score`, `ai_source`, `ai_verdict`, `ai_confidence`, `final_score`, `risk_level`;
  - `indicators text[]`, `input_preview text` (at most 300 characters; for email, only the subject and sender);
  - `detected_at`, `created_at`, `client_id uuid`, with `client_id` unique so a re-sync can't create duplicates.
- Table `domain_age_cache`: `domain` (primary key), `registered_at`, `checked_at`. Signed-in users can read and write it.
- Turn on RLS for `incidents`, so users can select, insert and delete only their own rows. Add no update policy. Anonymous users get nothing.
- Sign in with email and password in the app, using `supabase-js` in the main process.
  - Keep the session encrypted with Electron `safeStorage` in the app's data folder.
  - The Supabase URL and publishable key can ship in the app, which is safe because RLS protects the data.
  - Never put the service_role key in the app.
- Offline-first:
  1. Every report is written to `reports.txt` in the app's data folder first (the C++ linked list loads this file).
  2. It's then added to a local `pending.jsonl` queue, sent to Supabase in batches, and marked as synced.
  3. Sending retries every 60 seconds and when the network comes back.
- History view:
  - load from Supabase when online, otherwise from the cache;
  - search and sort go through the C++ `reports-search` / `reports-sort` commands, so the linked list, linear search and bubble sort are what actually run.
- Remove `src/cloud/SupabaseSync.*` (curl-based) once the Electron sync works, or keep it only for the console version.

## Step 7: settings, keys, tray, packaging
- Settings screen:
  - Gemini key, encrypted with `safeStorage` and never in a file in the repo;
  - AI mode (auto, local, off);
  - clipboard watcher on/off;
  - start with Windows on/off;
  - feed update time;
  - sign out.
- Tray icon with Open, "Check clipboard now", Pause watcher and Quit. Closing the window hides it to the tray.
- Package with electron-builder (NSIS installer for Windows). The installer includes:
  - `threatify.exe`;
  - `models/bert-small-phishing/` (29 MB);
  - `models/tessdata/eng.traineddata`;
  - the default feeds.
- Expect the installer to be about 150–200 MB.
- `npm run dev` runs Electron directly. `npm run dist` builds the installer into `dist/`, which is gitignored. Publish the installer under GitHub Releases, not in the repo.

## Step 8: clipboard watcher (if there's time)
- Main process: check `clipboard.readText()` every 1.5 seconds, and skip it if the text is the same as last time (compare a hash).
- Check the text only if it contains a URL, or is 40–5,000 characters long with letters in it.
- Ignore text copied from THREATIFY itself. Image copies (`clipboard.readImage()`) go to the Step 4 QR check.
- Only Medium or High shows a Windows notification ("THREATIFY: copied link is on a phishing blocklist (3-day-old domain)"). Clicking it opens the report.
- At most 1 notification per 10 seconds.
- Watched text goes to Gemini only if AI mode is `auto` and the user said yes in a one-time consent dialog. Otherwise it stays local.

## Step 9: tests
- C++: `tests.exe` with new HashTable, event-XML parsing, login rules and serve-protocol tests.
- Node: `npm run eval` covers URL, message, email and image, comparing rules only, rules + local and rules + Gemini. Add a `tests/data/images/` set: 10 scam screenshots, 5 safe ones and 5 QR codes.
- Manual checklist in `tests/MANUAL.md`:
  - the admin permission prompt for the login scan;
  - tray, notification and clipboard;
  - offline, then online sync;
  - sign out;
  - installing from the `.exe` installer on a clean PC.

## Milestones (one commit each, committed by you as jaweriashahid)
- M1: Electron shell, UI moved from `public/`, C++ `--serve` helper and IPC.
- M2: HashTable, feeds, blocklist and domain-age checks.
- M3: Screenshot/QR with Gemini and the tesseract.js fallback.
- M4: event-log Login module, with the admin step.
- M5: Supabase schema, sign-in, offline queue and History through C++ search/sort.
- M6: settings, tray, installer.
- M7 (if there's time): clipboard watcher.
- M8: README, eval numbers, and the brief's diagrams updated (new modules, Electron and Supabase).

## Done when
- The installer works on a clean Windows PC. A user can sign in, run every check and see the history in Supabase.
- A URL on the OpenPhish feed shows High from the hash table. A brand-new domain gets the age bump.
- A WhatsApp scam screenshot and a QR code pointing to a phishing link both come out Medium or High, including with no Gemini key.
- "Scan logins" reads the real Security log after one permission prompt, and catches 5 wrong passwords typed at the Windows login screen within 10 minutes.
- Turning off the network still lets you check things, and the reports sync once the network is back.
