# Manual checks

The automatic tests are `tests.exe` (C++), `npm run smoke` (desktop
modules inside Electron) and `npm run eval` (AI). Check these by hand
before a demo, because they need an administrator prompt, the Windows
tray, a second PC or the network.

## Console application

- Enter a letter when a number is expected, and a choice outside the menu.
- Press Ctrl+Z at a prompt.
- Option 4: open `tests\data\emails\phish_invoice_exe.eml`; expect High.
- Option 11: open `tests\data\security_sample.xml`; expect High with the
  burst, password spraying and "success after failures" findings.

## Desktop app (`npm run dev`)

- **Logins on this PC → Scan this PC's sign-ins.** Windows asks for
  administrator permission for "Windows PowerShell"; the app itself keeps
  running without admin. Accept: a timeline appears. Refuse: a clear message, no crash.
- If the scan says failed sign-ins are not recorded, run the `auditpol`
  line it shows in an administrator terminal, lock the PC, type a wrong
  password 5 times, sign in, scan again: expect a burst row.
- **Import a saved log:** Event Viewer → Security → Save All Events As →
  `.evtx`, then *Import file*. No administrator prompt is needed.
- **Screenshot / QR:** paste (Ctrl+V) a screenshot of a scam message, and a
  photo of a QR code taken with a phone. Turn Wi-Fi off and repeat: the
  text is read on the PC (tesseract), and the result says Gemini was
  unavailable.
- **Close the window:** the app stays in the tray. Right-click the tray
  icon → Quit ends it.
- **Clipboard watcher:** turn it on in Settings, copy `http://paypa1.com/login`
  in another program: a Windows notification appears within 2 seconds.
  Copy the same text again: no second notification. Copy a normal
  sentence: nothing.
- **Start with Windows:** only works in the installed app (`npm run dist`),
  not under `npm run dev`. Turn it on, sign out and back in to Windows:
  the app starts hidden in the tray.
- **Blocklists:** Settings → Download lists now; the count updates.
  Turn Wi-Fi off and restart: the last downloaded lists still load.

## Supabase

- Run `supabase\schema.sql` in the SQL Editor (safe to run twice).
- Sign up in Settings, confirm the email, sign in. Check two warnings, then
  open the Supabase table editor: two rows in `incidents` with
  `client_id`, `module` and `device_name` filled.
- Turn Wi-Fi off, check one more link (History says "1 waiting to
  upload"), turn Wi-Fi on: it uploads within a minute.
- Sign in on a second PC: the same history appears. Delete one warning
  there; after a sync it is gone on the first PC too.
- Sign in with a second account: none of the first account's rows show.

## Installer (`npm run dist`)

- Install `dist\THREATIFY Setup *.exe` on a PC without Node or g++.
- Check a link and a screenshot with Wi-Fi off (local model and text
  reader are inside the installer).
- Uninstall from Windows Settings → Apps.
