# THREATIFY

THREATIFY is an offline C++17/C++14 console application for rule-based
cybersecurity warnings. It is a warning tool, not a verdict.

## Build

Run `build.bat` from the project root. It creates `threatify.exe` and
`tests.exe` using the available g++ compiler.

## Run

Run `threatify.exe`. Reports are loaded from `data\reports.txt` and saved
when the application exits.

## Test

Run `tests.exe`. The test executable exits with code 1 for any failed unit
test, malformed test data, or a tuned URL regression.

The held-out URL set must achieve at least 75% precision and recall.

## Optional Supabase sync

Copy `threatify.conf.example` to `threatify.conf`, replace the URL and
publishable key, then choose Cloud sync from the menu. The password is
requested at sign-in and is not saved. The local report file remains the
source of truth.

Never place a Supabase service-role key in this application.

The database schema and RLS policies are in `supabase\schema.sql`. The
schema creates the `incidents` table, an insert/select-only policy for
authenticated users, and a unique `(user_id, local_id)` index. The
project's `.env` management token and `threatify.conf` publishable key
are both gitignored.
