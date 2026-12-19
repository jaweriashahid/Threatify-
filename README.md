# THREATIFY

THREATIFY is a C++17/C++14 cybersecurity warning application with a local
browser interface. C++ rules always run first and remain the base score.
Message and URL checks can optionally use Gemini, then a local ONNX model.

## Requirements

- Node.js 22.9+
- g++ (the supplied `build.bat` uses C++14)
- A browser for the local UI

## Setup

```powershell
npm install
npm run build
Copy-Item .env.example .env
npm run dev
```

Open `http://127.0.0.1:3000`.

The existing `gemini_api_key` line in `.env` is used as the Gemini key.
`THREATIFY_GEMINI_API_KEY` is preferred when both are present.

## AI modes

- `THREATIFY_AI=auto`: Gemini first, then the local ONNX model, then rules only.
- `THREATIFY_AI=local`: local model only; text never leaves the PC.
- `THREATIFY_AI=off`: C++ rules only.

The local model is loaded once at server startup and is configured to use
only files in `models\bert-small-phishing`. It does not download a model at
runtime.

## Build and test

`npm run build` creates `threatify.exe` and `tests.exe`.

`tests.exe` exits with code 1 for any failed unit test, malformed test data,
or tuned URL regression.

`npm run eval` evaluates rules-only, rules + local, and rules + Gemini.

| Dataset | Mode | Precision | Recall |
|---|---|---:|---:|
| Messages | Rules only | 76.0% | 63.3% |
| Messages | Rules + local | 65.6% | 70.0% |
| Messages | Rules + Gemini | 71.8% | 93.3% |
| URLs | Rules only | 100.0% | 100.0% |
| URLs | Rules + local | 100.0% | 100.0% |
| URLs | Rules + Gemini | 100.0% | 100.0% |

The local q8 model agreed with the full model on 50/50 message cases.

## Model credit

The local model is `bert-small-phishing`, based on
[David-Egea/bert-small-phishing](https://huggingface.co/David-Egea/bert-small-phishing),
with ONNX conversion by
[onnx-community](https://huggingface.co/onnx-community/bert-small-phishing-ONNX).
The model license is in `models\bert-small-phishing\LICENSE.md`.

## Console application

Run `threatify.exe` for the original offline menu. Reports are loaded from
`data\reports.txt` and saved when the application exits.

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
