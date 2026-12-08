<p align="center">
  <img src="assets/logo.png" alt="Git-eXposed" width="560">
</p>

<p align="center">
  <img alt="Python 3" src="https://img.shields.io/badge/python-3.8%2B-3776AB?logo=python&logoColor=white">
  <img alt="Platforms" src="https://img.shields.io/badge/platform-Linux%20%7C%20macOS%20%7C%20Windows%20%7C%20Termux-2ea44f">
  <img alt="Version" src="https://img.shields.io/badge/version-2.0.0-blue">
  <img alt="License" src="https://img.shields.io/badge/license-MIT-lightgrey">
  <img alt="Use" src="https://img.shields.io/badge/use-authorized%20testing%20only-ff4d5e">
</p>

# Git-eXposed

**Git-eXposed** is a single-file, command-line tool that checks whether a web server exposes its `.git` metadata, safely downloads only what is confirmed to be public, analyzes the snapshot, and runs a small set of passive web-exposure and security-header checks.

It is a *passive assessment* tool: it only sends bounded `GET` requests (plus one `OPTIONS` request to read the `Allow` header), never brute-forces, never logs in, and never tries any credential it finds.

> ⚠️ **Authorized use only.** Run Git-eXposed only against assets you own or have explicit written permission to test. A `[VULN]` label means a *pattern or exposed file was observed*; it does not prove that a credential is still valid.

---

## Features

| Area | What it does |
|---|---|
| **Git exposure check** | Probes 23 well-known `.git` paths (`HEAD`, `config`, `index`, `packed-refs`, `logs/HEAD`, …) and validates the *content* of each response, so an HTTP 200 HTML fallback page is not reported as a leak. |
| **Dynamic discovery** | Reads branch, ref and pack names that the server itself discloses (`HEAD`, `info/refs`, `packed-refs`, `objects/info/packs`) and checks only those exact paths. No hash guessing. |
| **Indicator extraction** | Pulls URLs, emails, IPv4/IPv6 addresses and Base64 strings from exposed metadata, with Base64 decoding. |
| **Confirmed-only download** | After you approve, saves only the paths that were confirmed readable into `git_download/<host>/.git/`. |
| **Metadata secret scan** | After a download, scans only the saved `.git` text files (`config`, `HEAD`, `logs/`, `refs/`, `packed-refs`, …) with the built-in secret patterns, with HIGH / MEDIUM / LOW confidence and placeholder filtering. It reads local files only and makes no extra requests. |
| **Snapshot analysis** | Parses `HEAD`, `config`, refs, reflogs, remotes and pack inventory, rates how complete the snapshot is, and writes `metadata_intelligence_report.json` (credentials in remotes are redacted in the report). |
| **Commit viewer** | `list` / `view` commits when the snapshot is a readable repository (blocked if no snapshot was downloaded). |
| **Repository analysis** | Read-only menu (overview, secrets in tree and history, config audit — including a disabled `http.sslVerify` check — branches/tags, deleted files, dangling objects, finding validation). Offered after a download when the snapshot is a readable repository, or opened on any local repo with `--repo`. |
| **Web exposure scan** | Checks 39 common sensitive paths (`.env`, backups, config files, `phpinfo.php`, `.svn`, `.hg`, …) with content validation. |
| **Remote secret intelligence** | Scans the text of validated responses for 16 secret patterns (AWS, Google, GitHub, GitLab, Slack, Discord, Stripe, SendGrid, Twilio, npm, PyPI, private keys, DB URLs, JWT, generic assignments) with HIGH / MEDIUM / LOW confidence. |
| **Security misconfiguration** | Passive review of CSP, X-Content-Type-Options, Referrer-Policy, Permissions-Policy, HSTS, `Server` / `X-Powered-By` banners, cookie flags, CORS, and advertised HTTP methods. |
| **Automation** | `--non-interactive`, `--yes`, `--web`, `--json FILE` and meaningful exit codes for scripts and CI. |
| **Self-test & tests** | Local `--self-test` (no network) plus an offline unit-test suite. |

### Look & feel

The CLI has a "hacker terminal" presentation: a boot-sequence banner, a
matrix-green/cyan color scheme, and a typed reveal on the headline result of
each scan phase (`[VULN] N exposed ...` / `[NOT VULN] ...`). This is purely
cosmetic:

- It is **fully disabled** whenever stdout isn't a real terminal — piped
  output, `--non-interactive`, `--json` runs, redirected logs, and the test
  suite all get instant, undelayed output. Automation is never slowed down
  or made non-deterministic by it.
- A script can't change your terminal's font — that's controlled by your
  terminal emulator. The banner's ASCII art is designed to line up in any
  monospace font; for the closest "hacker" look, a font such as **JetBrains
  Mono**, **Fira Code**, **Cascadia Code**, or a retro one like **VT323**
  works well.
- If colors look wrong, your terminal may not support ANSI / truecolor, or
  `colorama` may not be installed — the tool still runs correctly without it
  (plain text, no colors).

### Built-in safeguards

- TLS verification on, connect/read timeouts, limited retries (`GET` only).
- Redirects are **not followed**. A 3xx is reported, and if nothing else was found a possible-false-negative warning is shown.
- Response size caps: 1 MiB for metadata, 25 MiB for advertised pack files, 256 KiB for web checks.
- Download paths are validated against traversal before anything is written.
- Generic text files (`description`, `exclude`, `COMMIT_EDITMSG`) count as exposure only when a strong Git file was already confirmed.
- Downloaded metadata is treated as **untrusted**: every Git call runs with `core.fsmonitor`, `core.hooksPath` and `core.pager` disabled (and diffs without external/textconv drivers), so a hostile `.git/config` cannot execute commands on your machine.
- `colorama` is optional; the tool falls back to plain output.

---

## Installation

Requirements: **Python 3.8+**, **Git** (on `PATH`), and the `requests` package. `colorama` is optional (colored output). Dependencies are listed in `requirements.txt`.

**Linux / macOS**
```bash
python3 -m pip install requests colorama
git --version
```

**Windows (PowerShell)**
```powershell
py -m pip install requests colorama
```

**Termux (Android)**
```bash
pkg update && pkg install python git
python -m pip install requests colorama
```

---

## Usage

```bash
python Git-eXposed-v2.0.0-FINAL.py                 # interactive
python Git-eXposed-v2.0.0-FINAL.py --help
python Git-eXposed-v2.0.0-FINAL.py --self-test
```

(Use `python3` or `py` as appropriate for your system.)

### Command-line options

| Option | Purpose |
|---|---|
| `--url URL` | Target base URL; skips the URL prompt. |
| `--yes` | Auto-approve downloading the confirmed `.git` metadata. |
| `--web` | Run the complete web assessment (exposure, remote secrets, misconfiguration) without prompting. |
| `--non-interactive` | Never prompt or open menus (requires `--url`); downloads only with `--yes`. |
| `--json FILE` | Write a machine-readable summary (secret values are **not** included; requires `--url`). |
| `--repo PATH` | Open the repository analysis menu for an existing local Git repository. |
| `--version`, `--self-test` | Version / local self-test. |

Exit codes with `--non-interactive`: `0` nothing found, `1` exposure found, `2` error or unreachable target.

```bash
python Git-eXposed-v2.0.0-FINAL.py --url https://example.org --non-interactive --web --json result.json
```

The tool asks for a **base URL**. Host-only input is normalized to HTTPS; the URL must be HTTP(S) and must not contain credentials, a query string, or a fragment.

```text
example.org
https://example.org
http://127.0.0.1:8080
```

### Workflow

1. Probe the 23 static `.git` paths and validate their content.
2. If metadata is confirmed, run dynamic discovery for the refs and packs the server discloses.
3. Show matched indicators (URLs, emails, IPs, Base64).
4. Ask whether to download the **confirmed** metadata (`y` / `n`).
5. Analyze the snapshot and write `git_download/<host>/metadata_intelligence_report.json`.
6. Offer the commit prompt: `list`, `view`, `exit`.
7. If the snapshot is a readable repository, offer the **Repository Analysis** menu.
8. Optionally open the **Web Exposure Intelligence** menu:

```text
[01] Run Advanced Web Exposure Scan
[02] Run Remote Secret Intelligence
[03] Run Complete Assessment
[04] Security Misconfiguration
[05] Back
```

### Example

Trimmed output against a local test server:

```text
[01/23] Checking .git/HEAD ... [VULN] Git metadata exposure confirmed
[02/23] Checking .git/config ... [VULN] Git metadata exposure confirmed
...
[VULN] Active reference discovered: refs/heads/master
[D02/03] Checking .git/objects/pack/pack-….pack ... [VULN] Dynamic Git metadata confirmed

[VULN] 13 exposed Git metadata path(s) confirmed.
[>] Do you want to download the confirmed '.git' metadata? (y/n): y
  Saved files : 13/13
```

---

## Output

| Path | Contents |
|---|---|
| `git_download/<host>/.git/` | Metadata files that were confirmed readable (not necessarily a complete repository). |
| `git_download/<host>/metadata_intelligence_report.json` | Parsed metadata, reference map, completeness assessment. |

> 🔐 **Handle output as sensitive.** By design, matched values (for example URLs that contain credentials, and secret matches) are printed in full in the terminal so you can verify them. Do not paste raw output into public issues or chats.

---

## Limitations

- Detection is regex- and signature-based: expect false positives and false negatives.
- A partial `.git` snapshot (no `objects/` or pack files) cannot be turned into a full repository; `list` / `view` and Repository Analysis will say so.
- The static path list is intentionally small and bounded; WAFs, rate limits and custom routing can affect results.
- The security-header review is not a replacement for a full penetration test or configuration audit.

## Project layout

```text
Git-eXposed-v2.0.0-FINAL.py       # the tool (single file)
README.md  LICENSE  requirements.txt  .gitignore
assets/logo.svg, logo.png         # logo
docs/                             # technical documentation (md, docx, pdf; Indonesian)
tests/test_git_exposed.py         # offline unit tests
.github/workflows/ci.yml          # CI: pyflakes + self-test + unit tests (Python 3.8-3.12)
```

Full technical documentation (Indonesian): [`docs/`](docs/).

## Development

```bash
python -m pip install requests colorama pyflakes
python -m pyflakes Git-eXposed-v2.0.0-FINAL.py tests
python Git-eXposed-v2.0.0-FINAL.py --self-test
python -m unittest discover -s tests -v
```

The tests use only localhost servers and temporary Git repositories; they include a regression test that a hostile `.git/config` cannot execute code.

## License

Released under the [MIT License](LICENSE).

---

## Ringkasan (Bahasa Indonesia)

**Git-eXposed** adalah CLI satu file untuk memeriksa apakah sebuah server web membuka metadata `.git`, mengunduh *hanya* path yang terbukti terbuka, menganalisis snapshot-nya, serta menjalankan pemeriksaan pasif paparan web dan security header.

- **Instalasi:** `python -m pip install requests colorama` (Git harus ada di `PATH`).
- **Jalankan:** `python Git-eXposed-v2.0.0-FINAL.py`, lalu masukkan base URL target.
- **Uji lokal:** `python Git-eXposed-v2.0.0-FINAL.py --self-test` (tanpa request jaringan) dan `python -m unittest discover -s tests`.
- **Otomasi/CI:** `--url`, `--non-interactive`, `--yes`, `--web`, `--json FILE`; exit code `0` bersih, `1` ada exposure, `2` error. Analisis repo lokal: `--repo PATH`.
- **Penting:** gunakan hanya pada aset milik sendiri atau dengan izin tertulis. Label `[VULN]` adalah indikator, bukan bukti credential masih aktif. Output terminal dapat memuat nilai credential secara penuh, jadi perlakukan sebagai data sensitif.
- **Dokumentasi lengkap:** folder [`docs/`](docs/) (Markdown, DOCX, PDF).
