import requests
import re
import time
import base64
import os
import sys
import subprocess
import argparse
import json
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry
# Force UTF-8 output with a safe fallback instead of raising UnicodeEncodeError.
# Needed on Windows consoles using a legacy (non-UTF-8) code page and on some
# minimal/CI environments where stdout defaults to ASCII.
for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(encoding="utf-8", errors="replace")
    except (AttributeError, ValueError):
        pass

# Cosmetic-only "hacker terminal" flourish: a typed reveal + brief suspense
# pause on headline moments. Automatically OFF when stdout isn't a real
# terminal (piped output, --non-interactive, --json runs, unit tests,
# redirected logs) so automation stays fast and fully deterministic.
INTERACTIVE_FX = sys.stdout.isatty()
_ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-9;]*m")


def _fx_type(text, delay=0.01):
    """print()-compatible reveal: typed character-by-character on a real
    terminal, instant otherwise. ANSI color codes are written instantly
    (only visible characters are paced). The active color codes are
    re-applied before every single character: colorama's autoreset mode
    resets styling after each individual write, which would otherwise
    erase the color after the first typed character."""
    if not INTERACTIVE_FX:
        print(text)
        return
    i = 0
    active_codes = ""
    while i < len(text):
        m = _ANSI_ESCAPE_RE.match(text, i)
        if m:
            code = m.group()
            active_codes = "" if code == "\x1b[0m" else active_codes + code
            sys.stdout.write(code)
            i = m.end()
            continue
        sys.stdout.write(active_codes + text[i])
        sys.stdout.flush()
        time.sleep(delay)
        i += 1
    sys.stdout.write("\n")


def _fx_pause(seconds):
    """Brief suspense beat before a headline reveal; no-op outside a terminal."""
    if INTERACTIVE_FX:
        time.sleep(seconds)


try:
    from colorama import Fore, Style, init
    init(autoreset=True)
except ImportError:
    # Keep the CLI functional in minimal Python environments (e.g. Termux)
    # when the optional colorama package has not been installed.
    class _NoColor:
        LIGHTBLACK_EX = ""
        LIGHTBLUE_EX = ""
        LIGHTCYAN_EX = ""
        LIGHTGREEN_EX = ""
        LIGHTMAGENTA_EX = ""
        LIGHTRED_EX = ""
        LIGHTYELLOW_EX = ""
        RED = ""
        WHITE = ""
        RESET_ALL = ""
        BRIGHT = ""

    Fore = Style = _NoColor()

    def init(*args, **kwargs):
        return None

# Network defaults: bounded requests, TLS verification, and limited retries.
REQUEST_TIMEOUT = (5, 12)  # connect timeout, read timeout
MAX_RESPONSE_BYTES = 1024 * 1024  # 1 MiB per checked metadata path
MAX_PACKFILE_BYTES = 25 * 1024 * 1024  # 25 MiB for explicitly advertised pack artifacts
USER_AGENT = "Git-eXposed/2.0.0 (authorized-security-assessment)"

# Generic indicator patterns (URLs, emails, IP addresses, Base64).
sensitive_data_patterns = {
    r"""https?://[^\s'"<>()\[\]{}\\^`|]*[^\s'"<>()\[\]{}\\^`|.,;:!?]""": "URLs",
    r'[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+': "Emails",
    r'(?<![\d.])(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?!\d|\.\d)': "IPv4 Addresses",
    (
        r'(?<![\w:.])(?:'
        r'(?:[0-9A-Fa-f]{1,4}:){7}[0-9A-Fa-f]{1,4}'
        r'|(?:[0-9A-Fa-f]{1,4}:){1,7}:(?:[0-9A-Fa-f]{1,4}(?::[0-9A-Fa-f]{1,4}){0,5})?'
        r'|::[0-9A-Fa-f]{1,4}(?::[0-9A-Fa-f]{1,4}){0,6}'
        r')(?![\w:])'
    ): "IPv6 Addresses",
    r'(?<![A-Za-z0-9+/=])(?:[A-Za-z0-9+/]{4}){2,}(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)(?![A-Za-z0-9+/=])': "Base64 Encoded Data",
}

def decode_base64(data):
    try:
        raw = base64.b64decode(data, validate=True)
    except (ValueError, TypeError):
        return "Invalid Base64 data"
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return f"(binary data, {len(raw)} bytes)"
    if text and all(ch.isprintable() or ch in "\r\n\t" for ch in text):
        return text
    return f"(binary data, {len(raw)} bytes)"

# Tracks the metadata snapshot created by the latest remote exposure assessment.
LAST_DOWNLOAD_REPOSITORY = None
LAST_DOWNLOAD_GIT_VALID = False
# Paths confirmed by the latest exposure check (used by --json), and an optional
# pre-set answer for the download prompt (used by --yes / --non-interactive).
LAST_EXPOSED_PATHS = []
LAST_CHECK_UNREACHABLE = False
AUTO_ANSWER = None

# Downloaded metadata comes from an untrusted server, so every Git call disables
# configuration values that could execute commands (fsmonitor, hooks, pager).
def _git_base():
    return [
        "git",
        "-c", "core.fsmonitor=false",
        "-c", f"core.hooksPath={os.devnull}",
        "-c", "core.pager=cat",
    ]


# Ambient GIT_* environment variables (e.g. a GIT_DIR left exported in the
# caller's shell, perhaps from an unrelated earlier command) override -C and
# would otherwise make every git call below silently operate on a different
# repository than the one this tool was explicitly pointed at.
_GIT_ENV_OVERRIDE_KEYS = (
    "GIT_DIR", "GIT_WORK_TREE", "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES", "GIT_INDEX_FILE", "GIT_COMMON_DIR",
)


def _sanitized_git_env():
    env = dict(os.environ)
    for key in _GIT_ENV_OVERRIDE_KEYS:
        env.pop(key, None)
    return env


# Commit actions inspect the repository path that is explicitly supplied.
def _commit_repository_ready(repo_path=None):
    command = _git_base()
    if repo_path:
        command.extend(['-C', os.path.abspath(repo_path)])
    command.extend(['rev-parse', '--is-inside-work-tree'])
    result = subprocess.run(command, capture_output=True, text=True, check=False, env=_sanitized_git_env())
    return result.returncode == 0 and result.stdout.strip() == 'true'


def list_commits(repo_path=None):
    print(f"{Fore.LIGHTCYAN_EX}[>] Listing commits...")
    if not _commit_repository_ready(repo_path):
        if repo_path and os.path.isdir(os.path.join(repo_path, '.git')):
            print(f"{Fore.LIGHTYELLOW_EX}[i] Git metadata snapshot detected, but it is incomplete: required repository objects or refs are missing.")
        else:
            print(f"{Fore.LIGHTYELLOW_EX}[i] Commit history is unavailable: the selected directory is not a valid Git working tree.")
        return False

    command = _git_base()
    if repo_path:
        command.extend(['-C', os.path.abspath(repo_path)])
    command.extend(['log', '--pretty=format:%H - %an: %s'])
    result = subprocess.run(command, capture_output=True, text=True, check=False, env=_sanitized_git_env())
    if result.returncode == 0 and result.stdout.strip():
        print(f"{Fore.LIGHTGREEN_EX}{result.stdout}")
        return True

    if repo_path and os.path.isdir(os.path.join(repo_path, '.git')):
        print(f"{Fore.LIGHTYELLOW_EX}[i] Git metadata exists, but commit objects/history are missing from this metadata snapshot.")
    else:
        print(f"{Fore.RED}[!] Failed to list commits: {result.stderr.strip() or 'no commit history found'}")
    return False


def view_commit(commit_hash, repo_path=None):
    commit_hash = commit_hash.strip()
    print(f"{Fore.LIGHTCYAN_EX}[>] Viewing commit: {commit_hash}")
    if not re.fullmatch(r'[0-9a-fA-F]{4,64}', commit_hash):
        print(f"{Fore.RED}[!] Invalid commit hash. Enter a hexadecimal commit ID (4–64 characters).")
        return False
    if not _commit_repository_ready(repo_path):
        if repo_path and os.path.isdir(os.path.join(repo_path, '.git')):
            print(f"{Fore.LIGHTYELLOW_EX}[i] Cannot view commit: this is an incomplete Git metadata snapshot; commit objects/packfiles are missing.")
        else:
            print(f"{Fore.LIGHTYELLOW_EX}[i] Cannot view commit: no valid Git working tree is available.")
        return False

    command = _git_base()
    if repo_path:
        command.extend(['-C', os.path.abspath(repo_path)])
    command.extend(['cat-file', '-e', f'{commit_hash}^{{commit}}'])
    check = subprocess.run(command, capture_output=True, text=True, check=False, env=_sanitized_git_env())
    if check.returncode != 0:
        if repo_path and os.path.isdir(os.path.join(repo_path, '.git')):
            print(f"{Fore.LIGHTYELLOW_EX}[i] Commit object is not present in the downloaded metadata snapshot. The Git objects/packfiles were not retrieved.")
        else:
            print(f"{Fore.RED}[!] Commit not found: {check.stderr.strip() or commit_hash}")
        return False

    command = _git_base()
    if repo_path:
        command.extend(['-C', os.path.abspath(repo_path)])
    command.extend(['show', '--no-ext-diff', '--no-textconv', '--no-renames', commit_hash])
    result = subprocess.run(command, capture_output=True, text=True, check=False, env=_sanitized_git_env())
    if result.returncode == 0:
        print(f"{Fore.LIGHTGREEN_EX}{result.stdout}")
        return True
    print(f"{Fore.RED}[!] Failed to show commit: {result.stderr.strip() or commit_hash}")
    return False

def normalize_target_url(raw_url):
    """Validate and normalize an HTTP(S) target URL."""
    raw_url = raw_url.strip()
    if not raw_url:
        raise ValueError("Target URL cannot be empty.")
    if "://" not in raw_url:
        raw_url = "https://" + raw_url

    parsed = urlparse(raw_url)
    if parsed.scheme.lower() not in ("http", "https") or not parsed.netloc:
        raise ValueError("Use a valid http:// or https:// URL.")
    if parsed.username or parsed.password:
        raise ValueError("Do not put credentials in the target URL.")
    try:
        parsed.port
    except ValueError:
        raise ValueError("Invalid port number in target URL.")
    if parsed.query or parsed.fragment:
        raise ValueError("Enter the base URL without query parameters or fragments.")
    return raw_url.rstrip("/")


def build_http_session():
    """Create a reusable HTTP session with conservative retry behavior."""
    session = requests.Session()
    session.headers.update({"User-Agent": USER_AGENT, "Accept": "text/plain, */*"})
    retry = Retry(
        total=2,
        connect=2,
        read=1,
        status=2,
        backoff_factor=0.4,
        status_forcelist=(429, 500, 502, 503, 504),
        allowed_methods=frozenset(["GET"]),
        raise_on_status=False,
    )
    adapter = HTTPAdapter(max_retries=retry, pool_connections=5, pool_maxsize=5)
    session.mount("http://", adapter)
    session.mount("https://", adapter)
    return session


def is_html_response(response):
    content_type = response.headers.get("Content-Type", "").lower()
    sample = response.content[:512].lstrip().lower()
    return "text/html" in content_type or sample.startswith((b"<!doctype html", b"<html"))


def show_banner():
    """Display the CLI boot sequence and banner."""
    boot_lines = (
        f"{Fore.LIGHTBLACK_EX}root@git-exposed{Fore.LIGHTGREEN_EX}:~{Fore.LIGHTBLACK_EX}$ {Fore.WHITE}./git-exposed --init",
        f"{Fore.LIGHTGREEN_EX}  [+] loading signature database ............ {Style.BRIGHT}OK",
        f"{Fore.LIGHTGREEN_EX}  [+] establishing bounded HTTP session ...... {Style.BRIGHT}OK",
        f"{Fore.LIGHTGREEN_EX}  [+] arming passive recon modules ........... {Style.BRIGHT}OK",
    )
    print()
    for line in boot_lines:
        _fx_type(line, delay=0.004)
    print(f"{Fore.LIGHTGREEN_EX}{Style.BRIGHT}░▒▓{Fore.LIGHTCYAN_EX}████████████████████████████████████████████████████████▓▒░")
    print(f"{Fore.LIGHTGREEN_EX}{Style.BRIGHT}   ██████╗ ██╗████████╗       ███████╗██╗  ██╗██████╗  ██████╗ ")
    print(f"{Fore.LIGHTGREEN_EX}{Style.BRIGHT}  ██╔════╝ ██║╚══██╔══╝       ██╔════╝╚██╗██╔╝██╔══██╗██╔═══██╗")
    print(f"{Fore.LIGHTGREEN_EX}{Style.BRIGHT}  ██║  ███╗██║   ██║    █████╗█████╗   ╚███╔╝ ██████╔╝██║   ██║")
    print(f"{Fore.LIGHTGREEN_EX}{Style.BRIGHT}  ██║   ██║██║   ██║    ╚════╝██╔══╝   ██╔██╗ ██╔═══╝ ██║   ██║")
    print(f"{Fore.LIGHTGREEN_EX}{Style.BRIGHT}  ╚██████╔╝██║   ██║          ██║     ██╔╝ ██╗██║     ╚██████╔╝")
    print(f"{Fore.LIGHTGREEN_EX}{Style.BRIGHT}   ╚═════╝ ╚═╝   ╚═╝          ╚═╝     ╚═╝  ╚═╝╚═╝      ╚═════╝ ")
    print(f"{Fore.LIGHTGREEN_EX}{Style.BRIGHT}░▒▓{Fore.LIGHTCYAN_EX}████████████████████████████████████████████████████████▓▒░{Style.RESET_ALL}")
    print(f"{Fore.WHITE}  {Style.BRIGHT}Git-eXposed {Fore.LIGHTYELLOW_EX}v2.0.0{Fore.WHITE}  {Fore.LIGHTBLACK_EX}// {Fore.WHITE}Git Exposure & Repository Analyzer")
    print(f"{Fore.LIGHTMAGENTA_EX}  [ {Fore.LIGHTBLUE_EX}SECRET SCANNER{Fore.LIGHTMAGENTA_EX} ]  [ {Fore.LIGHTBLUE_EX}GIT FORENSICS{Fore.LIGHTMAGENTA_EX} ]  [ {Fore.LIGHTBLUE_EX}REPOSITORY AUDIT{Fore.LIGHTMAGENTA_EX} ]{Style.RESET_ALL}")
    print(f"{Fore.LIGHTYELLOW_EX}  [!] Authorized security assessment only.{Style.RESET_ALL}\n")



def discover_dynamic_git_metadata(target_url, already_confirmed=None):
    """Discover exact Git refs and pack paths from exposed metadata.

    Discovery is bounded, read-only, and driven only by names learned from
    HEAD, info/refs, packed-refs, and objects/info/packs. No hash guessing.
    """
    confirmed = list(already_confirmed or [])
    confirmed_set = set(confirmed)
    session = build_http_session()
    discovered_refs = set()
    candidate_paths = []
    max_dynamic_checks = 40

    def fetch(path):
        url = f"{target_url.rstrip('/')}/{path}"
        limit = MAX_PACKFILE_BYTES if "/objects/pack/" in path else MAX_RESPONSE_BYTES
        try:
            with session.get(url, timeout=REQUEST_TIMEOUT, verify=True,
                             allow_redirects=False, stream=True) as response:
                if response.status_code != 200:
                    return None
                length = response.headers.get("Content-Length", "")
                if length.isdigit() and int(length) > limit:
                    return None
                chunks, size = [], 0
                for chunk in response.iter_content(chunk_size=16384):
                    if not chunk:
                        continue
                    size += len(chunk)
                    if size > limit:
                        return None
                    chunks.append(chunk)
                body = b"".join(chunks)
                sample = body[:512].lstrip().lower()
                ctype = response.headers.get("Content-Type", "").lower()
                if not body or "text/html" in ctype or sample.startswith((b"<!doctype html", b"<html")):
                    return None
                return body
        except requests.exceptions.RequestException:
            return None

    def add_ref(ref_name):
        # Accept only canonical Git reference namespaces; reject traversal.
        if not ref_name.startswith(("refs/heads/", "refs/remotes/", "refs/tags/")):
            return
        parts = ref_name.split("/")
        if any(part in ("", ".", "..") for part in parts) or "\\" in ref_name:
            return
        discovered_refs.add(ref_name)

    print(f"\n{Fore.LIGHTGREEN_EX}{Style.BRIGHT}╔═ Dynamic Git Metadata Discovery ═════════════════════════════╗")

    try:
        # HEAD reveals the actual current branch name, including nonstandard names.
        head = fetch(".git/HEAD")
        if head:
            match = re.fullmatch(rb"\s*ref:\s*(refs/(?:heads|remotes)/[A-Za-z0-9._/-]+)\s*", head)
            if match:
                ref_name = match.group(1).decode("ascii", errors="ignore")
                add_ref(ref_name)
                print(f"{Fore.LIGHTGREEN_EX}[VULN] Active reference discovered: {ref_name}")

        # Enumerate exact refs advertised by the two standard ref indexes.
        for source in (".git/info/refs", ".git/packed-refs"):
            data = fetch(source)
            if not data:
                continue
            for line in data.decode("utf-8", errors="replace").splitlines():
                line = line.strip()
                if not line or line.startswith(("#", "^")):
                    continue
                fields = line.split()
                if len(fields) >= 2 and re.fullmatch(r"[0-9a-fA-F]{40,64}", fields[0]):
                    add_ref(fields[1])

        for ref_name in sorted(discovered_refs):
            candidate_paths.append(f".git/{ref_name}")
            candidate_paths.append(f".git/logs/{ref_name}")

        # Pack names are learned from objects/info/packs, never guessed.
        packs = fetch(".git/objects/info/packs")
        pack_names = set()
        if packs:
            for line in packs.decode("ascii", errors="ignore").splitlines():
                match = re.fullmatch(r"P (pack-[0-9a-fA-F]{40,64})\.pack", line.strip())
                if match:
                    pack_names.add(match.group(1))
        for pack_name in sorted(pack_names):
            candidate_paths.append(f".git/objects/pack/{pack_name}.pack")
            candidate_paths.append(f".git/objects/pack/{pack_name}.idx")

        added = []
        unique_candidates = []
        seen = set()
        for path in candidate_paths:
            if path not in seen and path not in confirmed_set:
                seen.add(path)
                unique_candidates.append(path)

        for index, path in enumerate(unique_candidates[:max_dynamic_checks], start=1):
            print(f"{Fore.LIGHTBLACK_EX}root@target{Fore.LIGHTGREEN_EX}:~$ {Fore.LIGHTGREEN_EX}{Style.BRIGHT}[D{index:02d}/{min(len(unique_candidates), max_dynamic_checks):02d}]{Style.RESET_ALL} probing {Fore.LIGHTCYAN_EX}{path}{Style.RESET_ALL} ...", end=" ")
            body = fetch(path)
            if body is None:
                print(f"{Fore.LIGHTYELLOW_EX}Not exposed / not recognized")
                continue

            valid = False
            raw = body.strip()
            if path.endswith((".pack",)):
                valid = body.startswith(b"PACK")
            elif path.endswith(".idx"):
                valid = body.startswith(b"\xfftOc") or body.startswith(b"\xfftO")
            elif "/logs/" in path:
                valid = bool(re.search(rb"^[0-9a-f]{40,64} [0-9a-f]{40,64} ", raw, re.M))
            else:
                valid = bool(re.fullmatch(rb"[0-9a-fA-F]{40,64}", raw))

            if valid:
                added.append(path)
                print(f"{Fore.LIGHTRED_EX}[VULN] Dynamic Git metadata confirmed")
            else:
                print(f"{Fore.LIGHTYELLOW_EX}HTTP 200 but content signature not recognized")

        if len(unique_candidates) > max_dynamic_checks:
            print(f"{Fore.LIGHTYELLOW_EX}[i] Candidate limit reached: checked {max_dynamic_checks} of {len(unique_candidates)} paths.")

        confirmed.extend(added)
        _fx_pause(0.35); _fx_type(f"{Fore.LIGHTGREEN_EX}[+] Dynamic discovery completed: {len(discovered_refs)} reference(s), {len(pack_names)} packfile set(s), {len(added)} additional exposed path(s).")
        return confirmed
    finally:
        session.close()


def check_git_exposure(target_url):
    global LAST_EXPOSED_PATHS, LAST_CHECK_UNREACHABLE
    LAST_EXPOSED_PATHS = []
    LAST_CHECK_UNREACHABLE = False
    request_errors = 0
    responses_received = 0
    # Common, documented Git metadata locations. This is a bounded list of
    # read-only GET checks, not directory brute-forcing.
    paths = [
        ".git/HEAD",
        ".git/config",
        ".git/description",
        ".git/COMMIT_EDITMSG",
        ".git/index",
        ".git/FETCH_HEAD",
        ".git/ORIG_HEAD",
        ".git/packed-refs",
        ".git/shallow",
        ".git/info/exclude",
        ".git/info/refs",
        ".git/objects/info/packs",
        ".git/refs/heads/main",
        ".git/refs/heads/master",
        ".git/refs/heads/develop",
        ".git/refs/remotes/origin/HEAD",
        ".git/refs/remotes/origin/main",
        ".git/refs/remotes/origin/master",
        ".git/logs/HEAD",
        ".git/logs/refs/heads/main",
        ".git/logs/refs/heads/master",
        ".git/logs/refs/remotes/origin/main",
        ".git/logs/refs/remotes/origin/master",
    ]

    exposed_paths = []
    redirects_seen = 0
    found_data = {name: set() for name in sensitive_data_patterns.values()}
    session = build_http_session()

    print(f"\n{Fore.LIGHTGREEN_EX}{Style.BRIGHT}╔═ HTTP Exposure Checks ════════════════════════════════════════╗")
    try:
        for index, path in enumerate(paths, start=1):
            url = f"{target_url}/{path}"
            print(f"{Fore.LIGHTBLACK_EX}root@target{Fore.LIGHTGREEN_EX}:~$ {Fore.LIGHTGREEN_EX}{Style.BRIGHT}[{index:02d}/{len(paths):02d}]{Style.RESET_ALL} probing {Fore.LIGHTCYAN_EX}{path}{Style.RESET_ALL} ...", end=" ")
            try:
                response = session.get(
                    url,
                    timeout=REQUEST_TIMEOUT,
                    verify=True,
                    allow_redirects=False,
                    stream=True,
                )
                try:
                    responses_received += 1
                    if response.status_code != 200:
                        if 300 <= response.status_code < 400:
                            redirects_seen += 1
                            location = "".join(c for c in response.headers.get("Location", "")[:80] if c.isprintable())
                            print(f"{Fore.LIGHTYELLOW_EX}HTTP {response.status_code} (redirect not followed -> {location})")
                        else:
                            print(f"{Fore.LIGHTYELLOW_EX}HTTP {response.status_code}")
                        continue

                    content_length = response.headers.get("Content-Length")
                    if content_length and content_length.isdigit() and int(content_length) > MAX_RESPONSE_BYTES:
                        print(f"{Fore.LIGHTYELLOW_EX}Skipped (response exceeds size limit)")
                        continue

                    chunks = []
                    total_bytes = 0
                    for chunk in response.iter_content(chunk_size=16384):
                        if not chunk:
                            continue
                        total_bytes += len(chunk)
                        if total_bytes > MAX_RESPONSE_BYTES:
                            break
                        chunks.append(chunk)
                    body_bytes = b"".join(chunks)
                    response._content = body_bytes
                    response._content_consumed = True

                    if total_bytes > MAX_RESPONSE_BYTES:
                        print(f"{Fore.LIGHTYELLOW_EX}Skipped (response exceeds size limit)")
                        continue
                    if is_html_response(response):
                        print(f"{Fore.LIGHTYELLOW_EX}HTTP 200 but HTML response (likely fallback page)")
                        continue

                    body = response.text
                    # Require a recognizable Git metadata signature to reduce false positives.
                    clean_body = body.strip()
                    # Weak signatures (generic text files) count only when a strong
                    # Git file has already been confirmed on the same target.
                    strong_suffixes = ("/HEAD", "/config", "/index", "/packed-refs", "/info/refs", "/objects/info/packs")
                    has_strong = any(p.endswith(strong_suffixes) or "/refs/" in p or "/logs/" in p for p in exposed_paths)
                    looks_like_git = (
                        (path.endswith("/HEAD") and clean_body.startswith("ref: refs/"))
                        or (path.endswith("/config") and "[core]" in body.lower())
                        or (path.endswith("/description") and bool(clean_body) and len(clean_body) < 500 and (has_strong or "unnamed repository" in clean_body.lower()))
                        or (path.endswith("/exclude") and bool(clean_body) and has_strong)
                        or (path.endswith("/COMMIT_EDITMSG") and bool(clean_body) and has_strong)
                        or (path.endswith("/index") and body_bytes.startswith(b"DIRC"))
                        or (path.endswith("/FETCH_HEAD") and bool(re.search(r"^[0-9a-f]{40,64}\s", clean_body, re.M)))
                        or (path.endswith("/ORIG_HEAD") and bool(re.fullmatch(r"[0-9a-f]{40,64}", clean_body)))
                        or (path.endswith("/packed-refs") and bool(re.search(r"^[0-9a-f]{40,64}\s", clean_body, re.M)))
                        or (path.endswith("/shallow") and bool(re.fullmatch(r"(?:[0-9a-f]{40,64}\s*)+", clean_body)))
                        or (path.endswith("/info/refs") and bool(re.search(r"^[0-9a-f]{40,64}\s+refs/", clean_body, re.M)))
                        or (path.endswith("/objects/info/packs") and bool(re.search(r"^P pack-[0-9a-f]{40,64}\.pack$", clean_body, re.M)))
                        or ("/logs/" in path and bool(re.search(r"^[0-9a-f]{40,64} [0-9a-f]{40,64} ", clean_body, re.M)))
                        or ("/refs/" in path and bool(re.fullmatch(r"[0-9a-f]{40,64}", clean_body)))
                    )
                    if not looks_like_git:
                        print(f"{Fore.LIGHTYELLOW_EX}HTTP 200 but content not recognized as Git metadata")
                        continue

                    exposed_paths.append(path)
                    print(f"{Fore.LIGHTRED_EX}[VULN] Git metadata exposure confirmed")
                    # The binary index file is not scanned as text (avoids noise).
                    scan_text = "" if path.endswith("/index") else body
                    for pattern, name in sensitive_data_patterns.items():
                        try:
                            for match in re.findall(pattern, scan_text):
                                found_data[name].add(match)
                        except re.error as regex_error:
                            print(f"{Fore.RED}[!] Pattern error ({name}): {regex_error}")
                finally:
                    response.close()
            except requests.exceptions.SSLError as exc:
                request_errors += 1
                print(f"{Fore.RED}TLS error: {exc}")
            except requests.exceptions.Timeout:
                request_errors += 1
                print(f"{Fore.LIGHTYELLOW_EX}Timed out")
            except requests.exceptions.RequestException as exc:
                request_errors += 1
                print(f"{Fore.RED}Request failed: {exc}")
    finally:
        session.close()
    LAST_CHECK_UNREACHABLE = request_errors > 0 and responses_received == 0

    print(f"{Fore.LIGHTGREEN_EX}{Style.BRIGHT}╚══════════════════════════════════════════════════════════════╝")

    # An e-mail look-alike that is only the userinfo part of a URL (user:secret@host)
    # is not an address; the full URL (credential included) is already listed above.
    userinfo_lookalikes = set()
    for url_value in found_data.get("URLs", ()):
        try:
            parsed_url = urlparse(url_value)
            host = parsed_url.hostname
        except ValueError:
            continue
        if host:
            for part in (parsed_url.username, parsed_url.password):
                if part:
                    userinfo_lookalikes.add(f"{part}@{host}".lower())
    if userinfo_lookalikes and "Emails" in found_data:
        found_data["Emails"] = {e for e in found_data["Emails"] if e.lower() not in userinfo_lookalikes}

    for name, matches in found_data.items():
        if matches:
            print(f"{Fore.RED}[!] {name}:")
            for match in sorted(matches):
                # Show the complete matched value as requested.
                print(f"{Fore.LIGHTBLUE_EX}    [-] {match}")
                if name == "Base64 Encoded Data":
                    decoded = decode_base64(match)
                    print(f"{Fore.LIGHTYELLOW_EX}    [>] Base64 decoded: {decoded}")

    # Expand the bounded static results using exact names disclosed by Git metadata.
    if exposed_paths:
        exposed_paths = discover_dynamic_git_metadata(target_url, exposed_paths)
    LAST_EXPOSED_PATHS = list(exposed_paths)

    if not exposed_paths:
        if redirects_seen:
            print(f"{Fore.LIGHTYELLOW_EX}[!] {redirects_seen} request(s) returned redirects that were not followed; this result may be a false negative. Try the final (redirected) URL.")
        _fx_pause(0.35); _fx_type(f"{Fore.LIGHTGREEN_EX}[NOT VULN] No Git metadata exposure confirmed in the checked paths.")
        return False

    _fx_pause(0.5); _fx_type(f"\n{Fore.LIGHTRED_EX}[VULN] {len(exposed_paths)} exposed Git metadata path(s) confirmed.")
    for path in exposed_paths:
        print(f"{Fore.LIGHTRED_EX}    • {path}")
    download_git_directory(target_url, exposed_paths)
    print(f"{Fore.LIGHTCYAN_EX}[>] Verification completed.")
    return True

def download_git_directory(target_url, exposed_paths=None):
    """Download only Git metadata paths already confirmed as publicly readable.

    This avoids relying on directory indexing (which wget --mirror requires) and
    never guesses or brute-forces additional paths. The result is a metadata
    snapshot; it is not claimed to be a complete repository unless Git validates it.
    """
    global LAST_DOWNLOAD_REPOSITORY, LAST_DOWNLOAD_GIT_VALID
    LAST_DOWNLOAD_REPOSITORY = None
    LAST_DOWNLOAD_GIT_VALID = False
    if AUTO_ANSWER:
        choice = AUTO_ANSWER
        print(f"{Fore.LIGHTCYAN_EX}[>] Download the confirmed '.git' metadata? (y/n): {choice} (set by command-line option)")
    else:
        choice = input(f"{Fore.LIGHTCYAN_EX}[>] Do you want to download the confirmed '.git' metadata? (y/n): ").strip().lower()
    if choice != "y":
        if choice == "n":
            print(f"{Fore.LIGHTYELLOW_EX}[i] Download skipped.")
        else:
            print(f"{Fore.LIGHTYELLOW_EX}[!] Invalid choice. Download skipped.")
        return False

    if not exposed_paths:
        print(f"{Fore.RED}[!] No confirmed metadata paths were supplied; nothing downloaded.")
        return False

    parsed = urlparse(target_url)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        print(f"{Fore.RED}[!] Invalid target URL; expected HTTP or HTTPS.")
        return False

    # Separate output directories per target host.
    safe_host = re.sub(r"[^A-Za-z0-9._-]", "_", parsed.netloc)
    repository_root = os.path.abspath(os.path.join("git_download", safe_host))
    git_root = os.path.join(repository_root, ".git")
    LAST_DOWNLOAD_REPOSITORY = repository_root
    os.makedirs(git_root, exist_ok=True)
    # Git only recognizes a directory as a repository root once BOTH an
    # "objects" and a "refs" subdirectory are present. Without them (which
    # happens whenever no object/pack file and no refs/* file happen to be
    # among the confirmed-exposed paths for this particular target), git's
    # repository discovery does not stop here: it silently walks up to the
    # next parent directory that *does* look like a complete repo and
    # operates on THAT repository instead — e.g. the user's own project
    # checkout one level up — with no error at all. Creating these two
    # directories up front (even empty) makes this downloaded snapshot a
    # complete (if empty) repository root, so every git command below is
    # correctly confined to it rather than silently escaping it.
    os.makedirs(os.path.join(git_root, "objects"), exist_ok=True)
    os.makedirs(os.path.join(git_root, "refs"), exist_ok=True)

    print(f"{Fore.LIGHTCYAN_EX}[>] Downloading {len(exposed_paths)} confirmed metadata path(s)...")
    session = build_http_session()
    downloaded = []
    failures = []
    total_bytes = 0

    try:
        for index, raw_path in enumerate(exposed_paths, start=1):
            # Accept only the relative paths returned by this tool's exposure check.
            path = str(raw_path).lstrip("/")
            parts = path.split("/")
            if not path.startswith(".git/") or any(part in ("", ".", "..") for part in parts):
                failures.append((raw_path, "Rejected unsafe metadata path"))
                continue

            url = f"{target_url.rstrip('/')}/{path}"
            path_limit = MAX_PACKFILE_BYTES if "/objects/pack/" in path else MAX_RESPONSE_BYTES
            try:
                with session.get(
                    url,
                    timeout=REQUEST_TIMEOUT,
                    verify=True,
                    allow_redirects=False,
                    stream=True,
                ) as response:
                    if response.status_code != 200:
                        failures.append((path, f"HTTP {response.status_code}"))
                        continue

                    content_length = response.headers.get("Content-Length", "")
                    if content_length.isdigit() and int(content_length) > path_limit:
                        failures.append((path, f"Response exceeds {path_limit // (1024 * 1024)} MiB limit"))
                        continue

                    chunks = []
                    size = 0
                    for chunk in response.iter_content(chunk_size=16384):
                        if not chunk:
                            continue
                        size += len(chunk)
                        if size > path_limit:
                            break
                        chunks.append(chunk)
                    if size > path_limit:
                        failures.append((path, f"Response exceeds {path_limit // (1024 * 1024)} MiB limit"))
                        continue

                    content = b"".join(chunks)
                    sample = content[:512].lstrip().lower()
                    content_type = response.headers.get("Content-Type", "").lower()
                    if "text/html" in content_type or sample.startswith((b"<!doctype html", b"<html")):
                        failures.append((path, "Received HTML instead of metadata"))
                        continue
                    if not content:
                        failures.append((path, "Empty response"))
                        continue

                destination = os.path.abspath(os.path.join(repository_root, *parts))
                if os.path.commonpath([git_root, destination]) != git_root:
                    failures.append((path, "Rejected path outside .git directory"))
                    continue
                os.makedirs(os.path.dirname(destination), exist_ok=True)
                with open(destination, "wb") as output:
                    output.write(content)
                downloaded.append(path)
                total_bytes += len(content)
                print(f"{Fore.LIGHTGREEN_EX}[+] [{index}/{len(exposed_paths)}] Saved {path} ({len(content)} bytes)")
            except requests.exceptions.RequestException as exc:
                failures.append((path, str(exc)))
            except OSError as exc:
                failures.append((path, f"File write error: {exc}"))
    finally:
        session.close()

    print(f"\n{Fore.LIGHTGREEN_EX}{Style.BRIGHT}╔═ Download Verification ══════════════════════════════════════╗")
    print(f"{Fore.WHITE}  Saved files : {len(downloaded)}/{len(exposed_paths)}")
    print(f"{Fore.WHITE}  Total size  : {total_bytes} bytes")
    print(f"{Fore.WHITE}  Output path : {repository_root}")

    if failures:
        print(f"{Fore.LIGHTYELLOW_EX}  Failed paths: {len(failures)}")
        for path, reason in failures:
            print(f"{Fore.LIGHTYELLOW_EX}    • {path}: {reason}")

    # Do not mistake a few loose metadata files for a complete repository.
    # Full analysis is offered only when Git can read at least one commit.
    git_check = subprocess.run(
        [*_git_base(), "-C", repository_root, "log", "-1", "--format=%H"],
        capture_output=True,
        text=True,
        check=False,
        env=_sanitized_git_env(),
    )
    if git_check.returncode == 0 and git_check.stdout.strip():
        LAST_DOWNLOAD_GIT_VALID = True
        print(f"{Fore.LIGHTGREEN_EX}[+] Download verification successful: commit history is readable.")
        print(f"{Fore.LIGHTYELLOW_EX}[i] Full repository analysis is available for this downloaded repository.")
        print(f"{Fore.LIGHTYELLOW_EX}[i] Run Git-eXposed from the repository directory to use repository-analysis commands.")
    elif downloaded:
        print(f"{Fore.LIGHTYELLOW_EX}[!] Metadata snapshot saved, but it is not a complete/valid Git repository.")
        print(f"{Fore.LIGHTYELLOW_EX}[i] Only the confirmed exposed files were retrieved; repository objects/history were not available through these paths.")
    else:
        print(f"{Fore.RED}[!] Download verification failed: no metadata files were saved.")

    print(f"{Fore.LIGHTGREEN_EX}{Style.BRIGHT}╚═══════════════════════════════════════════════════════════════╝")
    if downloaded:
        analyze_downloaded_metadata(repository_root)
    return bool(downloaded)



# ---------------------------------------------------------------------------
# Batch 17: Downloaded Git Metadata Intelligence
# ---------------------------------------------------------------------------
def scan_downloaded_metadata_secrets(repo_path):
    """Scan the downloaded .git metadata files (config, HEAD, logs, refs, etc.)
    for the Batch 3 secret patterns, so the user does not need to open each
    file manually. This only reads files already saved under <repo_path>/.git
    (confirmed-exposed paths); it does not contact the target again.

    Matched values are printed in full, consistent with how remote URLs and
    indicators are already shown for confirmed-exposed metadata elsewhere in
    this tool.
    """
    git_dir = os.path.join(os.path.abspath(repo_path), ".git")
    if not os.path.isdir(git_dir):
        return []

    candidate_names = {
        "config", "HEAD", "FETCH_HEAD", "ORIG_HEAD", "packed-refs",
        "description", "COMMIT_EDITMSG", "info/exclude", "info/refs",
    }
    scan_targets = []
    for root, _, files in os.walk(git_dir):
        for filename in files:
            full_path = os.path.join(root, filename)
            rel_path = os.path.relpath(full_path, git_dir).replace(os.sep, "/")
            if rel_path in candidate_names or rel_path.startswith("logs/") or rel_path.startswith("refs/"):
                scan_targets.append((rel_path, full_path))

    findings = []
    seen = set()
    for rel_path, full_path in sorted(scan_targets):
        try:
            if os.path.getsize(full_path) > SECRET_MAX_FILE_BYTES:
                continue
            text = Path(full_path).read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        for line_number, line in enumerate(text.splitlines(), start=1):
            for label, value, confidence in _collect_secret_matches(line):
                key = (rel_path, label, value)
                if key in seen:
                    continue
                seen.add(key)
                findings.append({
                    "file": f".git/{rel_path}", "line": line_number,
                    "type": label, "value": value, "confidence": confidence,
                })
                if len(findings) >= SECRET_MAX_FINDINGS:
                    break
            if len(findings) >= SECRET_MAX_FINDINGS:
                break
        if len(findings) >= SECRET_MAX_FINDINGS:
            break

    print(f"\n{Fore.LIGHTGREEN_EX}{Style.BRIGHT}╔═ Downloaded Metadata Secret Scan ═════════════════════════════╗")
    if not findings:
        print(f"{Fore.LIGHTGREEN_EX}  No secret-pattern matches found in the downloaded metadata files.")
    else:
        severity_color = {"HIGH": Fore.RED, "MEDIUM": Fore.LIGHTYELLOW_EX, "LOW": Fore.LIGHTBLACK_EX}
        for item in findings:
            color = severity_color.get(item["confidence"], Fore.WHITE)
            print(f"{color}  [{item['confidence']}] {item['type']} in {item['file']}:{item['line']}")
            print(f"{color}      {item['value']}")
        print(f"{Fore.LIGHTYELLOW_EX}  {len(findings)} match(es) found. These are pattern matches, not confirmed-valid credentials;")
        print(f"{Fore.LIGHTYELLOW_EX}  validate and rotate anything real through an authorized, safe process.")
        if len(findings) >= SECRET_MAX_FINDINGS:
            print(f"{Fore.LIGHTYELLOW_EX}  Match list truncated at {SECRET_MAX_FINDINGS}.")
    print(f"{Fore.LIGHTGREEN_EX}{Style.BRIGHT}╚═══════════════════════════════════════════════════════════════╝")
    return findings


def analyze_downloaded_metadata(repo_path, save_report=True):
    """Parse a downloaded .git metadata snapshot without contacting the target.

    Credential-bearing remote URLs are never printed or copied into the report.
    This is a local, read-only assessment; it does not reconstruct or execute code.
    """
    git_dir = os.path.join(os.path.abspath(repo_path), ".git")
    if not os.path.isdir(git_dir):
        print(f"{Fore.LIGHTYELLOW_EX}[i] No .git metadata directory found at: {repo_path}")
        return None

    report = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "repository_path": os.path.abspath(repo_path),
        "head": None,
        "remotes": [],
        "config_secret_matches": 0,
        "references": [],
        "fetch_head": [],
        "orig_head": None,
        "reflog": {"entries": 0, "unique_commit_ids": 0, "latest_timestamp": None},
        "objects": {"loose_object_files": 0, "pack_files": [], "pack_index_files": [], "directory_present": False},
        "completeness": {"metadata_present": True, "references_found": 0, "referenced_commit_objects_available": 0, "reconstruction_ready": False, "assessment": "metadata snapshot only"},
        "notes": []
    }

    # HEAD: symbolic branch or detached commit.
    head_path = os.path.join(git_dir, "HEAD")
    try:
        head_value = Path(head_path).read_text(encoding="utf-8", errors="replace").strip()
        if head_value.startswith("ref: "):
            report["head"] = {"type": "symbolic", "reference": head_value[5:]}
        elif re.fullmatch(r"[0-9a-fA-F]{40,64}", head_value):
            report["head"] = {"type": "detached", "commit": head_value.lower()}
        else:
            report["head"] = {"type": "unrecognized", "value": head_value[:120]}
    except OSError:
        report["notes"].append("HEAD file is missing or unreadable.")

    # Parse remote names and sanitized URL components. Never print userinfo/token.
    config_path = os.path.join(git_dir, "config")
    try:
        import configparser
        parser = configparser.RawConfigParser()
        parser.read(config_path, encoding="utf-8")
        for section in parser.sections():
            if section.lower().startswith('remote '):
                remote_name = section[7:].strip().strip('"')
                remote_url = parser.get(section, 'url', fallback='').strip()
                if remote_url:
                    parsed = urlparse(remote_url)
                    report["remotes"].append({
                        "name": remote_name,
                        "scheme": parsed.scheme or "local/unknown",
                        "host": parsed.hostname or "",
                        "path": parsed.path,
                        "embedded_credentials": bool(parsed.username or parsed.password),
                        "credential_handling": "redacted; inspect source config securely if authorized" if (parsed.username or parsed.password) else "none detected"
                    })
    except (OSError, ValueError) as exc:
        report["notes"].append(f"Git config could not be parsed: {type(exc).__name__}.")

    config_secret_matches = scan_downloaded_metadata_secrets(repo_path)
    report["config_secret_matches"] = len(config_secret_matches)

    # Loose refs.
    refs_root = os.path.join(git_dir, "refs")
    if os.path.isdir(refs_root):
        for root, _, files in os.walk(refs_root):
            for filename in files:
                full_path = os.path.join(root, filename)
                try:
                    value = Path(full_path).read_text(encoding="ascii", errors="ignore").strip()
                    if re.fullmatch(r"[0-9a-fA-F]{40,64}", value):
                        name = os.path.relpath(full_path, git_dir).replace(os.sep, "/")
                        report["references"].append({"name": name, "commit": value.lower(), "source": "loose"})
                except OSError:
                    report["notes"].append("One or more loose references could not be read.")

    # Packed refs, including refs not represented as loose files.
    packed_path = os.path.join(git_dir, "packed-refs")
    try:
        with open(packed_path, "r", encoding="ascii", errors="ignore") as handle:
            for line in handle:
                line = line.strip()
                if not line or line.startswith(("#", "^")):
                    continue
                match = re.match(r"^([0-9a-fA-F]{40,64})\s+(.+)$", line)
                if match:
                    ref_name, commit_id = match.group(2), match.group(1).lower()
                    if not any(item["name"] == ref_name for item in report["references"]):
                        report["references"].append({"name": ref_name, "commit": commit_id, "source": "packed"})
    except FileNotFoundError:
        pass
    except OSError:
        report["notes"].append("packed-refs exists but could not be read.")

    report["completeness"]["references_found"] = len(report["references"])

    # FETCH_HEAD and ORIG_HEAD contain useful commit references, but do not prove
    # that the corresponding Git objects were downloaded.
    fetch_path = os.path.join(git_dir, "FETCH_HEAD")
    try:
        with open(fetch_path, "r", encoding="utf-8", errors="replace") as handle:
            for line in handle:
                match = re.match(r"^([0-9a-fA-F]{40,64})\t([^\t]*)", line)
                if match:
                    report["fetch_head"].append({"commit": match.group(1).lower(), "description": match.group(2)[:160]})
    except FileNotFoundError:
        pass
    except OSError:
        report["notes"].append("FETCH_HEAD could not be read.")

    orig_path = os.path.join(git_dir, "ORIG_HEAD")
    try:
        orig_value = Path(orig_path).read_text(encoding="ascii", errors="ignore").strip()
        if re.fullmatch(r"[0-9a-fA-F]{40,64}", orig_value):
            report["orig_head"] = orig_value.lower()
    except OSError:
        pass

    # Reflog: count entries and distinct old/new commit IDs; avoid exposing identities.
    reflog_ids = set()
    latest_timestamp = None
    logs_root = os.path.join(git_dir, "logs")
    if os.path.isdir(logs_root):
        for root, _, files in os.walk(logs_root):
            for filename in files:
                try:
                    with open(os.path.join(root, filename), "r", encoding="utf-8", errors="replace") as handle:
                        for line in handle:
                            match = re.match(r"^([0-9a-fA-F]{40,64})\s+([0-9a-fA-F]{40,64})\s+.*?\s(\d{9,})\s+[+-]\d{4}\t", line)
                            if match:
                                report["reflog"]["entries"] += 1
                                reflog_ids.update((match.group(1).lower(), match.group(2).lower()))
                                try:
                                    stamp = int(match.group(3))
                                    if latest_timestamp is None or stamp > latest_timestamp:
                                        latest_timestamp = stamp
                                except ValueError:
                                    pass
                except OSError:
                    report["notes"].append("One or more reflog files could not be read.")
    report["reflog"]["unique_commit_ids"] = len(reflog_ids)
    if latest_timestamp is not None:
        report["reflog"]["latest_timestamp"] = datetime.fromtimestamp(latest_timestamp, timezone.utc).isoformat()

    # Object inventory: count names only; never execute or extract object contents.
    objects_root = os.path.join(git_dir, "objects")
    report["objects"]["directory_present"] = os.path.isdir(objects_root)
    if os.path.isdir(objects_root):
        for root, _, files in os.walk(objects_root):
            for filename in files:
                full_path = os.path.join(root, filename)
                if root.endswith(os.sep + "pack") and filename.endswith(".pack"):
                    report["objects"]["pack_files"].append(filename)
                elif root.endswith(os.sep + "pack") and filename.endswith(".idx"):
                    report["objects"]["pack_index_files"].append(filename)
                elif re.fullmatch(r"[0-9a-fA-F]{38,62}", filename) and re.fullmatch(r"[0-9a-fA-F]{2}", os.path.basename(root)):
                    report["objects"]["loose_object_files"] += 1

    # Verify referenced commit objects locally using Git, with a short timeout.
    candidate_ids = sorted({item["commit"] for item in report["references"]})
    if report["head"] and report["head"].get("type") == "detached":
        candidate_ids.append(report["head"]["commit"])
    for commit_id in candidate_ids[:200]:
        try:
            check = subprocess.run(
                [*_git_base(), "-C", os.path.abspath(repo_path), "cat-file", "-e", f"{commit_id}^{{commit}}"],
                capture_output=True, text=True, timeout=5, check=False
            )
            if check.returncode == 0:
                report["completeness"]["referenced_commit_objects_available"] += 1
        except (OSError, subprocess.TimeoutExpired):
            continue

    has_refs = report["completeness"]["references_found"] > 0 or bool(report["head"])
    has_objects = report["objects"]["loose_object_files"] > 0 or bool(report["objects"]["pack_files"])
    has_valid_commit = report["completeness"]["referenced_commit_objects_available"] > 0
    if has_refs and has_objects and has_valid_commit:
        report["completeness"]["reconstruction_ready"] = True
        report["completeness"]["assessment"] = "Git objects and at least one referenced commit are available; repository validation is recommended before recovery."
    elif has_refs and not has_objects:
        report["completeness"]["assessment"] = "Metadata snapshot only: Git object database is missing. Source recovery is not currently possible from these files alone."
    elif has_objects and not has_valid_commit:
        report["completeness"]["assessment"] = "Object files exist, but no referenced commit object could be verified. Snapshot may be partial or inconsistent."
    else:
        report["completeness"]["assessment"] = "Insufficient metadata or object data to determine repository completeness."

    print(f"\n{Fore.LIGHTGREEN_EX}{Style.BRIGHT}╔═ Batch 17: Metadata Intelligence ═════════════════════════════╗")
    if report["head"]:
        if report["head"]["type"] == "symbolic":
            print(f"{Fore.WHITE}  HEAD branch       : {report['head']['reference']}")
        elif report["head"]["type"] == "detached":
            print(f"{Fore.WHITE}  Detached HEAD     : {report['head']['commit']}")
        else:
            print(f"{Fore.WHITE}  HEAD status       : unrecognized")
    else:
        print(f"{Fore.WHITE}  HEAD              : unavailable")
    print(f"{Fore.WHITE}  Secret matches    : {report['config_secret_matches']} (see scan above)")
    print(f"{Fore.WHITE}  Remote(s)         : {len(report['remotes'])}")
    for remote in report["remotes"]:
        credential_note = " [EMBEDDED CREDENTIAL DETECTED — VALUE REDACTED]" if remote["embedded_credentials"] else ""
        print(f"{Fore.WHITE}    • {remote['name']}: {remote['host']}{remote['path']}{credential_note}")
    print(f"{Fore.WHITE}  References        : {len(report['references'])}")
    print(f"{Fore.WHITE}  FETCH_HEAD entries: {len(report['fetch_head'])}")
    print(f"{Fore.WHITE}  Reflog entries    : {report['reflog']['entries']}")
    print(f"{Fore.WHITE}  Loose objects     : {report['objects']['loose_object_files']}")
    print(f"{Fore.WHITE}  Pack files        : {len(report['objects']['pack_files'])}")
    print(f"{Fore.WHITE}  Commit objects    : {report['completeness']['referenced_commit_objects_available']} verified")
    status_color = Fore.LIGHTGREEN_EX if report['completeness']['reconstruction_ready'] else Fore.LIGHTYELLOW_EX
    print(f"{status_color}  Assessment        : {report['completeness']['assessment']}")

    if save_report:
        report_path = os.path.join(os.path.abspath(repo_path), "metadata_intelligence_report.json")
        try:
            with open(report_path, "w", encoding="utf-8") as handle:
                json.dump(report, handle, indent=2, ensure_ascii=False)
            print(f"{Fore.LIGHTGREEN_EX}[+] Metadata report saved: {report_path}")
        except OSError as exc:
            print(f"{Fore.LIGHTYELLOW_EX}[!] Could not save metadata report: {exc}")
    print(f"{Fore.LIGHTGREEN_EX}{Style.BRIGHT}╚═══════════════════════════════════════════════════════════════╝")
    return report



# ---------------------------------------------------------------------------
# Batch 3: Enhanced secret detection
# ---------------------------------------------------------------------------

SECRET_PATTERNS = {
    "AWS Access Key": re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"),
    "Google API Key": re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"),
    "GitHub Token": re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"),
    "GitLab Personal Access Token": re.compile(r"\bglpat-[A-Za-z0-9_-]{20,}\b"),
    "Slack Token": re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
    "Slack Webhook": re.compile(r"https://hooks\.slack\.com/services/[A-Za-z0-9/_-]+"),
    "Discord Webhook": re.compile(r"https://discord(?:app)?\.com/api/webhooks/\d+/[A-Za-z0-9._-]+"),
    "Stripe Secret Key": re.compile(r"\bsk_(?:live|test)_[0-9A-Za-z]{16,}\b"),
    "SendGrid API Key": re.compile(r"\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}\b"),
    "Twilio API Key": re.compile(r"\bSK[0-9a-fA-F]{32}\b"),
    "NPM Access Token": re.compile(r"\bnpm_[A-Za-z0-9]{30,}\b"),
    "PyPI API Token": re.compile(r"\bpypi-[A-Za-z0-9_-]{50,}\b"),
    "Private Key": re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"),
    "Database URL Credentials": re.compile(
        r"\b(?:mysql|postgres(?:ql)?|mongodb(?:\+srv)?):\/\/[^:\s/@]+:[^@\s/]+@[^/\s]+",
        re.IGNORECASE,
    ),
    "JWT": re.compile(
        r"\beyJ[A-Za-z0-9_-]{5,}\.eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\b"
    ),
    "Generic Secret Assignment": re.compile(
        r"""(?i)\b(?:api[_-]?key|client[_-]?secret|access[_-]?token|"""
        r"""refresh[_-]?token|(?:db|database)[_-]?password|password|passwd|"""
        r"""secret[_-]?key|jwt[_-]?secret|database[_-]?url)\b\s*[:=]\s*"""
        r"""["']?([^"'\s,;\r\n]{6,})"""
    ),
}

SECRET_SKIP_DIRS = {
    ".git", ".hg", ".svn", "node_modules", "vendor", "__pycache__",
    ".venv", "venv", "dist", "build", ".idea", ".vscode",
}
SECRET_MAX_FILE_BYTES = 2 * 1024 * 1024
SECRET_MAX_FINDINGS = 500


def _is_placeholder_secret(value):
    """Filter common examples without discarding real-looking hostnames or values."""
    normalized = value.strip().lower()
    compact = normalized.strip("\"'` ")
    placeholders = (
        "your_", "your-", "changeme", "change_me", "sample", "placeholder",
        "xxxx", "insert_", "<", "${", "process.env", "replace_me",
    )
    obvious_example = compact.startswith(("example_", "example-", "example."))
    exact_placeholders = {"password", "secret", "token", "null", "none", "undefined"}
    return (
        len(compact) < 6
        or obvious_example
        or any(token in compact for token in placeholders)
        or compact in exact_placeholders
    )


def _secret_confidence(label, value, line=""):
    """Return a conservative confidence rating; this is not live-secret validation."""
    if label == "Stripe Secret Key" and value.startswith("sk_test_"):
        return "MEDIUM"
    if label in {"AWS Access Key", "Google API Key", "GitHub Token", "GitLab Personal Access Token",
                 "Slack Token", "Slack Webhook", "Discord Webhook", "Stripe Secret Key",
                 "SendGrid API Key", "Twilio API Key", "NPM Access Token", "PyPI API Token",
                 "Private Key", "JWT", "Database URL Credentials"}:
        return "HIGH"
    lowered = line.lower()
    if label == "Generic Secret Assignment":
        if any(word in lowered for word in ("example", "dummy", "test", "sample", "placeholder")):
            return "LOW"
        if any(word in lowered for word in ("secret", "token", "password", "api_key", "client_secret")):
            return "MEDIUM"
    return "LOW"


def _collect_secret_matches(text):
    """Collect unique (type, value, confidence) matches from one text line."""
    matches = []
    seen = set()
    for label, pattern in SECRET_PATTERNS.items():
        for match in pattern.finditer(text):
            value = match.group(1) if label == "Generic Secret Assignment" and match.lastindex else match.group(0)
            key = (label, value)
            if key in seen or _is_placeholder_secret(value):
                continue
            seen.add(key)
            matches.append((label, value, _secret_confidence(label, value, text)))
    return matches


def scan_local_secrets(repo_path):
    """Scan repository text files with bounded I/O, progress and deduplicated findings."""
    repo_path = os.path.abspath(str(repo_path))
    findings = []
    seen_findings = set()
    scanned_files = skipped_large = skipped_binary = read_errors = 0
    started = time.monotonic()
    print(f"\n{Fore.LIGHTGREEN_EX}{Style.BRIGHT}╔═ Enhanced Secret Detection ═══════════════════════════════════╗")

    for current_root, dirs, filenames in os.walk(repo_path, followlinks=False):
        dirs[:] = [d for d in dirs if d not in SECRET_SKIP_DIRS and not os.path.islink(os.path.join(current_root, d))]
        for filename in filenames:
            file_path = os.path.join(current_root, filename)
            try:
                if os.path.islink(file_path):
                    continue
                file_size = os.path.getsize(file_path)
                if file_size > SECRET_MAX_FILE_BYTES:
                    skipped_large += 1
                    continue
                with open(file_path, "rb") as handle:
                    raw = handle.read(SECRET_MAX_FILE_BYTES + 1)
                if len(raw) > SECRET_MAX_FILE_BYTES:
                    skipped_large += 1
                    continue
                if b"\x00" in raw:
                    skipped_binary += 1
                    continue
                content = raw.decode("utf-8-sig", errors="replace")
                scanned_files += 1

                relative_path = os.path.relpath(file_path, repo_path)
                for line_number, line in enumerate(content.splitlines(), start=1):
                    for label, value, confidence in _collect_secret_matches(line):
                        identity = (relative_path, line_number, label, value)
                        if identity in seen_findings:
                            continue
                        seen_findings.add(identity)
                        findings.append((relative_path, line_number, label, value, confidence))
                        if len(findings) >= SECRET_MAX_FINDINGS:
                            break
                    if len(findings) >= SECRET_MAX_FINDINGS:
                        break
            except (OSError, UnicodeError) as exc:
                read_errors += 1
                if read_errors <= 10:
                    print(f"{Fore.LIGHTYELLOW_EX}[!] Could not read {file_path}: {exc}")
            if scanned_files and scanned_files % 100 == 0:
                print(f"\r{Fore.LIGHTCYAN_EX}[i] Scanned {scanned_files} files | Findings: {len(findings)}", end="")
            if len(findings) >= SECRET_MAX_FINDINGS:
                break
        if len(findings) >= SECRET_MAX_FINDINGS:
            break

    if findings:
        print(f"\n{Fore.LIGHTRED_EX}[VULN] {len(findings)} unique secret pattern match(es) found:")
        for file_path, line_number, label, value, confidence in findings:
            print(f"{Fore.LIGHTRED_EX}  [VULN] {label} | Confidence: {confidence}")
            print(f"{Fore.LIGHTBLUE_EX}         File : {file_path}:{line_number}")
            print(f"{Fore.LIGHTBLUE_EX}         Value: {value}")
        if len(findings) >= SECRET_MAX_FINDINGS:
            print(f"{Fore.LIGHTYELLOW_EX}[!] Finding display limit reached ({SECRET_MAX_FINDINGS}).")
    else:
        print(f"{Fore.LIGHTGREEN_EX}[NOT VULN] No matching secret patterns found in scanned text files.")

    elapsed = time.monotonic() - started
    print(f"{Fore.LIGHTCYAN_EX}  Files scanned: {scanned_files} | Binary skipped: {skipped_binary} | Oversized skipped: {skipped_large}")
    print(f"{Fore.LIGHTCYAN_EX}  Read errors: {read_errors} | Duration: {elapsed:.2f}s")
    print(f"{Fore.LIGHTGREEN_EX}{Style.BRIGHT}╚══════════════════════════════════════════════════════════════╝")
    return findings


# ---------------------------------------------------------------------------
# Batch 4: Git repository analysis
# ---------------------------------------------------------------------------

def _git(repo_path, *args, timeout=30):
    return subprocess.run(
        [*_git_base(), "-C", os.path.abspath(str(repo_path)), *args],
        capture_output=True, text=True, timeout=timeout, check=False,
        env=_sanitized_git_env(),
    )


def show_repository_overview(repo_path):
    """Display repository metadata without exposing remote URLs or credentials."""
    checks = [
        ("Current branch", ["branch", "--show-current"]),
        ("Latest commit", ["log", "-1", "--format=%h - %s"]),
        ("Commit count", ["rev-list", "--count", "--all"]),
        ("Tracked files", ["ls-files"]),
        ("Working tree", ["status", "--short"]),
        ("Tags", ["tag", "--list"]),
    ]
    print(f"\n{Fore.LIGHTGREEN_EX}{Style.BRIGHT}╔═ Git Repository Overview ═════════════════════════════════════╗")
    for label, args in checks:
        result = _git(repo_path, *args)
        if result.returncode == 0:
            value = result.stdout.strip()
            if label == "Tracked files":
                value = f"{len(value.splitlines())} file(s)" if value else "0 files"
            elif label == "Working tree" and not value:
                value = "Clean"
            elif label == "Tags" and not value:
                value = "No tags"
            elif not value:
                value = "Not available"
            print(f"{Fore.LIGHTCYAN_EX}  {label:<16}: {Fore.WHITE}{value}")
        else:
            print(f"{Fore.LIGHTYELLOW_EX}  {label:<16}: unavailable")
    print(f"{Fore.LIGHTGREEN_EX}{Style.BRIGHT}╚══════════════════════════════════════════════════════════════╝")


def scan_git_history_secrets(repo_path, commit_limit=100):
    """Inspect added lines in recent reachable commits for secret patterns."""
    log_result = _git(
        repo_path, "log", "--all", f"--max-count={commit_limit}",
        "--format=%H%x09%h%x09%an%x09%s",
    )
    if log_result.returncode != 0:
        print(f"{Fore.RED}[!] Unable to read Git history: {log_result.stderr.strip()}")
        return []

    commits = [line.split("\t", 3) for line in log_result.stdout.splitlines() if "\t" in line]
    findings = []
    seen_findings = set()
    started = time.monotonic()
    print(f"\n{Fore.LIGHTCYAN_EX}[>] Checking added lines in up to {commit_limit} commits...")

    for commit_index, commit in enumerate(commits, start=1):
        full_hash, short_hash, author, subject = commit
        show_result = _git(
            repo_path, "show", "--format=", "--no-ext-diff", "--no-textconv", "--unified=0",
            "--no-renames", full_hash, "--", timeout=45,
        )
        if show_result.returncode != 0:
            continue

        current_file = "unknown"
        for line in show_result.stdout.splitlines():
            if line.startswith("+++ b/"):
                current_file = line[6:]
            elif line.startswith("+") and not line.startswith("+++"):
                for label, value, confidence in _collect_secret_matches(line[1:]):
                    identity = (short_hash, current_file, label, value)
                    if identity in seen_findings:
                        continue
                    seen_findings.add(identity)
                    findings.append((short_hash, current_file, label, value, subject, confidence))
                    if len(findings) >= SECRET_MAX_FINDINGS:
                        break
            if len(findings) >= SECRET_MAX_FINDINGS:
                break
        if commit_index % 10 == 0:
            print(f"\r{Fore.LIGHTCYAN_EX}[i] Checked {commit_index}/{len(commits)} commits | Findings: {len(findings)}", end="")
        if len(findings) >= SECRET_MAX_FINDINGS:
            break

    if findings:
        print(f"\n{Fore.LIGHTRED_EX}[VULN] {len(findings)} secret pattern match(es) found in commit history:")
        for short_hash, file_path, label, value, subject, confidence in findings:
            print(f"{Fore.LIGHTRED_EX}  [VULN] {label} | Confidence: {confidence}")
            print(f"{Fore.LIGHTBLUE_EX}         Commit: {short_hash} | {subject}")
            print(f"{Fore.LIGHTBLUE_EX}         File  : {file_path}")
            print(f"{Fore.LIGHTBLUE_EX}         Value : {value}")
    else:
        print(f"{Fore.LIGHTGREEN_EX}[NOT VULN] No matching secret patterns found in inspected commit additions.")
    print(f"{Fore.LIGHTCYAN_EX}[i] Commits inspected: {len(commits)} | Unique findings: {len(findings)} | Duration: {time.monotonic() - started:.2f}s")
    return findings


def show_recent_commit_details(repo_path, limit=15):
    result = _git(
        repo_path, "log", f"-{limit}",
        "--date=short", "--pretty=format:%h | %ad | %an | %s",
    )
    if result.returncode == 0 and result.stdout.strip():
        print(f"\n{Fore.LIGHTCYAN_EX}[>] Recent commits:")
        print(result.stdout)
    else:
        print(f"{Fore.LIGHTYELLOW_EX}[!] No commit history available.")


def show_recent_file_changes(repo_path, limit=10):
    result = _git(
        repo_path, "log", f"-{limit}", "--name-status",
        "--pretty=format:Commit %h | %ad | %s", "--date=short",
    )
    if result.returncode == 0 and result.stdout.strip():
        print(f"\n{Fore.LIGHTCYAN_EX}[>] Recent file changes:")
        print(result.stdout)
    else:
        print(f"{Fore.LIGHTYELLOW_EX}[!] No file changes available.")



# ---------------------------------------------------------------------------
# Batch 8: Advanced Git exposure analysis (read-only)
# ---------------------------------------------------------------------------

def analyze_git_configuration(repo_path):
    """Audit selected local Git configuration without printing credential values."""
    print(f"\n{Fore.LIGHTGREEN_EX}{Style.BRIGHT}╔═ Git Configuration Audit ═════════════════════════════════════╗")
    result = _git(repo_path, "config", "--local", "--list", "--name-only")
    if result.returncode != 0:
        print(f"{Fore.RED}[!] Unable to read local Git configuration: {result.stderr.strip()}")
        return []

    keys = sorted(set(line.strip().lower() for line in result.stdout.splitlines() if line.strip()))
    sensitive_keys = {
        "credential.helper": "Credential helper is configured",
        "http.extraheader": "HTTP extra header is configured (may contain an authorization header)",
        "core.hookspath": "Custom Git hooks path is configured",
        "filter.lfs.clean": "Git LFS clean filter is configured",
        "filter.lfs.smudge": "Git LFS smudge filter is configured",
        "include.path": "External Git config include is configured",
        "includeif.gitdir.path": "Conditional external Git config include is configured",
    }
    findings = []
    for key in keys:
        if key in sensitive_keys:
            findings.append((key, sensitive_keys[key]))
            color = Fore.LIGHTYELLOW_EX if key not in {"http.extraheader", "core.hookspath"} else Fore.LIGHTRED_EX
            print(f"{color}[!] {key}: {sensitive_keys[key]} (value hidden)")

    # http.sslVerify is a boolean, not a credential, so its value can be shown.
    ssl_verify = _git(repo_path, "config", "--local", "--get", "http.sslverify")
    if ssl_verify.returncode == 0:
        ssl_value = ssl_verify.stdout.strip().lower()
        if ssl_value in ("false", "0", "no", "off"):
            findings.append(("http.sslverify", "TLS certificate verification is disabled for this repository"))
            print(f"{Fore.LIGHTRED_EX}[!] http.sslverify: TLS certificate verification is disabled for this repository (value: {ssl_value})")

    remotes = _git(repo_path, "remote")
    remote_names = [x for x in remotes.stdout.splitlines() if x.strip()] if remotes.returncode == 0 else []
    print(f"{Fore.LIGHTCYAN_EX}[i] Config entries: {len(keys)} | Remote names: {', '.join(remote_names) if remote_names else 'none'}")
    print(f"{Fore.LIGHTYELLOW_EX}[i] Remote URLs and config values are intentionally not displayed to avoid leaking embedded credentials.")
    if not findings:
        print(f"{Fore.LIGHTGREEN_EX}[NOT VULN] No selected sensitive Git configuration keys detected.")
    else:
        print(f"{Fore.LIGHTYELLOW_EX}[i] Review the flagged settings; their presence is not automatically a vulnerability.")
    print(f"{Fore.LIGHTGREEN_EX}{Style.BRIGHT}╚═══════════════════════════════════════════════════════════════╝")
    return findings


def analyze_branches_and_tags(repo_path):
    """Inventory local/remote branches and tags without fetching or changing refs."""
    print(f"\n{Fore.LIGHTGREEN_EX}{Style.BRIGHT}╔═ Branch & Tag Analysis ═══════════════════════════════════════╗")
    branches = _git(repo_path, "branch", "-a", "--no-color", "--format=%(HEAD) %(refname:short) | %(objectname:short) | %(subject)")
    tags = _git(repo_path, "for-each-ref", "refs/tags", "--format=%(refname:short) | %(objectname:short) | %(subject)")
    if branches.returncode == 0 and branches.stdout.strip():
        print(f"{Fore.LIGHTCYAN_EX}[>] Branches:")
        for line in branches.stdout.splitlines():
            print(f"  {Fore.WHITE}{line}")
    else:
        print(f"{Fore.LIGHTYELLOW_EX}[i] No branches found.")
    if tags.returncode == 0 and tags.stdout.strip():
        print(f"{Fore.LIGHTCYAN_EX}[>] Tags:")
        for line in tags.stdout.splitlines():
            print(f"  {Fore.WHITE}{line}")
    else:
        print(f"{Fore.LIGHTYELLOW_EX}[i] No tags found.")
    branch_count = len(branches.stdout.splitlines()) if branches.returncode == 0 else 0
    tag_count = len(tags.stdout.splitlines()) if tags.returncode == 0 else 0
    print(f"{Fore.LIGHTCYAN_EX}[i] Branch refs: {branch_count} | Tag refs: {tag_count}")
    print(f"{Fore.LIGHTGREEN_EX}{Style.BRIGHT}╚══════════════════════════════════════════════════════════════╝")
    return branch_count, tag_count


def analyze_deleted_files(repo_path, limit=200):
    """List paths deleted in reachable history; does not restore or modify files."""
    result = _git(repo_path, "log", "--all", f"--max-count={limit}", "--diff-filter=D", "--name-only", "--format=")
    if result.returncode != 0:
        print(f"{Fore.RED}[!] Unable to inspect deleted-file history: {result.stderr.strip()}")
        return []
    paths = sorted(set(line.strip() for line in result.stdout.splitlines() if line.strip()))
    print(f"\n{Fore.LIGHTGREEN_EX}{Style.BRIGHT}╔═ Deleted Files in Git History ════════════════════════════════╗")
    if paths:
        print(f"{Fore.LIGHTYELLOW_EX}[!] {len(paths)} unique deleted path(s) found in inspected history:")
        for path in paths:
            print(f"{Fore.LIGHTBLUE_EX}  • {path}")
        print(f"{Fore.LIGHTYELLOW_EX}[i] Deleted paths may still be recoverable from historical Git objects.")
    else:
        print(f"{Fore.LIGHTGREEN_EX}[NOT VULN] No deleted paths found in inspected history.")
    print(f"{Fore.LIGHTGREEN_EX}{Style.BRIGHT}╚══════════════════════════════════════════════════════════════╝")
    return paths


def analyze_git_objects(repo_path, inspect_dangling_blobs=True, max_blob_bytes=2 * 1024 * 1024):
    """Inspect Git integrity and optionally scan dangling blobs; strictly read-only."""
    print(f"\n{Fore.LIGHTGREEN_EX}{Style.BRIGHT}╔═ Git Object & Integrity Analysis ═════════════════════════════╗")
    fsck = _git(repo_path, "fsck", "--full", "--no-reflogs", "--unreachable", timeout=90)
    if fsck.returncode not in (0, 1):
        print(f"{Fore.LIGHTYELLOW_EX}[!] git fsck returned an error: {fsck.stderr.strip() or fsck.stdout.strip()}")
        print(f"{Fore.LIGHTGREEN_EX}{Style.BRIGHT}╚══════════════════════════════════════════════════════════════╝")
        return {"dangling_blobs": 0, "findings": []}

    dangling_blobs = []
    for line in fsck.stdout.splitlines():
        parts = line.strip().split()
        if len(parts) >= 3 and parts[0] in {"unreachable", "dangling"} and parts[1] == "blob":
            dangling_blobs.append(parts[2])
    print(f"{Fore.LIGHTCYAN_EX}[i] Unreachable/dangling blobs identified: {len(dangling_blobs)}")
    if fsck.stderr.strip():
        print(f"{Fore.LIGHTYELLOW_EX}[i] Git integrity notes: {fsck.stderr.strip()[:1000]}")

    findings, seen = [], set()
    if inspect_dangling_blobs:
        for index, object_hash in enumerate(dangling_blobs, start=1):
            blob = _git(repo_path, "cat-file", "-s", object_hash)
            if blob.returncode != 0 or not blob.stdout.strip().isdigit():
                continue
            size = int(blob.stdout.strip())
            if size > max_blob_bytes:
                continue
            content_result = _git(repo_path, "cat-file", "blob", object_hash, timeout=20)
            if content_result.returncode != 0 or "\x00" in content_result.stdout[:4096]:
                continue
            for line_number, line in enumerate(content_result.stdout.splitlines(), start=1):
                for label, value, confidence in _collect_secret_matches(line):
                    identity = (object_hash, label, value)
                    if identity in seen:
                        continue
                    seen.add(identity)
                    findings.append((object_hash, line_number, label, value, confidence))
                    if len(findings) >= SECRET_MAX_FINDINGS:
                        break
                if len(findings) >= SECRET_MAX_FINDINGS:
                    break
            if index % 25 == 0:
                print(f"\r{Fore.LIGHTCYAN_EX}[i] Inspected {index}/{len(dangling_blobs)} dangling blobs | Findings: {len(findings)}", end="")
            if len(findings) >= SECRET_MAX_FINDINGS:
                break

    if findings:
        print(f"\n{Fore.LIGHTRED_EX}[VULN] Secret pattern(s) detected in unreachable Git blobs:")
        for object_hash, line_number, label, value, confidence in findings:
            print(f"{Fore.LIGHTRED_EX}  [VULN] {label} | Confidence: {confidence}")
            print(f"{Fore.LIGHTBLUE_EX}         Object: {object_hash} | Line: {line_number} | Value: {value}")
    elif inspect_dangling_blobs:
        print(f"{Fore.LIGHTGREEN_EX}[NOT VULN] No matching secret patterns found in inspected dangling blobs.")
    print(f"{Fore.LIGHTGREEN_EX}{Style.BRIGHT}╚══════════════════════════════════════════════════════════════╝")
    return {"dangling_blobs": len(dangling_blobs), "findings": findings}

# ---------------------------------------------------------------------------
# Batch 9: Advanced Secret Intelligence
# ---------------------------------------------------------------------------

SECRET_INTEL_COMMIT_LIMIT = 100
SECRET_INTEL_MAX_OCCURRENCES = 1000


def _collect_secret_intelligence(repo_path, commit_limit=SECRET_INTEL_COMMIT_LIMIT):
    """Correlate secret patterns across the working tree and reachable Git history.

    Values are retained in memory only for correlation and are printed in full,
    consistent with the existing Git-eXposed output preference. No Git data is
    modified. History coverage is bounded by commit_limit.
    """
    repo_path = os.path.abspath(str(repo_path))
    records = {}
    occurrences = 0
    started = time.monotonic()

    def add(label, value, confidence, source, path, line_number=None,
            commit=None, commit_date=None, subject=None, object_hash=None):
        nonlocal occurrences
        key = (label, value)
        record = records.setdefault(key, {
            "label": label, "value": value, "confidence": confidence,
            "occurrences": [], "first_seen": None, "last_seen": None,
            "sources": set(),
        })
        record["sources"].add(source)
        occurrence = {
            "source": source, "path": path, "line": line_number,
            "commit": commit, "date": commit_date, "subject": subject,
            "object": object_hash,
        }
        if occurrence not in record["occurrences"] and occurrences < SECRET_INTEL_MAX_OCCURRENCES:
            record["occurrences"].append(occurrence)
            occurrences += 1
        if commit_date:
            if record["first_seen"] is None or commit_date < record["first_seen"]:
                record["first_seen"] = commit_date
            if record["last_seen"] is None or commit_date > record["last_seen"]:
                record["last_seen"] = commit_date

    # Working tree detections (reuse the exact same detector as Batch 3).
    for path, line_number, label, value, confidence in scan_local_secrets(repo_path):
        add(label, value, confidence, "WORKING TREE", path, line_number)

    # Inspect both added and removed diff lines. Removed lines are important:
    # they show secrets that were deleted from a later version of a file.
    log = _git(
        repo_path, "log", "--all", f"--max-count={commit_limit}",
        "--date=iso-strict", "--format=%H%x09%h%x09%ad%x09%s",
    )
    commits_inspected = 0
    if log.returncode == 0:
        commits = [line.split("\t", 3) for line in log.stdout.splitlines() if line.count("\t") >= 3]
        for commit_data in commits:
            full_hash, short_hash, commit_date, subject = commit_data
            diff = _git(
                repo_path, "show", "--format=", "--no-ext-diff", "--no-textconv", "--unified=0",
                "--no-renames", full_hash, "--", timeout=45,
            )
            if diff.returncode != 0:
                continue
            commits_inspected += 1
            current_path = "unknown"
            for diff_line in diff.stdout.splitlines():
                if diff_line.startswith("+++ b/"):
                    current_path = diff_line[6:]
                    continue
                if diff_line.startswith("--- a/"):
                    current_path = diff_line[6:]
                    continue
                if diff_line.startswith(("+++", "---")) or not diff_line.startswith(("+", "-")):
                    continue
                # Diff context is excluded; additions and deletions are both evidence.
                for label, value, confidence in _collect_secret_matches(diff_line[1:]):
                    add(label, value, confidence, "GIT HISTORY", current_path,
                        commit=short_hash, commit_date=commit_date, subject=subject)
            if commits_inspected % 10 == 0:
                print(f"\r{Fore.LIGHTCYAN_EX}[i] Intelligence: inspected {commits_inspected}/{len(commits)} commits", end="")

    # Include already-supported dangling-blob analysis in the unified view.
    fsck = _git(repo_path, "fsck", "--full", "--no-reflogs", "--unreachable", timeout=90)
    dangling_hashes = []
    if fsck.returncode in (0, 1):
        for item in fsck.stdout.splitlines():
            parts = item.strip().split()
            if len(parts) >= 3 and parts[0] in {"unreachable", "dangling"} and parts[1] == "blob":
                dangling_hashes.append(parts[2])
    dangling_inspected = 0
    for object_hash in dangling_hashes:
        size_result = _git(repo_path, "cat-file", "-s", object_hash)
        if size_result.returncode != 0 or not size_result.stdout.strip().isdigit():
            continue
        if int(size_result.stdout.strip()) > SECRET_MAX_FILE_BYTES:
            continue
        blob = _git(repo_path, "cat-file", "blob", object_hash, timeout=20)
        if blob.returncode != 0 or "\x00" in blob.stdout[:4096]:
            continue
        dangling_inspected += 1
        for line_number, line in enumerate(blob.stdout.splitlines(), start=1):
            for label, value, confidence in _collect_secret_matches(line):
                add(label, value, confidence, "DANGLING OBJECT", "(unreachable blob)",
                    line_number, object_hash=object_hash)

    elapsed = time.monotonic() - started
    return {
        "records": list(records.values()), "commits_inspected": commits_inspected,
        "dangling_blobs": len(dangling_hashes), "dangling_inspected": dangling_inspected,
        "occurrences": occurrences, "duration": elapsed,
    }


def _print_intelligence_record(record, index=None):
    prefix = f"[{index:02d}] " if index is not None else ""
    sources = ", ".join(sorted(record["sources"]))
    print(f"{Fore.LIGHTRED_EX}{prefix}[VULN] {record['label']} | Confidence: {record['confidence']}")
    print(f"{Fore.LIGHTBLUE_EX}     Value   : {record['value']}")
    print(f"{Fore.LIGHTBLUE_EX}     Sources : {sources}")
    first = record["first_seen"] or "Not established"
    last = record["last_seen"] or "Not established"
    print(f"{Fore.LIGHTBLUE_EX}     First/Last seen: {first} / {last}")
    for item in record["occurrences"][:12]:
        location = item["path"]
        if item["line"] is not None:
            location += f":{item['line']}"
        details = []
        if item["commit"]:
            details.append(f"commit {item['commit']}")
        if item["object"]:
            details.append(f"object {item['object']}")
        if item["subject"]:
            details.append(item["subject"])
        suffix = " | " + " | ".join(details) if details else ""
        print(f"{Fore.WHITE}       - {item['source']}: {location}{suffix}")
    if len(record["occurrences"]) > 12:
        print(f"{Fore.LIGHTYELLOW_EX}       ... and {len(record['occurrences']) - 12} more occurrence(s)")


def secret_intelligence_correlation(repo_path):
    """Show unique secrets correlated across current files, history and objects."""
    result = _collect_secret_intelligence(repo_path)
    print(f"\n{Fore.LIGHTGREEN_EX}{Style.BRIGHT}╔═ Secret Correlation ══════════════════════════════════════════╗")
    if not result["records"]:
        print(f"{Fore.LIGHTGREEN_EX}[NOT VULN] No matching secret patterns found across inspected sources.")
    else:
        print(f"{Fore.LIGHTRED_EX}[VULN] {len(result['records'])} unique secret(s), {result['occurrences']} occurrence(s)")
        for index, record in enumerate(result["records"], start=1):
            _print_intelligence_record(record, index)
    print(f"{Fore.LIGHTCYAN_EX}[i] Commits: {result['commits_inspected']} | Dangling blobs inspected: {result['dangling_inspected']} | Duration: {result['duration']:.2f}s")
    print(f"{Fore.LIGHTGREEN_EX}{Style.BRIGHT}╚══════════════════════════════════════════════════════════════╝")
    return result


def secret_first_last_seen(repo_path):
    """Display first/last reachable commit dates for each detected secret."""
    result = _collect_secret_intelligence(repo_path)
    print(f"\n{Fore.LIGHTGREEN_EX}{Style.BRIGHT}╔═ First Seen / Last Seen ══════════════════════════════════════╗")
    dated = [r for r in result["records"] if r["first_seen"] or r["last_seen"]]
    if not dated:
        print(f"{Fore.LIGHTYELLOW_EX}[i] No dated Git-history occurrences found.")
    for record in dated:
        print(f"{Fore.LIGHTRED_EX}[VULN] {record['label']} | {record['confidence']}")
        print(f"{Fore.LIGHTBLUE_EX}  First seen: {record['first_seen'] or 'Unknown'}")
        print(f"{Fore.LIGHTBLUE_EX}  Last seen : {record['last_seen'] or 'Unknown'}")
        print(f"{Fore.LIGHTBLUE_EX}  Locations : {len(record['occurrences'])}")
    print(f"{Fore.LIGHTCYAN_EX}[i] Based on up to {SECRET_INTEL_COMMIT_LIMIT} reachable commits.")
    print(f"{Fore.LIGHTGREEN_EX}{Style.BRIGHT}╚══════════════════════════════════════════════════════════════╝")
    return result


def secret_historical_tracking(repo_path):
    """Highlight secrets present in Git history but absent from current files."""
    result = _collect_secret_intelligence(repo_path)
    historical = []
    for record in result["records"]:
        sources = record["sources"]
        if "GIT HISTORY" in sources and "WORKING TREE" not in sources:
            historical.append(record)
    print(f"\n{Fore.LIGHTGREEN_EX}{Style.BRIGHT}╔═ Historical Secret Tracking ═════════════════════════════════╗")
    if not historical:
        print(f"{Fore.LIGHTGREEN_EX}[NOT VULN] No history-only secret pattern detected in inspected sources.")
    else:
        print(f"{Fore.LIGHTRED_EX}[VULN] {len(historical)} secret(s) found in history but not in current working tree:")
        for index, record in enumerate(historical, start=1):
            _print_intelligence_record(record, index)
        print(f"{Fore.LIGHTYELLOW_EX}[!] Removal from current files does not remove earlier Git commits.")
    print(f"{Fore.LIGHTGREEN_EX}{Style.BRIGHT}╚══════════════════════════════════════════════════════════════╝")
    return historical


def secret_occurrence_mapping(repo_path):
    """Map each unique secret to all detected files, commits and Git objects."""
    result = _collect_secret_intelligence(repo_path)
    print(f"\n{Fore.LIGHTGREEN_EX}{Style.BRIGHT}╔═ Secret Occurrence Mapping ═══════════════════════════════════╗")
    if not result["records"]:
        print(f"{Fore.LIGHTGREEN_EX}[NOT VULN] No occurrences to map.")
    for record in result["records"]:
        paths = sorted({item["path"] for item in record["occurrences"]})
        commits = sorted({item["commit"] for item in record["occurrences"] if item["commit"]})
        objects = sorted({item["object"] for item in record["occurrences"] if item["object"]})
        print(f"{Fore.LIGHTRED_EX}[VULN] {record['label']} | {record['confidence']}")
        print(f"{Fore.LIGHTBLUE_EX}  Files/objects ({len(paths)}): " + (", ".join(paths) or "None"))
        print(f"{Fore.LIGHTBLUE_EX}  Commits ({len(commits)}): " + (", ".join(commits) or "None"))
        if objects:
            print(f"{Fore.LIGHTBLUE_EX}  Unreachable objects: " + ", ".join(objects))
        print(f"{Fore.LIGHTBLUE_EX}  Total occurrences: {len(record['occurrences'])}")
    print(f"{Fore.LIGHTGREEN_EX}{Style.BRIGHT}╚══════════════════════════════════════════════════════════════╝")
    return result


def unified_secret_intelligence_report(repo_path):
    """Print a consolidated summary across working tree, history and dangling blobs."""
    result = _collect_secret_intelligence(repo_path)
    by_source = {"WORKING TREE": 0, "GIT HISTORY": 0, "DANGLING OBJECT": 0}
    by_type = {}
    for record in result["records"]:
        by_type[record["label"]] = by_type.get(record["label"], 0) + 1
        for source in record["sources"]:
            by_source[source] = by_source.get(source, 0) + 1
    print(f"\n{Fore.LIGHTCYAN_EX}╭────────────── UNIFIED SECRET INTELLIGENCE REPORT ──────────────╮")
    print(f"{Fore.WHITE} Unique secrets : {len(result['records'])}")
    print(f"{Fore.WHITE} Occurrences    : {result['occurrences']}")
    print(f"{Fore.WHITE} Commits checked: {result['commits_inspected']}")
    print(f"{Fore.WHITE} Dangling blobs : {result['dangling_inspected']}/{result['dangling_blobs']}")
    for source, count in by_source.items():
        print(f"{Fore.LIGHTCYAN_EX} {source:<17}: {count} unique secret(s)")
    print(f"{Fore.LIGHTCYAN_EX} Detection by type:")
    if by_type:
        for label, count in sorted(by_type.items()):
            print(f"{Fore.WHITE}  - {label}: {count}")
    else:
        print(f"{Fore.LIGHTGREEN_EX}  No matching patterns found.")
    print(f"{Fore.LIGHTCYAN_EX} Duration: {result['duration']:.2f}s")
    print(f"{Fore.LIGHTYELLOW_EX} Note: [VULN] indicates a pattern match, not proof that a credential is active.")
    print(f"{Fore.LIGHTCYAN_EX}╰──────────────────────────────────────────────────────────────╯")
    return result


def secret_intelligence_menu(repo_path):
    """Interactive menu for Batch 9 secret intelligence features."""
    while True:
        print(f"""
{Fore.LIGHTCYAN_EX}╭─────────────── {Fore.WHITE}SECRET INTELLIGENCE{Fore.LIGHTCYAN_EX} ─────────────────╮
│  {Fore.LIGHTGREEN_EX}[01]{Fore.WHITE} Secret Correlation                              {Fore.LIGHTCYAN_EX}│
│  {Fore.LIGHTGREEN_EX}[02]{Fore.WHITE} First Seen / Last Seen Analysis                {Fore.LIGHTCYAN_EX}│
│  {Fore.LIGHTGREEN_EX}[03]{Fore.WHITE} Historical Secret Tracking                     {Fore.LIGHTCYAN_EX}│
│  {Fore.LIGHTGREEN_EX}[04]{Fore.WHITE} Secret Occurrence Mapping                      {Fore.LIGHTCYAN_EX}│
│  {Fore.LIGHTGREEN_EX}[05]{Fore.WHITE} Unified Intelligence Report                    {Fore.LIGHTCYAN_EX}│
│  {Fore.LIGHTYELLOW_EX}[06]{Fore.WHITE} Back                                             {Fore.LIGHTCYAN_EX}│
╰──────────────────────────────────────────────────────────────╯{Style.RESET_ALL}""")
        choice = input(f"{Fore.LIGHTCYAN_EX}╰─{Fore.LIGHTGREEN_EX} Select option {Fore.WHITE}» ").strip()
        try:
            if choice == "1":
                secret_intelligence_correlation(repo_path)
            elif choice == "2":
                secret_first_last_seen(repo_path)
            elif choice == "3":
                secret_historical_tracking(repo_path)
            elif choice == "4":
                secret_occurrence_mapping(repo_path)
            elif choice == "5":
                unified_secret_intelligence_report(repo_path)
            elif choice == "6":
                return
            else:
                print(f"{Fore.LIGHTYELLOW_EX}[!] Invalid option.")
        except subprocess.TimeoutExpired:
            print(f"{Fore.LIGHTYELLOW_EX}[!] Git operation timed out.")
        except OSError as exc:
            print(f"{Fore.RED}[!] Secret intelligence error: {exc}")



# ---------------------------------------------------------------------------
# Batch 11: Advanced Repository Intelligence & Reporting
# ---------------------------------------------------------------------------

SENSITIVE_FILE_RULES = {
    "Environment / secrets": (".env", ".env.local", ".env.production", ".env.development"),
    "Private key / certificate": (".pem", ".key", ".p12", ".pfx", ".keystore", ".jks"),
    "Database / dump": (".sql", ".dump", ".sqlite", ".sqlite3", ".db"),
    "Configuration / backup": (".bak", ".backup", ".old", ".orig", ".config", ".ini"),
}
SENSITIVE_EXACT_NAMES = {
    "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519", "authorized_keys",
    "known_hosts", "credentials", "secrets.yml", "secrets.yaml",
    "wp-config.php", "configuration.php", "database.yml", "docker-compose.yml",
}
SENSITIVE_NAME_PARTS = ("secret", "credential", "password", "passwd", "token", "private", "backup", "dump")


def classify_secret_severity(label, confidence="LOW"):
    """Classify detection impact; does not validate whether a credential is active."""
    high_types = {
        "AWS Access Key", "Google API Key", "GitHub Token", "GitLab Personal Access Token",
        "Slack Token", "Slack Webhook", "Discord Webhook", "Stripe Secret Key",
        "SendGrid API Key", "Twilio API Key", "NPM Access Token", "PyPI API Token",
        "Private Key", "Database URL Credentials",
    }
    if label in high_types:
        return "CRITICAL" if label in {"Private Key", "Database URL Credentials"} else "HIGH"
    if label == "JWT":
        return "HIGH" if confidence == "HIGH" else "MEDIUM"
    if label == "Generic Secret Assignment":
        return "MEDIUM" if confidence in {"MEDIUM", "HIGH"} else "LOW"
    return "LOW"


def discover_sensitive_files(repo_path):
    """List sensitive-looking tracked and non-ignored untracked paths without reading contents."""
    repo_path = os.path.abspath(str(repo_path))
    result = _git(repo_path, "ls-files", "--cached", "--others", "--exclude-standard", "-z")
    if result.returncode != 0:
        print(f"{Fore.LIGHTYELLOW_EX}[!] Unable to enumerate repository files: {result.stderr.strip()}")
        return []

    findings = []
    seen = set()
    for relative in result.stdout.split("\x00"):
        if not relative or relative in seen:
            continue
        seen.add(relative)
        basename = os.path.basename(relative).lower()
        extension = os.path.splitext(basename)[1]
        categories = []
        if basename in SENSITIVE_EXACT_NAMES:
            categories.append("Sensitive filename")
        if basename.startswith(".env"):
            categories.append("Environment / secrets")
        for category, extensions in SENSITIVE_FILE_RULES.items():
            if extension in extensions and category not in categories:
                categories.append(category)
        if any(part in basename for part in SENSITIVE_NAME_PARTS) and "Sensitive filename" not in categories:
            categories.append("Sensitive filename")
        if not categories:
            continue
        absolute = os.path.join(repo_path, relative)
        try:
            is_file = os.path.isfile(absolute)
            size = os.path.getsize(absolute) if is_file else None
        except OSError:
            is_file, size = False, None
        findings.append({
            "path": relative.replace(os.sep, "/"),
            "categories": categories,
            "exists_in_worktree": is_file,
            "size_bytes": size,
            "tracked_or_unignored": True,
        })

    print(f"\n{Fore.LIGHTGREEN_EX}{Style.BRIGHT}╔═ Sensitive File Discovery ════════════════════════════════════╗")
    if findings:
        print(f"{Fore.LIGHTYELLOW_EX}[VULN] {len(findings)} sensitive-looking file path(s) identified:")
        for item in findings:
            state = "present" if item["exists_in_worktree"] else "tracked, absent from working tree"
            size = f" | {item['size_bytes']} bytes" if item["size_bytes"] is not None else ""
            print(f"{Fore.LIGHTYELLOW_EX}  [VULN] {item['path']} | {', '.join(item['categories'])} | {state}{size}")
    else:
        print(f"{Fore.LIGHTGREEN_EX}[NOT VULN] No sensitive-looking filenames identified.")
    print(f"{Fore.LIGHTGREEN_EX}{Style.BRIGHT}╚══════════════════════════════════════════════════════════════╝")
    return findings


def build_advanced_intelligence_report(repo_path):
    """Build a combined, JSON-serializable report from existing read-only analyzers."""
    repo_path = os.path.abspath(str(repo_path))
    intelligence = _collect_secret_intelligence(repo_path)
    sensitive_files = discover_sensitive_files(repo_path)
    severity_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    secret_records = []
    for record in intelligence["records"]:
        severity = classify_secret_severity(record["label"], record["confidence"])
        severity_counts[severity] += 1
        secret_records.append({
            "type": record["label"],
            "value": record["value"],
            "confidence": record["confidence"],
            "severity": severity,
            "sources": sorted(record["sources"]),
            "first_seen": record["first_seen"],
            "last_seen": record["last_seen"],
            "occurrences": record["occurrences"],
        })
    return {
        "tool": "Git-eXposed",
        "version": "1.9.0",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "repository_path": repo_path,
        "summary": {
            "unique_secrets": len(secret_records),
            "secret_occurrences": intelligence["occurrences"],
            "sensitive_file_paths": len(sensitive_files),
            "severity_counts": severity_counts,
            "commits_inspected": intelligence["commits_inspected"],
            "dangling_blobs_found": intelligence["dangling_blobs"],
            "dangling_blobs_inspected": intelligence["dangling_inspected"],
            "analysis_duration_seconds": round(intelligence["duration"], 3),
        },
        "secrets": secret_records,
        "sensitive_files": sensitive_files,
        "limitations": [
            "Pattern matches do not prove that credentials are active or exploitable.",
            "Git history inspection is limited to the configured recent commit window.",
            "Ignored files and excluded directories are not included in working-tree file discovery.",
            "Sensitive filename detection is heuristic and may include false positives.",
            "Export files contain full detected secret values; store and share them securely.",
        ],
    }


def print_advanced_intelligence_summary(report):
    summary = report["summary"]
    print(f"\n{Fore.LIGHTCYAN_EX}╭──────────── ADVANCED REPOSITORY INTELLIGENCE ─────────────╮")
    print(f"{Fore.WHITE} Repository       : {report['repository_path']}")
    print(f"{Fore.WHITE} Unique secrets   : {summary['unique_secrets']}")
    print(f"{Fore.WHITE} Secret occurrences: {summary['secret_occurrences']}")
    print(f"{Fore.WHITE} Sensitive paths  : {summary['sensitive_file_paths']}")
    print(f"{Fore.WHITE} Commits inspected: {summary['commits_inspected']}")
    print(f"{Fore.WHITE} Dangling blobs   : {summary['dangling_blobs_inspected']}/{summary['dangling_blobs_found']}")
    for severity, count in summary["severity_counts"].items():
        color = Fore.LIGHTRED_EX if severity in {"CRITICAL", "HIGH"} else Fore.LIGHTYELLOW_EX
        print(f"{color} {severity:<8}: {count}")
    if report["secrets"]:
        print(f"{Fore.LIGHTCYAN_EX} Findings:")
        for index, record in enumerate(report["secrets"], start=1):
            print(f"{Fore.LIGHTRED_EX}  [{index:02d}] [{record['severity']}] {record['type']} | {record['confidence']}")
            print(f"{Fore.LIGHTBLUE_EX}       Value: {record['value']}")
            print(f"{Fore.LIGHTBLUE_EX}       Sources: {', '.join(record['sources'])}")
    else:
        print(f"{Fore.LIGHTGREEN_EX}[NOT VULN] No matching secret patterns found.")
    print(f"{Fore.LIGHTYELLOW_EX}[!] Severity is an impact-oriented heuristic, not live credential validation.")
    print(f"{Fore.LIGHTYELLOW_EX}[!] Reports include full secret values. Protect exported files.")
    print(f"{Fore.LIGHTCYAN_EX}╰─────────────────────────────────────────────────────────────╯")


def export_advanced_intelligence_report(repo_path, output_format):
    """Export a full JSON or human-readable TXT report outside the scanned repo."""
    report = build_advanced_intelligence_report(repo_path)
    output_dir = os.path.abspath("gitexposed_reports")
    repo_abs = os.path.abspath(str(repo_path))
    if os.path.commonpath([repo_abs, output_dir]) == repo_abs:
        output_dir = os.path.join(os.path.dirname(repo_abs), "gitexposed_reports")
    os.makedirs(output_dir, exist_ok=True)
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S_%f")
    extension = "json" if output_format == "json" else "txt"
    output_path = os.path.join(output_dir, f"gitexposed_report_{timestamp}.{extension}")
    try:
        if output_format == "json":
            with open(output_path, "w", encoding="utf-8") as handle:
                json.dump(report, handle, indent=2, ensure_ascii=False)
                handle.write("\n")
        else:
            lines = [
                "GIT-EXPOSED ADVANCED REPOSITORY INTELLIGENCE REPORT",
                f"Generated: {report['generated_at']}",
                f"Repository: {report['repository_path']}",
                "",
                "SUMMARY",
            ]
            for key, value in report["summary"].items():
                lines.append(f"{key}: {value}")
            lines.extend(["", "SECRET FINDINGS"])
            for index, record in enumerate(report["secrets"], start=1):
                lines.extend([
                    f"[{index:02d}] [{record['severity']}] {record['type']} | Confidence: {record['confidence']}",
                    f"Value: {record['value']}",
                    f"Sources: {', '.join(record['sources'])}",
                    f"First seen: {record['first_seen'] or 'Not established'}",
                    f"Last seen: {record['last_seen'] or 'Not established'}",
                ])
                for occurrence in record["occurrences"]:
                    location = occurrence["path"]
                    if occurrence["line"] is not None:
                        location += f":{occurrence['line']}"
                    lines.append(f"  - {occurrence['source']}: {location}")
                lines.append("")
            lines.extend(["SENSITIVE FILES"])
            for item in report["sensitive_files"]:
                lines.append(f"- {item['path']} | {', '.join(item['categories'])} | exists={item['exists_in_worktree']}")
            lines.extend(["", "LIMITATIONS"])
            lines.extend(f"- {item}" for item in report["limitations"])
            with open(output_path, "w", encoding="utf-8") as handle:
                handle.write("\n".join(lines) + "\n")
    except OSError as exc:
        print(f"{Fore.LIGHTRED_EX}[!] Report export failed: {exc}")
        return None
    print(f"{Fore.LIGHTGREEN_EX}[+] {output_format.upper()} report exported: {output_path}")
    print(f"{Fore.LIGHTYELLOW_EX}[!] This report contains full detected secret values. Keep it private.")
    return output_path


def advanced_repository_intelligence_menu(repo_path):
    """Batch 11 menu: severity, sensitive file discovery, summary and exports."""
    while True:
        print(f"""
{Fore.LIGHTCYAN_EX}╭────────── {Fore.WHITE}ADVANCED REPOSITORY INTELLIGENCE{Fore.LIGHTCYAN_EX} ──────────╮
│  {Fore.LIGHTGREEN_EX}[01]{Fore.WHITE} Generate Advanced Intelligence Summary            {Fore.LIGHTCYAN_EX}│
│  {Fore.LIGHTGREEN_EX}[02]{Fore.WHITE} Discover Sensitive File Paths                    {Fore.LIGHTCYAN_EX}│
│  {Fore.LIGHTGREEN_EX}[03]{Fore.WHITE} Export Full Report (JSON)                        {Fore.LIGHTCYAN_EX}│
│  {Fore.LIGHTGREEN_EX}[04]{Fore.WHITE} Export Full Report (TXT)                         {Fore.LIGHTCYAN_EX}│
│  {Fore.LIGHTYELLOW_EX}[05]{Fore.WHITE} Back                                              {Fore.LIGHTCYAN_EX}│
╰──────────────────────────────────────────────────────────────╯{Style.RESET_ALL}""")
        choice = input(f"{Fore.LIGHTCYAN_EX}╰─{Fore.LIGHTGREEN_EX} Select option {Fore.WHITE}» ").strip()
        try:
            if choice == "1":
                report = build_advanced_intelligence_report(repo_path)
                print_advanced_intelligence_summary(report)
            elif choice == "2":
                discover_sensitive_files(repo_path)
            elif choice == "3":
                export_advanced_intelligence_report(repo_path, "json")
            elif choice == "4":
                export_advanced_intelligence_report(repo_path, "txt")
            elif choice == "5":
                return
            else:
                print(f"{Fore.LIGHTYELLOW_EX}[!] Invalid option.")
        except subprocess.TimeoutExpired:
            print(f"{Fore.LIGHTYELLOW_EX}[!] Git operation timed out.")
        except OSError as exc:
            print(f"{Fore.LIGHTRED_EX}[!] Advanced intelligence error: {exc}")


# ---------------------------------------------------------------------------
# Batch 12: Passive finding validation
# ---------------------------------------------------------------------------

VALIDATION_HTTP_PATHS = {
    ".git/HEAD", ".git/config", ".git/description", ".git/COMMIT_EDITMSG",
    ".git/index", ".git/FETCH_HEAD", ".git/ORIG_HEAD", ".git/packed-refs",
    ".git/shallow", ".git/info/exclude", ".git/info/refs",
    ".git/objects/info/packs", ".git/refs/heads/main",
    ".git/refs/heads/master", ".git/refs/heads/develop",
    ".git/refs/remotes/origin/HEAD", ".git/refs/remotes/origin/main",
    ".git/refs/remotes/origin/master", ".git/refs/tags/", ".git/logs/HEAD",
    ".git/logs/refs/heads/main", ".git/logs/refs/heads/master",
    ".git/logs/refs/remotes/origin/main", ".git/logs/refs/remotes/origin/master",
}


def _validation_context_status(label, line):
    """Assess whether surrounding assignment/context supports a pattern match."""
    lowered = line.lower()
    if label == "Generic Secret Assignment":
        key_markers = ("secret", "token", "password", "api_key", "apikey", "client_secret", "private_key")
        return "VALID" if any(marker in lowered for marker in key_markers) else "UNVERIFIED"
    if any(word in lowered for word in ("example", "dummy", "sample", "placeholder", "documentation")):
        return "UNVERIFIED"
    return "VALID"


def _validate_secret_value(label, value, confidence, line=""):
    """Validate format and context only; never contacts the credential provider."""
    placeholder = _is_placeholder_secret(value)
    if placeholder:
        return {
            "pattern_status": "MATCHED_PATTERN", "placeholder": True,
            "context_status": "UNVERIFIED", "status": "FALSE_POSITIVE",
            "confidence": "LOW", "reason": "Value resembles a common placeholder or example.",
        }
    context = _validation_context_status(label, line)
    if context == "UNVERIFIED":
        status = "UNVERIFIED"
        reason = "Pattern matched, but the source context is insufficient."
    else:
        status = "CONFIRMED"
        reason = "Pattern and source context are consistent; credential activity is not tested."
    return {
        "pattern_status": "VALID", "placeholder": False,
        "context_status": context, "status": status,
        "confidence": confidence, "reason": reason,
    }


def build_finding_validation_report(repo_path, commit_limit=SECRET_INTEL_COMMIT_LIMIT):
    """Build passive evidence report from working tree and reachable Git history."""
    repo_path = os.path.abspath(str(repo_path))
    intelligence = _collect_secret_intelligence(repo_path, commit_limit=commit_limit)
    validated = []
    for record in intelligence["records"]:
        label, value = record["label"], record["value"]
        context_lines = []
        for occurrence in record["occurrences"]:
            if occurrence.get("source") == "WORKING TREE" and occurrence.get("line"):
                source_path = os.path.join(repo_path, occurrence["path"])
                try:
                    with open(source_path, "r", encoding="utf-8-sig", errors="replace") as handle:
                        for number, source_line in enumerate(handle, start=1):
                            if number == occurrence["line"]:
                                context_lines.append(source_line.rstrip("\r\n"))
                                break
                except OSError:
                    pass
        context_line = context_lines[0] if context_lines else ""
        result = _validate_secret_value(label, value, record["confidence"], context_line)
        sources = sorted(record["sources"])
        if "GIT HISTORY" in sources and "WORKING TREE" not in sources:
            result["status"] = "HISTORICAL"
            result["reason"] = "Found in reachable Git history but not in the current working-tree scan."
        result.update({
            "type": label, "value": value,
            "severity": classify_secret_severity(label, record["confidence"]),
            "sources": sources,
            "occurrence_count": len(record["occurrences"]),
            "first_seen": record["first_seen"],
            "last_seen": record["last_seen"],
            "occurrences": record["occurrences"],
        })
        validated.append(result)

    # A key is a type/value pair, so duplicates across sources collapse into one finding.
    unique = {}
    for item in validated:
        unique.setdefault((item["type"], item["value"]), item)
    findings = list(unique.values())
    counts = {name: 0 for name in ("CONFIRMED", "UNVERIFIED", "FALSE_POSITIVE", "HISTORICAL")}
    for item in findings:
        counts[item["status"]] = counts.get(item["status"], 0) + 1
    return {
        "tool": "Git-eXposed", "version": "1.9.0",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "repository_path": repo_path,
        "summary": {
            "unique_findings": len(findings), "status_counts": counts,
            "commits_inspected": intelligence["commits_inspected"],
            "occurrences": intelligence["occurrences"],
            "deduplication": "Unique by secret type and exact value across sources.",
        },
        "findings": findings,
        "limitations": [
            "No credential was submitted to an identity provider or third-party API.",
            "CONFIRMED means the pattern and local evidence are consistent, not that the credential is active.",
            "HISTORICAL means found in the inspected reachable Git history and absent from working-tree findings.",
            "History coverage is bounded by the configured commit limit; unreachable objects are not included here.",
            "HTTP exposure validation is a separate, read-only check and does not test credential validity.",
        ],
    }


def scan_placeholder_credentials(repo_path):
    """Find pattern-shaped example values that the normal secret scanner excludes."""
    repo_path = os.path.abspath(str(repo_path))
    findings = []
    for current_root, dirs, filenames in os.walk(repo_path, followlinks=False):
        dirs[:] = [d for d in dirs if d not in SECRET_SKIP_DIRS and not os.path.islink(os.path.join(current_root, d))]
        for filename in filenames:
            path = os.path.join(current_root, filename)
            if os.path.islink(path):
                continue
            try:
                if os.path.getsize(path) > SECRET_MAX_FILE_BYTES:
                    continue
                with open(path, "rb") as handle:
                    raw = handle.read(SECRET_MAX_FILE_BYTES + 1)
                if len(raw) > SECRET_MAX_FILE_BYTES or b"\x00" in raw:
                    continue
                content = raw.decode("utf-8-sig", errors="replace")
                relative = os.path.relpath(path, repo_path).replace(os.sep, "/")
                for line_number, line in enumerate(content.splitlines(), start=1):
                    for label, pattern in SECRET_PATTERNS.items():
                        for match in pattern.finditer(line):
                            value = match.group(1) if label == "Generic Secret Assignment" and match.lastindex else match.group(0)
                            if _is_placeholder_secret(value):
                                findings.append({"type": label, "value": value, "path": relative,
                                                 "line": line_number, "status": "FALSE_POSITIVE"})
                                if len(findings) >= 200:
                                    return findings
            except (OSError, UnicodeError):
                continue
    return findings


def print_finding_validation_report(report):
    print(f"\n{Fore.LIGHTCYAN_EX}╭────────────── FINDING VALIDATION REPORT ──────────────╮")
    print(f"{Fore.WHITE} Repository      : {report['repository_path']}")
    print(f"{Fore.WHITE} Unique findings : {report['summary']['unique_findings']}")
    for status, count in report["summary"]["status_counts"].items():
        color = Fore.LIGHTRED_EX if status == "CONFIRMED" else Fore.LIGHTYELLOW_EX
        print(f"{color} {status:<15}: {count}")
    for index, item in enumerate(report["findings"], start=1):
        color = Fore.LIGHTRED_EX if item["status"] in {"CONFIRMED", "HISTORICAL"} else Fore.LIGHTYELLOW_EX
        print(f"\n{color}[{index:02d}] [{item['status']}] {item['type']} | {item['severity']}")
        print(f"{Fore.LIGHTBLUE_EX}     Value      : {item['value']}")
        print(f"{Fore.LIGHTBLUE_EX}     Pattern    : {item['pattern_status']} | Placeholder: {item['placeholder']}")
        print(f"{Fore.LIGHTBLUE_EX}     Context    : {item['context_status']} | Sources: {', '.join(item['sources'])}")
        print(f"{Fore.LIGHTBLUE_EX}     Occurrences: {item['occurrence_count']} | Confidence: {item['confidence']}")
        print(f"{Fore.LIGHTBLACK_EX}     Note       : {item['reason']}")
    if not report["findings"]:
        print(f"{Fore.LIGHTGREEN_EX}[NOT VULN] No secret findings available for validation.")
    print(f"{Fore.LIGHTYELLOW_EX}[!] No credentials were tested for live validity.")
    print(f"{Fore.LIGHTYELLOW_EX}[!] Full values are displayed; protect terminal logs and exported reports.")
    print(f"{Fore.LIGHTCYAN_EX}╰───────────────────────────────────────────────────────╯")


def validate_http_exposure_evidence():
    """Recheck one explicitly supplied .git metadata path using a bounded GET."""
    raw_url = input(f"{Fore.LIGHTCYAN_EX}[>] Authorized target base URL » ").strip()
    try:
        target_url = normalize_target_url(raw_url)
    except ValueError as exc:
        print(f"{Fore.RED}[!] Invalid target: {exc}")
        return None
    raw_path = input(f"{Fore.LIGHTCYAN_EX}[>] Exact .git metadata path (e.g. .git/HEAD) » ").strip().lstrip("/")
    if (not raw_path.startswith(".git/") or ".." in raw_path.split("/")
            or "\\" in raw_path or raw_path.startswith(".git//")):
        print(f"{Fore.RED}[!] Only a safe, exact path under .git/ is accepted.")
        return None
    if raw_path not in VALIDATION_HTTP_PATHS and not re.fullmatch(
        r"\.git/(?:refs/(?:heads|remotes|tags)/[A-Za-z0-9._/-]+|logs/(?:HEAD|refs/(?:heads|remotes|tags)/[A-Za-z0-9._/-]+)|objects/pack/pack-[0-9a-fA-F]{40,64}\.(?:pack|idx))",
        raw_path,
    ):
        print(f"{Fore.LIGHTYELLOW_EX}[!] Path is outside the supported metadata allowlist.")
        return None

    session = build_http_session()
    result = {"url": f"{target_url}/{raw_path}", "path": raw_path, "http_status": None,
              "exposure": "UNVERIFIED", "bytes": 0, "reason": "No response."}
    try:
        with session.get(result["url"], timeout=REQUEST_TIMEOUT, verify=True,
                         allow_redirects=False, stream=True) as response:
            result["http_status"] = response.status_code
            if response.status_code != 200:
                result.update(exposure="NOT CONFIRMED", reason=f"HTTP {response.status_code}")
            else:
                chunks, size = [], 0
                for chunk in response.iter_content(chunk_size=8192):
                    if not chunk:
                        continue
                    size += len(chunk)
                    if size > MAX_RESPONSE_BYTES:
                        break
                    chunks.append(chunk)
                body = b"".join(chunks)
                result["bytes"] = len(body)
                sample = body[:512].lstrip().lower()
                ctype = response.headers.get("Content-Type", "").lower()
                if size > MAX_RESPONSE_BYTES:
                    reason = "Response exceeded the 1 MiB validation limit."
                elif not body or "text/html" in ctype or sample.startswith((b"<!doctype html", b"<html")):
                    reason = "Empty or HTML response; metadata exposure not confirmed."
                else:
                    text_body = body.decode("utf-8", errors="replace").strip()
                    valid = (
                        (raw_path.endswith("/HEAD") and text_body.startswith("ref: refs/"))
                        or (raw_path.endswith("/config") and "[core]" in text_body.lower())
                        or (raw_path.endswith("/index") and body.startswith(b"DIRC"))
                        or (raw_path.endswith(".pack") and body.startswith(b"PACK"))
                        or (raw_path.endswith(".idx") and body.startswith((b"\xfftOc", b"\xfftO")))
                        or ("/logs/" in raw_path and bool(re.search(r"^[0-9a-f]{40,64} [0-9a-f]{40,64} ", text_body, re.M)))
                        or ("/refs/" in raw_path and bool(re.fullmatch(r"[0-9a-fA-F]{40,64}", text_body)))
                        or (raw_path.endswith("/packed-refs") and bool(re.search(r"^[0-9a-fA-F]{40,64} refs/", text_body, re.M)))
                        or (raw_path.endswith("/info/refs") and bool(re.search(r"^[0-9a-fA-F]{40,64} refs/", text_body, re.M)))
                        or (raw_path.endswith("/objects/info/packs") and bool(re.search(r"^P pack-[0-9a-f]{40,64}\.pack$", text_body, re.M)))
                        or (raw_path.endswith("/description") and bool(text_body) and len(text_body) < 500)
                        or (raw_path.endswith(("/exclude", "/COMMIT_EDITMSG")) and bool(text_body))
                    )
                    reason = "Git metadata signature matched." if valid else "HTTP 200, but Git metadata signature did not match."
                    if valid:
                        result["exposure"] = "EXPOSED"
                if result["exposure"] != "EXPOSED":
                    result["exposure"] = "NOT CONFIRMED"
                result["reason"] = reason
    except requests.exceptions.RequestException as exc:
        result.update(exposure="UNVERIFIED", reason=f"Request error: {type(exc).__name__}")
    finally:
        session.close()
    color = Fore.LIGHTRED_EX if result["exposure"] == "EXPOSED" else Fore.LIGHTYELLOW_EX
    print(f"{color}[{result['exposure']}] {result['path']} | HTTP {result['http_status']} | {result['bytes']} bytes")
    print(f"{Fore.LIGHTBLUE_EX}     {result['reason']}")
    print(f"{Fore.LIGHTYELLOW_EX}[!] This verifies public file exposure only; it does not validate any credential.")
    return result


def export_finding_validation_report(repo_path, output_format="json"):
    report = build_finding_validation_report(repo_path)
    output_dir = os.path.abspath("gitexposed_reports")
    repo_abs = os.path.abspath(str(repo_path))
    if os.path.commonpath([repo_abs, output_dir]) == repo_abs:
        output_dir = os.path.join(os.path.dirname(repo_abs), "gitexposed_reports")
    os.makedirs(output_dir, exist_ok=True)
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S_%f")
    extension = "json" if output_format == "json" else "txt"
    output_path = os.path.join(output_dir, f"gitexposed_validation_{timestamp}.{extension}")
    try:
        if output_format == "json":
            with open(output_path, "w", encoding="utf-8") as handle:
                json.dump(report, handle, indent=2, ensure_ascii=False)
                handle.write("\n")
        else:
            lines = ["GIT-EXPOSED FINDING VALIDATION REPORT", f"Generated: {report['generated_at']}",
                     f"Repository: {report['repository_path']}", ""]
            for item in report["findings"]:
                lines.extend([f"[{item['status']}] {item['type']} | {item['severity']}",
                              f"Value: {item['value']}", f"Sources: {', '.join(item['sources'])}",
                              f"Reason: {item['reason']}", ""])
            lines.extend(["LIMITATIONS", *[f"- {item}" for item in report["limitations"]]])
            with open(output_path, "w", encoding="utf-8") as handle:
                handle.write("\n".join(lines) + "\n")
    except OSError as exc:
        print(f"{Fore.RED}[!] Validation report export failed: {exc}")
        return None
    print(f"{Fore.LIGHTGREEN_EX}[+] Validation report exported: {output_path}")
    print(f"{Fore.LIGHTYELLOW_EX}[!] Report contains full detected values. Keep it private.")
    return output_path


def finding_validation_menu(repo_path):
    """Batch 12 passive evidence validation menu."""
    while True:
        print(f"""
{Fore.LIGHTCYAN_EX}╭────────────── {Fore.WHITE}FINDING VALIDATION{Fore.LIGHTCYAN_EX} ──────────────╮
│  {Fore.LIGHTGREEN_EX}[01]{Fore.WHITE} Validate Secret Patterns & Context             {Fore.LIGHTCYAN_EX}│
│  {Fore.LIGHTGREEN_EX}[02]{Fore.WHITE} Detect Placeholder Credentials                  {Fore.LIGHTCYAN_EX}│
│  {Fore.LIGHTGREEN_EX}[03]{Fore.WHITE} Validate Git History Evidence                  {Fore.LIGHTCYAN_EX}│
│  {Fore.LIGHTGREEN_EX}[04]{Fore.WHITE} Validate HTTP Exposure Evidence                {Fore.LIGHTCYAN_EX}│
│  {Fore.LIGHTGREEN_EX}[05]{Fore.WHITE} Correlate & Deduplicate Findings               {Fore.LIGHTCYAN_EX}│
│  {Fore.LIGHTGREEN_EX}[06]{Fore.WHITE} Generate Validation Report (JSON)              {Fore.LIGHTCYAN_EX}│
│  {Fore.LIGHTGREEN_EX}[07]{Fore.WHITE} Generate Validation Report (TXT)               {Fore.LIGHTCYAN_EX}│
│  {Fore.LIGHTYELLOW_EX}[08]{Fore.WHITE} Back                                            {Fore.LIGHTCYAN_EX}│
╰──────────────────────────────────────────────────────────────╯{Style.RESET_ALL}""")
        choice = input(f"{Fore.LIGHTCYAN_EX}╰─{Fore.LIGHTGREEN_EX} Select option {Fore.WHITE}» ").strip()
        try:
            if choice == "1":
                print_finding_validation_report(build_finding_validation_report(repo_path))
            elif choice == "2":
                placeholders = scan_placeholder_credentials(repo_path)
                if placeholders:
                    for item in placeholders:
                        print(f"{Fore.LIGHTYELLOW_EX}[FALSE POSITIVE] {item['type']} | {item['path']}:{item['line']} | {item['value']}")
                else:
                    print(f"{Fore.LIGHTGREEN_EX}[NOT VULN] No pattern-shaped placeholder credentials found.")
            elif choice == "3":
                report = build_finding_validation_report(repo_path)
                historical = [item for item in report["findings"] if item["status"] == "HISTORICAL"]
                for item in historical:
                    print(f"{Fore.LIGHTYELLOW_EX}[HISTORICAL] {item['type']} | {item['value']} | occurrences={item['occurrence_count']}")
                if not historical:
                    print(f"{Fore.LIGHTGREEN_EX}[NOT VULN] No history-only secret findings in the inspected commit range.")
            elif choice == "4":
                validate_http_exposure_evidence()
            elif choice == "5":
                report = build_finding_validation_report(repo_path)
                print(f"{Fore.LIGHTGREEN_EX}[+] Correlation complete: {report['summary']['unique_findings']} unique finding(s) after type/value deduplication.")
                for item in report["findings"]:
                    print(f"  • {item['type']} | sources={','.join(item['sources'])} | occurrences={item['occurrence_count']}")
            elif choice == "6":
                export_finding_validation_report(repo_path, "json")
            elif choice == "7":
                export_finding_validation_report(repo_path, "txt")
            elif choice == "8":
                return
            else:
                print(f"{Fore.LIGHTYELLOW_EX}[!] Invalid option.")
        except subprocess.TimeoutExpired:
            print(f"{Fore.LIGHTYELLOW_EX}[!] Git operation timed out.")
        except OSError as exc:
            print(f"{Fore.LIGHTRED_EX}[!] Finding validation error: {exc}")

def repository_analysis_menu(repo_path):
    """Interactive, read-only repository analysis menu."""
    while True:
        print(f"""
{Fore.LIGHTCYAN_EX}╭─────────────── {Fore.WHITE}GIT REPOSITORY ANALYSIS{Fore.LIGHTCYAN_EX} ───────────────╮
│  {Fore.LIGHTGREEN_EX}[01]{Fore.WHITE} Repository overview                              {Fore.LIGHTCYAN_EX}│
│  {Fore.LIGHTGREEN_EX}[02]{Fore.WHITE} Scan working tree for secrets                     {Fore.LIGHTCYAN_EX}│
│  {Fore.LIGHTGREEN_EX}[03]{Fore.WHITE} Scan Git history for secrets                      {Fore.LIGHTCYAN_EX}│
│  {Fore.LIGHTGREEN_EX}[04]{Fore.WHITE} List recent commits                               {Fore.LIGHTCYAN_EX}│
│  {Fore.LIGHTGREEN_EX}[05]{Fore.WHITE} Review recent file changes                        {Fore.LIGHTCYAN_EX}│
│  {Fore.LIGHTGREEN_EX}[06]{Fore.WHITE} Audit Git configuration                           {Fore.LIGHTCYAN_EX}│
│  {Fore.LIGHTGREEN_EX}[07]{Fore.WHITE} Analyze branches and tags                         {Fore.LIGHTCYAN_EX}│
│  {Fore.LIGHTGREEN_EX}[08]{Fore.WHITE} Find deleted files in Git history                 {Fore.LIGHTCYAN_EX}│
│  {Fore.LIGHTGREEN_EX}[09]{Fore.WHITE} Inspect Git objects and dangling secrets          {Fore.LIGHTCYAN_EX}│
│  {Fore.LIGHTGREEN_EX}[10]{Fore.WHITE} Secret Intelligence                               {Fore.LIGHTCYAN_EX}│
│  {Fore.LIGHTGREEN_EX}[11]{Fore.WHITE} Advanced Repository Intelligence                  {Fore.LIGHTCYAN_EX}│
│  {Fore.LIGHTGREEN_EX}[12]{Fore.WHITE} Finding Validation                               {Fore.LIGHTCYAN_EX}│
│  {Fore.LIGHTYELLOW_EX}[13]{Fore.WHITE} Return                                            {Fore.LIGHTCYAN_EX}│
╰──────────────────────────────────────────────────────────────╯{Style.RESET_ALL}""")
        choice = input(f"{Fore.LIGHTCYAN_EX}╰─{Fore.LIGHTGREEN_EX} Select option {Fore.WHITE}» ").strip()
        try:
            if choice == "1":
                show_repository_overview(repo_path)
            elif choice == "2":
                scan_local_secrets(repo_path)
            elif choice == "3":
                scan_git_history_secrets(repo_path)
            elif choice == "4":
                show_recent_commit_details(repo_path)
            elif choice == "5":
                show_recent_file_changes(repo_path)
            elif choice == "6":
                analyze_git_configuration(repo_path)
            elif choice == "7":
                analyze_branches_and_tags(repo_path)
            elif choice == "8":
                analyze_deleted_files(repo_path)
            elif choice == "9":
                analyze_git_objects(repo_path)
            elif choice == "10":
                secret_intelligence_menu(repo_path)
            elif choice == "11":
                advanced_repository_intelligence_menu(repo_path)
            elif choice == "12":
                finding_validation_menu(repo_path)
            elif choice == "13":
                return
            else:
                print(f"{Fore.LIGHTYELLOW_EX}[!] Invalid option.")
        except subprocess.TimeoutExpired:
            print(f"{Fore.LIGHTYELLOW_EX}[!] Git operation timed out.")
        except OSError as exc:
            print(f"{Fore.RED}[!] Repository analysis error: {exc}")



# ---------------------------------------------------------------------------
# Batch 14: Advanced Web Exposure Intelligence
# Batch 15: Advanced Secret Intelligence (remote, passive)
# ---------------------------------------------------------------------------

WEB_EXPOSURE_PATHS = [
    # Environment and application configuration
    ".env", ".env.local", ".env.production", ".env.backup",
    "config.php", "config.json", "config.yml", "config.yaml",
    "web.config", "application.properties", "application.yml",
    "wp-config.php", "configuration.php", "database.yml",
    # Backups and database exports
    "backup.zip", "backup.tar.gz", "backup.sql", "database.sql",
    "db.sql", "dump.sql", "site-backup.zip", "www.zip",
    "config.php.bak", "config.php.old", "database.yml.bak",
    # Project / source metadata
    "composer.json", "composer.lock", "package.json", "package-lock.json",
    "Dockerfile", "docker-compose.yml", ".gitignore", ".gitattributes",
    "phpinfo.php", "server-status", "robots.txt", "sitemap.xml",
    # Other common repository metadata
    ".svn/entries", ".hg/requires",
]
WEB_MAX_RESPONSE_BYTES = 256 * 1024
WEB_MAX_ENDPOINTS = 40
WEB_TEXT_CONTENT_TYPES = ("text/", "application/json", "application/xml", "application/x-yaml")


def _classify_web_exposure(path, content_type, body):
    """Conservative content validation; status 200 alone is never sufficient."""
    sample = body[:2048].lstrip().lower()
    if not body or sample.startswith((b"<!doctype html", b"<html")) or "text/html" in content_type:
        return None
    name = path.rsplit("/", 1)[-1].lower()
    if name == "phpinfo.php":
        return "MEDIUM" if b"phpinfo()" in body.lower() or b"php version" in body.lower() else None
    if name in {".gitignore", ".gitattributes", "robots.txt", "sitemap.xml", ".svn/entries", ".hg/requires"}:
        return "LOW" if len(body.strip()) else None
    if name.endswith((".sql", ".dump")):
        return "HIGH" if re.search(rb"(?im)^\s*(CREATE TABLE|INSERT INTO|DROP TABLE|-- MySQL dump)", body) else None
    if name.endswith((".zip", ".gz", ".tar", ".7z")):
        signatures = (b"PK\x03\x04", b"\x1f\x8b", b"ustar", b"7z\xbc\xaf\x27\x1c")
        return "HIGH" if body.startswith(signatures) else None
    if name.endswith((".pem", ".key", ".p12", ".pfx")):
        return "CRITICAL" if b"-----BEGIN" in body else None
    if name.startswith(".env") or name in {"config.php", "config.json", "config.yml", "config.yaml", "web.config", "application.properties", "application.yml", "wp-config.php", "configuration.php", "database.yml"}:
        indicators = (b"password", b"secret", b"api_key", b"database", b"db_host", b"connectionstring")
        lowered = body.lower()
        if any(x in lowered for x in indicators):
            return "CRITICAL" if any(x in lowered for x in (b"password", b"secret", b"api_key", b"connectionstring")) else "MEDIUM"
        if name in {"config.php", "wp-config.php", "configuration.php"} and re.search(rb"(?i)\b(define\s*\(|\$[a-z_]*(?:db|host|user|pass|secret))", body):
            return "MEDIUM"
        return None
    if name in {"composer.json", "composer.lock", "package.json", "package-lock.json", "dockerfile", "docker-compose.yml"}:
        return "LOW" if len(body.strip()) else None
    return None


def scan_web_exposure(target_url):
    """Run a bounded GET-only discovery scan; never follows redirects or saves files."""
    target_url = normalize_target_url(target_url)
    session = build_http_session()
    findings = []
    checked = 0
    started = time.monotonic()
    paths = WEB_EXPOSURE_PATHS[:WEB_MAX_ENDPOINTS]
    print(f"\n{Fore.LIGHTGREEN_EX}{Style.BRIGHT}╔═ Advanced Web Exposure Intelligence ═════════════════════════╗")
    try:
        for path in paths:
            checked += 1
            print(f"{Fore.LIGHTBLACK_EX}root@target{Fore.LIGHTGREEN_EX}:~$ {Fore.LIGHTGREEN_EX}{Style.BRIGHT}[{checked:02d}/{len(paths):02d}]{Style.RESET_ALL} {Fore.LIGHTCYAN_EX}{path:<32}{Style.RESET_ALL}", end=" ")
            try:
                with session.get(f"{target_url}/{path}", timeout=REQUEST_TIMEOUT, verify=True,
                                 allow_redirects=False, stream=True) as response:
                    if response.status_code != 200:
                        status = f"HTTP {response.status_code}"
                        if response.status_code == 403:
                            status += " (access denied; existence unconfirmed)"
                        print(f"{Fore.LIGHTBLACK_EX}{status}")
                        continue
                    length = response.headers.get("Content-Length", "")
                    if length.isdigit() and int(length) > WEB_MAX_RESPONSE_BYTES:
                        print(f"{Fore.LIGHTYELLOW_EX}Skipped (over size limit)")
                        continue
                    body = bytearray()
                    oversized = False
                    for chunk in response.iter_content(8192):
                        if not chunk:
                            continue
                        body.extend(chunk)
                        if len(body) > WEB_MAX_RESPONSE_BYTES:
                            oversized = True
                            break
                    if oversized:
                        print(f"{Fore.LIGHTYELLOW_EX}Skipped (over size limit)")
                        continue
                    content_type = response.headers.get("Content-Type", "").lower()
                    severity = _classify_web_exposure(path, content_type, bytes(body))
                    if not severity:
                        print(f"{Fore.LIGHTBLACK_EX}HTTP 200 but content not validated")
                        continue
                    record = {
                        "path": path, "url": f"{target_url}/{path}",
                        "http_status": response.status_code, "content_type": content_type,
                        "size_bytes": len(body), "severity": severity,
                        "evidence": "Content signature / structure matched; response body not stored.",
                    }
                    findings.append(record)
                    print(f"{Fore.LIGHTRED_EX}[VULN] {severity} exposure confirmed ({len(body)} bytes)")
            except requests.exceptions.SSLError:
                print(f"{Fore.LIGHTYELLOW_EX}TLS verification failed")
            except requests.exceptions.Timeout:
                print(f"{Fore.LIGHTYELLOW_EX}Timed out")
            except requests.exceptions.RequestException as exc:
                print(f"{Fore.LIGHTYELLOW_EX}Request error: {exc}")
    finally:
        session.close()
    elapsed = time.monotonic() - started
    print(f"{Fore.LIGHTGREEN_EX}{Style.BRIGHT}╚══════════════════════════════════════════════════════════════╝")
    _fx_pause(0.35); _fx_type(f"{Fore.WHITE}Checked: {checked} | Confirmed: {len(findings)} | Duration: {elapsed:.2f}s")
    if not findings:
        _fx_pause(0.35); _fx_type(f"{Fore.LIGHTGREEN_EX}[NOT VULN] No validated web exposure found in this bounded path list.")
    return findings


def scan_remote_exposed_secrets(target_url, exposure_findings=None):
    """Passively inspect bounded text responses from confirmed/known candidate paths.

    This does not authenticate, submit credentials, follow redirects, or persist response bodies.
    """
    target_url = normalize_target_url(target_url)
    candidates = [x["path"] for x in (exposure_findings or [])]
    if not candidates:
        candidates = WEB_EXPOSURE_PATHS[:WEB_MAX_ENDPOINTS]
    session = build_http_session()
    findings = []
    seen = set()
    scanned = 0
    started = time.monotonic()
    print(f"\n{Fore.LIGHTGREEN_EX}{Style.BRIGHT}╔═ Remote Secret Intelligence ═════════════════════════════════╗")
    try:
        for path in candidates[:WEB_MAX_ENDPOINTS]:
            try:
                with session.get(f"{target_url}/{path}", timeout=REQUEST_TIMEOUT, verify=True,
                                 allow_redirects=False, stream=True) as response:
                    if response.status_code != 200:
                        continue
                    content_type = response.headers.get("Content-Type", "").lower()
                    if not any(content_type.startswith(x) for x in WEB_TEXT_CONTENT_TYPES):
                        continue
                    length = response.headers.get("Content-Length", "")
                    if length.isdigit() and int(length) > WEB_MAX_RESPONSE_BYTES:
                        continue
                    raw = bytearray()
                    for chunk in response.iter_content(8192):
                        if chunk:
                            raw.extend(chunk)
                        if len(raw) > WEB_MAX_RESPONSE_BYTES:
                            raw = bytearray()
                            break
                    if not raw or b"\x00" in raw:
                        continue
                    text_body = bytes(raw).decode("utf-8-sig", errors="replace")
                    scanned += 1
                    for line_number, line in enumerate(text_body.splitlines(), 1):
                        for label, value, confidence in _collect_secret_matches(line):
                            identity = (path, line_number, label, value)
                            if identity in seen:
                                continue
                            seen.add(identity)
                            findings.append({"path": path, "line": line_number, "type": label,
                                             "value": value, "confidence": confidence,
                                             "severity": classify_secret_severity(label, confidence)})
                            if len(findings) >= 500:
                                break
                        if len(findings) >= 500:
                            break
            except (requests.exceptions.RequestException, UnicodeError):
                continue
            if len(findings) >= 500:
                break
    finally:
        session.close()
    print(f"{Fore.LIGHTGREEN_EX}{Style.BRIGHT}╚══════════════════════════════════════════════════════════════╝")
    _fx_pause(0.35); _fx_type(f"{Fore.WHITE}Text responses scanned: {scanned} | Unique findings: {len(findings)} | Duration: {time.monotonic()-started:.2f}s")
    if findings:
        for item in findings:
            print(f"{Fore.LIGHTRED_EX}[VULN] {item['type']} | {item['severity']} | {item['confidence']}")
            print(f"{Fore.LIGHTBLUE_EX}       {item['path']}:{item['line']} | Value: {item['value']}")
    else:
        _fx_pause(0.35); _fx_type(f"{Fore.LIGHTGREEN_EX}[NOT VULN] No secret patterns found in eligible text responses.")
    return findings


def web_exposure_intelligence_menu(target_url):
    """Interactive entry point for Batch 14 and Batch 15 remote passive checks."""
    last_exposure = []
    while True:
        print(f"""
{Fore.LIGHTCYAN_EX}╭──────────── WEB EXPOSURE INTELLIGENCE ────────────╮
│ [01] Run Advanced Web Exposure Scan               │
│ [02] Run Remote Secret Intelligence               │
│ [03] Run Complete Assessment (Batch 14 + 15)      │
│ [04] Batch 16: Security Misconfiguration           │
│ [05] Back                                         │
╰───────────────────────────────────────────────────╯{Style.RESET_ALL}""")
        choice = input(f"{Fore.LIGHTCYAN_EX}╰─ Select option » ").strip()
        if choice == "1":
            last_exposure = scan_web_exposure(target_url)
        elif choice == "2":
            scan_remote_exposed_secrets(target_url, last_exposure)
        elif choice == "3":
            last_exposure = scan_web_exposure(target_url)
            scan_remote_exposed_secrets(target_url, last_exposure)
        elif choice == "4":
            security_misconfiguration_menu(target_url)
        elif choice == "5":
            return
        else:
            print(f"{Fore.LIGHTYELLOW_EX}[!] Invalid option.")



# ---------------------------------------------------------------------------
# Batch 16: Security Misconfiguration Detection (passive checks)
# ---------------------------------------------------------------------------

SECURITY_HEADER_CHECKS = {
    "content-security-policy": ("MEDIUM", "Content Security Policy is not set."),
    "x-content-type-options": ("LOW", "X-Content-Type-Options is not set."),
    "referrer-policy": ("LOW", "Referrer-Policy is not set."),
    "permissions-policy": ("LOW", "Permissions-Policy is not set."),
}


def _header_value(headers, name):
    try:
        return headers.get(name, "")
    except Exception:
        return ""


def analyze_security_misconfiguration(target_url):
    """Perform bounded, passive HTTP configuration checks (GET + OPTIONS only)."""
    target_url = normalize_target_url(target_url)
    session = build_http_session()
    findings = []
    started = time.monotonic()
    print(f"\n{Fore.LIGHTGREEN_EX}{Style.BRIGHT}╔═ Security Misconfiguration Detection ═════════════════════════╗")

    def add(code, title, severity, evidence, recommendation):
        if any(item["check_id"] == code for item in findings):
            return
        findings.append({
            "check_id": code, "title": title, "severity": severity,
            "evidence": evidence, "recommendation": recommendation,
        })
        print(f"{Fore.LIGHTRED_EX}[VULN] {severity} | {title}")
        print(f"{Fore.LIGHTBLUE_EX}       Evidence: {evidence}")

    try:
        try:
            response = session.get(target_url + "/", timeout=REQUEST_TIMEOUT,
                                   verify=True, allow_redirects=False, stream=True)
            try:
                # Only inspect headers and a tiny bounded prefix; never retain page content.
                for _ in response.iter_content(1024):
                    break
                headers = response.headers
                status = response.status_code
                is_https = target_url.lower().startswith("https://")

                if status >= 500:
                    print(f"{Fore.LIGHTYELLOW_EX}[!] Root endpoint returned HTTP {status}; configuration conclusions limited.")

                for header, (severity, message) in SECURITY_HEADER_CHECKS.items():
                    if not _header_value(headers, header):
                        if header == "content-security-policy" and status in (401, 403, 404, 405):
                            continue
                        add("HDR-" + header.upper(), message, severity,
                            f"HTTP {status}; missing {header}",
                            f"Configure an appropriate {header} response header.")

                if is_https and not _header_value(headers, "strict-transport-security"):
                    add("HDR-HSTS", "HTTP Strict Transport Security is not set.", "MEDIUM",
                        "HTTPS endpoint did not return Strict-Transport-Security.",
                        "Enable HSTS after confirming all relevant subdomains support HTTPS.")

                server = _header_value(headers, "server")
                if server and re.search(r"\b(?:apache|nginx|iis|openresty|php|tomcat)[/\s-]*[0-9]+", server, re.I):
                    add("INFO-SERVER-BANNER", "Detailed server software banner disclosed.", "LOW",
                        f"Server header: {server[:160]}",
                        "Reduce unnecessary product/version details in server response headers.")

                powered = _header_value(headers, "x-powered-by")
                if powered:
                    add("INFO-X-POWERED-BY", "X-Powered-By technology disclosure.", "LOW",
                        f"X-Powered-By: {powered[:160]}",
                        "Remove or minimize X-Powered-By where operationally feasible.")

                cookies = headers.get("Set-Cookie", "")
                if cookies:
                    cookie_lower = cookies.lower()
                    if is_https and "secure" not in cookie_lower:
                        add("COOKIE-SECURE", "Cookie may be missing the Secure attribute.", "MEDIUM",
                            "At least one Set-Cookie response lacks a detectable Secure attribute.",
                            "Set Secure on cookies that should only be transmitted over HTTPS.")
                    if "httponly" not in cookie_lower:
                        add("COOKIE-HTTPONLY", "Cookie may be missing HttpOnly.", "LOW",
                            "At least one Set-Cookie response lacks a detectable HttpOnly attribute.",
                            "Set HttpOnly for session cookies that do not require JavaScript access.")
                    if "samesite" not in cookie_lower:
                        add("COOKIE-SAMESITE", "Cookie may be missing SameSite.", "LOW",
                            "At least one Set-Cookie response lacks a detectable SameSite attribute.",
                            "Set an appropriate SameSite policy for session cookies.")

                allow_origin = _header_value(headers, "access-control-allow-origin")
                allow_credentials = _header_value(headers, "access-control-allow-credentials").lower()
                if allow_origin.strip() == "*" and allow_credentials == "true":
                    add("CORS-WILDCARD-CREDENTIALS", "Wildcard CORS origin combined with credentials.", "HIGH",
                        "Access-Control-Allow-Origin: * and Access-Control-Allow-Credentials: true.",
                        "Use an explicit allowlist of trusted origins; do not combine wildcard origin with credentialed access.")
                elif allow_origin.strip() == "*":
                    add("CORS-WILDCARD", "Wildcard CORS origin is configured.", "LOW",
                        "Access-Control-Allow-Origin: * on the root response.",
                        "Confirm public cross-origin access is intentional; restrict origins where appropriate.")

                cache_control = _header_value(headers, "cache-control").lower()
                if "no-store" not in cache_control and status == 200:
                    # A root-page response alone is not enough to assert sensitive data exposure.
                    print(f"{Fore.LIGHTBLACK_EX}[i] Cache-Control does not include no-store; review only if this response contains sensitive data.")
            finally:
                response.close()
        except requests.exceptions.SSLError:
            print(f"{Fore.LIGHTYELLOW_EX}[!] TLS verification failed; HTTPS response headers were not assessed.")
        except requests.exceptions.RequestException as exc:
            print(f"{Fore.LIGHTYELLOW_EX}[!] Root HTTP check failed: {exc}")

        # OPTIONS only reads advertised capabilities; no non-safe method is executed.
        try:
            options = session.options(target_url + "/", timeout=REQUEST_TIMEOUT,
                                      verify=True, allow_redirects=False)
            try:
                allow = _header_value(options.headers, "allow")
                if allow:
                    methods = {part.strip().upper() for part in allow.split(",")}
                    risky = sorted(methods.intersection({"TRACE", "TRACK", "PUT", "DELETE", "CONNECT"}))
                    if risky:
                        add("HTTP-METHODS", "Potentially risky HTTP methods are advertised.", "MEDIUM",
                            "Allow header advertises: " + ", ".join(risky),
                            "Disable unnecessary methods and verify authorization server-side. This check does not invoke them.")
            finally:
                options.close()
        except requests.exceptions.RequestException as exc:
            print(f"{Fore.LIGHTBLACK_EX}[i] OPTIONS capability check unavailable: {exc}")
    finally:
        session.close()

    print(f"{Fore.LIGHTGREEN_EX}{Style.BRIGHT}╚══════════════════════════════════════════════════════════════╝")
    _fx_pause(0.35); _fx_type(f"{Fore.WHITE}Misconfiguration findings: {len(findings)} | Duration: {time.monotonic()-started:.2f}s")
    if not findings:
        _fx_pause(0.35); _fx_type(f"{Fore.LIGHTGREEN_EX}[NOT VULN] No checked misconfiguration indicators were identified.")
    print(f"{Fore.LIGHTYELLOW_EX}[i] Results are configuration indicators; verify against application requirements and deployment context.")
    return findings


def security_misconfiguration_menu(target_url):
    """Batch 16 menu; keeps checks read-only and bounded."""
    while True:
        print(f"""
{Fore.LIGHTCYAN_EX}╭──────── SECURITY MISCONFIGURATION DETECTION ────────╮
│ [01] Run Complete Passive Assessment                │
│ [02] Back                                           │
╰─────────────────────────────────────────────────────╯{Style.RESET_ALL}""")
        choice = input(f"{Fore.LIGHTCYAN_EX}╰─ Select option » ").strip()
        if choice == "1":
            analyze_security_misconfiguration(target_url)
        elif choice == "2":
            return
        else:
            print(f"{Fore.LIGHTYELLOW_EX}[!] Invalid option.")


def check_root_permissions():
    # Root is not required for HTTP checks or local Git inspection.
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        print(f"{Fore.LIGHTGREEN_EX}[+] Running with elevated privileges.")
    else:
        print(f"{Fore.LIGHTYELLOW_EX}[i] Running without root privileges (this is normally sufficient).")


# ---------------------------------------------------------------------------
# Batch 18: Final Integration & Quality Assurance
# ---------------------------------------------------------------------------
def run_self_diagnostics():
    """Run bounded, local-only release checks. No network requests are made."""
    import tempfile
    import contextlib
    import io

    checks = []

    def record(name, passed, detail=""):
        checks.append({"name": name, "status": "PASS" if passed else "FAIL", "detail": detail})

    # 1. Compile every secret-detection pattern.
    try:
        patterns_ok = all(hasattr(pattern, "finditer") for pattern in SECRET_PATTERNS.values())
        record("Secret pattern registry", patterns_ok, f"{len(SECRET_PATTERNS)} patterns loaded")
    except Exception as exc:
        record("Secret pattern registry", False, type(exc).__name__)

    # 2. Validate target URL normalization and credential rejection.
    try:
        normalized = normalize_target_url("example.com") == "https://example.com"
        rejected_credentials = False
        try:
            normalize_target_url("https://user:pass@example.com")
        except ValueError:
            rejected_credentials = True
        record("Target URL validation", normalized and rejected_credentials,
               "normalization and embedded-credential rejection")
    except Exception as exc:
        record("Target URL validation", False, type(exc).__name__)

    # 3. Confirm representative secret-pattern recognition without using a real token.
    try:
        sample = "GITHUB_TOKEN=ghp_" + ("A" * 36)
        matches = _collect_secret_matches(sample)
        detected = any(item[0] == "GitHub Token" for item in matches)
        record("Secret detection smoke test", detected, "synthetic token-shaped test value")
    except Exception as exc:
        record("Secret detection smoke test", False, type(exc).__name__)

    # 4. Exercise Batch 17 parser with synthetic local metadata and verify redaction.
    try:
        with tempfile.TemporaryDirectory(prefix="gitexposed_qa_") as temp_dir:
            git_dir = os.path.join(temp_dir, ".git")
            os.makedirs(os.path.join(git_dir, "refs", "heads"), exist_ok=True)
            os.makedirs(os.path.join(git_dir, "logs"), exist_ok=True)
            commit_id = "a" * 40
            Path(os.path.join(git_dir, "HEAD")).write_text("ref: refs/heads/main\n", encoding="utf-8")
            Path(os.path.join(git_dir, "config")).write_text(
                '[core]\n repositoryformatversion = 0\n'
                '[remote "origin"]\n url = https://qa-secret@example.invalid/demo.git\n',
                encoding="utf-8")
            Path(os.path.join(git_dir, "refs", "heads", "main")).write_text(commit_id + "\n", encoding="ascii")
            Path(os.path.join(git_dir, "logs", "HEAD")).write_text(
                f"{'0' * 40} {commit_id} QA User <qa@example.invalid> 1700000000 +0000\tcommit: QA\n",
                encoding="utf-8")
            with contextlib.redirect_stdout(io.StringIO()):
                report = analyze_downloaded_metadata(temp_dir, save_report=False)
            serialized = json.dumps(report, ensure_ascii=False)
            parser_ok = (
                report is not None
                and report["head"]["reference"] == "refs/heads/main"
                and len(report["references"]) == 1
                and report["remotes"][0]["embedded_credentials"]
                and "qa-secret" not in serialized
            )
            record("Batch 17 metadata parser and credential redaction", parser_ok,
                   "synthetic HEAD, ref, remote, and reflog metadata")
    except Exception as exc:
        record("Batch 17 metadata parser and credential redaction", False, type(exc).__name__)

    # 5. Verify Git executable availability; local Git workflows require it.
    try:
        git_result = subprocess.run(["git", "--version"], capture_output=True, text=True, timeout=5, check=False)
        git_ok = git_result.returncode == 0
        record("Git executable", git_ok, git_result.stdout.strip() if git_ok else "Git is not installed or not in PATH")
    except (OSError, subprocess.TimeoutExpired) as exc:
        record("Git executable", False, type(exc).__name__)

    # 6. Ensure the Batch 14-16 menu integration still routes all five choices.
    try:
        menu_source = web_exposure_intelligence_menu.__code__.co_consts
        menu_text = " ".join(item for item in menu_source if isinstance(item, str))
        menu_ok = "Batch 16: Security Misconfiguration" in menu_text and "[05] Back" in menu_text
        record("Batch 14-16 menu integration", menu_ok, "Batch 16 entry and Back option are present")
    except Exception as exc:
        record("Batch 14-16 menu integration", False, type(exc).__name__)

    print(f"\n{Fore.LIGHTGREEN_EX}{Style.BRIGHT}╔═ Batch 18: Final Quality Assurance ═══════════════════════════╗")
    for item in checks:
        color = Fore.LIGHTGREEN_EX if item["status"] == "PASS" else Fore.LIGHTRED_EX
        suffix = f" — {item['detail']}" if item["detail"] else ""
        print(f"{color}[{item['status']}] {item['name']}{suffix}")
    passed = sum(item["status"] == "PASS" for item in checks)
    failed = len(checks) - passed
    print(f"{Fore.WHITE}Summary: {passed}/{len(checks)} passed | {failed} failed")
    print(f"{Fore.LIGHTGREEN_EX}{Style.BRIGHT}╚═══════════════════════════════════════════════════════════════╝")
    return {"passed": passed, "failed": failed, "checks": checks}


def _build_arg_parser():
    parser = argparse.ArgumentParser(
        prog="Git-eXposed-v2.0.0-FINAL.py",
        description="Git exposure & repository analyzer. Authorized security assessment only.",
        epilog="Without options the tool runs interactively. Exit codes with --non-interactive: "
               "0 = nothing found, 1 = exposure found, 2 = error.",
    )
    parser.add_argument("--version", action="store_true", help="show the version and exit")
    parser.add_argument("--self-test", action="store_true", help="run the local self-test (no network) and exit")
    parser.add_argument("--url", metavar="URL", help="target base URL (skips the interactive URL prompt)")
    parser.add_argument("--yes", action="store_true", help="auto-approve downloading the confirmed .git metadata")
    parser.add_argument("--web", action="store_true",
                        help="run the complete web assessment (exposure, remote secrets, misconfiguration) without prompting")
    parser.add_argument("--non-interactive", action="store_true",
                        help="never prompt or open menus (requires --url); download only with --yes")
    parser.add_argument("--json", metavar="FILE",
                        help="write a machine-readable summary to FILE (secret values are not included; requires --url)")
    parser.add_argument("--repo", metavar="PATH",
                        help="open the repository analysis menu for an existing local Git repository")
    return parser


def _run_complete_web_assessment(target_url):
    """Run Batches 14-16 in sequence without prompting."""
    exposure = scan_web_exposure(target_url)
    secrets = scan_remote_exposed_secrets(target_url, exposure)
    misconfiguration = analyze_security_misconfiguration(target_url)
    return {"exposure": exposure, "secrets": secrets, "misconfiguration": misconfiguration or []}


def _write_json_summary(path, target_url, git_exposed, web_results):
    """Write a summary that never contains secret values or response bodies."""
    summary = {
        "tool": "Git-eXposed",
        "version": "2.0.0",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "target": target_url,
        "git_exposure": {"confirmed": bool(git_exposed), "paths": list(LAST_EXPOSED_PATHS)},
        "download": {
            "repository_path": LAST_DOWNLOAD_REPOSITORY,
            "readable_git_repository": bool(LAST_DOWNLOAD_GIT_VALID),
        },
        "web_assessment": None,
        "note": "Secret values are intentionally not included in this summary.",
    }
    if web_results is not None:
        summary["web_assessment"] = {
            "exposure": [
                {"path": i.get("path"), "severity": i.get("severity"),
                 "http_status": i.get("http_status"), "size_bytes": i.get("size_bytes")}
                for i in web_results["exposure"]
            ],
            "secret_matches": [
                {"path": i.get("path"), "line": i.get("line"), "type": i.get("type"),
                 "confidence": i.get("confidence"), "severity": i.get("severity")}
                for i in web_results["secrets"]
            ],
            "misconfiguration": [
                {"check_id": i.get("check_id"), "title": i.get("title"), "severity": i.get("severity")}
                for i in web_results["misconfiguration"]
            ],
        }
    try:
        with open(path, "w", encoding="utf-8") as handle:
            json.dump(summary, handle, indent=2, ensure_ascii=False)
        print(f"{Fore.LIGHTGREEN_EX}[+] JSON summary written to {os.path.abspath(path)}")
    except OSError as exc:
        print(f"{Fore.RED}[!] Could not write JSON summary: {exc}")


def main(argv=None):
    global AUTO_ANSWER
    parser = _build_arg_parser()
    args = parser.parse_args(argv)

    if args.version:
        print("Git-eXposed v2.0.0")
        return 0
    if args.self_test:
        show_banner()
        result = run_self_diagnostics()
        return 0 if result["failed"] == 0 else 1
    if args.non_interactive and not args.url:
        parser.error("--non-interactive requires --url")
    if args.json and not args.url:
        parser.error("--json requires --url")
    if args.repo and (args.url or args.non_interactive):
        parser.error("--repo cannot be combined with --url or --non-interactive")

    if args.repo:
        show_banner()
        repo = os.path.abspath(args.repo)
        if not os.path.isdir(repo) or not _commit_repository_ready(repo):
            print(f"{Fore.RED}[!] Not a valid Git working tree: {repo}")
            return 2
        repository_analysis_menu(repo)
        return 0

    show_banner()
    check_root_permissions()

    if args.yes:
        AUTO_ANSWER = "y"
    elif args.non_interactive:
        AUTO_ANSWER = "n"

    try:
        raw_target = args.url if args.url else input(f"\n{Fore.LIGHTCYAN_EX}╭─{Fore.WHITE} Target URL {Fore.LIGHTCYAN_EX}» ")
        target_url = normalize_target_url(raw_target)
    except ValueError as exc:
        print(f"{Fore.RED}[!] Invalid target: {exc}")
        return 2

    git_exposed = check_git_exposure(target_url)
    if LAST_CHECK_UNREACHABLE:
        print(f"{Fore.LIGHTYELLOW_EX}[!] Target unreachable: no HTTP response was received, so the result above is inconclusive.")
        if args.non_interactive:
            return 2

    if git_exposed:
        if not args.non_interactive:
            while True:
                choice = input(f"\n{Fore.LIGHTCYAN_EX}╭─{Fore.WHITE} Commit action {Fore.LIGHTCYAN_EX}[list/view/exit] » ").strip().lower()
                if choice in ('list', 'view') and not LAST_DOWNLOAD_REPOSITORY:
                    print(f"{Fore.LIGHTYELLOW_EX}[i] No downloaded metadata snapshot is available (download was skipped or failed), so commit actions are unavailable.")
                    continue
                if choice == 'list':
                    list_commits(LAST_DOWNLOAD_REPOSITORY)
                elif choice == 'view':
                    commit_hash = input(f"{Fore.LIGHTCYAN_EX}╰─{Fore.WHITE} Commit hash » ")
                    view_commit(commit_hash, LAST_DOWNLOAD_REPOSITORY)
                elif choice == 'exit':
                    print(f"{Fore.LIGHTGREEN_EX}[+] Exiting...")
                    break
                else:
                    print(f"{Fore.RED}[!] Invalid option. Please choose 'list', 'view', or 'exit'.")
            if LAST_DOWNLOAD_GIT_VALID and LAST_DOWNLOAD_REPOSITORY:
                open_analysis = input(f"\n{Fore.LIGHTCYAN_EX}[>] Open Repository Analysis for the downloaded repository? (y/n): ").strip().lower()
                if open_analysis == "y":
                    repository_analysis_menu(LAST_DOWNLOAD_REPOSITORY)
    else:
        print(f"{Fore.LIGHTGREEN_EX}[+] Git metadata exposure was not confirmed.")

    web_results = None
    if args.web:
        web_results = _run_complete_web_assessment(target_url)
    elif args.non_interactive:
        print(f"{Fore.LIGHTGREEN_EX}[+] Assessment finished.")
    else:
        run_web = input(f"\n{Fore.LIGHTCYAN_EX}[>] Run Web Exposure Intelligence (Batches 14–16)? (y/n): ").strip().lower()
        if run_web == "y":
            web_exposure_intelligence_menu(target_url)
        else:
            print(f"{Fore.LIGHTGREEN_EX}[+] Assessment finished.")

    if args.json:
        _write_json_summary(args.json, target_url, git_exposed, web_results)

    if args.non_interactive:
        found = bool(git_exposed) or bool(web_results and (web_results["exposure"] or web_results["secrets"]))
        return 1 if found else 0
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main() or 0)
    except KeyboardInterrupt:
        print(f"\n{Fore.LIGHTYELLOW_EX}[!] Scan interrupted by user.")
        sys.exit(130)
    except Exception as exc:
        print(f"{Fore.RED}[!] Unexpected error: {type(exc).__name__}: {exc}")
        sys.exit(2)
