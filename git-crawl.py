#!/usr/bin/env python3
"""git-crawl - pre-fuzzing recon for open-to-fuzz GitHub repos (official GitHub API only).

Setup:  pip install requests colorama ; export GITHUB_TOKEN=<read-only token>  (optional but strongly advised)
Usage:  python git-crawl.py            -> lists commands
        python git-crawl.py run        -> interactive flow
        python git-crawl.py check URL  -> only the open-to-fuzz check
Set NO_COLOR=1 to disable colors.
"""
import argparse, os, re, sys, time
from datetime import datetime, timezone

import requests

try:
    from colorama import Fore, Style, init
except ImportError:
    sys.exit("Missing dependency: pip install requests colorama")

init(strip=True if os.getenv("NO_COLOR") else None)

HEADER = r"""
░█▀▀░▀█▀░▀█▀░░░░░█▀▀░█▀▄░█▀█░█░█░█░░
░█░█░░█░░░█░░▄▄▄░█░░░█▀▄░█▀█░█▄█░█░░
░▀▀▀░▀▀▀░░▀░░░░░░▀▀▀░▀░▀░▀░▀░▀░▀░▀▀▀
"""

API = "https://api.github.com"
MAX_KW = 7
MAX_KW_LEN = 50
TOKEN = os.getenv("GITHUB_TOKEN")
DELAY = 2.2 if TOKEN else 6.5  # search API: 30 req/min with token, 10 without
FUZZ_DIRS = {"fuzz", "fuzzing", "fuzzers", "fuzz_targets", "oss-fuzz", ".clusterfuzzlite"}
SECTIONS = {"1": "issues", "2": "prs", "3": "commits", "4": "advisories"}
CTRL = re.compile(r"[\x00-\x1f\x7f]")
STATE_COLOR = {"open": Fore.GREEN, "closed": Fore.RED, "merged": Fore.MAGENTA,
               "critical": Fore.RED + Style.BRIGHT, "high": Fore.RED,
               "medium": Fore.YELLOW, "low": Fore.CYAN}

S = requests.Session()
S.headers.update({"Accept": "application/vnd.github+json",
                  "X-GitHub-Api-Version": "2022-11-28",
                  "User-Agent": "git-crawl-recon"})
if TOKEN:
    S.headers["Authorization"] = f"Bearer {TOKEN}"


def paint(text, color):
    return f"{color}{text}{Style.RESET_ALL}"


# ---------- input parsers (raise ValueError with a friendly message) ----------

def repo_parse(raw):
    raw = CTRL.sub("", raw or "").strip().strip("\"'<>").strip()
    m = re.match(r"^(?:(?:https?://|ssh://git@|git@)(?:www\.)?github\.com[/:]|(?:www\.)?github\.com/)?"
                 r"([A-Za-z0-9-]+)/([\w.-]+?)(?:\.git)?(?:[/#?]|$)", raw)
    if not m:
        raise ValueError("Not a valid GitHub repo. Use https://github.com/owner/repo or owner/repo")
    return m.group(1), m.group(2)


def kw_parse(raw):
    out, seen = [], set()
    for k in (raw or "").split(","):
        k = CTRL.sub(" ", k).replace('"', "").replace("\\", "")  # quotes/backslashes would break the query
        k = " ".join(k.split())[:MAX_KW_LEN]
        if k and k.lower() not in seen:
            seen.add(k.lower())
            out.append(k)
    if not out:
        raise ValueError("Enter at least one keyword.")
    if len(out) > MAX_KW:
        print(paint(f"  ! too many keywords, keeping first {MAX_KW}", Fore.YELLOW))
        out = out[:MAX_KW]
    return out


def sections_parse(raw):
    names = {"issues": "issues", "pr": "prs", "prs": "prs", "commit": "commits", "commits": "commits",
             "advisory": "advisories", "advisories": "advisories"}
    toks = re.findall(r"[1-4]|issues|prs?|commits?|advisor(?:y|ies)", (raw or "").lower())
    got = {SECTIONS.get(t) or names[t] for t in toks}
    if not got:
        raise ValueError("Pick from 1-4 (1=issues 2=prs 3=commits 4=advisories), e.g. 1,2,4")
    return [s for s in SECTIONS.values() if s in got]


def state_parse(raw):
    s = (raw or "").strip().lower() or "all"
    if s not in ("open", "closed", "all"):
        raise ValueError("Type open, closed or all.")
    return s


def since_parse(raw):
    raw = (raw or "").strip()
    if not raw:
        return None
    try:
        d = datetime.strptime(raw, "%Y-%m-%d")
    except ValueError:
        raise ValueError("Use YYYY-MM-DD (e.g. 2026-01-31), or leave blank for no filter.")
    if d.date() > datetime.now(timezone.utc).date():
        raise ValueError("That date is in the future.")
    return raw


def ask(prompt, parser, default=""):
    while True:
        try:
            return parser(input(prompt).strip() or default)
        except ValueError as e:
            print(paint(f"  ! {e}", Fore.YELLOW))


def argtype(fn):
    def wrapper(v):
        try:
            return fn(v)
        except ValueError as e:
            raise argparse.ArgumentTypeError(str(e))
    return wrapper


# ---------- GitHub API ----------

def get(path, params=None, ok404=False):
    """GET with rate-limit handling. Returns parsed JSON (None on tolerated 404)."""
    for _ in range(3):
        r = S.get(API + path, params=params, timeout=20)
        if r.status_code == 404 and ok404:
            return None
        if r.status_code in (403, 429) and ("rate limit" in r.text.lower() or r.headers.get("retry-after")):
            reset = float(r.headers.get("x-ratelimit-reset", 0)) - time.time()
            wait = int(r.headers.get("retry-after") or max(reset, 5)) + 1
            print(f"  rate limited, sleeping {min(wait, 120)}s")
            time.sleep(min(wait, 120))
            continue
        r.raise_for_status()
        return r.json()
    raise RuntimeError("rate limit retries exhausted, try again later")


def check_fuzz(owner, repo):
    """Heuristic 'open to fuzz' check. Returns (ok, signals)."""
    sig = {}
    raw = f"https://raw.githubusercontent.com/google/oss-fuzz/master/projects/{repo.lower()}/project.yaml"
    r = requests.get(raw, timeout=20)
    if r.ok and f"{owner}/{repo}".lower() in r.text.lower():
        sig["oss-fuzz"] = f"projects/{repo.lower()}/project.yaml"
    elif TOKEN:  # project name may differ from repo name -> code search (needs auth)
        d = get("/search/code", {"q": f'repo:google/oss-fuzz filename:project.yaml "{owner}/{repo}"'})
        if d and d.get("total_count"):
            sig["oss-fuzz"] = d["items"][0]["path"]
        time.sleep(DELAY)
    root = get(f"/repos/{owner}/{repo}/contents/", ok404=True)
    if not isinstance(root, list):
        sys.exit("Repo not found, private, or empty.")
    names = {x["name"] for x in root}
    hits = sorted(n for n in names if n.lower() in FUZZ_DIRS)
    if hits:
        sig["fuzz-dir"] = ", ".join(hits)
    if names & {"SECURITY.md", "security.md"}:
        sig["security-policy"] = "SECURITY.md (read it for research terms)"
    return ("oss-fuzz" in sig or "fuzz-dir" in sig), sig


def fdate(iso):
    return datetime.fromisoformat(iso.replace("Z", "+00:00")).strftime("%Y-%m-%d %H:%M UTC")


def search_issues(owner, repo, kw, kind, state, since):
    q = f'repo:{owner}/{repo} "{kw}" is:{kind}'
    if state != "all":
        q += f" is:{state}"
    if since:
        q += f" created:>={since}"
    d = get("/search/issues", {"q": q, "sort": "created", "per_page": 30})
    for i in d.get("items", []):
        pr = i.get("pull_request")
        st = "merged" if pr and pr.get("merged_at") else i["state"]
        yield dict(date=i["created_at"], kind="PR" if pr else "Issue", state=st,
                   ref=f"#{i['number']}", title=i["title"], url=i["html_url"])


def search_commits(owner, repo, kw, since):
    q = f'repo:{owner}/{repo} "{kw}"'
    if since:
        q += f" committer-date:>={since}"
    d = get("/search/commits", {"q": q, "sort": "committer-date", "per_page": 30})
    for c in d.get("items", []):
        cm = c["commit"]
        who = cm.get("committer") or cm.get("author") or {}
        if not who.get("date"):
            continue
        yield dict(date=who["date"], kind="Commit", state="-", ref=c["sha"][:10],
                   title=(cm["message"].splitlines() or [""])[0], url=c["html_url"])


def advisories(owner, repo, kws, since):
    d = get(f"/repos/{owner}/{repo}/security-advisories",
            {"per_page": 100, "state": "published"}, ok404=True) or []
    for a in d:
        if not a.get("published_at") or (since and a["published_at"][:10] < since):
            continue
        text = f"{a.get('summary') or ''} {a.get('description') or ''}".lower()
        for kw in kws:
            if kw.lower() in text:
                yield kw, dict(date=a["published_at"], kind="Advisory", state=a.get("severity") or "-",
                               ref=a.get("cve_id") or a["ghsa_id"], title=a["summary"], url=a["html_url"])


# ---------- presentation ----------

def fmt(r, colored):
    state, ref = f"{r['state']:<8}", f"{r['ref']:<12}"
    if colored:
        state = paint(state, STATE_COLOR.get(r["state"], Fore.WHITE))
        ref = paint(ref, Style.BRIGHT)
    return (f"{fdate(r['date'])} | {r['kind']:<8} | {state} | {ref} | "
            f"{r['title'][:80]} | {r['url']} | kw: {','.join(sorted(r['kws']))}")


# ---------- commands ----------

def cmd_check(a):
    owner, repo = a.url
    ok, sig = check_fuzz(owner, repo)
    verdict = paint("OPEN TO FUZZ (heuristic)", Fore.GREEN) if ok else paint("no fuzzing signals found", Fore.RED)
    print(f"{owner}/{repo}: {verdict}")
    for k, v in sig.items():
        print(f"  [+] {k}: {v}")


def cmd_run(a):
    owner, repo = a.repo or ask("Repository URL: ", repo_parse)
    ok, sig = check_fuzz(owner, repo)
    for k, v in sig.items():
        print(paint(f"  [+] {k}: {v}", Fore.GREEN))
    if not ok and not a.force:
        sys.exit(paint("No OSS-Fuzz / fuzz-dir signals. Re-run with --force if you have permission anyway.", Fore.RED))
    kws = a.keywords or ask(f"Keywords (comma-separated, max {MAX_KW}): ", kw_parse)
    if a.sections:
        secs = a.sections
    else:
        print("Sections: 1) Issues  2) PRs  3) Commits  4) Security advisories (CVE/GHSA)")
        secs = ask("Pick numbers, e.g. 1,2,4 [all]: ", sections_parse, "1,2,3,4")
    state = a.state or ask("Issue/PR state - open / closed / all [all]: ", state_parse)
    since = a.since if a.since is not None else ask("Since date YYYY-MM-DD [none]: ", since_parse)

    found = {}  # url -> record (+ matched keywords)

    def add(rec, kw):
        found.setdefault(rec["url"], {**rec, "kws": set()})["kws"].add(kw)

    steps = len(kws) * len([s for s in secs if s != "advisories"])
    n = 0
    for kw in kws:
        for sec in secs:
            if sec == "advisories":
                continue
            n += 1
            print(f"[{n}/{steps}] {sec} <- '{kw}'")
            if sec == "commits":
                gen = search_commits(owner, repo, kw, since)
            else:
                gen = search_issues(owner, repo, kw, "issue" if sec == "issues" else "pr", state, since)
            for rec in gen:
                add(rec, kw)
            time.sleep(DELAY)
    if "advisories" in secs:
        print("[adv] published security advisories")
        for kw, rec in advisories(owner, repo, kws, since):
            add(rec, kw)

    rows = sorted(found.values(), key=lambda r: r["date"], reverse=True)
    print(f"\n=== {len(rows)} results for {owner}/{repo} (since: {since or 'any'}) ===")
    print("\n".join(fmt(r, True) for r in rows))
    if a.out:
        try:
            os.makedirs(os.path.dirname(os.path.abspath(a.out)), exist_ok=True)
            with open(a.out, "w", encoding="utf-8") as f:
                f.write(f"# git-crawl {owner}/{repo} - {datetime.now(timezone.utc):%Y-%m-%d %H:%M} UTC\n")
                f.write(f"keywords: {', '.join(kws)} | sections: {', '.join(secs)} | "
                        f"state: {state} | since: {since or 'any'}\n\n")
                f.write("\n".join(f"- {fmt(r, False)}" for r in rows) + "\n")
            print(f"\nSaved -> {a.out}")
        except OSError as e:
            print(paint(f"Could not save to {a.out}: {e}", Fore.RED))


def main():
    p = argparse.ArgumentParser(prog="git-crawl", description="Pre-fuzzing recon via the GitHub API")
    sub = p.add_subparsers(dest="cmd")
    c = sub.add_parser("check", help="check whether a repo looks open to fuzz")
    c.add_argument("url", type=argtype(repo_parse))
    r = sub.add_parser("run", help="interactive recon: keywords -> issues/PRs/commits/advisories")
    r.add_argument("--repo", type=argtype(repo_parse))
    r.add_argument("--keywords", type=argtype(kw_parse), help="comma-separated, max 7")
    r.add_argument("--sections", type=argtype(sections_parse), help="issues,prs,commits,advisories (or 1-4)")
    r.add_argument("--state", choices=["open", "closed", "all"])
    r.add_argument("--since", type=argtype(since_parse), help="only results on/after YYYY-MM-DD")
    r.add_argument("--out", help="save results as markdown, e.g. experiments/<dir>/prior-art.md")
    r.add_argument("--force", action="store_true", help="skip the open-to-fuzz gate")
    print(paint(HEADER, Fore.CYAN))
    a = p.parse_args()
    if not TOKEN:
        print(paint("! GITHUB_TOKEN not set: lower rate limits, no OSS-Fuzz code search\n", Fore.YELLOW))
    try:
        if a.cmd == "check":
            cmd_check(a)
        elif a.cmd == "run":
            cmd_run(a)
        else:
            print("Commands:\n"
                  "  run     interactive: repo -> fuzz check -> keywords -> scope -> results\n"
                  "  check   only test whether a repo looks open to fuzz\n\n"
                  "Try: python git-crawl.py run --since 2025-01-01 --out prior-art.md")
    except requests.HTTPError as e:
        code = e.response.status_code if e.response is not None else 0
        hint = {401: "bad or expired GITHUB_TOKEN", 403: "forbidden or rate limited",
                422: "GitHub rejected the query (check keywords/date)"}.get(code, str(e))
        sys.exit(paint(f"GitHub API error {code}: {hint}", Fore.RED))
    except requests.RequestException as e:
        sys.exit(paint(f"Network error: {e}", Fore.RED))
    except RuntimeError as e:
        sys.exit(paint(str(e), Fore.RED))
    except (KeyboardInterrupt, EOFError):
        sys.exit("\nAborted.")


if __name__ == "__main__":
    main()
