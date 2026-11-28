# git-crawl
Lil web-crawler designed to extract info from open-to-fuzz libraries based on provided keywords :)

It's a small CLI for **pre-fuzzing recon** on open-to-fuzz GitHub repositories. Instead of manually searching hundreds of issues, PRs and commits, give it a few keywords and it lists existing prior art (issues, PRs, commits, published CVE/GHSA advisories) from the official GitHub API.

> Uses the GitHub REST API only. It does not scrape HTML or touch the target's infrastructure.

## Install

```bash
pip install requests colorama
export GITHUB_TOKEN=<read-only token>   # optional, strongly recommended
```

Without a token, search is limited to 10 requests/min and the OSS-Fuzz code-search fallback is disabled. A fine-grained token with public read-only access is enough.

## Usage

```bash
python git-crawl.py                 # list commands
python git-crawl.py check <repo>    # only test whether a repo looks open to fuzz
python git-crawl.py run             # interactive flow
```

Interactive flow:

1. Enter a repo link (`https://github.com/owner/repo` or `owner/repo`).
2. The open-to-fuzz check runs. If it fails, the tool stops (override with `--force`).
3. Enter up to 7 keywords, comma-separated.
4. Pick sections: Issues, PRs, Commits, Security advisories.
5. Pick issue/PR state (open, closed, all) and an optional `--since` date.
6. Results are printed newest first.

Every prompt can be skipped with a flag:

```bash
python git-crawl.py run \
  --repo google/oss-fuzz \
  --keywords "buffer overflow,heap,use-after-free" \
  --sections issues,prs,advisories \
  --state open \
  --since 2025-01-01 \
  --out experiments/2026-11-21-fuzzing-project/prior-art.md
```

## Options (`run`)

| Flag | Description |
|---|---|
| `--repo` | Repo URL or `owner/repo` |
| `--keywords` | Comma-separated, max 7 (quotes and control characters are stripped) |
| `--sections` | `issues,prs,commits,advisories` or numbers `1-4` |
| `--state` | `open`, `closed` or `all` (closed includes merged PRs) |
| `--since` | Only results on or after `YYYY-MM-DD` |
| `--out` | Save results as a markdown list (no color codes) |
| `--force` | Skip the open-to-fuzz gate (only if you have permission) |

Set `NO_COLOR=1` to disable colors.

## Output

One line per result: date and time (UTC), type, state, reference, title, URL, and matched keywords.

```
2026-06-27 18:31 UTC | PR       | open     | #1234       | Add bazel project: ijar_strip_fuzzer | https://github.com/... | kw: buffer overflow
```

State colors: open = green, closed = red, merged = magenta. Advisory severity: critical/high = red, medium = yellow, low = cyan. Results matching several keywords are merged into one line.

## How "open to fuzz" is decided

A heuristic, not proof of permission. A repo passes if it has either:

- an OSS-Fuzz `project.yaml` referencing it, or
- a top-level `fuzz/`, `fuzzing/`, `fuzzers/`, `fuzz_targets/`, `oss-fuzz/` or `.clusterfuzzlite` directory.

A `SECURITY.md` is reported when present. Always read the target's security policy and scope before testing.

## Limitations

- GitHub search returns at most 30 results per keyword and section. Use specific keywords and `--since`.
- Nested fuzz directories (e.g. `tests/fuzz`) are not detected.
- Advisories only cover published ones that the repo lists via GitHub.
- Search is keyword matching, not semantic. Try variants (`oob`, `out-of-bounds`, `heap overflow`).

## Responsible use

For research on projects that permit it. Fuzz locally, report privately via the project's disclosure channel, and respect API rate limits.
