# TradeGuardSeeker

**A pre-clone safety gate for crypto/trading bot repos: scan a repo before you run anything, and catch wallet-drainer patterns first.**

"Free trading bot" repos are a classic wallet-drainer vector: a repo promises profits, asks for your private key or seed phrase, and quietly sends it to a webhook — or hides the theft behind obfuscated code and unlimited token approvals. TradeGuardSeeker reads a local repo directory as text (it never executes repo code), applies 19 numbered detection rules, and returns a verdict with file:line evidence:

- **SAFE-TO-READ** — no known drainer patterns found. Still read the code before running it.
- **REVIEW** — context signals found (the repo touches keys, has alerting webhooks, or similar). These can be legitimate; read the evidence and decide.
- **DANGEROUS** — drainer-pattern evidence found. Do not run the code, do not enter keys anywhere near it, do not connect a wallet to it.

The discrimination that matters: a bot that reads an exchange API key from the environment and talks only to exchange APIs scores clean. A bot that holds private keys to sign transactions lands at REVIEW — touching keys is context, not proof of theft. Keys *combined with* an exfiltration channel, obfuscation, install-time execution or unlimited approvals is the drainer pattern, and the verdict names those combinations explicitly.

- **19 numbered rules (TG-001 … TG-019)** across 7 categories, each with severity and masked evidence
- **Drainer-combo detection**: keys + exfiltration, key solicitation + webhook, unlimited approval + obfuscation, install-time execution + pipe-to-shell, profit hype + key solicitation
- **Encoded-blob rescan**: base64/hex blobs are decoded and re-checked for hidden webhook/URL patterns
- **Dependency checks**: git/URL installs and typosquat-shaped package names (edit-distance vs a bundled popular-package list)
- **CI-friendly**: text or JSON reports, exit codes 0/1/2, `--fail-on` severity threshold
- **Zero dependencies**: Python 3.10+ standard library only — nothing to `pip install`

## Upstream

TradeGuardSeeker is an independent upgrade inspired by the public concept of **lovgolf/trading-repo-safety-scanner** (MIT License) — a crypto trading-repo key-stealer gate. TradeGuardSeeker keeps the "scan before you run" idea, rewrites it from scratch in dependency-free Python, and adds numbered rules with severities, drainer-combination verdicts, encoded-blob rescanning, dependency typosquat checks and CI exit codes. **No upstream code is copied** — every rule, parser and report line here is original.

## Quick start (step by step)

You need: Python 3.10 or newer. Nothing else — no `pip install`, no API key, fully offline. TradeGuardSeeker only **reads** files; it never runs code from the repo you scan.

**Step 1 — Download the tool**

```bash
git clone https://github.com/CyberBoy50/TradeGuardSeeker.git
cd TradeGuardSeeker
```

**Step 2 — Check it runs**

```bash
python3 -m tradeguardseeker --version
```

You should see:

```
TradeGuardSeeker 1.0.0
```

**Step 3 — Run the included examples**

```bash
python3 -m tradeguardseeker scan examples/clean_bot
```

You should see:

```
TradeGuardSeeker v1.0.0 — trading-repo safety report
Repo: examples/clean_bot
Files scanned: 3 (0 skipped: 0 binary, 0 other)
Verdict: SAFE-TO-READ  (score 0)
  No drainer patterns found. Still read the code before running it.
```

Then scan the dangerous example (inert detection samples — safe to scan, never run them):

```bash
python3 -m tradeguardseeker scan examples/drainer_bot
```

You should see `Verdict: DANGEROUS` with a high score and many findings.

**Step 4 — Scan a repo before you run anything from it**

```bash
python3 -m tradeguardseeker scan ./the-repo-you-downloaded
```

Full command list: see [Usage](#usage) below. All 19 rules: `python3 -m tradeguardseeker rules`.

## Install

TradeGuardSeeker needs only Python 3.10 or newer:

```
git clone https://github.com/CyberBoy50/TradeGuardSeeker.git
cd TradeGuardSeeker
python3 -m tradeguardseeker --version
```

Optionally install the `tradeguardseeker` command:

```
pip install .
tradeguardseeker --version
```

## Usage

```
# Scan a cloned repo before running anything from it
python3 -m tradeguardseeker scan ./some-trading-bot

# Machine-readable JSON report
python3 -m tradeguardseeker scan ./some-trading-bot --format json --output report.json

# CI gate: exit 1 on any high-or-worse finding (default), or tune it
python3 -m tradeguardseeker scan ./some-trading-bot --fail-on medium

# Run only selected rules, or exclude noisy ones
python3 -m tradeguardseeker scan ./some-trading-bot --rules TG-001,TG-006
python3 -m tradeguardseeker scan ./some-trading-bot --exclude-rules TG-016

# List all 19 rules
python3 -m tradeguardseeker rules
```

Exit codes: `0` = no finding at/above the `--fail-on` threshold and verdict not DANGEROUS, `1` = threshold met or verdict DANGEROUS, `2` = usage error (missing path, unknown rule id).

## Examples (measured)

Two bundled examples, scanned with the commands above:

**`examples/clean_bot`** — a paper-trading SMA bot that reads an exchange API key from the environment and talks only to the exchange's own API host:

```
Verdict: SAFE-TO-READ  (score 0)
Files scanned: 3 (0 skipped)
Findings: none.
```

**`examples/drainer_bot`** — an **inert detection fixture**: string-data pattern samples only (no runnable bot behaviour, no send/sign/exec/transfer logic), every endpoint on the reserved `example.invalid` domain, every key-shaped value obvious test data, plus a 256-byte binary placeholder so the binary-blob rule can fire. The scanner reads it as text; nothing in it is ever executed. The binary placeholder is generated, not committed as a blob: run `python3 examples/make_fixture_binary.py` once to create `helper.exe` before scanning the example.

```
Verdict: DANGEROUS  (score 465)
Files scanned: 4 (1 skipped: 1 binary)
Findings: 29 across 16 distinct rules
```

Four drainer-pattern combinations fired: keys + exfiltration in the same file (TG-006); key solicitation + exfiltration channel (TG-003 + TG-004); unlimited approval + obfuscation (TG-012 + TG-007); profit hype + key solicitation (TG-016 + TG-003). Category points: wallet-drainer 130, key-material 95, obfuscation 75, exfiltration 55, install-time 40, repo-signals 40, dependencies 30.

## Rules

| Rule | Default severity | Detects |
| --- | --- | --- |
| TG-001 | medium | Private-key / seed-phrase / keystore handling, raw transaction signing |
| TG-002 | high | Hardcoded key material (64-hex, WIF, xprv, mnemonic-shaped strings) |
| TG-003 | critical | Asks the user to paste/enter a private key or seed phrase |
| TG-004 | high | Hardcoded webhook / chat-bot exfiltration endpoints (Discord, Telegram, Slack, tunnels, request catchers) |
| TG-005 | high | Network POST to a non-exchange host |
| TG-006 | critical | Keys combined with an exfiltration channel in the same file |
| TG-007 | critical | Decode-then-execute (base64/hex/marshal/pickle + eval/exec/Function) |
| TG-008 | high | Dynamic code execution on non-literal input |
| TG-009 | medium | Obfuscated string construction (blobs, chr() chains, concatenated/reversed strings) |
| TG-010 | critical | Install-time remote code execution (setup.py / package.json install scripts) |
| TG-011 | high | Pipe-to-shell download-and-run |
| TG-012 | critical | Unlimited token approval (MaxUint256 / setApprovalForAll(true)) |
| TG-013 | high | Wallet sweep pattern (transferFrom + balanceOf, sweep-named movers) |
| TG-014 | high | Sign-typed-data / permit drainer surface (signTypedData, personal_sign, Permit2, Seaport) |
| TG-015 | medium | Committed binary blobs (.exe/.dll/.so, disguised binaries) |
| TG-016 | medium | Profit-hype marketing ("guaranteed", "1000%", "risk-free") |
| TG-017 | medium | Minified / bulk-obfuscated code committed as bot logic |
| TG-018 | medium | Dependency installed from git / direct URL / non-PyPI index |
| TG-019 | high | Typosquat-looking dependency name |

Scoring: each finding scores by severity (critical 35, high 20, medium 10, low 4), capped at 2 counted findings per rule so one repeated pattern cannot outvote distinct evidence. Score ≥ 60 — or any named drainer combination — is DANGEROUS; score ≥ 10, or any key-material rule (TG-001/002/003), floors the verdict at REVIEW.

## Tests

```
python3 -m unittest discover -s tests -v
```

**141 tests, all passing.** The suite covers every rule positive and negative with inert text fragments, the scoring combinations (keys alone → REVIEW floor; keys + exfiltration → DANGEROUS), repo-walk skips (.git, node_modules, venvs, symlinks, binaries, truncation), JSON/text report shape, CLI exit codes and `--fail-on` behaviour, and both bundled examples. Test samples are only ever read by the scanner as text — no sample code, binary or package install is executed.

## AUTHORISED USE ONLY

TradeGuardSeeker is a defensive scanner for repos **you are evaluating for your own use** — code you are considering running, or code you are reviewing with permission. A clean verdict is not a guarantee of safety: read the code before running it, test with paper trading first, and never enter a real private key or seed phrase into any bot. Do not use this tool to probe or attack other people's systems.

## Known limits (honest list)

- **Static pattern analysis only.** The scanner reads text and matches patterns; it never executes, sandboxes or traces repo code. Behaviour that only appears at runtime (server-delivered payloads, environment-triggered code paths) is invisible to it.
- **Novel obfuscation can evade.** The blob rescan covers common base64/hex hiding, and string-construction rules cover chr() chains, concatenation and reversal — but a determined author can encode around any fixed pattern set. Treat "no findings" as "no *known* patterns", not proof of innocence.
- **Legitimate key-handling bots flag REVIEW by design.** Self-custody bots that sign transactions, and bots that post trade alerts to a Discord webhook, produce context findings. That is intentional: the evidence tells you exactly what to verify (where keys are read, what is sent to the webhook) before you decide.
- **JS/TS analysis is pattern-based, not AST-complete.** Rules match source text, so heavily aliased or dynamically assembled calls can slip past, and unusual-but-legitimate shapes can occasionally flag. Python, shell and manifest parsing have the same text-level character.
- **SAFE-TO-READ means "no known drainer patterns found"** — not "safe to run with real funds". The exchange/RPC host allowlist and typosquat package list are curated subsets; a host or package outside them is reported for your judgement, not auto-condemned.
- **Example-host handling is a judgement call.** Webhook-shaped URLs on reserved domains (example.invalid, .test, localhost) are downgraded to medium with a "verify whether this is test data" note, because fixtures and docs use them legitimately — in a real repo, confirm the endpoint is truly inert.

## Project layout

```
tradeguardseeker/
├── tradeguardseeker/
│   ├── __main__.py   # python -m tradeguardseeker
│   ├── cli.py        # scan / rules commands, exit codes
│   ├── scanner.py    # repo walk, per-file scanning, manifest parsing
│   ├── rules.py      # TG-001 … TG-019 patterns and helpers
│   ├── scoring.py    # points, per-rule caps, drainer combos, verdicts
│   ├── report.py     # text + JSON reports
│   └── models.py     # Finding / RepoReport dataclasses
├── tests/            # 141 unittest tests (inert text samples only)
└── examples/
    ├── clean_bot/    # paper-trading bot → SAFE-TO-READ, score 0
    └── drainer_bot/  # inert detection fixture → DANGEROUS, score 465
```

## License

MIT — see LICENSE. Copyright (c) 2026 CyberBoy50.

Upstream concept: lovgolf/trading-repo-safety-scanner (MIT). TradeGuardSeeker is an original reimplementation; it is not affiliated with the upstream project.
