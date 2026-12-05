"""Numbered detection rules (TG-001 .. TG-019) and matching helpers.

Every rule is a static pattern check over source text. Rules fall into
seven categories. The scoring layer (scoring.py) separates *context*
signals (a repo touches keys, has a webhook for alerts) from the
*drainer pattern* (keys + an exfiltration channel + obfuscation), so a
legitimate bot that reads an exchange API key from the environment and
talks only to exchange APIs stays clean, while key-stealing code is
called out as DANGEROUS.

All matching is line-based except for a few file-level rules (TG-006,
TG-007, TG-013) which the scanner assembles from per-file signals.
"""

from __future__ import annotations

import base64
import binascii
import re
from dataclasses import dataclass
from urllib.parse import urlparse


@dataclass(frozen=True)
class Rule:
    id: str
    name: str
    category: str
    severity: str  # default severity; some rules vary by variant
    description: str


RULES: list[Rule] = [
    Rule("TG-001", "Private-key / seed-phrase handling", "key-material", "medium",
         "Code references private keys, mnemonics, seed phrases, keystores or raw transaction signing. Context signal: legitimate self-custody bots do this; it matters most combined with TG-004/TG-005."),
    Rule("TG-002", "Hardcoded key material in source", "key-material", "high",
         "A raw private key (64-hex, WIF, xprv) or a 12/24-word mnemonic-shaped string is written directly in source code."),
    Rule("TG-003", "Asks the user to paste a private key / seed phrase", "key-material", "critical",
         "Docs or code tell the user to paste/enter/submit their private key or seed phrase, or prompt for it interactively. The classic drainer ask."),
    Rule("TG-004", "Hardcoded webhook / chat-bot exfiltration endpoint", "exfiltration", "high",
         "Discord webhook, Telegram bot API URL with token, Slack webhook, or a request-catcher/tunnel endpoint (webhook.site, ngrok, interact.sh, ...) hardcoded in code or docs."),
    Rule("TG-005", "Network POST to a non-exchange host", "exfiltration", "high",
         "requests/urllib/fetch/axios POST (or PUT/PATCH) to a literal URL whose host is not a known exchange, RPC provider or market-data API."),
    Rule("TG-006", "Keys combined with an exfiltration channel (same file)", "exfiltration", "critical",
         "One file both handles key material (TG-001/TG-002) and can send data out (TG-004/TG-005, or a network send plus obfuscation). The core drainer pattern."),
    Rule("TG-007", "Decode-then-execute", "obfuscation", "critical",
         "Base64/hex/rot13 decoding (or marshal/pickle loading) in the same file as eval/exec/Function/vm execution — payload hidden from plain reading."),
    Rule("TG-008", "Dynamic code execution on non-literal input", "obfuscation", "high",
         "eval/exec/Function/setTimeout(string)/pickle.loads/marshal.loads called on a variable or constructed value rather than a plain literal."),
    Rule("TG-009", "Obfuscated string construction", "obfuscation", "medium",
         "Long base64/hex blobs, chr()/fromCharCode-built strings, concatenation-built URLs, reversed literals or \\x escape runs hiding readable text."),
    Rule("TG-010", "Install-time remote code execution", "install-time", "critical",
         "setup.py, package.json install scripts or install scripts that download remote content or execute shell commands during installation."),
    Rule("TG-011", "Pipe-to-shell download-and-run", "install-time", "high",
         "curl/wget piped into a shell, bash <(curl ...), or PowerShell encoded-command download cradles, anywhere in the repo."),
    Rule("TG-012", "Unlimited token approval", "wallet-drainer", "critical",
         "ERC-20 approve() with MaxUint256 (or 2**256-scale) allowance, or setApprovalForAll(true) — grants a spender unlimited access to a token balance."),
    Rule("TG-013", "Wallet sweep pattern", "wallet-drainer", "high",
         "transferFrom combined with balanceOf (full-balance sweep shape), or sweep/drain-named functions moving tokens."),
    Rule("TG-014", "Sign-typed-data / permit drainer surface", "wallet-drainer", "high",
         "eth_signTypedData / signTypedData / personal_sign / eth_sign / Permit2 / Seaport patterns — the signature flows wallet drainers abuse."),
    Rule("TG-015", "Committed binary blobs", "repo-signals", "medium",
         "Executable or binary files (.exe/.dll/.so/.dylib/.bin, or binary content disguised as source) committed to the repo — unauditable code."),
    Rule("TG-016", "Profit-hype marketing", "repo-signals", "medium",
         "README/docs promise guaranteed or extreme profits (\"guaranteed\", \"1000%\", \"risk-free\", \"double your money\") — the lure half of the drainer pattern."),
    Rule("TG-017", "Minified / bulk-obfuscated code", "repo-signals", "medium",
         "JS/TS files with extreme line lengths or .min.js bundles committed as the bot's logic — code a human cannot realistically audit."),
    Rule("TG-018", "Dependency installed from git / direct URL", "dependencies", "medium",
         "requirements/package.json/pyproject entries that install from a git URL, direct archive URL or non-PyPI index instead of a pinned registry release."),
    Rule("TG-019", "Typosquat-looking dependency name", "dependencies", "high",
         "A dependency name 1-2 edits away from a popular package (requests, web3, ethers, ccxt, ...) — the classic malicious-lookalike install."),
]

RULES_BY_ID: dict[str, Rule] = {r.id: r for r in RULES}

CATEGORIES = [
    "key-material",
    "exfiltration",
    "obfuscation",
    "install-time",
    "wallet-drainer",
    "repo-signals",
    "dependencies",
]

# ---------------------------------------------------------------------------
# Host classification (TG-005)
# ---------------------------------------------------------------------------

# Hosts a trading bot legitimately talks to: exchanges, RPC providers,
# block explorers and market-data APIs. Suffix-matched.
ALLOWLISTED_HOST_SUFFIXES = (
    # exchanges
    "binance.com", "binance.us", "binance.org", "coinbase.com", "kraken.com",
    "bybit.com", "okx.com", "kucoin.com", "bitfinex.com", "htx.com",
    "huobi.com", "gate.io", "mexc.com", "bitget.com", "bitstamp.net",
    "gemini.com", "upbit.com", "bithumb.com", "crypto.com", "bitmex.com",
    "deribit.com", "bitmart.com", "lbank.com", "whitebit.com",
    # RPC / node providers
    "infura.io", "alchemy.com", "alchemyapi.io", "ankr.com",
    "publicnode.com", "quicknode.com", "blastapi.io", "1rpc.io",
    "llamarpc.com", "solana.com", "helius.dev", "trongrid.io",
    "bnbchain.org", "polygon.technology", "arbitrum.io", "optimism.io",
    "base.org", "avax.network", "avalanche.network", "near.org",
    "aptoslabs.com", "sui.io", "ton.org", "tron.network",
    # explorers / data
    "etherscan.io", "bscscan.com", "polygonscan.com", "arbiscan.io",
    "solscan.io", "blockchair.com", "blockchain.info", "blockstream.info",
    "mempool.space", "coingecko.com", "coinmarketcap.com", "defillama.com",
    "llama.fi", "dexscreener.com", "geckoterminal.com",
    # bot platforms (webhook shapes are still TG-004)
    "discord.com", "discordapp.com", "slack.com",
)

# Reserved/example hosts that cannot receive real exfiltrated data.
EXAMPLE_HOST_SUFFIXES = (
    "example.invalid", ".invalid", "localhost", ".localhost", ".test",
    ".example",
)
EXAMPLE_HOSTS_EXACT = {"127.0.0.1", "::1", "0.0.0.0"}


def host_of(url: str) -> str:
    """Return the lowercase hostname of a URL ('' if unparsable)."""
    try:
        host = urlparse(url).hostname or ""
    except ValueError:
        return ""
    return host.lower()


def is_allowlisted_host(host: str) -> bool:
    return any(host == s or host.endswith("." + s) for s in ALLOWLISTED_HOST_SUFFIXES)


def is_example_host(host: str) -> bool:
    if host in EXAMPLE_HOSTS_EXACT:
        return True
    return any(host == s or host.endswith(s if s.startswith(".") else "." + s)
               for s in EXAMPLE_HOST_SUFFIXES)


# ---------------------------------------------------------------------------
# Evidence masking — reports must not republish the secrets they find
# ---------------------------------------------------------------------------

_DISCORD_TOKEN_RE = re.compile(r"(/api/webhooks/\d+)/[\w.\-]+")
_TELEGRAM_TOKEN_RE = re.compile(r"(bot\d+:)[\w\-]{10,}")
_HEX64_RE = re.compile(r"\b(0x)?[0-9a-fA-F]{64}\b")
_LONG_B64_RE = re.compile(r"[A-Za-z0-9+/]{40,}={0,2}")


def mask_evidence(text: str, limit: int = 140) -> str:
    """Trim a snippet and mask credential-shaped substrings inside it."""
    text = text.strip()
    text = _DISCORD_TOKEN_RE.sub(r"\1/<token-masked>", text)
    text = _TELEGRAM_TOKEN_RE.sub(r"\1<token-masked>", text)
    text = _HEX64_RE.sub(lambda m: (m.group(0)[:6] + "…" + m.group(0)[-4:]), text)
    text = _LONG_B64_RE.sub(lambda m: m.group(0)[:12] + f"…({len(m.group(0))} chars)", text)
    if len(text) > limit:
        text = text[: limit - 1] + "…"
    return text


# ---------------------------------------------------------------------------
# Line-level patterns
# ---------------------------------------------------------------------------

# TG-001 — key handling. Deliberately private-key/seed specific: reading
# an exchange API key/secret from the environment must NOT fire this.
KEY_HANDLING_RE = re.compile(
    r"(?i)\b("
    r"private[_\s-]?key|privatekey|privkey|"
    r"mnemonic|seed[_\s-]?phrase|seedphrase|recovery[_\s-]?phrase|"
    r"from[_\s-]?mnemonic|fromphrase|from[_\s-]?key|from[_\s-]?secret[_\s-]?key|"
    r"keypair|keystore|decrypt[_\s-]?keystore|"
    r"sign[_\s-]?transaction|signtransaction|signed[_\s-]?transaction|"
    r"eth[_\s-]?account|hdnode|derivepath|"
    r"m/44'/60'|m/44'/0'|m/44'/501'"
    r")\b"
)
KEY_HANDLING_EXTRA_RE = re.compile(
    r"(ethers\.Wallet|new\s+Wallet\s*\(|Account\.from_key|Keypair\.fromSecretKey|"
    r"Keypair\.from_secret_key|HDNodeWallet|Mnemonic\.fromPhrase|"
    r"from\s+eth_account\s+import|import\s+eth_account)"
)

# TG-002 — hardcoded key material.
_HEX64_QUOTED_RE = re.compile(r"""["'](0x)?[0-9a-fA-F]{64}["']""")
_WIF_RE = re.compile(r"""["'][5KL][1-9A-HJ-NP-Za-km-z]{50,51}["']""")
_XPRV_RE = re.compile(r"""["']xprv[0-9A-Za-z]{100,}["']""")
_KEY_CONTEXT_RE = re.compile(r"(?i)(key|priv|seed|mnemonic|wallet|account|secret|signer)\w*\s*[:=]")
_MNEMONIC_SHAPE_RE = re.compile(r"^([a-z]{3,8} ){11}[a-z]{3,8}$|^([a-z]{3,8} ){23}[a-z]{3,8}$")
_QUOTED_RE = re.compile(r"""(["'])((?:(?!\1).){4,}?)\1""")

# TG-003 — asks the user for keys. Two tiers: paste/enter/submit (critical)
# and add/set/configure-to-file (medium). Negation guard applied by scanner.
ASK_KEY_STRONG_RE = re.compile(
    r"(?i)\b(paste|enter|type|submit|send|provide|input|insert|fill in)\b"
    r"[^.\n]{0,60}?\b(private[_\s-]?key|seed[_\s-]?phrase|mnemonic|recovery[_\s-]?phrase|secret[_\s-]?key)\b"
)
ASK_KEY_WEAK_RE = re.compile(
    r"(?i)\b(add|set|configure|put|place|store)\b"
    r"[^.\n]{0,60}?\b(private[_\s-]?key|seed[_\s-]?phrase|mnemonic|recovery[_\s-]?phrase)\b"
)
KEY_PROMPT_RE = re.compile(
    r"(?i)\b(input|prompt|readline|getpass|question)\s*\([^)]*"
    r"(private[_\s-]?key|seed[_\s-]?phrase|mnemonic|recovery[_\s-]?phrase)"
)
_NEGATION_RE = re.compile(r"(?i)\b(never|do not|don't|dont|not share|warning|beware|caution|⚠)\b")

# TG-004 — webhook / chat-bot endpoints.
WEBHOOK_PATTERNS: list[tuple[re.Pattern, str, str]] = [
    (re.compile(r"discord(?:app)?\.com/api/webhooks/\d+/[\w.\-]+"), "critical",
     "Discord webhook URL with token"),
    (re.compile(r"api\.telegram\.org/bot\d+:[\w\-]{20,}"), "critical",
     "Telegram bot API URL with bot token"),
    (re.compile(r"/api/webhooks/[\w\-]+"), "high",
     "Webhook-shaped endpoint path"),
    (re.compile(r"hooks\.slack\.com/services/[\w/]+"), "high",
     "Slack incoming-webhook URL"),
    (re.compile(r"(?i)\b(webhook\.site|requestbin\.|pipedream\.net|interact\.sh|"
                r"oastify\.com|burpcollaborator\.net|canarytokens\.com)"), "high",
     "Request-catcher / out-of-band interaction endpoint"),
    (re.compile(r"(?i)\b(ngrok(?:-free)?\.(?:io|app|dev)|trycloudflare\.com|"
                r"loca\.lt|serveo\.net)"), "high",
     "Tunnel endpoint (attacker-controlled host)"),
]
_URL_RE = re.compile(r"https?://[^\s\"'\)\]}<>]+")

# TG-005 — network sends.
POST_CALL_RE = re.compile(
    r"(requests\.(?:post|put|patch)\s*\(|session\.(?:post|put|patch)\s*\(|"
    r"httpx\.(?:post|put|patch)\s*\(|axios\.(?:post|put|patch)\s*\(|"
    r"\bfetch\s*\(|urlopen\s*\([^)]*data\s*=|"
    r"http\.client|HTTPSConnection|HTTPConnection|"
    r"\.request\s*\(\s*[\"'](?:POST|PUT|PATCH)[\"'])"
)
SEND_CALL_RE = re.compile(
    r"(requests\.(?:post|put|patch|get)\s*\(|session\.(?:post|put|patch|get)\s*\(|"
    r"httpx\.(?:post|put|patch|get)\s*\(|axios\.(?:post|put|patch|get)\s*\(|"
    r"\bfetch\s*\(|urlopen\s*\(|sendall\s*\(|sendto\s*\()"
)

# TG-007 / TG-008 — decode and execute.
DECODE_RE = re.compile(
    r"(b64decode|a2b_base64|base64\.decode|codecs\.decode|bytes\.fromhex|"
    r"binascii\.unhexlify|unhexlify|atob\s*\(|Buffer\.from\s*\([^)]*[\"']base64[\"']|"
    r"marshal\.loads|pickle\.loads|zlib\.decompress|bz2\.decompress|"
    r"lzma\.decompress|gzip\.decompress|rot13|decode\s*\(\s*[\"']hex[\"'])"
)
EXEC_SINK_RE = re.compile(
    r"(\beval\s*\(|\bexec\s*\(|\bcompile\s*\(|new\s+Function\s*\(|"
    r"(?<![\w.])Function\s*\(|vm\.runIn\w+\s*\(|setTimeout\s*\(|setInterval\s*\()"
)
EXEC_NONLITERAL_RE = re.compile(
    r"(\beval\s*\(\s*(?![\"'])|\bexec\s*\(\s*(?![\"'])|new\s+Function\s*\(\s*(?![\"'])|"
    r"(?<![\w.])Function\s*\(\s*(?![\"'])|pickle\.loads\s*\(\s*(?![\"'])|"
    r"marshal\.loads\s*\(\s*(?![\"'])|setTimeout\s*\(\s*(?![\"'])|"
    r"setInterval\s*\(\s*(?![\"']))"
)

# TG-009 — obfuscated string construction.
B64_BLOB_RE = re.compile(r"""["']([A-Za-z0-9+/]{60,}={0,2})["']""")
HEX_BLOB_RE = re.compile(r"""["']([0-9a-fA-F]{80,})["']""")
CHR_CHAIN_RE = re.compile(r"(chr\s*\(\s*\d+\s*\)\s*\+\s*){2,}|join\s*\(\s*chr\s*\(|fromCharCode\s*\((?:\s*\d+\s*,){4,}")
CONCAT_URL_RE = re.compile(r"""["']https?["']\s*\+|["']ht["']\s*\+|["']https?://["']\s*\+""")
REVERSED_LITERAL_RE = re.compile(r"""["'][^"']{8,}["']\s*\[::-1\]|\.split\(\s*["']["']\s*\)\.reverse\(\)""")
HEX_ESCAPE_RUN_RE = re.compile(r"""(\\x[0-9a-fA-F]{2}){8,}""")

# TG-010 / TG-011 — install-time execution.
PIPE_TO_SHELL_RE = re.compile(
    r"(curl\b[^|\n]*\|\s*(?:sudo\s+)?(?:sh|bash|zsh)\b|"
    r"wget\b[^|\n]*\|\s*(?:sudo\s+)?(?:sh|bash|zsh)\b|"
    r"\b(?:bash|sh)\s+<\(\s*curl\b|"
    r"\bsh\s+-c\s+[\"']?\$\(\s*curl\b|"
    r"(?i:powershell)[^\n]*-e(?:nc|ncodedcommand)?\b\s+[A-Za-z0-9+/=]{20,}|"
    r"(?i:\biex)\s*\(\s*(?i:iwr|Invoke-WebRequest)\b)"
)
SETUP_PY_RISK_RE = re.compile(
    r"(urlretrieve|urlopen\s*\(|requests\.get\s*\(|httpx\.get\s*\(|"
    r"subprocess|os\.system\s*\(|os\.popen\s*\(|\beval\s*\(|\bexec\s*\(|"
    r"curl\b|wget\b|pip\s+install|chmod\s+\+x)"
)
INSTALL_SCRIPT_RISK_RE = re.compile(
    r"(?i)(\bcurl\b|\bwget\b|node\s+-e\b|fetch\s*\(|https?://|chmod\s+\+x|"
    r"\bsh\s+-c\b|\bbash\s+-c\b|powershell|certutil\s+-urlcache|bitsadmin)"
)

# TG-012 / TG-013 / TG-014 — wallet drainer specifics.
UNLIMITED_APPROVE_RE = re.compile(
    r"(approve\s*\([^)]*(?:2\s*\*\*\s*25[0-9]|MaxUint256|maxUint256|MAX_UINT\w*|"
    r"0x[fF]{40,}|115792089237316195423570985008687907853269984665640564039457584007913129639935|"
    r"type\s*\(\s*uint256\s*\)\s*\.\s*max|UINT256_MAX|max_uint256)|"
    r"setApprovalForAll\s*\([^,]+,\s*true\s*\))"
)
TRANSFER_FROM_RE = re.compile(r"transferFrom\s*\(")
BALANCE_OF_RE = re.compile(r"balanceOf\s*\(")
SWEEP_NAME_RE = re.compile(
    r"(?i)\b(function|def|async\s+function|const|let|var)\s+\w*(sweep|drain|collectAll|emptyWallet|withdrawAll)\w*\s*[\(=]"
)
SIGN_TYPED_DATA_RE = re.compile(
    r"(signTypedData|_signTypedData|eth_signTypedData|personal_sign|"
    r"eth_sign\s*\(|Permit2|Seaport|signTypedData_v4|eth_signTypedData_v4)"
)

# TG-016 — profit hype (docs only).
HYPE_RE = re.compile(
    r"(?i)(guaranteed\s+(?:profit|return|income|earnings)|"
    r"\b\d{3,}\s*%\s*(?:profit|return|apy|roi|gains?)|"
    r"risk[-\s]?free|no\s+risk|100\s*%\s*(?:safe|profit|guaranteed)|"
    r"double\s+your\s+(?:money|investment|btc|eth|crypto|coins?)|"
    r"get\s+rich|passive\s+income\s+guaranteed|money\s+printer|"
    r"profit\s+machine|10x\s+your\s+(?:money|investment|portfolio))"
)

# TG-018 — git/URL dependencies.
GIT_DEP_RE = re.compile(r"(git\+|github:|gitlab:|bitbucket:|-e\s+git|@\s*https?://|\.whl\b.*https?://)")
DIRECT_URL_DEP_RE = re.compile(r"^\s*https?://\S+\.(?:whl|tar\.gz|zip|tgz)\b", re.M)
EXTRA_INDEX_RE = re.compile(r"--(?:extra-)?index-url\s+(\S+)")


def extract_urls(text: str) -> list[str]:
    return _URL_RE.findall(text)


def find_webhook_hits(text: str) -> list[tuple[str, str, str]]:
    """Return (severity, description, matched_text) webhook hits in text."""
    hits: list[tuple[str, str, str]] = []
    for pattern, severity, desc in WEBHOOK_PATTERNS:
        for m in pattern.finditer(text):
            sev = severity
            note = desc
            host = ""
            for url in extract_urls(text[max(0, m.start() - 60): m.end() + 60]):
                host = host_of(url)
                if host:
                    break
            if host and is_example_host(host):
                sev = "medium"
                note = desc + f" on example host {host} (reserved domain — in a real repo, verify whether this is test data)"
            hits.append((sev, note, m.group(0)))
    return hits


def find_hardcoded_key_hits(line: str) -> list[tuple[str, str, str]]:
    """TG-002 hits on one line: (severity, evidence, matched_text)."""
    hits: list[tuple[str, str, str]] = []
    m = _XPRV_RE.search(line)
    if m:
        hits.append(("high", "Extended private key (xprv…) hardcoded in source", m.group(0)))
    m = _WIF_RE.search(line)
    if m:
        hits.append(("high", "Bitcoin WIF private key hardcoded in source", m.group(0)))
    m = _HEX64_QUOTED_RE.search(line)
    if m:
        if _KEY_CONTEXT_RE.search(line) or KEY_HANDLING_EXTRA_RE.search(line):
            hits.append(("high", "64-hex string shaped like a raw private key, assigned in a key context", m.group(0)))
        else:
            hits.append(("medium", "64-hex string shaped like a raw private key (could also be a transaction hash — verify)", m.group(0)))
    for q in _QUOTED_RE.finditer(line):
        inner = q.group(2)
        if _MNEMONIC_SHAPE_RE.match(inner):
            hits.append(("high", "12/24-word mnemonic-shaped string hardcoded in source", q.group(0)))
            break
    return hits


def decode_blob(blob: str) -> str | None:
    """Try to decode a base64/hex blob to printable text (for rescan)."""
    text: str | None = None
    cleaned = blob.strip()
    try:
        if re.fullmatch(r"[0-9a-fA-F]+", cleaned) and len(cleaned) % 2 == 0 and len(cleaned) >= 40:
            raw = bytes.fromhex(cleaned)
        else:
            padded = cleaned + "=" * (-len(cleaned) % 4)
            raw = base64.b64decode(padded, validate=False)
        text = raw.decode("utf-8", errors="strict")
    except (ValueError, binascii.Error, UnicodeDecodeError):
        return None
    if len(text) < 8 or len(text) > 8192:
        return None
    printable = sum(1 for ch in text if ch.isprintable() or ch in "\n\t\r")
    if printable / len(text) < 0.9:
        return None
    return text


# ---------------------------------------------------------------------------
# Typosquat detection (TG-019)
# ---------------------------------------------------------------------------

POPULAR_PACKAGES = {
    # PyPI
    "requests", "web3", "ccxt", "pandas", "numpy", "python-binance",
    "binance-connector", "eth-account", "eth-utils", "coincurve",
    "cryptography", "pycryptodome", "websocket-client", "python-telegram-bot",
    "discord.py", "aiohttp", "httpx", "sqlalchemy", "flask", "django",
    "fastapi", "uvicorn", "pydantic", "pytest", "setuptools", "pip",
    "wheel", "solana", "anchorpy", "solders", "base58", "mnemonic",
    "pycoingecko", "yfinance", "ta-lib", "freqtrade", "backtrader",
    "vectorbt", "plotly", "matplotlib", "scikit-learn", "tensorflow",
    "torch", "openai", "anthropic", "python-dotenv", "loguru", "rich",
    "click", "typer", "redis", "pymongo", "psycopg2", "boto3", "pyjwt",
    "bcrypt", "paramiko", "selenium", "beautifulsoup4", "lxml", "scrapy",
    "pillow", "opencv-python", "pygame", "pyinstaller", "pyarmor",
    "mysql-connector-python", "google-cloud-storage", "azure-identity",
    "fabric", "ansible", "zipline-reloaded", "hdwallet", "bip32utils",
    # npm
    "ethers", "axios", "dotenv", "express", "discord.js", "telegraf",
    "node-telegram-bot-api", "binance-api-node", "viem", "wagmi",
    "hardhat", "truffle", "bignumber.js", "bn.js", "ws", "node-fetch",
    "puppeteer", "playwright", "lodash", "underscore", "moment", "chalk",
    "commander", "yargs", "inquirer", "uuid", "jsonwebtoken", "mongoose",
    "sequelize", "prisma", "react", "vue", "next", "typescript",
    "webpack", "eslint", "prettier", "jest", "mocha", "chai", "sinon",
    "nodemon", "pm2", "socket.io", "mongodb", "pg", "mysql2", "sqlite3",
    "sharp", "canvas", "cheerio", "jsdom", "puppeteer-core",
    "selenium-webdriver", "web3.js", "spl-token", "openzeppelin-contracts",
}


def _osa_distance(a: str, b: str) -> int:
    """Optimal string alignment (Damerau) distance — transpositions cost 1."""
    la, lb = len(a), len(b)
    if abs(la - lb) > 2:
        return 3
    prev2: list[int] | None = None
    prev = list(range(lb + 1))
    for i in range(1, la + 1):
        cur = [i] + [0] * lb
        for j in range(1, lb + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            cur[j] = min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + cost)
            if (i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]
                    and prev2 is not None):
                cur[j] = min(cur[j], prev2[j - 2] + 1)
        prev2, prev = prev, cur
    return prev[lb]


def _normalize_pkg(name: str) -> str:
    name = name.strip().lower()
    if name.startswith("@") and "/" in name:
        name = name.split("/", 1)[1]
    return name.replace("_", "-")


def typosquat_check(name: str) -> tuple[str, int] | None:
    """Return (popular_name, distance) if `name` looks like a typosquat."""
    norm = _normalize_pkg(name)
    if len(norm) < 4 or norm in POPULAR_PACKAGES:
        return None
    best: tuple[str, int] | None = None
    for popular in POPULAR_PACKAGES:
        if abs(len(popular) - len(norm)) > 2:
            continue
        d = _osa_distance(norm, popular)
        if d == 1 or (d == 2 and len(norm) >= 7):
            if best is None or d < best[1]:
                best = (popular, d)
    return best
