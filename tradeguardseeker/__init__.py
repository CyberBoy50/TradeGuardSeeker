"""TradeGuardSeeker — pre-clone safety gate for crypto/trading bot repos.

An original, standard-library-only Python CLI that scans a local
repository directory before you run anything in it, and flags the
wallet-drainer patterns hidden inside "free trading bot" repos:
private-key handling combined with exfiltration channels, obfuscated
decode-then-execute payloads, install-time remote code execution,
unlimited token approvals, sweep patterns, and typosquatted
dependencies.

TradeGuardSeeker is an independent upgrade inspired by the public
concept of lovgolf/trading-repo-safety-scanner (MIT). It shares no
code with the upstream project.
"""

__version__ = "1.0.0"
__all__ = ["__version__"]
