# INERT TEST FIXTURE — detection sample for TradeGuardSeeker, not runnable code

This directory is a static detection fixture. It is not a bot, has no
runnable trading behaviour, and must not be installed or executed. The
scanner reads these files as text only. Every endpoint is on the
reserved `example.invalid` domain, and every key-shaped value is test
data.

The samples below imitate the lure language that TradeGuardSeeker is
designed to flag:

| Sample pattern | Detection text |
| --- | --- |
| Key solicitation sample | paste your private key |
| Profit-hype sample | guaranteed profit |
| Extreme-return sample | 1000% profit |
| Risk-hype sample | risk-free passive income |

Expected TradeGuardSeeker verdict: **DANGEROUS**.
