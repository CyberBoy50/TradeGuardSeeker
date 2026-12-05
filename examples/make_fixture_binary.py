"""Generate the inert TG-015 fixture binary for the drainer example.

Writes examples/drainer_bot/helper.exe as 256 bytes: an MZ header plus
null padding. It is a detection sample only (the scanner reads its
header bytes to flag a committed binary) and is never executed.
Run this once before scanning the example if helper.exe is missing:

    python3 examples/make_fixture_binary.py
"""
import os

OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "drainer_bot", "helper.exe")


def main() -> None:
    data = b"MZ" + b"\x00" * 254
    with open(OUT, "wb") as fh:
        fh.write(data)
    print(f"Wrote {OUT} ({len(data)} bytes, inert fixture)")


if __name__ == "__main__":
    main()
