#!/usr/bin/env python3
"""
Interactive menu for bip39gen. Pick what to do without typing commands.

This is a thin front end: every choice just calls bip39gen.py's own tested code
(same entropy floors, air-gap guard, device-RNG health test, multi-source XOR,
and self-test). It adds no randomness to any secret and writes nothing to disk.

Run it by double-clicking start-windows.bat (Windows) or start-mac.command (Mac),
or directly:  python3 menu.py   (Windows: python menu.py)
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))

# Import nothing from this folder by name. Python puts the script's folder first
# on sys.path, so a planted secrets.py or hashlib.py here would replace the real
# standard-library module (in this menu and in bip39gen.py) while
# --verify-self still said MATCH. Drop the folder before any other import, then
# load bip39gen.py below by its exact path. os and sys are loaded by the
# interpreter before this file runs, so they cannot be shadowed this way.
_own = {os.path.normcase(os.path.realpath(d))
        for d in (HERE, os.path.dirname(os.path.realpath(__file__)))}
sys.path[:] = [p for p in sys.path if os.path.normcase(os.path.realpath(p or os.curdir)) not in _own]

import importlib.util  # noqa: E402  (must come after the sys.path fix above)
import secrets  # noqa: E402
import tempfile  # noqa: E402

# Never load or write cached bytecode for bip39gen. Otherwise Python runs any
# __pycache__/bip39gen.*.pyc whose header matches the source's timestamp and
# size, even a planted one, which would bypass --verify-self (that hashes the
# .py source). Disabling writes and pointing the cache at an empty, random
# location forces a fresh compile from the verified source every time and
# leaves nothing on disk. The random name is not used for any secret.
sys.dont_write_bytecode = True
sys.pycache_prefix = os.path.join(tempfile.gettempdir(), "no-pycache-" + secrets.token_hex(8))

os.chdir(HERE)  # so english.txt and bip39gen.py are found next to this file

try:
    _spec = importlib.util.spec_from_file_location("bip39gen", os.path.join(HERE, "bip39gen.py"))
    bip39gen = importlib.util.module_from_spec(_spec)
    _spec.loader.exec_module(bip39gen)
except Exception as exc:  # pragma: no cover
    print("ERROR: could not load bip39gen.py from this folder:", exc)
    try:
        input("Press Enter to close...")
    except EOFError:
        pass
    sys.exit(1)


def prompt(msg=""):
    """input() that exits cleanly on Ctrl+D / end of input."""
    try:
        return input(msg)
    except EOFError:
        print()
        raise SystemExit(0)


def run(argv):
    """Call bip39gen.main() with the given flags; show its clean-exit messages."""
    saved = sys.argv
    sys.argv = ["bip39gen.py"] + argv
    try:
        bip39gen.main()
    except SystemExit as e:
        # bip39gen signals refusals (air-gap, entropy floors, bad input) with
        # sys.exit("message"); show that message. Integer exit codes mean the
        # explanation was already printed (e.g. a quality-check abort).
        if isinstance(e.code, str):
            print(e.code)
    except Exception as e:                       # never crash the whole menu
        print(f"  (operation failed: {e})")
    finally:
        sys.argv = saved


def ask_source():
    """A physical source is required; the device RNG is always mixed in."""
    while True:
        print("\n  Entropy source (a physical one is required):")
        print("    1) Dice   (roll a six-sided die, SHA-whitened)")
        print("    2) Coins  (flip a coin)")
        print("    3) Dice AND coins  (maximum, more work)")
        c = prompt("  choose 1/2/3: ").strip()
        if c == "1":
            return ["--dice"]
        if c == "2":
            return ["--coins"]
        if c == "3":
            return ["--dice", "--coins"]
        print("  Please type 1, 2, or 3.")


def ask_type():
    """Address type to derive."""
    while True:
        print("\n  Address type:")
        print("    1) Native segwit  bc1q...  (BIP84, recommended)")
        print("    2) Taproot        bc1p...  (BIP86)")
        print("    3) Legacy         1...     (BIP44)")
        print("    4) Wrapped segwit 3...     (BIP49)")
        print("    5) All of the above")
        c = prompt("  choose 1-5 (Enter = 1): ").strip() or "1"
        m = {"1": "bip84", "2": "bip86", "3": "bip44", "4": "bip49", "5": "all"}
        if c in m:
            return m[c]
        print("  Please type 1-5.")


def ask_network():
    c = prompt("\n  Network, [m]ainnet (real funds) or [t]estnet (practice)? (Enter = m): ").strip().lower()
    return ["--testnet"] if c.startswith("t") else []


def ask_passphrase():
    """The optional BIP39 passphrase (the '25th word'). If the wallet uses one,
    it MUST be entered here or the derived addresses/xpub will not match."""
    print("\n  Does this wallet use a BIP39 passphrase (a '25th word')?")
    print("  If yes, enter it EXACTLY; if not, just press Enter. Getting this wrong")
    print("  (or leaving it blank when the wallet has one) gives DIFFERENT addresses.")
    pw = prompt("  passphrase (blank = none): ")
    return ["--passphrase", pw] if pw else []


def ask_mnemonic(label="your seed words"):
    mn = prompt(f"  Paste {label}, then Enter (leave blank to cancel):\n  > ").strip()
    return mn or None


def tails_banner():
    """Prominent one-time Tails / offline recommendation shown at startup."""
    print("\n" + "#" * 64)
    print("#  SAFEST WAY TO RUN THIS: boot TAILS from a USB stick")
    print("#  (https://tails.net), with NO persistent storage and networking")
    print("#  OFF. Tails runs entirely in RAM and forgets everything on shutdown,")
    print("#  so nothing touches the computer's disk.")
    print("#")
    print("#  On a normal OS, malware can steal a seed the instant it appears on")
    print("#  screen, no software can prevent that. Only a clean, offline OS can.")
    print("#")
    print("#  Steps: boot Tails offline -> run this -> write the words on PAPER by")
    print("#  hand -> shut down. See TAILS-SETUP.md for the full walkthrough.")
    print("#" * 64)
    try:
        input("\n  Press Enter once you understand (or Ctrl+C to quit)... ")
    except EOFError:
        pass


def menu():
    tails_banner()
    while True:
        print("\n" + "=" * 64)
        print("  EntropyForge   offline BIP39 seed / passphrase / wallet tool")
        print("=" * 64)
        print("  OFFLINE only, Tails strongly recommended (see the notice above).")
        print("  The tool refuses to generate or handle a seed if it detects a")
        print("  live network. Secrets print MASKED, hold SPACE to reveal.")
        print("-" * 64)
        print("  GENERATE")
        print("    1) 24-word seed   (strongest)")
        print("    2) 12-word seed")
        print("    3) Passphrase, words   (the '25th word', 9-12 words)")
        print("    4) Passphrase, 50 characters   (fits a Trezor)")
        print("  ADDRESSES / WATCH-ONLY  (from a seed you enter)")
        print("    5) Show addresses   (legacy / segwit / taproot, mainnet or testnet)")
        print("    6) Show account xpub + QR   (for a watch-only wallet)")
        print("  RECOVER / VERIFY")
        print("    7) Verify a written backup   (checksum + fingerprint)")
        print("    8) Find a missing last word   (you have all but the last)")
        print("    9) Fix one wrong word   (put '?' where it goes)")
        print("   10) Rebuild a seed from Shamir shares")
        print("  BACKUP")
        print("   11) Split a seed into Shamir shares")
        print("  TOOLS")
        print("   12) Self-test + verify this file is genuine")
        print("    0) Quit")
        c = prompt("\n  choose: ").strip()

        if c == "0":
            print("  bye")
            return
        elif c == "1":
            run(["--words", "24"] + ask_source())
        elif c == "2":
            run(["--words", "12"] + ask_source())
        elif c == "3":
            n = prompt("  How many words? 9-12 (Enter = 12): ").strip() or "12"
            run(["--passphrase-words", n] + ask_source())
        elif c == "4":
            run(["--passphrase-chars", "50"] + ask_source())
        elif c == "5":
            mn = ask_mnemonic()
            if mn:
                cnt = prompt("  How many addresses? (Enter = 5): ").strip() or "5"
                typ, net, pw = ask_type(), ask_network(), ask_passphrase()
                run(["--mnemonic", mn, "--addresses", cnt, "--type", typ] + net + pw)
        elif c == "6":
            mn = ask_mnemonic()
            if mn:
                qr = prompt("  Also render a QR? [y/N]: ").strip().lower().startswith("y")
                typ, net, pw = ask_type(), ask_network(), ask_passphrase()
                argv = ["--mnemonic", mn, "--xpub", "--type", typ] + net + pw
                if qr:
                    argv.append("--qr")
                run(argv)
        elif c == "7":
            mn = ask_mnemonic()
            if mn:
                run(["--mnemonic", mn, "--fingerprint"])
        elif c == "8":
            mn = ask_mnemonic("the first 11/14/17/20/23 words")
            if mn:
                run(["--last-word", mn])
        elif c == "9":
            mn = ask_mnemonic("the seed with one word replaced by '?'")
            if mn:
                run(["--complete", mn])
        elif c == "10":
            run(["--recover"])
        elif c == "11":
            mn = ask_mnemonic("the seed to split")
            if mn:
                spec = prompt("  Scheme, e.g. 2-of-3 (Enter = 2-of-3): ").strip() or "2-of-3"
                run(["--mnemonic", mn, "--split", spec])
        elif c == "12":
            run(["--selftest"])
            run(["--verify-self"])
        else:
            print("  Unknown choice, please pick a number from the list.")
            continue
        prompt("\n  Press Enter to return to the menu...")


if __name__ == "__main__":
    try:
        menu()
    except (KeyboardInterrupt, SystemExit):
        print()
    try:
        input("Press Enter to close...")
    except EOFError:
        pass
