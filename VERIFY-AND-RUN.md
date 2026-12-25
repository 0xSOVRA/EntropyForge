# Verify and run

Copy-paste each block **in order**. Every step tells you exactly what you should
see. If a step doesn't show the expected result, **stop** and check the
Troubleshooting section at the bottom.

> **Do this OFFLINE.** Best case: boot **Tails** from a USB, network OFF, no
> persistent storage. Generating real seeds/passphrases on an online computer can
> expose them to malware.
>
> **Which command word?** On **Tails / Linux / macOS** type `python3`.
> On **Windows** type `python` (no “3”).

---

## Step 1: Open a terminal and go to the folder

This one line finds the script and jumps into its folder automatically (no need to
know the path):

```bash
cd "$(dirname "$(find / -iname bip39gen.py 2>/dev/null | head -1)")"
```

Then list the files to confirm:

```bash
ls
```

Expected: `bip39gen.py` and `english.txt` in the list.
If you see nothing / “total 0”, see Troubleshooting -> *Flaky USB*.

---

## Step 2: Check Python is available

```bash
python3 --version
```

Expected: something like `Python 3.11.x`.
If it says “command not found”, on Windows try `python --version` instead.

---

## Step 3: Check the file is the exact, untampered version

This compares the file to the known-good fingerprint automatically:

```bash
echo "5a52e0a86005d461c518b6c0434c8b24eebf74c22468929137c353558f40e552  bip39gen.py" | sha256sum -c
```

Expected: `bip39gen.py: OK`
If it says `FAILED`, **do not use the file**, it has been changed.

> On **macOS** use this instead:
> ```bash
> echo "5a52e0a86005d461c518b6c0434c8b24eebf74c22468929137c353558f40e552  bip39gen.py" | shasum -a 256 -c
> ```

---

## Step 4: Prove the code actually works (runs official test vectors)

```bash
python3 bip39gen.py --selftest
```

Expected: `SELFTEST PASSED, algorithm and wordlist both verified against BIP39 vectors.`
Anything else -> do not use it; tell whoever gave it to you.

---

## Step 5 (optional): tamper check against the recorded hash

```bash
python3 bip39gen.py --verify-self
```

Expected: `MATCH, script is unmodified.`

---

## Step 6: run it

Pick what you need (all safe to run offline). Secrets print masked by default; hold SPACE to reveal (or use `--show`)
then wipe the screen. You must add a physical source (`--dice`/`--coins`); the
device RNG is always mixed in, so a secret is never from a single source.

```bash
# A 24-word seed from YOUR dice rolls (device RNG auto-mixed in)
python3 bip39gen.py --words 24 --dice

# A 24-word seed from YOUR coin flips (device RNG auto-mixed in)
python3 bip39gen.py --words 24 --coins

# A 12-word passphrase (the "25th word") from coin flips
python3 bip39gen.py --passphrase-words 12 --coins

# A 50-character passphrase for a TREZOR (its field is max 50 chars)
python3 bip39gen.py --passphrase-chars 50 --coins
```

Full list of commands for every purpose: **START-COMMANDS.md**

**After it prints your words/passphrase:** write them on paper/metal by hand,
double-check against the screen, then shut down. Never screenshot, copy, or save
them to a file.

---

## Troubleshooting

| What you see | What it means / fix |
|---|---|
| `bash: python: command not found` | Use `python3` (Tails/Mac/Linux). Only Windows uses `python`. |
| `can't open file ... No such file or directory` | You’re in the wrong folder. Re-run the Step 1 command. |
| `unrecognized arguments: selftest` | You forgot the two dashes. It’s `--selftest`, `--words`, etc. |
| `ls` shows `total 0` (Flaky USB) | The USB dropped out. Reseat it, then copy the folder into RAM and run from there: `cp -r "$(dirname "$(find / -iname bip39gen.py 2>/dev/null \| head -1)")" /home/amnesia/ ; cd /home/amnesia/EntropyForge` |
| `sha256sum: command not found` (macOS) | Use the `shasum -a 256 -c` version shown in Step 3. |
| `Cannot read wordlist 'english.txt'` | `english.txt` must be in the same folder as `bip39gen.py`. |
| `REFUSING: this machine appears to be online` | Good, it’s protecting you. Turn networking OFF, or add `--online-ack` only if you accept the risk. |
