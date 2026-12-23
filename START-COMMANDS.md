# Start Commands

Copy-paste commands for every purpose. **Run offline** for anything with real value.

> On **macOS / Linux / Tails** use `python3`. On **Windows** use `python`.
> Always run from the folder that contains `bip39gen.py` **and** `english.txt`.

---

## First, always do these once

```bash
# Confirm the file is the audited/original version
sha256sum bip39gen.py
# -> 01e6cc6da7fe28e96c7e71b4f17eb1f5fd0217afd7691b3cdd77841b87f33474

# Prove the code is correct (matches official test vectors)
python3 bip39gen.py --selftest

# Confirm the script hasn't been tampered with (vs. recorded hash file)
python3 bip39gen.py --verify-self
```

---

## Generate a SEED (mnemonic)

> The device RNG is **always** mixed in. You must add at least one physical source
> (`--dice` or `--coins`), so a seed is never made from a single source.

```bash
# From your own DICE (whitened; ~99 rolls) XOR device RNG
python3 bip39gen.py --words 24 --dice

# From DICE mapped 1:1 to bits (5 and 6 discarded) XOR device RNG
python3 bip39gen.py --words 24 --raw-dice

# From COIN FLIPS (heads=1, tails=0; 256 flips for 24 words) XOR device RNG
python3 bip39gen.py --words 24 --coins

# 3-SOURCE: dice XOR coins XOR device RNG (roll AND flip)
python3 bip39gen.py --words 24 --dice --coins

# 12-word seed
python3 bip39gen.py --words 12 --coins
```

---

## Generate a PASSPHRASE (the BIP39 "25th word")

Add a physical source (`--dice` and/or `--coins`); the device RNG is always mixed in.

```bash
# WORD passphrase (for wallets with long passphrase limits: Ledger, Sparrow...)
python3 bip39gen.py --passphrase-words 9  --coins          # 9 words  (~99 bits)
python3 bip39gen.py --passphrase-words 12 --dice --coins   # 12 words (~132 bits), 3 sources

# CHARACTER passphrase (best for TREZOR, its field is max 50 characters)
python3 bip39gen.py --passphrase-chars 50 --coins          # 50 chars (~250 bits)
python3 bip39gen.py --passphrase-chars 50 --dice           # 50 chars from dice

# Secrets are MASKED by default (hold SPACE to reveal). Use --show to print in the clear
python3 bip39gen.py --passphrase-chars 50 --dice --show
```

> **Trezor note:** a 12-word passphrase is ~70 characters and will NOT fit Trezor's
> 50-char field, use `--passphrase-chars 50` for Trezor. Word passphrases are for
> wallets that allow long passphrases.

---

## Derive ADDRESSES (to check a wallet)

```bash
# 5 native-segwit addresses (bc1...)
python3 bip39gen.py --words 24 --addresses 5 --type bip84

# 5 taproot addresses (bc1p...)
python3 bip39gen.py --words 24 --addresses 5 --type bip86

# 5 of every type (legacy 1..., wrapped 3..., native bc1q..., taproot bc1p...)
python3 bip39gen.py --words 24 --addresses 5 --type all

# TESTNET addresses (tb1...), rehearse the whole flow with zero risk
python3 bip39gen.py --words 24 --addresses 5 --type all --testnet
```

---

## Recover a seed with one wrong / missing word

```bash
# You have the first 23 words and need the valid 24th (or 11 -> 12th, etc.)
python3 bip39gen.py --last-word "word1 word2 ... word23"

# One word is wrong: put '?' where it goes; lists the checksum-valid candidates
python3 bip39gen.py --complete "word1 ? word3 ... word24"
```

> Do this OFFLINE, a partial seed is still a secret. If several candidates fit,
> compare each full mnemonic's addresses against one you already know.

---

## Watch-only export (account xpub + QR)

```bash
python3 bip39gen.py --words 24 --xpub --qr
```

Import the printed `xpub`/`zpub` into **Sparrow Wallet** (or Electrum / BlueWallet) for a
watch-only wallet: create a new wallet, choose to enter an xPub, and **paste the text**.
Match the type: `zpub` = Native SegWit (bip84), `ypub` = wrapped (bip49), `xpub` = legacy
(bip44). An xpub is **public** (it can watch but not spend), so it is safe to copy, you
do not need the QR at all. **Trezor Suite** is for use *with* a Trezor device and does not
import an external xpub as watch-only; use Sparrow for that.

> **QR caveat:** the QR is now a theme-independent black/white code with a proper quiet
> zone, and it round-trips through the tool's own decoder in `--selftest`. To scan it you
> need a **256-colour terminal** (Tails' terminal qualifies) and a **large window**. If
> it still won't scan, just import the **text**, it is authoritative and the xpub is public.

---

## Backup: split & recover (Shamir)

```bash
# Split the seed into shares, any 2 of 3 rebuild it
python3 bip39gen.py --words 24 --split 2-of-3

# Rebuild the seed from shares (paste them, blank line to finish)
python3 bip39gen.py --recover
```

> **Shamir caveat:** this is a CUSTOM split over GF(256), **not SLIP-39**. No Trezor,
> Keystone, or other wallet can restore these shares. **Only this script's `--recover`
> reads them.** Keep a copy of `bip39gen.py` with your shares, and keep an ordinary
> written copy of the seed words too unless you fully accept that dependency.

---

## Verify an existing written backup (no funds risk)

```bash
# Check words are valid + show a non-secret fingerprint to compare two copies
python3 bip39gen.py --mnemonic "word1 word2 ... word24" --fingerprint
```

---

## Coin-flip convention

Heads = 1, Tails = 0 (or type `1`/`0`). Flip a **real** coin; the tool tells you how
many flips it needs and shows a running tally + a quality check.
