# Changelog

All notable changes to this project. Format based on
[Keep a Changelog](https://keepachangelog.com/); versioning is semantic.

Every release is verified by `python3 bip39gen.py --selftest` against the official
BIP39 / BIP32 / BIP84 / BIP86 test vectors, and by the recorded SHA-256 in `bip39gen.sha256`.

---

## [1.6.5], 2026-12-25

### Security
- **A planted module next to the script can no longer run inside it.** Python puts the
  script's own folder first on the import path, so a `secrets.py`, `hashlib.py` or
  sourceless `.pyc` dropped beside `bip39gen.py` replaced the real standard-library
  module, while `--verify-self` (which hashes only `bip39gen.py`) still reported MATCH.
  This affected direct runs as well as the menu. Both scripts now drop their own folder
  from the import path before importing anything, the menu loads `bip39gen.py` by its
  exact path, and the launchers start Python with `-I` (isolated mode). Re-tested with
  5 planted `.py` and 1 planted `.pyc` module: none loaded.
- **The masked seed no longer stays on screen on Windows.** The hold-to-reveal display
  and the closing wipe use ANSI escape codes, which a Windows 10 console ignores unless
  virtual-terminal mode is on, and Python never turns it on. In a console opened like
  `start-windows.bat`, the seed stayed visible after SPACE was released and after the
  tool printed "screen wiped". The display now switches ANSI on through the Windows
  console API (the original mode is restored on exit); if it cannot, the secret is
  printed plainly with a note to close the window. `--qr` uses the same switch.
- **`--recover` now has the air-gap guard** that every other secret-handling path
  already had. It rebuilt and showed a full seed on an online machine without asking.

### Fixed
- **Shares from two different splits were silently combined into a wrong seed.** Any
  set of shares rebuilds some entropy, and any entropy encodes to a checksum-valid
  mnemonic, so the "shares did not reconstruct a valid seed" check could never trigger.
  Measured: mixing one share each from two 2-of-3 splits produced a wrong, valid-looking
  seed in 4000 of 4000 trials. Now: shares whose threshold, share count or length differ
  are rejected as they are typed; if more shares than the threshold are entered, each
  extra one is cross-checked against the rest and a mismatch aborts; `--split` prints a
  fingerprint (computed without the passphrase) and `--recover` prints the same value,
  so a recovery from exactly the threshold can be compared by hand.
- **A mistyped share no longer crashes `--recover`.** It used to stop with a traceback,
  discarding the shares already entered. Bad, duplicate and too-short shares are now
  rejected on their own line and the prompt continues.
- **Raw dice false aborts halved.** The streak and repeated-block limits were tuned for
  six faces but also applied to raw dice, which are judged over four. Fair raw-dice
  input now aborts about 0.11% of the time, the same as whitened dice (the remaining
  cause is the deliberate p = 0.001 chi-square check).
- **IPv6-only networks are now detected** by the air-gap check (it probed IPv4 only).
- **`--verify-self`** accepts an upper-case hash in `bip39gen.sha256` (what Windows
  `Get-FileHash` prints) and no longer crashes on an empty sidecar.

### Added
- Self-test coverage: import-path guard, four-face streak limits, the share cross-check,
  and rejection of mistyped and too-short shares. Each was shown to fail the self-test
  when the guard is removed.

### Notes
- The entropy pipeline (CSPRNG XOR physical) and all key/address math are unchanged. The
  share format is unchanged, so existing shares still recover.

---

## [1.6.4], 2026-12-23

### Fixed
- **`--raw-dice` no longer aborts on fair rolls.** The raw-dice prompt asks for "accepted
  rolls (1-4)", but the quality check judged the input as a six-sided die. Anyone who
  entered only 1-4 (re-rolling 5 and 6 at the table, as instructed) always hit a
  chi-square FAIL because 5 and 6 "never appeared", so raw-dice generation was impossible
  without `--force`. The check now looks only at the accepted 1-4 rolls and uses
  four-face statistics (expected count n/4; chi-square cutoffs for 3 degrees of freedom,
  WARN above 9.8 and FAIL above 16.3). Rigged input is still caught, and the whitened
  `--dice` check is unchanged. Same fix as in Monero Entropy Forge.
- **The self-test can no longer fail by chance.** One check fed 300 fresh random rolls to
  the dice-quality detector and required no FAIL. A fair die trips that FAIL about 0.1% of
  the time, so roughly one run in 900 stopped with "SELFTEST FAILED" before generating.
  The check now uses fixed rolls derived from a constant hash.

### Security
- **The menu can no longer be tricked into running planted bytecode.** `menu.py` imports
  `bip39gen`, and Python runs any cached `__pycache__/bip39gen.*.pyc` whose header matches
  the source file's timestamp and size, even one planted by someone with write access to
  the folder (for example the USB stick). `--verify-self` hashes the `.py` source, so it
  would still report MATCH while different code ran; `python -B` does not prevent this.
  The menu now disables bytecode writes and points the cache at an empty, random location,
  so it always compiles the verified source and leaves nothing on disk. Running
  `bip39gen.py` directly was never affected.

### Changed
- `start-mac.command` is now stored as executable in git, so double-clicking it works on
  a fresh clone without `chmod +x`.
- `.gitignore` now excludes `.claude/settings.local.json` (machine-specific tool settings).
- `LICENSE` copyright holder is now 0xSOVRA, matching the commit identity.

### Added
- Self-test coverage for the raw-dice check: fair 1-4 input must pass, and a two-face or
  periodic input must FAIL.

### Notes
- The entropy pipeline (CSPRNG XOR physical) and all key/address math are unchanged. The
  script hash changed, so `bip39gen.sha256` and every document quoting it were updated.

---

## [1.6.3], 2026-09-16

### Security
- **The wordlist is now verified against the official BIP39 hash.** Previously only
  *structural* checks ran (2048 sorted unique lowercase words with unique 4-letter
  prefixes), which a tampered `english.txt` with one word swapped for another valid word
  passes, silently corrupting any seed that uses that word position, while `--selftest`
  still said "PASSED". `--verify-self` covers `bip39gen.py` but nothing covered the
  wordlist. `load_wordlist` now also computes the list's content SHA-256 (line-ending
  independent) and refuses a mismatch unless `--force` is given (for a deliberate custom
  list). This closes a tampered-dependency vector.

---

## [1.6.2], 2026-09-16

### Fixed
- **QR rendering rewritten so it can actually be scanned.** The old `--qr` output relied
  on the terminal's colours (dark modules = spaces, light = blocks), so it was correct
  only on a dark-background terminal and inverted on a light one, and its quiet zone was
  inconsistent (the top border was blank while the sides/bottom were filled), which is
  why it wouldn't scan. It now draws with **explicit black/white colours** (theme-
  independent: a dark module is always black, a light module always white) and a proper
  **4-module quiet zone**, using half-block characters for square modules. Needs a
  256-colour terminal and a reasonably large window. The QR *data* was always correct
  (proven by the `--selftest` decoder); this fixes the *rendering*.
- Docs now note that an xpub is public, so watch-only import can always use the **text**
  (Sparrow / Electrum / BlueWallet), and that Trezor Suite does not import an external
  xpub as watch-only.

---

## [1.6.1], 2026-09-16

### Fixed
- **Deriving addresses from a provided seed no longer re-displays that seed.** When you
  pass `--mnemonic` (e.g. menu "Show addresses"), the tool used to re-show the words you
  just typed, running the full masked hold-to-reveal + screen-wipe on them, which was
  confusing and buried the addresses you actually asked for. It now just prints
  "✓ Valid N-word mnemonic" and goes straight to the addresses / xpub / fingerprint.
  Generation still shows the new seed; `--show-seed` still prints the seed on request.
- **Menu "Show addresses" / "Show xpub" now ask for the BIP39 passphrase (25th word).**
  Without it, a passphrase-protected wallet derives entirely different addresses, so a
  user would see addresses that don't match theirs and wrongly conclude the seed or tool
  was broken. The menu now prompts for the optional passphrase (blank = none) and passes
  it through, so the derivation matches the real wallet. (Menu-only fix; the CLI already
  had `--passphrase`.)

### Changed
- **Shamir shares and recovered mnemonics are now masked like any other secret.**
  `--split` shares are seed-equivalent (any T rebuild it) and `--recover` output is the
  seed itself; both used to print in the clear. They now use the same masked
  hold-SPACE-to-reveal display (plain when piped or with `--show`).
- **`--split` now warns that the BIP39 passphrase is not in the shares.** The shares
  rebuild the seed words only; if the wallet uses a 25th-word passphrase it must be
  stored separately, or the shares alone will not recover the funds.

### Changed (docs)
- README "Known limitations" for `--qr` now matches the code: every rendered QR is
  round-tripped through the tool's own decoder in `--selftest` (it is spec-verified, just
  not tested against a physical phone/wallet scanner).

---

## [1.6.0], 2026-09-16

### Added
- **Masked secret display with hold-to-reveal.** On an interactive terminal a generated
  seed or passphrase now prints **masked** by default; **hold SPACE to reveal**, release
  to re-hide (a terminal cannot see key-release, so this is inferred from keyboard
  auto-repeat). Press **R** to latch a steady reveal, Enter/Q to wipe the screen. It
  falls back to plain output when piped, when `--show` is given, or if the terminal
  cannot support raw input, so a seed is **never** left unreadable.
- **Prominent Tails recommendation in the menu.** `menu.py` now opens with a clear
  offline/Tails safety notice before anything else, and every screen reminds you secrets
  are masked.

### Changed
- **`--hide` replaced by `--show`.** Masking is now the default (it was opt-in via
  `--hide`, which revealed on Enter then wiped). `--show` opts out and prints in the
  clear. An old `--hide` command now errors; drop it (masking is already the default) or
  use `--show` for the old plain behaviour.

### Notes
- Purely a display/UX change: no secret is written to disk or sent anywhere (leak trace
  still 0 writes / 0 bytes), the air-gap guard still fires on every seed-touching path,
  and the entropy pipeline is untouched. Both passphrase styles (word and character) were
  re-audited for uniformity (no modulo bias; 2048 = 2^11 and 32 = 2^5 are exact) and
  absolute floors.

---

## [1.5.0], 2026-09-16

### Security (hardening from a deep RNG/key-generation audit)
- **Device-RNG health self-test (NIST SP 800-90B style).** Before producing any
  secret, the tool now runs a Repetition Count Test, Adaptive Proportion Test,
  monobit, and byte-diversity check on a fresh `os.urandom` sample and **aborts** if
  the source looks stuck, constant, patterned, or grossly biased, the same startup
  RNG self-test a hardware wallet does. Previously a broken `os.urandom` (e.g. stuck
  at zero, or a short repeating pattern) would have produced a catastrophically weak
  seed **silently** (the "Milk Sad" weak-entropy failure class). Gated at the two
  points the device RNG feeds a secret: `collect_bits` and `shamir_split`. Cutoffs are
  set so a healthy CSPRNG never false-positives (verified over thousands of samples).
- **BIP32 invalid-key handling.** `bip32_master` and `bip32_ckd` now reject
  `parse256(IL) >= n` and a zero child key (both < 2^-127 probability) instead of
  silently emitting a wrong/zero key, matching the BIP32 spec and hardware-wallet
  behaviour.
- **Private-key range guard.** `_priv_to_pub` rejects any scalar not in `0 < k < n`
  rather than crashing or producing garbage.
- **Single-source warning (Coldcard 2026 lesson).** When generating from the device RNG
  alone (`--force`, no dice/coins), the tool now prints a loud warning: no statistical
  test, including the new health test, can detect a random-looking but low-entropy RNG,
  which is exactly how the 2026 Coldcard build bug shipped 40-72-bit seeds undetected for
  five years. The structural defense is the tool's default: an independent physical source
  XORed in, which makes a weak device RNG irrelevant (Coldcard's own advisory confirmed
  dice-based seeds were never at risk). THREAT-MODEL.md documents this comparison.

### Changed
- **Interactive menu (`menu.py`) now exposes every function.** It was stale (seed +
  passphrase + verify + recover only). It now covers: address derivation with type
  choice (legacy / wrapped / native / **taproot**) and **mainnet or testnet**, account
  **xpub + QR** export, the **`--last-word` / `--complete`** recovery helpers, and
  **Shamir split**. All twelve options were tested end-to-end.

### Removed
- **`--mix` flag** (dead code). It had been a no-op since the device RNG became always-on;
  keeping it risked a user thinking it strengthened the seed. An old `--mix` command now
  gives a clear "unrecognized argument" error; the behaviour it implied is already the
  default.

### Notes
- The entropy pipeline (CSPRNG XOR physical) and all address/vector math are unchanged;
  these are added guards, verified to cause zero false rejections across the official
  vectors and 120+ real derivations. `--selftest` now also covers all three. A full
  dead-code / unused-import / unreachable-branch scan came back clean otherwise.

---

## [1.4.0], 2026-09-15

### Added
- **Seed recovery helpers.** `--last-word "w1 .. w23"` lists every valid final word
  for the first 11/14/17/20/23 words (128 for a 12-word seed, ..., 8 for 24).
  `--complete "w1 ? .. wN"` tries all 2048 words in a `?` slot and returns the ones
  that make the BIP39 checksum valid, the direct fix for a single mis-transcribed
  word (the "chaos"/"choos" case).
- **Taproot (BIP86).** `--type bip86` derives key-path P2TR `bc1p...` addresses
  (bech32m, witness v1), verified against the official BIP86 test vectors. `--type all`
  now includes taproot.
- **Testnet.** `--testnet` derives testnet addresses/keys (`tb1...`, coin_type 1',
  testnet version bytes, `tpub`/`vpub`) so the whole flow can be rehearsed with zero
  risk before touching real funds.
- **Bring-your-own-entropy.** `--entropy HEX` builds the mnemonic from exactly the hex
  entropy you supply (used verbatim, not mixed with the device RNG), for reproducing
  or cross-checking a seed. Length-validated to 128/160/192/224/256 bits.
- **QR self-decode.** A pure-Python QR decoder now round-trips every rendered QR inside
  `--selftest`, validating the encoder end-to-end (not just its Reed-Solomon vectors).

### Fixed
- **QR capacity boundary.** The encoder reserved 2 codewords for the byte-mode header
  but the header needs 3 (mode 4 bits + length 16 bits = 20 bits). A maximally-sized
  string for a given QR version silently truncated. Found by the new round-trip
  self-test; xpubs (111 chars) never hit a boundary so it had gone unnoticed.

### Security
- All new secret-handling paths (`--last-word`, `--complete`, `--entropy`) enforce the
  same air-gap guard as `--mnemonic`. The entropy pipeline (CSPRNG XOR physical) is
  unchanged.

---

## [1.3.5], 2026-09-01

### Security
- **Entropy floors are now ABSOLUTE, `--force` can no longer lower them.** Previously
  `--force` overrode the passphrase floors, so `--passphrase-words 1 --force` produced a
  **single word (~11 bits, 2048 candidates)** and `--passphrase-chars 1 --force` produced
  **one character (~5 bits)**. Both were labelled "(weak)" and emitted anyway. This
  matters because a BIP39 passphrase is protected only by PBKDF2-HMAC-SHA512 at 2048
  iterations, which is cheap to brute-force, so such a passphrase is trivially crackable.
  The floors (9 words / 20 chars) are now enforced unconditionally. Verified by sweeping
  every flag combination: the weakest secret the tool can now be made to emit is
  **99 bits**.
- `--force` keeps its other roles (overriding a dice/coin quality FAIL, and the
  two-source requirement); neither can weaken the output, because the device RNG is
  always XOR-mixed in.

### Fixed
- **Malformed input is now rejected cleanly instead of crashing.** Six input-validation
  gaps found by fuzzing were closed. None could expose a secret, write to disk, or reach
  the network; each produced a raw Python traceback or silently accepted a nonsensical
  value.
  - An empty or whitespace-only `--mnemonic ""` raised `ValueError` from the bit
    arithmetic. `verify_mnemonic()` now rejects any non-BIP39 word count
    (12/15/18/21/24) up front.
  - A non-UTF-8 `--wordlist` file raised `UnicodeDecodeError`; `load_wordlist()` now
    catches it and reports the normal "Cannot read wordlist" message.
  - `--split 5-of-3` (threshold above shares) raised `ValueError` from `shamir_split`
    **after the mnemonic had already been printed**. Split specs are now parsed and
    bounds-checked by `_parse_split()` before any secret is generated.
  - `--account 2147483648` raised `OverflowError` deep in BIP32 derivation; the account
    index is now bounds-checked against the hardened range (0 .. 2^31-1).
  - `--account -1` silently produced a valid-looking address at the impossible path
    `m/84'/0'/-1'/0/0`; negative indices are now refused.
  - `--addresses -5` silently produced nothing instead of erroring.
- **Self-test could silently pass a failed check.** The XOR length-mismatch test called
  `req(False, ...)` inside a `try` whose `except SystemExit` then swallowed the very
  failure it raised. The outcome is now recorded in a flag and asserted outside the
  `try`.

### Added
- Self-test coverage for the above: malformed mnemonic lengths must be rejected rather
  than crash, and `--split` specs must parse correctly and refuse invalid ones.

---

## [1.3.4], 2026-08-10

### Changed
- Documentation cleanup: removed decorative emoji and status icons, replaced
  comma-spliced headings with plain ones, and swapped symbols for words. No content or
  warnings were removed.
- The module docstring's numbered feature list was replaced with a KNOWN LIMITATIONS
  block (custom Shamir format, un-scan-tested QR, from-scratch crypto), and the dangling
  numbered markers were removed from code comments. No logic changed.

---

## [1.3.3], 2026-08-10

### Added
- **Known limitations documented.** README, THREAT-MODEL, and START-COMMANDS now state
  plainly that the Shamir split is a custom GF(256) format (**not SLIP-39**, recoverable
  only by this script), that the QR output is verified against the QR spec's
  error-correction vectors but **not scan-tested**, and that this code is young compared
  with established libraries.
- **The tool warns at the moment it matters.** `--split` now prints that no wallet can
  restore its shares and that you should keep `bip39gen.py` with them; `--qr` now prints
  that the code has not been scan-tested and the printed text is authoritative.
- **Cross-verification guidance.** Before funding anything, enter the mnemonic into an
  independent implementation offline and confirm the addresses match.

---

## [1.3.2], 2026-08-10

### Security
- **The device RNG is now drawn BEFORE your physical entropy is entered.** Previously
  the OS draw happened last, after your dice or coin results were already in memory. A
  backdoored kernel RNG could in principle read those bits and return
  `your_bits XOR chosen_value`, making the XOR result entirely attacker-chosen. Drawing
  the OS bits first forces the RNG to commit before your rolls exist, removing that
  adaptivity. (A fully compromised OS can still read the finished secret from memory,
  which is why offline Tails remains the real mitigation.)
- **XOR mixing now fails closed on a length mismatch.** `zip()` would silently truncate
  to the shorter operand, which would quietly shorten the entropy. Mismatched lengths now
  abort, and `collect_bits()` additionally verifies the final bit count.

### Added
- Self-test now locks in both properties: XOR must reject a length mismatch, and the
  device RNG must be called before any physical source.

---

## [1.3.1], 2026-08-05

### Fixed
- **`python -O` could silently disable the self-test.** The self-test was built from
  `assert` statements, which `-O` strips, so `-O` would print `SELFTEST PASSED` even with
  a corrupted vector. The checks are now explicit `raise SystemExit`, which `-O` cannot
  remove: verification can no longer be turned off.
- **`--mnemonic` skipped the air-gap guard.** Deriving from an existing mnemonic now
  refuses to run on a networked machine (unless `--online-ack`), like seed and passphrase
  generation. (That mnemonic is also visible in argv/shell history, so use it offline.)

### Changed
- **`--selftest` fails loudly on a tampered wordlist.** If `english.txt` is present but
  invalid (miscounted, duplicated, unsorted, non-lowercase), `--selftest` now aborts
  instead of silently falling back to algorithm-only mode. An absent file still runs the
  algorithm-only test.

---

## [1.3.0], 2026-08-05

### Added
- **Never a single source.** Seeds and passphrases now require **at least 2 independent
  entropy sources**: the device RNG is always XOR-mixed in, and you must supply at
  least one physical source (`--dice` / `--coins`). Single-source generation is
  refused unless `--force` is given.
- **Entropy floors** enforced: seed at least 128 bits (12 words), word passphrase at least 99 bits
  (9 words), character passphrase at least 100 bits (20 chars). `--force` overrides the
  passphrase floors.

### Changed
- `--mix` is now a no-op (the device RNG is always mixed in); kept for compatibility.

---

## [1.2.0], 2026-08-05

### Added
- **Passphrases from dice** (previously coins only), both word- and character-based.
- **Character passphrase** (`--passphrase-chars`) from a 32-symbol unambiguous
  alphabet (no `0/O/1/I/l`), ideal for a Trezor's 50-character field.
- **Multi-source XOR** for any combination of `--dice` / `--coins`.
- **`--hide`**, reveal the secret only on keypress, then wipe the screen (honestly
  labeled: helps against shoulder-surfing/scrollback, not screen-capture malware).
- Loud offline/Tails warning printed before every generation.

---

## [1.1.0], 2026-08-04

### Added
- **Coin-flip entropy** for seeds and passphrases (heads=1, tails=0).
- **Dice/coin quality checks**, flag gross bias, long runs, and patterns (abortable).
- **Min-entropy report** (conservative NIST-style) with a live tally while rolling.

---

## [1.0.0], 2026-08-03

### Added
- Offline **BIP39 mnemonic generation** (12/15/18/21/24 words) from the OS CSPRNG or
  your own dice rolls.
- **Address derivation** (BIP44/49/84) with runtime round-trip verification.
- **Account xpub/ypub/zpub export** plus a built-in **QR code** for watch-only wallets.
- **Shamir backup**, split the seed into shares and recover from any threshold.
- **Backup fingerprint** to compare two backups without exposing the secret.
- **`--verify-self`** integrity check against a recorded SHA-256.
- **`--selftest`**, validates the whole pipeline against official BIP39/BIP32/BIP84
  test vectors before any secret is produced.
- Standard-library only; no network, no disk writes, output to screen only.
