# Security Audit

This document records what was checked and **how to reproduce every check yourself**.
Nothing here is a claim you have to take on faith, each result comes from a command
you can run against `bip39gen.py`.

## Design principles (what the code is built to guarantee)

1. **No network.** The program never transmits data. The only network-capable call is
   an *offline* air-gap check that reads the routing table via a UDP `connect()` to
   reserved, non-routable addresses (`192.0.2.1`, TEST-NET-1, and `2001:db8::1`, the
   IPv6 documentation prefix), which sends **zero packets**.
2. **No disk writes.** Secrets are printed to the screen only. Every `open()` in the
   code is read-only (the wordlist, and the script itself for the integrity check).
3. **Standard library only.** No third-party packages, nothing fetched, nothing hidden.
4. **CSPRNG only, health-tested.** All randomness comes from Python's `secrets` (the OS
   CSPRNG); the insecure `random` module is never used. Before any secret is produced,
   the device RNG is run through a NIST SP 800-90B-style health self-test (Repetition
   Count, Adaptive Proportion, monobit, byte-diversity) and generation **aborts** if the
   source looks stuck, constant, patterned, or grossly biased, the weak-entropy failure
   that silently ruins seeds (cf. Milk Sad).
5. **Never a single source.** Entropy is XOR-mixed from at least 2 independent sources: the
   device RNG (always, and drawn **before** your dice/coins are entered so a backdoored
   RNG cannot adapt to them) + at least one physical source (`--dice`/`--coins`). XOR is
   full-strength if *any one* source is good.
6. **Enforced entropy floors.** Seed at least 128 bits, word passphrase at least 99 bits, character
   passphrase at least 100 bits. The floors are **absolute**: `--force` does not lower
   them, so no combination of flags can produce a brute-forceable secret.
7. **Verified correctness.** `--selftest` checks the whole pipeline against the official
   BIP39 / BIP32 / BIP84 test vectors before any secret is produced.

## Reproduce the audit

### 1. Integrity
```bash
echo "5a52e0a86005d461c518b6c0434c8b24eebf74c22468929137c353558f40e552  bip39gen.py" | sha256sum -c
python3 bip39gen.py --verify-self          # -> MATCH
python3 bip39gen.py --selftest             # -> SELFTEST PASSED
```

### 2. Static analysis
```bash
# network / exec / obfuscation / file-writes: expect ONLY the ctypes lines of
# _ansi_ok(), which switch on the Windows console's ANSI mode (GetConsoleMode /
# SetConsoleMode on kernel32), so the masked display and screen wipe work there
grep -nE "urllib|requests|http|subprocess|os\.system|eval\(|exec\(|base64|marshal|pickle|ctypes|socket\.(send|sendto)|open\([^)]*['\"][wax]" bip39gen.py
# every import must be stdlib
grep -nE "^import |^from " bip39gen.py
# randomness must be 'secrets', never the insecure 'random' module
grep -nE "\brandom\b|secrets\." bip39gen.py
```

### 3. Runtime leak trace (proves it at execution time)
Wrap `builtins.open` and `socket.socket` to record any file write or byte sent, then
run real generation. Result: **0 file writes, 0 bytes transmitted**; the only socket
call is the air-gap `connect()` (0 bytes). See the harness in the project history, or
trace with your own tooling (e.g. `strace -e trace=network,write`).

### 4. Ask an AI
Paste the whole `bip39gen.py` into any model and ask the questions in `README.md` ->
*Audit it yourself*.

## Results (from the checks above)

| Check | Result |
|---|---|
| Imports | all 8 top-level imports are Python stdlib (function-level ones too) |
| Network / exec / obfuscation / file-write scan | none found (only the Windows console `ctypes` call) |
| Planted module beside the script | ignored: the script's folder is removed from the import path |
| Randomness source | `secrets` only (CSPRNG), no `random` |
| Runtime file writes during generation | **NONE** |
| Runtime bytes transmitted | **0** (only a packet-free air-gap check) |
| Official BIP39/BIP32/BIP84 vectors | **PASS** |
| Multi-source XOR mixing | verified (sources are combined, not dropped) |
| Air-gap guard | refuses online generation unless `--online-ack` |

**Conclusion:** no data-exfiltration path exists in the script, confirmed by both
static analysis and runtime tracing. The airgapping check and the multi-source XOR
mixing work as designed.

## Honest scope

This audit covers the **script**. It cannot vouch for the **machine** you run it on:
malware on a compromised OS can capture anything on screen or in memory regardless of
how clean the code is. That is why the script prints nothing to disk, makes no network
calls, and why the recommended setup is **Tails, offline, no persistent storage**
(see `TAILS-SETUP.md`). Verify the hash and run `--selftest` on every use.
