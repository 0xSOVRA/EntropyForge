# Threat Model

What this tool protects against, and what it does not. Read this before trusting it
with real funds.

This tool only **generates** a seed or passphrase. It is not a signing device and it
stores nothing on a chip. That single fact is why the well-known hardware-wallet attacks
apply very differently here.

## Attack classes

| Attack | Applies here? | Why / mitigation |
|---|---|---|
| Malicious signing firmware (e.g. Dark Skippy) | No | This tool never signs transactions, so there are no signatures a leaked seed could hide in. |
| Physical chip extraction / side channels | No | No secure element holds your seed. After Tails shuts down, the only copy is your paper. |
| Weak RNG / low entropy (e.g. Milk Sad) | Defended | CSPRNG plus your dice/coins, always XOR-mixed (at least two independent sources), enforced entropy floors, quality checks, and a NIST SP 800-90B device-RNG health self-test that aborts on a stuck/broken source. |
| Software RNG silently weak but random-looking (e.g. **Coldcard 2026**: a build bug fell back to a weak PRNG, collapsing seeds to 40-72 bits, valid checksum, no visible symptom, undetected 5 years) | Defended by design | **No statistical test can detect a random-looking low-entropy RNG**, the health test cannot catch this, and neither could any wallet. The real defense is structural: this tool **requires** an independent physical source (`--dice`/`--coins`) XORed in by default, so a weak device RNG cannot lower the seed's entropy. Coldcard's own advisory confirmed seeds made with ≥50 dice rolls were never at risk. Only single-source `--force` (device RNG alone) carries this exposure, and it warns loudly. |
| Data exfiltration by the tool itself | Defended | No network sends, no disk writes, standard library only. Proven by static analysis and runtime tracing (see AUDIT.md). |
| Compromised machine at generation time | Partly, external | Malware on the OS can capture the secret as it appears. Mitigation: generate on Tails, offline, no persistent storage (see TAILS-SETUP.md). |
| Tampered tool or fake Tails | External | The equivalent of a counterfeit device. Mitigation: the SHA-256 check, `--verify-self`, `--selftest`, and verifying the Tails download. |
| The wallet you later load the seed into | External | To spend, you import the seed into a signing device, and that device is where firmware attacks actually live. No generator can protect that step. |

## What the tool guarantees

1. **Never a single source.** Every secret is XOR-mixed from at least two independent
   entropy sources: the device RNG (always) plus a physical source you provide
   (`--dice` and/or `--coins`). The result is strong if any one source is good.
2. **Enforced floors.** Seed at least 128 bits, word passphrase at least 99 bits,
   character passphrase at least 100 bits. These are **absolute**, `--force` does not
   lower them: the weakest secret the tool can be made to emit is 99 bits.
3. **No data leaves the script.** Output goes to the screen only. No file writes, no
   network transmission, standard library only.
4. **Verified before use.** `--selftest` checks the whole pipeline against the official
   BIP39 / BIP32 / BIP84 test vectors before any secret is produced.

## What the tool cannot do

- It cannot protect a **compromised machine**. Use a clean, offline OS (Tails).
- It cannot stop **screen-capture malware**. Nothing a terminal program prints can. A
  clean offline OS is the only real defense.
- It cannot protect the seed once it is **loaded into a spending device**. That is a
  separate trust decision about that device.

## Known limitations (see README for the full text)

- **Shamir shares are a custom format, not SLIP-39.** Only this script's `--recover`
  can restore them. No wallet can. Store `bip39gen.py` with your shares.
- **The QR output has not been scan-tested.** The math is verified against the QR
  spec's error-correction vectors; scan it and confirm before relying on it. The
  printed text is authoritative.
- **This code is young.** The crypto routines are written from scratch and match the
  official test vectors, but they lack the years of public adversarial review that
  established libraries have. Cross-verify your mnemonic against an independent
  implementation (offline Ian Coleman, Electrum, or a hardware wallet) and confirm the
  addresses match before funding anything.

## The structural defense

No single seed or device is immune to everything. To make any single compromise
survivable, use **2-of-3 multisig across different vendors**: a backdoored signer or a
single leaked seed cannot move funds on its own. A seed generated with this tool can be
one key in that multisig, which is the strongest way to neutralise the whole class of
single-point attacks.

## Bottom line

Using this tool does not expose you to the signing-firmware or chip-extraction hacks
(it is a different kind of device), and it is hardened against weak entropy. The
remaining risk is the lifecycle around it: generate offline on a clean machine, back up
on paper or metal, and use the seed carefully in a genuine device, ideally inside
multisig.
