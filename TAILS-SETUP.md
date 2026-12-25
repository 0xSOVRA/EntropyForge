# Running this in Tails, step by step

This is the safest practical way to generate a seed or passphrase: on **Tails**, a
Linux system that boots from a USB, runs entirely in RAM, touches nothing on the
computer’s disk, and forgets everything when you shut down. Follow it in order.

> **This is the exact setup I use to secure my own crypto assets.** It's what I
> trust for real funds, but verify everything yourself (hashes + `--selftest`) before
> you trust it with yours.

> **Why Tails?** A normal computer, even with Wi-Fi off, can leave traces on disk,
> and any malware already on it can steal your secret. Tails writes nothing to the
> internal disk and wipes its memory on shutdown, so there’s nothing left to leak.

---

## What you need

- **A computer** you can boot from USB (any laptop/PC, or a Mac).
- **USB stick #1**, at least 8 GB, this becomes your Tails stick.
- **USB stick #2**, any size, to carry the two program files.
- **Pen + paper** (or a metal backup plate) to write the result.

---

## Step 1: Make the Tails USB (on a computer you trust)

1. Go to **https://tails.net** -> click **Install Tails**.
2. Pick your system (Windows / Mac / Linux) and **follow their guided installer**.
   It walks you through downloading Tails, **verifying it’s genuine** (do not skip
   this, the site checks it for you), and writing it to **USB stick #1**.
3. When it finishes, you have a bootable Tails USB. Keep it.

*(This is a one-time job. Once made, you reuse the Tails USB forever.)*

---

## Step 2: Put the program on USB stick #2

On your normal computer, copy just these two files onto **USB stick #2**:

- `bip39gen.py`
- `english.txt`

These are **not secret** (the tool + the public wordlist), so this is safe. Do **not**
copy any seed or passphrase, you haven’t made one yet, and you never save one to USB.

---

## Step 3: Boot the computer into Tails

Plug in **USB stick #1 (Tails)** and turn the computer on into its boot menu:

- **Mac:** shut down, then power on **holding the `Option` (⌥) key**. Choose the
  drive named **EFI Boot** / **Tails**.
- **Windows PC:** power on and tap the boot-menu key repeatedly, usually **F12**,
  **F2**, **Esc**, or **Del** (it flashes on screen at startup). Choose the USB stick.

At the **Tails Welcome Screen**:
- **Do NOT set up Persistent Storage.** (We want it to forget everything.)
- Leave settings default, then click **Start Tails**.

---

## Step 4: Stay OFFLINE

When Tails asks about network, **do not connect** to Wi-Fi or plug in ethernet.
No network = nothing can ever be sent out. This is the whole point.

---

## Step 5: Load the program and verify it

1. Plug in **USB stick #2**. A file manager may pop up, that’s fine, it just mounts it.
2. Open **Terminal** (Applications menu -> search “Terminal”).
3. Jump to the folder (this finds it automatically):
   ```bash
   cd "$(dirname "$(find / -iname bip39gen.py 2>/dev/null | head -1)")"
   ```
4. Confirm the files are there:
   ```bash
   ls
   ```
   You should see `bip39gen.py` and `english.txt`.
5. **Check the file is the genuine, untampered version** (prints `bip39gen.py: OK`):
   ```bash
   echo "5a52e0a86005d461c518b6c0434c8b24eebf74c22468929137c353558f40e552  bip39gen.py" | sha256sum -c
   ```
   > If it says `FAILED`, **STOP**, do not use the file.
6. **Prove the code works** (prints `SELFTEST PASSED`):
   ```bash
   python3 bip39gen.py --selftest
   ```

---

## Step 6: Generate

Pick one. Secrets print MASKED by default, hold SPACE to reveal, release to hide; press R to keep shown, Enter to wipe. Use `--show` to print in the clear.

```bash
# 24-word seed from YOUR dice (the device RNG is always mixed in)
python3 bip39gen.py --words 24 --dice

# 12-word passphrase from coin flips
python3 bip39gen.py --passphrase-words 12 --coins

# 50-character passphrase for a TREZOR (its field is max 50 chars)
python3 bip39gen.py --passphrase-chars 50 --coins
```

Full command list: **START-COMMANDS.md**.

---

## Step 7: Save it the right way, then shut down

1. **Write the words/passphrase on paper or metal, by hand.** Double-check each one
   against the screen.
2. **Never** screenshot, copy/paste, photograph, or save it to a file or the USB.
3. **Shut down Tails** (top-right menu -> power icon -> Shut down). This **wipes the
   memory**, do this *before* removing the USBs.
4. Remove both USB sticks.

Nothing you made is on the computer or the USBs. The only copy is the paper in your hand.

---

## The golden rules

- **Offline, always.** Never connect Tails to a network.
- **No Persistent Storage.** Let Tails forget everything.
- **Verify every time**, the hash check (`OK`) and `--selftest` (`PASSED`).
- **Alone and unwatched**, no phones, cameras, or people able to see the screen.
- **Paper only.** The secret never touches anything digital.
- **Shut down to wipe**, then remove the USBs.
- **Store backups apart**, keep a passphrase in a different place from the seed.

---

## If something acts weird (from real experience)

| Problem | Fix |
|---|---|
| `bash: python: command not found` | Use `python3` (Tails uses `python3`). |
| `No such file or directory` | You’re in the wrong folder, re-run the Step 5.3 command. |
| `unrecognized arguments` | You dropped the dashes, it’s `--selftest`, `--words`, etc. |
| `ls` shows `total 0` (USB dropped out) | Copy the folder into RAM and run from there: `cp -r "$(dirname "$(find / -iname bip39gen.py 2>/dev/null \| head -1)")" /home/amnesia/ ; cd /home/amnesia/EntropyForge` then repeat Step 5. |
| `REFUSING: ... appears to be online` | Good, it’s protecting you. Make sure networking is OFF. |
