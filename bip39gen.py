#!/usr/bin/env python3
"""
bip39gen.py, offline BIP39 mnemonic generator.

A small, local, air-gap-friendly stand-in for the seed-generation part of the
Ian Coleman BIP39 tool. Pure Python standard library only, no pip installs,
no network, nothing to trust but the code in front of you.

============================  READ BEFORE USING  ============================
 * RUN IT OFFLINE. Ideally on an air-gapped machine (Wi-Fi/ethernet off) that
   you will wipe afterward. Any malware present at generation time can steal
   the seed the instant it exists. A script on a normal, online Mac is fine
   for LEARNING or throwaway seeds; for real funds prefer a hardware wallet or
   a stateless air-gapped signer (e.g. SeedSigner).
 * ENTROPY IS EVERYTHING. Default source is the OS CSPRNG (`secrets`). If you
   don't want to trust it, use `--dice` and supply your own physical entropy;
   the rolls are SHA-256 "whitened" to remove bias (the SeedSigner method).
 * WORDLIST. You must supply the OFFICIAL BIP39 English wordlist as a file of
   2048 words, one per line (default: ./english.txt). Get it from a source you
   trust, e.g. your Trezor/Electrum install, or the BIP39 spec repo. The
   script structurally verifies it and self-tests against the official vectors.
=============================================================================

USAGE  (the device RNG is ALWAYS mixed in; you must add >=1 physical source)
  python3 bip39gen.py --selftest                 # verify the code (vectors + features)
  python3 bip39gen.py --words 24 --dice           # 24-word seed: dice XOR device RNG
  python3 bip39gen.py --words 24 --coins          # 24-word seed: coins XOR device RNG
  python3 bip39gen.py --words 24 --raw-dice       # dice mapped 1:1 to bits (5/6 discarded)
  python3 bip39gen.py --words 24 --dice --coins   # 3 sources: dice XOR coins XOR device RNG
  python3 bip39gen.py --passphrase-words 12 --coins   # 12-word passphrase from coins
  python3 bip39gen.py --passphrase-chars 50 --dice    # 50-char passphrase from dice (Trezor)
  python3 bip39gen.py --addresses 5 --type all    # derive addresses (bip44/49/84/86)
  python3 bip39gen.py --addresses 5 --type bip86  # taproot (bc1p...) addresses
  python3 bip39gen.py --addresses 5 --testnet     # testnet addresses (tb1...) for practice
  python3 bip39gen.py --xpub --qr                 # account xpub + QR for watch-only
  python3 bip39gen.py --split 2-of-3              # Shamir-split the seed into shares
  python3 bip39gen.py --recover                   # rebuild a seed from shares
  python3 bip39gen.py --mnemonic "..." --fingerprint   # verify a written backup
  python3 bip39gen.py --last-word "w1 .. w23"     # list valid final words for a partial seed
  python3 bip39gen.py --complete "w1 ? .. w24"    # find the word that fixes a bad checksum
  python3 bip39gen.py --entropy DEADBEEF...       # build a mnemonic from your own hex entropy
  python3 bip39gen.py --verify-self               # check the script is untampered

KNOWN LIMITATIONS
 * --split is a CUSTOM Shamir split over GF(256), not SLIP-39. No wallet can
   restore those shares; only this script's --recover reads them.
 * --qr renders a theme-independent black/white QR (proper quiet zone) that
   round-trips through the tool's own decoder in --selftest. It needs a 256-
   colour terminal and a large window to scan; the printed text is authoritative,
   and an xpub is public, so you can always just copy the text into a wallet.
 * The crypto here (secp256k1, RIPEMD-160, Base58Check, bech32) is implemented
   from scratch and matches the official test vectors, but it has not had the
   years of public review that established libraries have. Cross-check a
   generated mnemonic against an independent implementation before funding it.
"""

import os
import sys


# Import nothing from this script's own folder. Python puts that folder first on
# sys.path, so a planted secrets.py, hashlib.py or sourceless .pyc next to this
# file would replace the real standard-library module and could rig every
# "random" byte, while --verify-self (which hashes only this file) still said
# MATCH. Drop the folder before any other import. os and sys are loaded by the
# interpreter before this script starts, so they cannot be shadowed this way.
def _drop_own_folder_from_path():
    own = {os.path.normcase(os.path.realpath(d)) for d in
           (os.path.dirname(os.path.abspath(__file__)), os.path.dirname(os.path.realpath(__file__)))}
    sys.path[:] = [p for p in sys.path
                   if os.path.normcase(os.path.realpath(p or os.curdir)) not in own]


_drop_own_folder_from_path()

import argparse  # noqa: E402  (must come after the sys.path fix above)
import hashlib  # noqa: E402
import hmac  # noqa: E402
import secrets  # noqa: E402
import struct  # noqa: E402
import unicodedata  # noqa: E402

WORDS_TO_ENT_BITS = {12: 128, 15: 160, 18: 192, 21: 224, 24: 256}

# Official BIP39 test vector (Trezor), used by --selftest. Wordlist-independent
# for the seed check, so it validates PBKDF2 even without english.txt present.
_TV_MNEMONIC = " ".join(["abandon"] * 11 + ["about"])
_TV_PASSPHRASE = "TREZOR"
_TV_SEED_HEX = (
    "c55257c360c07c72029aebc1b53c05ed0362ada38ead3e3e9efa3708e5349553"
    "1f09a6987599d18264c1e1c92f2cf141630c7a3c4ab7c81b2f001698e7463b04"
)


# --------------------------------------------------------------------------- #
# Wordlist loading + authenticity checks
# --------------------------------------------------------------------------- #
# SHA-256 of the official BIP39 English wordlist's CONTENT ("\n".join(words), so
# it is independent of line endings / trailing whitespace). Structural checks
# alone (2048 sorted unique words, unique 4-letter prefixes) CANNOT tell the real
# list from a tampered one that swaps a word for another valid word, that would
# silently corrupt any mnemonic using that position. This exact hash is the fix.
_WORDLIST_SHA256 = "187db04a869dd9bc7be80d21a86497d692c0db6abd3aa8cb6be5d618ff757fae"


def load_wordlist(path, force=False):
    try:
        with open(path, encoding="utf-8") as fh:
            words = [w.strip() for w in fh if w.strip()]
    except (OSError, UnicodeDecodeError) as exc:
        sys.exit(f"Cannot read wordlist '{path}': {exc}")

    if len(words) != 2048:
        sys.exit(f"Wordlist must contain exactly 2048 words; found {len(words)}.")
    if any(not w.isalpha() or w != w.lower() for w in words):
        sys.exit("Wordlist has non-lowercase or non-alphabetic entries, not authentic.")
    if words != sorted(words):
        sys.exit("Wordlist is not alphabetically sorted, not the official BIP39 English list.")
    if len(set(words)) != 2048:
        sys.exit("Wordlist contains duplicates, not authentic.")
    if len({w[:4] for w in words}) != 2048:
        sys.exit("Wordlist 4-letter prefixes are not unique, not the official BIP39 English list.")
    # Content hash: catches a tampered-but-structurally-valid list. This is the
    # only tool file --verify-self does not cover, so verify it explicitly.
    digest = hashlib.sha256("\n".join(words).encode("utf-8")).hexdigest()
    if digest != _WORDLIST_SHA256 and not force:
        sys.exit("\nWORDLIST MISMATCH: this is NOT the official BIP39 English wordlist.\n"
                 f"  got content SHA-256:      {digest}\n"
                 f"  official (expected):      {_WORDLIST_SHA256}\n"
                 "It passed the structural checks but a word has been changed/substituted,\n"
                 "which would silently corrupt any seed using that word. Re-download the\n"
                 "official english.txt from a source you trust. Use --force ONLY if you are\n"
                 "deliberately using a different (non-official) wordlist and accept the risk.")
    return words


# --------------------------------------------------------------------------- #
# Core BIP39 algorithm
# --------------------------------------------------------------------------- #
def entropy_to_indices(entropy: bytes):
    """entropy bytes -> list of 11-bit word indices (with BIP39 checksum)."""
    ent_bits = len(entropy) * 8
    cs_bits = ent_bits // 32
    checksum = hashlib.sha256(entropy).digest()
    bits = "".join(f"{b:08b}" for b in entropy)
    bits += "".join(f"{b:08b}" for b in checksum)[:cs_bits]
    return [int(bits[i : i + 11], 2) for i in range(0, len(bits), 11)]


def entropy_to_mnemonic(entropy: bytes, words):
    return [words[i] for i in entropy_to_indices(entropy)]


def verify_mnemonic(mnemonic_words, words):
    """Round-trip: re-decode words and confirm the checksum is valid.

    Anything that is not a legal BIP39 length (12/15/18/21/24 words) is
    reported as invalid up front, so malformed input, an empty string, a
    dropped word, a duplicated line, is REJECTED rather than crashing on
    the bit arithmetic below.
    """
    if len(mnemonic_words) not in WORDS_TO_ENT_BITS:
        return False
    idx_map = {w: i for i, w in enumerate(words)}
    if any(w not in idx_map for w in mnemonic_words):
        return False
    bits = "".join(f"{idx_map[w]:011b}" for w in mnemonic_words)
    ent_bits = len(bits) * 32 // 33
    cs_bits = len(bits) - ent_bits
    ent = int(bits[:ent_bits], 2).to_bytes(ent_bits // 8, "big")
    expected = "".join(f"{b:08b}" for b in hashlib.sha256(ent).digest())[:cs_bits]
    return bits[ent_bits:] == expected


def mnemonic_to_entropy(mnemonic_words, words) -> bytes:
    """Recover the raw entropy bytes behind a valid mnemonic."""
    idx = {w: i for i, w in enumerate(words)}
    bits = "".join(f"{idx[w]:011b}" for w in mnemonic_words)
    ent_bits = len(bits) * 32 // 33
    return int(bits[:ent_bits], 2).to_bytes(ent_bits // 8, "big")


# --------------------------------------------------------------------------- #
# Recovery helpers: complete a mnemonic with one unknown/last word
# --------------------------------------------------------------------------- #
def complete_mnemonic(partial_words, words):
    """Given a mnemonic with exactly one '?' placeholder, return every wordlist
    word that makes the whole thing checksum-valid at that position.

    This is exactly the fix for a single mis-transcribed word: try all 2048
    candidates in the unknown slot, keep only the ones with a valid BIP39
    checksum. The checksum constrains the answer heavily, so the list is short.
    """
    if partial_words.count("?") != 1:
        return None
    i = partial_words.index("?")
    if len(partial_words) not in WORDS_TO_ENT_BITS:
        return None
    unknown = [w for w in partial_words if w != "?"]
    if any(w not in set(words) for w in unknown):
        return None                       # a KNOWN word is itself not in the list
    return [w for w in words if verify_mnemonic(partial_words[:i] + [w] + partial_words[i+1:], words)]


def last_words(prefix_words, words):
    """Given the first N-1 words of a 12/15/18/21/24-word mnemonic, return every
    valid final word. The last word is mostly checksum, so there are only
    2**(entropy_remainder) of them: 128 for 12 words, ..., 8 for 24 words."""
    n = len(prefix_words) + 1
    if n not in WORDS_TO_ENT_BITS:
        return None
    if any(w not in set(words) for w in prefix_words):
        return None
    return [w for w in words if verify_mnemonic(prefix_words + [w], words)]


def mnemonic_to_seed(mnemonic: str, passphrase: str = "") -> bytes:
    """BIP39 seed via PBKDF2-HMAC-SHA512, 2048 iterations."""
    m = unicodedata.normalize("NFKD", mnemonic).encode("utf-8")
    salt = unicodedata.normalize("NFKD", "mnemonic" + passphrase).encode("utf-8")
    return hashlib.pbkdf2_hmac("sha512", m, salt, 2048, dklen=64)


# --------------------------------------------------------------------------- #
# secp256k1 (minimal, affine)
# --------------------------------------------------------------------------- #
_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
_GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
_GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8
_G = (_GX, _GY)


def _ec_add(p, q):
    if p is None:
        return q
    if q is None:
        return p
    (x1, y1), (x2, y2) = p, q
    if x1 == x2 and (y1 + y2) % _P == 0:
        return None
    if p == q:
        m = (3 * x1 * x1) * pow(2 * y1, _P - 2, _P) % _P
    else:
        m = (y2 - y1) * pow(x2 - x1, _P - 2, _P) % _P
    x3 = (m * m - x1 - x2) % _P
    y3 = (m * (x1 - x3) - y1) % _P
    return (x3, y3)


def _ec_mul(k, p=_G):
    r = None
    while k:
        if k & 1:
            r = _ec_add(r, p)
        p = _ec_add(p, p)
        k >>= 1
    return r


def _priv_to_pub(k: int) -> bytes:
    """Compressed 33-byte public key for private scalar k (must be 0 < k < n)."""
    if not 0 < k < _N:
        raise ValueError("private key out of range (must be 0 < k < n)")
    x, y = _ec_mul(k)
    return (b"\x02" if y % 2 == 0 else b"\x03") + x.to_bytes(32, "big")


# --------------------------------------------------------------------------- #
# RIPEMD-160 (pure Python fallback) + HASH160
# --------------------------------------------------------------------------- #
def _rol(x, n):
    return ((x << n) | (x >> (32 - n))) & 0xFFFFFFFF


def _ripemd160(message: bytes) -> bytes:
    rl = [0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,
          7,4,13,1,10,6,15,3,12,0,9,5,2,14,11,8,
          3,10,14,4,9,15,8,1,2,7,0,6,13,11,5,12,
          1,9,11,10,0,8,12,4,13,3,7,15,14,5,6,2,
          4,0,5,9,7,12,2,10,14,1,3,8,11,6,15,13]
    rr = [5,14,7,0,9,2,11,4,13,6,15,8,1,10,3,12,
          6,11,3,7,0,13,5,10,14,15,8,12,4,9,1,2,
          15,5,1,3,7,14,6,9,11,8,12,2,10,0,4,13,
          8,6,4,1,3,11,15,0,5,12,2,13,9,7,10,14,
          12,15,10,4,1,5,8,7,6,2,13,14,0,3,9,11]
    sl = [11,14,15,12,5,8,7,9,11,13,14,15,6,7,9,8,
          7,6,8,13,11,9,7,15,7,12,15,9,11,7,13,12,
          11,13,6,7,14,9,13,15,14,8,13,6,5,12,7,5,
          11,12,14,15,14,15,9,8,9,14,5,6,8,6,5,12,
          9,15,5,11,6,8,13,12,5,12,13,14,11,8,5,6]
    sr = [8,9,9,11,13,15,15,5,7,7,8,11,14,14,12,6,
          9,13,15,7,12,8,9,11,7,7,12,7,6,15,13,11,
          9,7,15,11,8,6,6,14,12,13,5,14,13,13,7,5,
          15,5,8,11,14,14,6,14,6,9,12,9,12,5,15,8,
          8,5,12,9,12,5,14,6,8,13,6,5,15,13,11,11]
    kl = [0x00000000, 0x5A827999, 0x6ED9EBA1, 0x8F1BBCDC, 0xA953FD4E]
    kr = [0x50A28BE6, 0x5C4DD124, 0x6D703EF3, 0x7A6D76E9, 0x00000000]

    def f(j, x, y, z):
        if j < 16:
            return x ^ y ^ z
        if j < 32:
            return (x & y) | (~x & z)
        if j < 48:
            return (x | ~y) ^ z
        if j < 64:
            return (x & z) | (y & ~z)
        return x ^ (y | ~z)

    ml = (len(message) * 8) & 0xFFFFFFFFFFFFFFFF
    message = message + b"\x80"
    while len(message) % 64 != 56:
        message += b"\x00"
    message += struct.pack("<Q", ml)

    h0, h1, h2, h3, h4 = 0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0
    for off in range(0, len(message), 64):
        X = list(struct.unpack("<16I", message[off:off + 64]))
        al, bl, cl, dl, el = h0, h1, h2, h3, h4
        ar, br, cr, dr, er = h0, h1, h2, h3, h4
        for j in range(80):
            t = (al + f(j, bl, cl, dl) + X[rl[j]] + kl[j // 16]) & 0xFFFFFFFF
            t = (_rol(t, sl[j]) + el) & 0xFFFFFFFF
            al, bl, cl, dl, el = el, t, bl, _rol(cl, 10), dl
            t = (ar + f(79 - j, br, cr, dr) + X[rr[j]] + kr[j // 16]) & 0xFFFFFFFF
            t = (_rol(t, sr[j]) + er) & 0xFFFFFFFF
            ar, br, cr, dr, er = er, t, br, _rol(cr, 10), dr
        t = (h1 + cl + dr) & 0xFFFFFFFF
        h1 = (h2 + dl + er) & 0xFFFFFFFF
        h2 = (h3 + el + ar) & 0xFFFFFFFF
        h3 = (h4 + al + br) & 0xFFFFFFFF
        h4 = (h0 + bl + cr) & 0xFFFFFFFF
        h0 = t
    return struct.pack("<5I", h0, h1, h2, h3, h4)


def _hash160(data: bytes) -> bytes:
    sha = hashlib.sha256(data).digest()
    try:
        return hashlib.new("ripemd160", sha).digest()
    except (ValueError, TypeError):
        return _ripemd160(sha)


# --------------------------------------------------------------------------- #
# Base58Check + Bech32 + address encoders
# --------------------------------------------------------------------------- #
_B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def _b58encode(b: bytes) -> str:
    n = int.from_bytes(b, "big")
    out = ""
    while n > 0:
        n, r = divmod(n, 58)
        out = _B58[r] + out
    pad = len(b) - len(b.lstrip(b"\x00"))
    return _B58[0] * pad + out


def _base58check(payload: bytes) -> str:
    chk = hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4]
    return _b58encode(payload + chk)


_B32 = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"


def _bech32_polymod(values):
    gen = [0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3]
    chk = 1
    for v in values:
        top = chk >> 25
        chk = ((chk & 0x1FFFFFF) << 5) ^ v
        for i in range(5):
            chk ^= gen[i] if ((top >> i) & 1) else 0
    return chk


def _bech32_encode(hrp, data):
    exp = [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp]
    polymod = _bech32_polymod(exp + data + [0, 0, 0, 0, 0, 0]) ^ 1
    checksum = [(polymod >> 5 * (5 - i)) & 31 for i in range(6)]
    return hrp + "1" + "".join(_B32[d] for d in data + checksum)


def _convertbits(data, frombits, tobits, pad=True):
    acc = 0
    bits = 0
    ret = []
    maxv = (1 << tobits) - 1
    for value in data:
        acc = (acc << frombits) | value
        bits += frombits
        while bits >= tobits:
            bits -= tobits
            ret.append((acc >> bits) & maxv)
    if pad and bits:
        ret.append((acc << (tobits - bits)) & maxv)
    return ret


def _segwit_addr(hrp, witver, witprog):
    data = [witver] + _convertbits(list(witprog), 8, 5, True)
    return _bech32_encode(hrp, data)


# Per-network constants: address version bytes, bech32 HRP, WIF prefix, and the
# BIP44 coin_type (0 = Bitcoin mainnet, 1 = all testnets, per SLIP-0044).
NETWORKS = {
    "mainnet": {"p2pkh": 0x00, "p2sh": 0x05, "hrp": "bc", "wif": 0x80, "coin": 0},
    "testnet": {"p2pkh": 0x6F, "p2sh": 0xC4, "hrp": "tb", "wif": 0xEF, "coin": 1},
}


def p2pkh_address(pub: bytes, net: str = "mainnet") -> str:   # BIP44 legacy (1.../m...)
    return _base58check(bytes([NETWORKS[net]["p2pkh"]]) + _hash160(pub))


def p2sh_p2wpkh_address(pub: bytes, net: str = "mainnet") -> str:  # BIP49 (3.../2...)
    redeem = b"\x00\x14" + _hash160(pub)
    return _base58check(bytes([NETWORKS[net]["p2sh"]]) + _hash160(redeem))


def p2wpkh_address(pub: bytes, net: str = "mainnet") -> str:  # BIP84 native segwit (bc1q/tb1q)
    return _segwit_addr(NETWORKS[net]["hrp"], 0, _hash160(pub))


def wif(k: int, net: str = "mainnet") -> str:
    return _base58check(bytes([NETWORKS[net]["wif"]]) + k.to_bytes(32, "big") + b"\x01")


# --------------------------------------------------------------------------- #
# Taproot (BIP86 / BIP341): key-path-only P2TR, bech32m, witness v1 (bc1p/tb1p)
# --------------------------------------------------------------------------- #
def _tagged_hash(tag: str, msg: bytes) -> bytes:
    t = hashlib.sha256(tag.encode()).digest()
    return hashlib.sha256(t + t + msg).digest()


def _bech32m_encode(hrp: str, data) -> str:
    exp = [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp]
    polymod = _bech32_polymod(exp + data + [0, 0, 0, 0, 0, 0]) ^ 0x2BC830A3
    checksum = [(polymod >> 5 * (5 - i)) & 31 for i in range(6)]
    return hrp + "1" + "".join(_B32[d] for d in data + checksum)


def _taproot_output_key(internal_pub: bytes) -> bytes:
    """BIP86 key-path-only tweak: Q = lift_x(P) + int(H_TapTweak(P))*G, x-only."""
    x = int.from_bytes(internal_pub[1:], "big")
    y = pow((x * x * x + 7) % _P, (_P + 1) // 4, _P)     # lift_x -> even Y (BIP340)
    if y & 1:
        y = _P - y
    t = int.from_bytes(_tagged_hash("TapTweak", x.to_bytes(32, "big")), "big")
    if t >= _N:
        raise ValueError("invalid TapTweak scalar")
    qx, _qy = _ec_add((x, y), _ec_mul(t))
    return qx.to_bytes(32, "big")


def p2tr_address(pub: bytes, net: str = "mainnet") -> str:   # BIP86 taproot (bc1p/tb1p)
    out = _taproot_output_key(pub)
    return _bech32m_encode(NETWORKS[net]["hrp"], [1] + _convertbits(list(out), 8, 5, True))


# --------------------------------------------------------------------------- #
# BIP32 hierarchical-deterministic derivation
# --------------------------------------------------------------------------- #
def bip32_master(seed: bytes):
    I = hmac.new(b"Bitcoin seed", seed, hashlib.sha512).digest()
    k = int.from_bytes(I[:32], "big")
    # BIP32: if the master key is 0 or >= n it is INVALID (prob < 2^-127). Fail
    # closed rather than derive from a bad key, matching hardware-wallet behaviour.
    if k == 0 or k >= _N:
        raise ValueError("invalid BIP32 master key (IL == 0 or IL >= n), use a different seed")
    return k, I[32:]


def bip32_ckd(k: int, c: bytes, index: int):
    if index & 0x80000000:                       # hardened
        data = b"\x00" + k.to_bytes(32, "big") + index.to_bytes(4, "big")
    else:
        data = _priv_to_pub(k) + index.to_bytes(4, "big")
    I = hmac.new(c, data, hashlib.sha512).digest()
    IL = int.from_bytes(I[:32], "big")
    ki = (IL + k) % _N
    # BIP32: if parse256(IL) >= n or the child key is 0, this index is invalid and
    # the caller must skip to the next one. Both events have probability < 2^-127;
    # we fail closed with a clear error rather than emit a wrong/zero key.
    if IL >= _N or ki == 0:
        raise ValueError(f"invalid BIP32 child at index {index} (IL >= n or ki == 0); "
                         "per BIP32 use the next index")
    return ki, I[32:]


def derive_node(seed: bytes, path: str):
    """Return full HD node metadata at a path (needed to serialize xpub)."""
    k, c = bip32_master(seed)
    depth, parent_fp, child = 0, b"\x00\x00\x00\x00", 0
    for part in path.split("/"):
        if part in ("", "m"):
            continue
        hardened = part[-1] in "'hH"
        idx = int(part[:-1] if hardened else part) + (0x80000000 if hardened else 0)
        parent_fp = _hash160(_priv_to_pub(k))[:4]
        k, c = bip32_ckd(k, c, idx)
        depth += 1
        child = idx
    return {"k": k, "c": c, "depth": depth, "parent_fp": parent_fp, "child": child}


def derive_path(seed: bytes, path: str):
    """Return (privkey_int, chaincode) at a path like m/84'/0'/0'/0/0."""
    node = derive_node(seed, path)
    return node["k"], node["c"]


# BIP purpose -> (purpose number, address function, human label)
PURPOSES = {
    "bip44": (44, p2pkh_address, "legacy P2PKH (1...)"),
    "bip49": (49, p2sh_p2wpkh_address, "wrapped segwit (3...)"),
    "bip84": (84, p2wpkh_address, "native segwit (bc1q...)"),
    "bip86": (86, p2tr_address, "taproot (bc1p...)"),
}


def derive_addresses(seed, kind, account, change, count, net="mainnet"):
    purpose, addr_fn, label = PURPOSES[kind]
    coin = NETWORKS[net]["coin"]          # 0 = mainnet, 1 = testnet (SLIP-0044)
    rows = []
    for i in range(count):
        path = f"m/{purpose}'/{coin}'/{account}'/{change}/{i}"
        k, _ = derive_path(seed, path)
        pub = _priv_to_pub(k)
        addr = addr_fn(pub, net)
        # Runtime round-trip: decode the address back and confirm it maps
        # to the same key. Catches any encoding regression at run time.
        if not verify_address(kind, pub, addr, net):
            sys.exit(f"INTERNAL ERROR: address {addr} failed round-trip verification.")
        rows.append((path, addr, wif(k, net)))
    return label, rows


# --------------------------------------------------------------------------- #
# Extended public keys (xpub/ypub/zpub) + public-key CKD + decoders (#2/#3/#4)
# --------------------------------------------------------------------------- #
_XVER = {"xpub": 0x0488B21E, "ypub": 0x049D7CB2, "zpub": 0x04B24746}
# Testnet SLIP-0132 equivalents: tpub / upub / vpub.
_XVER_TESTNET = {"xpub": 0x043587CF, "ypub": 0x044A5262, "zpub": 0x045F1CF6}
# SLIP-0132 version bytes: which extended-pub prefix each address type uses.
# Taproot (BIP86) has no dedicated SLIP-0132 prefix; it uses the standard xpub.
_KIND_XVER = {"bip44": "xpub", "bip49": "ypub", "bip84": "zpub", "bip86": "xpub"}


def _b58decode(s: str) -> bytes:
    n = 0
    for ch in s:
        n = n * 58 + _B58.index(ch)
    body = n.to_bytes((n.bit_length() + 7) // 8, "big") if n else b""
    pad = len(s) - len(s.lstrip("1"))
    return b"\x00" * pad + body


def _b58decode_check(s: str) -> bytes:
    raw = _b58decode(s)
    data, chk = raw[:-4], raw[-4:]
    if hashlib.sha256(hashlib.sha256(data).digest()).digest()[:4] != chk:
        raise ValueError("bad Base58Check checksum")
    return data


def serialize_xpub(kind: str, node, net: str = "mainnet") -> str:
    """Serialize an account node as the SLIP-0132 extended pubkey for `kind`."""
    name = _KIND_XVER[kind]
    xver = (_XVER_TESTNET if net == "testnet" else _XVER)[name]
    payload = (xver.to_bytes(4, "big") + bytes([node["depth"]]) + node["parent_fp"]
               + node["child"].to_bytes(4, "big") + node["c"] + _priv_to_pub(node["k"]))
    return _base58check(payload)


def parse_xpub(xpub: str):
    raw = _b58decode_check(xpub)
    return {"c": raw[13:45], "pub": raw[45:78], "depth": raw[4],
            "parent_fp": raw[5:9], "child": int.from_bytes(raw[9:13], "big")}


def _pub_to_point(pub: bytes):
    x = int.from_bytes(pub[1:], "big")
    y = pow((x * x * x + 7) % _P, (_P + 1) // 4, _P)
    if (y & 1) != (pub[0] & 1):
        y = _P - y
    return (x, y)


def ckd_pub(pub: bytes, c: bytes, index: int):
    """Public (non-hardened) child key derivation, used to verify xpub."""
    if index & 0x80000000:
        raise ValueError("cannot derive a hardened child from a public key")
    I = hmac.new(c, pub + index.to_bytes(4, "big"), hashlib.sha512).digest()
    x, y = _ec_add(_ec_mul(int.from_bytes(I[:32], "big")), _pub_to_point(pub))
    return (b"\x02" if y % 2 == 0 else b"\x03") + x.to_bytes(32, "big"), I[32:]


def _bech32_decode(addr: str):
    """Return (hrp, data5bit, spec) where spec is 'bech32' or 'bech32m'."""
    if addr != addr.lower() and addr != addr.upper():
        return (None, None, None)
    addr = addr.lower()
    pos = addr.rfind("1")
    if pos < 1:
        return (None, None, None)
    hrp = addr[:pos]
    try:
        data = [_B32.index(ch) for ch in addr[pos + 1:]]
    except ValueError:
        return (None, None, None)
    exp = [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp]
    pm = _bech32_polymod(exp + data)
    spec = "bech32" if pm == 1 else "bech32m" if pm == 0x2BC830A3 else None
    if spec is None:
        return (None, None, None)
    return hrp, data[:-6], spec


def _segwit_decode(hrp: str, addr: str):
    h, data, spec = _bech32_decode(addr)
    if h != hrp or not data:
        return (None, None)
    witver = data[0]
    # BIP350: witness v0 uses bech32, v1+ uses bech32m. Enforce the pairing so a
    # v1 address with a legacy checksum (or vice versa) is rejected.
    if (witver == 0 and spec != "bech32") or (witver != 0 and spec != "bech32m"):
        return (None, None)
    prog = _convertbits(data[1:], 5, 8, pad=False)
    return witver, (bytes(prog) if prog is not None else None)


def verify_address(kind: str, pub: bytes, addr: str, net: str = "mainnet") -> bool:
    """Decode a derived address and confirm it maps back to the derived key."""
    h = _hash160(pub)
    p = NETWORKS[net]
    try:
        if kind == "bip84":
            wv, prog = _segwit_decode(p["hrp"], addr)
            return wv == 0 and prog == h
        if kind == "bip86":
            wv, prog = _segwit_decode(p["hrp"], addr)
            return wv == 1 and prog == _taproot_output_key(pub)
        if kind == "bip44":
            raw = _b58decode_check(addr)
            return raw[0] == p["p2pkh"] and raw[1:] == h
        if kind == "bip49":
            raw = _b58decode_check(addr)
            return raw[0] == p["p2sh"] and raw[1:] == _hash160(b"\x00\x14" + h)
    except Exception:
        return False
    return False


# --------------------------------------------------------------------------- #
# Min-entropy estimate + backup fingerprint
# --------------------------------------------------------------------------- #
def min_entropy_bits(rolls: str, faces: str = "123456"):
    """NIST SP 800-90B 'most-common-value' style conservative min-entropy.

    Uses the upper 99% confidence bound on the most frequent symbol, so the
    estimate is deliberately pessimistic (safer) rather than optimistic.
    """
    n = len(rolls)
    if n == 0:
        return 0.0, 0.0
    import math
    pmax = max(rolls.count(f) for f in faces) / n
    # 99% upper confidence bound on pmax (one-sided, ~2.326 sigma)
    p_upper = min(1.0, pmax + 2.326 * math.sqrt(pmax * (1 - pmax) / n))
    per_symbol = -math.log2(p_upper)
    return per_symbol, per_symbol * n


def seed_fingerprint(seed: bytes) -> str:
    """Short, non-secret fingerprint to compare two backups safely."""
    return hmac.new(b"bip39gen-fingerprint-v1", seed, hashlib.sha256).hexdigest()[:8]


# --------------------------------------------------------------------------- #
# Air-gap guard + script self-integrity
# --------------------------------------------------------------------------- #
def looks_online() -> bool:
    """Detect an active routed network interface WITHOUT sending any packet.

    A UDP 'connect' only selects a source interface from the routing table; it
    transmits nothing. If a default route exists we get a routable local IP.
    Both IPv4 and IPv6 are checked, so an IPv6-only network is caught too.
    """
    import socket
    probes = [(socket.AF_INET, ("192.0.2.1", 9))]            # TEST-NET-1
    if getattr(socket, "AF_INET6", None) is not None:
        probes.append((socket.AF_INET6, ("2001:db8::1", 9)))  # IPv6 documentation prefix
    for family, dest in probes:
        try:
            s = socket.socket(family, socket.SOCK_DGRAM)
            try:
                s.connect(dest)                  # selects a route; no packets sent
                ip = s.getsockname()[0].split("%")[0].lower()
            finally:
                s.close()
        except OSError:
            continue                             # no route for this family
        if ip.startswith("127.") or ip in ("0.0.0.0", "::", "::1") or ip[:3] in ("fe8", "fe9", "fea", "feb"):
            continue                             # loopback, unspecified or link-local
        return True
    return False


def script_sha256() -> str:
    with open(__file__, "rb") as fh:
        return hashlib.sha256(fh.read()).hexdigest()


# --------------------------------------------------------------------------- #
# Standalone Shamir secret split over GF(256)
#   NOTE: recover with THIS tool's --recover. It is a self-contained split,
#   not SLIP-39 (which a Trezor could restore), that trade-off is documented
#   in the output. Round-trip is self-tested every run.
# --------------------------------------------------------------------------- #
_GF_EXP = [0] * 512
_GF_LOG = [0] * 256
def _gf_init():
    x = 1
    for i in range(255):
        _GF_EXP[i] = x
        _GF_LOG[x] = i
        x <<= 1
        if x & 0x100:
            x ^= 0x11D          # poly for which 2 is a primitive element
    for i in range(255, 512):
        _GF_EXP[i] = _GF_EXP[i - 255]
_gf_init()


def _gf_mul(a, b):
    if a == 0 or b == 0:
        return 0
    return _GF_EXP[_GF_LOG[a] + _GF_LOG[b]]


def _gf_div(a, b):
    if b == 0:
        raise ZeroDivisionError
    if a == 0:
        return 0
    return _GF_EXP[(_GF_LOG[a] - _GF_LOG[b]) % 255]


def shamir_split(secret: bytes, threshold: int, shares: int):
    """Split `secret` into `shares` parts; any `threshold` reconstruct it."""
    if not 2 <= threshold <= shares <= 255:
        raise ValueError("need 2 <= threshold <= shares <= 255")
    # The random polynomial coefficients below are what make < threshold shares
    # reveal nothing. If the device RNG were stuck, they could leak the secret, so
    # health-test it first (harmless when the seed path already checked it).
    check_device_rng()
    out = [bytearray() for _ in range(shares)]
    xs = list(range(1, shares + 1))
    for byte in secret:
        coeffs = [byte] + [secrets.randbelow(256) for _ in range(threshold - 1)]
        for si, x in enumerate(xs):
            y = 0
            for c in reversed(coeffs):       # Horner's method in GF(256)
                y = _gf_mul(y, x) ^ c
            out[si].append(y)
    return [(xs[i], bytes(out[i])) for i in range(shares)]


def shamir_combine(parts):
    """Reconstruct the secret from >= threshold (x, bytes) parts."""
    xs = [p[0] for p in parts]
    if len(set(xs)) != len(xs):
        raise ValueError("duplicate share indices")
    length = len(parts[0][1])
    secret = bytearray()
    for pos in range(length):
        acc = 0
        for j, (xj, yj) in enumerate(parts):
            num = den = 1
            for m, (xm, _) in enumerate(parts):
                if m == j:
                    continue
                num = _gf_mul(num, xm)       # evaluate Lagrange basis at x=0
                den = _gf_mul(den, xj ^ xm)
            acc ^= _gf_mul(yj[pos], _gf_div(num, den))
        secret.append(acc)
    return bytes(secret)


def _share_encode(threshold, total, idx, data):
    body = bytes([threshold, total, idx]) + data
    chk = hashlib.sha256(body).digest()[:2]
    return (body + chk).hex()


def _share_decode(text):
    try:
        raw = bytes.fromhex("".join(text.split()))
    except ValueError:
        raise ValueError("not a share (shares are hexadecimal, 0-9 a-f)") from None
    if len(raw) < 6:
        raise ValueError("share is too short (mistyped or cut off?)")
    body, chk = raw[:-2], raw[-2:]
    if hashlib.sha256(body).digest()[:2] != chk:
        raise ValueError("share checksum failed (mistyped?)")
    return body[0], body[1], body[2], body[3:]     # threshold, total, idx, data


# --------------------------------------------------------------------------- #
# QR (byte mode), for air-gapped xpub transfer to a watch-only wallet
# --------------------------------------------------------------------------- #
def _qr_rs_ecc(data, n_ecc):
    """Reed-Solomon ECC codewords for QR (GF(256), poly 0x11d)."""
    exp = [0] * 512
    log = [0] * 256
    x = 1
    for i in range(255):
        exp[i] = x
        log[x] = i
        x <<= 1
        if x & 0x100:
            x ^= 0x11D
    for i in range(255, 512):
        exp[i] = exp[i - 255]
    def mul(a, b):
        return 0 if a == 0 or b == 0 else exp[log[a] + log[b]]
    gen = [1]
    for i in range(n_ecc):
        gen2 = [0] * (len(gen) + 1)
        for j in range(len(gen)):
            gen2[j] ^= mul(gen[j], exp[i])
            gen2[j + 1] ^= gen[j]
        gen = gen2
    gen = gen[::-1]                       # order so gen[0] is the leading (monic) term
    res = list(data) + [0] * n_ecc
    for i in range(len(data)):
        coef = res[i]
        if coef:
            for j in range(len(gen)):
                res[i + j] ^= mul(gen[j], coef)
    return res[len(data):]


def _make_qr_bytes(text: str):
    """Return a QR matrix (list of 0/1 rows) for `text` in byte mode.

    Supports versions 2-10 at ECC level L (enough for an xpub). Returns None
    if the text does not fit; callers must always also print the text.
    """
    data = text.encode("ascii", "strict")
    # (version): (total_codewords, ecc_per_block, num_blocks) for ECC level L
    SPEC = {
        2: (44, 10, 1), 3: (70, 15, 1), 4: (100, 20, 1), 5: (134, 26, 1),
        6: (172, 18, 2), 7: (196, 20, 2), 8: (242, 24, 2), 9: (292, 30, 2),
        10: (346, 18, 4),
    }
    ALIGN = {2: [6, 18], 3: [6, 22], 4: [6, 26], 5: [6, 30], 6: [6, 34],
             7: [6, 22, 38], 8: [6, 24, 42], 9: [6, 26, 46], 10: [6, 28, 50]}
    for ver in range(2, 11):
        total_cw, ecc_per, nblk = SPEC[ver]
        data_cw = total_cw - ecc_per * nblk
        cap = data_cw - 3                    # mode(4)+length(16)=20 bits -> 3 codewords
        if len(data) <= cap:
            break
    else:
        return None

    # --- bit stream: mode 0100 + 16-bit length + data + terminator + pad ---
    bits = "0100" + f"{len(data):016b}" + "".join(f"{b:08b}" for b in data)
    bits += "0" * min(4, data_cw * 8 - len(bits))
    while len(bits) % 8:
        bits += "0"
    codewords = [int(bits[i:i + 8], 2) for i in range(0, len(bits), 8)]
    pad_i = 0
    while len(codewords) < data_cw:
        codewords.append(0xEC if pad_i % 2 == 0 else 0x11)
        pad_i += 1
    codewords = codewords[:data_cw]

    # --- split into blocks, compute ECC, interleave ---
    base, extra = divmod(data_cw, nblk)
    blocks, idx = [], 0
    for b in range(nblk):
        size = base + (1 if b >= nblk - extra else 0)
        blk = codewords[idx:idx + size]
        idx += size
        blocks.append((blk, _qr_rs_ecc(blk, ecc_per)))
    final = []
    maxd = max(len(b[0]) for b in blocks)
    for i in range(maxd):
        for blk, _e in blocks:
            if i < len(blk):
                final.append(blk[i])
    for i in range(ecc_per):
        for _blk, e in blocks:
            final.append(e[i])
    bitstr = "".join(f"{c:08b}" for c in final)

    # --- lay out the matrix ---
    size = 17 + ver * 4
    m = [[None] * size for _ in range(size)]
    res = [[False] * size for _ in range(size)]

    def finder(r, c):
        for dr in range(-1, 8):
            for dc in range(-1, 8):
                rr, cc = r + dr, c + dc
                if 0 <= rr < size and 0 <= cc < size:
                    on = (0 <= dr <= 6 and 0 <= dc <= 6 and
                          (dr in (0, 6) or dc in (0, 6) or (2 <= dr <= 4 and 2 <= dc <= 4)))
                    m[rr][cc] = 1 if on else 0
                    res[rr][cc] = True
    finder(0, 0)
    finder(0, size - 7)
    finder(size - 7, 0)
    for i in range(size):                      # timing patterns
        if m[6][i] is None:
            m[6][i] = 1 if i % 2 == 0 else 0
            res[6][i] = True
        if m[i][6] is None:
            m[i][6] = 1 if i % 2 == 0 else 0
            res[i][6] = True
    centers = ALIGN[ver]                        # alignment patterns
    for r in centers:
        for c in centers:
            if res[r][c]:
                continue
            for dr in range(-2, 3):
                for dc in range(-2, 3):
                    on = dr in (-2, 2) or dc in (-2, 2) or (dr == 0 and dc == 0)
                    m[r + dr][c + dc] = 1 if on else 0
                    res[r + dr][c + dc] = True
    m[size - 8][8] = 1                          # dark module
    res[size - 8][8] = True
    for i in range(9):                          # reserve format-info areas
        for (r, c) in [(8, i), (i, 8)]:
            if not res[r][c]:
                m[r][c] = 0
                res[r][c] = True
    for i in range(8):
        if not res[8][size - 1 - i]:
            m[8][size - 1 - i] = 0
            res[8][size - 1 - i] = True
        if not res[size - 1 - i][8]:
            m[size - 1 - i][8] = 0
            res[size - 1 - i][8] = True

    # --- place data bits (zigzag) with mask 0 ---
    di = 0
    col = size - 1
    upward = True
    while col > 0:
        if col == 6:
            col -= 1
        rows = range(size - 1, -1, -1) if upward else range(size)
        for r in rows:
            for c in (col, col - 1):
                if res[r][c]:
                    continue
                bit = int(bitstr[di]) if di < len(bitstr) else 0
                di += 1
                if (r + c) % 2 == 0:           # mask pattern 0
                    bit ^= 1
                m[r][c] = bit
        upward = not upward
        col -= 2

    # --- format info (ECC L, mask 0) = 0b111011111000100 ---
    fmt = 0b111011111000100
    fbits = [(fmt >> (14 - i)) & 1 for i in range(15)]
    coords1 = [(8, 0), (8, 1), (8, 2), (8, 3), (8, 4), (8, 5), (8, 7), (8, 8),
               (7, 8), (5, 8), (4, 8), (3, 8), (2, 8), (1, 8), (0, 8)]
    coords2 = [(size - 1, 8), (size - 2, 8), (size - 3, 8), (size - 4, 8),
               (size - 5, 8), (size - 6, 8), (size - 7, 8),
               (8, size - 8), (8, size - 7), (8, size - 6), (8, size - 5),
               (8, size - 4), (8, size - 3), (8, size - 2), (8, size - 1)]
    for bit, (r, c) in zip(fbits, coords1):
        m[r][c] = bit
    for bit, (r, c) in zip(fbits, coords2):
        m[r][c] = bit
    return m


_QR_SPEC = {2: (44, 10, 1), 3: (70, 15, 1), 4: (100, 20, 1), 5: (134, 26, 1),
            6: (172, 18, 2), 7: (196, 20, 2), 8: (242, 24, 2), 9: (292, 30, 2),
            10: (346, 18, 4)}
_QR_ALIGN = {2: [6, 18], 3: [6, 22], 4: [6, 26], 5: [6, 30], 6: [6, 34],
             7: [6, 22, 38], 8: [6, 24, 42], 9: [6, 26, 46], 10: [6, 28, 50]}


def _decode_qr_bytes(matrix):
    """Reverse _make_qr_bytes: decode a byte-mode, ECC-L, mask-0 QR (v2-10) back
    to its text. Used by --selftest to PROVE every QR we render round-trips, so
    the encoder is validated end-to-end (not just against the RS ECC vector)."""
    size = len(matrix)
    ver = (size - 17) // 4
    if ver not in _QR_SPEC:
        return None
    # Rebuild the function-module reservation map (standard QR structure).
    res = [[False] * size for _ in range(size)]

    def finder(r, c):
        for dr in range(-1, 8):
            for dc in range(-1, 8):
                rr, cc = r + dr, c + dc
                if 0 <= rr < size and 0 <= cc < size:
                    res[rr][cc] = True
    finder(0, 0); finder(0, size - 7); finder(size - 7, 0)
    for i in range(size):
        res[6][i] = True; res[i][6] = True
    for r in _QR_ALIGN[ver]:
        for c in _QR_ALIGN[ver]:
            if res[r][c]:
                continue
            for dr in range(-2, 3):
                for dc in range(-2, 3):
                    res[r + dr][c + dc] = True
    res[size - 8][8] = True
    for i in range(9):
        res[8][i] = True; res[i][8] = True
    for i in range(8):
        res[8][size - 1 - i] = True; res[size - 1 - i][8] = True

    # Read data modules in the same zigzag order, undo mask 0.
    bitstr = []
    col, upward = size - 1, True
    while col > 0:
        if col == 6:
            col -= 1
        rows = range(size - 1, -1, -1) if upward else range(size)
        for r in rows:
            for c in (col, col - 1):
                if res[r][c]:
                    continue
                bit = matrix[r][c]
                if (r + c) % 2 == 0:
                    bit ^= 1
                bitstr.append(str(bit))
        upward = not upward
        col -= 2
    bitstr = "".join(bitstr)
    codewords = [int(bitstr[i:i + 8], 2) for i in range(0, (len(bitstr) // 8) * 8, 8)]

    total_cw, ecc_per, nblk = _QR_SPEC[ver]
    data_cw = total_cw - ecc_per * nblk
    base, extra = divmod(data_cw, nblk)
    sizes = [base + (1 if b >= nblk - extra else 0) for b in range(nblk)]
    maxd = max(sizes)
    # De-interleave the data codewords (encoder wrote them column-major by block).
    blocks, pos = [[] for _ in range(nblk)], 0
    for i in range(maxd):
        for b in range(nblk):
            if i < sizes[b]:
                blocks[b].append(codewords[pos]); pos += 1
    dcw = [c for blk in blocks for c in blk]
    bits = "".join(f"{c:08b}" for c in dcw)
    if bits[:4] != "0100":                       # byte mode
        return None
    ln = int(bits[4:20], 2)
    body = bits[20:20 + ln * 8]
    if len(body) < ln * 8:
        return None
    return bytes(int(body[i:i + 8], 2) for i in range(0, ln * 8, 8)).decode("ascii", "strict")


def print_qr(text: str) -> bool:
    """Render `text` as a scannable QR in the terminal.

    Uses the upper-half-block '▀' with EXPLICIT black/white colours (so it does
    not depend on the terminal's light/dark theme, a dark module is always black,
    a light module always white) and a proper 4-module quiet zone. Each cell packs
    two vertical modules, giving square modules on a typical monospace font.

    Colours use 256-colour palette indices 16 (black) and 231 (white) from the
    fixed 6x6x6 cube, NOT the theme-remappable base 0-15, so they render the same
    everywhere that supports 256 colours (Tails' terminal, macOS Terminal, modern
    Linux/Windows terminals). The printed text is always authoritative if a scan
    fails, and an xpub is public, so it can just be copied.
    """
    m = _make_qr_bytes(text)
    if m is None or not _ansi_ok():
        return False
    qz = 4                                         # QR spec: >= 4-module quiet zone
    n = len(m)
    g = [[0] * (n + 2 * qz) for _ in range(n + 2 * qz)]
    for r in range(n):
        for c in range(n):
            g[r + qz][c + qz] = m[r][c]             # 1 = dark, 0 = light (quiet zone = 0)
    W = len(g)
    BLK, WHT = "16", "231"                          # 256-colour cube: black / white
    for r in range(0, W, 2):
        row = []
        for c in range(W):
            fg = BLK if g[r][c] else WHT            # upper half = this row
            dn = g[r + 1][c] if r + 1 < W else 0    # lower half = next row (pad light)
            bg = BLK if dn else WHT
            row.append(f"\033[38;5;{fg}m\033[48;5;{bg}m▀")
        row.append("\033[0m")
        print("".join(row))
    return True


# --------------------------------------------------------------------------- #
# Entropy sources
# --------------------------------------------------------------------------- #
# 32 unambiguous characters (no 0/O/1/I/l mix-ups), 5 bits each, used for
# random-character passphrases (e.g. to fill Trezor's 50-character field).
_CHARSET32 = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"


def _xor_bits(a: str, b: str) -> str:
    # Fail closed on a length mismatch: zip() would silently truncate to the
    # shorter operand, which would quietly shorten the entropy. Never `assert`
    # here (python -O strips asserts).
    if len(a) != len(b):
        raise SystemExit(f"INTERNAL ERROR: XOR length mismatch ({len(a)} vs {len(b)}). Aborting.")
    return "".join("1" if x != y else "0" for x, y in zip(a, b))


def os_bits(nbits: int) -> str:
    """nbits of entropy from the OS CSPRNG, as a bitstring."""
    return "".join(f"{b:08b}" for b in secrets.token_bytes((nbits + 7) // 8))[:nbits]


# --------------------------------------------------------------------------- #
# Device-RNG health test (NIST SP 800-90B style), like a hardware wallet's
# startup RNG self-test. A stuck or degraded os.urandom would otherwise emit a
# catastrophically weak seed SILENTLY (the "Milk Sad" / weak-entropy failure).
# --------------------------------------------------------------------------- #
def rng_health(sample: bytes):
    """Return a list of health-test failures for a device-RNG sample (empty = OK).

    Catches a GROSSLY broken source, stuck-at, constant/low-diversity, heavy
    bias, short repeating patterns. It cannot prove a source is cryptographically
    strong (only os.urandom itself can), just catch obvious catastrophic failure.
    """
    import math
    fails = []
    bits = "".join(f"{b:08b}" for b in sample)
    n = len(bits)
    if n == 0:
        return ["empty RNG sample"]
    # NIST SP 800-90B Repetition Count Test: a run of >= 32 identical bits has
    # probability < 2^-31 from a full-entropy source, so it means "stuck".
    run = mx = 1
    for i in range(1, n):
        run = run + 1 if bits[i] == bits[i - 1] else 1
        mx = max(mx, run)
    if mx >= 32:
        fails.append(f"Repetition Count Test: {mx} identical bits in a row (stuck source)")
    # NIST SP 800-90B Adaptive Proportion Test: in any 512-bit window, one value
    # dominating past a wide cutoff (410/512, ~13 sigma) means a broken source.
    W, C = 512, 410
    for i in range(0, n - W + 1, W):
        w = bits[i:i + W]
        m = max(w.count("0"), w.count("1"))
        if m >= C:
            fails.append(f"Adaptive Proportion Test: {m}/{W} one value in a window (biased)")
            break
    # Global monobit (very wide band; only flags gross skew).
    ones = bits.count("1")
    if abs(ones / n - 0.5) * 2 * math.sqrt(n) > 10:
        fails.append(f"monobit: {ones}/{n} ones is grossly skewed")
    # Byte diversity: a short repeating pattern (e.g. DEADBEEF...) or a constant
    # byte has very few distinct byte values; true RNG fills nearly all 256.
    if len(sample) >= 64 and len(set(sample)) < 16:
        fails.append(f"low byte diversity: only {len(set(sample))} distinct values (stuck/patterned)")
    return fails


def check_device_rng() -> None:
    """Refuse to produce a secret if the OS CSPRNG fails a health test. Draws a
    FRESH 2048-byte sample used only for the test, never for any secret."""
    fails = rng_health(secrets.token_bytes(2048))
    if fails:
        sys.exit("\nABORTING: the device RNG (os.urandom) FAILED its health self-test:\n  - "
                 + "\n  - ".join(fails) +
                 "\n\nThis OS random source looks broken, do NOT trust any secret made here.\n"
                 "This is the classic weak-entropy failure (cf. Milk Sad). Reboot, or use a\n"
                 "clean OS (Tails), and try again.")


# Raw dice: each accepted roll -> 2 bits, no hashing (auditably 1:1).
# 5 and 6 are discarded so the remaining outcomes are uniform over 2 bits.
_DICE2BITS = {"1": "00", "2": "01", "3": "10", "4": "11"}


def _rawdice_to_entropy(rolls: str, bits: int):
    bitstr = "".join(_DICE2BITS[c] for c in rolls if c in _DICE2BITS)[:bits]
    if len(bitstr) < bits:
        return None
    return int(bitstr, 2).to_bytes(bits // 8, "big")


def dice_quality(rolls: str, faces: str = "123456"):
    """Sanity-check a string of die rolls over the given faces. Returns
    (findings, stats). Whitened dice use all six faces; raw dice are judged
    over 1-4 only, because 5 and 6 are discarded and never become bits.

    Catches GROSS rigging only, a stuck/heavily-loaded die, too few distinct
    faces, an over-long identical run, or a copy-pasted/periodic sequence. It
    CANNOT detect a subtly loaded die or prove the rolls were truly random.
    """
    findings = []
    n = len(rolls)
    k = len(faces)
    counts = {f: rolls.count(f) for f in faces}
    distinct = sum(1 for c in counts.values() if c > 0)
    missing = [f for f, c in counts.items() if c == 0]

    if distinct <= k // 2:
        findings.append(("FAIL", f"only {distinct} of {k} faces ever appear, stuck/loaded die or faked input"))
    elif missing and n >= 50:
        findings.append(("WARN", f"face(s) {','.join(missing)} never rolled in {n} rolls, unusual for a fair die"))

    exp = n / k
    chi2 = sum((c - exp) ** 2 / exp for c in counts.values()) if n else 0.0
    # chi-square (WARN, FAIL) thresholds by degrees of freedom k-1 (~p=0.02 / p=0.001)
    warn_th, fail_th = {5: (13.4, 20.5), 3: (9.8, 16.3)}.get(k - 1, (13.4, 20.5))
    if chi2 > fail_th:
        findings.append(("FAIL", f"face frequencies strongly biased (chi2={chi2:.1f}, ~p<0.001)"))
    elif chi2 > warn_th:
        findings.append(("WARN", f"face frequencies somewhat uneven (chi2={chi2:.1f}), may be chance"))

    # Streak and repeated-block limits depend on the number of faces: runs and
    # repeats are likelier with 4 faces than with 6, so the d6 limits would
    # falsely reject fair raw-dice input. Each FAIL limit keeps a fair input's
    # false-alarm odds under about 1 in 10,000 at these roll counts.
    streak_warn, streak_fail, block = (9, 11, 14) if k <= 4 else (7, 9, 12)
    longest = cur = 1 if n else 0
    for i in range(1, n):
        cur = cur + 1 if rolls[i] == rolls[i - 1] else 1
        longest = max(longest, cur)
    if longest >= streak_fail:
        findings.append(("FAIL", f"{longest} identical rolls in a row, stuck die or faked"))
    elif longest >= streak_warn:
        findings.append(("WARN", f"longest identical streak is {longest}, improbable but possible"))

    period = (rolls + rolls).find(rolls, 1) if n else 0
    if 0 < period < n and n % period == 0:
        findings.append(("FAIL", f"rolls repeat with period {period}, patterned/copy-pasted"))
    else:
        seen, L = set(), block
        for i in range(0, n - L + 1):
            sub = rolls[i:i + L]
            if sub in seen:
                findings.append(("FAIL", f"a {L}-roll block repeats exactly, likely copied"))
                break
            seen.add(sub)

    return findings, {"n": n, "counts": counts, "distinct": distinct, "chi2": chi2, "longest": longest}


def _check_dice_quality(rolls: str, force: bool, faces: str = "123456") -> None:
    findings, stats = dice_quality(rolls, faces)
    c = stats["counts"]
    print("\n  Dice-quality check (catches OBVIOUS rigging only; it cannot prove")
    print("  genuine randomness or spot a subtly loaded die):")
    print("    face counts:  " + "   ".join(f"{f}:{c[f]}" for f in faces)
          + f"    (n={stats['n']}, chi2={stats['chi2']:.1f})")
    per, total = min_entropy_bits(rolls, faces)
    print(f"    min-entropy:  ~{per:.2f} bits/roll  ->  ~{total:.0f} bits total "
          f"(conservative NIST-style estimate)")
    if not findings:
        print("    OK, no obvious bias, streaks, or patterns detected.")
    for sev, msg in findings:
        print(f"    [{sev}] {msg}")
    if any(sev == "FAIL" for sev, _ in findings) and not force:
        print("\n  ABORTING: these rolls look rigged or patterned, not random.")
        print("  Re-roll a fair die honestly, or pass --force if you are certain.")
        sys.exit(2)


def _gather_dice(need: int, accepted_only: bool) -> str:
    """Collect entered d6 digits (all 1-6 kept for the quality check).

    Stops when `need` usable rolls are in: usable = 1-4 if accepted_only
    (raw mode), else any 1-6 (whitened mode).
    """
    usable = "1234" if accepted_only else "123456"
    label = "accepted" if accepted_only else "rolls"
    full = ""

    def n_usable():
        return sum(1 for ch in full if ch in usable)

    while n_usable() < need:
        if full:                                  # live running tally
            tally = "  ".join(f"{f}:{full.count(f)}" for f in "123456")
            print(f"    so far -> {tally}")
        try:
            batch = input(f"  {label} {n_usable()}/{need}: ")
        except EOFError:
            sys.exit(f"\nInput ended early: got {n_usable()} of {need} usable rolls. Nothing generated.")
        for ch in batch:
            if ch in "123456":
                full += ch
                if n_usable() >= need:
                    break
    return full


def dice_bits(nbits: int, force: bool = False) -> str:
    """Whitened dice -> nbits bitstring (SHA-512 stream, chained if needed)."""
    import math
    need = max(50, math.ceil(nbits / 2.5) + 10)
    print(f"\nDICE (whitened), roll a six-sided die {need} times (digits 1-6);")
    print("paste several at once, Enter after each batch.")
    rolls = _gather_dice(need, accepted_only=False)
    _check_dice_quality(rolls, force)
    stream, ctr = "", 0
    while len(stream) < nbits:
        h = hashlib.sha512(f"{rolls}|{ctr}".encode("ascii")).digest()
        stream += "".join(f"{b:08b}" for b in h)
        ctr += 1
    return stream[:nbits]


def raw_dice_bits(nbits: int, force: bool = False) -> str:
    """Map d6 rolls 1:1 to bits: 1-4 -> 2 bits each, 5/6 discarded (unbiased)."""
    need = (nbits + 1) // 2
    print(f"\nRAW DICE, each accepted roll = 2 bits (5/6 discarded, unbiased, 1:1).")
    print(f"Need {need} accepted rolls (1-4) for {nbits} bits.")
    rolls = _gather_dice(need, accepted_only=True)
    # Judge only the accepted 1-4 rolls, over four faces. Checking the raw
    # string as a six-sided die falsely aborted anyone who, as the prompt
    # instructs, entered only 1-4 (5 and 6 "missing" looked like rigging).
    accepted = "".join(c for c in rolls if c in _DICE2BITS)
    _check_dice_quality(accepted, force, faces="1234")
    return "".join(_DICE2BITS[c] for c in accepted)[:nbits]


# --------------------------------------------------------------------------- #
# Coin flips: 1 fair flip = 1 unbiased bit (heads=1, tails=0). No whitening or
# rejection needed. Used for seed entropy (--coins) and passphrases.
# --------------------------------------------------------------------------- #
def _gather_coins(nbits: int) -> str:
    print(f"\nFlip a coin {nbits} times. Enter H/T (or 1/0); heads=1, tails=0.")
    print("Paste several at once; press Enter after each batch.")
    bits = ""
    while len(bits) < nbits:
        if bits:
            print(f"    so far -> heads:{bits.count('1')}  tails:{bits.count('0')}")
        try:
            batch = input(f"  flips {len(bits)}/{nbits}: ")
        except EOFError:
            sys.exit(f"\nInput ended early: {len(bits)}/{nbits} flips. Nothing generated.")
        for ch in batch:
            c = "1" if ch in "Hh1" else "0" if ch in "Tt0" else None
            if c is not None:
                bits += c
                if len(bits) >= nbits:
                    break
    return bits[:nbits]


def coin_quality(bits: str):
    """Catch OBVIOUS coin problems: heavy H/T bias, long runs, repeats."""
    import math
    findings = []
    n = len(bits)
    ones = bits.count("1")
    if n:
        z = abs(ones / n - 0.5) * 2 * math.sqrt(n)      # monobit z-score
        if z > 4:
            findings.append(("FAIL", f"heads/tails badly skewed ({ones}H/{n-ones}T, z={z:.1f})"))
        elif z > 3:
            findings.append(("WARN", f"heads/tails a bit uneven ({ones}H/{n-ones}T, z={z:.1f})"))
    longest = cur = 1 if n else 0
    for i in range(1, n):
        cur = cur + 1 if bits[i] == bits[i - 1] else 1
        longest = max(longest, cur)
    if longest >= 20:
        findings.append(("FAIL", f"{longest} identical flips in a row, biased or faked"))
    elif longest >= 14:
        findings.append(("WARN", f"longest identical streak is {longest}, improbable but possible"))
    per = (bits + bits).find(bits, 1) if n else 0
    if 0 < per < n and n % per == 0:
        findings.append(("FAIL", f"flips repeat with period {per}, patterned/copied"))
    else:
        # 32-flip block: binary has only 2^L values, so a short L false-positives
        # on genuine randomness by the birthday bound. 2^32 is safely large.
        seen, L = set(), 32
        for i in range(0, n - L + 1):
            s = bits[i:i + L]
            if s in seen:
                findings.append(("FAIL", f"a {L}-flip block repeats exactly, likely copied"))
                break
            seen.add(s)
    return findings


def _check_coin_quality(bits: str, force: bool) -> None:
    findings = coin_quality(bits)
    n = len(bits)
    ones = bits.count("1")
    print("\n  Coin-flip quality check (catches OBVIOUS bias/patterns only; it cannot")
    print("  prove genuine randomness):")
    print(f"    heads(1):{ones}   tails(0):{n - ones}    (n={n})")
    per, total = min_entropy_bits(bits, "01")
    print(f"    min-entropy:  ~{per:.2f} bits/flip  ->  ~{total:.0f} bits total (conservative)")
    if not findings:
        print("    OK, no obvious bias, streaks, or patterns detected.")
    for sev, msg in findings:
        print(f"    [{sev}] {msg}")
    if any(sev == "FAIL" for sev, _ in findings) and not force:
        print("\n  ABORTING: these flips look biased or patterned. Re-flip a fair coin,")
        print("  or pass --force if you are certain.")
        sys.exit(2)


def coin_bits(nbits: int, force: bool = False) -> str:
    print(f"\nCOIN mode, each flip = 1 bit (heads=1, tails=0). Need {nbits} flips.")
    bits = _gather_coins(nbits)
    _check_coin_quality(bits, force)
    return bits


def collect_bits(nbits: int, args) -> str:
    """Collect nbits of entropy from every selected source, XORed together.

    Sources: --dice or --raw-dice, --coins, and the device RNG (always included).
    XOR of independent sources is full-strength as long as ANY single one of them
    is good, so combining is never worse, only safer.
    """
    # The device RNG is ALWAYS mixed in as an independent baseline source, so a
    # generated secret never rests on a single source (see _require_two_sources).
    #
    # It is drawn FIRST, before any physical entropy is entered. Ordering matters:
    # if the OS RNG were drawn last, a backdoored RNG could read the dice/coin bits
    # already sitting in memory and return (your_bits XOR chosen_value), making the
    # XOR output entirely attacker-chosen. Committing to the OS draw before your
    # rolls exist removes that adaptivity.
    #
    # First, health-test the device RNG (like a hardware wallet's startup self-
    # test). A stuck/degraded os.urandom would otherwise weaken the seed silently.
    check_device_rng()
    parts = [os_bits(nbits)]
    if args.raw_dice:
        parts.append(raw_dice_bits(nbits, args.force))
    elif args.dice:
        parts.append(dice_bits(nbits, args.force))
    if args.coins:
        parts.append(coin_bits(nbits, args.force))

    out = parts[0]
    for p in parts[1:]:
        out = _xor_bits(out, p)
    # Fail closed: a short result would silently weaken the secret.
    if len(out) != nbits:
        raise SystemExit(f"INTERNAL ERROR: entropy is {len(out)} bits, expected {nbits}. Aborting.")
    if len(parts) > 1:
        print(f"  [mix] {len(parts)} independent sources XORed (incl. the device RNG),")
        print("        full-strength if ANY one of them is good.")
    else:
        # Single source (--force, device RNG only). This is the Coldcard-2026
        # failure surface: a software RNG that is subtly weak but LOOKS random
        # cannot be caught by any statistical test (including this tool's health
        # check). Only an independent PHYSICAL source removes that trust.
        print("  [!] SINGLE SOURCE: this seed rests ENTIRELY on os.urandom. No statistical")
        print("      test can prove a random-looking RNG actually has full entropy, this is")
        print("      exactly how the 2026 Coldcard bug produced brute-forceable seeds for 5")
        print("      years undetected. Add --dice and/or --coins so a weak RNG can't matter.")
    return out


def bits_to_entropy(bits: str) -> bytes:
    return int(bits, 2).to_bytes(len(bits) // 8, "big")


def entropy_from_hex(hexstr: str) -> bytes:
    """Parse user-supplied hex into BIP39 entropy (advanced / verification use).

    Lets you reproduce a mnemonic from entropy you generated elsewhere, or check
    what mnemonic a given entropy yields. It is used VERBATIM (not mixed with the
    device RNG), so its quality is entirely on you, the tool cannot vouch for it.
    """
    h = "".join(hexstr.split()).lower()
    if h.startswith("0x"):
        h = h[2:]
    if len(h) % 2 or any(c not in "0123456789abcdef" for c in h):
        sys.exit("--entropy must be hexadecimal (0-9a-f).")
    ent = bytes.fromhex(h)
    if len(ent) * 8 not in set(WORDS_TO_ENT_BITS.values()):
        sys.exit(f"--entropy must be 128/160/192/224/256 bits "
                 f"(32/40/48/56/64 hex chars); you gave {len(h)} chars.")
    return ent


def word_passphrase(nwords: int, words, args) -> str:
    """Diceware-style BIP39 passphrase: 11 bits per word from the BIP39 list."""
    bits = collect_bits(nwords * 11, args)
    idxs = [int(bits[i:i + 11], 2) for i in range(0, nwords * 11, 11)]
    return " ".join(words[i] for i in idxs)


def char_passphrase(nchars: int, args) -> str:
    """Random character passphrase: 5 bits per char from a 32-char alphabet."""
    bits = collect_bits(nchars * 5, args)
    return "".join(_CHARSET32[int(bits[i:i + 5], 2)] for i in range(0, nchars * 5, 5))


# --------------------------------------------------------------------------- #
# Self-test
# --------------------------------------------------------------------------- #
def selftest(words=None) -> None:
    # Use an explicit check, NOT `assert`: `python -O` strips assert statements,
    # which would silently disable the whole self-test. `raise SystemExit`
    # survives optimization, so verification can never be turned off.
    def req(cond, msg):
        if not cond:
            raise SystemExit("SELFTEST FAILED: " + msg)

    # 1. PBKDF2 seed vector (needs no wordlist)
    seed = mnemonic_to_seed(_TV_MNEMONIC, _TV_PASSPHRASE).hex()
    req(seed == _TV_SEED_HEX, "PBKDF2 seed test vector")

    # 2. Checksum + bit-packing vector (needs no wordlist):
    #    all-zero 128-bit entropy must encode to indices [0]*11 + [3].
    idx = entropy_to_indices(bytes(16))
    req(idx == [0] * 11 + [3], f"zero-entropy index vector: {idx}")

    # 2a. RIPEMD-160 known-answer vectors (validates the pure fallback too).
    req(_ripemd160(b"").hex() == "9c1185a5c5e9fc54612808977ee8f548b2258d31", "RIPEMD160 empty")
    req(_ripemd160(b"abc").hex() == "8eb208f7e05d987a9b044a8e98c6b087f15a0bfc", "RIPEMD160 abc")

    # 2a2. Raw-dice mapping: "1234" -> 00 01 10 11 -> 0x1b; 5/6 discarded.
    req(_rawdice_to_entropy("1234", 8) == bytes([0x1B]), "raw-dice mapping")
    req(_rawdice_to_entropy("5612634", 8) == bytes([0x1B]), "raw-dice discard 5/6")

    # 2a3. Dice-quality detector: must FAIL obvious rigging, pass real randomness.
    def _has_fail(rolls, faces="123456"):
        return any(s == "FAIL" for s, _ in dice_quality(rolls, faces)[0])
    req(_has_fail("123456" * 20), "detector missed a periodic sequence")
    req(_has_fail("1" * 99), "detector missed a stuck die")
    req(_has_fail("36" * 60), "detector missed a two-face die")
    # Fair-looking input must NOT trip a false FAIL. The rolls are FIXED
    # (derived from a constant hash), never fresh CSPRNG rolls: random input
    # made this self-test itself fail by chance in ~0.1% of runs.
    _stream = b"".join(hashlib.sha512(b"bip39gen-selftest-dice" + bytes([i])).digest()
                       for i in range(5))
    good = "".join("123456"[b % 6] for b in _stream[:300])
    req(not _has_fail(good), "detector false-positived on fair 1-6 rolls")
    # Raw dice is judged over faces 1-4 only (5/6 are discarded): fair 1-4
    # input, exactly what the prompt asks for, must pass; rigging must FAIL.
    good4 = "".join("1234"[b & 3] for b in _stream[:128])
    req(not _has_fail(good4, "1234"), "raw-dice check falsely FAILed fair 1-4 rolls")
    req(_has_fail("".join("12"[b & 1] for b in _stream[:128]), "1234"),
        "raw-dice check missed a 2-face die")
    req(_has_fail("1234" * 32, "1234"), "raw-dice check missed a periodic sequence")
    # Streak limits scale with the face count: a 10-roll run in otherwise fair
    # 1-4 input is plausible (WARN), an 11-roll run is rejected (FAIL).
    req(not _has_fail(good4[:40] + "1" * 10 + good4[50:], "1234"),
        "raw-dice check falsely FAILed a plausible 10-roll streak")
    req(_has_fail(good4[:40] + "1" * 11 + good4[51:], "1234"),
        "raw-dice check missed an 11-roll streak")

    # 2a4. This script's own folder must not be on the import path (a planted
    #      secrets.py or hashlib.py there would otherwise replace the real one).
    _own = os.path.normcase(os.path.realpath(os.path.dirname(os.path.abspath(__file__))))
    req(all(os.path.normcase(os.path.realpath(p or os.curdir)) != _own for p in sys.path),
        "this script's folder is on sys.path (planted-module risk)")

    # 2b. secp256k1: private key 1 -> generator point G (compressed).
    req(_priv_to_pub(1).hex() ==
        "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798", "secp256k1 G")

    # 2c. Full BIP84 spec vector (mnemonic string -> seed -> HD -> address).
    #     Exercises BIP32, secp256k1, HASH160, Base58Check (via WIF) and Bech32.
    bip84_seed = mnemonic_to_seed(_TV_MNEMONIC, "")   # empty passphrase
    k0, _ = derive_path(bip84_seed, "m/84'/0'/0'/0/0")
    req(_priv_to_pub(k0).hex() ==
        "0330d54fd0dd420a6e5f8d3624f5f3482cae350f79d5f0753bf5beef9c2d91af3c", "BIP84 pubkey")
    req(p2wpkh_address(_priv_to_pub(k0)) ==
        "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu", "BIP84 address")
    req(wif(k0) == "KyZpNDKnfs94vbrwhJneDi77V6jF64PWPF8x5cdJb8ifgg2DUc9d", "BIP84 WIF/Base58")

    # 2d. Official BIP39 seed vectors (Trezor), passphrase "TREZOR".
    for mn, exp in {
        "legal winner thank year wave sausage worth useful legal winner thank yellow":
            "2e8905819b8723fe2c1d161860e5ee1830318dbf49a83bd451cfb8440c28bd6f"
            "a457fe1296106559a3c80937a1c1069be3a3a5bd381ee6260e8d9739fce1f607",
        "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo wrong":
            "ac27495480225222079d7be181583751e86f571027b0497b5b5d11218e0a8a13"
            "332572917f0f8e5a589620c6f15b11c61dee327651a14c34e18231052e48c069",
    }.items():
        req(mnemonic_to_seed(mn, "TREZOR").hex() == exp, f"BIP39 seed vector: {mn[:12]}")

    # 2e. Address vectors for the abandon..about seed (cross-checkable in any tool).
    seed0 = mnemonic_to_seed(_TV_MNEMONIC, "")
    _, r44 = derive_addresses(seed0, "bip44", 0, 0, 1)
    _, r49 = derive_addresses(seed0, "bip49", 0, 0, 1)
    req(r44[0][1] == "1LqBGSKuX5yYUonjxT5qGfpUsXKYYWeabA", "BIP44 address vector")
    req(r49[0][1] == "37VucYSaXLCAsxYyAPfbSi9eh4iEcbShgf", "BIP49 address vector")

    # 2e2. Official BIP86 taproot vectors (bc1p...), plus account xpub.
    _, t86a = derive_addresses(seed0, "bip86", 0, 0, 2)
    _, t86b = derive_addresses(seed0, "bip86", 0, 1, 1)
    req(t86a[0][1] == "bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr", "BIP86 addr 0/0")
    req(t86a[1][1] == "bc1p4qhjn9zdvkux4e44uhx8tc55attvtyu358kutcqkudyccelu0was9fqzwh", "BIP86 addr 0/1")
    req(t86b[0][1] == "bc1p3qkhfews2uk44qtvauqyr2ttdsw7svhkl9nkm9s9c3x4ax5h60wqwruhk7", "BIP86 addr 1/0")
    req(serialize_xpub("bip86", derive_node(seed0, "m/86'/0'/0'")) ==
        "xpub6BgBgsespWvERF3LHQu6CnqdvfEvtMcQjYrcRzx53QJjSxarj2afYWcLteoGVky7D3UKDP9QyrLprQ3VCECoY49yfdDEHGCtMMj92pReUsQ",
        "BIP86 account xpub")

    # 2e3. Testnet address formats (coin_type 1', tb1 HRP, testnet version bytes).
    for _k, _pfx in (("bip84", "tb1q"), ("bip86", "tb1p")):
        _, _tr = derive_addresses(seed0, _k, 0, 0, 1, net="testnet")   # verify runs inside
        req(_tr[0][1].startswith(_pfx), f"testnet {_k} address prefix")
    req(derive_addresses(seed0, "bip44", 0, 0, 1, net="testnet")[1][0][1][0] in "mn", "testnet bip44 prefix")
    req(serialize_xpub("bip84", derive_node(seed0, "m/84'/1'/0'"), "testnet").startswith("vpub"),
        "testnet vpub prefix")

    # 2f. xpub round-trip: serialize account zpub, parse it, derive child 0/0 by
    #     PUBLIC CKD, and confirm it equals the privkey-derived child pubkey.
    acct = derive_node(seed0, "m/84'/0'/0'")
    xp = parse_xpub(serialize_xpub("bip84", acct))
    ext_pub, ext_c = ckd_pub(xp["pub"], xp["c"], 0)      # external chain (0)
    child_pub, child_c = ckd_pub(ext_pub, ext_c, 0)      # address index 0
    req(child_pub == _priv_to_pub(k0), "xpub public-derivation consistency")
    #     ...and the account zpub's metadata must be canonical.
    _raw = _b58decode_check(serialize_xpub("bip84", acct))
    req(_raw[:4].hex() == "04b24746" and _raw[4] == 3, "zpub version/depth")
    req(int.from_bytes(_raw[9:13], "big") == 0x80000000, "zpub child index")
    req(_raw[5:9] == _hash160(_priv_to_pub(derive_node(seed0, "m/84'/0'")["k"]))[:4],
        "zpub parent fingerprint")

    # 2g. Address decoders round-trip (bech32 + base58) on a fresh key.
    for kind in ("bip44", "bip49", "bip84"):
        _, rows = derive_addresses(seed0, kind, 0, 1, 1)  # verify_address runs inside

    # 2h. Reed-Solomon (QR) generator vs the canonical HELLO-WORLD 1-M vector.
    rs = _qr_rs_ecc([32, 91, 11, 120, 209, 114, 220, 77, 67, 64, 236, 17, 236, 17, 236, 17], 10)
    req(rs == [196, 35, 39, 119, 235, 215, 231, 226, 93, 23], f"QR Reed-Solomon: {rs}")

    # 2h2. QR end-to-end: every rendered QR must decode back to its exact text,
    #      including the per-version capacity boundaries (the largest text that
    #      still fits each version), which is where a sizing bug would hide.
    _xp86 = serialize_xpub("bip86", derive_node(seed0, "m/86'/0'/0'"))
    req(_decode_qr_bytes(_make_qr_bytes(_xp86)) == _xp86, "QR xpub round-trip")
    for _cw, _e, _n in _QR_SPEC.values():
        _cap = (_cw - _e * _n) - 3                    # max chars for this version
        _s = "".join(_CHARSET32[i % 32] for i in range(_cap))
        _m = _make_qr_bytes(_s)
        req(_m is not None and _decode_qr_bytes(_m) == _s, f"QR round-trip at capacity {_cap}")

    # 2i. Shamir split/combine round-trip: any threshold subset recovers; fewer do not.
    sec = secrets.token_bytes(32)
    shares = shamir_split(sec, 3, 5)
    import itertools
    for combo in itertools.combinations(shares, 3):
        req(shamir_combine(list(combo)) == sec, "Shamir 3-of-5 recovery")
    req(shamir_combine(shares[:2]) != sec, "Shamir threshold leak: 2 shares recovered secret")
    # --recover's cross-check: an extra share from the SAME split rebuilds the
    # same secret when swapped in; a share from ANOTHER split does not.
    other = shamir_split(secrets.token_bytes(32), 3, 5)
    req(shamir_combine(shares[:2] + [shares[4]]) == sec, "Shamir extra-share cross-check (same split)")
    req(shamir_combine(shares[:2] + [other[4]]) != sec, "Shamir extra-share cross-check (mixed split)")
    # A mistyped share must raise ValueError (re-prompt), never crash.
    _good = _share_encode(3, 5, 1, sec)
    _typo = _good[:-1] + ("1" if _good[-1] == "0" else "0")     # last digit always changed
    _short = (b"\x02" + hashlib.sha256(b"\x02").digest()[:2]).hex()  # valid checksum, too short
    for _bad in ("zz12", "abcd", _typo, _short):
        try:
            _share_decode(_bad)
            _ok = False
        except ValueError:
            _ok = True
        req(_ok, f"share decoder must reject {_bad[:8]!r}...")

    # 2j. Fingerprint is deterministic and non-trivial.
    req(seed_fingerprint(seed0) == seed_fingerprint(seed0) and len(seed_fingerprint(seed0)) == 8,
        "fingerprint")

    # 2k. Min-entropy: a stuck die reports near-zero, uniform reports near max.
    lo, _ = min_entropy_bits("1" * 200)
    hi, _ = min_entropy_bits("".join(secrets.choice("123456") for _ in range(2000)))
    req(lo < 0.2 and hi > 2.0, f"min-entropy estimate off (lo={lo:.2f}, hi={hi:.2f})")

    # 2l. Coin-flip quality: FAIL a stuck coin, pass genuine flips.
    req(any(s == "FAIL" for s, _ in coin_quality("1" * 80)), "coin detector missed a stuck coin")
    req(not any(s == "FAIL" for s, _ in
                coin_quality("".join(secrets.choice("01") for _ in range(400)))),
        "coin detector false-positived on random flips")

    # 2l2. Device-RNG health test (NIST SP 800-90B style): MUST flag a broken
    #      source (stuck / constant / patterned / biased) and MUST NOT false-flag
    #      a healthy one, a false positive would block legitimate generation.
    req(rng_health(bytes(2048)) != [], "RNG health missed an all-zero source")
    req(rng_health(b"\x5a" * 2048) != [], "RNG health missed a constant-byte source")
    req(rng_health(b"\xde\xad\xbe\xef" * 512) != [], "RNG health missed a repeating pattern")
    req(rng_health(b"\xfe" * 2048) != [], "RNG health missed a biased source")
    for _ in range(20):                       # healthy CSPRNG must always pass
        req(rng_health(secrets.token_bytes(2048)) == [], "RNG health false-positived on os.urandom")

    # 2l3. Private-key range guard + BIP32 invalid-key handling (fail closed).
    for _bad in (0, _N, _N + 1):
        _rej = False
        try:
            _priv_to_pub(_bad)
        except ValueError:
            _rej = True
        req(_rej, f"_priv_to_pub must reject out-of-range key {_bad}")
    req(_priv_to_pub(1).hex().startswith("0279be667e"), "_priv_to_pub(1) must still work")

    # 2m. Bit-level entropy collection + character-passphrase mapping.
    #     collect_bits prints run-time notices ([mix] / single-source warning);
    #     silence them here so --selftest output stays clean.
    import types as _types, io as _io, contextlib as _cl
    _osargs = _types.SimpleNamespace(dice=False, raw_dice=False, coins=False, force=False)
    with _cl.redirect_stdout(_io.StringIO()):
        _b = collect_bits(256, _osargs)
        _len132 = len(collect_bits(132, _osargs))     # non-byte-aligned length
    req(len(_b) == 256 and set(_b) <= set("01"), "collect_bits (OS) length/charset")
    req(len(bits_to_entropy(_b)) == 32, "bits_to_entropy")
    req(_len132 == 132, "collect_bits non-aligned length")
    # XOR must be correct AND fail closed on a length mismatch (never truncate).
    req(_xor_bits("1010", "0110") == "1100", "XOR truth table")
    req(_xor_bits("10110", "10110") == "00000", "XOR self-cancel")
    # NOTE: record the outcome in a flag rather than calling req() inside the
    # try. req() signals failure with SystemExit, which `except SystemExit`
    # would swallow, silently PASSING a test that had actually failed.
    _rejected = False
    try:
        _xor_bits("1" * 16, "1" * 8)
    except SystemExit:
        _rejected = True
    req(_rejected, "XOR must reject a length mismatch, not truncate")

    # 2n. --split specs are validated up front: good ones parse, bad ones must
    #     exit cleanly rather than raise a traceback part-way through a run.
    req(_parse_split("2-of-3") == (2, 3) and _parse_split("2of3") == (2, 3),
        "--split spec parsing")
    for _bad in ("banana", "5-of-3", "1-of-1", "0-of-0", "2-of-999", "2-of-3-of-4"):
        _rejected = False
        try:
            _parse_split(_bad)
        except SystemExit:
            _rejected = True
        req(_rejected, f"--split must reject {_bad!r}")
    # The device RNG must be drawn BEFORE any physical input is entered, so a
    # backdoored RNG cannot adapt its output to your rolls. Verify the call order.
    _order = []
    _real_os, _real_coin = os_bits, coin_bits
    globals()["os_bits"] = lambda n: (_order.append("os"), _real_os(n))[1]
    globals()["coin_bits"] = lambda n, f: (_order.append("physical"), "0" * n)[1]
    try:
        with _cl.redirect_stdout(_io.StringIO()):
            collect_bits(16, _types.SimpleNamespace(
                dice=False, raw_dice=False, coins=True, force=False))
    finally:
        globals()["os_bits"], globals()["coin_bits"] = _real_os, _real_coin
    req(_order == ["os", "physical"], f"device RNG must be drawn first, got {_order}")
    req(len(_CHARSET32) == 32 == len(set(_CHARSET32)), "charset must be 32 unique chars")
    req(not (set(_CHARSET32) & set("01IOl")), "charset must avoid ambiguous chars")
    req("".join(_CHARSET32[int(("00000" + "00001")[i:i + 5], 2)] for i in range(0, 10, 5)) == "AB",
        "charset mapping")

    # 3. Wordlist-dependent encoding + round-trip, if a wordlist is present.
    if words:
        req(words[0] == "abandon" and words[3] == "about", "wordlist is not the official list")
        # Wordlist authenticity (content hash vs the embedded official value) is
        # enforced in load_wordlist itself, so it also covers --force / custom lists
        # correctly; it is not re-checked here.
        mnem = entropy_to_mnemonic(bytes(16), words)
        req(mnem == ["abandon"] * 11 + ["about"], "wordlist encoding")
        req(verify_mnemonic(mnem, words), "round-trip verification")
        # Malformed word counts must be REJECTED cleanly, never crash the bit
        # arithmetic (an empty --mnemonic "" used to raise a raw ValueError).
        for _badlen in ([], ["abandon"], ["abandon"] * 11, ["abandon"] * 13,
                        ["abandon"] * 23, ["abandon"] * 25):
            req(not verify_mnemonic(_badlen, words),
                f"a {len(_badlen)}-word mnemonic must be rejected, not crash")
        _ppb = "0" * 11 + f"{3:011b}"
        req([words[int(_ppb[i:i + 11], 2)] for i in range(0, 22, 11)] == ["abandon", "about"],
            "word-passphrase mapping")

        # 3a. Bring-your-own-entropy: hex -> mnemonic matches the known vectors,
        #     and the entropy round-trips.
        req(entropy_to_mnemonic(entropy_from_hex("0" * 32), words) == ["abandon"] * 11 + ["about"],
            "entropy_from_hex 128-bit zero")
        req(entropy_to_mnemonic(entropy_from_hex("0" * 64), words)[-1] == "art",
            "entropy_from_hex 256-bit zero")
        _re = secrets.token_bytes(32)
        req(mnemonic_to_entropy(entropy_to_mnemonic(_re, words), words) == _re, "entropy round-trip")

        # 3b. Recovery helpers: the last word of a valid mnemonic is always among
        #     the candidates, and the counts match the checksum math (128 for 12
        #     words, 8 for 24). A single unknown word is always recoverable.
        req(len(last_words(["abandon"] * 11, words)) == 128
            and "about" in last_words(["abandon"] * 11, words), "last_words 12-word")
        req(len(last_words(["abandon"] * 23, words)) == 8
            and "art" in last_words(["abandon"] * 23, words), "last_words 24-word")
        _valid = entropy_to_mnemonic(bytes(range(32)), words)
        for _pos in (0, 11, 23):
            _partial = _valid[:_pos] + ["?"] + _valid[_pos + 1:]
            req(_valid[_pos] in complete_mnemonic(_partial, words), f"complete finds word at {_pos}")
        req(complete_mnemonic(_valid, words) is None, "complete rejects 0 placeholders")
        req(last_words(["abandon"] * 10, words) is None, "last_words rejects bad length")

        print("SELFTEST PASSED, algorithm and wordlist both verified against BIP39 vectors.")
    else:
        print("SELFTEST PASSED, algorithm verified (add english.txt to also test encoding).")


# --------------------------------------------------------------------------- #
# Output helpers: Tails reminder + optional hide/reveal/wipe
# --------------------------------------------------------------------------- #
def _require_two_sources(args) -> None:
    """Never generate from a single source: require a physical source (dice/coins);
    the device RNG is always mixed in, giving >= 2 independent sources."""
    if not (args.dice or args.raw_dice or args.coins) and not args.force:
        sys.exit("\nThis tool never generates from just ONE source. Add at least one\n"
                 "PHYSICAL source, --dice and/or --coins, and the device RNG is mixed\n"
                 "in automatically (>= 2 independent sources). Example:\n"
                 "    ... --dice     (dice XOR device RNG)\n"
                 "    ... --coins    (coins XOR device RNG)\n"
                 "Use --force ONLY if you accept a single source (device RNG alone).")


def _parse_split(spec: str):
    """Parse a T-of-N --split spec into (T, N), or exit with a clear message.

    Validated up front, before any secret is generated or printed, so a bad
    spec can never abort the run part-way through with a raw traceback.
    """
    try:
        t_str, n_str = spec.lower().replace("of", " ").replace("-", " ").split()
        t, n = int(t_str), int(n_str)
    except ValueError:
        sys.exit(f"--split must look like 2-of-3 (threshold-of-shares); got {spec!r}.")
    if not 2 <= t <= n <= 255:
        sys.exit(f"--split needs 2 <= threshold <= shares <= 255; got {t}-of-{n}.")
    return t, n


def recommend_tails() -> None:
    print("  " + "-" * 62)
    print("  SECURITY: generate secrets OFFLINE. The safe way is Tails booted from")
    print("  a USB with NO persistent storage and networking OFF. Generating on a")
    print("  normal OS exposes your keys to malware, only do it if you trust the")
    print("  machine 100%. (No script can stop screen-capture malware; a clean")
    print("  offline OS is the only real defense.)")
    print("  " + "-" * 62)


_MASK_HOLD_SECS = 0.6            # keep revealed this long after the last SPACE


def _ansi_ok() -> bool:
    """True if the terminal will act on ANSI escape codes. A Windows console
    ignores them (and prints them as junk) unless virtual-terminal processing
    is switched on, and Python never switches it on. Without it the mask cannot
    redraw over the seed and the closing wipe does nothing, so the seed would
    stay on screen while the tool said it was gone. Switch it on here and put
    the console's original mode back when the program exits."""
    if os.name != "nt":
        return True
    try:
        import atexit
        import ctypes
        from ctypes import wintypes
        k32 = ctypes.WinDLL("kernel32")
        k32.GetStdHandle.restype = wintypes.HANDLE
        k32.GetStdHandle.argtypes = [wintypes.DWORD]
        k32.GetConsoleMode.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
        k32.SetConsoleMode.argtypes = [wintypes.HANDLE, wintypes.DWORD]
        h = k32.GetStdHandle(-11 & 0xFFFFFFFF)   # STD_OUTPUT_HANDLE
        mode = wintypes.DWORD()
        if not k32.GetConsoleMode(h, ctypes.byref(mode)):
            return False
        if mode.value & 0x0004:                  # ENABLE_VIRTUAL_TERMINAL_PROCESSING
            return True
        if not k32.SetConsoleMode(h, mode.value | 0x0004):
            return False
        atexit.register(k32.SetConsoleMode, h, mode.value)
        return True
    except Exception:
        return False


def _read_key(timeout: float):
    """Return one character typed within `timeout` seconds, else None.
    Cross-platform (msvcrt on Windows, termios/select elsewhere)."""
    if os.name == "nt":                                  # pragma: no cover
        import msvcrt
        import time as _t
        end = _t.monotonic() + timeout
        while _t.monotonic() < end:
            if msvcrt.kbhit():
                return msvcrt.getwch()
            _t.sleep(0.01)
        return None
    import select
    r, _, _ = select.select([sys.stdin], [], [], timeout)
    return sys.stdin.read(1) if r else None


def _hold_to_reveal(header, masked, revealed, footer) -> bool:
    """Show `masked` and reveal `revealed` only while SPACE is held (released =
    re-hidden); R latches a steady reveal; Enter/Q wipes and finishes. Returns
    True on success, False if the terminal can't do it (caller prints plainly).

    A terminal cannot see key-release, so 'held' is inferred from the keyboard's
    auto-repeat: revealed while SPACE repeats arrive, re-hidden after a short gap.
    """
    if not _ansi_ok():
        return False
    if os.name != "nt":
        try:
            import termios, tty            # noqa: F401  (probe availability)
        except Exception:
            return False
    for ln in header:
        print(ln)
    for ln in footer:                       # static info sits ABOVE the secret
        print(ln)
    import time as _t
    region = len(masked)                    # secret lines; status is the +1th
    state = {"shown": False, "latch": False}

    def paint(first):
        out = [] if first else [f"\033[{region}F"]     # cursor to 1st secret line
        lines = revealed if (state["shown"] or state["latch"]) else masked
        out += ["\033[K" + ln + "\n" for ln in lines]
        tag = "[ REVEALED ]" if (state["shown"] or state["latch"]) else "[ hidden ]"
        hint = ("latched, press R to hide again" if state["latch"]
                else "hold SPACE to reveal · R = keep shown · Enter/Q = done")
        out.append("\033[K  " + tag + "   " + hint)
        sys.stdout.write("".join(out))
        sys.stdout.flush()

    old = None
    try:
        if os.name != "nt":
            import termios, tty
            old = termios.tcgetattr(sys.stdin)
            tty.setcbreak(sys.stdin.fileno())
        paint(True)
        last_space = 0.0
        while True:
            ch = _read_key(0.05)
            now = _t.monotonic()
            if ch == " ":
                last_space = now
            elif ch in ("r", "R"):
                state["latch"] = not state["latch"]
            elif ch in ("\r", "\n", "q", "Q", "\x03", "\x04"):   # Enter/Q/Ctrl-C/-D
                break
            want = state["latch"] or (now - last_space <= _MASK_HOLD_SECS)
            if want != state["shown"]:
                state["shown"] = want
                paint(False)
    except Exception:
        return False
    finally:
        if old is not None:
            import termios
            termios.tcsetattr(sys.stdin, termios.TCSADRAIN, old)
    sys.stdout.write("\n")
    print("\033[2J\033[3J\033[H", end="")   # wipe screen + scrollback
    print("  (screen wiped, the secret is no longer shown)")
    return True


def show_secret(header, masked, revealed, footer, hide: bool) -> None:
    """Display a secret. Default (hide=True) on an interactive terminal: masked,
    revealed only while SPACE is held. Otherwise (piped, --show, or if the
    terminal can't support it) print it plainly so it is NEVER unreadable.

    NOTE: masking only defeats shoulder-surfing/scrollback. It does NOT stop
    screen-recording/screenshot malware, only a clean offline OS does.
    """
    interactive = hide and sys.stdin.isatty() and sys.stdout.isatty()
    if interactive and _hold_to_reveal(header, masked, revealed, footer):
        return
    for ln in header + revealed + footer:   # plain fallback (always readable)
        print(ln)
    if interactive:
        print("  (This terminal cannot mask or wipe the secret, so it is shown plainly.")
        print("   Close this window once you have written it down.)")


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #
def main():
    ap = argparse.ArgumentParser(description="Offline BIP39 mnemonic generator.")
    ap.add_argument("--words", type=int, default=24, choices=sorted(WORDS_TO_ENT_BITS),
                    help="number of words (default 24)")
    ap.add_argument("--wordlist", default="english.txt",
                    help="path to official BIP39 English wordlist (default ./english.txt)")
    ap.add_argument("--dice", action="store_true",
                    help="your d6 rolls, SHA-256 whitened (unbiased, fewer rolls)")
    ap.add_argument("--raw-dice", dest="raw_dice", action="store_true",
                    help="your d6 rolls mapped 1:1 to bits, no hashing (5/6 discarded)")
    ap.add_argument("--coins", action="store_true",
                    help="entropy from coin flips (heads=1, tails=0); combinable with --dice")
    ap.add_argument("--passphrase-words", dest="pp_words", type=int, default=None, metavar="N",
                    help="generate an N-word passphrase (recommend 9-12), then exit")
    ap.add_argument("--passphrase-chars", dest="pp_chars", type=int, default=None, metavar="L",
                    help="generate an L-character random passphrase (use 50 for Trezor), then exit")
    ap.add_argument("--show", action="store_true",
                    help="print the secret in the clear (default: masked, hold SPACE to reveal)")
    ap.add_argument("--force", action="store_true",
                    help="proceed despite a dice/coin quality FAIL, or with a single source; "
                         "it does NOT lower the entropy floors (those are absolute)")
    ap.add_argument("--show-seed", action="store_true", help="also derive and print the BIP39 seed")
    ap.add_argument("--passphrase", default="", help="optional BIP39 passphrase (seed + addresses)")
    ap.add_argument("--mnemonic", default=None,
                    help="derive from an EXISTING mnemonic instead of generating (quote it)")
    ap.add_argument("--addresses", type=int, default=0, metavar="N",
                    help="also derive N addresses (0 = none)")
    ap.add_argument("--type", default="bip84", choices=["bip44", "bip49", "bip84", "bip86", "all"],
                    help="address type: bip44/49/84/86 (taproot) or all (default bip84)")
    ap.add_argument("--testnet", action="store_true",
                    help="derive testnet addresses/keys (tb1..., coin_type 1') for safe practice")
    ap.add_argument("--entropy", default=None, metavar="HEX",
                    help="build the mnemonic from this exact hex entropy (advanced/verify), then derive")
    ap.add_argument("--last-word", dest="last_word", default=None, metavar="WORDS",
                    help="given the first 11/14/17/20/23 words, list every valid final word")
    ap.add_argument("--complete", default=None, metavar="WORDS",
                    help="given a mnemonic with one '?', list words that make the checksum valid")
    ap.add_argument("--account", type=int, default=0, help="account index (default 0)")
    ap.add_argument("--change", type=int, default=0, choices=[0, 1],
                    help="0 = receive chain, 1 = change chain (default 0)")
    ap.add_argument("--show-keys", action="store_true",
                    help="also print each address's WIF private key (sensitive!)")
    ap.add_argument("--xpub", action="store_true",
                    help="also print the account extended public key (for watch-only wallets)")
    ap.add_argument("--qr", action="store_true", help="render the xpub as a QR code (needs --xpub)")
    ap.add_argument("--fingerprint", action="store_true",
                    help="print a short non-secret seed fingerprint (compare two backups safely)")
    ap.add_argument("--split", metavar="T-of-N", default=None,
                    help="split the seed entropy into N shares, any T reconstruct (e.g. 2-of-3)")
    ap.add_argument("--recover", action="store_true",
                    help="reconstruct a mnemonic from shares (paste them, blank line to finish)")
    ap.add_argument("--online-ack", dest="online_ack", action="store_true",
                    help="acknowledge you are online and generate anyway (NOT recommended)")
    ap.add_argument("--verify-self", dest="verify_self", action="store_true",
                    help="print this script's SHA-256 (compare to a value you trust) and exit")
    ap.add_argument("--selftest", action="store_true", help="verify correctness and exit")
    args = ap.parse_args()

    if args.verify_self:
        digest = script_sha256()
        print(f"bip39gen.py SHA-256: {digest}")
        side = os.path.join(os.path.dirname(os.path.abspath(__file__)), "bip39gen.sha256")
        if os.path.exists(side):
            # Lower-case it: Windows Get-FileHash prints the hash in upper case.
            try:
                with open(side) as fh:
                    expected = fh.read().split()[0].lower()
            except (OSError, UnicodeDecodeError, IndexError):
                expected = None
            if expected is None:
                print("bip39gen.sha256 is empty or unreadable; compare the hash above by hand.")
            else:
                print("MATCH, script is unmodified." if expected == digest
                      else f"MISMATCH, expected {expected}\n  The script has been altered. Do NOT use it.")
        else:
            print("Record this hash now (e.g. into bip39gen.sha256) to detect future tampering.")
        return

    if args.selftest:
        # If a wordlist file is present, load it: a TAMPERED wordlist must make
        # --selftest fail loudly, not silently fall back. Only a genuinely absent
        # file runs the algorithm-only self-test.
        words = load_wordlist(args.wordlist, args.force) if os.path.exists(args.wordlist) else None
        selftest(words)
        return

    # Validate numeric/format arguments BEFORE any real work, so a bad flag
    # fails immediately and cleanly instead of raising a traceback mid-run,
    # possibly after a secret has already been printed to the screen.
    if not 0 <= args.account < 0x80000000:
        sys.exit(f"--account must be between 0 and {0x80000000 - 1} "
                 f"(the BIP32 hardened range); got {args.account}.")
    if args.addresses < 0:
        sys.exit(f"--addresses cannot be negative; got {args.addresses}.")
    if args.pp_words is not None and args.pp_words < 1:
        sys.exit(f"--passphrase-words must be at least 1; got {args.pp_words}.")
    if args.pp_chars is not None and args.pp_chars < 1:
        sys.exit(f"--passphrase-chars must be at least 1; got {args.pp_chars}.")
    split_tn = _parse_split(args.split) if args.split else None

    words = load_wordlist(args.wordlist, args.force)
    # Always self-test before producing anything you might trust with money.
    selftest(words)

    net = "testnet" if args.testnet else "mainnet"

    # ---- recovery helpers: complete a mnemonic with one unknown/last word ----
    if args.last_word is not None or args.complete is not None:
        # A near-complete mnemonic is a live secret (also in argv/history), so
        # apply the same air-gap guard as any other secret handling.
        if looks_online() and not args.online_ack:
            sys.exit("\nREFUSING: this machine appears online. The words you passed are a\n"
                     "near-complete secret (also visible in argv and shell history). Run this\n"
                     "on an offline machine, or pass --online-ack to override.")
        if args.last_word is not None:
            prefix = unicodedata.normalize("NFKD", args.last_word).lower().split()
            cands = last_words(prefix, words)
            if cands is None:
                sys.exit(f"--last-word needs the first 11/14/17/20/23 words (valid BIP39 words); "
                         f"got {len(prefix)}.")
            print(f"\n  {len(cands)} valid final word(s) for these {len(prefix)} words:")
        else:
            partial = unicodedata.normalize("NFKD", args.complete).lower().split()
            cands = complete_mnemonic(partial, words)
            if cands is None:
                sys.exit("--complete needs a 12/15/18/21/24-word mnemonic with exactly one '?' "
                         "placeholder, and all other words valid BIP39 words.")
            i = partial.index("?")
            print(f"\n  {len(cands)} word(s) make position {i+1} checksum-valid:")
        print("  " + "  ".join(cands) if cands else "  (none, another word is also wrong, "
              "or the order is off)")
        print("\n  Pick the candidate that matches what you meant to write. If several fit,\n"
              "  compare each full mnemonic's addresses against one you already know.")
        return

    # ---- passphrase generator: word-based or character-based ----
    if args.pp_words is not None or args.pp_chars is not None:
        if args.pp_words is not None and args.pp_chars is not None:
            sys.exit("Choose either --passphrase-words or --passphrase-chars, not both.")
        if args.dice and args.raw_dice:
            sys.exit("Choose either --dice or --raw-dice, not both.")
        _require_two_sources(args)
        if looks_online() and not args.online_ack:
            sys.exit("\nREFUSING: this machine appears online. A passphrase generated here\n"
                     "must be treated as exposed. Disconnect networking, or pass --online-ack.")
        recommend_tails()
        if args.pp_words is not None:
            n = args.pp_words
            # HARD floor, deliberately NOT overridable by --force. A BIP39
            # passphrase is protected only by PBKDF2-HMAC-SHA512 at 2048
            # iterations, which is cheap to brute-force, so a short passphrase
            # is genuinely crackable no matter how good the entropy source was.
            if n < 9:
                sys.exit(f"--passphrase-words minimum is 9 words (99 bits); you asked for {n} "
                         f"(~{n*11} bits).\nThis floor is ABSOLUTE: --force does not override it. "
                         f"A shorter passphrase is\nbrute-forceable (BIP39 uses only 2048 PBKDF2 "
                         f"iterations). Use 9 or more.")
            phrase = word_passphrase(n, words, args)
            bits, label = n * 11, f"{n} words"
        else:
            L = args.pp_chars
            # HARD floor, see the note above; --force does not lower it.
            if L < 20:
                sys.exit(f"--passphrase-chars minimum is 20 chars (100 bits); you asked for {L} "
                         f"(~{L*5} bits).\nThis floor is ABSOLUTE: --force does not override it. "
                         f"A shorter passphrase is\nbrute-forceable (BIP39 uses only 2048 PBKDF2 "
                         f"iterations). Use 20 or more.")
            phrase = char_passphrase(L, args)
            bits, label = L * 5, f"{L} characters"
        strength = ("weak" if bits < 64 else "adequate" if bits < 80
                    else "strong" if bits < 112 else "very strong")

        _pp_header = ["\n" + "=" * 66, "  BIP39 PASSPHRASE (the '25th word')", "=" * 66]
        _pp_footer = [f"  {label}   ~{bits} bits ({strength})   length: {len(phrase)} chars"]
        if len(phrase) > 50:
            _pp_footer += ["  NOTE: longer than 50 chars, a Trezor accepts only 50. For Trezor,",
                           "        use  --passphrase-chars 50  instead."]
        _pp_footer += ["  MEMORIZE it and back it up SEPARATELY from the seed. It turns your",
                       "  seed into an entirely different wallet; lose it and those funds are gone.",
                       "=" * 66]
        show_secret(_pp_header, ["  " + "•" * len(phrase)], ["  " + phrase], _pp_footer, not args.show)
        return

    # ---- recovery mode: rebuild a mnemonic from Shamir shares ----
    if args.recover:
        # Shares rebuild a live seed, so apply the same air-gap guard as every
        # other path that handles a secret.
        if looks_online() and not args.online_ack:
            sys.exit("\nREFUSING: this machine appears online. The shares rebuild a live seed.\n"
                     "Run this on an offline machine, or pass --online-ack to override.")
        print("Paste shares, one per line; blank line when done:")
        parts, meta = [], None
        while True:
            try:
                line = input("  share: ").strip()
            except EOFError:
                break
            if not line:
                break
            # A bad share is rejected on its own line, so one typo does not
            # throw away the shares already entered.
            try:
                t, n_tot, idx, data = _share_decode(line)
            except ValueError as exc:
                print(f"    rejected: {exc}. Type that share again.")
                continue
            if not (2 <= t <= n_tot and 1 <= idx <= n_tot and len(data) in (16, 20, 24, 28, 32)):
                print("    rejected: this is not a share made by --split. Type it again.")
                continue
            if meta is None:
                meta = (t, n_tot, len(data))
            elif (t, n_tot, len(data)) != meta:
                print("    rejected: this share belongs to a DIFFERENT split (its threshold, share")
                print("    count or seed length differ from the first share). Skipped.")
                continue
            if any(idx == p[0] for p in parts):
                print(f"    share {idx} was already entered. Skipped.")
                continue
            parts.append((idx, data))
        thr = meta[0] if meta else None
        if thr is None or len(parts) < thr:
            sys.exit(f"Need {thr or '?'} shares; got {len(parts)}. Nothing recovered.")
        entropy = shamir_combine(parts[:thr])
        # Any `thr` shares rebuild SOME entropy, and any entropy encodes to a
        # checksum-valid mnemonic, so the checksum cannot catch shares mixed
        # from two different splits. An extra share can: every share of one
        # split lies on the same polynomial, so swapping it in must rebuild the
        # same entropy.
        for extra in parts[thr:]:
            if shamir_combine(parts[:thr - 1] + [extra]) != entropy:
                sys.exit("\nRecovery failed: these shares do not all come from the SAME split.\n"
                         "At least one belongs to a different backup. Nothing recovered.")
        mnemonic = entropy_to_mnemonic(entropy, words)
        if not verify_mnemonic(mnemonic, words):
            sys.exit("INTERNAL ERROR: recovered entropy did not encode to a valid mnemonic. Aborting.")
        # The recovered mnemonic is the seed, mask it like any other secret.
        _fp = seed_fingerprint(mnemonic_to_seed(" ".join(mnemonic), ""))
        _check = ("  Checked: the extra share(s) agree with the others." if len(parts) > thr else
                  f"  Only {thr} shares were entered, so they could not be cross-checked. Compare the")
        _ftr = [f"  fingerprint (without passphrase): {_fp}", _check]
        if len(parts) == thr:
            _ftr += ["  fingerprint above with the one printed when you split. If they differ,",
                     "  a share came from a different backup. Entering one extra share checks it."]
        show_secret(["\n  Recovered mnemonic (" + str(len(mnemonic)) + " words):"],
                    ["  " + " ".join("•" * 4 for _ in mnemonic)],
                    ["  " + " ".join(mnemonic)],
                    _ftr,
                    not args.show)
        return

    # ---- obtain the mnemonic (from an existing one, or generate) ----
    if args.mnemonic is not None:
        # A real mnemonic is a live secret. Apply the same air-gap guard as
        # generation. (It is also in argv/shell history, so this path is best
        # used only on an offline machine.)
        if looks_online() and not args.online_ack:
            sys.exit("\nREFUSING: this machine appears to be online. The mnemonic you passed\n"
                     "is a live secret (also visible in argv and shell history). Run this on\n"
                     "an offline machine, or pass --online-ack to override.")
        mnemonic = unicodedata.normalize("NFKD", args.mnemonic).lower().split()
        if not verify_mnemonic(mnemonic, words):
            sys.exit("Provided mnemonic is invalid (unknown word or bad checksum).")
        entropy = mnemonic_to_entropy(mnemonic, words)
    elif args.entropy is not None:
        # User-supplied entropy: used VERBATIM (not mixed with the device RNG).
        # Still a live secret, so keep the air-gap guard.
        if looks_online() and not args.online_ack:
            sys.exit("\nREFUSING: this machine appears online. Entropy you pass becomes a\n"
                     "live seed (also visible in argv/history). Run offline, or --online-ack.")
        entropy = entropy_from_hex(args.entropy)
        print("  NOTE: mnemonic built from YOUR supplied entropy, used verbatim (the device")
        print("  RNG is NOT mixed in). Its randomness quality is entirely your responsibility.")
        mnemonic = entropy_to_mnemonic(entropy, words)
        if not verify_mnemonic(mnemonic, words):
            sys.exit("INTERNAL ERROR: entropy failed to encode to a valid mnemonic. Aborting.")
    else:
        # Air-gap guard: refuse to mint a NEW seed on a networked machine.
        if looks_online() and not args.online_ack:
            sys.exit("\nREFUSING: this machine appears to be online (an active network route\n"
                     "was detected). A seed generated here must be treated as exposed.\n"
                     "Disconnect all networking and retry, or pass --online-ack to override.")
        if args.dice and args.raw_dice:
            sys.exit("Choose either --dice or --raw-dice, not both.")
        _require_two_sources(args)
        recommend_tails()
        entropy = bits_to_entropy(collect_bits(WORDS_TO_ENT_BITS[args.words], args))
        mnemonic = entropy_to_mnemonic(entropy, words)
        if not verify_mnemonic(mnemonic, words):
            sys.exit("INTERNAL ERROR: generated mnemonic failed checksum verification. Aborting.")

    seed = mnemonic_to_seed(" ".join(mnemonic), args.passphrase)

    if args.mnemonic is not None and not args.show_seed:
        # You PROVIDED these words (e.g. to derive addresses or verify a backup).
        # Don't show them back, you already have them, and re-masking a secret you
        # just typed only buries what you actually asked for below. Just confirm it.
        print(f"\n  ✓ Valid {len(mnemonic)}-word mnemonic. Deriving what you asked for below.")
    else:
        # Generated (or --entropy, or explicit --show-seed): display the secret,
        # masked with hold-to-reveal on a terminal (see show_secret).
        _mn_header = ["\n" + "=" * 66, f"  BIP39 mnemonic ({len(mnemonic)} words)", "=" * 66]
        _mn_revealed = [f"  {i:2}. {w}" for i, w in enumerate(mnemonic, 1)]
        _mn_masked = [f"  {i:2}. " + "•" * 8 for i in range(1, len(mnemonic) + 1)]
        if args.show_seed:
            _mn_revealed.append(f"  BIP39 seed (hex): {seed.hex()}")
            _mn_masked.append("  BIP39 seed (hex): " + "•" * 32)
        show_secret(_mn_header, _mn_masked, _mn_revealed, ["=" * 66], not args.show)
    if args.fingerprint:
        print(f"  seed fingerprint: {seed_fingerprint(seed)}   (non-secret; matches iff seeds match)")

    kinds = ["bip44", "bip49", "bip84", "bip86"] if args.type == "all" else [args.type]

    if args.addresses > 0:
        for kind in kinds:
            label, rows = derive_addresses(seed, kind, args.account, args.change, args.addresses, net)
            print(f"  {kind.upper()}, {label}   account {args.account}, "
                  f"{'change' if args.change else 'receive'} chain"
                  f"{'   [TESTNET]' if net == 'testnet' else ''}")
            print("  " + "-" * 62)
            for path, addr, w in rows:
                print(f"  {path:22} {addr}")
                if args.show_keys:
                    print(f"  {'':22} priv(WIF): {w}")
            print("=" * 66)

    if args.xpub:
        coin = NETWORKS[net]["coin"]
        for kind in kinds:
            node = derive_node(seed, f"m/{PURPOSES[kind][0]}'/{coin}'/{args.account}'")
            xp = serialize_xpub(kind, node, net)
            print(f"  {kind.upper()} account xpub (watch-only, "
                  f"m/{PURPOSES[kind][0]}'/{coin}'/{args.account}'):")
            print(f"  {xp}")
            if args.qr:
                if print_qr(xp):
                    print("  This QR encodes the xpub above (verified by --selftest's own decoder).")
                    print("  It needs a 256-colour terminal and a large window to scan. If it will")
                    print("  not scan, don't worry: an xpub is PUBLIC (watch-only, cannot spend), so")
                    print("  just copy the TEXT above and import it, e.g. Sparrow Wallet, Electrum.")
                    print("  (Trezor Suite is for use WITH a Trezor device, not xpub watch-only import.)")
                else:
                    print("  (No QR: the xpub is too long for the built-in QR sizes, or this")
                    print("   terminal cannot draw colours. Use the text above.)")
            print("=" * 66)

    if split_tn:
        t, n = split_tn                      # already validated in main()
        shares = shamir_split(entropy, t, n)
        # Shares are seed-equivalent (any t of them rebuild it), so mask them the
        # same way as the seed: hidden until SPACE is held (R to latch), on a TTY.
        _sp_header = ["\n" + "=" * 66,
                      f"  SHAMIR BACKUP, any {t} of these {n} shares rebuild the seed",
                      "=" * 66]
        _sp_revealed = [f"    share {x}: {_share_encode(t, n, x, data)}" for x, data in shares]
        _sp_masked = [f"    share {x}: " + "•" * 24 for x, _ in shares]
        _sp_fp = seed_fingerprint(mnemonic_to_seed(" ".join(mnemonic), ""))
        _sp_footer = [
            "=" * 66,
            f"  fingerprint (without passphrase): {_sp_fp}   (non-secret)",
            "  Write it next to each share. --recover prints the same value, which",
            "  proves the shares you combined all came from THIS split.",
            f"  Store shares in SEPARATE places. Fewer than {t} reveal NOTHING.",
            "  The BIP39 passphrase (25th word) is NOT in these shares. If this wallet",
            "  uses one, store it SEPARATELY, the shares alone will not recover the funds.",
            "  WARNING: this is a CUSTOM Shamir split over GF(256). It is NOT SLIP-39,",
            "  so no Trezor, Keystone, or other wallet can restore these shares, and no",
            "  standard tool can either. ONLY this script's --recover reads them. Keep a",
            "  copy of bip39gen.py with your shares, and keep a normal written copy of",
            "  the seed words too unless you fully accept that dependency.",
            "=" * 66]
        show_secret(_sp_header, _sp_masked, _sp_revealed, _sp_footer, not args.show)

    print("  Write the WORDS on paper/metal now. Do NOT screenshot, copy,")
    print("  cloud-sync, or leave them in your shell history/scrollback.")
    print("  Addresses/xpubs are safe to share; the mnemonic and WIF keys are NOT.")
    print("  If this machine has ever been online, treat the seed as EXPOSED.")
    print("=" * 66 + "\n")


if __name__ == "__main__":
    main()
