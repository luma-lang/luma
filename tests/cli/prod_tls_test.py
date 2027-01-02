#!/usr/bin/env python3
"""End-to-end regression suite for Phase 2 (match/trait/async), Phase 3 (crypto/gzip/DNS/IPv6),
and Phase 4 (9-version builtin SSL/TLS/DTLS + OpenSSL interop)."""

import base64
import gzip
import hashlib
import hmac
import os
import re
import select
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import zlib

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
LUMA = sys.argv[1] if len(sys.argv) > 1 else os.path.join(ROOT, "build", "luma")


# --- Pure-Python reference AEAD & HKDF helpers (zero external dependencies) ---

_AES_SBOX = (
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16,
)
_AES_RCON = (0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36)


def _xtime(a: int) -> int:
    return ((a << 1) ^ 0x1b) & 0xff if a & 0x80 else (a << 1)


def _aes_expand(key: bytes) -> list[bytes]:
    nk = len(key) // 4
    nr = nk + 6
    w = [list(key[i:i + 4]) for i in range(0, len(key), 4)]
    for i in range(nk, 4 * (nr + 1)):
        t = w[i - 1][:]
        if i % nk == 0:
            t = [_AES_SBOX[t[1]] ^ _AES_RCON[i // nk - 1], _AES_SBOX[t[2]], _AES_SBOX[t[3]], _AES_SBOX[t[0]]]
        elif nk > 6 and i % nk == 4:
            t = [_AES_SBOX[b] for b in t]
        w.append([w[i - nk][j] ^ t[j] for j in range(4)])
    return [bytes(sum(w[r * 4:r * 4 + 4], [])) for r in range(nr + 1)]


def _aes_enc_block(rk: list[bytes], blk: bytes) -> bytes:
    s = [blk[i] ^ rk[0][i] for i in range(16)]
    for r in range(1, len(rk) - 1):
        s = [_AES_SBOX[b] for b in s]
        s = [s[0], s[5], s[10], s[15], s[4], s[9], s[14], s[3],
             s[8], s[13], s[2], s[7], s[12], s[1], s[6], s[11]]
        out = [0] * 16
        for c in range(0, 16, 4):
            a0, a1, a2, a3 = s[c], s[c + 1], s[c + 2], s[c + 3]
            t = a0 ^ a1 ^ a2 ^ a3
            out[c] = a0 ^ t ^ _xtime(a0 ^ a1)
            out[c + 1] = a1 ^ t ^ _xtime(a1 ^ a2)
            out[c + 2] = a2 ^ t ^ _xtime(a2 ^ a3)
            out[c + 3] = a3 ^ t ^ _xtime(a3 ^ a0)
        s = [out[i] ^ rk[r][i] for i in range(16)]
    s = [_AES_SBOX[b] for b in s]
    s = [s[0], s[5], s[10], s[15], s[4], s[9], s[14], s[3],
         s[8], s[13], s[2], s[7], s[12], s[1], s[6], s[11]]
    return bytes(s[i] ^ rk[-1][i] for i in range(16))


def _ghash_mul(x: int, y: int) -> int:
    z = 0
    v = y
    for i in range(127, -1, -1):
        if (x >> i) & 1:
            z ^= v
        v = ((v >> 1) ^ (0xe1 << 120)) if (v & 1) else (v >> 1)
    return z


def ref_aes_gcm_enc(key: bytes, iv: bytes, aad: bytes, pt: bytes) -> bytes:
    rk = _aes_expand(key)
    h = int.from_bytes(_aes_enc_block(rk, bytes(16)), "big")
    s0 = _aes_enc_block(rk, iv + b"\x00\x00\x00\x01")
    ct = bytearray()
    ctr = 2
    for off in range(0, len(pt), 16):
        ks = _aes_enc_block(rk, iv + struct.pack(">I", ctr))
        ctr += 1
        blk = pt[off:off + 16]
        ct.extend(blk[i] ^ ks[i] for i in range(len(blk)))
    y = 0
    for data in (aad, bytes(ct)):
        for off in range(0, len(data), 16):
            chunk = data[off:off + 16].ljust(16, b"\x00")
            y = _ghash_mul(y ^ int.from_bytes(chunk, "big"), h)
    y = _ghash_mul(y ^ (((len(aad) * 8) << 64) | (len(ct) * 8)), h)
    tag = bytes(y.to_bytes(16, "big")[i] ^ s0[i] for i in range(16))
    return bytes(ct) + tag


def _rotl32(v: int, c: int) -> int:
    return ((v << c) & 0xffffffff) | (v >> (32 - c))


def _chacha_block(key: bytes, counter: int, nonce: bytes) -> bytes:
    st = list(struct.unpack("<4I8I1I3I", b"expand 32-byte k" + key + struct.pack("<I", counter) + nonce))
    w = st[:]
    for _ in range(10):
        for a, b, c, d in ((0, 4, 8, 12), (1, 5, 9, 13), (2, 6, 10, 14), (3, 7, 11, 15),
                           (0, 5, 10, 15), (1, 6, 11, 12), (2, 7, 8, 13), (3, 4, 9, 14)):
            w[a] = (w[a] + w[b]) & 0xffffffff
            w[d] = _rotl32(w[d] ^ w[a], 16)
            w[c] = (w[c] + w[d]) & 0xffffffff
            w[b] = _rotl32(w[b] ^ w[c], 12)
            w[a] = (w[a] + w[b]) & 0xffffffff
            w[d] = _rotl32(w[d] ^ w[a], 8)
            w[c] = (w[c] + w[d]) & 0xffffffff
            w[b] = _rotl32(w[b] ^ w[c], 7)
    return struct.pack("<16I", *((w[i] + st[i]) & 0xffffffff for i in range(16)))


def _poly1305_mac(key32: bytes, msg: bytes) -> bytes:
    r = int.from_bytes(key32[:16], "little") & 0x0ffffffc0ffffffc0ffffffc0fffffff
    s = int.from_bytes(key32[16:32], "little")
    p = (1 << 130) - 5
    acc = 0
    for i in range(0, len(msg), 16):
        blk = msg[i:i + 16]
        acc = ((acc + int.from_bytes(blk + b"\x01", "little")) * r) % p
    return ((acc + s) & ((1 << 128) - 1)).to_bytes(16, "little")


def ref_chacha20_poly1305_enc(key: bytes, nonce: bytes, aad: bytes, pt: bytes) -> bytes:
    otk = _chacha_block(key, 0, nonce)[:32]
    ct = bytearray()
    ctr = 1
    for off in range(0, len(pt), 64):
        ks = _chacha_block(key, ctr, nonce)
        ctr += 1
        blk = pt[off:off + 64]
        ct.extend(blk[i] ^ ks[i] for i in range(len(blk)))
    pad1 = b"\x00" * ((16 - len(aad) % 16) % 16)
    pad2 = b"\x00" * ((16 - len(ct) % 16) % 16)
    mac_in = aad + pad1 + bytes(ct) + pad2 + struct.pack("<QQ", len(aad), len(ct))
    return bytes(ct) + _poly1305_mac(otk, mac_in)


def ref_hkdf_extract_hex(salt: bytes, ikm: bytes) -> str:
    if not salt:
        salt = bytes(32)
    return hmac.new(salt, ikm, hashlib.sha256).hexdigest()


def ref_hkdf_expand_hex(prk_hex: str, info: bytes, length: int) -> str:
    prk = bytes.fromhex(prk_hex)
    out = bytearray()
    t = b""
    counter = 1
    while len(out) < length:
        t = hmac.new(prk, t + info + bytes([counter]), hashlib.sha256).digest()
        out.extend(t)
        counter += 1
    return bytes(out[:length]).hex()


def find_free_port(family=socket.AF_INET, socktype=socket.SOCK_STREAM, host="127.0.0.1") -> int:
    with socket.socket(family, socktype) as s:
        s.bind((host, 0))
        return s.getsockname()[1]


def build_and_run(td: str, name: str, src: str, args=None, *, flags=()) -> str:
    lm = os.path.join(td, f"{name}.lm")
    exe = os.path.join(td, f"{name}.bin")
    with open(lm, "w", encoding="utf-8") as f:
        f.write(src)
    subprocess.check_call([LUMA, "build", *flags, lm, "-o", exe], stdout=subprocess.DEVNULL)
    r = subprocess.run([exe] + (args or []), capture_output=True, text=True, timeout=20)
    assert r.returncode == 0, f"{name} rc={r.returncode}: {r.stdout} {r.stderr}"
    return r.stdout


def test_core_language(td: str):
    out = build_and_run(td, "core_lang", """
import * as time from "time";

trait Area {
    function area(self): i64;
}

struct Rect { w: i64; h: i64; }
impl Area for Rect {
    function area(self): i64 { return self.w * self.h; }
}

function measure<T: Area>(x: T): i64 {
    return x.area();
}

async function work(v: i64): i64 {
    time.sleepUs(10000);
    return match (v) {
        1 => 10,
        2 => 20,
        _ => v * 3
    };
}

function main(): i64 {
    const r = Rect { w: 7, h: 6 };
    const f1 = work(2);
    const f2 = work(9);
    let match = r.w == 7;
    let async = 0;
    let await = 0;
    if (match) { match = true; }
    const sum = measure(r) + (await f1) + (await f2) + async + await;
    println(sum);
    return 0;
}
""")
    assert out.strip() == "89", f"core_lang mismatch: {out!r}"
    print("[PASS] Phase 2: match + trait/impl + <T: Trait> + async/await")


def test_phase3_stdlib(td: str):
    gz_file = os.path.join(td, "sample.gz")
    out = build_and_run(td, "p3_stdlib", f"""
import * as crypto from "crypto";
import * as gzip from "gzip";
import * as net from "net";
import * as fs from "fs";

function hexBytes(buf: u8[], n: i64): str {{
    let sb = StringBuilder.new();
    const h = "0123456789abcdef";
    for (let i: i64 = 0; i < n; i = i + 1) {{
        const b = buf[i] as i64;
        sb.appendByte(h[(b >> 4) & 15]);
        sb.appendByte(h[b & 15]);
    }}
    return sb.toString();
}}

function main(): i64 {{
    println(crypto.sha1("abc"));
    println(crypto.sha384("abc"));
    let k16: u8[16] = [0; 16];
    let iv: u8[12] = [0; 12];
    let empty = Vec<u8>.new();
    let z16: u8[16] = [0; 16];
    let out1: u8[32] = [0; 32];
    let out2: u8[64] = [0; 64];
    const n1 = crypto.aes128GcmEncrypt(k16, iv, empty, empty, out1);
    const n2 = crypto.aes128GcmEncrypt(k16, iv, empty, z16, out2);
    println(hexBytes(out1, n1));
    println(hexBytes(out2, n2));

    let aPriv: u8[32] = [
        0x77,0x07,0x6d,0x0a,0x73,0x18,0xa5,0x7d,0x3c,0x16,0xc1,0x72,0x51,0xb2,0x66,0x45,
        0xdf,0x4c,0x2f,0x87,0xeb,0xc0,0x99,0x2a,0xb1,0x77,0xfb,0xa5,0x1d,0xb9,0x2c,0x2a
    ];
    let aPub: u8[32] = [0; 32];
    crypto.x25519Public(aPriv, aPub);
    println(hexBytes(aPub, 32));

    let msg: u8[9] = [49, 50, 51, 52, 53, 54, 55, 56, 57];
    println(gzip.crc32(msg));
    let gz: u8[128] = [0; 128];
    const gn = gzip.compress(msg, gz);
    fs.writeBytes("{gz_file}", gz, gn);
    println(net.resolve("localhost"));
    println(net.resolve6("localhost"));
    return 0;
}}
""")
    lines = out.strip().splitlines()
    assert lines[0] == "a9993e364706816aba3e25717850c26c9cd0d89d", lines
    assert lines[1] == "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7", lines
    assert lines[2] == "58e2fccefa7e3061367f1d57a4e7455a", lines
    assert lines[3] == "0388dace60b6a392f328c2b971b2fe78ab6e47d42cec13bdf53a67b21257bddf", lines
    assert lines[4] == "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a", lines
    assert lines[5] == "3421780262", lines
    assert lines[6] == "127.0.0.1" and lines[7] == "::1", lines
    assert gzip.decompress(open(gz_file, "rb").read()) == b"123456789"
    print("[PASS] Phase 3: SHA-1/384, NIST AES-GCM TC1/TC2, RFC 7748 X25519, HW CRC32, GZIP interop, DNS/IPv6")


def test_crypto_kats(td: str):
    """Issue #236: Known Answer Tests for all 14 previously untested crypto functions,
    long multi-block AES-GCM (4-block & 8-block) and ChaCha20-Poly1305 (256B & 512B),
    and tamper rejection semantics."""
    long_key = "k" * 200
    aes_lengths = [0, 1, 15, 16, 17, 48, 63, 64, 65, 127, 128, 129, 192, 255, 256, 257, 384, 511, 512, 513, 600]
    chacha_lengths = [0, 1, 15, 16, 17, 63, 64, 65, 255, 256, 257, 511, 512, 513, 768, 1023]
    k16 = bytes((i * 7 + 3) & 255 for i in range(16))
    k32 = bytes((i * 11 + 5) & 255 for i in range(32))
    iv = bytes((i * 13 + 1) & 255 for i in range(12))
    aad = bytes((i * 5 + 2) & 255 for i in range(20))

    exp_aes128 = [zlib.crc32(ref_aes_gcm_enc(k16, iv, aad, bytes((j * 19 + n) & 255 for j in range(n))))
                  for n in aes_lengths]
    exp_aes256 = [zlib.crc32(ref_aes_gcm_enc(k32, iv, aad, bytes((j * 19 + n) & 255 for j in range(n))))
                  for n in aes_lengths]
    exp_chacha = [zlib.crc32(ref_chacha20_poly1305_enc(k32, iv, aad, bytes((j * 19 + n) & 255 for j in range(n))))
                  for n in chacha_lengths]

    exp_sha512_empty = hashlib.sha512(b"").hexdigest()
    exp_sha512_abc = hashlib.sha512(b"abc").hexdigest()
    exp_hmac384_empty = hmac.new(b"Jefe", b"", hashlib.sha384).hexdigest()
    exp_hmac384_long = hmac.new(long_key.encode(), b"what do ya want for nothing?", hashlib.sha384).hexdigest()
    exp_hmac512_empty = hmac.new(b"Jefe", b"", hashlib.sha512).hexdigest()
    exp_hmac512_long = hmac.new(long_key.encode(), b"what do ya want for nothing?", hashlib.sha512).hexdigest()
    exp_hkdf_prk_empty = ref_hkdf_extract_hex(b"", b"input-key-material")
    exp_hkdf_prk = ref_hkdf_extract_hex(b"salt-value", b"input-key-material")
    exp_hkdf_okm = ref_hkdf_expand_hex(exp_hkdf_prk, b"context-info", 42)
    exp_hkdf_okm_empty_info = ref_hkdf_expand_hex(exp_hkdf_prk_empty, b"", 64)

    aes_lens_luma = ", ".join(str(x) for x in aes_lengths)
    cc_lens_luma = ", ".join(str(x) for x in chacha_lengths)

    src = f"""
import * as crypto from "crypto";
import * as gzip from "gzip";

function hexBytes(buf: u8[], n: i64): str {{
    let sb = StringBuilder.new();
    const h = "0123456789abcdef";
    for (let i: i64 = 0; i < n; i = i + 1) {{
        const b = buf[i] as i64;
        sb.appendByte(h[(b >> 4) & 15]);
        sb.appendByte(h[b & 15]);
    }}
    return sb.toString();
}}

function main(): i64 {{
    // 1. Hashes, HMAC-384/512, HKDF-Extract/Expand
    const longKey = "{"k" * 200}";
    println(crypto.sha512(""));
    println(crypto.sha512("abc"));
    println(crypto.hmacSha384("Jefe", ""));
    println(crypto.hmacSha384(longKey, "what do ya want for nothing?"));
    println(crypto.hmacSha512("Jefe", ""));
    println(crypto.hmacSha512(longKey, "what do ya want for nothing?"));
    const prkEmpty = crypto.hkdfExtract("", "input-key-material");
    const prk = crypto.hkdfExtract("salt-value", "input-key-material");
    println(prkEmpty);
    println(prk);
    println(crypto.hkdfExpand(prk, "context-info", 42));
    println(crypto.hkdfExpand(prkEmpty, "", 64));

    // 2. X25519 RFC 7748 shared secret + low-order point rejection
    let aPriv: u8[32] = [
        0x77,0x07,0x6d,0x0a,0x73,0x18,0xa5,0x7d,0x3c,0x16,0xc1,0x72,0x51,0xb2,0x66,0x45,
        0xdf,0x4c,0x2f,0x87,0xeb,0xc0,0x99,0x2a,0xb1,0x77,0xfb,0xa5,0x1d,0xb9,0x2c,0x2a
    ];
    let bPriv: u8[32] = [
        0x5d,0xab,0x08,0x7e,0x62,0x4a,0x8a,0x4b,0x79,0xe1,0x7f,0x8b,0x83,0x80,0x0e,0xe6,
        0x6f,0x3b,0xb1,0x29,0x26,0x18,0xb6,0xfd,0x1c,0x2f,0x8b,0x27,0xff,0x88,0xe0,0xeb
    ];
    let aPub: u8[32] = [0; 32];
    let bPub: u8[32] = [0; 32];
    let shA: u8[32] = [0; 32];
    let shB: u8[32] = [0; 32];
    let zeroPt: u8[32] = [0; 32];
    let shLow: u8[32] = [0; 32];
    assert(crypto.x25519Public(aPriv, aPub) == 32);
    assert(crypto.x25519Public(bPriv, bPub) == 32);
    assert(crypto.x25519Shared(aPriv, bPub, shA) == 32);
    assert(crypto.x25519Shared(bPriv, aPub, shB) == 32);
    println(hexBytes(shA, 32));
    println(hexBytes(shB, 32));
    println(crypto.x25519Shared(aPriv, zeroPt, shLow));

    // 3. Ed25519 RFC 8032 tests 1..3 + 1-bit tamper rejection
    let s1: u8[32] = [
        0x9d,0x61,0xb1,0x9d,0xef,0xfd,0x5a,0x60,0xba,0x84,0x4a,0xf4,0x92,0xec,0x2c,0xc4,
        0x44,0x49,0xc5,0x69,0x7b,0x32,0x69,0x19,0x70,0x3b,0xac,0x03,0x1c,0xae,0x7f,0x60
    ];
    let s2: u8[32] = [
        0x4c,0xcd,0x08,0x9b,0x28,0xff,0x96,0xda,0x9d,0xb6,0xc3,0x46,0xec,0x11,0x4e,0x0f,
        0x5b,0x8a,0x31,0x9f,0x35,0xab,0xa6,0x24,0xda,0x8c,0xf6,0xed,0x4f,0xb8,0xa6,0xfb
    ];
    let s3: u8[32] = [
        0xc5,0xaa,0x8d,0xf4,0x3f,0x9f,0x83,0x7b,0xed,0xb7,0x44,0x2f,0x31,0xdc,0xb7,0xb1,
        0x66,0xd3,0x85,0x35,0x07,0x6f,0x09,0x4b,0x85,0xce,0x3a,0x2e,0x0b,0x44,0x58,0xf7
    ];
    let pub: u8[32] = [0; 32];
    let sig: u8[64] = [0; 64];
    let m1 = Vec<u8>.new();
    let m2: u8[1] = [0x72];
    let m3: u8[2] = [0xaf, 0x82];

    assert(crypto.ed25519Public(s1, pub) == 32);
    assert(crypto.ed25519Sign(s1, m1, sig) == 64);
    assert(crypto.ed25519Verify(pub, m1, sig));
    println(hexBytes(pub, 32));
    println(hexBytes(sig, 64));
    sig[0] = sig[0] ^ 1;
    assert(!crypto.ed25519Verify(pub, m1, sig));

    assert(crypto.ed25519Public(s2, pub) == 32);
    assert(crypto.ed25519Sign(s2, m2, sig) == 64);
    assert(crypto.ed25519Verify(pub, m2, sig));
    println(hexBytes(pub, 32));
    println(hexBytes(sig, 64));
    m2[0] = m2[0] ^ 1;
    assert(!crypto.ed25519Verify(pub, m2, sig));

    assert(crypto.ed25519Public(s3, pub) == 32);
    assert(crypto.ed25519Sign(s3, m3, sig) == 64);
    assert(crypto.ed25519Verify(pub, m3, sig));
    println(hexBytes(pub, 32));
    println(hexBytes(sig, 64));
    sig[63] = sig[63] ^ 1;
    assert(!crypto.ed25519Verify(pub, m3, sig));

    // 4. P-256 ECDH RFC 5903 Section 8.1
    let dA: u8[32] = [
        0xc8,0x8f,0x01,0xf5,0x10,0xd9,0xac,0x3f,0x70,0xa2,0x92,0xda,0xa2,0x31,0x6d,0xe5,
        0x44,0xe9,0xaa,0xb8,0xaf,0xe8,0x40,0x49,0xc6,0x2a,0x9c,0x57,0x86,0x2d,0x14,0x33
    ];
    let dB: u8[32] = [
        0xc6,0xef,0x9c,0x5d,0x78,0xae,0x01,0x2a,0x01,0x11,0x64,0xac,0xb3,0x97,0xce,0x20,
        0x88,0x68,0x5d,0x8f,0x06,0xbf,0x9b,0xe0,0xb2,0x83,0xab,0x46,0x47,0x6b,0xee,0x53
    ];
    let qA: u8[65] = [0; 65];
    let qB: u8[65] = [0; 65];
    let pShA: u8[32] = [0; 32];
    let pShB: u8[32] = [0; 32];
    assert(crypto.p256Public(dA, qA) == 65);
    assert(crypto.p256Public(dB, qB) == 65);
    assert(crypto.p256Shared(dA, qB, pShA) == 32);
    assert(crypto.p256Shared(dB, qA, pShB) == 32);
    println(hexBytes(qA, 65));
    println(hexBytes(qB, 65));
    println(hexBytes(pShA, 32));
    println(hexBytes(pShB, 32));

    // 5. AES-128-GCM, AES-256-GCM (multi-block 0..600) & ChaCha20-Poly1305 (0..1023)
    let k16: u8[16] = [0; 16];
    let k32: u8[32] = [0; 32];
    let iv: u8[12] = [0; 12];
    let aad: u8[20] = [0; 20];
    for (let i = 0; i < 16; i += 1) {{ k16[i] = ((i * 7 + 3) & 255) as u8; }}
    for (let i = 0; i < 32; i += 1) {{ k32[i] = ((i * 11 + 5) & 255) as u8; }}
    for (let i = 0; i < 12; i += 1) {{ iv[i] = ((i * 13 + 1) & 255) as u8; }}
    for (let i = 0; i < 20; i += 1) {{ aad[i] = ((i * 5 + 2) & 255) as u8; }}

    let aesLens: i64[{len(aes_lengths)}] = [{aes_lens_luma}];
    for (const idx of 0..{len(aes_lengths)}) {{
        const n = aesLens[idx];
        let pt = Vec<u8>.new();
        for (let j = 0; j < n; j += 1) {{ pt.push(((j * 19 + n) & 255) as u8); }}
        let s128 = Vec<u8>.zeroed(n + 16);
        let s256 = Vec<u8>.zeroed(n + 16);
        let d128 = Vec<u8>.zeroed(n);
        let d256 = Vec<u8>.zeroed(n);
        assert(crypto.aes128GcmEncrypt(k16, iv, aad, pt, s128) == n + 16);
        assert(crypto.aes128GcmDecrypt(k16, iv, aad, s128, d128) == n);
        assert(crypto.aes256GcmEncrypt(k32, iv, aad, pt, s256) == n + 16);
        assert(crypto.aes256GcmDecrypt(k32, iv, aad, s256, d256) == n);
        for (let j = 0; j < n; j += 1) {{
            assert(d128[j] == pt[j]);
            assert(d256[j] == pt[j]);
        }}
        println(gzip.crc32(s128));
        println(gzip.crc32(s256));
    }}

    // Full 0..600 AES-GCM roundtrip sweep
    for (let n = 0; n <= 600; n += 1) {{
        let pt = Vec<u8>.new();
        for (let j = 0; j < n; j += 1) {{ pt.push(((j * 3 + n) & 255) as u8); }}
        let sealed = Vec<u8>.zeroed(n + 16);
        let back = Vec<u8>.zeroed(n);
        assert(crypto.aes128GcmEncrypt(k16, iv, aad, pt, sealed) == n + 16);
        assert(crypto.aes128GcmDecrypt(k16, iv, aad, sealed, back) == n);
        assert(crypto.aes256GcmEncrypt(k32, iv, aad, pt, sealed) == n + 16);
        assert(crypto.aes256GcmDecrypt(k32, iv, aad, sealed, back) == n);
    }}

    let ccLens: i64[{len(chacha_lengths)}] = [{cc_lens_luma}];
    for (const idx of 0..{len(chacha_lengths)}) {{
        const n = ccLens[idx];
        let pt = Vec<u8>.new();
        for (let j = 0; j < n; j += 1) {{ pt.push(((j * 19 + n) & 255) as u8); }}
        let sc = Vec<u8>.zeroed(n + 16);
        let dc = Vec<u8>.zeroed(n);
        assert(crypto.chacha20Poly1305Encrypt(k32, iv, aad, pt, sc) == n + 16);
        assert(crypto.chacha20Poly1305Decrypt(k32, iv, aad, sc, dc) == n);
        for (let j = 0; j < n; j += 1) {{ assert(dc[j] == pt[j]); }}
        println(gzip.crc32(sc));
    }}

    // 6. Tamper rejection (tag, ciphertext, AAD) and output buffer behavior
    let msg300: u8[300] = [9; 300];
    for (let alg = 0; alg < 3; alg += 1) {{
        for (let mode = 0; mode < 3; mode += 1) {{
            let sealed: u8[316] = [0; 316];
            let back: u8[300] = [77; 300];
            let aad2: u8[20] = [0; 20];
            for (let i = 0; i < 20; i += 1) {{ aad2[i] = aad[i]; }}
            if (alg == 0) {{ assert(crypto.aes128GcmEncrypt(k16, iv, aad2, msg300, sealed) == 316); }}
            else if (alg == 1) {{ assert(crypto.aes256GcmEncrypt(k32, iv, aad2, msg300, sealed) == 316); }}
            else {{ assert(crypto.chacha20Poly1305Encrypt(k32, iv, aad2, msg300, sealed) == 316); }}

            if (mode == 0) {{ sealed[310] = sealed[310] ^ 1; }}       // flip tag bit
            else if (mode == 1) {{ sealed[10] = sealed[10] ^ 1; }}   // flip ciphertext bit
            else {{ aad2[5] = aad2[5] ^ 1; }}                         // flip AAD bit

            let r = 0;
            if (alg == 0) {{ r = crypto.aes128GcmDecrypt(k16, iv, aad2, sealed, back); }}
            else if (alg == 1) {{ r = crypto.aes256GcmDecrypt(k32, iv, aad2, sealed, back); }}
            else {{ r = crypto.chacha20Poly1305Decrypt(k32, iv, aad2, sealed, back); }}
            assert(r == -1);
            // Issue #850: failed AES-GCM and ChaCha20-Poly1305 decrypts both zero the output buffer.
            for (let i = 0; i < 300; i += 1) {{ assert(back[i] == 0); }}
        }}
    }}
    println("KATS_OK");
    return 0;
}}
"""
    for flags in ([], ["--release", "--single-core"]):
        out = build_and_run(td, "crypto_kats", src, flags=flags)
        lines = out.strip().splitlines()
        pos = 0
        assert lines[pos] == exp_sha512_empty; pos += 1
        assert lines[pos] == exp_sha512_abc; pos += 1
        assert lines[pos] == exp_hmac384_empty; pos += 1
        assert lines[pos] == exp_hmac384_long; pos += 1
        assert lines[pos] == exp_hmac512_empty; pos += 1
        assert lines[pos] == exp_hmac512_long; pos += 1
        assert lines[pos] == exp_hkdf_prk_empty; pos += 1
        assert lines[pos] == exp_hkdf_prk; pos += 1
        assert lines[pos] == exp_hkdf_okm; pos += 1
        assert lines[pos] == exp_hkdf_okm_empty_info; pos += 1
        # X25519
        exp_x25519 = "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742"
        assert lines[pos] == exp_x25519 and lines[pos + 1] == exp_x25519, lines[pos:pos + 2]
        assert lines[pos + 2] == "-1", lines[pos + 2]
        pos += 3
        # Ed25519 RFC 8032 tests 1..3
        assert lines[pos] == "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"; pos += 1
        assert lines[pos] == "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"; pos += 1
        assert lines[pos] == "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c"; pos += 1
        assert lines[pos] == "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"; pos += 1
        assert lines[pos] == "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025"; pos += 1
        assert lines[pos] == "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a"; pos += 1
        # P-256 RFC 5903
        assert lines[pos] == "04dad0b65394221cf9b051e1feca5787d098dfe637fc90b9ef945d0c37725811805271a0461cdb8252d61f1c456fa3e59ab1f45b33accf5f58389e0577b8990bb3"; pos += 1
        assert lines[pos] == "04d12dfb5289c8d4f81208b70270398c342296970a0bccb74c736fc7554494bf6356fbf3ca366cc23e8157854c13c58d6aac23f046ada30f8353e74f33039872ab"; pos += 1
        exp_p256_sh = "d6840f6b42f6edafd13116e0e12565202fef8e9ece7dce03812464d04b9442de"
        assert lines[pos] == exp_p256_sh and lines[pos + 1] == exp_p256_sh; pos += 2
        # AES-128-GCM & AES-256-GCM CRCs
        for idx, n in enumerate(aes_lengths):
            assert int(lines[pos]) == exp_aes128[idx], (flags, "aes128", n, lines[pos], exp_aes128[idx])
            assert int(lines[pos + 1]) == exp_aes256[idx], (flags, "aes256", n, lines[pos + 1], exp_aes256[idx])
            pos += 2
        # ChaCha20-Poly1305 CRCs
        for idx, n in enumerate(chacha_lengths):
            assert int(lines[pos]) == exp_chacha[idx], (flags, "chacha", n, lines[pos], exp_chacha[idx])
            pos += 1
        assert lines[pos] == "KATS_OK", lines[pos:]
    print("[PASS] Phase 3 KATs: SHA-512, HMAC-384/512, HKDF, X25519, Ed25519, P-256, multi-block AES-GCM & ChaCha20-Poly1305")


def test_chacha_blocks(td: str):
    # Independent Node/OpenSSL chacha20-poly1305 output for this 65-byte
    # message. The first 64 bytes and final byte take different XOR paths.
    sealed = bytes.fromhex(
        "18b94032a9e3a0d61b68566aa34e4028e8a0e1e6f5b84d4bf4e1e60936286b43"
        "52292a4ef5cb1a7ab5a8720f48232e13ab91c46dea686ff9351370440da864f202"
        "2ccbe3b886762618e1a90a504d9c0331"
    )
    src = """
import * as crypto from "crypto";
function main() {
    let key: u8[32] = [0; 32];
    let iv: u8[12] = [0; 12];
    let aad: u8[3] = [1, 2, 3];
    let msg: u8[65] = [0; 65];
    let sealed: u8[81] = [0; 81];
    let plain: u8[65] = [0; 65];
    for (let i = 0; i < 32; i += 1) { key[i] = i as u8; }
    for (let i = 0; i < 65; i += 1) { msg[i] = i as u8; }
    const n = crypto.chacha20Poly1305Encrypt(key, iv, aad, msg, sealed);
    println(n);
    for (let i = 0; i < n; i += 1) { println(sealed[i] as i64); }
    const m = crypto.chacha20Poly1305Decrypt(key, iv, aad, sealed, plain);
    println(m);
    for (let i = 0; i < m; i += 1) { println(plain[i] as i64); }
}
"""
    for flags in ([], ["--release", "--single-core"]):
        out = build_and_run(td, "chacha_blocks", src, flags=flags)
        assert list(map(int, out.splitlines())) == [81, *sealed, 65, *range(65)], out
    print("[PASS] ChaCha20-Poly1305 full block and tail match OpenSSL")


def test_crc32_lengths(td: str):
    # Include empty, scalar, SIMD and merge boundaries plus every byte tail.
    src = """
import * as gzip from "gzip";
function main() {
    let buf = Vec<u8>.new();
    for (let i = 0; i <= 513; i += 1) {
        println(gzip.crc32(buf));
        buf.push(((i * 17 + 5) & 255) as u8);
    }
}
"""
    data = bytes((i * 17 + 5) & 255 for i in range(513))
    expected = [zlib.crc32(data[:n]) for n in range(514)]
    for flags in ([], ["--release", "--single-core"]):
        out = build_and_run(td, "crc32_lengths", src, flags=flags)
        assert list(map(int, out.splitlines())) == expected, out
    if sys.platform == "linux" and os.uname().machine == "x86_64" and shutil.which("qemu-x86_64"):
        # Exercise the portable paths on hosts that normally use AVX2.
        for cpu in ("qemu64", "Westmere"):
            cmd = ["qemu-x86_64", "-cpu", cpu, os.path.join(td, "crc32_lengths.bin")]
            out = subprocess.check_output(cmd, text=True, timeout=10)
            assert list(map(int, out.splitlines())) == expected, (cpu, out)
    print("[PASS] CRC32 lengths 0 through 513 match zlib")


def test_gzip_and_ipv6(td: str):
    """Issue #553: gzip.decompress/inflate/deflate (stored, fixed, dynamic, truncated, two-member)
    and IPv6 tcpListen6/tcpConnect6/udpBind6/udpSendTo6/udpRecvFrom6 over ::1."""
    # Generate stored (level 0), fixed (tiny), and dynamic (large structured) raw deflate & gzip streams
    plain_stored = b"STORED-BLOCK-0123456789" * 4
    c_stored = zlib.compressobj(level=0, wbits=-15)
    raw_stored = c_stored.compress(plain_stored) + c_stored.flush()

    plain_fixed = b"hello fixed huffman"
    c_fixed = zlib.compressobj(level=6, wbits=-15)
    raw_fixed = c_fixed.compress(plain_fixed) + c_fixed.flush()

    plain_dyn = (b"The quick brown fox jumps over the lazy dog 0123456789! " * 55)
    c_dyn = zlib.compressobj(level=9, wbits=-15)
    raw_dyn = c_dyn.compress(plain_dyn) + c_dyn.flush()
    cut_dyn = raw_dyn[: max(4, len(raw_dyn) // 2)]

    gz_two = gzip.compress(b"hello ") + gzip.compress(b"world!\n")

    def write_bin(name: str, data: bytes) -> str:
        p = os.path.join(td, name)
        with open(p, "wb") as f:
            f.write(data)
        return p

    p_stored = write_bin("stored.raw", raw_stored)
    p_fixed = write_bin("fixed.raw", raw_fixed)
    p_dyn = write_bin("dyn.raw", raw_dyn)
    p_cut = write_bin("cut.raw", cut_dyn)
    p_two = write_bin("two.gz", gz_two)
    p_luma_gz = os.path.join(td, "luma_out.gz")
    p_luma_raw = os.path.join(td, "luma_out.raw")

    def luma_bytes_lit(b: bytes) -> str:
        return ", ".join(str(x) for x in b)

    src = f"""
import * as gzip from "gzip";
import * as fs from "fs";

function takeBytes(src: readonly u8[], n: i64): Vec<u8> {{
    let v = Vec<u8>.new();
    for (let i = 0; i < n; i += 1) {{
        v.push(src[i]);
    }}
    return v;
}}

function main(): i64 {{
    let out: u8[8192] = [0; 8192];

    let rawStored: u8[{len(raw_stored)}] = [{luma_bytes_lit(raw_stored)}];
    const nStored = gzip.inflate(rawStored, out);
    assert(nStored == {len(plain_stored)});
    const vStored = takeBytes(out, nStored);
    println(gzip.crc32(vStored));

    let rawFixed: u8[{len(raw_fixed)}] = [{luma_bytes_lit(raw_fixed)}];
    const nFixed = gzip.inflate(rawFixed, out);
    assert(nFixed == {len(plain_fixed)});
    const vFixed = takeBytes(out, nFixed);
    println(gzip.crc32(vFixed));

    let rawDyn: u8[{len(raw_dyn)}] = [{luma_bytes_lit(raw_dyn)}];
    const nDyn = gzip.inflate(rawDyn, out);
    assert(nDyn == {len(plain_dyn)});
    const vDyn = takeBytes(out, nDyn);
    println(gzip.crc32(vDyn));

    // Truncated deflate stream must return an error (< 0)
    let rawCut: u8[{len(cut_dyn)}] = [{luma_bytes_lit(cut_dyn)}];
    const nCut = gzip.inflate(rawCut, out);
    assert(nCut < 0);
    println(nCut);

    // Two-member gzip stream must concatenate both members
    let gzTwo: u8[{len(gz_two)}] = [{luma_bytes_lit(gz_two)}];
    const nTwo = gzip.decompress(gzTwo, out);
    assert(nTwo == 13);
    const vTwo = takeBytes(out, nTwo);
    println(gzip.crc32(vTwo));

    // Roundtrip compress/decompress & deflate/inflate on 3000-byte repetitive payload
    let big: u8[3000] = [0; 3000];
    for (let i = 0; i < 3000; i += 1) {{
        big[i] = (65 + ((i * 7 + (i / 31)) % 26)) as u8;
    }}
    let compGz: u8[4096] = [0; 4096];
    let compRaw: u8[4096] = [0; 4096];
    let back: u8[4096] = [0; 4096];
    const gzLen = gzip.compress(big, compGz);
    assert(gzLen > 18 && gzLen < 3000);
    fs.writeBytes("{p_luma_gz}", compGz, gzLen);
    const vCompGz = takeBytes(compGz, gzLen);
    const decGz = gzip.decompress(vCompGz, back);
    assert(decGz == 3000);
    for (let i = 0; i < 3000; i += 1) {{ assert(back[i] == big[i]); }}

    const rawLen = gzip.deflate(big, compRaw);
    assert(rawLen > 0 && rawLen < 3000);
    fs.writeBytes("{p_luma_raw}", compRaw, rawLen);
    const vCompRaw = takeBytes(compRaw, rawLen);
    const decRaw = gzip.inflate(vCompRaw, back);
    assert(decRaw == 3000);
    for (let i = 0; i < 3000; i += 1) {{ assert(back[i] == big[i]); }}

    println("GZIP_OK");
    return 0;
}}
"""
    for flags in ([], ["--release", "--single-core"]):
        out = build_and_run(td, "gzip_full", src, flags=flags)
        lines = out.strip().splitlines()
        assert int(lines[0]) == zlib.crc32(plain_stored), lines
        assert int(lines[1]) == zlib.crc32(plain_fixed), lines
        assert int(lines[2]) == zlib.crc32(plain_dyn), lines
        assert int(lines[3]) < 0, lines
        assert int(lines[4]) == zlib.crc32(b"hello world!\n"), lines
        assert lines[5] == "GZIP_OK", lines
        expected_big = bytes(65 + ((i * 7 + (i // 31)) % 26) for i in range(3000))
        assert gzip.decompress(open(p_luma_gz, "rb").read()) == expected_big
        assert zlib.decompress(open(p_luma_raw, "rb").read(), -15) == expected_big
    print("[PASS] Phase 3 GZIP/DEFLATE: stored/fixed/dynamic/truncated/two-member & roundtrip")

    # IPv6 loopback test: tcpListen6, tcpConnect6, udpBind6, udpSendTo6, udpRecvFrom6
    try:
        tcp6_port = find_free_port(socket.AF_INET6, socket.SOCK_STREAM, "::1")
        udp6_a = find_free_port(socket.AF_INET6, socket.SOCK_DGRAM, "::1")
        udp6_b = find_free_port(socket.AF_INET6, socket.SOCK_DGRAM, "::1")
    except OSError as exc:
        print(f"SKIP IPv6 socket tests: ::1 unavailable ({exc})")
        return

    ipv6_src = f"""
import * as net from "net";

function main(): i64 {{
    // 1. IPv6 UDP loopback via udpBind6 / udpSendTo6 / udpRecvFrom6
    const u1 = net.udpBind6("::1", {udp6_a});
    const u2 = net.udpBind6("::1", {udp6_b});
    assert(u1 >= 0 && u2 >= 0);
    let msg: u8[7] = [73, 80, 118, 54, 85, 68, 80]; // "IPv6UDP"
    assert(net.udpSendTo6(u1, msg, 7, "::1", {udp6_b}) == 7);
    let rbuf: u8[32] = [0; 32];
    const rn = net.udpRecvFrom6(u2, rbuf);
    assert(rn == 7);
    for (let i = 0; i < 7; i += 1) {{ assert(rbuf[i] == msg[i]); }}
    net.close(u1);
    net.close(u2);

    // 2. IPv6 TCP loopback via tcpListen6 / tcpConnect6 / tcpAccept
    const srv = net.tcpListen6("::1", {tcp6_port});
    assert(srv >= 0);
    const cli = net.tcpConnect6("::1", {tcp6_port});
    assert(cli >= 0);
    const acc = net.tcpAccept(srv);
    assert(acc >= 0);
    assert(net.send(cli, "HELLO_V6") == 8);
    assert(net.recv(acc, 64) == "HELLO_V6");
    assert(net.send(acc, "ACK_V6") == 6);
    assert(net.recv(cli, 64) == "ACK_V6");
    net.close(acc);
    net.close(cli);
    net.close(srv);
    println("IPV6_OK");
    return 0;
}}
"""
    out = build_and_run(td, "ipv6_loopback", ipv6_src)
    assert out.strip() == "IPV6_OK", out
    print("[PASS] Phase 3 IPv6: tcpListen6, tcpConnect6, udpBind6, udpSendTo6, udpRecvFrom6")


def _terminate_proc(proc: subprocess.Popen | None) -> None:
    if proc is None:
        return
    if proc.poll() is None:
        proc.kill()
        proc.wait()
    for pipe in (proc.stdin, proc.stdout, proc.stderr):
        if pipe is not None:
            try:
                pipe.close()
            except OSError:
                pass


def _wait_listening(proc: subprocess.Popen, label: str, timeout: float = 5.0) -> str:
    """Block until server prints LISTENING (or fail immediately on LISTEN_ERR / EOF / timeout)."""
    assert proc.stdout is not None
    if os.name != "nt":
        ready, _, _ = select.select([proc.stdout], [], [], timeout)
        assert ready, f"{label}: server did not print LISTENING within {timeout}s"
    line = proc.stdout.readline()
    assert line.strip() == "LISTENING", f"{label}: server did not listen: {line!r}"
    return line


# --- Pure-Python RFC 8032 Ed25519 & RFC 5280 X.509 v3 DER/PEM certificate builder ---

_ED_P = (1 << 255) - 19
_ED_L = (1 << 252) + 27742317777372353535851937790883648493
_ED_D = (-121665 * pow(121666, _ED_P - 2, _ED_P)) % _ED_P
_ED_I = pow(2, (_ED_P - 1) // 4, _ED_P)


def _ed_xrecover(y: int) -> int:
    xx = (y * y - 1) * pow(_ED_D * y * y + 1, _ED_P - 2, _ED_P) % _ED_P
    x = pow(xx, (_ED_P + 3) // 8, _ED_P)
    if (x * x - xx) % _ED_P != 0:
        x = (x * _ED_I) % _ED_P
    if x & 1:
        x = _ED_P - x
    return x


_ED_BY = (4 * pow(5, _ED_P - 2, _ED_P)) % _ED_P
_ED_BX = _ed_xrecover(_ED_BY)
_ED_B = (_ED_BX, _ED_BY, 1, (_ED_BX * _ED_BY) % _ED_P)


def _ed_add(P: tuple[int, int, int, int], Q: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    X1, Y1, Z1, T1 = P
    X2, Y2, Z2, T2 = Q
    A = ((Y1 - X1) * (Y2 - X2)) % _ED_P
    B = ((Y1 + X1) * (Y2 + X2)) % _ED_P
    C = (2 * _ED_D * T1 * T2) % _ED_P
    D = (2 * Z1 * Z2) % _ED_P
    E = (B - A) % _ED_P
    F = (D - C) % _ED_P
    G = (D + C) % _ED_P
    H = (B + A) % _ED_P
    return ((E * F) % _ED_P, (G * H) % _ED_P, (F * G) % _ED_P, (E * H) % _ED_P)


def _ed_mul(P: tuple[int, int, int, int], e: int) -> tuple[int, int, int, int]:
    R = (0, 1, 1, 0)
    Q = P
    while e > 0:
        if e & 1:
            R = _ed_add(R, Q)
        Q = _ed_add(Q, Q)
        e >>= 1
    return R


def _ed_enc_pt(P: tuple[int, int, int, int]) -> bytes:
    X, Y, Z, _ = P
    zi = pow(Z, _ED_P - 2, _ED_P)
    x = (X * zi) % _ED_P
    y = (Y * zi) % _ED_P
    return (y | ((x & 1) << 255)).to_bytes(32, "little")


def _ed_clamp(seed: bytes) -> tuple[int, bytes]:
    h = hashlib.sha512(seed).digest()
    a_bytes = bytearray(h[:32])
    a_bytes[0] &= 248
    a_bytes[31] &= 63
    a_bytes[31] |= 64
    return int.from_bytes(a_bytes, "little"), h[32:]


def ed25519_pub(seed: bytes) -> bytes:
    a, _ = _ed_clamp(seed)
    return _ed_enc_pt(_ed_mul(_ED_B, a))


def ed25519_sign(seed: bytes, msg: bytes) -> bytes:
    a, prefix = _ed_clamp(seed)
    pub = _ed_enc_pt(_ed_mul(_ED_B, a))
    r = int.from_bytes(hashlib.sha512(prefix + msg).digest(), "little") % _ED_L
    R = _ed_enc_pt(_ed_mul(_ED_B, r))
    k = int.from_bytes(hashlib.sha512(R + pub + msg).digest(), "little") % _ED_L
    S = ((r + k * a) % _ED_L).to_bytes(32, "little")
    return R + S


def _der_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def _der_tlv(tag: int, val: bytes) -> bytes:
    return bytes([tag]) + _der_len(len(val)) + val


def _der_int(n: int) -> bytes:
    b = n.to_bytes(max(1, (n.bit_length() + 8) // 8), "big")
    return _der_tlv(0x02, b)


def _der_cn(cn: str) -> bytes:
    oid_cn = _der_tlv(0x06, b"\x55\x04\x03")
    atv = _der_tlv(0x30, oid_cn + _der_tlv(0x0C, cn.encode("utf-8")))
    return _der_tlv(0x30, _der_tlv(0x31, atv))


def _der_time(ts: str) -> bytes:
    raw = ts.encode("ascii")
    tag = 0x17 if len(raw) == 13 else 0x18
    return _der_tlv(tag, raw)


def _pem_wrap(label: str, der: bytes) -> str:
    b64 = base64.b64encode(der).decode("ascii")
    lines = [b64[i:i + 64] for i in range(0, len(b64), 64)]
    return f"-----BEGIN {label}-----\n" + "\n".join(lines) + f"\n-----END {label}-----\n"


def ed25519_key_pem(seed: bytes) -> str:
    pkcs8 = bytes.fromhex("302e020100300506032b657004220420") + seed
    return _pem_wrap("PRIVATE KEY", pkcs8)


def make_x509_ed25519_pem(
    *,
    subject_cn: str,
    issuer_cn: str,
    subj_pub: bytes,
    issuer_seed: bytes,
    not_before: str = "200101000000Z",
    not_after: str = "491231235959Z",
    is_ca: bool = False,
    pathlen: int | None = None,
    dns_sans: tuple[str, ...] = (),
    ip_sans: tuple[bytes, ...] = (),
    uri_sans: tuple[str, ...] = (),
    extra_exts: tuple[tuple[bytes, bool, bytes], ...] = (),
    bc_val_override: bytes | None = None,
    serial: int = 1,
) -> str:
    alg_ed = _der_tlv(0x30, _der_tlv(0x06, b"\x2b\x65\x70"))
    ver = _der_tlv(0xA0, _der_int(2))  # v3
    validity = _der_tlv(0x30, _der_time(not_before) + _der_time(not_after))
    spki = _der_tlv(0x30, alg_ed + _der_tlv(0x03, b"\x00" + subj_pub))
    exts = []
    # BasicConstraints (2.5.29.19)
    bc_inner = b""
    if is_ca:
        bc_inner += _der_tlv(0x01, b"\xff")
        if pathlen is not None:
            bc_inner += _der_int(pathlen)
    bc_val = bc_val_override if bc_val_override is not None else _der_tlv(0x30, bc_inner)
    exts.append(_der_tlv(0x30, _der_tlv(0x06, b"\x55\x1d\x13") + _der_tlv(0x01, b"\xff") + _der_tlv(0x04, bc_val)))
    # SubjectAltName (2.5.29.17)
    if dns_sans or ip_sans or uri_sans:
        gns = b""
        for d in dns_sans:
            gns += _der_tlv(0x82, d.encode("ascii"))
        for ip in ip_sans:
            gns += _der_tlv(0x87, ip)
        for u in uri_sans:
            gns += _der_tlv(0x86, u.encode("ascii"))
        san_val = _der_tlv(0x30, gns)
        exts.append(_der_tlv(0x30, _der_tlv(0x06, b"\x55\x1d\x11") + _der_tlv(0x04, san_val)))
    for oid_bytes, critical, extn_val in extra_exts:
        body = _der_tlv(0x06, oid_bytes)
        if critical:
            body += _der_tlv(0x01, b"\xff")
        body += _der_tlv(0x04, extn_val)
        exts.append(_der_tlv(0x30, body))
    exts_field = _der_tlv(0xA3, _der_tlv(0x30, b"".join(exts)))
    tbs = _der_tlv(
        0x30,
        ver + _der_int(serial) + alg_ed + _der_cn(issuer_cn) + validity + _der_cn(subject_cn) + spki + exts_field,
    )
    sig = ed25519_sign(issuer_seed, tbs)
    cert_der = _der_tlv(0x30, tbs + alg_ed + _der_tlv(0x03, b"\x00" + sig))
    return _pem_wrap("CERTIFICATE", cert_der)


def test_phase4_tls_9versions(td: str):
    ca_seed = bytes((0x11 + i * 7) & 0xFF for i in range(32))
    srv_seed = bytes((0x42 + i * 13) & 0xFF for i in range(32))
    ca_pem = make_x509_ed25519_pem(
        subject_cn="Luma Test Root CA",
        issuer_cn="Luma Test Root CA",
        subj_pub=ed25519_pub(ca_seed),
        issuer_seed=ca_seed,
        is_ca=True,
        serial=100,
    )
    srv_cert_pem = make_x509_ed25519_pem(
        subject_cn="localhost",
        issuer_cn="Luma Test Root CA",
        subj_pub=ed25519_pub(srv_seed),
        issuer_seed=ca_seed,
        is_ca=False,
        dns_sans=("localhost",),
        ip_sans=(b"\x7f\x00\x00\x01", b"\x00" * 15 + b"\x01"),
        serial=101,
    )
    srv_key_pem = ed25519_key_pem(srv_seed)
    ca_path = os.path.join(td, "test_ca.pem")
    srv_cert_path = os.path.join(td, "test_srv_cert.pem")
    srv_key_path = os.path.join(td, "test_srv_key.pem")
    open(ca_path, "w", encoding="utf-8").write(ca_pem)
    open(srv_cert_path, "w", encoding="utf-8").write(srv_cert_pem)
    open(srv_key_path, "w", encoding="utf-8").write(srv_key_pem)
    cli_env = {**os.environ, "SSL_CERT_FILE": ca_path}
    cli_env.pop("LUMA_TLS_CA_FILE", None)

    srv_lm = os.path.join(td, "tls_srv.lm")
    cli_lm = os.path.join(td, "tls_cli.lm")
    srv_bin = os.path.join(td, "tls_srv")
    cli_bin = os.path.join(td, "tls_cli")
    open(srv_lm, "w", encoding="utf-8").write("""
import * as tls from "tls";
import * as os from "os";
import * as fs from "fs";
function main(): i64 {
    const mode = os.argStr(1);
    const ver = os.argStr(2);
    let port = 0;
    try { port = i64.parse(os.argStr(3))?; } catch (e) { return 3; }
    let certPem = "";
    let keyPem = "";
    const certPath = os.argStr(4);
    const keyPath = os.argStr(5);
    if (certPath.len() > 0) {
        switch (fs.readFile(certPath)) {
            case ok(t): { certPem = t; }
            case err(_): { return 4; }
        }
    }
    if (keyPath.len() > 0) {
        switch (fs.readFile(keyPath)) {
            case ok(t): { keyPem = t; }
            case err(_): { return 5; }
        }
    }
    let v: i64 = 0x0304;
    if (ver == "1.2") { v = 0x0303; }
    else if (ver == "1.1") { v = 0x0302; }
    else if (ver == "1.0") { v = 0x0301; }
    else if (ver == "ssl3") { v = 0x0300; }
    else if (ver == "ssl2") { v = 0x0002; }
    else if (ver == "d1.3") { v = 0xFEFC; }
    else if (ver == "d1.2") { v = 0xFEFD; }
    else if (ver == "d1.0") { v = 0xFEFF; }
    let srv: i64 = -1;
    if (mode == "default") { srv = tls.listen("127.0.0.1", port, certPem, keyPem); }
    else if (mode == "dtls") { srv = tls.dtlsListen("127.0.0.1", port, certPem, keyPem, v, v); }
    else { srv = tls.listenVersion("127.0.0.1", port, certPem, keyPem, v, v); }
    if (srv < 0) { println("LISTEN_ERR"); return 2; }
    println("LISTENING");
    let c: i64 = -1;
    if (mode == "dtls") { c = tls.dtlsAccept(srv); }
    else { c = tls.accept(srv); }
    if (c < 0) { println("ACCEPT_ERR"); tls.close(srv); return 1; }
    const msg = tls.recv(c, 256);
    tls.send(c, "PONG");
    print(tls.protocolVersion(c)); print(":"); println(msg);
    tls.close(c); tls.close(srv);
    return 0;
}
""")
    open(cli_lm, "w", encoding="utf-8").write("""
import * as tls from "tls";
import * as net from "net";
import * as os from "os";
function main(): i64 {
    const mode = os.argStr(1);
    const ver = os.argStr(2);
    const host = os.argStr(3);
    let port = 0;
    try { port = i64.parse(os.argStr(4))?; } catch (e) { return 3; }
    let v: i64 = 0x0304;
    if (ver == "1.2") { v = 0x0303; }
    else if (ver == "1.1") { v = 0x0302; }
    else if (ver == "1.0") { v = 0x0301; }
    else if (ver == "ssl3") { v = 0x0300; }
    else if (ver == "ssl2") { v = 0x0002; }
    else if (ver == "d1.3") { v = 0xFEFC; }
    else if (ver == "d1.2") { v = 0xFEFD; }
    else if (ver == "d1.0") { v = 0xFEFF; }
    let c: i64 = -1;
    if (mode == "default") { c = tls.connect(host, port); }
    else if (mode == "wrap") {
        const fd = net.tcpConnect("127.0.0.1", port);
        if (fd < 0) { println("CONNECT_ERR"); return 1; }
        c = tls.wrapFd(fd, 0, host, "", 0x0303, 0x0304);
        if (c < 0) { net.close(fd); }
    }
    else if (mode == "dtls") { c = tls.dtlsConnect(host, port, v, v); }
    else { c = tls.connectVersion(host, port, v, v); }
    if (c < 0) { println("CONNECT_ERR"); return 1; }
    tls.send(c, "PING");
    const rep = tls.recv(c, 256);
    print(tls.protocolVersion(c)); print(":"); println(rep);
    tls.close(c);
    return 0;
}
""")
    subprocess.check_call([LUMA, "build", srv_lm, "-o", srv_bin], stdout=subprocess.DEVNULL)
    subprocess.check_call([LUMA, "build", cli_lm, "-o", cli_bin], stdout=subprocess.DEVNULL)

    cases = [
        ("default", "1.3", "default", "1.3", "127.0.0.1", 0x0304),
        ("default", "1.3", "default", "1.3", "localhost", 0x0304),  # Issue #553: tls.connect with host name
        ("tcp", "1.3", "tcp", "1.3", "127.0.0.1", 0x0304),
        ("tcp", "1.2", "tcp", "1.2", "127.0.0.1", 0x0303),
        ("tcp", "1.1", "tcp", "1.1", "127.0.0.1", 0x0302),
        ("tcp", "1.0", "tcp", "1.0", "127.0.0.1", 0x0301),
        ("tcp", "ssl3", "tcp", "ssl3", "127.0.0.1", 0x0300),
        ("tcp", "ssl2", "tcp", "ssl2", "127.0.0.1", 0x0002),
        ("dtls", "d1.3", "dtls", "d1.3", "127.0.0.1", 0xFEFC),
        ("dtls", "d1.2", "dtls", "d1.2", "127.0.0.1", 0xFEFD),
        ("dtls", "d1.0", "dtls", "d1.0", "127.0.0.1", 0xFEFF),
    ]
    for sm, sv, cm, cv, host, exp_v in cases:
        p = find_free_port(socktype=socket.SOCK_DGRAM if sm == "dtls" else socket.SOCK_STREAM)
        ps = subprocess.Popen(
            [srv_bin, sm, sv, str(p), srv_cert_path, srv_key_path],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        pc = None
        try:
            _wait_listening(ps, f"{sm}/{sv}")
            pc = subprocess.Popen(
                [cli_bin, cm, cv, host, str(p)],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=cli_env,
            )
            co, _ = pc.communicate(timeout=4)
            so, _ = ps.communicate(timeout=3)
            assert ps.returncode == 0 and pc.returncode == 0, (sm, sv, host, so, co)
            assert so.strip() == f"{exp_v}:PING" and co.strip() == f"{exp_v}:PONG", (sm, sv, host, so, co)
        finally:
            _terminate_proc(pc)
            _terminate_proc(ps)

    # Issue #319: Security boundary — default tls.listen MUST listen, explicitly reject
    # TLS 1.0, TLS 1.1, SSL 3.0 and SSL 2.0 with ACCEPT_ERR, and still accept TLS 1.2.
    for legacy_ver in ("1.0", "1.1", "ssl3", "ssl2"):
        p = find_free_port()
        ps = subprocess.Popen(
            [srv_bin, "default", "1.3", str(p), srv_cert_path, srv_key_path],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        pc = None
        try:
            _wait_listening(ps, f"reject-{legacy_ver}")
            pc = subprocess.Popen(
                [cli_bin, "tcp", legacy_ver, "127.0.0.1", str(p)],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=cli_env,
            )
            co, _ = pc.communicate(timeout=4)
            so, _ = ps.communicate(timeout=3)
            assert ps.returncode == 1 and so.strip() == "ACCEPT_ERR", (legacy_ver, ps.returncode, so)
            assert pc.returncode != 0, (legacy_ver, pc.returncode, co)
        finally:
            _terminate_proc(pc)
            _terminate_proc(ps)

        # Verify default server still accepts TLS 1.2 cleanly after each legacy rejection
        p2 = find_free_port()
        ps2 = subprocess.Popen(
            [srv_bin, "default", "1.3", str(p2), srv_cert_path, srv_key_path],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        pc2 = None
        try:
            _wait_listening(ps2, f"accept-1.2-after-{legacy_ver}")
            pc2 = subprocess.Popen(
                [cli_bin, "tcp", "1.2", "127.0.0.1", str(p2)],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=cli_env,
            )
            co2, _ = pc2.communicate(timeout=4)
            so2, _ = ps2.communicate(timeout=3)
            assert ps2.returncode == 0 and pc2.returncode == 0, (legacy_ver, so2, co2)
            assert so2.strip() == f"{0x0303}:PING" and co2.strip() == f"{0x0303}:PONG", (so2, co2)
        finally:
            _terminate_proc(pc2)
            _terminate_proc(ps2)

    print("[PASS] Phase 4: All 9 SSL/TLS/DTLS versions + strict TLS 1.2+ security default + hostname connect")

    if shutil.which("openssl"):
        for sm, sv, flag in [("tcp", "1.3", "-tls1_3"), ("tcp", "1.2", "-tls1_2"), ("dtls", "d1.2", "-dtls1_2")]:
            p = find_free_port(socktype=socket.SOCK_DGRAM if sm == "dtls" else socket.SOCK_STREAM)
            ps = subprocess.Popen([srv_bin, sm, sv, str(p), "", ""], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            pc = None
            try:
                _wait_listening(ps, f"openssl-{flag}")
                pc = subprocess.Popen(
                    ["openssl", "s_client", "-connect", f"127.0.0.1:{p}", flag, "-quiet"],
                    stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                )
                co, ce = pc.communicate(input="OSSL_OK\n", timeout=4)
                so, _ = ps.communicate(timeout=3)
                assert ps.returncode == 0 and "OSSL_OK" in so and "PONG" in co, (flag, so, co, ce)
            finally:
                _terminate_proc(pc)
                _terminate_proc(ps)
        print("[PASS] Phase 4: OpenSSL CLI interop (TLS 1.3, TLS 1.2, DTLS 1.2)")


def test_phase4_tls_peer_auth(td: str):
    """C7 X.509 client peer authentication + DA2-3 #11/#12 safety hardening:
    - Rejects ephemeral self-signed leaf certs (MITM defense)
    - Validates CA trust anchor & multi-cert chain signatures + BasicConstraints CA:TRUE
    - Enforces notBefore / notAfter validity on leaf and intermediate certs
    - Enforces iPAddress SAN (0x87) for IP literals and dNSName SAN for hostnames
    - Rejects negative len in tls.sendBytes and enforces handle magic / DTLS flag checks."""
    root_seed = bytes((0x21 + i * 5) & 0xFF for i in range(32))
    inter_seed = bytes((0x33 + i * 9) & 0xFF for i in range(32))
    leaf_seed = bytes((0x55 + i * 11) & 0xFF for i in range(32))
    evil_seed = bytes((0x77 + i * 17) & 0xFF for i in range(32))

    root_pem = make_x509_ed25519_pem(
        subject_cn="Luma Auth Root CA",
        issuer_cn="Luma Auth Root CA",
        subj_pub=ed25519_pub(root_seed),
        issuer_seed=root_seed,
        is_ca=True,
        pathlen=1,
        serial=1,
    )
    inter_pem = make_x509_ed25519_pem(
        subject_cn="Luma Auth Inter CA",
        issuer_cn="Luma Auth Root CA",
        subj_pub=ed25519_pub(inter_seed),
        issuer_seed=root_seed,
        is_ca=True,
        pathlen=0,
        serial=2,
    )
    inter_expired_pem = make_x509_ed25519_pem(
        subject_cn="Luma Expired Inter CA",
        issuer_cn="Luma Auth Root CA",
        subj_pub=ed25519_pub(inter_seed),
        issuer_seed=root_seed,
        not_before="200101000000Z",
        not_after="210101000000Z",
        is_ca=True,
        serial=3,
    )
    inter_nonca_pem = make_x509_ed25519_pem(
        subject_cn="Luma NonCA Inter",
        issuer_cn="Luma Auth Root CA",
        subj_pub=ed25519_pub(inter_seed),
        issuer_seed=root_seed,
        is_ca=False,
        serial=4,
    )
    leaf_chain_pem = make_x509_ed25519_pem(
        subject_cn="localhost",
        issuer_cn="Luma Auth Inter CA",
        subj_pub=ed25519_pub(leaf_seed),
        issuer_seed=inter_seed,
        dns_sans=("localhost",),
        ip_sans=(b"\x7f\x00\x00\x01",),
        serial=10,
    ) + inter_pem
    leaf_exp_inter_pem = make_x509_ed25519_pem(
        subject_cn="localhost",
        issuer_cn="Luma Expired Inter CA",
        subj_pub=ed25519_pub(leaf_seed),
        issuer_seed=inter_seed,
        dns_sans=("localhost",),
        serial=11,
    ) + inter_expired_pem
    leaf_nonca_inter_pem = make_x509_ed25519_pem(
        subject_cn="localhost",
        issuer_cn="Luma NonCA Inter",
        subj_pub=ed25519_pub(leaf_seed),
        issuer_seed=inter_seed,
        dns_sans=("localhost",),
        serial=12,
    ) + inter_nonca_pem
    leaf_expired_pem = make_x509_ed25519_pem(
        subject_cn="localhost",
        issuer_cn="Luma Auth Root CA",
        subj_pub=ed25519_pub(leaf_seed),
        issuer_seed=root_seed,
        not_before="200101000000Z",
        not_after="210101000000Z",
        dns_sans=("localhost",),
        ip_sans=(b"\x7f\x00\x00\x01",),
        serial=13,
    )
    leaf_future_pem = make_x509_ed25519_pem(
        subject_cn="localhost",
        issuer_cn="Luma Auth Root CA",
        subj_pub=ed25519_pub(leaf_seed),
        issuer_seed=root_seed,
        not_before="450101000000Z",
        not_after="480101000000Z",
        dns_sans=("localhost",),
        ip_sans=(b"\x7f\x00\x00\x01",),
        serial=14,
    )
    leaf_selfsigned_pem = make_x509_ed25519_pem(
        subject_cn="localhost",
        issuer_cn="localhost",
        subj_pub=ed25519_pub(evil_seed),
        issuer_seed=evil_seed,
        dns_sans=("localhost",),
        ip_sans=(b"\x7f\x00\x00\x01",),
        serial=15,
    )
    leaf_dns_only_pem = make_x509_ed25519_pem(
        subject_cn="localhost",
        issuer_cn="Luma Auth Root CA",
        subj_pub=ed25519_pub(leaf_seed),
        issuer_seed=root_seed,
        dns_sans=("localhost",),
        serial=16,
    )
    leaf_wrong_ip_pem = make_x509_ed25519_pem(
        subject_cn="localhost",
        issuer_cn="Luma Auth Root CA",
        subj_pub=ed25519_pub(leaf_seed),
        issuer_seed=root_seed,
        dns_sans=("localhost",),
        ip_sans=(b"\x7f\x00\x00\x02",),
        serial=17,
    )
    leaf_wrong_dns_pem = make_x509_ed25519_pem(
        subject_cn="other.example",
        issuer_cn="Luma Auth Root CA",
        subj_pub=ed25519_pub(leaf_seed),
        issuer_seed=root_seed,
        dns_sans=("other.example",),
        serial=18,
    )
    leaf_wildcard_pem = make_x509_ed25519_pem(
        subject_cn="*.example.com",
        issuer_cn="Luma Auth Root CA",
        subj_pub=ed25519_pub(leaf_seed),
        issuer_seed=root_seed,
        dns_sans=("*.example.com",),
        serial=19,
    )
    leaf_tld_wildcard_pem = make_x509_ed25519_pem(
        subject_cn="*.com",
        issuer_cn="Luma Auth Root CA",
        subj_pub=ed25519_pub(leaf_seed),
        issuer_seed=root_seed,
        dns_sans=("*.com",),
        serial=20,
    )
    leaf_uri_san_only_pem = make_x509_ed25519_pem(
        subject_cn="example.com",
        issuer_cn="Luma Auth Root CA",
        subj_pub=ed25519_pub(leaf_seed),
        issuer_seed=root_seed,
        uri_sans=("https://example.com",),
        serial=21,
    )
    leaf_unknown_crit_pem = make_x509_ed25519_pem(
        subject_cn="localhost",
        issuer_cn="Luma Auth Root CA",
        subj_pub=ed25519_pub(leaf_seed),
        issuer_seed=root_seed,
        dns_sans=("localhost",),
        extra_exts=((b"\x2a\x03\x04\x05", True, b"\x05\x00"),),
        serial=22,
    )
    # DA4-3 #2/#3: KeyUsage, ExtendedKeyUsage, and strict BasicConstraints DER checks
    inter_no_certsign_pem = make_x509_ed25519_pem(
        subject_cn="Luma NoCertSign Inter CA",
        issuer_cn="Luma Auth Root CA",
        subj_pub=ed25519_pub(inter_seed),
        issuer_seed=root_seed,
        is_ca=True,
        extra_exts=((b"\x55\x1d\x0f", True, _der_tlv(0x03, b"\x07\x80")),),  # KeyUsage: digitalSignature only
        serial=23,
    )
    leaf_inter_no_certsign_pem = make_x509_ed25519_pem(
        subject_cn="localhost",
        issuer_cn="Luma NoCertSign Inter CA",
        subj_pub=ed25519_pub(leaf_seed),
        issuer_seed=inter_seed,
        dns_sans=("localhost",),
        serial=24,
    ) + inter_no_certsign_pem
    inter_certsign_pem = make_x509_ed25519_pem(
        subject_cn="Luma CertSign Inter CA",
        issuer_cn="Luma Auth Root CA",
        subj_pub=ed25519_pub(inter_seed),
        issuer_seed=root_seed,
        is_ca=True,
        extra_exts=((b"\x55\x1d\x0f", True, _der_tlv(0x03, b"\x02\x04")),),  # KeyUsage: keyCertSign
        serial=25,
    )
    leaf_inter_certsign_pem = make_x509_ed25519_pem(
        subject_cn="localhost",
        issuer_cn="Luma CertSign Inter CA",
        subj_pub=ed25519_pub(leaf_seed),
        issuer_seed=inter_seed,
        dns_sans=("localhost",),
        serial=26,
    ) + inter_certsign_pem
    leaf_eku_client_only_pem = make_x509_ed25519_pem(
        subject_cn="localhost",
        issuer_cn="Luma Auth Root CA",
        subj_pub=ed25519_pub(leaf_seed),
        issuer_seed=root_seed,
        dns_sans=("localhost",),
        extra_exts=((b"\x55\x1d\x25", True, _der_tlv(0x30, _der_tlv(0x06, b"\x2b\x06\x01\x05\x05\x07\x03\x02"))),),
        serial=27,
    )
    leaf_eku_server_pem = make_x509_ed25519_pem(
        subject_cn="localhost",
        issuer_cn="Luma Auth Root CA",
        subj_pub=ed25519_pub(leaf_seed),
        issuer_seed=root_seed,
        dns_sans=("localhost",),
        extra_exts=((b"\x55\x1d\x25", False, _der_tlv(0x30, _der_tlv(0x06, b"\x2b\x06\x01\x05\x05\x07\x03\x01"))),),
        serial=28,
    )
    inter_bad_bc_pem = make_x509_ed25519_pem(
        subject_cn="Luma BadBC Inter CA",
        issuer_cn="Luma Auth Root CA",
        subj_pub=ed25519_pub(inter_seed),
        issuer_seed=root_seed,
        is_ca=True,
        bc_val_override=_der_tlv(0x30, _der_tlv(0x01, b"\xff") + b"\x02\x02\x00"),  # truncated pathLenConstraint
        serial=29,
    )
    leaf_bad_bc_inter_pem = make_x509_ed25519_pem(
        subject_cn="localhost",
        issuer_cn="Luma BadBC Inter CA",
        subj_pub=ed25519_pub(leaf_seed),
        issuer_seed=inter_seed,
        dns_sans=("localhost",),
        serial=30,
    ) + inter_bad_bc_pem

    def wp(name: str, text: str) -> str:
        p = os.path.join(td, name)
        open(p, "w", encoding="utf-8").write(text)
        return p

    root_path = wp("auth_root.pem", root_pem)
    leaf_key_path = wp("auth_leaf.key", ed25519_key_pem(leaf_seed))
    evil_key_path = wp("auth_evil.key", ed25519_key_pem(evil_seed))

    srv_bin = os.path.join(td, "tls_srv")
    cli_bin = os.path.join(td, "tls_cli")
    base_env = {k: v for k, v in os.environ.items() if k not in ("LUMA_TLS_CA_FILE", "SSL_CERT_FILE")}
    ca_env = {**base_env, "LUMA_TLS_CA_FILE": root_path}

    auth_cases = [
        # (label, cert_pem_or_empty, key_path_or_empty, host, env, expect_ok)
        ("chain-root-inter-leaf-dns", leaf_chain_pem, leaf_key_path, "localhost", ca_env, True),
        ("chain-root-inter-leaf-ip", leaf_chain_pem, leaf_key_path, "127.0.0.1", ca_env, True),
        ("self-signed-mitm-rejected", leaf_selfsigned_pem, evil_key_path, "localhost", ca_env, False),
        ("self-signed-dev-cert-rejected", "", "", "localhost", base_env, False),
        ("expired-leaf-rejected", leaf_expired_pem, leaf_key_path, "localhost", ca_env, False),
        ("not-yet-valid-leaf-rejected", leaf_future_pem, leaf_key_path, "localhost", ca_env, False),
        ("expired-intermediate-rejected", leaf_exp_inter_pem, leaf_key_path, "localhost", ca_env, False),
        ("non-ca-intermediate-rejected", leaf_nonca_inter_pem, leaf_key_path, "localhost", ca_env, False),
        ("missing-ip-san-rejected", leaf_dns_only_pem, leaf_key_path, "127.0.0.1", ca_env, False),
        ("wrong-ip-san-rejected", leaf_wrong_ip_pem, leaf_key_path, "127.0.0.1", ca_env, False),
        ("wrong-dns-san-rejected", leaf_wrong_dns_pem, leaf_key_path, "localhost", ca_env, False),
        ("wildcard-1char-sub-accepted", leaf_wildcard_pem, leaf_key_path, "a.example.com", ca_env, True),
        ("wildcard-2label-sub-rejected", leaf_wildcard_pem, leaf_key_path, "a.b.example.com", ca_env, False),
        ("tld-wildcard-rejected", leaf_tld_wildcard_pem, leaf_key_path, "bank.com", ca_env, False),
        ("non-dns-san-no-cn-fallback-rejected", leaf_uri_san_only_pem, leaf_key_path, "example.com", ca_env, False),
        ("unknown-critical-ext-rejected", leaf_unknown_crit_pem, leaf_key_path, "localhost", ca_env, False),
        ("ca-ku-no-keycertsign-rejected", leaf_inter_no_certsign_pem, leaf_key_path, "localhost", ca_env, False),
        ("ca-ku-keycertsign-accepted", leaf_inter_certsign_pem, leaf_key_path, "localhost", ca_env, True),
        ("leaf-eku-clientauth-only-rejected", leaf_eku_client_only_pem, leaf_key_path, "localhost", ca_env, False),
        ("leaf-eku-serverauth-accepted", leaf_eku_server_pem, leaf_key_path, "localhost", ca_env, True),
        ("ca-malformed-bc-pathlen-rejected", leaf_bad_bc_inter_pem, leaf_key_path, "localhost", ca_env, False),
    ]
    for label, cpem, kpath, host, env, expect_ok in auth_cases:
        cpath = wp(f"auth_{label}.pem", cpem) if cpem else ""
        cli_mode = "default" if host in ("localhost", "127.0.0.1") else "wrap"
        p = find_free_port()
        ps = subprocess.Popen(
            [srv_bin, "default", "1.3", str(p), cpath, kpath],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        pc = None
        try:
            _wait_listening(ps, label)
            pc = subprocess.Popen(
                [cli_bin, cli_mode, "1.3", host, str(p)],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env,
            )
            co, _ = pc.communicate(timeout=4)
            so, _ = ps.communicate(timeout=3)
            if expect_ok:
                assert pc.returncode == 0 and ps.returncode == 0, (label, pc.returncode, ps.returncode, co, so)
                assert co.strip() == f"{0x0304}:PONG", (label, co)
            else:
                assert pc.returncode != 0, f"{label}: expected client rejection, got rc=0 out={co!r}"
        finally:
            _terminate_proc(pc)
            _terminate_proc(ps)

    # DA2-3 #11/#12: handle magic validation & negative tls.sendBytes rejection
    p_tcp = find_free_port()
    p_udp = find_free_port(socktype=socket.SOCK_DGRAM)
    hard_out = build_and_run(td, "tls_hardening", f"""
import * as tls from "tls";
function main(): i64 {{
    const tcpSrv = tls.listen("127.0.0.1", {p_tcp}, "", "");
    const dtlsSrv = tls.dtlsListen("127.0.0.1", {p_udp}, "", "", 0xFEFD, 0xFEFC);
    assert(tcpSrv >= 1 && dtlsSrv >= 1);
    let buf: u8[8] = [1, 2, 3, 4, 5, 6, 7, 8];
    // Listener handles must be rejected by connection ops & wrong accept variant
    assert(tls.send(tcpSrv, "bad") == -1);
    assert(tls.sendBytes(tcpSrv, buf, 4) == -1);
    assert(tls.sendBytes(tcpSrv, buf, -1) == -1);
    assert(tls.recvBytes(tcpSrv, buf) == -1);
    assert(tls.protocolVersion(tcpSrv) == -1);
    assert(tls.dtlsAccept(tcpSrv) == -1);
    assert(tls.accept(dtlsSrv) == -1);
    tls.close(tcpSrv);
    tls.close(dtlsSrv);
    println("HARDENING_OK");
    return 0;
}}
""")
    assert hard_out.strip() == "HARDENING_OK", hard_out
    print("[PASS] Phase 4: C7 X.509 CA chain/validity/iPAddress-SAN peer auth + DA2-3 handle/len hardening")


def _scan_proc_mem(pid: int, needles: list[bytes]) -> list[int] | None:
    maps_path = f"/proc/{pid}/maps"
    mem_path = f"/proc/{pid}/mem"
    if not (os.path.exists(maps_path) and os.path.exists(mem_path)):
        return None
    counts = [0] * len(needles)
    try:
        with open(maps_path, "r") as m, open(mem_path, "rb", buffering=0) as f:
            for line in m:
                mm = re.match(r"^([0-9a-f]+)-([0-9a-f]+)\s+(\S+)\s+\S+\s+\S+\s+\S+\s*(.*)$", line)
                if not mm:
                    continue
                start, end = int(mm.group(1), 16), int(mm.group(2), 16)
                perms, label = mm.group(3), mm.group(4).strip()
                if not perms.startswith("r") or "vvar" in label or "vsyscall" in label:
                    continue
                try:
                    f.seek(start)
                    data = f.read(end - start)
                except OSError:
                    continue
                for idx, needle in enumerate(needles):
                    pos = 0
                    while True:
                        pos = data.find(needle, pos)
                        if pos < 0:
                            break
                        counts[idx] += 1
                        pos += len(needle)
    except PermissionError:
        return None
    return counts


def _extract_tls13_keys(pid: int, is_srv: int = 1, cipher: int = 0x1301) -> tuple[bytes, bytes] | None:
    maps_path = f"/proc/{pid}/maps"
    mem_path = f"/proc/{pid}/mem"
    if not (os.path.exists(maps_path) and os.path.exists(mem_path)):
        return None
    klen = 32 if cipher == 0x1303 else 16
    magic = struct.pack("<Q", 0x544C)
    try:
        with open(maps_path, "r") as m, open(mem_path, "rb", buffering=0) as f:
            for line in m:
                mm = re.match(r"^([0-9a-f]+)-([0-9a-f]+)\s+(\S+)\s+\S+\s+\S+\s+\S+\s*(.*)$", line)
                if not mm:
                    continue
                start, end = int(mm.group(1), 16), int(mm.group(2), 16)
                perms, label = mm.group(3), mm.group(4).strip()
                if not perms.startswith("r") or "vvar" in label or "vsyscall" in label:
                    continue
                try:
                    f.seek(start)
                    data = f.read(end - start)
                except OSError:
                    continue
                idx = data.find(magic)
                while idx >= 0 and idx + 288 <= len(data):
                    f_srv, f_dtls, _, _, f_neg, f_ciph = struct.unpack_from("<QQQQQQ", data, idx + 16)
                    if f_srv == is_srv and f_dtls == 0 and f_neg == 0x0304 and f_ciph == cipher:
                        return (data[idx + 224:idx + 224 + klen], data[idx + 256:idx + 256 + klen])
                    idx = data.find(magic, idx + 8)
    except PermissionError:
        return None
    return None


def test_phase4_tls_key_scrubbing(td: str):
    """GHSA-jp68-q9vg-87c7: listener keeps 1 copy of private seed regardless of accepted
    connections (including failed handshakes); closing listener while a connection is open
    wipes the seed without breaking the connection; closing connections wipes traffic keys;
    wrapFd server mode and ChaCha20-Poly1305 TLS 1.3 also scrub all key material."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]

    seed = bytes((0xA5 ^ ((i * 37 + 11) & 0xFF)) for i in range(32))
    ks_ca_seed = bytes((0x5A ^ ((i * 29 + 7) & 0xFF)) for i in range(32))
    ks_ca_pem = make_x509_ed25519_pem(
        subject_cn="Luma KeyScrub CA",
        issuer_cn="Luma KeyScrub CA",
        subj_pub=ed25519_pub(ks_ca_seed),
        issuer_seed=ks_ca_seed,
        is_ca=True,
        serial=200,
    )
    ks_cert_pem = make_x509_ed25519_pem(
        subject_cn="localhost",
        issuer_cn="Luma KeyScrub CA",
        subj_pub=ed25519_pub(seed),
        issuer_seed=ks_ca_seed,
        dns_sans=("localhost",),
        ip_sans=(b"\x7f\x00\x00\x01",),
        serial=201,
    )
    key_pem = ed25519_key_pem(seed)
    ks_ca_path = os.path.join(td, "ks_ca.pem")
    ks_cert_path = os.path.join(td, "ed25519.crt")
    key_path = os.path.join(td, "ed25519.key")
    open(ks_ca_path, "w").write(ks_ca_pem)
    open(ks_cert_path, "w").write(ks_cert_pem)
    open(key_path, "w").write(key_pem)
    ks_cli_env = {**os.environ, "SSL_CERT_FILE": ks_ca_path}
    ks_cli_env.pop("LUMA_TLS_CA_FILE", None)

    close_conn_flag = os.path.join(td, "close_conn.flag")
    close_srv_flag = os.path.join(td, "close_srv.flag")
    exit_flag = os.path.join(td, "exit.flag")

    srv_lm = os.path.join(td, "keyscrub_srv.lm")
    cli_lm = os.path.join(td, "keyscrub_cli.lm")
    srv_bin = os.path.join(td, "keyscrub_srv")
    cli_bin = os.path.join(td, "keyscrub_cli")
    open(srv_lm, "w").write(f"""
import * as tls from "tls";
import * as os from "os";
import * as fs from "fs";

function main(): i64 {{
    let cert = "";
    switch (fs.readFile("{ks_cert_path}")) {{
        case ok(t): {{ cert = t; }}
        case err(_): {{ return 1; }}
    }}
    let key = "";
    switch (fs.readFile("{key_path}")) {{
        case ok(t): {{ key = t; }}
        case err(_): {{ return 1; }}
    }}
    const srv = tls.listen("127.0.0.1", {port}, cert, key);
    if (srv < 0) {{ return 2; }}
    println("READY");
    // Accept one failed handshake first (must not leak seed or session state)
    const bad = tls.accept(srv);
    if (bad >= 0) {{ tls.close(bad); tls.close(srv); return 9; }}
    println("BAD_DONE");
    for (let i = 0; i < 4; i += 1) {{
        const c = tls.accept(srv);
        if (c < 0) {{ tls.close(srv); return 3; }}
        const msg = tls.recv(c, 64);
        tls.send(c, "OK");
        tls.close(c);
    }}
    const c5 = tls.accept(srv);
    if (c5 < 0) {{ tls.close(srv); return 4; }}
    const msg5 = tls.recv(c5, 64);
    tls.send(c5, "PONG");
    println("CONN_OPEN");
    // Close listener BEFORE closing c5: seed must vanish while c5 remains usable!
    while (!fs.exists("{close_srv_flag}")) {{ os.sleepMs(20); }}
    tls.close(srv);
    println("SRV_CLOSED");
    const msg6 = tls.recv(c5, 2048);
    if (msg6.len() < 512) {{ tls.close(c5); return 5; }}
    tls.send(c5, msg6);
    println("AFTER_SRV_CLOSE_OK");
    while (!fs.exists("{close_conn_flag}")) {{ os.sleepMs(20); }}
    tls.close(c5);
    println("ALL_CLOSED");
    while (!fs.exists("{exit_flag}")) {{ os.sleepMs(20); }}
    return 0;
}}
""")
    open(cli_lm, "w").write(f"""
import * as tls from "tls";
import * as os from "os";
import * as fs from "fs";

function main(): i64 {{
    for (let i = 0; i < 4; i += 1) {{
        const c = tls.connect("127.0.0.1", {port});
        if (c < 0) {{ return 1; }}
        tls.send(c, "PING");
        const r = tls.recv(c, 64);
        tls.close(c);
    }}
    const c5 = tls.connect("127.0.0.1", {port});
    if (c5 < 0) {{ return 2; }}
    tls.send(c5, "PING5");
    const r5 = tls.recv(c5, 64);
    while (!fs.exists("{close_srv_flag}")) {{ os.sleepMs(20); }}
    let big = "";
    for (let i = 0; i < 64; i += 1) {{ big = big + "0123456789ABCDEF"; }}
    tls.send(c5, big);
    const r6 = tls.recv(c5, 2048);
    if (r6 != big) {{ tls.close(c5); return 3; }}
    while (!fs.exists("{close_conn_flag}")) {{ os.sleepMs(20); }}
    tls.close(c5);
    return 0;
}}
""")
    subprocess.check_call([LUMA, "build", srv_lm, "-o", srv_bin], stdout=subprocess.DEVNULL)
    subprocess.check_call([LUMA, "build", cli_lm, "-o", cli_bin], stdout=subprocess.DEVNULL)

    ps = subprocess.Popen([srv_bin], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    pc = None
    scanned = False
    try:
        assert ps.stdout.readline().strip() == "READY", "server failed to listen"
        with socket.create_connection(("127.0.0.1", port), timeout=3) as bad:
            bad.sendall(b"\x16\x03\x01\x00\x05\x01\x00\x00\x01\xff")
            bad.recv(64)
        assert ps.stdout.readline().strip() == "BAD_DONE", "server did not reject bad handshake"
        c_bad = _scan_proc_mem(ps.pid, [seed])
        if c_bad is not None:
            assert c_bad == [1], f"after failed handshake expected [1] seed, got {c_bad}"

        pc = subprocess.Popen([cli_bin], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=ks_cli_env)
        assert ps.stdout.readline().strip() == "CONN_OPEN", "server failed to accept 5th conn"

        keys = _extract_tls13_keys(ps.pid)
        if keys is not None:
            wkey, rkey = keys
            c_open = _scan_proc_mem(ps.pid, [seed, wkey, rkey])
            assert c_open == [1, 1, 1], f"while conn+listener open expected [1,1,1], got {c_open}"
            scanned = True

        open(close_srv_flag, "w").close()
        assert ps.stdout.readline().strip() == "SRV_CLOSED", "server failed to close listener"
        if scanned:
            c_srv_closed = _scan_proc_mem(ps.pid, [seed, wkey, rkey])
            assert c_srv_closed == [0, 1, 1], f"after closing listener expected [0,1,1], got {c_srv_closed}"
        assert ps.stdout.readline().strip() == "AFTER_SRV_CLOSE_OK", "open conn broke after listener close"

        open(close_conn_flag, "w").close()
        assert ps.stdout.readline().strip() == "ALL_CLOSED", "server failed to close 5th conn"
        if scanned:
            c_closed = _scan_proc_mem(ps.pid, [seed, wkey, rkey])
            assert c_closed == [0, 0, 0], f"after closing all expected [0,0,0], got {c_closed}"

        open(exit_flag, "w").close()
        co, ce = pc.communicate(timeout=5)
        so, se = ps.communicate(timeout=5)
        assert ps.returncode == 0 and pc.returncode == 0, (ps.returncode, pc.returncode, se, ce)
    finally:
        for p in (pc, ps):
            if p is not None and p.poll() is None:
                p.kill()
                p.wait()

    # Also verify tls.wrapFd server mode (seed wiped immediately after handshake; keys wiped on close)
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        wport = s.getsockname()[1]
    w_close = os.path.join(td, "wrap_close.flag")
    w_exit = os.path.join(td, "wrap_exit.flag")
    wsrv_lm = os.path.join(td, "wrap_srv.lm")
    wcli_lm = os.path.join(td, "wrap_cli.lm")
    wsrv_bin = os.path.join(td, "wrap_srv")
    wcli_bin = os.path.join(td, "wrap_cli")
    open(wsrv_lm, "w").write(f"""
import * as tls from "tls";
import * as net from "net";
import * as os from "os";
import * as fs from "fs";

function main(): i64 {{
    let cert = "";
    switch (fs.readFile("{ks_cert_path}")) {{
        case ok(t): {{ cert = t; }}
        case err(_): {{ return 1; }}
    }}
    let key = "";
    switch (fs.readFile("{key_path}")) {{
        case ok(t): {{ key = t; }}
        case err(_): {{ return 1; }}
    }}
    const lfd = net.tcpListen("127.0.0.1", {wport});
    if (lfd < 0) {{ return 2; }}
    println("READY");
    const cfd = net.tcpAccept(lfd);
    net.close(lfd);
    if (cfd < 0) {{ return 3; }}
    const c = tls.wrapFd(cfd, 1, cert, key, 0x0303, 0x0304);
    if (c < 0) {{ net.close(cfd); return 4; }}
    const m = tls.recv(c, 64);
    tls.send(c, "WRAP_" + m);
    println("WRAPPED_OPEN");
    while (!fs.exists("{w_close}")) {{ os.sleepMs(20); }}
    tls.close(c);
    println("WRAPPED_CLOSED");
    while (!fs.exists("{w_exit}")) {{ os.sleepMs(20); }}
    return 0;
}}
""")
    open(wcli_lm, "w").write(f"""
import * as tls from "tls";
import * as os from "os";
import * as fs from "fs";

function main(): i64 {{
    const c = tls.connect("127.0.0.1", {wport});
    if (c < 0) {{ return 1; }}
    tls.send(c, "HI");
    const r = tls.recv(c, 64);
    if (r != "WRAP_HI") {{ tls.close(c); return 2; }}
    while (!fs.exists("{w_close}")) {{ os.sleepMs(20); }}
    tls.close(c);
    return 0;
}}
""")
    subprocess.check_call([LUMA, "build", wsrv_lm, "-o", wsrv_bin], stdout=subprocess.DEVNULL)
    subprocess.check_call([LUMA, "build", wcli_lm, "-o", wcli_bin], stdout=subprocess.DEVNULL)
    ps = subprocess.Popen([wsrv_bin], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    pc = None
    try:
        assert ps.stdout.readline().strip() == "READY", "wrapFd server failed to listen"
        pc = subprocess.Popen([wcli_bin], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=ks_cli_env)
        assert ps.stdout.readline().strip() == "WRAPPED_OPEN", "wrapFd server failed handshake"
        wkeys = _extract_tls13_keys(ps.pid)
        if wkeys is not None:
            wwk, wrk = wkeys
            assert _scan_proc_mem(ps.pid, [seed, wwk, wrk]) == [0, 1, 1]
        open(w_close, "w").close()
        assert ps.stdout.readline().strip() == "WRAPPED_CLOSED"
        if wkeys is not None:
            assert _scan_proc_mem(ps.pid, [seed, wwk, wrk]) == [0, 0, 0]
        open(w_exit, "w").close()
        pc.communicate(timeout=5)
        ps.communicate(timeout=5)
        assert ps.returncode == 0 and pc.returncode == 0
    finally:
        for p in (pc, ps):
            if p is not None and p.poll() is None:
                p.kill()
                p.wait()

    # Also verify ChaCha20-Poly1305 TLS 1.3 (0x1303) key scrubbing when OpenSSL is present
    if shutil.which("openssl"):
        cc_cert = ks_cert_path
        cc_key = key_path
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind(("127.0.0.1", 0))
            cport = s.getsockname()[1]
        cc_close = os.path.join(td, "cc_close.flag")
        cc_exit = os.path.join(td, "cc_exit.flag")
        cc_lm = os.path.join(td, "cc_cli.lm")
        cc_bin = os.path.join(td, "cc_cli")
        open(cc_lm, "w").write(f"""
import * as tls from "tls";
import * as os from "os";
import * as fs from "fs";

function main(): i64 {{
    const c = tls.connectVersion("127.0.0.1", {cport}, 0x0304, 0x0304);
    if (c < 0) {{ return 1; }}
    tls.send(c, "CHACHA_PING\\n");
    const r = tls.recv(c, 128);
    if (r.len() == 0) {{ tls.close(c); return 2; }}
    println("CHACHA_OPEN");
    while (!fs.exists("{cc_close}")) {{ os.sleepMs(20); }}
    tls.close(c);
    println("CHACHA_CLOSED");
    while (!fs.exists("{cc_exit}")) {{ os.sleepMs(20); }}
    return 0;
}}
""")
        subprocess.check_call([LUMA, "build", cc_lm, "-o", cc_bin], stdout=subprocess.DEVNULL)
        osrv = subprocess.Popen([
            "openssl", "s_server", "-accept", f"127.0.0.1:{cport}",
            "-cert", cc_cert, "-key", cc_key, "-tls1_3",
            "-ciphersuites", "TLS_CHACHA20_POLY1305_SHA256", "-quiet"
        ], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        time.sleep(0.35)
        pc = None
        try:
            pc = subprocess.Popen([cc_bin], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=ks_cli_env)
            osrv.stdin.write(b"CHACHA_PONG\n")
            osrv.stdin.flush()
            assert pc.stdout.readline().strip() == "CHACHA_OPEN"
            ckeys = _extract_tls13_keys(pc.pid, is_srv=0, cipher=0x1303)
            open(cc_close, "w").close()
            assert pc.stdout.readline().strip() == "CHACHA_CLOSED"
            if ckeys is not None:
                cwk, crk = ckeys
                assert _scan_proc_mem(pc.pid, [cwk, crk]) == [0, 0], "ChaCha20 key leaked after close"
            open(cc_exit, "w").close()
            pc.communicate(timeout=5)
            assert pc.returncode == 0
        finally:
            if pc is not None and pc.poll() is None:
                pc.kill()
                pc.wait()
            osrv.kill()
            osrv.wait()

    mode = "with /proc/mem verification" if scanned else "functional (non-/proc host)"
    print(f"[PASS] Phase 4: TLS private seed & session traffic key scrubbing ({mode})")


def test_phase4_dtls_replay_window(td: str):
    ca_seed = bytes([0x61] * 32)
    srv_seed = bytes([0x62] * 32)
    ca_pem = make_x509_ed25519_pem(
        subject_cn="Luma DTLS Replay CA",
        issuer_cn="Luma DTLS Replay CA",
        subj_pub=ed25519_pub(ca_seed),
        issuer_seed=ca_seed,
        is_ca=True,
        serial=301,
    )
    srv_pem = make_x509_ed25519_pem(
        subject_cn="127.0.0.1",
        issuer_cn="Luma DTLS Replay CA",
        subj_pub=ed25519_pub(srv_seed),
        issuer_seed=ca_seed,
        ip_sans=(b"\x7f\x00\x00\x01",),
        serial=302,
    )
    ca_path = os.path.join(td, "dtls_replay_ca.pem")
    cert_path = os.path.join(td, "dtls_replay_srv.pem")
    key_path = os.path.join(td, "dtls_replay_srv.key")
    open(ca_path, "w", encoding="utf-8").write(ca_pem)
    open(cert_path, "w", encoding="utf-8").write(srv_pem)
    open(key_path, "w", encoding="utf-8").write(ed25519_key_pem(srv_seed))
    cli_env = {**os.environ, "LUMA_TLS_CA_FILE": ca_path}

    srv_lm = os.path.join(td, "dtls_replay_srv.lm")
    cli_lm = os.path.join(td, "dtls_replay_cli.lm")
    srv_bin = os.path.join(td, "dtls_replay_srv")
    cli_bin = os.path.join(td, "dtls_replay_cli")
    open(srv_lm, "w").write("""
import * as tls from "tls";
import * as fs from "fs";
import * as os from "os";

function parsePort(s: str): i64 {
    let v: i64 = 0;
    for (let i = 0; i < s.len(); i += 1) {
        v = v * 10 + ((s[i] as i64) - 48);
    }
    return v;
}

function main(): i64 {
    const ver = os.argStr(1);
    const port = parsePort(os.argStr(2));
    const mode = os.argStr(3);
    let cert = "";
    let key = "";
    switch (fs.readFile(os.argStr(4))) {
        case ok(t): { cert = t; }
        case err(_): { println("ERR"); return 1; }
    }
    switch (fs.readFile(os.argStr(5))) {
        case ok(t): { key = t; }
        case err(_): { println("ERR"); return 1; }
    }
    let v: i64 = 0xFEFD;
    if (ver == "d1.0") { v = 0xFEFF; }
    else if (ver == "d1.3") { v = 0xFEFC; }
    const l = tls.dtlsListen("127.0.0.1", port, cert, key, v, v);
    if (l < 0) { println("ERR"); return 1; }
    println("ready");
    const c = tls.dtlsAccept(l);
    if (c < 0) { println("ERR"); tls.close(l); return 1; }
    if (mode == "forged") {
        let buf: u8[64] = [0; 64];
        for (let i = 0; i < 16; i += 1) {
            const n = tls.recvBytes(c, buf);
            if (n < 0) { println("got:ERR"); }
            else if (n == 0) { println("got:"); tls.close(c); tls.close(l); return 0; }
            else { println("got:OK:" + n.toString()); }
        }
    } else {
        for (let i = 0; i < 80; i += 1) {
            const m = tls.recv(c, 128);
            println("got:" + m);
            if (m.len() == 0) { tls.close(c); tls.close(l); return 0; }
        }
    }
    tls.close(c);
    tls.close(l);
    return 0;
}
""")
    open(cli_lm, "w").write("""
import * as tls from "tls";
import * as os from "os";
import * as time from "time";

function parsePort(s: str): i64 {
    let v: i64 = 0;
    for (let i = 0; i < s.len(); i += 1) {
        v = v * 10 + ((s[i] as i64) - 48);
    }
    return v;
}

function main(): i64 {
    const ver = os.argStr(1);
    const mode = os.argStr(2);
    const port = parsePort(os.argStr(3));
    let v: i64 = 0xFEFD;
    if (ver == "d1.0") { v = 0xFEFF; }
    else if (ver == "d1.3") { v = 0xFEFC; }
    const c = tls.dtlsConnect("127.0.0.1", port, v, v);
    if (c < 0) { println("ERR"); return 1; }
    time.sleepUs(20000);
    if (mode == "dup" || mode == "forged") {
        tls.send(c, "pay 10");
        time.sleepUs(10000);
        tls.send(c, "pay 20");
    } else {
        for (let i = 0; i < 66; i += 1) {
            tls.send(c, "m" + i.toString());
            time.sleepUs(1000);
        }
    }
    time.sleepUs(50000);
    tls.close(c);
    return 0;
}
""")
    subprocess.check_call([LUMA, "build", srv_lm, "-o", srv_bin], stdout=subprocess.DEVNULL)
    subprocess.check_call([LUMA, "build", cli_lm, "-o", cli_bin], stdout=subprocess.DEVNULL)

    def run_relay_case(ver: str, mode: str) -> list[str]:
        probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        probe.bind(("127.0.0.1", 0))
        srv_port = probe.getsockname()[1]
        probe.close()

        stop = threading.Event()
        front = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        front.bind(("127.0.0.1", 0))
        relay_port = front.getsockname()[1]
        back = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        back.bind(("127.0.0.1", 0))

        def relay():
            client = None
            held = []
            seen_app = []
            flushed = False
            try:
                while not stop.is_set():
                    ready_socks, _, _ = select.select([front, back], [], [], 0.02)
                    for s in ready_socks:
                        data, addr = s.recvfrom(65535)
                        if s is front:
                            client = addr
                            epoch = int.from_bytes(data[3:5], "big") if len(data) >= 13 else 0
                            is_app = (len(data) >= 13 and data[0] == 23 and (ver != "d1.3" or epoch == 3))
                            if mode == "dup":
                                back.sendto(data, ("127.0.0.1", srv_port))
                                if is_app:
                                    seen_app.append(data)
                                    # Replay both current and earlier app datagrams after window advances.
                                    for prev in seen_app:
                                        back.sendto(prev, ("127.0.0.1", srv_port))
                            elif mode == "forged":
                                if is_app and not flushed:
                                    held.append(data)
                                    if len(held) == 2:
                                        flushed = True
                                        # Deliver first valid packet, then forged high-seq bad-MAC packets
                                        # (must not poison replay window), then valid second packet + dup.
                                        forged_hi = bytearray(held[1])
                                        forged_hi[5:11] = (10000).to_bytes(6, "big")
                                        forged_max = bytearray(held[1])
                                        forged_max[5:11] = (0xFFFFFFFFFFFF).to_bytes(6, "big")
                                        bad_epoch = bytearray(held[0])
                                        bad_epoch[3:5] = (64).to_bytes(2, "big")
                                        for pkt in (held[0], bytes(bad_epoch), bytes(forged_hi), bytes(forged_max), held[1], held[1]):
                                            back.sendto(pkt, ("127.0.0.1", srv_port))
                                            time.sleep(0.002)
                                else:
                                    back.sendto(data, ("127.0.0.1", srv_port))
                            else:
                                if is_app and not flushed:
                                    held.append(data)
                                    if len(held) == 66:
                                        flushed = True
                                        # m0, m1 populate window=0b11; m65 jumps by exact diff=64 (resets window,
                                        # guarding against mod-64 shift wrap); m1 (diff=64) & m0 (diff=65) drop;
                                        # multi-record [m65(dup), m64(fresh)] delivers m64; m63..m2 (diff=2..63)
                                        # deliver; replayed m2 (diff=63) and m65 (diff=0) drop.
                                        back.sendto(held[0], ("127.0.0.1", srv_port)); time.sleep(0.001)
                                        back.sendto(held[1], ("127.0.0.1", srv_port)); time.sleep(0.001)
                                        back.sendto(held[65], ("127.0.0.1", srv_port)); time.sleep(0.001)
                                        back.sendto(held[1], ("127.0.0.1", srv_port)); time.sleep(0.001)
                                        back.sendto(held[0], ("127.0.0.1", srv_port)); time.sleep(0.001)
                                        back.sendto(held[65] + held[64], ("127.0.0.1", srv_port)); time.sleep(0.001)
                                        for idx in list(range(63, 1, -1)) + [2, 65]:
                                            back.sendto(held[idx], ("127.0.0.1", srv_port))
                                            time.sleep(0.001)
                                else:
                                    back.sendto(data, ("127.0.0.1", srv_port))
                        elif client:
                            front.sendto(data, client)
            finally:
                front.close()
                back.close()

        th = threading.Thread(target=relay, daemon=True)
        th.start()
        ps = subprocess.Popen([srv_bin, ver, str(srv_port), mode, cert_path, key_path], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        assert ps.stdout.readline().strip() == "ready", (ver, mode)
        pc = subprocess.Popen([cli_bin, ver, mode, str(relay_port)], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=cli_env)
        co, ce = pc.communicate(timeout=20)
        so, se = ps.communicate(timeout=20)
        stop.set()
        th.join(timeout=1)
        assert ps.returncode == 0 and pc.returncode == 0, (ver, mode, so, se, co, ce)
        return [line[4:] for line in so.splitlines() if line.startswith("got:")]

    for ver in ("d1.0", "d1.2", "d1.3"):
        got_dup = run_relay_case(ver, "dup")
        assert got_dup == ["pay 10", "pay 20", ""], (ver, "dup", got_dup)
        got_ooo = run_relay_case(ver, "ooo")
        exp_ooo = ["m0", "m1", "m65"] + [f"m{i}" for i in range(64, 1, -1)] + [""]
        assert got_ooo == exp_ooo, (ver, "ooo", got_ooo)
        got_forged = run_relay_case(ver, "forged")
        assert got_forged == ["OK:6", "OK:6", ""], (ver, "forged", got_forged)
    print("[PASS] Phase 4: DTLS 1.0/1.2/1.3 anti-replay & 64-record out-of-order window")



def test_tls_handle_kinds(td: str):
    # GHSA-pc35-v4hg-2rpw: listener handles must be rejected by connection operations
    # (never reading plaintext UDP packets or sending to a listening socket), and
    # accept/dtlsAccept must reject connection handles and mismatched listener kinds.
    tcp_port = 19512
    dtls_port = 19522
    tcpkind_src = f"""
import * as tls from "tls";
function main() {{
    const l = tls.listen("127.0.0.1", {tcp_port}, "", "");
    println(l);
    println(tls.send(200, "abc"));
    println(tls.recv(l, 10).len());
    println(tls.send(l, "abc"));
    println("end");
    tls.close(l);
}}
"""
    for flags in ([], ["--release", "--single-core"]):
        out = build_and_run(td, "tls_tcpkind", tcpkind_src, flags=flags)
        assert out == "1\n-1\n0\n-1\nend\n", (flags, out)

    for i, flags in enumerate(([], ["--release", "--single-core"])):
        dp = dtls_port + i
        tp = tcp_port + i
        kinds_lm = os.path.join(td, f"tls_kinds_{i}.lm")
        kinds_bin = os.path.join(td, f"tls_kinds_{i}")
        open(kinds_lm, "w").write(f"""
import * as tls from "tls";
import * as fs from "fs";
function main(): i64 {{
    const l = tls.listen("127.0.0.1", {tp}, "", "");
    const dl = tls.dtlsListen("127.0.0.1", {dp}, "", "", 0xFEFD, 0xFEFD);
    if (l < 0 || dl < 0) {{ println("LISTEN_ERR"); return 1; }}
    println("ready");
    const _ = fs.readLine();

    let buf: u8[16] = [65; 16];
    let out: u8[16] = [0; 16];
    if (tls.recv(dl, 100).len() != 0) {{ println("DTLS_RECV_LEAK"); return 2; }}
    if (tls.recv(dl, 100).len() != tls.recv(200, 100).len()) {{ println("DTLS_RECV_DIFF"); return 3; }}
    if (tls.recvBytes(dl, out) != tls.recvBytes(200, out)) {{ println("DTLS_RECVB_DIFF"); return 4; }}
    if (tls.send(dl, "abc") != tls.send(200, "abc")) {{ println("DTLS_SEND_DIFF"); return 5; }}
    if (tls.sendBytes(dl, buf, 4) != tls.sendBytes(200, buf, 4)) {{ println("DTLS_SENDB_DIFF"); return 6; }}
    if (tls.protocolVersion(dl) != -1 || tls.protocolVersion(dl) != tls.protocolVersion(200)) {{ println("DTLS_VER_DIFF"); return 7; }}

    if (tls.recv(l, 100).len() != tls.recv(200, 100).len()) {{ println("TCP_RECV_DIFF"); return 8; }}
    if (tls.recvBytes(l, out) != tls.recvBytes(200, out)) {{ println("TCP_RECVB_DIFF"); return 9; }}
    if (tls.send(l, "abc") != tls.send(200, "abc")) {{ println("TCP_SEND_DIFF"); return 10; }}
    if (tls.sendBytes(l, buf, 4) != tls.sendBytes(200, buf, 4)) {{ println("TCP_SENDB_DIFF"); return 11; }}
    if (tls.protocolVersion(l) != -1 || tls.protocolVersion(l) != tls.protocolVersion(200)) {{ println("TCP_VER_DIFF"); return 12; }}

    if (tls.dtlsAccept(l) != -1 || tls.accept(dl) != -1) {{ println("CROSS_ACCEPT"); return 13; }}
    if (tls.close(l) != 0 || tls.close(dl) != 0) {{ println("CLOSE_ERR"); return 14; }}
    if (tls.close(l) != -1 || tls.close(dl) != -1 || tls.close(200) != -1) {{ println("RECLOSE_ERR"); return 15; }}

    // Boundary handles (signed/unsigned extremes and table edges) + stale closed handles
    const imin: i64 = -9223372036854775807 - 1;
    const imax: i64 = 9223372036854775807;
    let bad: i64[9] = [imin, -1, 0, l, dl, 255, 256, 1000000, imax];
    for (let k = 0; k < 9; k += 1) {{
        const h = bad[k];
        if (tls.send(h, "x") != -1 || tls.sendBytes(h, buf, 4) != -1) {{ println("BAD_SEND"); return 16; }}
        if (tls.recv(h, 16).len() != 0 || tls.recvBytes(h, out) != -1) {{ println("BAD_RECV"); return 17; }}
        if (tls.protocolVersion(h) != -1 || tls.accept(h) != -1 || tls.dtlsAccept(h) != -1) {{ println("BAD_OP"); return 18; }}
        if (tls.close(h) != -1) {{ println("BAD_CLOSE"); return 19; }}
    }}

    // Reusing closed TCP listener slot 1 as DTLS listener must enforce new kind
    const dl2 = tls.dtlsListen("127.0.0.1", {dp + 20}, "", "", 0xFEFD, 0xFEFD);
    if (dl2 != 1 || tls.accept(dl2) != -1 || tls.send(dl2, "x") != -1 || tls.recv(dl2, 16).len() != 0) {{
        println("REUSE_ERR");
        return 20;
    }}
    if (tls.close(dl2) != 0 || tls.close(dl2) != -1) {{ println("REUSE_CLOSE"); return 21; }}
    println("OK");
    return 0;
}}
""")
        subprocess.check_call([LUMA, "build", *flags, kinds_lm, "-o", kinds_bin], stdout=subprocess.DEVNULL)
        p = subprocess.Popen(
            [kinds_bin],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        ready = p.stdout.readline()
        assert ready.strip() == "ready", (flags, ready)
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.sendto(bytes([23, 254, 253, 0, 0, 0, 0, 0, 0, 0, 0, 0, 5]) + b"clear", ("127.0.0.1", dp))
        s.close()
        out, err = p.communicate(input="\n", timeout=10)
        assert p.returncode == 0 and out.strip() == "OK", (flags, p.returncode, out, err)
    print("[PASS] Phase 4: TLS/DTLS handle kind validation (listener vs connection isolation)")



def main():
    with tempfile.TemporaryDirectory() as td:
        test_core_language(td)
        test_phase3_stdlib(td)
        test_crypto_kats(td)
        test_chacha_blocks(td)
        test_crc32_lengths(td)
        test_gzip_and_ipv6(td)
        test_phase4_tls_9versions(td)
        test_phase4_tls_peer_auth(td)
        test_tls_handle_kinds(td)
        test_phase4_dtls_replay_window(td)
        test_phase4_tls_key_scrubbing(td)


if __name__ == "__main__":
    main()
