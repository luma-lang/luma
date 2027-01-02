#!/usr/bin/env python3
"""End-to-end regression suite for Phase 2 (match/trait/async), Phase 3 (crypto/gzip/DNS/IPv6),
and Phase 4 (9-version builtin SSL/TLS/DTLS + OpenSSL interop)."""

import base64
import gzip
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


def build_and_run(td: str, name: str, src: str, args=None, *, flags=()) -> str:
    lm = os.path.join(td, f"{name}.lm")
    exe = os.path.join(td, f"{name}.bin")
    open(lm, "w").write(src)
    subprocess.check_call([LUMA, "build", *flags, lm, "-o", exe], stdout=subprocess.DEVNULL)
    r = subprocess.run([exe] + (args or []), capture_output=True, text=True, timeout=10)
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


def test_phase4_tls_9versions(td: str):
    port = 19510
    srv_lm = os.path.join(td, "tls_srv.lm")
    cli_lm = os.path.join(td, "tls_cli.lm")
    srv_bin = os.path.join(td, "tls_srv")
    cli_bin = os.path.join(td, "tls_cli")
    open(srv_lm, "w").write(f"""
import * as tls from "tls";
import * as os from "os";
function main(): i64 {{
    const mode = os.argStr(1);
    const ver = os.argStr(2);
    let v: i64 = 0x0304;
    if (ver == "1.2") {{ v = 0x0303; }}
    else if (ver == "1.1") {{ v = 0x0302; }}
    else if (ver == "1.0") {{ v = 0x0301; }}
    else if (ver == "ssl3") {{ v = 0x0300; }}
    else if (ver == "ssl2") {{ v = 0x0002; }}
    else if (ver == "d1.3") {{ v = 0xFEFC; }}
    else if (ver == "d1.2") {{ v = 0xFEFD; }}
    else if (ver == "d1.0") {{ v = 0xFEFF; }}
    let srv: i64 = -1;
    let c: i64 = -1;
    if (mode == "default") {{ srv = tls.listen("127.0.0.1", {port}, "", ""); c = tls.accept(srv); }}
    else if (mode == "dtls") {{ srv = tls.dtlsListen("127.0.0.1", {port}, "", "", v, v); c = tls.dtlsAccept(srv); }}
    else {{ srv = tls.listenVersion("127.0.0.1", {port}, "", "", v, v); c = tls.accept(srv); }}
    if (c < 0) {{ println("ERR"); tls.close(srv); return 1; }}
    const msg = tls.recv(c, 256);
    tls.send(c, "PONG");
    print(tls.protocolVersion(c)); print(":"); println(msg);
    tls.close(c); tls.close(srv);
    return 0;
}}
""")
    open(cli_lm, "w").write(f"""
import * as tls from "tls";
import * as os from "os";
function main(): i64 {{
    const mode = os.argStr(1);
    const ver = os.argStr(2);
    let v: i64 = 0x0304;
    if (ver == "1.2") {{ v = 0x0303; }}
    else if (ver == "1.1") {{ v = 0x0302; }}
    else if (ver == "1.0") {{ v = 0x0301; }}
    else if (ver == "ssl3") {{ v = 0x0300; }}
    else if (ver == "ssl2") {{ v = 0x0002; }}
    else if (ver == "d1.3") {{ v = 0xFEFC; }}
    else if (ver == "d1.2") {{ v = 0xFEFD; }}
    else if (ver == "d1.0") {{ v = 0xFEFF; }}
    let c: i64 = -1;
    if (mode == "default") {{ c = tls.connect("127.0.0.1", {port}); }}
    else if (mode == "dtls") {{ c = tls.dtlsConnect("127.0.0.1", {port}, v, v); }}
    else {{ c = tls.connectVersion("127.0.0.1", {port}, v, v); }}
    if (c < 0) {{ println("ERR"); return 1; }}
    tls.send(c, "PING");
    const rep = tls.recv(c, 256);
    print(tls.protocolVersion(c)); print(":"); println(rep);
    tls.close(c);
    return 0;
}}
""")
    subprocess.check_call([LUMA, "build", srv_lm, "-o", srv_bin], stdout=subprocess.DEVNULL)
    subprocess.check_call([LUMA, "build", cli_lm, "-o", cli_bin], stdout=subprocess.DEVNULL)

    cases = [
        ("default", "1.3", "default", "1.3", 0x0304),
        ("tcp", "1.3", "tcp", "1.3", 0x0304),
        ("tcp", "1.2", "tcp", "1.2", 0x0303),
        ("tcp", "1.1", "tcp", "1.1", 0x0302),
        ("tcp", "1.0", "tcp", "1.0", 0x0301),
        ("tcp", "ssl3", "tcp", "ssl3", 0x0300),
        ("tcp", "ssl2", "tcp", "ssl2", 0x0002),
        ("dtls", "d1.3", "dtls", "d1.3", 0xFEFC),
        ("dtls", "d1.2", "dtls", "d1.2", 0xFEFD),
        ("dtls", "d1.0", "dtls", "d1.0", 0xFEFF),
    ]
    for sm, sv, cm, cv, exp_v in cases:
        ps = subprocess.Popen([srv_bin, sm, sv], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        time.sleep(0.05)
        pc = subprocess.Popen([cli_bin, cm, cv], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        co, _ = pc.communicate(timeout=3)
        so, _ = ps.communicate(timeout=2)
        assert ps.returncode == 0 and pc.returncode == 0, (sm, sv, so, co)
        assert so.strip() == f"{exp_v}:PING" and co.strip() == f"{exp_v}:PONG", (sm, sv, so, co)

    # Security boundary: default tls.listen must reject legacy TLS 1.0
    ps = subprocess.Popen([srv_bin, "default", "1.3"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    time.sleep(0.05)
    pc = subprocess.Popen([cli_bin, "tcp", "1.0"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    co, _ = pc.communicate(timeout=3)
    so, _ = ps.communicate(timeout=2)
    assert ps.returncode != 0 and pc.returncode != 0, (so, co)
    print("[PASS] Phase 4: All 9 SSL/TLS/DTLS versions + strict TLS 1.2+ security default")

    if shutil.which("openssl"):
        for sm, sv, flag in [("tcp", "1.3", "-tls1_3"), ("tcp", "1.2", "-tls1_2"), ("dtls", "d1.2", "-dtls1_2")]:
            ps = subprocess.Popen([srv_bin, sm, sv], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            time.sleep(0.08)
            pc = subprocess.Popen(
                ["openssl", "s_client", "-connect", f"127.0.0.1:{port}", flag, "-quiet"],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            )
            co, ce = pc.communicate(input="OSSL_OK\n", timeout=4)
            so, _ = ps.communicate(timeout=2)
            assert ps.returncode == 0 and "OSSL_OK" in so and "PONG" in co, (flag, so, co, ce)
        print("[PASS] Phase 4: OpenSSL CLI interop (TLS 1.3, TLS 1.2, DTLS 1.2)")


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

    def _ed25519_pub(sk: bytes) -> bytes:
        p = (1 << 255) - 19
        d = (-121665 * pow(121666, p - 2, p)) % p
        by = (4 * pow(5, p - 2, p)) % p
        x2 = ((by * by - 1) * pow(d * by * by + 1, p - 2, p)) % p
        bx = pow(x2, (p + 3) // 8, p)
        if (bx * bx - x2) % p != 0:
            bx = (bx * pow(2, (p - 1) // 4, p)) % p
        if bx & 1:
            bx = p - bx
        def add(P, Q):
            x1, y1, z1, t1 = P; x2, y2, z2, t2 = Q
            a = ((y1 - x1) * (y2 - x2)) % p
            b = ((y1 + x1) * (y2 + x2)) % p
            c = (2 * d * t1 * t2) % p
            dd = (2 * z1 * z2) % p
            e, f, g, h = (b - a) % p, (dd - c) % p, (dd + c) % p, (b + a) % p
            return (e * f % p, g * h % p, f * g % p, e * h % p)
        h = bytearray(hashlib.sha512(sk[:32]).digest()[:32])
        h[0] &= 248; h[31] = (h[31] & 127) | 64
        s = int.from_bytes(h, "little")
        R = (0, 1, 1, 0); B = (bx, by, 1, bx * by % p)
        while s:
            if s & 1:
                R = add(R, B)
            B = add(B, B); s >>= 1
        zi = pow(R[2], p - 2, p)
        x, y = (R[0] * zi) % p, (R[1] * zi) % p
        return (y | ((x & 1) << 255)).to_bytes(32, "little")

    import hashlib
    seed = bytes((0xA5 ^ ((i * 37 + 11) & 0xFF)) for i in range(32))
    pub = _ed25519_pub(seed)
    pkcs8_der = bytes.fromhex("302e020100300506032b657004220420") + seed
    key_pem = (
        "-----BEGIN PRIVATE KEY-----\n"
        + base64.b64encode(pkcs8_der).decode("ascii")
        + "\n-----END PRIVATE KEY-----\n"
    )
    tbs = bytearray.fromhex(
        "3081c4a00302010202143bb67fd819ea2548693815875751a47e4b2642423005"
        "06032b6570300f310d300b06035504030c046c756d61301e170d323030313031"
        "3030303030305a170d3439313233313233353935395a300f310d300b06035504"
        "030c046c756d61302a300506032b6570032100"
        + ("00" * 32)
        + "a3333031300c0603551d130101ff04023000300e0603551d0f0101ff04040302"
        "078030110603551d11040a300882046c756d61"
    )
    # Fix last SAN sequence bytes to exact 199B RFC 5280 template from tls_kdf.s
    tbs_head = bytes.fromhex(
        "3081c4a00302010202143bb67fd819ea2548693815875751a47e4b2642423005"
        "06032b6570300f310d300b06035504030c046c756d61301e170d323030313031"
        "3030303030305a170d3439313233313233353935395a300f310d300b06035504"
        "030c046c756d61302a300506032b6570032100"
    )
    spki_and_rest = pub + bytes.fromhex("a3133011300f0603551d110408300687047f000001")
    tbs_body = tbs_head[3:] + spki_and_rest
    tbs_der = bytes([0x30, 0x81, len(tbs_body)]) + tbs_body
    sig_alg = bytes.fromhex("300506032b6570")
    sig_val = bytes.fromhex("034100") + (b"\x11" * 64)
    cert_body = tbs_der + sig_alg + sig_val
    cert_der = (bytes([0x30, 0x81, len(cert_body)]) if len(cert_body) < 256 else bytes([0x30, 0x82, (len(cert_body) >> 8) & 0xFF, len(cert_body) & 0xFF])) + cert_body
    cert_b64 = base64.b64encode(cert_der).decode("ascii")
    cert_pem = (
        "-----BEGIN CERTIFICATE-----\n"
        + "\n".join(cert_b64[i:i+64] for i in range(0, len(cert_b64), 64))
        + "\n-----END CERTIFICATE-----\n"
    )
    key_path = os.path.join(td, "ed25519.key")
    cert_path = os.path.join(td, "ed25519.crt")
    open(key_path, "w").write(key_pem)
    open(cert_path, "w").write(cert_pem)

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
    let key = "";
    let cert = "";
    switch (fs.readFile("{key_path}")) {{
        case ok(t): {{ key = t; }}
        case err(_): {{ return 1; }}
    }}
    switch (fs.readFile("{cert_path}")) {{
        case ok(t): {{ cert = t; }}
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

        pc = subprocess.Popen([cli_bin], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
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
    let key = "";
    let cert = "";
    switch (fs.readFile("{key_path}")) {{
        case ok(t): {{ key = t; }}
        case err(_): {{ return 1; }}
    }}
    switch (fs.readFile("{cert_path}")) {{
        case ok(t): {{ cert = t; }}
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
        pc = subprocess.Popen([wcli_bin], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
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
        cc_cert = os.path.join(td, "cc_cert.pem")
        cc_key = os.path.join(td, "cc_key.pem")
        subprocess.check_call([
            "openssl", "req", "-x509", "-newkey", "ed25519", "-nodes",
            "-keyout", cc_key, "-out", cc_cert, "-days", "1", "-subj", "/CN=localhost"
        ], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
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
            pc = subprocess.Popen([cc_bin], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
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
    srv_lm = os.path.join(td, "dtls_replay_srv.lm")
    cli_lm = os.path.join(td, "dtls_replay_cli.lm")
    srv_bin = os.path.join(td, "dtls_replay_srv")
    cli_bin = os.path.join(td, "dtls_replay_cli")
    open(srv_lm, "w").write("""
import * as tls from "tls";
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
    let v: i64 = 0xFEFD;
    if (ver == "d1.0") { v = 0xFEFF; }
    else if (ver == "d1.3") { v = 0xFEFC; }
    const l = tls.dtlsListen("127.0.0.1", port, "", "", v, v);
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
        ps = subprocess.Popen([srv_bin, ver, str(srv_port), mode], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        assert ps.stdout.readline().strip() == "ready", (ver, mode)
        pc = subprocess.Popen([cli_bin, ver, mode, str(relay_port)], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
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
        test_chacha_blocks(td)
        test_crc32_lengths(td)
        test_phase4_tls_9versions(td)
        test_tls_handle_kinds(td)
        test_phase4_dtls_replay_window(td)
        test_phase4_tls_key_scrubbing(td)


if __name__ == "__main__":
    main()
