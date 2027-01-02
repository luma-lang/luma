#!/usr/bin/env python3
"""Pack the extension runtimes so that programs receive only what they use.

Each function, table and operation of stdlib_ext and prod_ext goes into its own
section. The packed file holds the sections followed by a table of operations and
references between sections; compiler/backend/ext_link.s reads it. Needs clang or,
on Linux, GNU as (aarch64-linux-gnu-as for ARM64).

Packed table, all little-endian u16, and at the very end the size of the code (u32):
  sections, operations, references
  sections + 1 x { size, alignment, first reference }     sections are in order
  operations x { operation, section, offset }              0xFFFF: dispatcher slot, see below
  references x { site, section, addend }                   value = section + addend - site
Bits in the alignment of the parts of a dispatcher that compares:
  0x4000  always part of the program
  0x8000  only if the section of its first reference is
If the first operation is 0xFFFF, section 1 is a table of branches, one for each
operation, which the linker rebuilds with only the operations in use.
"""
import re
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import huff_lz

BLOBS = [  # architecture, source, output
    ("x86_64", "compiler/backend/x86_64/prod_ext/entry.s", "compiler/backend/x86_64/prod_ext_blob.lz.inc"),
    ("x86_64", "compiler/backend/x86_64/stdlib_ext_blob.s", "compiler/backend/x86_64/stdlib_ext_blob.lz.inc"),
    ("aarch64", "compiler/backend/arm64/prod_ext/entry.s", "compiler/backend/arm64/prod_ext_blob.lz.inc"),
    ("aarch64", "compiler/backend/arm64/stdlib_ext_blob.s", "compiler/backend/arm64/stdlib_ext_blob.lz.inc"),
]
LABEL = re.compile(r"([A-Za-z_.$][\w.$]*):(.*)")
DATA = r"\.(byte|long|quad|word|ascii|asciz|string|space|zero|hword|short|xword|octa|fill|[248]byte|inst)\b"


def expand(path):
    lines = []
    for line in (ROOT / path).read_text().split("\n"):
        m = re.match(r'\s*\.include\s+"(.*)"', line)
        lines += expand(m.group(1)) if m else [line]
    return lines


def code(line):
    line = re.sub(r"//.*", "", line)
    return re.sub(r"(^|\s)#(?!-?\d|:|\w+\s*[,\]]).*", "", line).strip()


def split(arch, source):
    """Return assembly text with a section for each part, {operation: [labels]} and {section: bits}."""
    lines = expand(source)
    targets, ops, table, slot = set(), {}, None, 0
    pending, dispatch = None, True
    chain, compare = {}, None               # first line of a compare and branch: last line
    for number, line in enumerate(lines):
        s = code(line)
        for part in s.split(";"):
            part = part.strip()
            m = re.match(r"(?:\d+:\s*)?(?:call|bl)\s+([A-Za-z_.$][\w.$]*)$", part)
            if m:
                targets.add(m.group(1))
        if re.match(r"\.L\w+_btab:", s):
            table = s[:-1]
        elif table and (m := re.match(r"(?:XPE_J|b)\s+(\.L\w+)$", s)):
            ops.setdefault(slot, []).append(m.group(1)); slot += 1
        elif table and slot and LABEL.match(s):
            table, slot = "done", 0
        # Compare-and-branch dispatcher; it ends at the common exit
        if re.match(r"\.?L\w+_ret:", s):
            dispatch = False
        if not dispatch:
            continue
        m = re.match(r"cmp\s+(?:rdi|x0|x19),\s*#?(\d+)\s*(?:;\s*je\s+(\w+))?$", s)
        if m:
            pending, compare = int(m.group(1)), number
            if m.group(2):
                ops.setdefault(pending, []).append(m.group(2))
                chain[number] = number
            continue
        m = re.match(r"b\.eq\s+(\.L\w+)$", s)
        if m and pending is not None and not table:
            ops.setdefault(pending, []).append(m.group(1))
            chain[compare] = number
        pending = None
    if table:
        ops = {op: labels[:1] for op, labels in ops.items()}
    targets |= {label for labels in ops.values() for label in labels}

    out, held, previous, number, depth, in_table = [], [], "", 0, 0, False
    bits, inside, after = {}, -1, False
    flags = '"ax",%progbits'
    for i, line in enumerate(lines):
        s = code(line)
        if re.match(r"\.(text|section)\b", s):
            continue
        if re.match(r"(\d+:\s*)?\.macro\b", s):
            depth += 1
        m = LABEL.match(line) if not depth else None
        if m:
            following = m.group(2).strip() or next((code(x) for x in lines[i + 1:] if code(x)), "")
            last = re.sub(r"^([\w.$]+:\s*)+", "", previous.split(";")[-1].strip())
            ends = not previous or re.match(rf"(ret|jmp|b|br|ud2|brk|XPE_J)\b(?!\.)|{DATA}", last)
            local = re.match(r"\.?L", m.group(1))
            wanted = not local or m.group(1) in targets or m.group(1).endswith("_btab") or re.match(DATA, following)
            # A label inside a table, or one that the code above runs into, stays where it is.
            if ends and (wanted or in_table):
                in_table = m.group(1).endswith("_btab")
                out.append(f".section .text.p{number:04d},{flags}")
                number += 1
        if i in chain and not table or after and s:
            out.append(f".section .text.p{number:04d},{flags}")
            bits[number] = 0x8000 if i in chain else 0x4000
            number += 1
            inside, after = chain.get(i, -1), False
        if i == inside:
            after = True
        if s and re.match(r"\.(p2align|align|balign|globl|global)\b", s) and not depth:
            held.append(line)           # belongs to the label that follows
            continue
        if held:
            if m and out and out[-1].startswith(".section"):
                out += held
            else:
                out += held
            held = []
        out.append(line)
        if re.search(r"(^|;)\s*\.endm\b", s):
            depth -= 1
        elif s and not depth and not re.match(r"\.(intel_syntax|equ|set|arch|arch_extension|cpu|purgem)\b", s):
            previous = s
    return "\n".join(out + held) + "\n", ops, bits


def assemble(arch, text, folder):
    src, obj = folder / "blob.s", folder / "blob.o"
    src.write_text(text)
    gnu = {"x86_64": "as", "aarch64": "aarch64-linux-gnu-as"}[arch]
    if shutil.which("clang"):
        cmd = ["clang", "-target", f"{arch}-unknown-linux-gnu", "-c", "-x", "assembler"]
        if arch == "aarch64":
            cmd.append("-march=armv8.2-a+crypto+crc+sha3")
    elif shutil.which(gnu):
        cmd = [gnu] + (["-march=armv8.2-a+crypto+crc+sha3"] if arch == "aarch64" else [])
    else:
        raise SystemExit("clang or GNU as is required")
    subprocess.run([*cmd, str(src), "-o", str(obj)], check=True, cwd=ROOT)
    return obj.read_bytes()


def pack(arch, source):
    text, ops, bits = split(arch, source)
    with tempfile.TemporaryDirectory() as tmp:
        data = assemble(arch, text, Path(tmp))
    shoff, = struct.unpack_from("<Q", data, 40)
    shnum, shstr = struct.unpack_from("<HH", data, 60)
    sh = [struct.unpack_from("<IIQQQQIIQQ", data, shoff + 64 * i) for i in range(shnum)]
    name = lambda table, off: data[sh[table][4] + off:data.index(b"\0", sh[table][4] + off)].decode()
    parts = [i for i in range(shnum) if name(shstr, sh[i][0]).startswith(".text.p") and sh[i][1] == 1 and sh[i][5]]
    index = {s: n for n, s in enumerate(parts)}
    symtab = next(i for i in range(shnum) if sh[i][1] == 2)
    symbols = [struct.unpack_from("<IBBHQQ", data, sh[symtab][4] + o) for o in range(0, sh[symtab][5], 24)]
    where = {name(sh[symtab][6], s[0]): (index[s[3]], s[4]) for s in symbols if s[0] and s[3] in index}
    rels = {n: [] for n in range(len(parts))}
    allowed = {"x86_64": {2, 4}, "aarch64": {273, 274, 279, 280, 282, 283}}[arch]
    for s in sh:
        if s[1] == 4 and s[7] in index:
            for o in range(0, s[5], 24):
                site, info, addend = struct.unpack_from("<QQq", data, s[4] + o)
                kind, sym = info & 0xFFFFFFFF, symbols[info >> 32]
                if kind not in allowed or sym[3] not in index:
                    raise SystemExit(f"{source}: unsupported reference {kind} to {name(sh[symtab][6], sym[0])}")
                if arch == "aarch64":
                    insn, = struct.unpack_from("<I", data, sh[s[7]][4] + site)
                    mask = {273: 0xFFFFE0, 274: 0x60FFFFE0, 279: 0x7FFE0, 280: 0xFFFFE0}.get(kind, 0x3FFFFFF)
                    assert not insn & mask, hex(insn)
                rels[index[s[7]]].append((site, index[sym[3]], addend + sym[4]))
    table = any(re.search(r"_btab:", x) for x in text.split("\n"))
    missing = [x for labels in ops.values() for x in labels if x not in where and x.startswith(".L")]
    # Local labels are not in the symbol table: find them again as global aliases.
    if missing:
        aliases = {x: f"op_alias_{n}" for n, x in enumerate(sorted(set(missing)))}
        text += "".join(f".globl {a}\n.set {a}, {x}\n" for x, a in aliases.items())
        with tempfile.TemporaryDirectory() as tmp:
            data2 = assemble(arch, text, Path(tmp))
        shoff2, = struct.unpack_from("<Q", data2, 40); shnum2, shstr2 = struct.unpack_from("<HH", data2, 60)
        s2 = [struct.unpack_from("<IIQQQQIIQQ", data2, shoff2 + 64 * i) for i in range(shnum2)]
        st = next(i for i in range(shnum2) if s2[i][1] == 2)
        get = lambda t, off: data2[s2[t][4] + off:data2.index(b"\0", s2[t][4] + off)].decode()
        number = {get(shstr2, s2[i][0]): i for i in range(shnum2)}
        back = {number[name(shstr, sh[p][0])]: n for p, n in index.items()}
        found = {}
        for o in range(0, s2[st][5], 24):
            e = struct.unpack_from("<IBBHQQ", data2, s2[st][4] + o)
            if e[0] and e[3] in back:
                found[get(s2[st][6], e[0])] = (back[e[3]], e[4])
        where.update({x: found[a] for x, a in aliases.items()})
    sections, body, first = [], bytearray(), 0
    for n, p in enumerate(parts):
        size, align = sh[p][5], max(sh[p][8], 4 if arch == "aarch64" else 1)
        assert align <= 64, align
        while len(body) % align:
            body.append(0)
        body += data[sh[p][4]:sh[p][4] + size]
        mark = bits.get(int(name(shstr, sh[p][0])[7:]), 0)
        assert mark != 0x8000 or len(rels[n]) == 1, "a compare and branch has one target"
        sections.append((size, align | mark, first)); first += len(rels[n])
    sections.append((0, 1, first))
    oplist = [(0xFFFF, 0, 0)] if table else []
    for op, labels in sorted(ops.items()):
        for label in labels:
            oplist.append((op, *where[label]))
    flat = [r for n in range(len(parts)) for r in sorted(rels[n])]
    while len(body) % 16:
        body.append(0)
    t = struct.pack("<3H", len(parts), len(oplist), len(flat))
    t += b"".join(struct.pack("<3H", *s) for s in sections) + b"".join(struct.pack("<3H", *o) for o in oplist)
    t += b"".join(struct.pack("<HHh", *r) for r in flat)
    t += struct.pack("<I", len(body))
    # Report code that no operation reaches.
    live, todo = ({0, 1} if table else {0}) | {n for n, x in enumerate(sections) if x[1] >= 0x4000}, [where[x][0] for labels in ops.values() for x in labels]
    while todo:
        n = todo.pop()
        if n not in live:
            live.add(n)
            todo += [r[1] for r in rels[n]]
    first_label = [next((LABEL.match(x).group(1) for x in p.split("\n")[1:] if LABEL.match(x)), "")
                   for p in re.split(r"^\.section ", text, flags=re.M)[1:]]
    names = {name(shstr, sh[p][0]): n for p, n in index.items()}
    unused = [(first_label[int(k[7:])], sections[n][0]) for k, n in names.items() if n not in live]
    if unused:
        print(f"{source}: never used: " + ", ".join(f"{a} ({b})" for a, b in unused))
    return bytes(body), t, parts, ops


def main():
    for arch, source, output in BLOBS:
        body, table, parts, ops = pack(arch, source)
        assert len(parts) <= 1024, f"{output}: {len(parts)} sections exceeds EXT_MAX_SECTIONS (1024)"
        raw = body + table
        lz = huff_lz.pack(raw, arch == "aarch64")
        huff_lz.write_inc(ROOT / output, lz, len(raw), f"code {len(body)}")
        print(f"{output}: {len(parts)} sections, {len(ops)} operations, {len(body)} + {len(table)} table bytes -> {len(lz)}")


if __name__ == "__main__":
    main()
