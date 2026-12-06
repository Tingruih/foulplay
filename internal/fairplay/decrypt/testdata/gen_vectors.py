#!/usr/bin/env python3
"""Generate synthetic test data for package decrypt, using fairplay-decrypt as the oracle.

usage: gen_vectors.py <fairplay-decrypt-dir>

Every byte is drawn from a fixed-seed RNG: there is no real credential, SINF,
SUPF or app code in the output. The oracle's core.decrypt_binary and decrypt.py
produce the expected results; this script only builds encrypted inputs and
checks that the oracle recovers the plaintext it started from.

Outputs (next to this script):
  vectors.json             finish / page-key / work-key vectors
  credential.bin           the synthetic 16-byte credential
  binaries/<case>.{bin,sinf,supf}  encrypted inputs; expected.json has the oracle results
  synthetic.ipa            an IPA exercising decrypt.py's SINF/SUPF pairing rules
  synthetic.expected.json  member order and SHA-256 of decrypt.py's output for it
"""

from __future__ import annotations

import hashlib
import json
import random
import struct
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

ORACLE = Path(sys.argv[1]).resolve()
sys.path.insert(0, str(ORACLE))

import core  # noqa: E402
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes  # noqa: E402

OUT = Path(__file__).resolve().parent
PAGE = core.PAGE_SIZE
ARM64 = core.ARM64
X86_64 = 0x01000007
FIXED_TIME = (2020, 1, 2, 3, 4, 6)

rng = random.Random(0xF0012026)


def rb(n: int) -> bytes:
    return rng.randbytes(n)


def cbc_encrypt(key: bytes, iv: bytes, data: bytes) -> bytes:
    op = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
    return op.update(data) + op.finalize()


def atom(kind: bytes, payload: bytes) -> bytes:
    return struct.pack(">I", 8 + len(payload)) + kind + payload


CREDENTIAL = rb(16)
WORK = rb(16)


def make_sinf(priv_len: int, name: bytes = b"Synthetic Account") -> bytes:
    iviv = rb(16)
    clear = bytearray(rb(432 if priv_len == 440 else 448))
    clear[0:4] = b"itun"
    clear[20:24] = b"key "
    clear[24:40] = WORK
    clear[44:48] = b"iviv"
    iv = hashlib.md5(name + iviv).digest()
    key = bytes(c ^ 0x30 for c in CREDENTIAL)
    priv = cbc_encrypt(key, iv, bytes(clear))
    if priv_len == 440:
        priv += bytes(8)
    schi = (
        atom(b"user", rb(4))
        + atom(b"key ", struct.pack(">I", 5))
        + atom(b"iviv", iviv)
        + atom(b"name", name + bytes(256 - len(name)))
        + atom(b"priv", priv)
    )
    return atom(b"sinf", atom(b"frma", b"game") + atom(b"schm", bytes(12)) + atom(b"schi", schi))


def make_thin(subtype: int, cryptoff: int, pages: int, cryptid: int = 1, cpu: int = ARM64) -> bytearray:
    commands = struct.pack("<II16s", 0x1B, 24, rb(16)) + struct.pack(
        "<IIIIII", 0x2C, 24, cryptoff, pages * PAGE, cryptid, 0
    )
    header = struct.pack("<IIIIIIII", 0xFEEDFACF, cpu, subtype, 2, 2, len(commands), 0, 0)
    body = bytearray(rb(cryptoff + pages * PAGE + PAGE))
    body[: len(header) + len(commands)] = header + commands
    return body


def make_fat(kind: str, slices: list[tuple[int, int, bytes]]) -> tuple[bytearray, list[int]]:
    align = 0x4000
    entry_size = 20 if kind == "fat32" else 32
    offset = align
    entries, offsets = b"", []
    for cpu, subtype, data in slices:
        if kind == "fat32":
            entries += struct.pack(">IIIII", cpu, subtype, offset, len(data), 14)
        else:
            entries += struct.pack(">IIQQII", cpu, subtype, offset, len(data), 14, 0)
        offsets.append(offset)
        offset += (len(data) + align - 1) // align * align
    magic = 0xCAFEBABE if kind == "fat32" else 0xCAFEBABF
    out = bytearray(rb(offset))
    out[: 8 + entry_size * len(slices)] = struct.pack(">II", magic, len(slices)) + entries
    for (_cpu, _sub, data), at in zip(slices, offsets):
        out[at : at + len(data)] = data
    return out, offsets


def records_for(pages: int) -> bytes:
    return b"".join(rb(16) + rb(16) for _ in range(pages))


def encrypt_slice(data: bytearray, base: int, cryptoff: int, records: bytes) -> None:
    pages = (len(records)) // 32
    for i in range(pages):
        record = records[32 * i : 32 * (i + 1)]
        index = (base + cryptoff) // PAGE + i
        key = core.derive_page_key(record[:16], index, WORK)
        start = base + cryptoff + PAGE * i
        data[start : start + PAGE] = cbc_encrypt(key, record[16:32], bytes(data[start : start + PAGE]))


def make_supf(version: int, archs: list[tuple[int, int, bytes]]) -> bytes:
    header_size = 32 if version == 3 else 12
    tag = b"510" if version == 3 else b"612"
    out = bytes([version]) + tag + rb(4) + struct.pack(">I", len(archs))
    for cpu, subtype, records in archs:
        pages = len(records) // 32
        body = struct.pack(">II", cpu, subtype) + rb(header_size - 12) + struct.pack(">I", pages) + records
        out += struct.pack(">I", len(body)) + body
    return out


def oracle(case: str, plain: bytes, encrypted: bytes, sinf: bytes, supf: bytes) -> dict:
    out, pages = core.decrypt_binary(bytes(encrypted), sinf, supf, CREDENTIAL)
    if out != plain:
        raise SystemExit(f"{case}: oracle did not recover the plaintext")
    return {"pages": pages, "sha256": hashlib.sha256(out).hexdigest()}


def cleared(data: bytearray, cryptid_offsets: list[int]) -> bytes:
    out = bytearray(data)
    for at in cryptid_offsets:
        struct.pack_into("<I", out, at, 0)
    return bytes(out)


CRYPTID_AT = 32 + 24 + 16  # header + LC_UUID + offset of cryptid inside LC_ENCRYPTION_INFO_64


def case_thin_v5():
    plain = make_thin(0, 0x4000, 3)
    records = records_for(3)
    supf = make_supf(5, [(ARM64, 0, records)])
    enc = bytearray(plain)
    encrypt_slice(enc, 0, 0x4000, records)
    return cleared(plain, [CRYPTID_AT]), enc, make_sinf(440), supf


def case_fat32_v3():
    x86 = make_thin(3, 0x4000, 1, cpu=X86_64)
    a = make_thin(0, 0x4000, 2)
    b = make_thin(1, 0x8000, 3)
    plain, offsets = make_fat("fat32", [(X86_64, 3, x86), (ARM64, 0, a), (ARM64, 1, b)])
    rec_a, rec_b = records_for(2), records_for(3)
    # Arm64/0 lists more pages than the binary needs; only the prefix is used.
    supf = make_supf(3, [(X86_64, 3, records_for(1)), (ARM64, 1, rec_b), (ARM64, 0, rec_a + records_for(2))])
    enc = bytearray(plain)
    encrypt_slice(enc, offsets[1], 0x4000, rec_a)
    encrypt_slice(enc, offsets[2], 0x8000, rec_b)
    return cleared(plain, [offsets[1] + CRYPTID_AT, offsets[2] + CRYPTID_AT]), enc, make_sinf(448), supf


def case_fat64_v5():
    a = make_thin(0, 0x4000, 4)
    plain, offsets = make_fat("fat64", [(ARM64, 0, a)])
    records = records_for(4)
    supf = make_supf(5, [(ARM64, 0, records)])
    enc = bytearray(plain)
    encrypt_slice(enc, offsets[0], 0x4000, records)
    return cleared(plain, [offsets[0] + CRYPTID_AT]), enc, make_sinf(440), supf


def case_unencrypted():
    plain = make_thin(0, 0x4000, 2, cryptid=0)
    return bytes(plain), plain, make_sinf(440), make_supf(5, [(ARM64, 0, records_for(2))])


def write_vectors():
    finish_cases = []
    for _ in range(64):
        state = [rng.randrange(1 << 16) for _ in range(8)]
        finish_cases.append({"in": state, "out": list(core.finish(state))})
    for state in ([0] * 8, [0xFFFF] * 8):
        finish_cases.append({"in": state, "out": list(core.finish(state))})

    page_cases = []
    for index in [0, 1, 0xFFFFFFFF] + [rng.randrange(1 << 32) for _ in range(61)]:
        wrapped, work = rb(16), rb(16)
        page_cases.append(
            {
                "wrapped": wrapped.hex(),
                "index": index,
                "work": work.hex(),
                "key": core.derive_page_key(wrapped, index, work).hex(),
            }
        )

    sinf = make_sinf(448)
    work_case = {"sinf": sinf.hex(), "credential": CREDENTIAL.hex(), "work": core.derive_work16(CREDENTIAL, sinf).hex()}
    (OUT / "vectors.json").write_text(json.dumps({"finish": finish_cases, "page_key": page_cases, "work_key": work_case}, indent=1) + "\n")


def write_binaries() -> dict:
    cases = {
        "thin_v5": case_thin_v5(),
        "fat32_v3": case_fat32_v3(),
        "fat64_v5": case_fat64_v5(),
        "unencrypted": case_unencrypted(),
    }
    folder = OUT / "binaries"
    folder.mkdir(exist_ok=True)
    expected = {}
    for name, (plain, enc, sinf, supf) in cases.items():
        (folder / f"{name}.bin").write_bytes(enc)
        (folder / f"{name}.sinf").write_bytes(sinf)
        (folder / f"{name}.supf").write_bytes(supf)
        expected[name] = oracle(name, plain, enc, sinf, supf)
    (folder / "expected.json").write_text(json.dumps(expected, indent=1, sort_keys=True) + "\n")
    return cases


def write_ipa(cases: dict) -> None:
    _, fat_enc, fat_sinf, fat_supf = cases["fat64_v5"]
    _, thin_enc, _, thin_supf = cases["thin_v5"]
    _, plain_bin, _, plain_supf = cases["unencrypted"]
    app = "Payload/Foo.app/"
    members = [
        ("Payload/", None, zipfile.ZIP_STORED),
        (app, None, zipfile.ZIP_STORED),
        (app + "Info.plist", b"<plist>synthetic</plist>\n" * 40, zipfile.ZIP_DEFLATED),
        (app + "Foo", bytes(fat_enc), zipfile.ZIP_DEFLATED),
        (app + "SC_Info/Foo.sinf", fat_sinf, zipfile.ZIP_DEFLATED),
        # Shadowed by Foo.v5.supf; never parsed.
        (app + "SC_Info/Foo.supf", rb(64), zipfile.ZIP_DEFLATED),
        # A .v5.supf without Foo.v4.sinf falls back to Foo.sinf.
        (app + "SC_Info/Foo.v5.supf", fat_supf, zipfile.ZIP_DEFLATED),
        # No Ext.sinf: falls back to the enclosing app's Foo.sinf.
        (app + "PlugIns/Ext.appex/Ext", bytes(thin_enc), zipfile.ZIP_STORED),
        (app + "PlugIns/Ext.appex/SC_Info/Ext.supf", thin_supf, zipfile.ZIP_DEFLATED),
        # Already decrypted (cryptid 0): skipped and copied unchanged.
        (app + "Frameworks/Bar.framework/Bar", bytes(plain_bin), zipfile.ZIP_DEFLATED),
        (app + "Frameworks/Bar.framework/SC_Info/Bar.supf", plain_supf, zipfile.ZIP_DEFLATED),
        (app + "Stored.bin", rb(5000), zipfile.ZIP_STORED),
        ("iTunesMetadata.plist", b"<plist>metadata</plist>\n", zipfile.ZIP_DEFLATED),
    ]
    ipa = OUT / "synthetic.ipa"
    with zipfile.ZipFile(ipa, "w") as archive:
        for name, data, method in members:
            info = zipfile.ZipInfo(name, FIXED_TIME)
            info.compress_type = method
            info.external_attr = (0o40755 if data is None else 0o100755 if name.endswith(("/Foo", "/Ext", "/Bar")) else 0o100644) << 16
            archive.writestr(info, b"" if data is None else data)

    with tempfile.TemporaryDirectory() as temp:
        cred = Path(temp) / "credential.bin"
        cred.write_bytes(CREDENTIAL)
        out = Path(temp) / "out.ipa"
        subprocess.run([sys.executable, str(ORACLE / "decrypt.py"), str(ipa), str(out), "--credential", str(cred)], check=True)
        with zipfile.ZipFile(out) as archive:
            expected = [[i.filename, hashlib.sha256(archive.read(i)).hexdigest()] for i in archive.infolist()]
    (OUT / "synthetic.expected.json").write_text(json.dumps({"members": expected}, indent=1) + "\n")


def main() -> None:
    (OUT / "credential.bin").write_bytes(CREDENTIAL)
    write_vectors()
    write_ipa(write_binaries())


if __name__ == "__main__":
    main()
