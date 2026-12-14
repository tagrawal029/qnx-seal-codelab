#!/usr/bin/env python3
# SPDX-License-Identifier: 0BSD
# Host test helper: rewrite one record with a new payload and *valid* CRC and
# self-hash, i.e. a careful forgery. The hash chain must still catch it.
# Also an independent re-implementation of the record format (hashlib/zlib),
# which cross-checks the C SHA-256 and CRC-32.
import hashlib, struct, sys, zlib

HASH = 32; PAYLOAD = 128
OFF_PREV = 16; OFF_PAYLOAD = OFF_PREV + HASH; OFF_SELF = OFF_PAYLOAD + PAYLOAD; OFF_CRC = OFF_SELF + HASH
SIZE = OFF_CRC + 4

def check(buf):
    assert len(buf) == SIZE and buf[:4] == b"SEAL", "bad size/magic"
    assert hashlib.sha256(buf[:OFF_SELF]).digest() == buf[OFF_SELF:OFF_CRC], "self-hash mismatch"
    assert struct.unpack("<I", buf[OFF_CRC:])[0] == zlib.crc32(buf[:OFF_CRC]), "crc mismatch"

path = sys.argv[2]
buf = bytearray(open(path, "rb").read())
if sys.argv[1] == "check":
    check(buf); print("forge.py: format check ok", path)
elif sys.argv[1] == "forge":
    check(buf)
    text = b"event FORGED: nothing happened here"
    buf[OFF_PAYLOAD:OFF_SELF] = text.ljust(PAYLOAD, b"\0")
    buf[12:16] = struct.pack("<I", len(text))
    buf[OFF_SELF:OFF_CRC] = hashlib.sha256(bytes(buf[:OFF_SELF])).digest()
    buf[OFF_CRC:] = struct.pack("<I", zlib.crc32(bytes(buf[:OFF_CRC])))
    open(path, "wb").write(buf); print("forge.py: forged", path)
