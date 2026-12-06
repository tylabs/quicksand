#!/usr/bin/env python3
"""QuickSand 2: Document and PDF Malware Analysis Framework.

QuickSand analyzes suspected malware documents and PDFs to detect exploits,
active content, obfuscated scripts, and embedded executables across nested
streams, encodings, and compressions.

It uses YARA-Python for signature matching alongside memory-safe, pure-Python
standard-library parsers for:
    - OLE2 Compound Files ([MS-CFB]) and [MS-OLEPS] SummaryInformation metadata
    - VBA Macro compression containers ([MS-OVBA]) and p-code stomping
    - Excel BIFF5/BIFF8 Workbooks and Excel 4.0 (XLM) macro sheets ([MS-XLS])
    - Office document encryption ([MS-OFFCRYPTO] Standard & Agile AES/RC4)
    - Rich Text Format (RTF) OLE 1.0 objects and OLEPackage embedded files
    - PDF streams (/FlateDecode with PNG predictors, /ASCIIHexDecode,
      /ASCII85Decode, /LZWDecode, /RunLengthDecode, and /ObjStm)
    - OpenXML (.docx, .xlsx, .pptx) and ZIP containers (including ZipCrypto & WinZip AES passwords)
    - CybercentreCanada CaRT (.cart) neutered malware transport containers
    - MSO / ActiveMime / MIME / WordML and PostScript documents

Copyright (c) 2026 @tylabs (https://github.com/tylabs/quicksand)
License: MIT
"""

import argparse
import base64
import binascii
import bz2
import datetime
import email
import hashlib
import hmac
import itertools
import json
import os
import re
import shutil
import signal
import ssl
import string
import struct
import sys
import tempfile
import threading
import time
import traceback
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
import zipfile
import zlib
from io import BytesIO
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Sequence, Set, Tuple, Union

import yara

try:
    from cryptography.hazmat.primitives.ciphers import Cipher as _CryptoCipher
    from cryptography.hazmat.primitives.ciphers import algorithms as _crypto_algorithms
    from cryptography.hazmat.primitives.ciphers import modes as _crypto_modes

    _HAS_CRYPTOGRAPHY = True
except Exception:
    _CryptoCipher = None  # type: ignore[assignment]
    _crypto_algorithms = None  # type: ignore[assignment]
    _crypto_modes = None  # type: ignore[assignment]
    _HAS_CRYPTOGRAPHY = False


# =====================================================================
# Security & Resource Exhaustion Limits (Anti-DoS / Decompression Bomb)
# =====================================================================

MAX_DECOMPRESSED_STREAM_SIZE = 32 * 1024 * 1024  # 32 MB cap per decompressed stream
MAX_TOTAL_EXTRACTED_BYTES = 128 * 1024 * 1024    # 128 MB cumulative decoded/extracted bytes per scan
MAX_CAPTURED_BYTES = 64 * 1024 * 1024            # 64 MB cumulative bytes stored in results["streams"]
MAX_ARCHIVE_ENTRIES = 1024                       # Max files scanned inside a single ZIP/OpenXML container
MAX_TOTAL_STREAMS = 2048                         # Max total nested streams analyzed per document
MAX_OLE_DIR_ENTRIES = 4096                       # Max directory entries loaded per OLE2 container
MAX_CARVED_ELEMENTS = 64                         # Max carved sub-streams per container stream
MAX_NESTING_DEPTH = 10                           # Max recursive container analysis depth
MAX_PDF_FILTERS = 8                              # Max chained PDF /Filter stages per stream
MAX_PDF_PREDICTOR_COLUMNS = 65536                # Max PNG predictor row width in bytes
MAX_AGILE_SPIN_COUNT = 250000                    # Max ECMA-376 Agile KDF iterations (standard is 100,000)
MAX_PURE_PYTHON_AES_BYTES = 4 * 1024 * 1024      # Max ciphertext decrypted via pure-Python AES fallback
MAX_CART_META_SIZE = 1024 * 1024                 # Max CaRT optional JSON header/footer size (1 MB)
MAX_YARA_MATCH_INSTANCES = 32                    # Max formatted string match instances per rule per stream
MAX_YARA_STRING_PREVIEW = 256                    # Max raw bytes rendered per matched YARA string instance
MAX_PDF_STRUCTURE_TOKENS = 8192                  # Max PDF object/trailer tokens appended to structure string
MAX_FAILED_ZIP_KDF_ENTRIES = 4                   # Max encrypted ZIP entries brute-forced when no password matches
MAX_VBA_PROBES = 64                              # Max MS-OVBA container signature probes per stream
MAX_PDF_DECRYPT_STRINGS = 128                    # Max encrypted PDF /JS strings decrypted per document
MAX_LNK_IDLIST_ITEMS = 64                        # Max MS-SHLLINK ItemID entries inspected per LNK
MAX_ZIP_SYMLINK_TARGET = 4096                    # Max symlink target bytes read from a ZIP S_IFLNK entry

# =====================================================================
# Signature Feed & Rule Resolution Configuration
# =====================================================================

ALLOWED_RULE_FILENAMES: Tuple[str, ...] = (
    "quicksand_exploits.yara",
    "quicksand_exe.yara",
    "quicksand_pdf.yara",
)
OPTIONAL_FEED_RULE_FILENAMES: Tuple[str, ...] = (
    "quicksand_ai_safety.yara",
)
DEFAULT_FEED_URL = "https://api.malwaretracker.com/v1/rules"
RULES_ENTRY_POINT_GROUP = "quicksand.rules"
MAX_RULE_FILE_BYTES = 32 * 1024 * 1024           # 32 MB safety cap per downloaded YARA file
MAX_MANIFEST_BYTES = 512 * 1024                  # 512 KB safety cap for feed manifest.json
FEED_REQUEST_TIMEOUT_SEC = 30
_RE_SHA256_HEX = re.compile(r"^[a-f0-9]{64}$")
_RE_CTRL_CHARS = re.compile(r"[\x00-\x1f\x7f]")


# =====================================================================
# Pre-compiled Regular Expressions & Binary Signatures
# =====================================================================

OLE_MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
OLE_MAGIC_SHORT = b"\xd0\xcf\x11\xe0"
OPENXML_MAGIC = b"\x50\x4b\x03\x04\x14\x00\x06\x00"
OPENXML_MAGIC_SHORT = b"\x50\x4b\x03\x04\x14\x00"
ZIP_MAGIC = b"PK\x03\x04"
ZLIB_HEADER_MAGIC = b"\x00\x00\x78\x9c"
PPT_ATOM_MAGIC = b"\x10\x00\x11\x10"
CART_MAGIC = b"CART"
TRAC_MAGIC = b"TRAC"
CART_MANDATORY_HEADER_FMT = "<4shQ16sQ"
CART_MANDATORY_FOOTER_FMT = "<4sQQQ"
CART_DEFAULT_KEY = b"\x03\x01\x04\x01\x05\x09\x02\x06" * 2  # First 8 digits of pi repeated twice

RE_RTF_HEADER = re.compile(rb"\\\\rt", re.IGNORECASE)
RE_PDF_HEADER = re.compile(rb"%PDF", re.IGNORECASE)
RE_XDP_HEADER = re.compile(rb"ns\.adobe\.com/xdp", re.IGNORECASE)
RE_MIME_HEADER = re.compile(rb"MIME-Version", re.IGNORECASE)
RE_MIME_HEADER_LINE = re.compile(rb"(?:^|\r?\n)MIME-Version\s*:", re.IGNORECASE)
RE_MIME_CONTENT_TYPE = re.compile(rb"(?:^|\r?\n)Content-Type\s*:\s*multipart/", re.IGNORECASE)
RE_XML_HEADER = re.compile(rb"xml", re.IGNORECASE)

RE_PDF_STRUCTURE = re.compile(
    rb"((\x0a|\x0d|\x20)(\d{1,6})[^\d]{1,3}(\d{1,2})\sobj|(\x0a|\x0d)(xref|trailer)(\x0a|\x0d))"
)
RE_PDF_OBJ_HEADER = re.compile(rb"(?:^|[\x0a\x0d\x20])(\d{1,7})\s+(\d{1,5})\s+obj\b")
RE_PDF_ZERO_OBJ_HEADER = re.compile(rb"(?:^|[\x0a\x0d\x20])(\d{1,7})\s+0\s+obj\b")
RE_PDF_NAME_HEX = re.compile(rb"#([0-9a-fA-F]{2})")
RE_PDF_FILTER_ARRAY = re.compile(rb"/Filter\s*\[([^\]]+)\]", re.DOTALL)
RE_PDF_FILTER_SINGLE = re.compile(rb"/Filter\s*/([A-Za-z0-9#]+)")
RE_PDF_NAME_TOKEN = re.compile(rb"/([A-Za-z0-9#]+)")
RE_PDF_PREDICTOR = re.compile(rb"/Predictor\s+(\d+)")
RE_PDF_COLUMNS = re.compile(rb"/Columns\s+(\d+)")
RE_PDF_EARLYCHANGE = re.compile(rb"/EarlyChange\s+(\d+)")
RE_PDF_OBJSTM_N = re.compile(rb"/N\s+(\d+)")
RE_PDF_OBJSTM_FIRST = re.compile(rb"/First\s+(\d+)")

RE_RTF_BRACE_FIX = re.compile(rb"\d}(\d)")
RE_RTF_ODS_FIX = re.compile(rb"\{ods(\d)")
RE_RTF_ODS_BLOCK = re.compile(rb"\{\\ods([a-zA-Z0-9 \x0a\x0d]{512,})")
RE_RTF_DATASTORE_BLOCK = re.compile(rb"datastore ([a-zA-Z0-9 \x0a\x0d]{512,})")
RE_RTF_WHITESPACE = re.compile(rb"[ \t\x0a\x0d]")
RE_MSO_BASE64 = re.compile(rb"([a-zA-Z0-9/+=\x0a\x0d]{256,})")
RE_XDP_OPEN_CHUNK = re.compile(rb"<(?:[A-Za-z0-9_]{1,32}:)?chunk(?:\s[^>]{0,256})?>", re.IGNORECASE)
RE_XDP_CLOSE_CHUNK = re.compile(rb"</(?:[A-Za-z0-9_]{1,32}:)?chunk\s*>", re.IGNORECASE)
RE_PS_HEX_STRING = re.compile(rb"<([0-9a-fA-F\x0a\x0d\x20\x09]{32,})>")
RE_PS_HEX_RUN = re.compile(rb"[0-9a-fA-F\x0a\x0d\x20\x09]{64,}")
CAB_MAGIC = b"MSCF\x00\x00\x00\x00"
GZIP_MAGIC = b"\x1f\x8b\x08"
LNK_MAGIC = b"\x4c\x00\x00\x00\x01\x14\x02\x00\x00\x00\x00\x00\xc0\x00\x00\x00\x00\x00\x00\x46"


class _QuickSandTimeout(Exception):
    """Internal exception raised by optional main-thread timer when timeout expires."""


def _bounded_zlib_decompress(
    data: bytes,
    wbits: int = zlib.MAX_WBITS,
    max_output: int = MAX_DECOMPRESSED_STREAM_SIZE,
    deadline: Optional[float] = None,
) -> Tuple[bytes, bool]:
    """Decompress zlib/deflate/gzip bytes safely within ``max_output`` without unbounded flush().

    Note: CPython's ``decompressobj.flush(length)`` treats ``length`` only as an initial buffer
    allocation size rather than an output cap, and raises ``ValueError`` when ``length == 0``.
    This helper streams chunks through ``decompress(chunk, rem)`` and never flushes unconsumed
    compressed tails, preventing multi-GB decompression bombs from exhausting memory.

    Returns:
        ``(decompressed_bytes, was_truncated)``
    """
    cap = min(max_output, MAX_DECOMPRESSED_STREAM_SIZE)
    if cap <= 0 or not data:
        return b"", bool(data and max_output <= 0)
    dobj = zlib.decompressobj(wbits)
    out = bytearray()
    chunk_sz = 65536
    for offset in range(0, len(data), chunk_sz):
        if deadline and time.time() > deadline:
            return bytes(out[:cap]), True
        rem = cap - len(out)
        if rem <= 0:
            return bytes(out[:cap]), True
        chunk = data[offset : offset + chunk_sz]
        dec = dobj.decompress(chunk, rem)
        if dec:
            out.extend(dec)
        if dobj.eof:
            break
        if len(out) >= cap and (dobj.unconsumed_tail or offset + chunk_sz < len(data)):
            return bytes(out[:cap]), True

    rem = cap - len(out)
    if rem > 0 and not dobj.eof and not dobj.unconsumed_tail:
        try:
            tail_flush = dobj.flush(min(rem, 4096))
            if len(tail_flush) > rem:
                out.extend(tail_flush[:rem])
                return bytes(out[:cap]), True
            out.extend(tail_flush)
        except Exception:
            pass
    was_truncated = len(out) >= cap and (bool(dobj.unconsumed_tail) or not dobj.eof)
    return bytes(out[:cap]), was_truncated


def _safe_parse_xml_bytes(xml_bytes: bytes, max_elements: int = 256) -> Optional[ET.Element]:
    """Parse small untrusted XML descriptors while blocking DTD/XXE/Billion-Laughs entity bombs."""
    if not xml_bytes or len(xml_bytes) > 65536:
        return None
    if xml_bytes.startswith((b"\xff\xfe", b"\xfe\xff")):
        xml_text = xml_bytes.decode("utf-16", errors="ignore")
    else:
        xml_text = xml_bytes.decode("utf-8", errors="ignore")
    # Inspect the exact decoded text passed to ElementTree so invalid-UTF8 byte-stripping
    # tricks (e.g. b"<!DOC\\xffTYPE") cannot smuggle DTD or ENTITY declarations past the check.
    upper_text = xml_text.upper()
    if "<!DOCTYPE" in upper_text or "<!ENTITY" in upper_text or "<!ELEMENT" in upper_text:
        return None
    parser = ET.XMLParser()
    # Explicitly disable external/custom entity resolution on the underlying Expat parser
    expat_parser = getattr(parser, "parser", None)
    if expat_parser is not None:
        try:
            expat_parser.EntityDeclHandler = lambda *args, **kwargs: (_ for _ in ()).throw(
                ValueError("XML entity declarations are disallowed")
            )
        except Exception:
            pass
    elem_count = 0
    for _event, elem in ET.iterparse(BytesIO(xml_text.encode("utf-8")), events=("start",), parser=parser):
        elem_count += 1
        if elem_count > max_elements:
            return None
        if elem_count == 1:
            root = elem
    return root if elem_count > 0 else None


# =====================================================================
# Pure-Python Cryptographic Primitives (RC4, XOR, AES)
# =====================================================================

DEFAULT_OFFICE_PASSWORDS = [
    "VelvetSweatshop",
    "infected",
    "infected1",
    "123456",
    "password",
    "1234",
    "",
]

DEFAULT_ARCHIVE_PASSWORDS = [
    "infected",
    "infected1",
    "malware",
    "virus",
    "quarantine",
    "clean",
    "password",
    "1234",
    "123456",
    "VelvetSweatshop",
]


def _iter_candidate_passwords(
    password: Optional[Union[str, Sequence[str]]],
    defaults: Sequence[str],
) -> List[str]:
    """Build a deduplicated password trial list with caller-supplied password(s) first."""
    candidates: List[str] = []
    if isinstance(password, str):
        candidates.append(password)
    elif password is not None:
        for pw in password:
            if isinstance(pw, str) and pw not in candidates:
                candidates.append(pw)
    for pw in defaults:
        if pw not in candidates:
            candidates.append(pw)
    return candidates


def _rc4_init(key: bytes) -> List[int]:
    """Initialize 256-byte RC4 permutation state."""
    s = list(range(256))
    key_len = len(key)
    if key_len == 0:
        return s
    j = 0
    for i in range(256):
        j = (j + s[i] + key[i % key_len]) & 0xFF
        s[i], s[j] = s[j], s[i]
    return s


def _rc4_crypt_stateful(s: List[int], i: int, j: int, data: bytes) -> Tuple[bytes, int, int]:
    """Encrypt/decrypt a chunk using mutable RC4 state ``s`` and indices ``(i, j)``."""
    out = bytearray(len(data))
    for idx, byte in enumerate(data):
        i = (i + 1) & 0xFF
        si = s[i]
        j = (j + si) & 0xFF
        sj = s[j]
        s[i] = sj
        s[j] = si
        out[idx] = byte ^ s[(si + sj) & 0xFF]
    return bytes(out), i, j


def _rc4(key: bytes, data: bytes) -> bytes:
    """Pure-Python RC4 stream cipher."""
    if not key or not data:
        return data
    s = _rc4_init(key)
    out, _, _ = _rc4_crypt_stateful(s, 0, 0, data)
    return out


# Pure-Python AES implementation (supports AES-128, AES-192, AES-256 ECB, CBC & WinZip CTR)
_AES_SBOX = (
    0x63, 0x7C, 0x77, 0x7B, 0xF2, 0x6B, 0x6F, 0xC5, 0x30, 0x01, 0x67, 0x2B, 0xFE, 0xD7, 0xAB, 0x76,
    0xCA, 0x82, 0xC9, 0x7D, 0xFA, 0x59, 0x47, 0xF0, 0xAD, 0xD4, 0xA2, 0xAF, 0x9C, 0xA4, 0x72, 0xC0,
    0xB7, 0xFD, 0x93, 0x26, 0x36, 0x3F, 0xF7, 0xCC, 0x34, 0xA5, 0xE5, 0xF1, 0x71, 0xD8, 0x31, 0x15,
    0x04, 0xC7, 0x23, 0xC3, 0x18, 0x96, 0x05, 0x9A, 0x07, 0x12, 0x80, 0xE2, 0xEB, 0x27, 0xB2, 0x75,
    0x09, 0x83, 0x2C, 0x1A, 0x1B, 0x6E, 0x5A, 0xA0, 0x52, 0x3B, 0xD6, 0xB3, 0x29, 0xE3, 0x2F, 0x84,
    0x53, 0xD1, 0x00, 0xED, 0x20, 0xFC, 0xB1, 0x5B, 0x6A, 0xCB, 0xBE, 0x39, 0x4A, 0x4C, 0x58, 0xCF,
    0xD0, 0xEF, 0xAA, 0xFB, 0x43, 0x4D, 0x33, 0x85, 0x45, 0xF9, 0x02, 0x7F, 0x50, 0x3C, 0x9F, 0xA8,
    0x51, 0xA3, 0x40, 0x8F, 0x92, 0x9D, 0x38, 0xF5, 0xBC, 0xB6, 0xDA, 0x21, 0x10, 0xFF, 0xF3, 0xD2,
    0xCD, 0x0C, 0x13, 0xEC, 0x5F, 0x97, 0x44, 0x17, 0xC4, 0xA7, 0x7E, 0x3D, 0x64, 0x5D, 0x19, 0x73,
    0x60, 0x81, 0x4F, 0xDC, 0x22, 0x2A, 0x90, 0x88, 0x46, 0xEE, 0xB8, 0x14, 0xDE, 0x5E, 0x0B, 0xDB,
    0xE0, 0x32, 0x3A, 0x0A, 0x49, 0x06, 0x24, 0x5C, 0xC2, 0xD3, 0xAC, 0x62, 0x91, 0x95, 0xE4, 0x79,
    0xE7, 0xC8, 0x37, 0x6D, 0x8D, 0xD5, 0x4E, 0xA9, 0x6C, 0x56, 0xF4, 0xEA, 0x65, 0x7A, 0xAE, 0x08,
    0xBA, 0x78, 0x25, 0x2E, 0x1C, 0xA6, 0xB4, 0xC6, 0xE8, 0xDD, 0x74, 0x1F, 0x4B, 0xBD, 0x8B, 0x8A,
    0x70, 0x3E, 0xB5, 0x66, 0x48, 0x03, 0xF6, 0x0E, 0x61, 0x35, 0x57, 0xB9, 0x86, 0xC1, 0x1D, 0x9E,
    0xE1, 0xF8, 0x98, 0x11, 0x69, 0xD9, 0x8E, 0x94, 0x9B, 0x1E, 0x87, 0xE9, 0xCE, 0x55, 0x28, 0xDF,
    0x8C, 0xA1, 0x89, 0x0D, 0xBF, 0xE6, 0x42, 0x68, 0x41, 0x99, 0x2D, 0x0F, 0xB0, 0x54, 0xBB, 0x16,
)

_AES_INV_SBOX = [0] * 256
for _idx, _val in enumerate(_AES_SBOX):
    _AES_INV_SBOX[_val] = _idx


def _gmul(a: int, b: int) -> int:
    p = 0
    for _ in range(8):
        if b & 1:
            p ^= a
        hi = a & 0x80
        a = (a << 1) & 0xFF
        if hi:
            a ^= 0x1B
        b >>= 1
    return p


_MUL2 = [_gmul(i, 2) for i in range(256)]
_MUL3 = [_gmul(i, 3) for i in range(256)]
_MUL9 = [_gmul(i, 9) for i in range(256)]
_MUL11 = [_gmul(i, 11) for i in range(256)]
_MUL13 = [_gmul(i, 13) for i in range(256)]
_MUL14 = [_gmul(i, 14) for i in range(256)]


def _aes_expand_key(key: bytes) -> List[List[int]]:
    nk = len(key) // 4
    nr = nk + 6
    w: List[int] = list(struct.unpack(f">{nk}I", key))
    rcon = 1
    for i in range(nk, 4 * (nr + 1)):
        temp = w[i - 1]
        if i % nk == 0:
            rotated = ((temp << 8) & 0xFFFFFFFF) | (temp >> 24)
            subbed = (
                (_AES_SBOX[(rotated >> 24) & 0xFF] << 24)
                | (_AES_SBOX[(rotated >> 16) & 0xFF] << 16)
                | (_AES_SBOX[(rotated >> 8) & 0xFF] << 8)
                | _AES_SBOX[rotated & 0xFF]
            )
            temp = subbed ^ (rcon << 24)
            rcon = _gmul(rcon, 2)
        elif nk > 6 and i % nk == 4:
            temp = (
                (_AES_SBOX[(temp >> 24) & 0xFF] << 24)
                | (_AES_SBOX[(temp >> 16) & 0xFF] << 16)
                | (_AES_SBOX[(temp >> 8) & 0xFF] << 8)
                | _AES_SBOX[temp & 0xFF]
            )
        w.append(w[i - nk] ^ temp)
    round_keys: List[List[int]] = []
    for r in range(nr + 1):
        rk_bytes = struct.pack(">4I", *w[r * 4 : (r + 1) * 4])
        round_keys.append(list(rk_bytes))
    return round_keys


def _aes_encrypt_block(block: bytes, round_keys: List[List[int]]) -> bytes:
    nr = len(round_keys) - 1
    s = [block[i] ^ round_keys[0][i] for i in range(16)]
    for r in range(1, nr):
        # SubBytes + ShiftRows
        s = [
            _AES_SBOX[s[0]], _AES_SBOX[s[5]], _AES_SBOX[s[10]], _AES_SBOX[s[15]],
            _AES_SBOX[s[4]], _AES_SBOX[s[9]], _AES_SBOX[s[14]], _AES_SBOX[s[3]],
            _AES_SBOX[s[8]], _AES_SBOX[s[13]], _AES_SBOX[s[2]], _AES_SBOX[s[7]],
            _AES_SBOX[s[12]], _AES_SBOX[s[1]], _AES_SBOX[s[6]], _AES_SBOX[s[11]],
        ]
        # MixColumns
        rk = round_keys[r]
        for c in range(0, 16, 4):
            a0, a1, a2, a3 = s[c], s[c + 1], s[c + 2], s[c + 3]
            s[c] = _MUL2[a0] ^ _MUL3[a1] ^ a2 ^ a3 ^ rk[c]
            s[c + 1] = a0 ^ _MUL2[a1] ^ _MUL3[a2] ^ a3 ^ rk[c + 1]
            s[c + 2] = a0 ^ a1 ^ _MUL2[a2] ^ _MUL3[a3] ^ rk[c + 2]
            s[c + 3] = _MUL3[a0] ^ a1 ^ a2 ^ _MUL2[a3] ^ rk[c + 3]
    # Final round
    s = [
        _AES_SBOX[s[0]], _AES_SBOX[s[5]], _AES_SBOX[s[10]], _AES_SBOX[s[15]],
        _AES_SBOX[s[4]], _AES_SBOX[s[9]], _AES_SBOX[s[14]], _AES_SBOX[s[3]],
        _AES_SBOX[s[8]], _AES_SBOX[s[13]], _AES_SBOX[s[2]], _AES_SBOX[s[7]],
        _AES_SBOX[s[12]], _AES_SBOX[s[1]], _AES_SBOX[s[6]], _AES_SBOX[s[11]],
    ]
    rk_last = round_keys[nr]
    return bytes(s[i] ^ rk_last[i] for i in range(16))


def _aes_decrypt_block(block: bytes, round_keys: List[List[int]]) -> bytes:
    nr = len(round_keys) - 1
    s = [block[i] ^ round_keys[nr][i] for i in range(16)]
    for r in range(nr - 1, 0, -1):
        # InvShiftRows + InvSubBytes
        s = [
            _AES_INV_SBOX[s[0]], _AES_INV_SBOX[s[13]], _AES_INV_SBOX[s[10]], _AES_INV_SBOX[s[7]],
            _AES_INV_SBOX[s[4]], _AES_INV_SBOX[s[1]], _AES_INV_SBOX[s[14]], _AES_INV_SBOX[s[11]],
            _AES_INV_SBOX[s[8]], _AES_INV_SBOX[s[5]], _AES_INV_SBOX[s[2]], _AES_INV_SBOX[s[15]],
            _AES_INV_SBOX[s[12]], _AES_INV_SBOX[s[9]], _AES_INV_SBOX[s[6]], _AES_INV_SBOX[s[3]],
        ]
        # AddRoundKey
        rk = round_keys[r]
        for i in range(16):
            s[i] ^= rk[i]
        # InvMixColumns
        for c in range(0, 16, 4):
            a0, a1, a2, a3 = s[c], s[c + 1], s[c + 2], s[c + 3]
            s[c] = _MUL14[a0] ^ _MUL11[a1] ^ _MUL13[a2] ^ _MUL9[a3]
            s[c + 1] = _MUL9[a0] ^ _MUL14[a1] ^ _MUL11[a2] ^ _MUL13[a3]
            s[c + 2] = _MUL13[a0] ^ _MUL9[a1] ^ _MUL14[a2] ^ _MUL11[a3]
            s[c + 3] = _MUL11[a0] ^ _MUL13[a1] ^ _MUL9[a2] ^ _MUL14[a3]
    # Final round
    s = [
        _AES_INV_SBOX[s[0]], _AES_INV_SBOX[s[13]], _AES_INV_SBOX[s[10]], _AES_INV_SBOX[s[7]],
        _AES_INV_SBOX[s[4]], _AES_INV_SBOX[s[1]], _AES_INV_SBOX[s[14]], _AES_INV_SBOX[s[11]],
        _AES_INV_SBOX[s[8]], _AES_INV_SBOX[s[5]], _AES_INV_SBOX[s[2]], _AES_INV_SBOX[s[15]],
        _AES_INV_SBOX[s[12]], _AES_INV_SBOX[s[9]], _AES_INV_SBOX[s[6]], _AES_INV_SBOX[s[3]],
    ]
    rk0 = round_keys[0]
    return bytes(s[i] ^ rk0[i] for i in range(16))


def _aes_ecb_decrypt(key: bytes, data: bytes, deadline: Optional[float] = None) -> bytes:
    aligned_len = len(data) - (len(data) % 16)
    if aligned_len <= 0 or (deadline and time.time() > deadline):
        return b""
    if _HAS_CRYPTOGRAPHY and _CryptoCipher is not None and len(key) in (16, 24, 32):
        decryptor = _CryptoCipher(_crypto_algorithms.AES(key), _crypto_modes.ECB()).decryptor()
        return decryptor.update(data[:aligned_len]) + decryptor.finalize()
    rks = _aes_expand_key(key)
    out = bytearray()
    for blk_idx, offset in enumerate(range(0, aligned_len, 16)):
        if deadline and (blk_idx & 0x3FF) == 0 and time.time() > deadline:
            break
        out.extend(_aes_decrypt_block(data[offset : offset + 16], rks))
    return bytes(out)


def _aes_cbc_decrypt(key: bytes, iv: bytes, data: bytes, deadline: Optional[float] = None) -> bytes:
    aligned_len = len(data) - (len(data) % 16)
    if aligned_len <= 0 or (deadline and time.time() > deadline):
        return b""
    iv16 = iv[:16] if len(iv) >= 16 else (iv + b"\x00" * (16 - len(iv)))
    if _HAS_CRYPTOGRAPHY and _CryptoCipher is not None and len(key) in (16, 24, 32):
        decryptor = _CryptoCipher(_crypto_algorithms.AES(key), _crypto_modes.CBC(iv16)).decryptor()
        return decryptor.update(data[:aligned_len]) + decryptor.finalize()
    rks = _aes_expand_key(key)
    out = bytearray()
    prev = iv16
    for blk_idx, offset in enumerate(range(0, aligned_len, 16)):
        if deadline and (blk_idx & 0x3FF) == 0 and time.time() > deadline:
            break
        blk = data[offset : offset + 16]
        dec = _aes_decrypt_block(blk, rks)
        out.extend(dec[i] ^ prev[i] for i in range(16))
        prev = blk
    return bytes(out)


def _aes_ctr_le_crypt(
    key: bytes,
    data: bytes,
    start_counter: int = 1,
    deadline: Optional[float] = None,
) -> Optional[bytes]:
    """WinZip AES CTR stream cipher (128-bit little-endian counter starting at ``start_counter``).

    Returns ``None`` if ``deadline`` expires mid-decryption.
    """
    if not data:
        return b""
    total_len = len(data)
    if _HAS_CRYPTOGRAPHY and _CryptoCipher is not None and len(key) in (16, 24, 32):
        encryptor = _CryptoCipher(_crypto_algorithms.AES(key), _crypto_modes.ECB()).encryptor()
        out = bytearray()
        ctr = start_counter
        chunk_size = 65536
        for offset in range(0, total_len, chunk_size):
            if deadline and time.time() > deadline:
                return None
            ct_chunk = data[offset : offset + chunk_size]
            clen = len(ct_chunk)
            n_blocks = (clen + 15) // 16
            ctr_blocks = b"".join(c.to_bytes(16, "little") for c in range(ctr, ctr + n_blocks))
            ctr += n_blocks
            ks = encryptor.update(ctr_blocks)
            xored = int.from_bytes(ct_chunk, "little") ^ int.from_bytes(ks[:clen], "little")
            out.extend(xored.to_bytes(clen, "little"))
        encryptor.finalize()
        return bytes(out)

    rks = _aes_expand_key(key)
    out = bytearray()
    ctr = start_counter
    for blk_idx, offset in enumerate(range(0, total_len, 16)):
        if deadline and (blk_idx & 0x3FF) == 0 and time.time() > deadline:
            return None
        ks_blk = _aes_encrypt_block(ctr.to_bytes(16, "little"), rks)
        ctr += 1
        ct_blk = data[offset : offset + 16]
        out.extend(ct_blk[i] ^ ks_blk[i] for i in range(len(ct_blk)))
    return bytes(out)


# =====================================================================
# Native [MS-CFB] (OLE2 Compound File Binary) Parser
# =====================================================================

ENDOFCHAIN = 0xFFFFFFFE
FREESECT = 0xFFFFFFFF
FATSECT = 0xFFFFFFFD
DIFSECT = 0xFFFFFFFC


def is_ole_file(data: bytes) -> bool:
    """Return True if data begins with the 8-byte MS-CFB magic signature."""
    return len(data) >= 512 and data[:8] == OLE_MAGIC


class _OleMetadata:
    """Container for OLE SummaryInformation & DocumentSummaryInformation properties."""

    def __init__(self) -> None:
        self.author: Optional[bytes] = None
        self.company: Optional[bytes] = None
        self.last_saved_by: Optional[bytes] = None
        self.title: Optional[bytes] = None
        self.create_time: Optional[datetime.datetime] = None
        self.last_saved_time: Optional[datetime.datetime] = None
        self.bytes: Optional[int] = None


class _OleDirEntry:
    """Represents a 128-byte MS-CFB Directory Entry."""

    def __init__(self, raw: bytes, sid: int, is_v3: bool = True) -> None:
        self.sid = sid
        name_raw = raw[:64]
        name_len = struct.unpack_from("<H", raw, 64)[0]
        if 2 <= name_len <= 64:
            self.name = name_raw[: name_len - 2].decode("utf-16-le", errors="replace")
        else:
            self.name = ""
        self.obj_type = raw[66]
        self.color = raw[67]
        self.left_sibling, self.right_sibling, self.child_id = struct.unpack_from("<III", raw, 68)
        self.clsid_bytes = raw[80:96]
        self.start_sector = struct.unpack_from("<I", raw, 116)[0]
        raw_size = struct.unpack_from("<Q", raw, 120)[0]
        self.size = (raw_size & 0xFFFFFFFF) if is_v3 else raw_size


class _OleFile:
    """Lightweight, bounds-checked pure-Python MS-CFB (OLE2) reader."""

    def __init__(self, data: bytes) -> None:
        if not is_ole_file(data):
            raise ValueError("Not a valid OLE2 Compound File")
        self.data = data
        self.sector_shift = struct.unpack_from("<H", data, 30)[0]
        self.mini_sector_shift = struct.unpack_from("<H", data, 32)[0]
        if self.sector_shift not in (9, 12) or self.mini_sector_shift != 6:
            # Fallback to standard v3 sizes if header fields are non-standard
            self.sector_shift = 9
            self.mini_sector_shift = 6
        self.sector_size = 1 << self.sector_shift
        self.mini_sector_size = 1 << self.mini_sector_shift
        self.is_v3 = self.sector_shift == 9

        (
            self.num_dir_sectors,
            self.num_fat_sectors,
            self.first_dir_sector,
            self.tx_sig,
            self.mini_stream_cutoff_size,
            self.first_minifat_sector,
            self.num_minifat_sectors,
            self.first_difat_sector,
            self.num_difat_sectors,
        ) = struct.unpack_from("<9I", data, 40)

        if self.mini_stream_cutoff_size == 0:
            self.mini_stream_cutoff_size = 4096

        self.max_sectors = max(1, (len(data) // self.sector_size))
        self.fat: List[int] = []
        self.minifat: List[int] = []
        self.dir_entries: List[_OleDirEntry] = []
        self.paths: List[Tuple[List[str], _OleDirEntry]] = []
        self.mini_stream: bytes = b""
        self.max_used_sector: int = 0

        self._load_fat()
        self._load_directory()
        self._load_minifat()

    def _get_sector(self, sector_id: int) -> bytes:
        offset = (sector_id + 1) * self.sector_size
        if offset < 0 or offset >= len(self.data):
            return b""
        if sector_id > self.max_used_sector:
            self.max_used_sector = sector_id
        end = offset + self.sector_size
        chunk = self.data[offset:end]
        if len(chunk) < self.sector_size:
            chunk = chunk + b"\x00" * (self.sector_size - len(chunk))
        return chunk

    def _load_fat(self) -> None:
        difat = list(struct.unpack_from("<109I", self.data, 76))
        difat = [s for s in difat if s not in (FREESECT, ENDOFCHAIN)]

        curr_difat = self.first_difat_sector
        visited_difat: Set[int] = set()
        entries_per_sector = self.sector_size // 4
        while (
            curr_difat not in (FREESECT, ENDOFCHAIN)
            and curr_difat < self.max_sectors
            and curr_difat not in visited_difat
            and len(visited_difat) < 1024
        ):
            visited_difat.add(curr_difat)
            sec = self._get_sector(curr_difat)
            if not sec:
                break
            vals = struct.unpack(f"<{entries_per_sector}I", sec)
            for s in vals[:-1]:
                if s not in (FREESECT, ENDOFCHAIN):
                    difat.append(s)
            curr_difat = vals[-1]

        for fat_sec_id in difat:
            if fat_sec_id >= self.max_sectors:
                continue
            sec = self._get_sector(fat_sec_id)
            if not sec:
                continue
            self.fat.extend(struct.unpack(f"<{entries_per_sector}I", sec))

    def _read_chain(self, start_sector: int, max_size: Optional[int] = None) -> bytes:
        if start_sector in (ENDOFCHAIN, FREESECT) or start_sector >= self.max_sectors:
            return b""
        chunks: List[bytes] = []
        curr = start_sector
        visited: Set[int] = set()
        total = 0
        while (
            curr not in (ENDOFCHAIN, FREESECT, FATSECT, DIFSECT)
            and curr < self.max_sectors
            and curr not in visited
        ):
            visited.add(curr)
            sec = self._get_sector(curr)
            if not sec:
                break
            chunks.append(sec)
            total += len(sec)
            if max_size is not None and total >= max_size:
                break
            if curr < len(self.fat):
                curr = self.fat[curr]
            else:
                break
        raw = b"".join(chunks)
        if max_size is not None and len(raw) > max_size:
            return raw[:max_size]
        return raw

    def _load_directory(self) -> None:
        max_dir_bytes = MAX_OLE_DIR_ENTRIES * 128
        dir_data = self._read_chain(self.first_dir_sector, max_dir_bytes)
        for i in range(0, len(dir_data) - 127, 128):
            entry = _OleDirEntry(dir_data[i : i + 128], i // 128, is_v3=self.is_v3)
            self.dir_entries.append(entry)

        if not self.dir_entries:
            return

        visited_sids: Set[int] = {0}

        def walk_tree(sid: int, prefix: List[str], depth: int = 0) -> None:
            if (
                sid == 0xFFFFFFFF
                or sid >= len(self.dir_entries)
                or sid in visited_sids
                or depth > 128
            ):
                return
            visited_sids.add(sid)
            entry = self.dir_entries[sid]
            walk_tree(entry.left_sibling, prefix, depth + 1)
            if entry.obj_type == 2 and entry.name:  # Stream
                self.paths.append((prefix + [entry.name], entry))
            elif entry.obj_type == 1 and entry.name:  # Storage
                walk_tree(entry.child_id, prefix + [entry.name], depth + 1)
            walk_tree(entry.right_sibling, prefix, depth + 1)

        root = self.dir_entries[0]
        walk_tree(root.child_id, [], 0)

        # Fallback: if sibling tree pointers were broken/tampered, include unvisited streams
        for entry in self.dir_entries[1:]:
            if entry.sid not in visited_sids and entry.obj_type == 2 and entry.name:
                self.paths.append(([entry.name], entry))

    def _load_minifat(self) -> None:
        if not self.dir_entries:
            return
        root = self.dir_entries[0]
        if root.start_sector not in (ENDOFCHAIN, FREESECT):
            self.mini_stream = self._read_chain(
                root.start_sector, min(root.size, MAX_DECOMPRESSED_STREAM_SIZE)
            )
        if self.first_minifat_sector not in (ENDOFCHAIN, FREESECT):
            minifat_bytes = self._read_chain(self.first_minifat_sector, MAX_DECOMPRESSED_STREAM_SIZE)
            count = len(minifat_bytes) // 4
            if count > 0:
                self.minifat = list(struct.unpack(f"<{count}I", minifat_bytes[: count * 4]))

    def _read_mini_chain(self, start_mini_sector: int, size: int) -> bytes:
        if start_mini_sector in (ENDOFCHAIN, FREESECT) or not self.mini_stream:
            return b""
        chunks: List[bytes] = []
        curr = start_mini_sector
        visited: Set[int] = set()
        total = 0
        max_mini = len(self.mini_stream) // self.mini_sector_size
        while (
            curr not in (ENDOFCHAIN, FREESECT)
            and curr <= max_mini
            and curr not in visited
            and total < size
        ):
            visited.add(curr)
            offset = curr * self.mini_sector_size
            chunk = self.mini_stream[offset : offset + self.mini_sector_size]
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
            if curr < len(self.minifat):
                curr = self.minifat[curr]
            else:
                break
        return b"".join(chunks)[:size]

    def listdir(self, streams: bool = True, storages: bool = False) -> List[List[str]]:
        return [list(path) for path, _ in self.paths]

    def openstream(self, path: Union[List[str], Tuple[str, ...], str]) -> BytesIO:
        target = [path] if isinstance(path, str) else list(path)
        for p, entry in self.paths:
            if p == target:
                return BytesIO(self._read_entry(entry))
        # Case-insensitive fallback
        target_lower = [x.lower() for x in target]
        for p, entry in self.paths:
            if [x.lower() for x in p] == target_lower:
                return BytesIO(self._read_entry(entry))
        raise KeyError(f"OLE stream not found: {path}")

    def _read_entry(self, entry: _OleDirEntry) -> bytes:
        if entry.size == 0:
            return b""
        capped_size = min(entry.size, MAX_DECOMPRESSED_STREAM_SIZE)
        if entry.obj_type != 5 and entry.size < self.mini_stream_cutoff_size and self.mini_stream:
            return self._read_mini_chain(entry.start_sector, capped_size)
        return self._read_chain(entry.start_sector, capped_size)

    def get_metadata(self) -> _OleMetadata:
        meta = _OleMetadata()
        # Parse \x05SummaryInformation
        for p, entry in self.paths:
            name_clean = p[-1].lstrip("\x05").lower()
            if name_clean == "summaryinformation":
                self._parse_property_set(self._read_entry(entry), meta, is_doc_summary=False)
            elif name_clean == "documentsummaryinformation":
                self._parse_property_set(self._read_entry(entry), meta, is_doc_summary=True)
        return meta

    @staticmethod
    def _parse_property_set(raw: bytes, meta: _OleMetadata, is_doc_summary: bool) -> None:
        if len(raw) < 48:
            return
        byte_order, _version, _sys_id = struct.unpack_from("<HHI", raw, 0)
        if byte_order != 0xFFFE:
            return
        num_sections = struct.unpack_from("<I", raw, 24)[0]
        if num_sections < 1:
            return
        sec_offset = struct.unpack_from("<I", raw, 44)[0]
        if sec_offset + 8 > len(raw):
            return
        _sec_size, num_props = struct.unpack_from("<II", raw, sec_offset)
        num_props = min(num_props, 256)
        for i in range(num_props):
            pair_off = sec_offset + 8 + i * 8
            if pair_off + 8 > len(raw):
                break
            prop_id, prop_rel_off = struct.unpack_from("<II", raw, pair_off)
            val_off = sec_offset + prop_rel_off
            if val_off + 8 > len(raw):
                continue
            vt_type = struct.unpack_from("<I", raw, val_off)[0] & 0xFFFF
            val: Any = None
            if vt_type == 0x001E:  # VT_LPSTR
                str_len = struct.unpack_from("<I", raw, val_off + 4)[0]
                if 0 < str_len <= 65536 and val_off + 8 + str_len <= len(raw):
                    val = raw[val_off + 8 : val_off + 8 + str_len].rstrip(b"\x00")
            elif vt_type == 0x001F:  # VT_LPWSTR
                char_len = struct.unpack_from("<I", raw, val_off + 4)[0]
                byte_len = char_len * 2
                if 0 < byte_len <= 131072 and val_off + 8 + byte_len <= len(raw):
                    txt = raw[val_off + 8 : val_off + 8 + byte_len].decode("utf-16-le", errors="replace").rstrip("\x00")
                    val = txt.encode("utf-8", errors="replace")
            elif vt_type in (0x0003, 0x0013):  # VT_I4 / VT_UI4
                val = struct.unpack_from("<I", raw, val_off + 4)[0]
            elif vt_type == 0x0040 and val_off + 12 <= len(raw):  # VT_FILETIME
                ft = struct.unpack_from("<Q", raw, val_off + 4)[0]
                if ft > 0:
                    try:
                        val = datetime.datetime(1601, 1, 1) + datetime.timedelta(microseconds=ft // 10)
                    except (OverflowError, ValueError):
                        val = None

            if not is_doc_summary:
                if prop_id == 0x02 and isinstance(val, bytes):
                    meta.title = val
                elif prop_id == 0x04 and isinstance(val, bytes):
                    meta.author = val
                elif prop_id == 0x08 and isinstance(val, bytes):
                    meta.last_saved_by = val
                elif prop_id == 0x0C and isinstance(val, datetime.datetime):
                    meta.create_time = val
                elif prop_id == 0x0D and isinstance(val, datetime.datetime):
                    meta.last_saved_time = val
            else:
                if prop_id == 0x04 and isinstance(val, int):
                    meta.bytes = val
                elif prop_id == 0x0F and isinstance(val, bytes):
                    meta.company = val


# =====================================================================
# Native [MS-OVBA] VBA Macro Stream Decompression
# =====================================================================

def decompress_vba_container(
    container: bytes,
    max_output: int = MAX_DECOMPRESSED_STREAM_SIZE,
    start_offset: int = 0,
    deadline: Optional[float] = None,
) -> bytes:
    """Decompress a single MS-OVBA CompressedContainer starting with 0x01 at ``start_offset``."""
    n = len(container)
    if max_output <= 0 or start_offset < 0 or start_offset >= n or container[start_offset] != 0x01:
        return b""
    pos = start_offset + 1
    out = bytearray()
    chunk_idx = 0
    while pos + 2 <= n and len(out) < max_output:
        if deadline and (chunk_idx & 0x0F) == 0 and time.time() > deadline:
            break
        chunk_idx += 1
        header = struct.unpack_from("<H", container, pos)[0]
        pos += 2
        chunk_size = (header & 0x0FFF) + 3
        chunk_sig = (header >> 12) & 0x07
        is_compressed = (header >> 15) & 0x01
        if chunk_sig != 0b011:
            break
        chunk_end = min(n, pos + chunk_size - 2)
        if not is_compressed:
            rem = max_output - len(out)
            out.extend(container[pos : min(n, pos + min(4096, rem))])
            pos += 4096
            continue
        chunk_start_out = len(out)
        while pos < chunk_end and len(out) < max_output:
            flags = container[pos]
            pos += 1
            for bit in range(8):
                if pos >= chunk_end or len(out) >= max_output:
                    break
                if ((flags >> bit) & 1) == 0:
                    out.append(container[pos])
                    pos += 1
                else:
                    if pos + 2 > chunk_end:
                        pos = chunk_end
                        break
                    token = struct.unpack_from("<H", container, pos)[0]
                    pos += 2
                    decompressed_chunk_len = len(out) - chunk_start_out
                    bit_count = max(4, (decompressed_chunk_len - 1).bit_length())
                    length_mask = 0xFFFF >> bit_count
                    offset_mask = (~length_mask) & 0xFFFF
                    length = (token & length_mask) + 3
                    offset = ((token & offset_mask) >> (16 - bit_count)) + 1
                    copy_src = len(out) - offset
                    if copy_src < 0:
                        break
                    copy_limit = min(length, max_output - len(out))
                    for _ in range(copy_limit):
                        out.append(out[copy_src])
                        copy_src += 1
        pos = chunk_end
    return bytes(out)


def decompress_vba_stream(
    stream_data: bytes,
    max_output: int = MAX_DECOMPRESSED_STREAM_SIZE,
    deadline: Optional[float] = None,
) -> bytes:
    """Locate and decompress MS-OVBA compressed macro source inside a VBA stream."""
    if not stream_data or max_output <= 0:
        return b""
    if stream_data[0] == 0x01:
        dec = decompress_vba_container(
            stream_data,
            max_output=max_output,
            start_offset=0,
            deadline=deadline,
        )
        if dec:
            return dec
    # Search for compressed container signature (0x01 followed by a valid chunk header with sig 0b011)
    idx = 0
    n = len(stream_data)
    probes = 0
    while idx < n - 3 and probes < MAX_VBA_PROBES:
        if deadline and time.time() > deadline:
            break
        pos = stream_data.find(b"\x01", idx)
        if pos == -1 or pos + 3 > n:
            break
        hdr = struct.unpack_from("<H", stream_data, pos + 1)[0]
        if ((hdr >> 12) & 0x07) == 0b011 and ((hdr >> 15) & 0x01) == 1:
            probes += 1
            dec = decompress_vba_container(
                stream_data,
                max_output=max_output,
                start_offset=pos,
                deadline=deadline,
            )
            if b"Attribute VB_" in dec or len(dec) > 64:
                return dec
        idx = pos + 1
    return b""


# =====================================================================
# Native Excel BIFF5 / BIFF8 XLM Macro & Record Scanner
# =====================================================================

_XLM_FUNCTIONS = {
    2: "BEEP", 3: "OPEN", 4: "CLOSE", 6: "SAVE", 7: "SAVE.AS", 9: "PRINT",
    12: "GOTO", 13: "HALT", 15: "SET.NAME", 22: "GET.DEF", 24: "GET.DOCUMENT",
    27: "WAIT", 35: "RETURN", 45: "EXEC", 49: "CALL", 51: "REGISTER",
    60: "FORMULA", 65: "FILES", 66: "DIRECTORY", 74: "FOPEN", 75: "FCLOSE",
    76: "FSIZE", 77: "FREADLN", 78: "FREAD", 79: "FWRITELN", 80: "FWRITE",
    89: "CHAR", 96: "RESULT", 107: "GET.WORKSPACE", 108: "GET.WINDOW",
    109: "GET.CELL", 130: "RUN", 148: "EVALUATE", 171: "WHILE", 172: "NEXT",
    185: "GET.WORKBOOK", 252: "REGISTER.ID", 255: "EXTERNAL",
}


def _decode_biff8_unicode(buf: bytes, offset: int, char_count: int) -> Tuple[str, int]:
    """Decode a BIFF8 UnicodeString starting with the 1-byte flags field."""
    if offset >= len(buf) or char_count <= 0:
        return "", offset
    flags = buf[offset]
    pos = offset + 1
    is_16bit = bool(flags & 0x01)
    has_ext = bool(flags & 0x04)
    has_rich = bool(flags & 0x08)
    rich_runs = 0
    ext_size = 0
    if has_rich and pos + 2 <= len(buf):
        rich_runs = struct.unpack_from("<H", buf, pos)[0]
        pos += 2
    if has_ext and pos + 4 <= len(buf):
        ext_size = struct.unpack_from("<I", buf, pos)[0]
        pos += 4
    if is_16bit:
        byte_len = char_count * 2
        text = buf[pos : pos + byte_len].decode("utf-16-le", errors="replace")
        pos += byte_len
    else:
        text = buf[pos : pos + char_count].decode("latin-1", errors="replace")
        pos += char_count
    pos += rich_runs * 4 + ext_size
    return text, pos


def _decode_formula_tokens(rgce: bytes) -> str:
    """Decode basic BIFF8 formula tokens into readable text for XLM macro analysis."""
    pos = 0
    n = len(rgce)
    parts: List[str] = []
    while pos < n:
        ptg = rgce[pos]
        pos += 1
        if ptg == 0x17 and pos < n:  # PtgStr
            cch = rgce[pos]
            txt, pos = _decode_biff8_unicode(rgce, pos + 1, cch)
            parts.append(f'"{txt}"')
        elif ptg == 0x1E and pos + 2 <= n:  # PtgInt
            val = struct.unpack_from("<H", rgce, pos)[0]
            pos += 2
            parts.append(str(val))
        elif ptg == 0x1F and pos + 8 <= n:  # PtgNum
            val = struct.unpack_from("<d", rgce, pos)[0]
            pos += 8
            parts.append(str(val))
        elif ptg in (0x21, 0x41, 0x61) and pos + 2 <= n:  # PtgFunc
            iftab = struct.unpack_from("<H", rgce, pos)[0]
            pos += 2
            parts.append(_XLM_FUNCTIONS.get(iftab, f"FUNC_{iftab}"))
        elif ptg in (0x22, 0x42, 0x62) and pos + 3 <= n:  # PtgFuncVar
            _cparams = rgce[pos]
            iftab = struct.unpack_from("<H", rgce, pos + 1)[0] & 0x7FFF
            pos += 3
            parts.append(_XLM_FUNCTIONS.get(iftab, f"FUNCVAR_{iftab}"))
        elif ptg in (0x23, 0x43, 0x63) and pos + 4 <= n:  # PtgName
            name_idx = struct.unpack_from("<H", rgce, pos)[0]
            pos += 4
            parts.append(f"NAME_{name_idx}")
        elif ptg in (0x24, 0x44, 0x64) and pos + 4 <= n:  # PtgRef
            rw, col = struct.unpack_from("<HH", rgce, pos)
            pos += 4
            parts.append(f"R{rw + 1}C{(col & 0xFF) + 1}")
        elif ptg == 0x13:  # PtgConcat
            parts.append("&")
        else:
            # Skip fixed-size operands or advance
            continue
    return " ".join(parts)


def parse_biff_xlm(
    stream_name: str,
    data: bytes,
    max_output: int = MAX_DECOMPRESSED_STREAM_SIZE,
    deadline: Optional[float] = None,
) -> List[str]:
    """Native BIFF8 parser for Excel 4.0 (XLM) macro sheets, labels, formulas, and DCONN."""
    lines: List[str] = []
    has_xlm_sheet = False
    pos = 0
    n = len(data)
    out_chars = 0
    rec_count = 0
    max_records = 65536
    visibility_map = {0: "visible", 1: "hidden", 2: "very hidden"}
    sheet_type_map = {
        0x00: "worksheet or dialog sheet",
        0x01: "Excel 4.0 macro sheet",
        0x02: "chart",
        0x06: "Visual Basic module",
    }
    builtin_names = {
        0x00: "Consolidate_Area",
        0x01: "Auto_Open",
        0x02: "Auto_Close",
        0x03: "Extract",
        0x04: "Database",
        0x05: "Criteria",
        0x06: "Print_Area",
        0x07: "Print_Titles",
        0x08: "Recorder",
        0x09: "Data_Form",
        0x0A: "Auto_Activate",
        0x0B: "Auto_Deactivate",
        0x0C: "Sheet_Title",
    }

    while pos + 4 <= n and rec_count < max_records and out_chars < max_output:
        if deadline and (rec_count & 0x3FF) == 0 and time.time() > deadline:
            break
        rec_count += 1
        rec_id, rec_len = struct.unpack_from("<HH", data, pos)
        pos += 4
        if pos + rec_len > n:
            break
        rec = data[pos : pos + rec_len]
        pos += rec_len
        prev_len = len(lines)

        if rec_id == 0x0085 and rec_len >= 8:  # BOUNDSHEET
            hs_state = rec[4] & 0x03
            dt = rec[5]
            cch = rec[6]
            sheet_name, _ = _decode_biff8_unicode(rec, 7, cch)
            vis_str = visibility_map.get(hs_state, "unknown")
            type_str = sheet_type_map.get(dt, f"type_{dt}")
            if dt == 0x01:
                has_xlm_sheet = True
            lines.append(f"0085 BOUNDSHEET: Sheet - {vis_str}, {type_str} - {sheet_name}")

        elif rec_id == 0x0018 and rec_len >= 14:  # LBL / NAME
            grbit = struct.unpack_from("<H", rec, 0)[0]
            cch = rec[3]
            cce = struct.unpack_from("<H", rec, 4)[0]
            is_builtin = bool(grbit & 0x0020)
            if is_builtin and cch == 1 and len(rec) >= 16:
                code = rec[15]
                lbl_name = builtin_names.get(code, f"Builtin_{code}")
                end_off = 16
            else:
                lbl_name, end_off = _decode_biff8_unicode(rec, 14, cch)
            rgce = rec[end_off : end_off + cce]
            decoded_f = _decode_formula_tokens(rgce)
            lines.append(f"0018 LABEL: {lbl_name} -> {decoded_f}")

        elif rec_id == 0x0204 and rec_len >= 8:  # LABEL cell
            rw, col = struct.unpack_from("<HH", rec, 0)
            cch = struct.unpack_from("<H", rec, 6)[0]
            txt, _ = _decode_biff8_unicode(rec, 8, cch)
            lines.append(f"0204 LABEL R{rw + 1}C{col + 1}: {txt}")

        elif rec_id == 0x0207 and rec_len >= 3:  # STRING (formula string result)
            cch = struct.unpack_from("<H", rec, 0)[0]
            txt, _ = _decode_biff8_unicode(rec, 2, cch)
            if txt:
                lines.append(f"0207 STRING: {txt}")

        elif rec_id == 0x00FC and rec_len >= 8:  # SST (Shared String Table)
            cst_unique = min(struct.unpack_from("<I", rec, 4)[0], 2048)
            s_off = 8
            for _ in range(cst_unique):
                if s_off + 3 > len(rec):
                    break
                cch = struct.unpack_from("<H", rec, s_off)[0]
                txt, s_off = _decode_biff8_unicode(rec, s_off + 2, cch)
                if txt:
                    lines.append(f"00FC SST: {txt}")

        elif rec_id == 0x0006 and rec_len >= 22:  # FORMULA
            rw, col = struct.unpack_from("<HH", rec, 0)
            cce = struct.unpack_from("<H", rec, 20)[0]
            rgce = rec[22 : 22 + cce]
            decoded_f = _decode_formula_tokens(rgce)
            if decoded_f:
                lines.append(f"0006 FORMULA R{rw + 1}C{col + 1}: {decoded_f}")

        elif rec_id == 0x0876:  # DCONN (Data Connection)
            printable = re.findall(rb"[\x20-\x7e]{4,}", rec.replace(b"\x00", b""))
            decoded_strs = " ".join(s.decode("latin-1", errors="replace") for s in printable)
            lines.append(f"0876 DCONN: {decoded_strs}")

        for added in lines[prev_len:]:
            out_chars += len(added) + 1

    return lines if has_xlm_sheet else []


# =====================================================================
# Native Office Encryption Detection & Decryption
# =====================================================================

def is_ole_encrypted(ole: _OleFile) -> bool:
    """Detect whether an OLE2 container is an encrypted Office document."""
    stream_names = {p[-1].lower() for p in ole.listdir()}
    if "encryptedpackage" in stream_names and "encryptioninfo" in stream_names:
        return True
    for name in ("workbook", "book"):
        if name in stream_names:
            try:
                data = ole.openstream(name).read()
                pos = 0
                while pos + 4 <= min(len(data), 4096):
                    rec_id, rec_len = struct.unpack_from("<HH", data, pos)
                    if rec_id == 0x002F:  # FILEPASS
                        return True
                    pos += 4 + rec_len
            except Exception:
                pass
    return False


def _decrypt_standard_ecma376(
    enc_info: bytes,
    enc_pkg: bytes,
    password: str,
    deadline: Optional[float] = None,
) -> Optional[bytes]:
    """Decrypt ECMA-376 Standard Encryption (AES-128/192/256 ECB or CryptoAPI RC4)."""
    if len(enc_info) < 40 or len(enc_pkg) < 8:
        return None
    if deadline and time.time() > deadline:
        return None
    v_major, v_minor, _flags = struct.unpack_from("<HHI", enc_info, 0)
    if v_minor != 2 or v_major not in (2, 3, 4):
        return None
    hdr_size = struct.unpack_from("<I", enc_info, 8)[0]
    if 12 + hdr_size > len(enc_info):
        return None
    hdr = enc_info[12 : 12 + hdr_size]
    if len(hdr) < 32:
        return None
    _flags, _size_extra, alg_id, alg_id_hash, key_bits, _prov_type, _res1, _res2 = struct.unpack_from("<8I", hdr, 0)
    verifier_off = 12 + hdr_size
    if verifier_off + 40 > len(enc_info):
        return None
    salt_size = struct.unpack_from("<I", enc_info, verifier_off)[0]
    if salt_size != 16:
        return None
    salt = enc_info[verifier_off + 4 : verifier_off + 20]
    enc_verifier = enc_info[verifier_off + 20 : verifier_off + 36]
    verifier_hash_size = struct.unpack_from("<I", enc_info, verifier_off + 36)[0]
    enc_verifier_hash = enc_info[verifier_off + 40 : verifier_off + 40 + 32]

    pw_bytes = password.encode("utf-16-le")
    if alg_id in (0x0000660E, 0x0000660F, 0x00006610):  # AES-128, AES-192, AES-256
        h = hashlib.sha1(salt + pw_bytes).digest()
        for i in range(50000):
            if deadline and (i & 0x1FFF) == 0 and time.time() > deadline:
                return None
            h = hashlib.sha1(struct.pack("<I", i) + h).digest()
        h_final = hashlib.sha1(h + struct.pack("<I", 0)).digest()
        cb_key = key_bits // 8
        x1 = hashlib.sha1(bytes(b ^ 0x36 for b in h_final) + b"\x36" * 44).digest()
        x2 = hashlib.sha1(bytes(b ^ 0x5C for b in h_final) + b"\x5C" * 44).digest()
        key = (x1 + x2)[:cb_key]
        dec_verifier = _aes_ecb_decrypt(key, enc_verifier, deadline=deadline)
        dec_verifier_hash = _aes_ecb_decrypt(key, enc_verifier_hash, deadline=deadline)
        if hashlib.sha1(dec_verifier).digest() != dec_verifier_hash[:20]:
            return None
        orig_size = min(struct.unpack_from("<Q", enc_pkg, 0)[0], MAX_DECOMPRESSED_STREAM_SIZE)
        max_ct = MAX_DECOMPRESSED_STREAM_SIZE if _HAS_CRYPTOGRAPHY else MAX_PURE_PYTHON_AES_BYTES
        ciphertext = enc_pkg[8 : 8 + max_ct]
        decrypted = _aes_ecb_decrypt(key, ciphertext, deadline=deadline)
        if deadline and time.time() > deadline:
            return None
        return decrypted[:orig_size]
    return None


def _decrypt_agile_ecma376(
    enc_info: bytes,
    enc_pkg: bytes,
    password: str,
    deadline: Optional[float] = None,
) -> Optional[bytes]:
    """Decrypt ECMA-376 Agile Encryption (v4.4 XML descriptor)."""
    if len(enc_info) < 16 or len(enc_pkg) < 8:
        return None
    if deadline and time.time() > deadline:
        return None
    v_major, v_minor = struct.unpack_from("<HH", enc_info, 0)
    if v_major != 4 or v_minor != 4:
        return None
    try:
        xml_bytes = enc_info[8 : 8 + 65536]
        root = _safe_parse_xml_bytes(xml_bytes, max_elements=256)
        if root is None:
            return None
        ns = "{http://schemas.microsoft.com/office/2006/encryption}"
        p_ns = "{http://schemas.microsoft.com/office/2006/keyEncryptor/password}"
        key_data = root.find(f"{ns}keyData")
        pw_enc = root.find(f".//{p_ns}encryptedKey")
        if key_data is None or pw_enc is None:
            return None

        spin_count = int(pw_enc.attrib["spinCount"])
        if spin_count < 0 or spin_count > MAX_AGILE_SPIN_COUNT:
            return None
        pw_salt = base64.b64decode(pw_enc.attrib["saltValue"])
        hash_alg = pw_enc.attrib.get("hashAlgorithm", "SHA512").upper()
        key_bits = int(pw_enc.attrib["keyBits"])
        if key_bits not in (128, 192, 256):
            return None
        enc_verifier_input = base64.b64decode(pw_enc.attrib["encryptedVerifierHashInput"])
        enc_verifier_value = base64.b64decode(pw_enc.attrib["encryptedVerifierHashValue"])
        enc_key_value = base64.b64decode(pw_enc.attrib["encryptedKeyValue"])

        hash_fn = hashlib.sha512 if "512" in hash_alg else (hashlib.sha384 if "384" in hash_alg else hashlib.sha1)
        h = hash_fn(pw_salt + password.encode("utf-16-le")).digest()
        for i in range(spin_count):
            if deadline and (i & 0x1FFF) == 0 and time.time() > deadline:
                return None
            h = hash_fn(struct.pack("<I", i) + h).digest()

        def derive_key(block_key: bytes) -> bytes:
            dk = hash_fn(h + block_key).digest()
            cb = key_bits // 8
            if len(dk) < cb:
                dk = dk + b"\x36" * (cb - len(dk))
            return dk[:cb]

        k_ver_in = derive_key(b"\xfe\xa7\xd2\x76\x3b\x4b\x9e\x79")
        k_ver_val = derive_key(b"\xd7\xaa\x0f\x6d\x30\x61\x34\x4e")
        k_key_val = derive_key(b"\x14\x6e\x0b\xe7\xab\xac\xd0\xd6")

        ver_in = _aes_cbc_decrypt(k_ver_in, pw_salt[:16], enc_verifier_input, deadline=deadline)
        ver_val = _aes_cbc_decrypt(k_ver_val, pw_salt[:16], enc_verifier_value, deadline=deadline)
        calc_hash = hash_fn(ver_in).digest()
        if ver_val[: len(calc_hash)] != calc_hash:
            return None

        secret_key = _aes_cbc_decrypt(k_key_val, pw_salt[:16], enc_key_value, deadline=deadline)
        kd_salt = base64.b64decode(key_data.attrib["saltValue"])
        kd_block_size = int(key_data.attrib.get("blockSize", "16"))
        kd_hash_alg = key_data.attrib.get("hashAlgorithm", "SHA512").upper()
        kd_hash_fn = hashlib.sha512 if "512" in kd_hash_alg else (hashlib.sha384 if "384" in kd_hash_alg else hashlib.sha1)

        orig_size = min(struct.unpack_from("<Q", enc_pkg, 0)[0], MAX_DECOMPRESSED_STREAM_SIZE)
        max_ct = MAX_DECOMPRESSED_STREAM_SIZE if _HAS_CRYPTOGRAPHY else MAX_PURE_PYTHON_AES_BYTES
        payload = enc_pkg[8 : 8 + max_ct]
        out = bytearray()
        for seg_idx, offset in enumerate(range(0, len(payload), 4096)):
            if deadline and (seg_idx & 0x0F) == 0 and time.time() > deadline:
                return None
            chunk = payload[offset : offset + 4096]
            if len(chunk) % 16 != 0:
                chunk = chunk + b"\x00" * (16 - (len(chunk) % 16))
            iv = kd_hash_fn(kd_salt + struct.pack("<I", seg_idx)).digest()[:kd_block_size]
            out.extend(_aes_cbc_decrypt(secret_key, iv, chunk, deadline=deadline))
        return bytes(out[:orig_size])
    except Exception:
        return None


def decrypt_ole_document(
    ole: _OleFile,
    password: Optional[Union[str, Sequence[str]]] = None,
    deadline: Optional[float] = None,
) -> Optional[bytes]:
    """Attempt to decrypt an encrypted Office OLE container using supplied and default passwords."""
    passwords = _iter_candidate_passwords(password, DEFAULT_OFFICE_PASSWORDS)

    stream_names = {p[-1].lower(): p for p in ole.listdir()}
    if "encryptioninfo" in stream_names and "encryptedpackage" in stream_names:
        enc_info = ole.openstream(stream_names["encryptioninfo"]).read()
        enc_pkg = ole.openstream(stream_names["encryptedpackage"]).read()
        for pw in passwords:
            if deadline and time.time() > deadline:
                return None
            res = _decrypt_standard_ecma376(enc_info, enc_pkg, pw, deadline=deadline)
            if res is not None:
                return res
            res = _decrypt_agile_ecma376(enc_info, enc_pkg, pw, deadline=deadline)
            if res is not None:
                return res
    return None


# =====================================================================
# Native RTF & OLE1.0 / OLEPackage Object Parser
# =====================================================================

KNOWN_CLSIDS: Dict[str, str] = {
    "0002CE02-0000-0000-C000-000000000046": "Equation.3 (Microsoft Equation Editor 3.0 - CVE-2017-11882 / CVE-2018-0802)",
    "0002CE03-0000-0000-C000-000000000046": "Equation.2",
    "0003000C-0000-0000-C000-000000000046": "Package (OLE Package Object)",
    "00000300-0000-0000-C000-000000000046": "StdOleLink",
    "D27CDB6E-AE6D-11CF-96B8-444553540000": "ShockwaveFlash.ShockwaveFlash",
    "F20DA720-C02F-11CE-927B-0800095AE340": "OLE Package",
}


def _format_guid(raw16: bytes) -> Optional[str]:
    if len(raw16) != 16 or raw16 == b"\x00" * 16:
        return None
    d1, d2, d3 = struct.unpack_from("<IHH", raw16, 0)
    d4 = raw16[8:10].hex().upper()
    d5 = raw16[10:16].hex().upper()
    return f"{d1:08X}-{d2:04X}-{d3:04X}-{d4}-{d5}"


class _RtfObject:
    """Represents a decoded RTF embedded object (compatible with oletools.rtfobj.RtfObject)."""

    def __init__(self, start: int, end: int, rawdata: bytes) -> None:
        self.start = start
        self.end = end
        self.rawdata = rawdata
        self.format_id: Optional[int] = None
        self.class_name: Optional[str] = None
        self.oledata: Optional[bytes] = None
        self.is_package: bool = False
        self.olepkgdata: Optional[bytes] = None
        self.filename: Optional[str] = None
        self.src_path: Optional[str] = None
        self.temp_path: Optional[str] = None
        self.clsid: Optional[str] = None
        self.clsid_desc: Optional[str] = None

        self._parse_ole10()

    @staticmethod
    def _read_cstring(buf: bytes, pos: int) -> Tuple[str, int]:
        end = buf.find(b"\x00", pos)
        if end == -1:
            return "", len(buf)
        return buf[pos:end].decode("latin-1", errors="replace"), end + 1

    @staticmethod
    def _read_len_ansi(buf: bytes, pos: int) -> Tuple[str, int]:
        if pos + 4 > len(buf):
            return "", len(buf)
        size = struct.unpack_from("<I", buf, pos)[0]
        pos += 4
        if size == 0 or size > 65536 or pos + size > len(buf):
            return "", pos
        s = buf[pos : pos + size].rstrip(b"\x00").decode("latin-1", errors="replace")
        return s, pos + size

    @staticmethod
    def _read_len_utf16(buf: bytes, pos: int) -> Tuple[str, int]:
        if pos + 4 > len(buf):
            return "", len(buf)
        chars = struct.unpack_from("<I", buf, pos)[0]
        pos += 4
        byte_len = chars * 2
        if chars == 0 or byte_len > 131072 or pos + byte_len > len(buf):
            return "", pos
        s = buf[pos : pos + byte_len].decode("utf-16-le", errors="replace").rstrip("\x00")
        return s, pos + byte_len

    def _parse_ole10(self) -> None:
        buf = self.rawdata
        if len(buf) < 12:
            return
        _ole_ver, fmt_id = struct.unpack_from("<II", buf, 0)
        if fmt_id not in (1, 2):
            # Check if rawdata starts directly with OLE2 header
            if is_ole_file(buf):
                self.oledata = buf
                self._extract_clsid(buf)
            return

        self.format_id = fmt_id
        pos = 8
        self.class_name, pos = self._read_len_ansi(buf, pos)
        _topic_name, pos = self._read_len_ansi(buf, pos)
        _item_name, pos = self._read_len_ansi(buf, pos)

        if fmt_id == 2 and pos + 4 <= len(buf):
            data_size = struct.unpack_from("<I", buf, pos)[0]
            pos += 4
            self.oledata = buf[pos : pos + data_size]
            if self.class_name and self.class_name.lower() == "package":
                self._parse_package(self.oledata)
            else:
                self._extract_clsid(self.oledata)

    def _extract_clsid(self, data: bytes) -> None:
        if is_ole_file(data):
            try:
                ole = _OleFile(data)
                if ole.dir_entries:
                    guid = _format_guid(ole.dir_entries[0].clsid_bytes)
                    if guid:
                        self.clsid = guid
                        self.clsid_desc = KNOWN_CLSIDS.get(guid, "")
            except Exception:
                pass

    def _parse_package(self, pkg: bytes) -> None:
        if len(pkg) < 10:
            return
        header = struct.unpack_from("<H", pkg, 0)[0]
        if header != 2:
            return
        pos = 2
        self.filename, pos = self._read_cstring(pkg, pos)
        self.src_path, pos = self._read_cstring(pkg, pos)
        if pos + 4 > len(pkg):
            return
        utype = struct.unpack_from("<I", pkg, pos)[0]
        pos += 4
        if utype != 3:
            return
        self.temp_path, pos = self._read_len_ansi(pkg, pos)
        if pos + 4 > len(pkg):
            return
        pkg_size = struct.unpack_from("<I", pkg, pos)[0]
        pos += 4
        if pkg_size > len(pkg) - pos:
            pkg_size = len(pkg) - pos
        self.olepkgdata = pkg[pos : pos + pkg_size]
        pos += pkg_size
        self.is_package = True
        self.clsid = "0003000C-0000-0000-C000-000000000046"
        self.clsid_desc = KNOWN_CLSIDS[self.clsid]

        # Optional trailing UTF-16LE paths
        if pos + 12 <= len(pkg):
            u_temp, pos = self._read_len_utf16(pkg, pos)
            u_file, pos = self._read_len_utf16(pkg, pos)
            u_src, pos = self._read_len_utf16(pkg, pos)
            if u_temp:
                self.temp_path = u_temp
            if u_file:
                self.filename = u_file
            if u_src:
                self.src_path = u_src


class _RtfObjParser:
    """Native RTF parser that locates \\objdata hex streams and constructs _RtfObject instances."""

    _RE_OBJDATA = re.compile(rb"\\objdata\b", re.IGNORECASE)

    def __init__(self, data: bytes, deadline: Optional[float] = None) -> None:
        self.data = data
        self.deadline = deadline
        self.objects: List[_RtfObject] = []

    def parse(self) -> None:
        data = self.data
        n = len(data)
        max_hex_chars = MAX_DECOMPRESSED_STREAM_SIZE * 2
        last_end = 0
        for m in self._RE_OBJDATA.finditer(data):
            if len(self.objects) >= MAX_ARCHIVE_ENTRIES:
                break
            if self.deadline and time.time() > self.deadline:
                break
            if m.start() < last_end:
                continue
            start = m.end()
            pos = start
            # Skip optional single space after control word
            if pos < n and data[pos] == 0x20:
                pos += 1
            hex_chars = bytearray()
            depth = 0
            steps = 0
            while pos < n:
                steps += 1
                if self.deadline and (steps & 0xFFFF) == 0 and time.time() > self.deadline:
                    break
                ch = data[pos]
                if ch == 0x7B:  # '{'
                    depth += 1
                    pos += 1
                elif ch == 0x7D:  # '}'
                    if depth == 0:
                        break
                    depth -= 1
                    pos += 1
                elif ch == 0x5C:  # '\\' control word inside hex data (RTF obfuscation)
                    pos += 1
                    if pos < n and data[pos] in b"\\{}*~_-:":
                        pos += 1
                    elif pos + 2 <= n and data[pos : pos + 2] == b"bin":
                        # Skip \binN control word
                        pos += 2
                        while pos < n and (0x30 <= data[pos] <= 0x39 or data[pos] == 0x2D):
                            pos += 1
                        if pos < n and data[pos] == 0x20:
                            pos += 1
                    else:
                        while pos < n and ((0x41 <= data[pos] <= 0x5A) or (0x61 <= data[pos] <= 0x7A)):
                            pos += 1
                        while pos < n and (0x30 <= data[pos] <= 0x39 or data[pos] == 0x2D):
                            pos += 1
                        if pos < n and data[pos] == 0x20:
                            pos += 1
                elif (
                    (0x30 <= ch <= 0x39)
                    or (0x41 <= ch <= 0x46)
                    or (0x61 <= ch <= 0x66)
                ):
                    if len(hex_chars) < max_hex_chars:
                        hex_chars.append(ch)
                    pos += 1
                else:
                    pos += 1

            last_end = max(last_end, pos)
            if len(hex_chars) >= 16:
                if len(hex_chars) % 2 == 1:
                    hex_chars.pop()
                try:
                    raw = binascii.unhexlify(hex_chars)
                    self.objects.append(_RtfObject(start, pos, raw))
                except Exception:
                    pass


_LZFU_INIT_DICT = (
    b"{\\rtf1\\ansi\\mac\\deff0\\deftab720{\\fonttbl;}{\\f0\\fnil \\froman \\fswiss "
    b"\\fmodern \\fscript \\fdecor MS Sans SerifSymbolArialTimes New RomanCourier"
    b"{\\colortbl\\red0\\green0\\blue0\r\n\\par \\pard\\plain\\f0\\fs20\\b\\i\\u\\tab\\tx"
)


def decompress_rtf_lzfu(
    data: bytes,
    max_output: int = MAX_DECOMPRESSED_STREAM_SIZE,
    deadline: Optional[float] = None,
) -> bytes:
    """Decompress a Microsoft MAPI Compressed RTF stream (LZFu / MELA, [MS-OXRTFCP])."""
    if len(data) < 16 or max_output <= 0:
        return b""
    comp_size, raw_size, magic, _crc = struct.unpack_from("<II4sI", data, 0)
    max_out = min(raw_size, max_output, MAX_DECOMPRESSED_STREAM_SIZE)
    if magic == b"MELA":
        return data[16 : 16 + max_out]
    if magic != b"LZFu":
        return b""
    buf = bytearray(4096)
    buf[: len(_LZFU_INIT_DICT)] = _LZFU_INIT_DICT
    wp = len(_LZFU_INIT_DICT)
    out = bytearray()
    pos = 16
    end = min(len(data), 4 + comp_size)
    steps = 0
    while pos < end and len(out) < max_out:
        steps += 1
        if deadline and (steps & 0xFFF) == 0 and time.time() > deadline:
            break
        flags = data[pos]
        pos += 1
        for bit in range(8):
            if pos >= end or len(out) >= max_out:
                break
            if (flags >> bit) & 1:
                if pos + 1 >= end:
                    pos = end
                    break
                b1 = data[pos]
                b2 = data[pos + 1]
                pos += 2
                offset = (b1 << 4) | (b2 >> 4)
                length = (b2 & 0x0F) + 2
                if offset == wp:
                    return bytes(out)
                for _ in range(length):
                    b = buf[offset]
                    offset = (offset + 1) & 0xFFF
                    out.append(b)
                    buf[wp] = b
                    wp = (wp + 1) & 0xFFF
            else:
                b = data[pos]
                pos += 1
                out.append(b)
                buf[wp] = b
                wp = (wp + 1) & 0xFFF
    return bytes(out[:max_out])


# =====================================================================
# Native PDF Stream Decoder & Object Parser
# =====================================================================

def _unescape_pdf_name(name: bytes) -> str:
    """Resolve #xx hex escapes inside PDF name tokens (e.g., /Fl#61teDecode -> FlateDecode)."""
    resolved = RE_PDF_NAME_HEX.sub(lambda m: bytes([int(m.group(1), 16)]), name)
    return resolved.decode("latin-1", errors="replace")


def _pdf_ascii_hex_decode(data: bytes) -> bytes:
    end = data.find(b">")
    if end != -1:
        data = data[:end]
    cleaned = re.sub(rb"[^0-9a-fA-F]", b"", data)[: MAX_DECOMPRESSED_STREAM_SIZE * 2]
    if len(cleaned) % 2 == 1:
        cleaned += b"0"
    return binascii.unhexlify(cleaned)[:MAX_DECOMPRESSED_STREAM_SIZE]


def _pdf_ascii85_decode(data: bytes) -> bytes:
    data = data.strip()
    if data.startswith(b"<~"):
        data = data[2:]
    end = data.find(b"~>")
    if end != -1:
        data = data[:end]
    try:
        return base64.a85decode(data, adobe=False, ignorechars=b" \t\r\n\x00\x0c")[:MAX_DECOMPRESSED_STREAM_SIZE]
    except Exception:
        # Manual resilient ASCII85 decode for truncated streams
        out = bytearray()
        group: List[int] = []
        for b in data:
            if len(out) >= MAX_DECOMPRESSED_STREAM_SIZE:
                break
            if b in b" \t\r\n\x00\x0c":
                continue
            if b == 0x7A and not group:  # 'z' -> 4 zero bytes
                out.extend(b"\x00\x00\x00\x00")
            elif 33 <= b <= 117:
                group.append(b - 33)
                if len(group) == 5:
                    val = 0
                    for g in group:
                        val = val * 85 + g
                    out.extend(struct.pack(">I", val & 0xFFFFFFFF))
                    group.clear()
        if len(group) >= 2 and len(out) < MAX_DECOMPRESSED_STREAM_SIZE:
            rem = len(group) - 1
            while len(group) < 5:
                group.append(84)
            val = 0
            for g in group:
                val = val * 85 + g
            out.extend(struct.pack(">I", val & 0xFFFFFFFF)[:rem])
        return bytes(out[:MAX_DECOMPRESSED_STREAM_SIZE])


def _pdf_run_length_decode(data: bytes) -> bytes:
    out = bytearray()
    pos = 0
    n = len(data)
    while pos < n and len(out) < MAX_DECOMPRESSED_STREAM_SIZE:
        length = data[pos]
        pos += 1
        if length == 128:
            break
        elif length < 128:
            count = length + 1
            out.extend(data[pos : pos + count])
            pos += count
        else:
            count = 257 - length
            if pos < n:
                out.extend(bytes([data[pos]]) * count)
                pos += 1
    return bytes(out[:MAX_DECOMPRESSED_STREAM_SIZE])


def _pdf_lzw_decode(
    data: bytes,
    early_change: int = 1,
    max_output: int = MAX_DECOMPRESSED_STREAM_SIZE,
    deadline: Optional[float] = None,
) -> bytes:
    """Pure-Python PDF LZW stream decoder (MSB-first variable bit width 9..12)."""
    cap = min(max_output, MAX_DECOMPRESSED_STREAM_SIZE)
    if cap <= 0:
        return b""
    table: Dict[int, bytes] = {i: bytes([i]) for i in range(256)}
    next_code = 258
    code_size = 9
    bit_buf = 0
    bit_count = 0
    pos = 0
    n = len(data)
    out = bytearray()
    prev_entry: Optional[bytes] = None
    steps = 0

    def get_next_code() -> Optional[int]:
        nonlocal bit_buf, bit_count, pos
        while bit_count < code_size and pos < n:
            bit_buf = (bit_buf << 8) | data[pos]
            bit_count += 8
            pos += 1
        if bit_count < code_size:
            return None
        shift = bit_count - code_size
        code = (bit_buf >> shift) & ((1 << code_size) - 1)
        bit_count -= code_size
        bit_buf &= (1 << bit_count) - 1
        return code

    while len(out) < cap:
        steps += 1
        if deadline and (steps & 0xFFF) == 0 and time.time() > deadline:
            break
        code = get_next_code()
        if code is None or code == 257:  # EOD
            break
        if code == 256:  # Clear table
            table = {i: bytes([i]) for i in range(256)}
            next_code = 258
            code_size = 9
            prev_entry = None
            continue
        if code in table:
            entry = table[code]
        elif code == next_code and prev_entry is not None:
            entry = prev_entry + prev_entry[:1]
        else:
            break
        out.extend(entry)
        if prev_entry is not None and next_code < 4096:
            table[next_code] = prev_entry + entry[:1]
            next_code += 1
            limit = (1 << code_size) - early_change
            if next_code >= limit and code_size < 12:
                code_size += 1
        prev_entry = entry

    return bytes(out[:cap])


def _pdf_apply_png_predictor(
    data: bytes,
    predictor: int,
    columns: int,
    max_output: int = MAX_DECOMPRESSED_STREAM_SIZE,
    deadline: Optional[float] = None,
) -> bytes:
    """Undo PNG row predictors (10..15) commonly used in PDF /FlateDecode XRef & ObjStm streams."""
    if predictor < 10 or columns <= 0 or columns > MAX_PDF_PREDICTOR_COLUMNS:
        return data
    row_len = columns + 1
    if len(data) < row_len:
        return data
    cap = min(max_output, MAX_DECOMPRESSED_STREAM_SIZE)
    out = bytearray()
    prev_row = bytearray(columns)
    check_mask = 0 if columns >= 4096 else 0x3F
    for row_idx, offset in enumerate(range(0, len(data) - (len(data) % row_len), row_len)):
        if len(out) >= cap:
            break
        if deadline and (row_idx & check_mask) == 0 and time.time() > deadline:
            break
        filter_type = data[offset]
        if filter_type == 0:
            raw_row = data[offset + 1 : offset + row_len]
            out.extend(raw_row)
            prev_row = bytearray(raw_row)
            continue
        row = bytearray(data[offset + 1 : offset + row_len])
        if filter_type == 1:  # Sub
            for i in range(1, columns):
                row[i] = (row[i] + row[i - 1]) & 0xFF
        elif filter_type == 2:  # Up
            for i in range(columns):
                row[i] = (row[i] + prev_row[i]) & 0xFF
        elif filter_type == 3:  # Average
            for i in range(columns):
                left = row[i - 1] if i > 0 else 0
                row[i] = (row[i] + ((left + prev_row[i]) >> 1)) & 0xFF
        elif filter_type == 4:  # Paeth
            for i in range(columns):
                a = row[i - 1] if i > 0 else 0
                b = prev_row[i]
                c = prev_row[i - 1] if i > 0 else 0
                p = a + b - c
                pa, pb, pc = abs(p - a), abs(p - b), abs(p - c)
                pr = a if (pa <= pb and pa <= pc) else (b if pb <= pc else c)
                row[i] = (row[i] + pr) & 0xFF
        out.extend(row)
        prev_row = row
    return bytes(out[:cap])


def _pdf_flate_decode(
    data: bytes,
    max_output: int = MAX_DECOMPRESSED_STREAM_SIZE,
    deadline: Optional[float] = None,
) -> bytes:
    cap = min(max_output, MAX_DECOMPRESSED_STREAM_SIZE)
    if cap <= 0:
        return b""
    for wbits in (zlib.MAX_WBITS | 32, -zlib.MAX_WBITS):
        for trim in (data, data.lstrip(b"\r\n ")):
            try:
                dec, _trunc = _bounded_zlib_decompress(trim, wbits=wbits, max_output=cap, deadline=deadline)
                if dec:
                    return dec
            except Exception:
                pass
    return data[:cap]


def decode_pdf_stream(
    dict_bytes: bytes,
    raw_stream: bytes,
    max_output: int = MAX_DECOMPRESSED_STREAM_SIZE,
    deadline: Optional[float] = None,
) -> Optional[bytes]:
    """Decode a PDF stream according to its dictionary /Filter and /DecodeParms."""
    dict_unesc = RE_PDF_NAME_HEX.sub(lambda m: bytes([int(m.group(1), 16)]), dict_bytes)
    filters: List[str] = []
    m_arr = RE_PDF_FILTER_ARRAY.search(dict_unesc)
    if m_arr:
        filters = [_unescape_pdf_name(tok) for tok in RE_PDF_NAME_TOKEN.findall(m_arr.group(1))]
    else:
        m_single = RE_PDF_FILTER_SINGLE.search(dict_unesc)
        if m_single:
            filters = [_unescape_pdf_name(m_single.group(1))]

    if not filters:
        return None
    if len(filters) > MAX_PDF_FILTERS:
        filters = filters[:MAX_PDF_FILTERS]

    cap = min(max_output, MAX_DECOMPRESSED_STREAM_SIZE)
    if cap <= 0:
        return b""

    predictor = 1
    columns = 1
    early_change = 1
    m_pred = RE_PDF_PREDICTOR.search(dict_unesc)
    if m_pred:
        predictor = int(m_pred.group(1))
    m_cols = RE_PDF_COLUMNS.search(dict_unesc)
    if m_cols:
        columns = int(m_cols.group(1))
    m_ec = RE_PDF_EARLYCHANGE.search(dict_unesc)
    if m_ec:
        early_change = int(m_ec.group(1))

    curr = raw_stream
    for f in filters:
        if deadline and time.time() > deadline:
            break
        fl = f.lower()
        if fl in ("flatedecode", "fl"):
            curr = _pdf_flate_decode(curr, max_output=cap, deadline=deadline)
            if predictor >= 10:
                curr = _pdf_apply_png_predictor(curr, predictor, columns, max_output=cap, deadline=deadline)
        elif fl in ("asciihexdecode", "ahx"):
            curr = _pdf_ascii_hex_decode(curr)[:cap]
        elif fl in ("ascii85decode", "a85"):
            curr = _pdf_ascii85_decode(curr)[:cap]
        elif fl in ("lzwdecode", "lzw"):
            curr = _pdf_lzw_decode(curr, early_change=early_change, max_output=cap, deadline=deadline)
            if predictor >= 10:
                curr = _pdf_apply_png_predictor(curr, predictor, columns, max_output=cap, deadline=deadline)
        elif fl in ("runlengthdecode", "rl"):
            curr = _pdf_run_length_decode(curr)[:cap]

    return curr


# ISO 32000-1 §7.6.3.3 standard 32-byte PDF encryption password padding string
_PDF_ENCRYPT_PADDING = (
    b"\x28\xbf\x4e\x5e\x4e\x75\x8a\x41\x64\x00\x4e\x56\xff\xfa\x01\x08"
    b"\x2e\x2e\x00\xb6\xd0\x68\x3e\x80\x2f\x0c\xa9\xfe\x64\x53\x69\x7a"
)

RE_PDF_ENCRYPT_REF = re.compile(rb"/Encrypt\s+(\d{1,7})\s+(\d{1,5})\s+R\b")
RE_PDF_ID_ARRAY = re.compile(rb"/ID\s*\[\s*(<[0-9a-fA-F\s]{2,128}>|\((?:\\.|[^\\)]){1,64}\))")
RE_PDF_JS_STR_KEY = re.compile(rb"/JS\s*(?=[(<])")


def _parse_pdf_string_token(buf: bytes, start: int, max_len: int = 262144) -> Tuple[Optional[bytes], int]:
    """Parse a PDF hex ``<...>`` or literal ``(...)`` string starting at ``start``.

    Returns ``(decoded_bytes, end_offset)`` or ``(None, start)`` on malformed input.
    """
    n = len(buf)
    pos = start
    while pos < n and buf[pos] in (0x20, 0x09, 0x0A, 0x0D, 0x0C, 0x00):
        pos += 1
    if pos >= n:
        return None, start

    if buf[pos] == 0x3C:  # '<' hex string (not '<<')
        if pos + 1 < n and buf[pos + 1] == 0x3C:
            return None, start
        end = buf.find(b">", pos + 1, min(n, pos + 1 + max_len * 2 + 64))
        if end == -1:
            return None, start
        hex_raw = re.sub(rb"[^0-9a-fA-F]", b"", buf[pos + 1 : end])
        if len(hex_raw) % 2 == 1:
            hex_raw += b"0"
        try:
            return bytes.fromhex(hex_raw.decode("ascii"))[:max_len], end + 1
        except Exception:
            return None, start

    if buf[pos] == 0x28:  # '(' literal string with balanced parens & backslash escapes
        pos += 1
        depth = 1
        out = bytearray()
        limit = min(n, pos + max_len * 4 + 16)
        while pos < limit and depth > 0:
            b = buf[pos]
            if b == 0x5C:  # '\\'
                pos += 1
                if pos >= limit:
                    break
                esc = buf[pos]
                if esc == 0x6E:  # \n
                    out.append(0x0A)
                    pos += 1
                elif esc == 0x72:  # \r
                    out.append(0x0D)
                    pos += 1
                elif esc == 0x74:  # \t
                    out.append(0x09)
                    pos += 1
                elif esc == 0x62:  # \b
                    out.append(0x08)
                    pos += 1
                elif esc == 0x66:  # \f
                    out.append(0x0C)
                    pos += 1
                elif esc in (0x28, 0x29, 0x5C):
                    out.append(esc)
                    pos += 1
                elif esc == 0x0D:
                    pos += 1
                    if pos < limit and buf[pos] == 0x0A:
                        pos += 1
                elif esc == 0x0A:
                    pos += 1
                elif 0x30 <= esc <= 0x37:  # 1-3 octal digits
                    oct_val = esc - 0x30
                    pos += 1
                    for _ in range(2):
                        if pos < limit and 0x30 <= buf[pos] <= 0x37:
                            oct_val = (oct_val << 3) + (buf[pos] - 0x30)
                            pos += 1
                        else:
                            break
                    out.append(oct_val & 0xFF)
                else:
                    out.append(esc)
                    pos += 1
            elif b == 0x28:
                depth += 1
                out.append(b)
                pos += 1
            elif b == 0x29:
                depth -= 1
                if depth > 0:
                    out.append(b)
                pos += 1
            else:
                out.append(b)
                pos += 1
            if len(out) >= max_len:
                break
        if depth == 0:
            return bytes(out), pos
        return None, start

    return None, start


def _parse_pdf_encrypt_dict(doc: bytes) -> Optional[Dict[str, Any]]:
    """Extract PDF Standard Security Handler parameters (V=1,2,4 / R=2,3,4) safely."""
    enc_dict: Optional[bytes] = None
    enc_obj_num: Optional[int] = None

    # Locate /Encrypt reference (use last match in case of incremental PDF updates)
    enc_refs = list(RE_PDF_ENCRYPT_REF.finditer(doc))
    if enc_refs:
        m_ref = enc_refs[-1]
        obj_num_b = m_ref.group(1)
        gen_num_b = m_ref.group(2)
        try:
            enc_obj_num = int(obj_num_b)
        except ValueError:
            enc_obj_num = None
        pat = re.compile(
            rb"(?:^|[\x0a\x0d\x20])" + re.escape(obj_num_b) + rb"\s+" + re.escape(gen_num_b) + rb"\s+obj\b"
        )
        obj_matches = list(pat.finditer(doc))
        if obj_matches:
            m_obj = obj_matches[-1]
            end_obj = _find_pdf_endobj_kw(doc, m_obj.end())
            if end_obj == -1 or end_obj - m_obj.end() > 16384:
                end_obj = min(len(doc), m_obj.end() + 4096)
            enc_dict = doc[m_obj.end() : end_obj]
    else:
        m_inline = re.search(rb"/Encrypt\s*<<", doc)
        if m_inline:
            enc_dict = doc[m_inline.end() - 2 : min(len(doc), m_inline.end() + 4096)]

    if not enc_dict:
        return None

    # Unescape #XX hex escapes only inside PDF /Name tokens (never inside literal /O or /U strings)
    enc_unesc = re.sub(
        rb"/[A-Za-z0-9_#]{1,64}",
        lambda m: RE_PDF_NAME_HEX.sub(lambda hx: bytes([int(hx.group(1), 16)]), m.group(0)),
        enc_dict,
    )
    if not re.search(rb"/Filter\s*/Standard\b", enc_unesc):
        return None

    m_v = re.search(rb"/V\s+(\d+)", enc_unesc)
    m_r = re.search(rb"/R\s+(\d+)", enc_unesc)
    m_p = re.search(rb"/P\s+(-?\d+)", enc_unesc)
    if not (m_v and m_r and m_p):
        return None

    v_val = int(m_v.group(1))
    r_val = int(m_r.group(1))
    p_val = int(m_p.group(1))
    if v_val not in (1, 2, 4) or r_val not in (2, 3, 4):
        return None

    # Per ISO 32000-1 Table 20: top-level /Length is in bits (40..128, multiple of 8; default 40 for V=1/2, 128 for V=4).
    # Ignore small byte-valued /Length fields inside nested /CF crypt filter dictionaries (e.g. /Length 5 or 16).
    default_bits = 128 if v_val == 4 else 40
    bit_len = default_bits
    for m_len in re.finditer(rb"/Length\s+(\d+)", enc_unesc):
        cand_bits = int(m_len.group(1))
        if 40 <= cand_bits <= 128 and (cand_bits % 8) == 0:
            bit_len = cand_bits
            break
    key_len = bit_len // 8

    # Parse /O and /U directly from raw enc_dict so #XX bytes inside literal strings are preserved verbatim
    m_o = re.search(rb"/O\s*(?=[(<])", enc_dict)
    m_u = re.search(rb"/U\s*(?=[(<])", enc_dict)
    if not (m_o and m_u):
        return None
    o_bytes, _ = _parse_pdf_string_token(enc_dict, m_o.end(), max_len=64)
    u_bytes, _ = _parse_pdf_string_token(enc_dict, m_u.end(), max_len=64)
    if not o_bytes or len(o_bytes) < 32 or not u_bytes or len(u_bytes) < 32:
        return None

    encrypt_metadata = True
    if re.search(rb"/EncryptMetadata\s+false\b", enc_unesc, re.IGNORECASE):
        encrypt_metadata = False

    stm_identity = v_val == 4 and bool(re.search(rb"/StmF\s*/Identity\b", enc_unesc))
    str_identity = v_val == 4 and bool(re.search(rb"/StrF\s*/Identity\b", enc_unesc))

    use_aes = False
    if v_val == 4 and re.search(rb"/CFM\s*/AESV2\b", enc_unesc):
        use_aes = True

    id0 = b""
    id_matches = list(RE_PDF_ID_ARRAY.finditer(doc))
    if id_matches:
        id_tok, _ = _parse_pdf_string_token(id_matches[-1].group(1), 0, max_len=64)
        if id_tok:
            id0 = id_tok

    return {
        "v": v_val,
        "r": r_val,
        "p": p_val,
        "key_len": key_len,
        "o": o_bytes[:32],
        "u": u_bytes[:32],
        "id0": id0,
        "encrypt_metadata": encrypt_metadata,
        "stm_identity": stm_identity,
        "str_identity": str_identity,
        "use_aes": use_aes,
        "enc_obj_num": enc_obj_num,
    }


def _pdf_derive_file_key(enc_info: Dict[str, Any], password: str) -> Optional[bytes]:
    """Derive and verify a PDF Standard Security Handler (R=2,3,4) file encryption key."""
    pw_bytes = password.encode("latin1", errors="ignore")[:32]
    padded = (pw_bytes + _PDF_ENCRYPT_PADDING)[:32]

    h = hashlib.md5()
    h.update(padded)
    h.update(enc_info["o"])
    h.update(struct.pack("<I", enc_info["p"] & 0xFFFFFFFF))
    h.update(enc_info["id0"])
    if enc_info["r"] >= 4 and not enc_info["encrypt_metadata"]:
        h.update(b"\xff\xff\xff\xff")
    digest = h.digest()

    key_len = enc_info["key_len"]
    if enc_info["r"] >= 3:
        for _ in range(50):
            digest = hashlib.md5(digest[:key_len]).digest()
    file_key = digest[:key_len]

    if enc_info["r"] == 2:
        if _rc4(file_key, _PDF_ENCRYPT_PADDING) == enc_info["u"]:
            return file_key
        return None

    # R=3 / R=4 (ISO 32000-1 Algorithm 5)
    chk = hashlib.md5(_PDF_ENCRYPT_PADDING + enc_info["id0"]).digest()
    enc = _rc4(file_key, chk)
    for i in range(1, 20):
        k_i = bytes(b ^ i for b in file_key)
        enc = _rc4(k_i, enc)
    if enc == enc_info["u"][:16]:
        return file_key
    return None


def _pdf_build_decryptor(
    doc: bytes,
    password: Optional[Union[str, Sequence[str]]] = None,
) -> Optional[Dict[str, Any]]:
    """Attempt to unlock an encrypted PDF using caller passwords or empty user password."""
    enc_info = _parse_pdf_encrypt_dict(doc)
    if not enc_info:
        return None
    candidates = _iter_candidate_passwords(password, [""])
    for pw in candidates:
        fkey = _pdf_derive_file_key(enc_info, pw)
        if fkey is not None:
            enc_info["file_key"] = fkey
            return enc_info
    return None


def _pdf_decrypt_object(
    enc_info: Dict[str, Any],
    obj_num: int,
    gen_num: int,
    data: bytes,
    max_output: int = MAX_DECOMPRESSED_STREAM_SIZE,
    deadline: Optional[float] = None,
) -> bytes:
    """Decrypt a single PDF object stream or string using ISO 32000-1 Algorithm 1 with budget & deadline caps."""
    cap = min(max_output, MAX_DECOMPRESSED_STREAM_SIZE)
    if not data or cap <= 0 or (deadline and time.time() > deadline):
        return b""
    file_key: bytes = enc_info["file_key"]
    key_in = file_key + struct.pack("<I", obj_num & 0xFFFFFF)[:3] + struct.pack("<H", gen_num & 0xFFFF)
    use_aes = bool(enc_info.get("use_aes"))
    if use_aes:
        key_in += b"sAlT"
    obj_key = hashlib.md5(key_in).digest()[: min(len(file_key) + 5, 16)]

    if use_aes:
        if len(data) < 32:
            return b""
        iv = data[:16]
        ct = data[16 : 16 + cap + 16]
        if not _HAS_CRYPTOGRAPHY and len(ct) > MAX_PURE_PYTHON_AES_BYTES:
            ct = ct[:MAX_PURE_PYTHON_AES_BYTES]
        pt = _aes_cbc_decrypt(obj_key, iv, ct, deadline=deadline)
        if pt:
            pad = pt[-1]
            if 1 <= pad <= 16 and len(pt) >= pad and pt[-pad:] == bytes([pad]) * pad:
                pt = pt[:-pad]
        return pt[:cap]

    # Chunked stateful RC4 with periodic deadline checks to prevent CPU DoS on large streams
    bounded = data[:cap]
    s = _rc4_init(obj_key)
    ri, rj = 0, 0
    out = bytearray()
    chunk_sz = 65536
    for off in range(0, len(bounded), chunk_sz):
        if deadline and time.time() > deadline:
            break
        dec_chunk, ri, rj = _rc4_crypt_stateful(s, ri, rj, bounded[off : off + chunk_sz])
        out.extend(dec_chunk)
    return bytes(out)


def _iter_pdf_encrypted_js_strings(
    doc: bytes,
    enc_info: Dict[str, Any],
    deadline: Optional[float] = None,
) -> Iterator[Tuple[int, bytes]]:
    """Decrypt encrypted literal/hex ``/JS (...)`` or ``/JS <...>`` values in generation-0 PDF objects."""
    enc_oid = enc_info.get("enc_obj_num")
    headers = list(RE_PDF_ZERO_OBJ_HEADER.finditer(doc))
    n_headers = len(headers)
    cached_endobj = -2
    count = 0
    max_js_str = 1024 * 1024  # 1 MB cap per decrypted /JS literal/hex string
    for idx, m in enumerate(headers):
        if count >= MAX_PDF_DECRYPT_STRINGS or (deadline and time.time() > deadline):
            break
        pos = m.end()
        if cached_endobj != -1 and cached_endobj < pos:
            cached_endobj = _find_pdf_endobj_kw(doc, pos)
        if cached_endobj == -1:
            break
        next_hdr = headers[idx + 1].start() if idx + 1 < n_headers else len(doc)
        obj_end = min(cached_endobj, next_hdr, pos + max_js_str + 4096)
        if obj_end <= pos:
            continue
        try:
            oid = int(m.group(1))
        except ValueError:
            continue
        if enc_oid is not None and oid == enc_oid:
            continue
        obj_body = doc[pos:obj_end]
        if b"/JS" not in obj_body:
            continue
        for m_js in RE_PDF_JS_STR_KEY.finditer(obj_body):
            if count >= MAX_PDF_DECRYPT_STRINGS:
                break
            raw_tok, _ = _parse_pdf_string_token(obj_body, m_js.end(), max_len=max_js_str)
            if raw_tok:
                dec = _pdf_decrypt_object(enc_info, oid, 0, raw_tok, deadline=deadline)
                if dec:
                    count += 1
                    yield oid, dec


def _find_pdf_stream_kw(doc: bytes, start: int) -> Tuple[int, int]:
    """Locate the next PDF ``stream`` keyword followed by CR, LF, or CRLF in linear time."""
    n = len(doc)
    pos = start
    while pos < n:
        idx = doc.find(b"stream", pos)
        if idx == -1:
            return -1, -1
        if idx > 0:
            prev = doc[idx - 1]
            if (0x41 <= prev <= 0x5A) or (0x61 <= prev <= 0x7A):
                pos = idx + 6
                continue
        after = idx + 6
        if after < n:
            b1 = doc[after]
            if b1 == 0x0A:
                return idx, after + 1
            if b1 == 0x0D:
                if after + 1 < n and doc[after + 1] == 0x0A:
                    return idx, after + 2
                return idx, after + 1
        pos = idx + 6
    return -1, -1


def _find_pdf_endobj_kw(doc: bytes, start: int) -> int:
    """Locate the next PDF ``endobj`` keyword on a word boundary in linear time."""
    n = len(doc)
    pos = start
    while pos < n:
        idx = doc.find(b"endobj", pos)
        if idx == -1:
            return -1
        if idx > 0:
            prev = doc[idx - 1]
            if (0x41 <= prev <= 0x5A) or (0x61 <= prev <= 0x7A) or (0x30 <= prev <= 0x39) or prev == 0x5F:
                pos = idx + 6
                continue
        after = idx + 6
        if after < n:
            nxt = doc[after]
            if (0x41 <= nxt <= 0x5A) or (0x61 <= nxt <= 0x7A) or (0x30 <= nxt <= 0x39) or nxt == 0x5F:
                pos = idx + 6
                continue
        return idx
    return -1


def _strip_pdf_streams(doc: bytes) -> bytes:
    """Replace PDF stream bodies with empty placeholders in linear O(N) time."""
    out: List[bytes] = []
    pos = 0
    n = len(doc)
    while pos < n:
        s_idx, data_start = _find_pdf_stream_kw(doc, pos)
        if s_idx == -1:
            out.append(doc[pos:])
            break
        e_idx = doc.find(b"endstream", data_start)
        if e_idx == -1:
            out.append(doc[pos:])
            break
        out.append(doc[pos:s_idx])
        out.append(b"stream\nendstream")
        pos = e_idx + 9
    return b"".join(out)


def _iter_pdf_obj_streams(doc: bytes) -> Iterator[Tuple[bytes, bytes, bytes, bytes]]:
    """Yield ``(num_bytes, gen_bytes, dict_bytes, raw_stream)`` for PDF object streams in linear O(N) time."""
    headers = list(RE_PDF_OBJ_HEADER.finditer(doc))
    n_headers = len(headers)
    consumed_until = 0
    cached_stream_pos = -2
    cached_stream_data_start = -1
    cached_endobj_pos = -2

    for idx, m in enumerate(headers):
        if m.start() < consumed_until:
            continue
        pos = m.end()

        if cached_stream_pos != -1 and cached_stream_pos < pos:
            cached_stream_pos, cached_stream_data_start = _find_pdf_stream_kw(doc, pos)
        if cached_stream_pos == -1:
            break

        if cached_endobj_pos != -1 and cached_endobj_pos < pos:
            cached_endobj_pos = _find_pdf_endobj_kw(doc, pos)

        if cached_endobj_pos != -1 and cached_endobj_pos < cached_stream_pos:
            continue

        if idx + 1 < n_headers and headers[idx + 1].start() < cached_stream_pos:
            if cached_stream_pos - pos > 65536:
                continue

        endstream_pos = doc.find(b"endstream", cached_stream_data_start)
        if endstream_pos == -1:
            break

        dict_bytes = doc[pos:cached_stream_pos]
        raw_end = endstream_pos
        if raw_end >= cached_stream_data_start + 2 and doc[raw_end - 2 : raw_end] == b"\r\n":
            raw_end -= 2
        elif raw_end >= cached_stream_data_start + 1 and doc[raw_end - 1] in (0x0A, 0x0D):
            raw_end -= 1
        raw_stream = doc[cached_stream_data_start:raw_end]

        consumed_until = endstream_pos + 9
        yield m.group(1), m.group(2), dict_bytes, raw_stream


def _iter_delimited_blocks(buf: bytes, start_tok: bytes, end_tok: bytes) -> List[bytes]:
    """Extract non-overlapping slices between ``start_tok`` and ``end_tok`` in linear O(N) time."""
    blocks: List[bytes] = []
    pos = 0
    s_len = len(start_tok)
    e_len = len(end_tok)
    while True:
        s_idx = buf.find(start_tok, pos)
        if s_idx == -1:
            break
        e_idx = buf.find(end_tok, s_idx + s_len)
        if e_idx == -1:
            break
        blocks.append(buf[s_idx + s_len : e_idx])
        pos = e_idx + e_len
    return blocks


def _iter_pdf_zero_gen_objects(doc: bytes) -> Iterator[Tuple[int, bytes]]:
    """Yield ``(oid, dict_body)`` for generation-0 PDF objects in linear O(N) time."""
    headers = list(RE_PDF_ZERO_OBJ_HEADER.finditer(doc))
    n_headers = len(headers)
    cached_endobj = -2
    for idx, m in enumerate(headers):
        pos = m.end()
        if cached_endobj != -1 and cached_endobj < pos:
            cached_endobj = _find_pdf_endobj_kw(doc, pos)
        if cached_endobj == -1:
            break
        next_hdr = headers[idx + 1].start() if idx + 1 < n_headers else len(doc)
        obj_end = min(cached_endobj, next_hdr, pos + 65536)
        if obj_end <= pos:
            continue
        try:
            oid = int(m.group(1))
        except ValueError:
            continue
        yield oid, doc[pos:obj_end]


def reconstruct_pdf_text(
    doc: bytes,
    decoded_streams: Dict[int, bytes],
    max_output: int = MAX_DECOMPRESSED_STREAM_SIZE,
    deadline: Optional[float] = None,
) -> bytes:
    """Reconstruct readable UTF-8 text from PDF content streams using /ToUnicode CMaps and literal strings."""
    if max_output <= 0:
        return b""
    obj_cmaps: Dict[int, Dict[Tuple[int, int], str]] = {}
    merged_cmap: Dict[Tuple[int, int], str] = {}

    for oid, sbytes in decoded_streams.items():
        if deadline and time.time() > deadline:
            break
        if b"begincmap" not in sbytes:
            continue
        cm: Dict[Tuple[int, int], str] = {}
        for blk in _iter_delimited_blocks(sbytes, b"beginbfchar", b"endbfchar"):
            for src, dst in re.findall(rb"<([0-9A-Fa-f]+)>\s*<([0-9A-Fa-f]+)>", blk):
                try:
                    ch = "".join(
                        chr(int(dst[i : i + 4], 16)) for i in range(0, len(dst), 4)
                    )
                    key = (len(src), int(src, 16))
                    cm[key] = ch
                    merged_cmap.setdefault(key, ch)
                except Exception:
                    pass
        for blk in _iter_delimited_blocks(sbytes, b"beginbfrange", b"endbfrange"):
            for lo, hi, dst in re.findall(
                rb"<([0-9A-Fa-f]+)>\s*<([0-9A-Fa-f]+)>\s*<([0-9A-Fa-f]+)>", blk
            ):
                try:
                    c_lo, c_hi, u_base = int(lo, 16), int(hi, 16), int(dst, 16)
                    for c in range(c_lo, min(c_hi + 1, c_lo + 256)):
                        ch = chr(u_base + (c - c_lo))
                        key = (len(lo), c)
                        cm[key] = ch
                        merged_cmap.setdefault(key, ch)
                except Exception:
                    pass
        if cm:
            obj_cmaps[oid] = cm

    font_obj_to_cmap: Dict[int, Dict[Tuple[int, int], str]] = {}
    fn_to_cmap: Dict[str, Dict[Tuple[int, int], str]] = {}
    for oid, body in _iter_pdf_zero_gen_objects(doc):
        m_tu = re.search(rb"/ToUnicode\s+(\d+)\s+0\s+R", body)
        if m_tu:
            tu_id = int(m_tu.group(1))
            if tu_id in obj_cmaps:
                font_obj_to_cmap[oid] = obj_cmaps[tu_id]
                m_name = re.search(rb"/Name\s*/(F\d+)\b", body)
                if m_name:
                    fn_to_cmap[m_name.group(1).decode("ascii")] = obj_cmaps[tu_id]

    for m_ref in re.finditer(rb"/(F\d+)\s+(\d+)\s+0\s+R", doc):
        fn = m_ref.group(1).decode("ascii")
        foid = int(m_ref.group(2))
        if foid in font_obj_to_cmap:
            fn_to_cmap[fn] = font_obj_to_cmap[foid]

    lines: List[str] = []
    total_chars = 0
    for sbytes in decoded_streams.values():
        if deadline and time.time() > deadline:
            break
        if total_chars >= max_output:
            break
        if (
            b"BT" not in sbytes
            or b"ET" not in sbytes
            or len(sbytes) > 262144
            or sbytes.startswith((b"%!Font", b"\xff\xd8", b"\x89PNG", b"true\x00", b"\x00\x01\x00\x00"))
        ):
            continue
        cur_font: Optional[str] = None
        stream_parts: List[str] = []
        for blk in _iter_delimited_blocks(sbytes, b"BT", b"ET"):
            if total_chars >= max_output:
                break
            out_chars: List[str] = []
            for tok in re.finditer(rb"/(F\d+)\b|\(([^\)]{0,4096})\)|<([0-9A-Fa-f]{1,4096})>", blk):
                if tok.group(1) is not None:
                    cur_font = tok.group(1).decode("ascii")
                elif tok.group(2) is not None:
                    lit = tok.group(2)
                    lit_clean = re.sub(rb"\\([\(\)\\])", rb"\1", lit)
                    out_chars.append(lit_clean.decode("latin-1", errors="replace"))
                elif tok.group(3) is not None:
                    hx = tok.group(3)
                    cm = fn_to_cmap.get(cur_font or "", merged_cmap)
                    if not cm:
                        continue
                    step = 4 if any(k[0] == 4 for k in cm) else 2
                    for i in range(0, len(hx) - (len(hx) % step), step):
                        code = int(hx[i : i + step], 16)
                        ch = cm.get((step, code)) or merged_cmap.get((step, code), "")
                        out_chars.append(ch)
            line_str = "".join(out_chars).strip()
            if line_str:
                lines.append(line_str)
                stream_parts.append(line_str)
                total_chars += len(line_str) + 1
        if len(stream_parts) > 1 and total_chars < max_output:
            joined_parts = "".join(stream_parts)
            lines.append(joined_parts)
            total_chars += len(joined_parts) + 1

    uris = [
        u.decode("latin-1", errors="replace")
        for u in itertools.islice(
            (m.group(1) for m in re.finditer(rb"/URI\s*\(([^\)]{1,2048})\)", doc)),
            1024,
        )
    ]
    for u in uris:
        if total_chars >= max_output:
            break
        uri_line = f"URI: {u}"
        lines.append(uri_line)
        total_chars += len(uri_line) + 1

    if not lines:
        return b""
    return "\n".join(lines).encode("utf-8", errors="replace")[:max_output]


_RE_UNICODE_TAG_CHAR = re.compile(rb"\xf3\xa0([\x80\x81])([\x80-\xbf])")
_RE_ZERO_WIDTH_OR_BIDI = re.compile(
    rb"(?:\xe2\x80[\x8b-\x8f\xaa-\xae]|\xe2\x81[\xa0-\xa9]|\xef\xbb\xbf|\xf3\xa0[\x84-\x87][\x80-\xbf])+"
)


def _decode_unicode_tag_match(m: re.Match) -> bytes:
    b2 = m.group(1)[0]
    b3 = m.group(2)[0]
    code = (b3 - 0x80) if b2 == 0x80 else (b3 - 0x40)
    if 0x20 <= code <= 0x7E:
        return bytes([code])
    return b""


def normalize_unicode_evasion(data: bytes) -> Optional[bytes]:
    """Decode Unicode Plane 14 Tag characters (U+E0020..U+E007E) to ASCII and strip zero-width/BiDi bytes."""
    if not data or len(data) > 4 * 1024 * 1024:
        return None
    if b"\xf3\xa0" not in data and b"\xe2\x80" not in data and b"\xe2\x81" not in data:
        return None
    norm = _RE_UNICODE_TAG_CHAR.sub(_decode_unicode_tag_match, data)
    norm = _RE_ZERO_WIDTH_OR_BIDI.sub(b"", norm)
    if norm != data and norm:
        return norm
    return None


def get_default_rules_cache_dir() -> Path:
    """Return the user-scoped directory for synced QuickSand signature feeds.

    Respects ``QUICKSAND_RULES_CACHE_DIR`` when set; otherwise uses the platform
    standard local data directory (``%LOCALAPPDATA%\\quicksand\\rules`` on Windows,
    ``$XDG_DATA_HOME/quicksand/rules`` or ``~/.local/share/quicksand/rules`` on POSIX).
    """
    override = (os.environ.get("QUICKSAND_RULES_CACHE_DIR") or "").strip()
    if override:
        return Path(override).expanduser()

    if os.name == "nt":
        local_app_data = (os.environ.get("LOCALAPPDATA") or "").strip()
        if local_app_data:
            return Path(local_app_data) / "quicksand" / "rules"
        return Path.home() / "AppData" / "Local" / "quicksand" / "rules"

    xdg_data = (os.environ.get("XDG_DATA_HOME") or "").strip()
    if xdg_data:
        return Path(xdg_data).expanduser() / "quicksand" / "rules"
    return Path.home() / ".local" / "share" / "quicksand" / "rules"


def _discover_entrypoint_rules_dir() -> Optional[Path]:
    """Discover an optional installed rule-pack wheel (e.g. ``quicksand-rules-pro``).

    A rule-pack package registers a ``quicksand.rules`` entry point whose callable
    returns a directory path containing ``quicksand_{exploits,exe,pdf}.yara``.
    """
    try:
        import importlib.metadata as importlib_metadata
    except ImportError:
        return None

    try:
        eps_all = importlib_metadata.entry_points()
        if hasattr(eps_all, "select"):
            eps = list(eps_all.select(group=RULES_ENTRY_POINT_GROUP))
        elif isinstance(eps_all, dict):
            eps = list(eps_all.get(RULES_ENTRY_POINT_GROUP, ()))
        else:
            eps = [ep for ep in eps_all if getattr(ep, "group", None) == RULES_ENTRY_POINT_GROUP]
    except Exception:
        return None

    for ep in eps:
        try:
            provider = ep.load()
            result = provider() if callable(provider) else provider
            if result:
                candidate_dir = Path(result)
                if candidate_dir.is_dir():
                    return candidate_dir
        except Exception:
            continue
    return None


def _resolve_yara_with_source(
    filename: str,
    rules_dir: Optional[Union[str, Path]] = None,
) -> Tuple[str, str]:
    """Resolve a YARA rule filename and return ``(path, source_label)``.

    Resolution order (never trusts the current working directory):
      1. Explicit ``rules_dir`` argument
      2. ``QUICKSAND_RULES_DIR`` environment variable
      3. Installed ``quicksand.rules`` Python entry-point package (e.g. Pro wheel)
      4. User synced feed directory (``get_default_rules_cache_dir()``)
      5. Bundled rules (PyInstaller ``_MEIPASS``, executable dir, or package module dir)
    """
    if not filename or "/" in filename or "\\" in filename or ".." in filename:
        raise ValueError(f"Invalid YARA rule filename: {filename!r}")

    candidates: List[Tuple[Path, str]] = []

    if rules_dir is not None and str(rules_dir).strip():
        candidates.append((Path(rules_dir).expanduser() / filename, "explicit_dir"))

    env_dir = (os.environ.get("QUICKSAND_RULES_DIR") or "").strip()
    if env_dir:
        candidates.append((Path(env_dir).expanduser() / filename, "env_dir"))

    ep_dir = _discover_entrypoint_rules_dir()
    if ep_dir is not None:
        candidates.append((ep_dir / filename, "entrypoint"))

    try:
        cache_dir = get_default_rules_cache_dir()
        candidates.append((cache_dir / filename, "synced_feed"))
    except Exception:
        pass

    if getattr(sys, "frozen", False):
        # Prefer bundled PyInstaller _MEIPASS rules before exe_dir so untrusted directories
        # next to quicksand.exe (e.g. Downloads/) cannot shadow built-in signatures.
        meipass = getattr(sys, "_MEIPASS", None)
        if meipass:
            meipass_dir = Path(meipass)
            candidates.append((meipass_dir / "quicksand" / filename, "bundled"))
            candidates.append((meipass_dir / filename, "bundled"))
        exe_dir = Path(sys.executable).resolve().parent
        candidates.append((exe_dir / "quicksand" / filename, "bundled"))
        candidates.append((exe_dir / filename, "bundled"))

    try:
        module_dir = Path(__file__).resolve().parent
        candidates.append((module_dir / filename, "bundled"))
    except Exception:
        pass

    for candidate, source in candidates:
        try:
            if candidate.is_file():
                return str(candidate), source
        except OSError:
            continue

    if candidates:
        return str(candidates[-1][0]), candidates[-1][1]
    return filename, "bundled"


def _resolve_default_yara_path(
    filename: str,
    rules_dir: Optional[Union[str, Path]] = None,
) -> str:
    """Resolve YARA rule paths safely without trusting the current working directory."""
    path, _source = _resolve_yara_with_source(filename, rules_dir=rules_dir)
    return path


def _sha256_file(path: Path) -> Optional[str]:
    """Return lowercase hex SHA-256 digest for a file, or ``None`` if unreadable."""
    h = hashlib.sha256()
    try:
        with open(path, "rb") as fh:
            while True:
                chunk = fh.read(65536)
                if not chunk:
                    break
                h.update(chunk)
        return h.hexdigest()
    except OSError:
        return None


def get_rules_info(rules_dir: Optional[Union[str, Path]] = None) -> Dict[str, Any]:
    """Inspect active QuickSand YARA rule files, sources, hashes, and feed manifest metadata."""
    files_info: Dict[str, Any] = {}
    manifest_dirs: List[Path] = []

    for fname in ALLOWED_RULE_FILENAMES:
        resolved_str, source = _resolve_yara_with_source(fname, rules_dir=rules_dir)
        resolved_path = Path(resolved_str)
        exists = resolved_path.is_file()
        size = 0
        mtime: Optional[float] = None
        if exists:
            try:
                st = resolved_path.stat()
                size = st.st_size
                mtime = st.st_mtime
            except OSError:
                pass
            parent_dir = resolved_path.parent
            if parent_dir not in manifest_dirs:
                manifest_dirs.append(parent_dir)

        files_info[fname] = {
            "path": resolved_str,
            "source": source,
            "exists": exists,
            "size": size,
            "mtime": mtime,
            "sha256": _sha256_file(resolved_path) if exists else None,
        }

    for opt_name in OPTIONAL_FEED_RULE_FILENAMES:
        resolved_str, source = _resolve_yara_with_source(opt_name, rules_dir=rules_dir)
        resolved_path = Path(resolved_str)
        if resolved_path.is_file():
            try:
                st = resolved_path.stat()
                size, mtime = st.st_size, st.st_mtime
            except OSError:
                size, mtime = 0, None
            files_info[opt_name] = {
                "path": resolved_str,
                "source": source,
                "exists": True,
                "size": size,
                "mtime": mtime,
                "sha256": _sha256_file(resolved_path),
            }

    manifest_meta: Optional[Dict[str, Any]] = None
    for mdir in manifest_dirs:
        mpath = mdir / "manifest.json"
        if mpath.is_file():
            try:
                raw = mpath.read_text(encoding="utf-8")
                parsed = json.loads(raw)
                if isinstance(parsed, dict):
                    manifest_meta = {
                        "path": str(mpath),
                        "version": parsed.get("version"),
                        "tier": parsed.get("tier"),
                        "built_at": parsed.get("built_at"),
                        "synced_at": parsed.get("synced_at"),
                        "rule_counts": parsed.get("rule_counts"),
                    }
                    break
            except Exception:
                continue

    return {
        "quicksand_version": quicksand.__version__ if "quicksand" in globals() else None,
        "cache_dir": str(get_default_rules_cache_dir()),
        "env_rules_dir": (os.environ.get("QUICKSAND_RULES_DIR") or "").strip() or None,
        "manifest": manifest_meta,
        "files": files_info,
    }


def _validate_feed_url(url: str, *, allow_http_local: bool = True) -> str:
    """Validate feed URL: enforce HTTPS (allowing loopback HTTP only when permitted)."""
    cleaned = (url or "").strip()
    if not cleaned or _RE_CTRL_CHARS.search(cleaned):
        raise ValueError("Invalid feed URL")
    parsed = urllib.parse.urlsplit(cleaned)
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").lower()
    if not parsed.netloc or not host:
        raise ValueError(f"Feed URL is missing a host: {cleaned!r}")
    if parsed.username or parsed.password:
        raise ValueError("Feed URL must not contain embedded credentials")
    if scheme == "https":
        return cleaned
    if allow_http_local and scheme == "http" and host in ("localhost", "127.0.0.1", "::1"):
        return cleaned
    raise ValueError(f"Feed URL must use HTTPS (got {scheme!r})")


class _NoCrossHostAuthRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Strip sensitive auth headers if a server redirects to a different origin."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        new_req = super().redirect_request(req, fp, code, msg, headers, newurl)
        if new_req is None:
            return None
        old_origin = urllib.parse.urlsplit(req.full_url)
        new_origin = urllib.parse.urlsplit(new_req.full_url)
        if (old_origin.scheme.lower(), old_origin.netloc.lower()) != (
            new_origin.scheme.lower(),
            new_origin.netloc.lower(),
        ):
            for hdr in ("Authorization", "X-api-key", "X-API-Key"):
                if new_req.has_header(hdr):
                    new_req.remove_header(hdr)
                if new_req.has_unredirected_header(hdr):
                    new_req.unredirected_hdrs.pop(hdr, None)
        return new_req


def _http_fetch_bounded(
    url: str,
    *,
    headers: Dict[str, str],
    max_bytes: int,
    timeout: int,
    allow_http_local: bool = True,
) -> Tuple[int, Dict[str, str], bytes]:
    """Fetch a URL using stdlib urllib with strict byte caps, TLS verification, and safe redirects."""
    _validate_feed_url(url, allow_http_local=allow_http_local)
    req = urllib.request.Request(url, headers=headers, method="GET")
    ssl_ctx = ssl.create_default_context()
    opener = urllib.request.build_opener(
        _NoCrossHostAuthRedirectHandler(),
        urllib.request.HTTPSHandler(context=ssl_ctx),
    )
    try:
        with opener.open(req, timeout=timeout) as resp:
            status = getattr(resp, "status", 200)
            resp_headers = {k.lower(): v for k, v in resp.headers.items()}
            chunks: List[bytes] = []
            total = 0
            while True:
                chunk = resp.read(65536)
                if not chunk:
                    break
                total += len(chunk)
                if total > max_bytes:
                    raise ValueError(
                        f"Response from {url} exceeded maximum allowed size ({max_bytes} bytes)"
                    )
                chunks.append(chunk)
            return status, resp_headers, b"".join(chunks)
    except urllib.error.HTTPError as exc:
        if exc.code == 304:
            return 304, {k.lower(): v for k, v in exc.headers.items()}, b""
        err_body = ""
        try:
            err_body = exc.read(1024).decode("utf-8", errors="replace").strip()
        except Exception:
            pass
        detail = f": {err_body}" if err_body else ""
        raise RuntimeError(f"Feed request failed with HTTP {exc.code}{detail}") from exc


def update_rules(
    *,
    api_key: Optional[str] = None,
    feed_url: Optional[str] = None,
    target_dir: Optional[Union[str, Path]] = None,
    timeout: int = FEED_REQUEST_TIMEOUT_SEC,
    force: bool = False,
    allow_http_local: bool = True,
) -> Dict[str, Any]:
    """Synchronize QuickSand YARA signatures from a remote feed (e.g. malwaretracker.com Pro).

    Validates HTTPS transport, checks manifest SHA-256 digests, compiles every downloaded
    YARA bundle with ``yara.compile()`` in an isolated staging directory, and atomically
    swaps the rules into ``target_dir`` via ``os.replace()``. If any step fails, existing
    active rules remain completely untouched.

    Args:
        api_key: Pro subscription API key (defaults to ``MALWARETRACKER_API_KEY`` or
            ``QUICKSAND_API_KEY``).
        feed_url: Base feed URL (defaults to ``QUICKSAND_FEED_URL`` or ``DEFAULT_FEED_URL``).
        target_dir: Destination directory (defaults to ``get_default_rules_cache_dir()``).
        timeout: HTTP timeout in seconds per request.
        force: Re-download all rule files even if local version and digests match.
        allow_http_local: Allow ``http://`` strictly for loopback addresses (local dev/tests).

    Returns:
        Dictionary describing the update outcome (``status``, ``updated``, ``version``,
        ``tier``, ``target_dir``, ``files``).
    """
    resolved_url = _validate_feed_url(
        feed_url or os.environ.get("QUICKSAND_FEED_URL") or DEFAULT_FEED_URL,
        allow_http_local=allow_http_local,
    ).rstrip("/")
    resolved_key = (
        api_key
        if api_key is not None
        else (os.environ.get("MALWARETRACKER_API_KEY") or os.environ.get("QUICKSAND_API_KEY") or "")
    ).strip()

    dest_dir = Path(target_dir).expanduser() if target_dir is not None else get_default_rules_cache_dir()
    dest_dir.mkdir(parents=True, exist_ok=True)
    if os.name != "nt":
        try:
            os.chmod(dest_dir, 0o700)
        except OSError:
            pass

    existing_manifest: Dict[str, Any] = {}
    existing_manifest_path = dest_dir / "manifest.json"
    if existing_manifest_path.is_file():
        try:
            parsed_existing = json.loads(existing_manifest_path.read_text(encoding="utf-8"))
            if isinstance(parsed_existing, dict):
                existing_manifest = parsed_existing
        except Exception:
            existing_manifest = {}

    qs_ver = quicksand.__version__ if "quicksand" in globals() else "2.3"
    base_headers: Dict[str, str] = {
        "Accept": "application/json",
        "User-Agent": f"quicksand/{qs_ver}",
    }
    if resolved_key:
        base_headers["Authorization"] = f"Bearer {resolved_key}"
        base_headers["X-API-Key"] = resolved_key

    manifest_headers = dict(base_headers)
    if not force and isinstance(existing_manifest.get("etag"), str) and existing_manifest["etag"]:
        manifest_headers["If-None-Match"] = existing_manifest["etag"]

    manifest_url = f"{resolved_url}/manifest"
    status, resp_headers, raw_manifest = _http_fetch_bounded(
        manifest_url,
        headers=manifest_headers,
        max_bytes=MAX_MANIFEST_BYTES,
        timeout=timeout,
        allow_http_local=allow_http_local,
    )

    if status == 304:
        return {
            "status": "up_to_date",
            "updated": False,
            "version": existing_manifest.get("version"),
            "tier": existing_manifest.get("tier"),
            "target_dir": str(dest_dir),
            "files": {
                fname: str(dest_dir / fname)
                for fname in ALLOWED_RULE_FILENAMES
                if (dest_dir / fname).is_file()
            },
        }

    try:
        manifest = json.loads(raw_manifest.decode("utf-8"))
    except Exception as exc:
        raise ValueError(f"Feed manifest is not valid JSON: {exc}") from exc

    if not isinstance(manifest, dict) or not isinstance(manifest.get("files"), dict):
        raise ValueError("Feed manifest is missing required 'files' mapping")

    manifest_files: Dict[str, Any] = manifest["files"]
    sync_filenames: List[str] = list(ALLOWED_RULE_FILENAMES)
    for opt_name in OPTIONAL_FEED_RULE_FILENAMES:
        if opt_name in manifest_files:
            sync_filenames.append(opt_name)

    for req_name in sync_filenames:
        entry = manifest_files.get(req_name)
        if not isinstance(entry, dict):
            raise ValueError(f"Feed manifest is missing required rule file {req_name!r}")
        expected_sha = str(entry.get("sha256") or "").strip().lower()
        if not _RE_SHA256_HEX.fullmatch(expected_sha):
            raise ValueError(f"Feed manifest has invalid SHA-256 for {req_name!r}")

    # Skip download when local files already match every expected digest
    if not force:
        all_match = True
        for req_name in sync_filenames:
            expected_sha = str(manifest_files[req_name]["sha256"]).strip().lower()
            local_sha = _sha256_file(dest_dir / req_name)
            if local_sha != expected_sha:
                all_match = False
                break
        if all_match:
            return {
                "status": "up_to_date",
                "updated": False,
                "version": manifest.get("version"),
                "tier": manifest.get("tier"),
                "target_dir": str(dest_dir),
                "files": {fname: str(dest_dir / fname) for fname in sync_filenames},
            }

    feed_origin = urllib.parse.urlsplit(resolved_url)
    staging_dir = Path(tempfile.mkdtemp(prefix=".qs_update_", dir=str(dest_dir)))
    try:
        staged_paths: Dict[str, Path] = {}
        downloaded_meta: Dict[str, Dict[str, Any]] = {}

        for fname in sync_filenames:
            entry = manifest_files[fname]
            expected_sha = str(entry["sha256"]).strip().lower()
            entry_url = str(entry.get("url") or "").strip()

            if entry_url:
                if entry_url.startswith(("http://", "https://")):
                    file_url = _validate_feed_url(entry_url, allow_http_local=allow_http_local)
                else:
                    file_url = _validate_feed_url(
                        f"{resolved_url}/{entry_url.lstrip('/')}",
                        allow_http_local=allow_http_local,
                    )
            else:
                file_url = f"{resolved_url}/file/{fname}"

            # Only send customer credentials to the exact same origin as feed_url
            dl_origin = urllib.parse.urlsplit(file_url)
            dl_headers = {"User-Agent": f"quicksand/{qs_ver}"}
            if (
                resolved_key
                and dl_origin.scheme.lower() == feed_origin.scheme.lower()
                and dl_origin.netloc.lower() == feed_origin.netloc.lower()
            ):
                dl_headers["Authorization"] = f"Bearer {resolved_key}"
                dl_headers["X-API-Key"] = resolved_key

            _fstatus, _fheaders, content = _http_fetch_bounded(
                file_url,
                headers=dl_headers,
                max_bytes=MAX_RULE_FILE_BYTES,
                timeout=timeout,
                allow_http_local=allow_http_local,
            )

            actual_sha = hashlib.sha256(content).hexdigest()
            if not hmac.compare_digest(actual_sha, expected_sha):
                raise ValueError(
                    f"SHA-256 mismatch for {fname}: expected {expected_sha}, got {actual_sha}"
                )

            staged_file = staging_dir / fname
            staged_file.write_bytes(content)

            # Validate YARA compilation before replacing active rules
            try:
                yara.compile(filepath=str(staged_file))
            except Exception as exc:
                raise ValueError(f"Downloaded rule file {fname} failed YARA compilation: {exc}") from exc

            staged_paths[fname] = staged_file
            downloaded_meta[fname] = {
                "path": str(dest_dir / fname),
                "sha256": actual_sha,
                "size": len(content),
            }

        # Write manifest to staging first, then atomically swap files into place
        saved_manifest = dict(manifest)
        if resp_headers.get("etag"):
            saved_manifest["etag"] = resp_headers["etag"]
        saved_manifest["synced_at"] = datetime.datetime.now(datetime.timezone.utc).isoformat()
        staged_manifest = staging_dir / "manifest.json"
        staged_manifest.write_text(json.dumps(saved_manifest, indent=2, sort_keys=True), encoding="utf-8")

        for fname, staged_file in staged_paths.items():
            final_path = dest_dir / fname
            os.replace(str(staged_file), str(final_path))
            if os.name != "nt":
                try:
                    os.chmod(final_path, 0o600)
                except OSError:
                    pass

        os.replace(str(staged_manifest), str(existing_manifest_path))
        if os.name != "nt":
            try:
                os.chmod(existing_manifest_path, 0o600)
            except OSError:
                pass

        return {
            "status": "updated",
            "updated": True,
            "version": manifest.get("version"),
            "tier": manifest.get("tier"),
            "built_at": manifest.get("built_at"),
            "target_dir": str(dest_dir),
            "files": downloaded_meta,
        }
    finally:
        shutil.rmtree(str(staging_dir), ignore_errors=True)


# =====================================================================
# Native CybercentreCanada CaRT (.cart) & Encrypted ZIP Parsers
# =====================================================================

_CART_HEADER_SIZE = struct.calcsize(CART_MANDATORY_HEADER_FMT)  # 38 bytes
_CART_FOOTER_SIZE = struct.calcsize(CART_MANDATORY_FOOTER_FMT)  # 28 bytes


def is_cart_file(data: bytes) -> bool:
    """Return True if ``data`` begins with a valid 38-byte CaRT v1 mandatory header."""
    if len(data) < _CART_HEADER_SIZE or data[:4] != CART_MAGIC:
        return False
    try:
        magic, version, reserved, _key, opt_header_len = struct.unpack_from(
            CART_MANDATORY_HEADER_FMT, data, 0
        )
    except struct.error:
        return False
    if magic != CART_MAGIC or version != 1 or reserved != 0:
        return False
    return 0 <= opt_header_len <= min(MAX_CART_META_SIZE, len(data) - _CART_HEADER_SIZE)


def _iter_cart_keys(
    header_key: bytes,
    password: Optional[Union[str, Sequence[str]]],
) -> List[bytes]:
    """Build candidate RC4 keys for unpacking a CaRT container."""
    keys: List[bytes] = []

    def _add(k: bytes) -> None:
        if k and k not in keys:
            keys.append(k)

    def _add_password_variants(pw: str) -> None:
        if not pw:
            return
        pw_utf8 = pw.encode("utf-8")
        _add(pw_utf8)
        if len(pw_utf8) < 16:
            _add(pw_utf8 + b"\x00" * (16 - len(pw_utf8)))
        # Support `cart -k <base64_key>` style keys passed via -p/--password
        try:
            b64_raw = base64.b64decode(pw, validate=True)
            if b64_raw:
                if len(b64_raw) < 16:
                    _add(b64_raw + b"\x00" * (16 - len(b64_raw)))
                _add(b64_raw)
        except Exception:
            pass

    if header_key != b"\x00" * 16:
        _add(header_key)
        if password is not None:
            for pw in _iter_candidate_passwords(password, ()):
                _add_password_variants(pw)
        return keys

    # Custom key mode (mandatory header stores 16 null bytes)
    for pw in _iter_candidate_passwords(password, DEFAULT_ARCHIVE_PASSWORDS):
        _add_password_variants(pw)
    _add(CART_DEFAULT_KEY)
    return keys


def unpack_cart(
    data: bytes,
    password: Optional[Union[str, Sequence[str]]] = None,
    max_output: int = MAX_DECOMPRESSED_STREAM_SIZE,
    deadline: Optional[float] = None,
) -> Tuple[Optional[bytes], Dict[str, Any], Dict[str, Any], str]:
    """Unpack a CybercentreCanada CaRT container in memory with anti-DoS bounds.

    Returns:
        ``(payload, optional_header, optional_footer, status)`` where ``status`` is
        ``"ok"``, ``"encrypted_unreadable"``, or ``"corrupted"``.
    """
    if not is_cart_file(data):
        return None, {}, {}, "corrupted"

    _magic, _ver, _res, header_key, opt_header_len = struct.unpack_from(
        CART_MANDATORY_HEADER_FMT, data, 0
    )
    opt_header_crypt = data[_CART_HEADER_SIZE : _CART_HEADER_SIZE + opt_header_len]
    data_start = _CART_HEADER_SIZE + opt_header_len

    has_valid_footer = False
    opt_footer_crypt = b""
    data_end = len(data)
    if len(data) >= data_start + _CART_FOOTER_SIZE:
        footer_off = len(data) - _CART_FOOTER_SIZE
        t_magic, t_res, opt_footer_pos, opt_footer_len = struct.unpack_from(
            CART_MANDATORY_FOOTER_FMT, data, footer_off
        )
        if (
            t_magic == TRAC_MAGIC
            and t_res == 0
            and opt_footer_len <= MAX_CART_META_SIZE
            and data_start <= opt_footer_pos == footer_off - opt_footer_len
        ):
            has_valid_footer = True
            data_end = opt_footer_pos
            if opt_footer_len > 0:
                opt_footer_crypt = data[opt_footer_pos:footer_off]

    candidate_keys = _iter_cart_keys(header_key, password)
    custom_key_mode = header_key == b"\x00" * 16

    for arc4_key in candidate_keys:
        if deadline and time.time() > deadline:
            break

        opt_header: Dict[str, Any] = {}
        if opt_header_len > 0:
            try:
                dec_hdr = _rc4(arc4_key, opt_header_crypt)
                parsed_hdr = json.loads(dec_hdr.decode("utf-8"))
                if not isinstance(parsed_hdr, dict):
                    continue
                opt_header = parsed_hdr
            except Exception:
                continue

        opt_footer: Dict[str, Any] = {}
        if has_valid_footer and opt_footer_crypt:
            try:
                dec_ftr = _rc4(arc4_key, opt_footer_crypt)
                parsed_ftr = json.loads(dec_ftr.decode("utf-8"))
                if not isinstance(parsed_ftr, dict):
                    continue
                opt_footer = parsed_ftr
            except Exception:
                continue

        # Stream-decrypt RC4 + zlib decompress in 64 KB chunks within max_output budget
        s = _rc4_init(arc4_key)
        rc4_i = 0
        rc4_j = 0
        dobj = zlib.decompressobj()
        out = bytearray()
        decompress_ok = True
        for offset in range(data_start, data_end, 65536):
            if deadline and time.time() > deadline:
                break
            rem = max_output - len(out)
            if rem <= 0:
                break
            crypt_chunk = data[offset : min(data_end, offset + 65536)]
            zchunk, rc4_i, rc4_j = _rc4_crypt_stateful(s, rc4_i, rc4_j, crypt_chunk)
            try:
                dec_chunk = dobj.decompress(zchunk, rem)
            except zlib.error:
                decompress_ok = False
                break
            if dec_chunk:
                out.extend(dec_chunk)
            if dobj.eof or len(out) >= max_output:
                break

        if not decompress_ok:
            continue

        rem = max_output - len(out)
        if rem > 0 and not dobj.eof and not dobj.unconsumed_tail:
            try:
                tail_flush = dobj.flush(min(rem, 4096))
                out.extend(tail_flush[:rem])
            except zlib.error:
                continue

        # If neither optional header nor footer validated the key, require clean zlib stream completion or output
        if custom_key_mode and not opt_header and not opt_footer:
            if not dobj.eof and len(out) < max_output:
                continue

        # Recover footer from trailing unused bytes if mandatory footer wasn't pre-parsed
        if not has_valid_footer and dobj.unused_data and len(dobj.unused_data) >= _CART_FOOTER_SIZE:
            pass

        was_truncated = len(out) >= max_output and (bool(dobj.unconsumed_tail) or not dobj.eof)
        return bytes(out), opt_header, opt_footer, ("ok_truncated" if was_truncated else "ok")

    if custom_key_mode:
        return None, {}, {}, "encrypted_unreadable"
    return None, {}, {}, "corrupted"


def _parse_winzip_aes_extra(extra: bytes) -> Optional[Tuple[int, int, int]]:
    """Parse WinZip AES extra field ``0x9901`` -> ``(ae_version, strength, actual_compress_type)``."""
    pos = 0
    n = len(extra)
    while pos + 4 <= n:
        ext_id, ext_len = struct.unpack_from("<HH", extra, pos)
        pos += 4
        if pos + ext_len > n:
            break
        if ext_id == 0x9901 and ext_len >= 7:
            ae_ver, vendor, strength, actual_method = struct.unpack_from("<H2sBH", extra, pos)
            if vendor == b"AE" and ae_ver in (1, 2) and strength in (1, 2, 3):
                return ae_ver, strength, actual_method
        pos += ext_len
    return None


def _encode_zip_password_variants(pw: str) -> List[bytes]:
    """Encode a password string to candidate byte encodings for ZIP decryption."""
    utf8_b = pw.encode("utf-8")
    variants = [utf8_b]
    if not pw.isascii():
        for enc in ("cp437", "latin-1"):
            try:
                alt = pw.encode(enc)
                if alt not in variants:
                    variants.append(alt)
            except UnicodeEncodeError:
                pass
    return variants


def _extract_winzip_aes_entry(
    doc: bytes,
    zinfo: zipfile.ZipInfo,
    passwords: Sequence[str],
    budget: int,
    deadline: Optional[float] = None,
) -> Tuple[Optional[bytes], Optional[str], str]:
    """Decrypt and decompress a WinZip AE-1/AE-2 (method 99) encrypted ZIP entry."""
    lh_off = zinfo.header_offset
    if lh_off < 0 or lh_off + 30 > len(doc) or doc[lh_off : lh_off + 4] != ZIP_MAGIC:
        return None, None, "corrupted"

    fname_len, local_extra_len = struct.unpack_from("<HH", doc, lh_off + 26)
    extra_start = lh_off + 30 + fname_len
    data_start = extra_start + local_extra_len
    data_end = data_start + zinfo.compress_size
    if data_end > len(doc) or extra_start > len(doc):
        return None, None, "corrupted"

    ae_meta = _parse_winzip_aes_extra(zinfo.extra)
    if ae_meta is None:
        ae_meta = _parse_winzip_aes_extra(doc[extra_start:data_start])
    if ae_meta is None:
        return None, None, "corrupted"

    ae_version, strength, actual_method = ae_meta
    salt_len = {1: 8, 2: 12, 3: 16}[strength]
    key_len = {1: 16, 2: 24, 3: 32}[strength]
    overhead = salt_len + 2 + 10
    if zinfo.compress_size < overhead:
        return None, None, "corrupted"

    raw_entry = doc[data_start:data_end]
    salt = raw_entry[:salt_len]
    pwd_verify = raw_entry[salt_len : salt_len + 2]
    ciphertext = raw_entry[salt_len + 2 : len(raw_entry) - 10]
    expected_mac = raw_entry[len(raw_entry) - 10 :]

    for pw in passwords:
        if deadline and time.time() > deadline:
            return None, None, "timeout"
        for pw_bytes in _encode_zip_password_variants(pw):
            dk = hashlib.pbkdf2_hmac("sha1", pw_bytes, salt, 1000, 2 * key_len + 2)
            if dk[2 * key_len : 2 * key_len + 2] != pwd_verify:
                continue
            aes_key = dk[:key_len]
            auth_key = dk[key_len : 2 * key_len]
            calc_mac = hmac.new(auth_key, ciphertext, hashlib.sha1).digest()[:10]
            if not hmac.compare_digest(calc_mac, expected_mac):
                continue

            max_ct = len(ciphertext) if _HAS_CRYPTOGRAPHY else min(len(ciphertext), MAX_PURE_PYTHON_AES_BYTES)
            ct_bounded = ciphertext[:max_ct]

            if actual_method == 0:  # ZIP_STORED
                pt = _aes_ctr_le_crypt(
                    aes_key,
                    ct_bounded[: min(len(ct_bounded), budget)],
                    start_counter=1,
                    deadline=deadline,
                )
                if pt is None:
                    return None, None, "timeout"
                if ae_version == 1 and len(pt) == zinfo.file_size == len(ciphertext):
                    if (zlib.crc32(pt) & 0xFFFFFFFF) != zinfo.CRC:
                        return None, None, "corrupted"
                return pt, pw, "ok"

            if actual_method in (8, 12):  # ZIP_DEFLATED or ZIP_BZIP2
                dobj: Any = (
                    zlib.decompressobj(-zlib.MAX_WBITS)
                    if actual_method == 8
                    else bz2.BZ2Decompressor()
                )
                out = bytearray()
                ctr = 1
                chunk_sz = 65536
                for offset in range(0, len(ct_bounded), chunk_sz):
                    rem = budget - len(out)
                    if rem <= 0:
                        break
                    ct_chunk = ct_bounded[offset : offset + chunk_sz]
                    pt_chunk = _aes_ctr_le_crypt(aes_key, ct_chunk, start_counter=ctr, deadline=deadline)
                    if pt_chunk is None:
                        return None, None, "timeout"
                    ctr += (len(ct_chunk) + 15) // 16
                    try:
                        dec = (
                            dobj.decompress(pt_chunk, rem)
                            if actual_method == 8
                            else dobj.decompress(pt_chunk, max_length=rem)
                        )
                    except Exception:
                        return None, None, "corrupted"
                    if dec:
                        out.extend(dec)
                    if getattr(dobj, "eof", False) or len(out) >= budget:
                        break
                if actual_method == 8 and len(out) < budget and not dobj.eof and not dobj.unconsumed_tail:
                    try:
                        rem_flush = budget - len(out)
                        out.extend(dobj.flush(min(rem_flush, 4096))[:rem_flush])
                    except Exception:
                        pass
                res_bytes = bytes(out[:budget])
                if (
                    ae_version == 1
                    and len(ct_bounded) == len(ciphertext)
                    and len(res_bytes) == zinfo.file_size
                    and zinfo.file_size < budget
                ):
                    if (zlib.crc32(res_bytes) & 0xFFFFFFFF) != zinfo.CRC:
                        return None, None, "corrupted"
                return res_bytes, pw, "ok"

            return None, None, "unsupported_method"

    return None, None, "encrypted_unreadable"


def _extract_zipcrypto_entry(
    myzipfile: zipfile.ZipFile,
    zinfo: zipfile.ZipInfo,
    passwords: Sequence[str],
    budget: int,
    deadline: Optional[float] = None,
) -> Tuple[Optional[bytes], Optional[str], str]:
    """Decrypt and decompress a legacy PKWARE ZipCrypto encrypted ZIP entry."""
    for pw in passwords:
        if deadline and time.time() > deadline:
            return None, None, "timeout"
        for pw_bytes in _encode_zip_password_variants(pw):
            try:
                with myzipfile.open(zinfo, pwd=pw_bytes) as zf:
                    if zinfo.file_size <= budget:
                        # Reading 1 byte past file_size reaches EOF so zipfile validates full 32-bit CRC-32
                        data = zf.read(budget + 1)[:budget]
                    else:
                        data = zf.read(budget)
                return data, pw, "ok"
            except NotImplementedError:
                return None, None, "unsupported_method"
            except (RuntimeError, zipfile.BadZipFile, zlib.error, EOFError):
                continue
            except Exception:
                continue
    return None, None, "encrypted_unreadable"


def _is_safe_zip_lzma_entry(
    doc: bytes,
    zinfo: zipfile.ZipInfo,
    max_dict_size: int = MAX_DECOMPRESSED_STREAM_SIZE,
) -> bool:
    """Validate PKWARE APPNOTE §5.8.8 LZMA (method 14) header dictionary size before opening."""
    if zinfo.compress_type != 14:
        return True
    lh_off = zinfo.header_offset
    if lh_off < 0 or lh_off + 30 > len(doc) or doc[lh_off : lh_off + 4] != ZIP_MAGIC:
        return False
    fname_len, local_extra_len = struct.unpack_from("<HH", doc, lh_off + 26)
    data_start = lh_off + 30 + fname_len + local_extra_len
    if data_start + 9 > len(doc) or zinfo.compress_size < 9:
        return False
    _ver_maj, _ver_min, props_size = struct.unpack_from("<BBH", doc, data_start)
    if props_size != 5:
        return False
    _lclppb, dict_size = struct.unpack_from("<BI", doc, data_start + 4)
    return 0 < dict_size <= max_dict_size


def _inspect_cab_container(
    doc: bytes,
    max_output: int = MAX_DECOMPRESSED_STREAM_SIZE,
    deadline: Optional[float] = None,
) -> Tuple[List[str], List[Tuple[str, bytes]], bool]:
    """Parse MS Cabinet ([MS-CAB]) directory metadata and extract bounded NONE/MSZIP entries.

    Returns:
        ``(filenames, extracted_files, budget_exceeded)``
    """
    if len(doc) < 36 or doc[:8] != CAB_MAGIC:
        return [], [], False
    try:
        (
            _cb_cab,
            _res2,
            coff_files,
            _res3,
            _vmin,
            _vmaj,
            c_folders,
            c_files,
            flags,
            _set_id,
            _i_cab,
        ) = struct.unpack_from("<IIIIBBHHHHH", doc, 8)
    except struct.error:
        return [], [], False

    cb_cfheader = 0
    cb_cffolder = 0
    cb_cfdata = 0
    hdr_pos = 36
    if flags & 0x0004:  # cfhdrRESERVE_PRESENT
        if hdr_pos + 4 > len(doc):
            return [], [], False
        cb_cfheader, cb_cffolder, cb_cfdata = struct.unpack_from("<HBB", doc, hdr_pos)
        hdr_pos += 4 + cb_cfheader
    if flags & 0x0001:  # cfhdrPREV_CABINET (szCabinetPrev + szDiskPrev)
        for _ in range(2):
            end = doc.find(b"\x00", hdr_pos)
            if end == -1:
                return [], [], False
            hdr_pos = end + 1
    if flags & 0x0002:  # cfhdrNEXT_CABINET (szCabinetNext + szDiskNext)
        for _ in range(2):
            end = doc.find(b"\x00", hdr_pos)
            if end == -1:
                return [], [], False
            hdr_pos = end + 1

    folders: List[Tuple[int, int, int]] = []
    folder_stride = 8 + cb_cffolder
    for _ in range(min(c_folders, 64)):
        if hdr_pos + folder_stride > len(doc):
            break
        coff_cab_start, c_cfdata, type_compress = struct.unpack_from("<IHH", doc, hdr_pos)
        folders.append((coff_cab_start, c_cfdata, type_compress))
        hdr_pos += folder_stride

    filenames: List[str] = []
    file_specs: List[Tuple[str, int, int, int]] = []
    pos = coff_files
    declared_total = 0
    budget_exceeded = False
    for _ in range(min(c_files, MAX_ARCHIVE_ENTRIES)):
        if pos + 16 > len(doc):
            break
        cb_file, uoff_start, i_folder, _date, _time, attribs = struct.unpack_from("<IIHHHH", doc, pos)
        pos += 16
        name_end = doc.find(b"\x00", pos)
        if name_end == -1 or name_end - pos > 1024:
            break
        raw_name = doc[pos:name_end]
        pos = name_end + 1
        fname = raw_name.decode("utf-8" if (attribs & 0x0080) else "latin-1", errors="replace")
        filenames.append(fname)
        declared_total += cb_file
        if declared_total > max_output:
            budget_exceeded = True
        file_specs.append((fname, cb_file, uoff_start, i_folder))

    if c_files > MAX_ARCHIVE_ENTRIES:
        budget_exceeded = True

    extracted: List[Tuple[str, bytes]] = []
    rem_budget = min(max_output, MAX_DECOMPRESSED_STREAM_SIZE)
    if rem_budget <= 0 or not folders or not file_specs:
        return filenames, extracted, budget_exceeded

    folder_buffers: Dict[int, bytes] = {}
    for f_idx, (coff_data, c_cfdata, type_comp) in enumerate(folders):
        if rem_budget <= 0 or (deadline and time.time() > deadline):
            budget_exceeded = True
            break
        comp_kind = type_comp & 0x000F
        if comp_kind not in (0, 1):  # Only TCOMP_TYPE_NONE (0) and TCOMP_TYPE_MSZIP (1)
            continue
        d_pos = coff_data
        folder_out = bytearray()
        prev_window = b""
        for _ in range(min(c_cfdata, 4096)):
            if d_pos + 8 + cb_cfdata > len(doc):
                break
            if deadline and time.time() > deadline:
                budget_exceeded = True
                break
            _csum, cb_data, cb_uncomp = struct.unpack_from("<IHH", doc, d_pos)
            d_pos += 8 + cb_cfdata
            if d_pos + cb_data > len(doc):
                break
            block = doc[d_pos : d_pos + cb_data]
            d_pos += cb_data
            allow = rem_budget - len(folder_out)
            if allow <= 0:
                budget_exceeded = True
                break
            if comp_kind == 0:
                take = block[: min(len(block), allow)]
                if len(block) > allow:
                    budget_exceeded = True
                folder_out.extend(take)
            else:
                if len(block) < 2 or block[:2] != b"CK":
                    break
                try:
                    dobj = zlib.decompressobj(-zlib.MAX_WBITS, prev_window[-32768:])
                    dec = dobj.decompress(block[2:], min(allow, max(cb_uncomp, 32768)))
                    if len(dec) > allow:
                        dec = dec[:allow]
                        budget_exceeded = True
                    elif dobj.unconsumed_tail:
                        budget_exceeded = True
                    folder_out.extend(dec)
                    prev_window = (prev_window + dec)[-32768:]
                except Exception:
                    break
        if folder_out:
            folder_buffers[f_idx] = bytes(folder_out)
            rem_budget -= len(folder_out)

    for fname, cb_file, uoff_start, i_folder in file_specs:
        fbuf = folder_buffers.get(i_folder)
        if not fbuf or uoff_start >= len(fbuf):
            continue
        slice_end = min(len(fbuf), uoff_start + cb_file)
        if uoff_start + cb_file > len(fbuf):
            budget_exceeded = True
        payload = fbuf[uoff_start:slice_end]
        if payload:
            extracted.append((fname, payload))

    return filenames, extracted, budget_exceeded


_HIGH_PRIORITY_ZIP_EXTS = (
    ".rels",
    ".vba",
    ".vbs",
    ".vbe",
    ".js",
    ".jse",
    ".wsf",
    ".wsh",
    ".hta",
    ".ps1",
    ".bat",
    ".cmd",
    ".exe",
    ".dll",
    ".scr",
    ".cpl",
    ".msi",
    ".lnk",
    ".inf",
    ".url",
    ".scf",
    ".library-ms",
    ".searchconnector-ms",
    ".one",
    ".pdf",
    ".rtf",
    ".doc",
    ".xls",
    ".ppt",
    ".cart",
)

_HIGH_PRIORITY_ZIP_TOKENS = (
    "[content_types].xml",
    "vbaproject",
    "macrosheets",
    "activex",
    "embeddings/",
    "oleobject",
    "customui",
    "external",
)

_MEDIUM_PRIORITY_ZIP_EXTS = (
    ".xml",
    ".vml",
    ".htm",
    ".html",
    ".mht",
    ".mhtml",
    ".svg",
    ".xdp",
    ".xsl",
    ".xslt",
)


def _inspect_lnk_container(doc: bytes) -> Optional[bytes]:
    """Safely parse MS-SHLLINK (.lnk) header, IDList paths, and StringData into a scannable summary.

    Detects structural anomalies used in CVE-2025-9491 (whitespace-padded CLI UI spoofing)
    and CVE-2024-38217 (non-canonical trailing space/dot or relative IDList paths bypassing MotW).
    """
    if len(doc) < 76 or doc[:20] != LNK_MAGIC:
        return None
    flags, _file_attrs = struct.unpack_from("<II", doc, 20)
    is_unicode = bool(flags & 0x80)
    force_no_linkinfo = bool(flags & 0x100)
    has_idlist = bool(flags & 0x01)
    has_linkinfo = bool(flags & 0x02)

    lines: List[str] = [f"LNK_FLAGS: 0x{flags:08x}"]
    pos = 76
    n = len(doc)

    # Walk LinkTargetIDList entries for non-canonical file/directory names (CVE-2024-38217)
    if has_idlist and pos + 2 <= n:
        idlist_size = struct.unpack_from("<H", doc, pos)[0]
        pos += 2
        idlist_end = min(n, pos + idlist_size)
        cur = pos
        items_seen = 0
        while cur + 2 <= idlist_end and items_seen < MAX_LNK_IDLIST_ITEMS:
            item_sz = struct.unpack_from("<H", doc, cur)[0]
            if item_sz < 2 or cur + item_sz > idlist_end:
                break
            item = doc[cur + 2 : cur + item_sz]
            items_seen += 1
            cur += item_sz
            # File/directory ItemIDs: 0x31/0x32 store ANSI short name at offset 12;
            # 0x35/0x36 store UTF-16LE name at offset 12; all may carry a BEEF0004 UTF-16LE extension block.
            if len(item) >= 14 and item[0] in (0x31, 0x32, 0x35, 0x36):
                if item[0] in (0x35, 0x36):
                    end_u16 = 12
                    while end_u16 + 1 < len(item):
                        if item[end_u16] == 0 and item[end_u16 + 1] == 0:
                            break
                        end_u16 += 2
                    short_name = item[12:end_u16].decode("utf-16-le", errors="ignore")
                else:
                    nul = item.find(b"\x00", 12)
                    short_name = (
                        item[12:nul].decode("latin1", errors="ignore")
                        if (nul != -1 and nul > 12)
                        else ""
                    )
                if short_name:
                    lines.append(f"LNK_IDLIST_ITEM: {short_name}")
                    if short_name.endswith((" ", ".")) or short_name in (".", ".."):
                        lines.append(f"LNK_IDLIST_NONCANONICAL: {short_name}")

                beef_idx = item.find(b"\x04\x00\xef\xbe")
                if beef_idx >= 4:
                    ext_start = beef_idx - 4
                    ext_size, ext_ver = struct.unpack_from("<HH", item, ext_start)
                    hdr_len = (
                        46 if ext_ver >= 9 else (42 if ext_ver == 8 else (38 if ext_ver == 7 else (20 if ext_ver == 3 else 0)))
                    )
                    if hdr_len and ext_size >= hdr_len + 4 and ext_start + hdr_len < len(item):
                        name_start = ext_start + hdr_len
                        name_limit = min(len(item), ext_start + ext_size)
                        end_u16 = name_start
                        while end_u16 + 1 < name_limit:
                            if item[end_u16] == 0 and item[end_u16 + 1] == 0:
                                break
                            end_u16 += 2
                        long_name = item[name_start:end_u16].decode("utf-16-le", errors="ignore")
                        if long_name and (long_name.endswith((" ", ".")) or long_name in (".", "..")):
                            lines.append(f"LNK_IDLIST_NONCANONICAL: {long_name}")
        pos = idlist_end

    # Parse LinkInfo (if present)
    if has_linkinfo and pos + 4 <= n:
        li_size = struct.unpack_from("<I", doc, pos)[0]
        if li_size >= 4 and pos + li_size <= n:
            if force_no_linkinfo:
                lines.append("LNK_ANOMALY: ForceNoLinkInfo_with_LinkInfo")
            pos += li_size
        else:
            pos = n
    elif force_no_linkinfo and has_idlist:
        lines.append("LNK_FLAG_FORCE_NO_LINKINFO: true")

    # Parse StringData sections in strict MS-SHLLINK order
    string_fields = (
        (0x04, "NAME"),
        (0x08, "RELPATH"),
        (0x10, "WORKDIR"),
        (0x20, "ARGS"),
        (0x40, "ICON"),
    )
    for bit, field_name in string_fields:
        if not (flags & bit):
            continue
        if pos + 2 > n:
            break
        char_count = struct.unpack_from("<H", doc, pos)[0]
        pos += 2
        full_byte_len = char_count * (2 if is_unicode else 1)
        read_len = min(full_byte_len, n - pos, 65536)
        raw_val = doc[pos : pos + read_len]
        pos = min(n, pos + full_byte_len)
        text_val = raw_val.decode("utf-16-le" if is_unicode else "latin1", errors="ignore")
        if field_name == "ARGS":
            ws_chars = " \t\r\n\x0b\x0c"
            lead_ws = len(text_val) - len(text_val.lstrip(ws_chars))
            max_ws_run = max((len(m.group(0)) for m in re.finditer(r"[ \t\r\n\x0b\x0c]+", text_val)), default=0)
            lines.append(f"LNK_ARGS_LEN: {len(text_val)} LNK_ARGS_LEAD_WS: {lead_ws} LNK_ARGS_MAX_WS: {max_ws_run}")
            if (lead_ws >= 40 or max_ws_run >= 80) and text_val.strip():
                lines.append("LNK_ARGS_WHITESPACE_SPOOF: true")
            if text_val.strip():
                lines.append(f"LNK_ARGS: {text_val.strip()[:4096]}")
        elif text_val:
            lines.append(f"LNK_{field_name}: {text_val[:512]}")
            if field_name == "RELPATH" and (
                text_val.endswith((" ", ".")) or " \\" in text_val or "/" in text_val
            ):
                lines.append(f"LNK_RELPATH_NONCANONICAL: {text_val[:256]}")

    if len(lines) <= 1:
        return None
    return ("\n".join(lines) + "\n").encode("utf-8", errors="replace")


def _zip_entry_priority(zinfo: zipfile.ZipInfo) -> Tuple[int, int]:
    """Order ZIP/OpenXML entries so active content, symlinks & metadata scan before large decoy padding."""
    low_name = zinfo.filename.lower()
    fsize = max(0, int(getattr(zinfo, "file_size", 0) or 0))
    is_symlink = ((zinfo.external_attr >> 16) & 0o170000) == 0o120000
    if is_symlink or low_name.endswith(_HIGH_PRIORITY_ZIP_EXTS) or any(tok in low_name for tok in _HIGH_PRIORITY_ZIP_TOKENS):
        return (0, min(fsize, 4 * 1024 * 1024))
    if low_name.endswith(_MEDIUM_PRIORITY_ZIP_EXTS):
        return (1, fsize)
    if fsize <= 262144:
        return (2, fsize)
    return (3, fsize)


# =====================================================================
# Main QuickSand Class
# =====================================================================

class quicksand:
    """Analyze documents and PDFs for exploits, active content, and embedded executables.

    Attributes:
        results (Dict[str, Any]): Dictionary populated during analysis containing
            file hashes, detected format, risk rating, score, structural hashes,
            per-stream YARA rule matches, and (when ``capture=True``) extracted
            stream bytes.
        structure (str): Comma-delimited representation of the document's nested
            container and stream hierarchy.
        capture (bool): Whether extracted binary streams are stored in
            ``results["streams"]``.
        strings (bool): Whether matched YARA string offsets and previews are
            included in rule hit entries.
        debug (bool): Whether timestamped debug messages are printed to stdout.
        timeout (int): Maximum analysis duration in seconds (``0`` for unlimited).
        password (Optional[str]): Optional password for decrypting protected
            Office documents.

    Example:
        >>> from quicksand import quicksand
        >>> qs = quicksand("suspicious.doc", capture=True, strings=True)
        >>> qs.process()
        >>> print(qs.results["risk"], qs.results["score"])
    """

    __version__ = "2.3.5"
    __author__ = "tylabs.com"
    __copyright__ = "Copyright 2026, @tylabs"
    __license__ = "MIT"

    _yara_cache: Dict[Tuple[str, float], Any] = {}

    _initial_exploityara = _resolve_default_yara_path("quicksand_exploits.yara")
    _initial_execyara = _resolve_default_yara_path("quicksand_exe.yara")
    _initial_pdfyara = _resolve_default_yara_path("quicksand_pdf.yara")

    exploityara = _initial_exploityara
    execyara = _initial_execyara
    pdfyara = _initial_pdfyara

    @classmethod
    def _compile_yara_cached(cls, filepath: str) -> Any:
        """Compile a YARA rule file with in-memory caching keyed by ``(filepath, mtime)``.

        Args:
            filepath: Path to the ``.yara`` source file on disk.

        Returns:
            Compiled ``yara.Rules`` object.
        """
        try:
            mtime = os.path.getmtime(filepath)
        except OSError:
            mtime = 0.0
        cache_key = (filepath, mtime)
        compiled = cls._yara_cache.get(cache_key)
        if compiled is None:
            compiled = yara.compile(filepath=filepath)
            cls._yara_cache[cache_key] = compiled
        return compiled

    def msg(self, message: Any) -> None:
        """Print a timestamped debug message to stdout when ``debug=True``.

        Args:
            message: Diagnostic message or object to log.
        """
        if self.debug:
            print(f"{time.time()}: {message}")

    def readFile(self, filename: Union[str, Path]) -> bytes:
        """Read a file from disk and return its raw bytes.

        Args:
            filename: Filesystem path to read.

        Returns:
            Raw file contents as ``bytes``, or ``b""`` if the file cannot be read.
        """
        try:
            with open(filename, "rb") as f:
                return f.read()
        except Exception:
            self.msg("ERROR: file not found")
            return b""

    @staticmethod
    def readDir(
        directory: Union[str, Path],
        capture: bool = False,
        strings: bool = True,
        debug: bool = False,
        timeout: int = 0,
        exploityara: Optional[str] = None,
        execyara: Optional[str] = None,
        pdfyara: Optional[str] = None,
        rules_dir: Optional[Union[str, Path]] = None,
        extrayara: Optional[Union[str, Path, Sequence[Union[str, Path]]]] = None,
        aiyara: Optional[Union[str, Path]] = None,
        enable_ai: Optional[bool] = None,
        password: Optional[Union[str, Sequence[str]]] = None,
        max_total_bytes: int = MAX_TOTAL_EXTRACTED_BYTES,
        max_captured_bytes: int = MAX_CAPTURED_BYTES,
    ) -> Dict[str, Dict[str, Any]]:
        """Analyze all regular files in a directory (non-recursive).

        Args:
            directory: Path to the directory containing documents to scan.
            capture: If ``True``, store extracted streams in ``results["streams"]``.
            strings: If ``True``, include matched YARA string offsets and previews.
            debug: If ``True``, print diagnostic trace output to stdout.
            timeout: Per-file processing timeout in seconds (``0`` for unlimited).
            exploityara: Optional path to a custom exploit YARA rules file.
            execyara: Optional path to a custom executable YARA rules file.
            pdfyara: Optional path to a custom PDF YARA rules file.
            rules_dir: Optional directory containing ``quicksand_{exploits,exe,pdf}.yara``.
            extrayara: Optional path (or sequence of paths) to additional YARA rule file(s)
                scanned across every extracted stream.
            aiyara: Optional explicit path to ``quicksand_ai_safety.yara`` (implies ``enable_ai=True``).
            enable_ai: If ``True`` (or ``QUICKSAND_ENABLE_AI=1``), automatically load and scan
                ``quicksand_ai_safety.yara`` from ``rules_dir`` / Pro feed if present.
            password: Optional password (or sequence of passwords) for decrypting
                protected Office documents, ZIP archives, and custom-key CaRT files.
            max_total_bytes: Cumulative extracted byte budget per file (``0`` for unlimited).
            max_captured_bytes: Cumulative captured stream byte budget per file (``0`` for unlimited).

        Returns:
            Dictionary mapping each file's path string to its ``qs.results`` dictionary.
        """
        out: Dict[str, Dict[str, Any]] = {}
        try:
            dir_path = Path(directory)
            for file_path in sorted(dir_path.iterdir()):
                if not file_path.is_symlink() and file_path.is_file():
                    q = quicksand(
                        str(file_path),
                        capture=capture,
                        strings=strings,
                        debug=debug,
                        timeout=timeout,
                        exploityara=exploityara,
                        execyara=execyara,
                        pdfyara=pdfyara,
                        rules_dir=rules_dir,
                        extrayara=extrayara,
                        aiyara=aiyara,
                        enable_ai=enable_ai,
                        password=password,
                        max_total_bytes=max_total_bytes,
                        max_captured_bytes=max_captured_bytes,
                    )
                    q.process()
                    out[str(file_path)] = q.results
        except Exception as e:
            print(f"Error processing directory {directory}: {e}")
        return out

    def mapStructure(self, parent: Any, loc: Any) -> None:
        """Legacy hook retained for backwards compatibility."""
        return None

    def __init__(
        self,
        data: Union[str, Path, bytes],
        capture: bool = False,
        strings: bool = True,
        debug: bool = False,
        timeout: int = 0,
        exploityara: Optional[str] = None,
        execyara: Optional[str] = None,
        pdfyara: Optional[str] = None,
        rules_dir: Optional[Union[str, Path]] = None,
        extrayara: Optional[Union[str, Path, Sequence[Union[str, Path]]]] = None,
        aiyara: Optional[Union[str, Path]] = None,
        enable_ai: Optional[bool] = None,
        password: Optional[Union[str, Sequence[str]]] = None,
        max_total_bytes: int = MAX_TOTAL_EXTRACTED_BYTES,
        max_captured_bytes: int = MAX_CAPTURED_BYTES,
    ):
        """Initialize a QuickSand document analyzer instance.

        Args:
            data: File path (``str`` or ``Path``) or raw document ``bytes`` to analyze.
            capture: If ``True``, store decoded stream bytes in ``results["streams"]``.
            strings: If ``True``, record matched YARA string offsets and previews.
            debug: If ``True``, print verbose debug messages during analysis.
            timeout: Maximum time in seconds allowed for ``process()`` (``0`` = no limit).
            exploityara: Optional override path for ``quicksand_exploits.yara``.
            execyara: Optional override path for ``quicksand_exe.yara``.
            pdfyara: Optional override path for ``quicksand_pdf.yara``.
            rules_dir: Optional directory containing ``quicksand_{exploits,exe,pdf}.yara``
                (overrides ``QUICKSAND_RULES_DIR``, installed rule packs, and synced feeds).
            extrayara: Optional path (or sequence of paths) to additional YARA rule file(s)
                scanned automatically across all extracted streams (also reads ``QUICKSAND_EXTRA_RULES``).
            aiyara: Optional explicit path to ``quicksand_ai_safety.yara`` (implies ``enable_ai=True``).
            enable_ai: If ``True`` (or ``QUICKSAND_ENABLE_AI=1``), resolve and scan
                ``quicksand_ai_safety.yara`` from ``rules_dir`` / synced Pro feed if present.
            password: Optional password (or sequence of passwords) to try when decrypting
                encrypted Office files, ZIP archives, and custom-key CaRT containers.
            max_total_bytes: Cumulative extracted byte budget across nested streams (``0`` = no limit).
            max_captured_bytes: Maximum total bytes retained in ``results["streams"]`` (``0`` = no limit).
        """
        self.results: Dict[str, Any] = {"results": {}}
        self.structure = ""
        self.capture = capture
        self.strings = strings
        self.debug = debug
        self.password = password
        self.max_total_bytes = max_total_bytes
        self.max_captured_bytes = max_captured_bytes
        self.results["score"] = 0
        self.results["warning"] = 0
        self.results["exploit"] = 0
        self.results["execute"] = 0
        self.results["feature"] = 0
        self.results["packages"] = []
        self.timeout = timeout
        self._matched_rules: Set[str] = set()
        self._depth: int = 0
        self._extracted_bytes: int = 0
        self._captured_bytes: int = 0
        self._analyzed_streams: int = 0

        if self.capture:
            self.results["streams"] = {}

        if isinstance(data, Path):
            self.results["filename"] = str(data)
            try:
                is_reg_file = data.is_file()
            except OSError:
                is_reg_file = False
            self.data = self.readFile(data) if is_reg_file else b""
        elif isinstance(data, bytes):
            self.results["filename"] = None
            self.data = data
        elif isinstance(data, str):
            is_reg_file = False
            if len(data) <= 4096 and "\x00" not in data and "\n" not in data:
                try:
                    is_reg_file = Path(data).is_file()
                except (OSError, ValueError):
                    is_reg_file = False
            if is_reg_file:
                self.results["filename"] = data
                self.data = self.readFile(data)
            else:
                self.results["filename"] = data if len(data) <= 1024 and "\n" not in data else None
                self.data = data.encode("utf-8", errors="replace")
        else:
            self.results["filename"] = None
            self.data = b""

        cls = type(self)
        if exploityara is not None:
            self.exploityara = exploityara
        elif rules_dir is None and cls.exploityara != cls._initial_exploityara:
            self.exploityara = cls.exploityara
        else:
            self.exploityara = _resolve_default_yara_path("quicksand_exploits.yara", rules_dir=rules_dir)

        if execyara is not None:
            self.execyara = execyara
        elif rules_dir is None and cls.execyara != cls._initial_execyara:
            self.execyara = cls.execyara
        else:
            self.execyara = _resolve_default_yara_path("quicksand_exe.yara", rules_dir=rules_dir)

        if pdfyara is not None:
            self.pdfyara = pdfyara
        elif rules_dir is None and cls.pdfyara != cls._initial_pdfyara:
            self.pdfyara = cls.pdfyara
        else:
            self.pdfyara = _resolve_default_yara_path("quicksand_pdf.yara", rules_dir=rules_dir)

        self.exploitrules = self._compile_yara_cached(self.exploityara)
        self.execrules = self._compile_yara_cached(self.execyara)
        self.pdfrules = self._compile_yara_cached(self.pdfyara)

        # Optional extra YARA rulesets (e.g. Pro AI/RAG safety rules or custom SOC rules)
        self._extra_scanned_locs: Set[Tuple[str, int]] = set()
        self._ai_findings: List[Dict[str, Any]] = []
        self._ai_seen_stream_rules: Set[Tuple[str, str]] = set()
        self._ai_exploit_rules: Set[str] = set()
        self._ai_warning_rules: Set[str] = set()
        self._ai_feature_rules: Set[str] = set()
        self.extrayara: List[str] = []
        self.extrarules: List[Tuple[str, Any]] = []
        self.aiyara: Optional[str] = None

        env_ai = (os.environ.get("QUICKSAND_ENABLE_AI") or "").strip().lower() in ("1", "true", "yes", "on")
        ai_enabled = bool(aiyara is not None or (enable_ai if enable_ai is not None else env_ai))
        if ai_enabled:
            if aiyara is not None:
                ai_path_str = str(Path(aiyara).expanduser())
                self.aiyara = ai_path_str
                self.extrayara.append(ai_path_str)
                self.extrarules.append(("ai_safety", self._compile_yara_cached(ai_path_str)))
            else:
                resolved_ai = _resolve_default_yara_path("quicksand_ai_safety.yara", rules_dir=rules_dir)
                if Path(resolved_ai).is_file():
                    self.aiyara = resolved_ai
                    self.extrayara.append(resolved_ai)
                    self.extrarules.append(("ai_safety", self._compile_yara_cached(resolved_ai)))
                else:
                    self.msg("AI safety rules enabled, but quicksand_ai_safety.yara was not found; skipping.")

        raw_extra_paths: List[str] = []
        env_extra = (os.environ.get("QUICKSAND_EXTRA_RULES") or "").strip()
        if env_extra:
            raw_extra_paths.extend(p.strip() for p in env_extra.split(os.pathsep) if p.strip())
        if extrayara is not None:
            if isinstance(extrayara, (str, Path)):
                raw_extra_paths.append(str(extrayara))
            else:
                raw_extra_paths.extend(str(p) for p in extrayara if str(p).strip())

        seen_extra = set(self.extrayara)
        for raw_p in raw_extra_paths:
            expanded = str(Path(raw_p).expanduser())
            if expanded in seen_extra:
                continue
            seen_extra.add(expanded)
            label = "ai_safety" if Path(expanded).name == "quicksand_ai_safety.yara" else "extra"
            self.extrayara.append(expanded)
            self.extrarules.append((label, self._compile_yara_cached(expanded)))

    def _deadline(self) -> Optional[float]:
        """Return absolute epoch deadline if ``self.timeout > 0`` and ``process()`` has started."""
        if self.timeout > 0 and "started" in self.results:
            return float(self.results["started"]) + float(self.timeout)
        return None

    def _is_timed_out(self) -> bool:
        """Check whether processing has exceeded the configured ``self.timeout``.

        Returns:
            ``True`` if a non-zero timeout is configured and has elapsed, else ``False``.
        """
        if self.timeout > 0 and "started" in self.results:
            if time.time() - self.results["started"] > self.timeout:
                self.results["skip"] = 1
                return True
        return False

    def _remaining_extract_budget(self) -> int:
        """Return maximum bytes allowed for the next decompressed/extracted child stream."""
        if self.max_total_bytes <= 0:
            return MAX_DECOMPRESSED_STREAM_SIZE
        rem = self.max_total_bytes - self._extracted_bytes
        if rem <= 0:
            self.results["skip"] = 1
            return 0
        return min(MAX_DECOMPRESSED_STREAM_SIZE, rem)

    def _record_extracted(self, nbytes: int) -> bool:
        """Account for newly extracted/decoded bytes and return ``False`` if total budget is exceeded."""
        if nbytes > 0:
            self._extracted_bytes += nbytes
        if self.max_total_bytes > 0 and self._extracted_bytes > self.max_total_bytes:
            self.results["skip"] = 1
            return False
        return True

    def _capture_stream(self, loc: str, data: bytes) -> None:
        """Store ``data`` in ``results["streams"][loc]`` when ``capture=True`` within memory bounds."""
        if not self.capture or data is None:
            return
        key = str(loc)
        streams = self.results.setdefault("streams", {})
        prev_len = len(streams[key]) if key in streams else 0
        new_total = self._captured_bytes - prev_len + len(data)
        if self.max_captured_bytes > 0 and new_total > self.max_captured_bytes:
            self.results["capture_truncated"] = 1
            return
        streams[key] = data
        self._captured_bytes = new_total

    def _record_encrypted_unreadable(self, loc: str, desc: str, strings_info: str = "") -> None:
        """Record a structural warning when an encrypted archive or container cannot be unlocked."""
        self.results["encrypted_unreadable"] = True
        rule_name = "archive_encrypted_unreadable"
        if rule_name not in self._matched_rules:
            self._matched_rules.add(rule_name)
            self.results["warning"] += 1
            self.results["feature"] += 1
            self.results["score"] += 1
        entry: Dict[str, Any] = {
            "rule": rule_name,
            "desc": desc,
            "type": "structure",
            "mitre": "T1027 T1027.013",
        }
        if self.strings:
            entry["strings"] = strings_info
        self.results["results"].setdefault(str(loc), []).append(entry)

    def _record_scan_guardrail(
        self,
        loc: str,
        rule_name: str,
        desc: str,
        rank: int = 1,
        strings_info: str = "",
    ) -> None:
        """Record a deduplicated fail-closed structural warning when YARA or resource limits trigger."""
        self.results["skip"] = 1
        if rule_name not in self._matched_rules:
            self._matched_rules.add(rule_name)
            self.results["warning"] += 1
            self.results["score"] += max(1, int(rank))
        entry: Dict[str, Any] = {
            "rule": rule_name,
            "desc": desc,
            "type": "structure",
            "mitre": "T1027",
        }
        if self.strings:
            entry["strings"] = strings_info
        self.results["results"].setdefault(str(loc), []).append(entry)

    def format_yara_strings(self, match_strings: List) -> str:
        """Format YARA ``StringMatch`` objects or legacy ``(offset, identifier, data)`` tuples.

        Args:
            match_strings: List of ``yara.StringMatch`` objects (YARA >= 4.3) or tuples.

        Returns:
            Newline-separated human-readable string of matched identifiers, offsets, and data.
        """
        if not match_strings:
            return ""

        result: List[str] = []
        for match in match_strings:
            if len(result) >= MAX_YARA_MATCH_INSTANCES:
                break
            if hasattr(match, "identifier") and hasattr(match, "instances"):
                identifier = match.identifier
                for instance in match.instances:
                    if len(result) >= MAX_YARA_MATCH_INSTANCES:
                        break
                    if hasattr(instance, "matched_data") and hasattr(instance, "offset"):
                        offset = instance.offset
                        raw_data = instance.matched_data or b""
                        truncated = len(raw_data) > MAX_YARA_STRING_PREVIEW
                        data = raw_data[:MAX_YARA_STRING_PREVIEW]
                        try:
                            string_data = data.decode("utf-8", errors="replace")
                        except (UnicodeDecodeError, AttributeError):
                            string_data = data.hex() if data else "[empty]"
                        if truncated:
                            string_data += "..."
                        result.append(f"{identifier} at offset {offset}: {string_data}")
            elif isinstance(match, tuple) and len(match) >= 3:
                identifier, offset, raw_data = match[:3]
                truncated = isinstance(raw_data, (bytes, bytearray)) and len(raw_data) > MAX_YARA_STRING_PREVIEW
                data = raw_data[:MAX_YARA_STRING_PREVIEW] if isinstance(raw_data, (bytes, bytearray)) else raw_data
                try:
                    string_data = data.decode("utf-8", errors="replace")
                except (UnicodeDecodeError, AttributeError):
                    string_data = data.hex() if data else "[empty]"
                if truncated:
                    string_data += "..."
                result.append(f"{identifier} at offset {offset}: {string_data}")
            else:
                try:
                    result.append(f"Match data: {str(match)[:MAX_YARA_STRING_PREVIEW]}")
                except Exception:
                    result.append("Unprocessable match data")

        return "\n".join(result)

    @staticmethod
    def carve(item: bytes, separator: bytes) -> List[bytes]:
        """Carve sub-streams out of ``item`` at each occurrence of ``separator``.

        Args:
            item: Binary buffer to search.
            separator: Magic header byte sequence to split on.

        Returns:
            List of carved byte slices (each prefixed with ``separator``), capped at
            ``MAX_CARVED_ELEMENTS``.
        """
        parts = item.split(separator, MAX_CARVED_ELEMENTS + 1)
        return [separator + e for e in parts[: MAX_CARVED_ELEMENTS + 1] if e]

    def _scan_rules(self, rules: Any, item: bytes, loc: str, rule_type: str) -> None:
        """Scan binary data with a compiled YARA ruleset and record deduplicated findings.

        Args:
            rules: Compiled ``yara.Rules`` instance.
            item: Binary stream content to scan.
            loc: Stream location label (e.g., ``"root-pdf_4_0"``).
            rule_type: Rule category label (``"exploit"``, ``"execute"``, or ``"pdf"``).
        """
        if not item or self._is_timed_out():
            return
        loc_str = str(loc)
        deadline = self._deadline()
        try:
            if deadline is not None:
                rem = deadline - time.time()
                if rem <= 0:
                    self.results["skip"] = 1
                    return
                matches = rules.match(data=item, timeout=max(1, int(rem) + 1))
            else:
                matches = rules.match(data=item)
        except yara.TimeoutError:
            self._record_scan_guardrail(
                loc_str,
                "yara_scan_timeout",
                f"WARNING: YARA {rule_type} scan timed out on stream '{loc_str}'",
                rank=1,
            )
            return
        except yara.Error as exc:
            self._record_scan_guardrail(
                loc_str,
                "yara_match_limit_exceeded",
                f"WARNING: YARA {rule_type} scan aborted due to match/fiber limit ({exc})",
                rank=2,
            )
            return
        if not matches:
            return

        for match in matches:
            meta = getattr(match, "meta", {}) or {}
            desc = meta.get("desc", "")
            mitre = meta.get("mitre", "")
            rank = meta.get("rank")

            # Deduplicate score and category counters per unique rule across parent/child streams
            if match.rule not in self._matched_rules:
                self._matched_rules.add(match.rule)
                if meta.get("is_exe") is True:
                    self.results["execute"] += 1
                if meta.get("is_exploit") is True:
                    self.results["exploit"] += 1
                if meta.get("is_warning") is True:
                    self.results["warning"] += 1
                if meta.get("is_feature") is True:
                    self.results["feature"] += 1

                if rank is not None:
                    try:
                        self.results["score"] += int(rank)
                    except (ValueError, TypeError):
                        pass

            effective_type = (
                rule_type
                if rule_type in ("exploit", "execute", "pdf")
                else str(meta.get("sigtype") or rule_type)
            )
            if self.strings:
                if isinstance(match.strings, list):
                    formatted_strings = self.format_yara_strings(match.strings)
                else:
                    formatted_strings = str(match.strings)
                entry = {
                    "rule": match.rule,
                    "desc": desc,
                    "strings": formatted_strings,
                    "type": effective_type,
                    "mitre": mitre,
                }
            else:
                entry = {
                    "rule": match.rule,
                    "desc": desc,
                    "type": effective_type,
                    "mitre": mitre,
                }

            self.results["results"].setdefault(loc_str, []).append(entry)
            if rule_type == "ai_safety" or meta.get("is_ai_safety") is True:
                if (loc_str, match.rule) not in self._ai_seen_stream_rules:
                    self._ai_seen_stream_rules.add((loc_str, match.rule))
                    is_w = bool(meta.get("is_warning", False))
                    is_f = bool(meta.get("is_feature", False))
                    is_e = bool(meta.get("is_exploit", not (is_w or is_f)))
                    if is_e:
                        self._ai_exploit_rules.add(match.rule)
                        sev = "high"
                    elif is_w:
                        self._ai_warning_rules.add(match.rule)
                        sev = "medium"
                    else:
                        self._ai_feature_rules.add(match.rule)
                        sev = "low"
                    def_rank = 0 if (is_f and not is_w and not is_e) else (3 if is_w else 5)
                    try:
                        rank_int = int(rank) if rank is not None else def_rank
                    except (ValueError, TypeError):
                        rank_int = def_rank
                    ai_strings: List[Dict[str, Any]] = []
                    for sm in (match.strings if isinstance(match.strings, list) else [])[:5]:
                        if hasattr(sm, "identifier") and hasattr(sm, "instances"):
                            ident = str(sm.identifier)
                            for inst in sm.instances:
                                if len(ai_strings) >= 5:
                                    break
                                raw_md = getattr(inst, "matched_data", b"") or b""
                                snip = raw_md.decode("utf-8", errors="replace")
                                snip = " ".join(snip.split())[:160]
                                ai_strings.append(
                                    {
                                        "identifier": ident,
                                        "offset": int(getattr(inst, "offset", 0)),
                                        "snippet": snip,
                                    }
                                )
                    self._ai_findings.append(
                        {
                            "rule": match.rule,
                            "stream": loc_str,
                            "description": desc or match.rule,
                            "category": str(meta.get("sigtype") or "ai_prompt_injection"),
                            "rank": rank_int,
                            "mitre": mitre or "T1059",
                            "is_exploit": is_e,
                            "is_warning": is_w,
                            "is_feature": is_f,
                            "severity": sev,
                            "matched_strings": ai_strings,
                        }
                    )
            if rule_type == "exploit":
                self.msg(f"YARA EXPLOIT: {loc_str}:{match.rule}")

    def scan_extra(self, item: bytes, loc: str) -> None:
        """Scan ``item`` against all configured optional extra YARA rulesets (e.g. AI safety, custom SOC).

        Deduplicates per ``(loc, len(item))`` so streams scanned by both ``scan_pdf`` and
        ``scan_exploit`` are only evaluated once by each extra ruleset, and automatically runs
        Unicode evasion normalization for hidden tag/bidi prompt injections.
        """
        if not self.extrarules or not item or self._is_timed_out():
            return
        loc_str = str(loc)
        dedup_key = (loc_str, len(item))
        if dedup_key in self._extra_scanned_locs:
            return
        self._extra_scanned_locs.add(dedup_key)

        for label, compiled_rules in self.extrarules:
            self._scan_rules(compiled_rules, item, loc_str, label)

        if not loc_str.endswith("-unicode_normalized") and len(item) <= 4 * 1024 * 1024:
            norm_bytes = normalize_unicode_evasion(item)
            if norm_bytes:
                norm_loc = f"{loc_str}-unicode_normalized"
                norm_key = (norm_loc, len(norm_bytes))
                if norm_key not in self._extra_scanned_locs:
                    self._extra_scanned_locs.add(norm_key)
                    for label, compiled_rules in self.extrarules:
                        self._scan_rules(compiled_rules, norm_bytes, norm_loc, label)

    def scan_exploit(self, item: bytes, loc: str) -> None:
        """Scan ``item`` against the document exploit YARA ruleset (and any configured extra rules).

        Args:
            item: Binary buffer to scan.
            loc: Stream location identifier.
        """
        self._scan_rules(self.exploitrules, item, loc, "exploit")
        if self.extrarules:
            self.scan_extra(item, loc)

    def scan_exec(self, item: bytes, loc: str) -> None:
        """Scan ``item`` against the executable YARA ruleset.

        Args:
            item: Binary buffer to scan.
            loc: Stream location identifier.
        """
        self._scan_rules(self.execrules, item, loc, "execute")

    def scan_pdf(self, item: bytes, loc: str) -> None:
        """Scan ``item`` against the PDF exploit YARA ruleset (and any configured extra rules).

        Args:
            item: Binary buffer to scan.
            loc: Stream location identifier.
        """
        self._scan_rules(self.pdfrules, item, loc, "pdf")
        if self.extrarules:
            self.scan_extra(item, loc)

    def analyse_pdf(self, doc: bytes, loc: str) -> None:
        """Analyze a PDF document and decode all compressed/filtered object streams natively.

        Args:
            doc: Raw PDF bytes.
            loc: Stream location identifier.
        """
        try:
            self.scan_pdf(doc, str(loc))

            # Normalize #xx hex-escaped PDF dictionary names (e.g. /#4f#70#65n#41#63t#69o#6e -> /OpenAction)
            if re.search(rb"/[A-Za-z0-9_#]{0,128}#[4567][0-9a-fA-F]", doc):
                stripped_pdf = _strip_pdf_streams(doc)
                unescaped_pdf = RE_PDF_NAME_HEX.sub(lambda m: bytes([int(m.group(1), 16)]), stripped_pdf)
                self.scan_pdf(unescaped_pdf, f"{loc}-pdf_unescaped")
                self._capture_stream(f"{loc}-pdf_unescaped", unescaped_pdf)

            for m_struct in itertools.islice(RE_PDF_STRUCTURE.finditer(doc), MAX_PDF_STRUCTURE_TOKENS):
                block = m_struct.groups(b"")
                if len(block[2]) != 0:
                    try:
                        num = int(block[2])
                        gen = int(block[3])
                        self.msg(f"obj {num} {gen}")
                        self.structure += f"{num}-{gen},"
                    except ValueError:
                        self.msg(f"Error parsing numeric token in PDF object: {block[2]}")
                else:
                    token = block[5].decode("utf-8", errors="replace")
                    self.structure += token + ","
                    self.msg(f"obj {token}")

            pdf_enc = _pdf_build_decryptor(doc, password=self.password) if b"/Encrypt" in doc else None
            if pdf_enc is not None:
                if loc == "root":
                    self.results["pdf_decrypted"] = True
                if not pdf_enc.get("str_identity"):
                    for js_oid, dec_js in _iter_pdf_encrypted_js_strings(
                        doc, pdf_enc, deadline=self._deadline()
                    ):
                        if self._is_timed_out() or self._remaining_extract_budget() <= 0:
                            break
                        dec_js = dec_js[: self._remaining_extract_budget()]
                        self._record_extracted(len(dec_js))
                        js_loc = f"{loc}-pdf_dec_js_{js_oid}_0"
                        self.scan_pdf(dec_js, js_loc)
                        self._capture_stream(js_loc, dec_js)

            decoded_streams: Dict[int, bytes] = {}
            objstm_bodies: List[bytes] = []
            objstm_bytes_total = 0
            for num_bytes, gen_bytes, dict_bytes, raw_stream in _iter_pdf_obj_streams(doc):
                if self._is_timed_out() or self._remaining_extract_budget() <= 0:
                    break
                try:
                    num = int(num_bytes)
                    gen = int(gen_bytes)
                except ValueError:
                    continue

                self.msg(f"stream {num} {gen}")

                norm_dict = RE_PDF_NAME_HEX.sub(
                    lambda hx: bytes([int(hx.group(1), 16)]), dict_bytes
                )
                budget = self._remaining_extract_budget()
                stream_input = raw_stream
                is_xref_stm = bool(re.search(rb"/Type\s*/XRef\b", norm_dict))
                should_decrypt_stm = (
                    pdf_enc is not None
                    and not pdf_enc.get("stm_identity")
                    and not is_xref_stm
                    and not (pdf_enc.get("encrypt_metadata") is False and b"/Metadata" in norm_dict)
                )
                if should_decrypt_stm and pdf_enc is not None:
                    has_filter = b"/Filter" in norm_dict
                    dec_cap = min(MAX_DECOMPRESSED_STREAM_SIZE, max(budget, 65536)) if has_filter else budget
                    if len(raw_stream) > dec_cap:
                        self.results["skip"] = 1
                    stream_input = _pdf_decrypt_object(
                        pdf_enc, num, gen, raw_stream, max_output=dec_cap, deadline=self._deadline()
                    )

                decoded = decode_pdf_stream(
                    dict_bytes,
                    stream_input,
                    max_output=budget,
                    deadline=self._deadline(),
                )
                if decoded is not None:
                    self._record_extracted(len(decoded))
                    stream_payload = decoded
                else:
                    if should_decrypt_stm and stream_input:
                        if len(stream_input) > budget:
                            self.results["skip"] = 1
                            stream_input = stream_input[:budget]
                        self._record_extracted(len(stream_input))
                    stream_payload = stream_input
                if stream_payload:
                    decoded_streams[num] = stream_payload
                    pdf_object_loc = f"{loc}-pdf_{num}_{gen}"
                    self.scan_pdf(stream_payload, pdf_object_loc)
                    self._capture_stream(pdf_object_loc, stream_payload)

                    # If this is an /EmbeddedFile stream or contains an archive/document/PE magic, analyze it
                    if b"/EmbeddedFile" in norm_dict or stream_payload.startswith(
                        (b"Rar!", b"PK\x03\x04", b"MZ", b"\xd0\xcf\x11\xe0", b"{\\rtf", b"CART\x01\x00")
                    ):
                        self.scan_exploit(stream_payload, pdf_object_loc)
                        self.scan_exec(stream_payload, pdf_object_loc)
                        self.analyze(stream_payload, f"{pdf_object_loc}-embedded")

                    # If this is a PDF 1.5+ /ObjStm compressed object stream, scan inner objects
                    if decoded is not None and b"/ObjStm" in norm_dict:
                        m_first = RE_PDF_OBJSTM_FIRST.search(norm_dict)
                        if m_first:
                            first_off = int(m_first.group(1))
                            if 0 < first_off < len(decoded):
                                inner_body = decoded[first_off:]
                                self.scan_pdf(inner_body, f"{pdf_object_loc}_objstm")
                                if objstm_bytes_total < 2 * 1024 * 1024:
                                    take = inner_body[: (2 * 1024 * 1024) - objstm_bytes_total]
                                    objstm_bodies.append(take)
                                    objstm_bytes_total += len(take)

            # Scan combined /ObjStm view so cross-object PDF rules (e.g. /Pages + /URI) can match
            if len(objstm_bodies) >= 2 and not self._is_timed_out():
                combined_objstm = b"\n".join(objstm_bodies)
                objstm_loc = f"{loc}-pdf_objstm_combined"
                self.scan_pdf(combined_objstm, objstm_loc)
                self._capture_stream(objstm_loc, combined_objstm)

            # Reconstruct CMap / ToUnicode and literal page text for lure & content scanning
            if (decoded_streams or objstm_bodies) and not self._is_timed_out():
                try:
                    doc_for_text = (
                        doc + b"\n" + b"\n".join(objstm_bodies)
                        if objstm_bodies
                        else doc
                    )
                    text_blob = reconstruct_pdf_text(
                        doc_for_text,
                        decoded_streams,
                        max_output=self._remaining_extract_budget(),
                        deadline=self._deadline(),
                    )
                    if text_blob:
                        text_loc = f"{loc}-pdf_text"
                        self.scan_pdf(text_blob, text_loc)
                        self._capture_stream(text_loc, text_blob)
                except Exception:
                    pass

            # Decode Base64 payloads hidden in PDF /V /<base64> name values (e.g., CVE-2026-34621)
            for b64_idx, m_b64 in enumerate(re.finditer(rb"/V\s*/([A-Za-z0-9+#=/]{100,})", doc)):
                if self._is_timed_out() or self._remaining_extract_budget() <= 0:
                    break
                try:
                    raw_b64 = RE_PDF_NAME_HEX.sub(
                        lambda hx: bytes([int(hx.group(1), 16)]), m_b64.group(1)
                    )
                    pad = (-len(raw_b64)) % 4
                    if pad:
                        raw_b64 += b"=" * pad
                    b64_dec = base64.b64decode(raw_b64)[: self._remaining_extract_budget()]
                    self._record_extracted(len(b64_dec))
                    if len(b64_dec) >= 32:
                        b64_loc = f"{loc}-pdf_v_b64_{b64_idx}"
                        self.scan_pdf(b64_dec, b64_loc)
                        self.scan_exploit(b64_dec, b64_loc)
                        self._capture_stream(b64_loc, b64_dec)
                except Exception:
                    pass

        except Exception as e:
            _, _, exc_traceback = sys.exc_info()
            line_number = exc_traceback.tb_lineno if exc_traceback else 0
            self.msg(f"Error parsing PDF on line {line_number} due to {e}")
            self.results["results"].setdefault(str(loc), []).append(
                {
                    "rule": "pdf_malformed",
                    "desc": f"WARNING: PDF is malformed. Error parsing PDF on line {line_number} due to {e}",
                    "strings": "",
                    "type": "structure",
                }
            )

    analyze_pdf = analyse_pdf

    def analyse_cart(self, doc: bytes, loc: str) -> str:
        """Unpack and analyze a CybercentreCanada CaRT (.cart) container."""
        budget = self._remaining_extract_budget()
        if budget <= 0:
            return "budget_exceeded"

        payload, opt_header, opt_footer, status = unpack_cart(
            doc,
            password=self.password,
            max_output=budget,
            deadline=self._deadline(),
        )
        if status == "encrypted_unreadable":
            self._record_encrypted_unreadable(
                loc,
                "WARNING: CaRT container uses a custom RC4 key and could not be decrypted",
                strings_info="custom_rc4_key",
            )
            return status

        if status not in ("ok", "ok_truncated") or payload is None:
            entry: Dict[str, Any] = {
                "rule": "cart_malformed",
                "desc": "WARNING: CaRT container is malformed or truncated and could not be unpacked",
                "type": "structure",
            }
            if self.strings:
                entry["strings"] = ""
            self.results["results"].setdefault(str(loc), []).append(entry)
            return status

        if status == "ok_truncated":
            self.results["skip"] = 1
        self._record_extracted(len(payload))
        cart_meta: Dict[str, Any] = {
            "header": opt_header,
            "footer": opt_footer,
            "payload_md5": hashlib.md5(payload).hexdigest(),
            "payload_sha1": hashlib.sha1(payload).hexdigest(),
            "payload_sha256": hashlib.sha256(payload).hexdigest(),
            "payload_size": len(payload),
        }
        embedded_name = opt_header.get("name")
        if isinstance(embedded_name, str) and embedded_name:
            cart_meta["name"] = embedded_name
            name_bytes = embedded_name.encode("utf-8", errors="replace")
            name_loc = f"{loc}-cart_filename"
            self.scan_exploit(name_bytes, name_loc)
            self._capture_stream(name_loc, name_bytes)

        if self.extrarules and (opt_header or opt_footer):
            try:
                meta_blob = json.dumps(
                    {"header": opt_header, "footer": opt_footer},
                    ensure_ascii=False,
                    sort_keys=True,
                ).encode("utf-8", errors="replace")
                self.scan_extra(meta_blob, f"{loc}-cart_metadata")
            except Exception:
                pass

        if loc == "root":
            self.results["cart"] = cart_meta
        else:
            self.results.setdefault("cart_streams", {})[str(loc)] = cart_meta

        inner_loc = (
            f"{loc}-cart-{embedded_name}"
            if isinstance(embedded_name, str) and embedded_name
            else f"{loc}-cart"
        )
        self.analyze(payload, inner_loc)
        self._capture_stream(inner_loc, payload)
        return "ok"

    analyze_cart = analyse_cart

    def analyse_openxml(self, doc: bytes, loc: str) -> Union[str, Exception]:
        """Extract and analyze streams inside an OpenXML / ZIP archive (including password-protected ZIPs)."""
        self.scan_exploit(doc, loc)
        try:
            filebytes = BytesIO(doc)
            with zipfile.ZipFile(filebytes, allowZip64=True) as myzipfile:
                infolist = myzipfile.infolist()[:MAX_ARCHIVE_ENTRIES]
                entries = [zi.filename for zi in infolist]
                if entries:
                    names_blob = "\n".join(entries).encode("utf-8", errors="replace")
                    names_loc = f"{loc}-zip_filenames"
                    self.scan_exploit(names_blob, names_loc)
                    self._capture_stream(names_loc, names_blob)

                is_openxml_pkg = "[Content_Types].xml" in entries
                has_encrypted_entries = any(
                    not zi.is_dir() and ((zi.flag_bits & 0x1) != 0 or zi.compress_type == 99)
                    for zi in infolist
                )
                track_archive_entries = (not is_openxml_pkg) or has_encrypted_entries

                base_passwords = (
                    _iter_candidate_passwords(self.password, DEFAULT_ARCHIVE_PASSWORDS)
                    if has_encrypted_entries
                    else []
                )
                working_password: Optional[str] = None
                failed_kdf_entries = 0
                archive_records: List[Dict[str, Any]] = []
                symlink_lines: List[str] = []
                ordered_infolist = sorted(infolist, key=_zip_entry_priority)

                for zinfo in ordered_infolist:
                    if self._is_timed_out():
                        break
                    budget = self._remaining_extract_budget()
                    if budget <= 0:
                        break
                    name = zinfo.filename
                    is_encrypted = bool(zinfo.flag_bits & 0x1) or zinfo.compress_type == 99
                    is_symlink = ((zinfo.external_attr >> 16) & 0o170000) == 0o120000

                    if not is_encrypted:
                        if zinfo.is_dir() and not is_symlink:
                            continue
                        if not _is_safe_zip_lzma_entry(doc, zinfo, MAX_DECOMPRESSED_STREAM_SIZE):
                            self._record_scan_guardrail(
                                f"{loc}-{name}",
                                "zip_lzma_dict_exceeded",
                                f"WARNING: ZIP LZMA entry '{name}' exceeds safe dictionary memory cap",
                                rank=1,
                            )
                            continue
                        try:
                            with myzipfile.open(zinfo) as zf:
                                raw_read = zf.read(budget + 1)
                        except NotImplementedError:
                            continue
                        if len(raw_read) > budget or zinfo.file_size > budget:
                            self.results["skip"] = 1
                        subdata = raw_read[:budget]
                        self._record_extracted(len(subdata))
                        if is_symlink:
                            safe_sym_name = re.sub(r"[\r\n]+", " ", name)[:200]
                            sym_target = re.sub(
                                r"[\r\n]+",
                                " ",
                                subdata[:MAX_ZIP_SYMLINK_TARGET].decode("utf-8", errors="replace"),
                            ).strip()
                            symlink_lines.append(f"ZIP_SYMLINK: {safe_sym_name} -> {sym_target}")
                        if track_archive_entries:
                            archive_records.append(
                                {
                                    "filename": name,
                                    "md5": hashlib.md5(subdata).hexdigest(),
                                    "sha1": hashlib.sha1(subdata).hexdigest(),
                                    "sha256": hashlib.sha256(subdata).hexdigest(),
                                    "size": len(subdata),
                                    "encrypted": False,
                                    "decrypted": True,
                                }
                            )
                        if len(subdata) > 10:
                            stream_loc = f"{loc}-{name}"
                            self.analyze(subdata, stream_loc)
                            self._capture_stream(stream_loc, subdata)
                        continue

                    if zinfo.is_dir() and not is_symlink:
                        continue

                    if working_password is None and failed_kdf_entries >= MAX_FAILED_ZIP_KDF_ENTRIES:
                        archive_records.append(
                            {
                                "filename": name,
                                "size": zinfo.file_size,
                                "encrypted": True,
                                "decrypted": False,
                            }
                        )
                        self._record_encrypted_unreadable(
                            loc,
                            f"WARNING: password-protected ZIP entry '{name}' could not be decrypted",
                            strings_info=name,
                        )
                        continue

                    pw_candidates = (
                        [working_password] + [p for p in base_passwords if p != working_password]
                        if working_password is not None
                        else base_passwords
                    )
                    deadline = self._deadline()

                    if zinfo.compress_type == 99:
                        dec_data, matched_pw, status = _extract_winzip_aes_entry(
                            doc, zinfo, pw_candidates, budget, deadline=deadline
                        )
                    else:
                        dec_data, matched_pw, status = _extract_zipcrypto_entry(
                            myzipfile, zinfo, pw_candidates, budget, deadline=deadline
                        )

                    if status == "ok" and dec_data is not None:
                        if matched_pw is not None:
                            working_password = matched_pw
                        self.results["archive_decrypted"] = True
                        if zinfo.file_size > budget:
                            self.results["skip"] = 1
                        self._record_extracted(len(dec_data))
                        archive_records.append(
                            {
                                "filename": name,
                                "md5": hashlib.md5(dec_data).hexdigest(),
                                "sha1": hashlib.sha1(dec_data).hexdigest(),
                                "sha256": hashlib.sha256(dec_data).hexdigest(),
                                "size": len(dec_data),
                                "encrypted": True,
                                "decrypted": True,
                            }
                        )
                        if is_symlink:
                            safe_sym_name = re.sub(r"[\r\n]+", " ", name)[:200]
                            sym_target = re.sub(
                                r"[\r\n]+",
                                " ",
                                dec_data[:MAX_ZIP_SYMLINK_TARGET].decode("utf-8", errors="replace"),
                            ).strip()
                            symlink_lines.append(f"ZIP_SYMLINK: {safe_sym_name} -> {sym_target}")
                        if len(dec_data) > 0:
                            stream_loc = f"{loc}-{name}"
                            self.analyze(dec_data, stream_loc)
                            self._capture_stream(stream_loc, dec_data)
                    elif status == "timeout":
                        self.results["skip"] = 1
                        break
                    else:
                        if status == "encrypted_unreadable":
                            failed_kdf_entries += 1
                        archive_records.append(
                            {
                                "filename": name,
                                "size": zinfo.file_size,
                                "encrypted": True,
                                "decrypted": False,
                            }
                        )
                        self._record_encrypted_unreadable(
                            loc,
                            f"WARNING: password-protected ZIP entry '{name}' could not be decrypted",
                            strings_info=name,
                        )

                if symlink_lines:
                    sym_blob = ("\n".join(symlink_lines) + "\n").encode("utf-8", errors="replace")
                    sym_loc = f"{loc}-zip_symlinks"
                    self.scan_exploit(sym_blob, sym_loc)
                    self._capture_stream(sym_loc, sym_blob)

                if archive_records:
                    if loc == "root":
                        self.results["archive_entries"] = archive_records
                    else:
                        self.results.setdefault("nested_archive_entries", {})[str(loc)] = archive_records
        except Exception as e:
            return e
        return "ok"

    analyze_openxml = analyse_openxml

    def rtf_block(self, block: bytes, loc: str) -> None:
        """Decode an RTF hex block and scan/carve embedded OLE or OpenXML objects."""
        try:
            cleaned = RE_RTF_WHITESPACE.sub(b"", block)[: MAX_DECOMPRESSED_STREAM_SIZE * 2]
            if len(cleaned) % 2 == 1:
                cleaned = cleaned[:-1]
            obj = bytes.fromhex(cleaned.decode("ascii"))
        except Exception:
            obj = block[:MAX_DECOMPRESSED_STREAM_SIZE]

        self._record_extracted(len(obj))
        self.msg(f"RTF obj size {len(obj)}")
        self._capture_stream(loc, obj)

        self.scan_exploit(obj, str(loc))
        self.scan_exec(obj, str(loc))

        # Carve embedded OLE2 documents
        if OLE_MAGIC_SHORT in obj:
            self.msg(f"{loc} has embedded ole doc")
            elements = self.carve(obj, OLE_MAGIC_SHORT)
            if elements:
                elements.pop(0)
            self.msg(f"There may be this many ole: {len(elements)}")

            directory = 0
            for i, elem in enumerate(elements):
                if self._is_timed_out() or self._remaining_extract_budget() <= 0:
                    break
                newloc = f"ole{i}"
                self.structure += f"{newloc},"

                r = self.analyse_ole(elem, f"{loc}-{newloc}")
                self._capture_stream(f"{loc}{newloc}", elem)

                if "negative" in str(r) and len(elements) > 1:
                    self.msg(f"range {directory} {i}")
                    joined = b"".join(elements[directory : i + 1])
                    r = self.analyse_ole(joined, f"{loc}-oleg{directory}-{i}")
                    self._capture_stream(f"{loc}-oler{directory}-{i}", joined)
                    directory = i + 1
                else:
                    self._capture_stream(f"{loc}-olea-{i}", elem)

        # Carve embedded OpenXML ZIP archives
        if OPENXML_MAGIC in obj:
            self.msg("has embedded openxml doc")
            elements = self.carve(obj, OPENXML_MAGIC)
            if elements:
                elements.pop(0)

            directory = 0
            for i, elem in enumerate(elements):
                if self._is_timed_out() or self._remaining_extract_budget() <= 0:
                    break
                self.msg(elem[:64])
                self.msg(" -element 1 ")
                newloc = f"openxml{i}"
                self.structure += f"{newloc},"
                r = self.analyse_openxml(elem, f"{loc}-{newloc}")
                self._capture_stream(f"{loc}{newloc}", elem)

                if "negative" in str(r) and len(elements) > 1:
                    self.msg(f"range {directory} {i}")
                    joined = b"".join(elements[directory : i + 1])
                    r = self.analyse_openxml(joined, f"{loc}-openxmlg{directory}-{i}")
                    self._capture_stream(f"{loc}-openxmlr{directory}-{i}", joined)
                    directory = i + 1
                else:
                    self._capture_stream(f"{loc}-openxmla{i}", elem)

    def analyse_rtf(self, doc: bytes, loc: str) -> None:
        """Analyze RTF document and extract embedded OLE1.0, OLEPackage, ODS, and datastore streams."""
        self.msg(doc[:100])
        self.scan_exploit(doc, str(loc))

        doc = RE_RTF_BRACE_FIX.sub(rb"}\1", doc)
        doc = RE_RTF_ODS_FIX.sub(rb"{ods \1", doc)
        self.msg(doc[:100])

        try:
            for ds, block in enumerate(RE_RTF_ODS_BLOCK.findall(doc)):
                if self._is_timed_out() or self._remaining_extract_budget() <= 0:
                    break
                self.msg(f"RTF ODS size {len(block)}")
                self.structure += f"rtfods@{ds},"
                self.rtf_block(block, f"{loc}-rtfods@{ds}")

            for ds, block in enumerate(RE_RTF_DATASTORE_BLOCK.findall(doc)):
                if self._is_timed_out() or self._remaining_extract_budget() <= 0:
                    break
                self.msg(f"RTF datastore size {len(block)}")
                self.structure += f"rtfdatastore@{ds},"
                self.rtf_block(block, f"{loc}-rtfdatastore@{ds}")

            rt = _RtfObjParser(doc, deadline=self._deadline())
            rt.parse()
            for obj in rt.objects:
                if self._is_timed_out() or self._remaining_extract_budget() <= 0:
                    break
                self._record_extracted(len(obj.rawdata))
                orig_len = obj.end - obj.start
                self.msg(f"RTF object size {orig_len}")
                self.msg(obj.rawdata[:100].hex())
                self.structure += "hexobj,"

                if obj.is_package:
                    self.msg("CLASS PACKAGE")
                    self.msg(obj.filename)
                    self.structure += str(obj.filename).replace(",", "") + ","
                    self.results["packages"].append(
                        {
                            "loc": obj.start,
                            "filename": obj.filename,
                            "src_path": obj.src_path,
                            "temp_path": obj.temp_path,
                        }
                    )

                if obj.clsid is not None:
                    self.msg(obj.clsid)
                    self.msg(obj.clsid_desc)
                    self.scan_exploit(obj.rawdata, f"{loc}-rtfcls@{obj.start}_{obj.clsid}")

                if obj.olepkgdata is not None:
                    self.msg("PACKAGE DATA")
                    self.structure += f"rtfpkg@{obj.start},"
                    pkg_loc = f"{loc}-rtfpkg@{obj.start}"
                    if self.check_header(obj.olepkgdata) != "data":
                        self.scan_exploit(obj.olepkgdata, pkg_loc)
                        self.scan_exec(obj.olepkgdata, pkg_loc)
                    self.analyze(obj.olepkgdata, pkg_loc)
                    self._capture_stream(pkg_loc, obj.olepkgdata)
                elif obj.oledata is not None:
                    self.msg("RTFOLE DATA")
                    self.structure += f"rtfobjole@{obj.start},"
                    ole_loc = f"{loc}-rtfobjole@{obj.start}"
                    if len(obj.rawdata) > len(obj.oledata) + 16:
                        raw_loc = f"{loc}-rtfobj@{obj.start}"
                        self.scan_exploit(obj.rawdata, raw_loc)
                        self.scan_exec(obj.rawdata, raw_loc)
                        self._capture_stream(raw_loc, obj.rawdata)
                    self.analyze(obj.oledata, ole_loc)
                    self._capture_stream(ole_loc, obj.oledata)
                else:
                    self.rtf_block(obj.rawdata, f"{loc}-rtfobj@{obj.start}")

        except Exception as e:
            self.msg(e)
            self.msg(traceback.format_exc())

    analyze_rtf = analyse_rtf

    @staticmethod
    def explode_gfinflate(
        item: bytes,
        max_output: int = MAX_DECOMPRESSED_STREAM_SIZE,
        deadline: Optional[float] = None,
    ) -> bytes:
        """Attempt raw deflate decompression across offsets 0..53 (bounded against decompression bombs)."""
        cap = min(max_output, MAX_DECOMPRESSED_STREAM_SIZE)
        if cap <= 0 or not item:
            return b""
        for i in range(0, min(54, len(item))):
            if deadline and time.time() > deadline:
                break
            try:
                dec, trunc = _bounded_zlib_decompress(
                    item[i:], wbits=-zlib.MAX_WBITS, max_output=cap, deadline=deadline
                )
                if dec and (not trunc or len(dec) >= cap):
                    return dec
            except Exception:
                pass
        return b""

    @staticmethod
    def explode_gzuncompress(
        item: bytes,
        max_output: int = MAX_DECOMPRESSED_STREAM_SIZE,
        deadline: Optional[float] = None,
    ) -> bytes:
        """Attempt zlib/gzip decompression across offsets 0..53 (e.g. ActiveMime, bounded against bombs)."""
        cap = min(max_output, MAX_DECOMPRESSED_STREAM_SIZE)
        if cap <= 0 or not item:
            return b""
        for i in range(0, min(54, len(item))):
            if deadline and time.time() > deadline:
                break
            try:
                dec, _trunc = _bounded_zlib_decompress(
                    item[i:], wbits=zlib.MAX_WBITS | 32, max_output=cap, deadline=deadline
                )
                if dec:
                    return dec
            except Exception:
                pass
        return b""

    @staticmethod
    def _extract_xdp_chunks(doc: bytes) -> List[bytes]:
        """Extract XDP ``<chunk>...</chunk>`` Base64 payloads in linear O(N) time without backtracking."""
        if b"chunk" not in doc and b"CHUNK" not in doc:
            return []
        chunks: List[bytes] = []
        pos = 0
        n = len(doc)
        while pos < n and len(chunks) < MAX_ARCHIVE_ENTRIES:
            m_open = RE_XDP_OPEN_CHUNK.search(doc, pos)
            if m_open is None:
                break
            m_close = RE_XDP_CLOSE_CHUNK.search(doc, m_open.end())
            if m_close is None:
                break
            body = doc[m_open.end() : m_close.start()].strip()
            if len(body) >= 32:
                chunks.append(body)
            pos = m_close.end()
        return chunks

    def analyse_mso(self, doc: bytes, loc: str) -> None:
        """Analyze MSO / XML / XDP / MIME / EML documents and decode embedded Base64, MIME & ActiveMime streams."""
        self.scan_exploit(doc, str(loc))
        self.scan_exec(doc, str(loc))

        seen_payload_hashes: Set[bytes] = set()

        # Parse RFC 5322 / MIME (.eml / .mht) parts so email attachments & encoded bodies are extracted cleanly
        head16k = doc[:16384]
        if RE_MIME_HEADER_LINE.search(head16k) or RE_MIME_CONTENT_TYPE.search(head16k):
            try:
                msg = email.message_from_bytes(doc)
                part_idx = 0
                walk_idx = 0
                for part in msg.walk():
                    walk_idx += 1
                    if (
                        walk_idx > MAX_ARCHIVE_ENTRIES * 2
                        or part_idx >= MAX_ARCHIVE_ENTRIES
                        or self._is_timed_out()
                        or self._remaining_extract_budget() <= 0
                    ):
                        break
                    if part.get_content_maintype() == "multipart":
                        continue
                    part_idx += 1
                    fname = part.get_filename()
                    if isinstance(fname, str) and fname:
                        fname_bytes = fname.encode("utf-8", errors="replace")
                        fname_loc = f"{loc}-mime_filename_{part_idx}"
                        self.scan_exploit(fname_bytes, fname_loc)
                        self._capture_stream(fname_loc, fname_bytes)
                    payload = part.get_payload(decode=True)
                    if not isinstance(payload, bytes) or not payload:
                        continue
                    budget = self._remaining_extract_budget()
                    if len(payload) > budget:
                        self.results["skip"] = 1
                        payload = payload[:budget]
                    if len(payload) < 16 and not fname:
                        continue
                    p_digest = hashlib.sha256(payload).digest()
                    if p_digest in seen_payload_hashes:
                        continue
                    seen_payload_hashes.add(p_digest)
                    self._record_extracted(len(payload))
                    safe_name = (
                        re.sub(r"[^A-Za-z0-9._-]", "_", fname)[:64]
                        if isinstance(fname, str) and fname
                        else f"part_{part_idx}"
                    )
                    part_loc = f"{loc}-mime-{safe_name}"
                    am_idx = payload.find(b"ActiveMime", 0, 64)
                    if am_idx != -1:
                        am_budget = self._remaining_extract_budget()
                        dc = self.explode_gzuncompress(
                            payload[am_idx + 10 :], max_output=am_budget, deadline=self._deadline()
                        )[:am_budget]
                        if len(dc) >= am_budget and am_budget > 0:
                            self.results["skip"] = 1
                        self._record_extracted(len(dc))
                        am_loc = f"{part_loc}-activemime"
                        self.analyze(dc, am_loc)
                        self._capture_stream(am_loc, dc)
                    else:
                        if part.get_content_type().lower() == "text/html":
                            # Preserve MIME HTML context so Outlook NTLM rules (e.g. CVE-2026-124194)
                            # match decoded quoted-printable and Base64 HTML email bodies.
                            self.scan_exploit(
                                b"MIME-Version: 1.0\r\nContent-Type: text/html\r\n\r\n" + payload,
                                f"{part_loc}-mime_html",
                            )
                        self.analyze(payload, part_loc)
                        self._capture_stream(part_loc, payload)
            except Exception:
                pass

        xdp_chunks = self._extract_xdp_chunks(doc)
        seen_b64: Set[Tuple[int, bytes, bytes]] = set()
        raw_candidates: List[Tuple[bytes, bool]] = [(c, True) for c in xdp_chunks]
        for m_b64 in itertools.islice(RE_MSO_BASE64.finditer(doc), MAX_ARCHIVE_ENTRIES):
            raw_candidates.append((m_b64.group(1), False))

        for chunk_idx, (raw_block, is_xdp_chunk) in enumerate(raw_candidates):
            if self._is_timed_out() or self._remaining_extract_budget() <= 0:
                break
            # Strip trailing whitespace BEFORE splitting on internal blank lines so Base64 blocks
            # followed by \r\n\r\n--boundary are not truncated to empty bytes.
            block = re.split(rb"(?:\r\n\r\n|\n\n)", raw_block.strip())[-1].strip()
            min_len = 32 if is_xdp_chunk else 64
            if len(block) < min_len:
                continue
            dedup_sig = (len(block), block[:64], block[-64:])
            if dedup_sig in seen_b64:
                continue
            seen_b64.add(dedup_sig)

            is_mso_prefix = block[:3] == b"mso"
            b64_payload = block[3:].strip() if is_mso_prefix else block
            budget = self._remaining_extract_budget()
            b64_payload = b64_payload[: budget * 2]
            try:
                decoded = base64.decodebytes(b64_payload)[:budget]
            except Exception:
                try:
                    cleaned = re.sub(rb"[^A-Za-z0-9+/=]", b"", b64_payload)
                    pad = (-len(cleaned)) % 4
                    if pad:
                        cleaned += b"=" * pad
                    decoded = base64.b64decode(cleaned)[:budget]
                except Exception:
                    continue

            if not decoded:
                continue
            dec_digest = hashlib.sha256(decoded).digest()
            if dec_digest in seen_payload_hashes:
                continue
            seen_payload_hashes.add(dec_digest)

            self._record_extracted(len(decoded))
            am_idx = decoded.find(b"ActiveMime", 0, 64)
            if am_idx != -1:
                am_budget = self._remaining_extract_budget()
                dc = self.explode_gzuncompress(
                    decoded[am_idx + 10 :], max_output=am_budget, deadline=self._deadline()
                )[:am_budget]
                if len(dc) >= am_budget and am_budget > 0:
                    self.results["skip"] = 1
                self._record_extracted(len(dc))
                suffix = "-mso-activemime" if is_mso_prefix else "-b64-activemime"
                stream_loc = f"{loc}{suffix}"
                self.analyze(dc, stream_loc)
                self._capture_stream(stream_loc, dc)
            else:
                if is_xdp_chunk:
                    suffix = f"-xdp_chunk_{chunk_idx}" if chunk_idx > 0 else "-xdp_chunk"
                else:
                    suffix = "-mso" if is_mso_prefix else "-b64"
                stream_loc = f"{loc}{suffix}"
                self.analyze(decoded, stream_loc)
                self._capture_stream(stream_loc, decoded)

    analyze_mso = analyse_mso

    @staticmethod
    def _extract_ps_hex_blocks(doc: bytes) -> List[bytes]:
        """Extract whitespace-bounded hex blocks of length >= 64 without regex backtracking."""
        blocks: List[bytes] = []
        n = len(doc)
        ws = b"\x0a\x0d\x20\x09"
        for m in RE_PS_HEX_RUN.finditer(doc):
            s, e = m.start(), m.end()
            seg = m.group(0)
            if s > 0 and doc[s - 1] not in ws:
                first_ws = -1
                for idx, b in enumerate(seg):
                    if b in ws:
                        first_ws = idx
                        break
                if first_ws == -1:
                    continue
                seg = seg[first_ws + 1 :]
            if e < n and doc[e] not in ws:
                last_ws = -1
                for idx in range(len(seg) - 1, -1, -1):
                    if seg[idx] in ws:
                        last_ws = idx
                        break
                if last_ws == -1:
                    continue
                seg = seg[:last_ws]
            if len(seg) >= 64:
                blocks.append(seg)
        return blocks

    def analyse_ps(self, doc: bytes, loc: str) -> None:
        """Analyze PostScript documents and decode hex-encoded payloads."""
        self.scan_exploit(doc, str(loc))
        self.scan_exec(doc, str(loc))

        candidates = RE_PS_HEX_STRING.findall(doc) + self._extract_ps_hex_blocks(doc)
        i = 0
        for block in candidates[:MAX_ARCHIVE_ENTRIES]:
            if self._is_timed_out() or self._remaining_extract_budget() <= 0:
                break
            budget = self._remaining_extract_budget()
            cleaned = re.sub(rb"[^0-9a-fA-F]", b"", block)[: budget * 2]
            if len(cleaned) < 32:
                continue
            if len(cleaned) % 2 == 1:
                cleaned = cleaned[:-1]
            try:
                obj = bytes.fromhex(cleaned.decode("ascii"))
            except ValueError:
                continue
            self._record_extracted(len(obj))
            self.scan_exploit(obj, str(loc))
            self.scan_exec(obj, str(loc))
            stream_loc = f"{loc}-pshex{i}"
            self.analyze(obj, stream_loc)
            self._capture_stream(stream_loc, obj)
            i += 1

    analyze_ps = analyse_ps

    def dobiff(self, excel_stream: str, data: bytes) -> List[str]:
        """Scan an Excel BIFF8 Workbook/Book stream for Excel 4.0 (XLM) macros."""
        try:
            xlm_macros = parse_biff_xlm(
                excel_stream,
                data,
                max_output=self._remaining_extract_budget(),
                deadline=self._deadline(),
            )
            if xlm_macros:
                self.msg("Found XLM macros")
            return xlm_macros
        except Exception as e:
            self.msg(f"Error parsing BIFF stream {excel_stream}: {e}")
            return []

    def analyse_ole(self, doc: bytes, loc: str) -> Optional[Union[str, Exception]]:
        """Analyze an OLE2 Compound File, extract metadata, decrypt if protected, and scan streams."""
        self.scan_exploit(doc, str(loc))
        self.scan_exec(doc, str(loc))
        hwp = b"HWP Document" in doc

        try:
            ole = _OleFile(doc)

            # Check and attempt decryption in-memory
            if is_ole_encrypted(ole):
                try:
                    self.msg("ole file is encrypted")
                    decrypted_doc = decrypt_ole_document(
                        ole,
                        password=self.password,
                        deadline=self._deadline(),
                    )
                    if decrypted_doc is not None:
                        self._record_extracted(len(decrypted_doc))
                        self.msg("ole file decrypted")
                        myloc = f"{loc}-oledecrypted"
                        self.structure += "oledecrypted"
                        self.analyze(decrypted_doc, myloc)
                        return "ok"
                    self.results["encrypted_unreadable"] = True
                except Exception as e:
                    self.results["encrypted_unreadable"] = True
                    self.msg(e)
                    self.msg(traceback.format_exc())

            meta = _OleMetadata()
            try:
                meta = ole.get_metadata()
                if loc == "root":
                    if meta.author is not None:
                        self.results["ole_author"] = meta.author.decode("utf-8", errors="replace")
                    if meta.company is not None:
                        self.results["ole_company"] = meta.company.decode("utf-8", errors="replace")
                    if meta.last_saved_by is not None:
                        self.results["ole_last_saved_by"] = meta.last_saved_by.decode("utf-8", errors="replace")
                    if meta.title is not None:
                        self.results["ole_title"] = meta.title.decode("utf-8", errors="replace")
                    if meta.create_time is not None:
                        self.results["ole_create_time"] = str(meta.create_time)
                    if meta.last_saved_time is not None:
                        self.results["ole_last_saved_time"] = str(meta.last_saved_time)
            except Exception as e:
                self.msg(e)
                self.msg("issue with metadata")

            if meta.bytes is not None:
                extra = len(doc) - meta.bytes
                if extra > 1000:
                    self.results["results"].setdefault(str(loc), []).append(
                        {
                            "rule": "olefile_end",
                            "desc": f"WARNING: outside end of OLE structure has {extra} bytes",
                            "strings": "",
                            "type": "structure",
                        }
                    )

            for stream_idx, name in enumerate(ole.listdir(streams=True, storages=False)[:MAX_ARCHIVE_ENTRIES]):
                if self._is_timed_out() or self._remaining_extract_budget() <= 0:
                    break
                self.msg(f"OLE Stream {name}")
                name0 = name[0] if isinstance(name, list) and name else str(name)
                try:
                    stream = ole.openstream(name)
                    s = stream.read(self._remaining_extract_budget())
                    self._record_extracted(len(s))

                    if isinstance(name, list):
                        joined_name = "-".join(name)
                        myloc = f"{loc}-stream-{joined_name}"
                        self.structure += f"stream-{joined_name},"
                    else:
                        myloc = f"{loc}-stream-{name}"
                        self.structure += f"stream-{name},"

                    if hwp:
                        hwp_budget = self._remaining_extract_budget()
                        unc = self.explode_gfinflate(
                            s, max_output=hwp_budget, deadline=self._deadline()
                        )
                        if len(unc) > len(s):
                            self.msg("DECOMPRESSED ZLIB STREAM")
                            self._record_extracted(len(unc))
                            s = unc

                    # Check for VBA macro streams in Word ('Macros'), Excel ('_VBA_PROJECT_CUR'), or any 'VBA' storage
                    is_vba_stream = (
                        name0 in ("Macros", "_VBA_PROJECT_CUR", "VBA")
                        or (isinstance(name, list) and any(part.upper() == "VBA" for part in name))
                    )
                    if is_vba_stream:
                        try:
                            unc = decompress_vba_stream(
                                s,
                                max_output=self._remaining_extract_budget(),
                                deadline=self._deadline(),
                            )
                            if len(unc) > 0:
                                self.msg("DECOMPRESSED Macro success")
                                self._record_extracted(len(unc))
                                # Scan raw stream first (catches p-code stomping) before replacing with decompressed source
                                self.scan_exploit(s, f"{myloc}-raw")
                                self.scan_exec(s, f"{myloc}-raw")
                                s = unc
                        except Exception:
                            pass

                    # Decompress Outlook .msg MAPI Compressed RTF streams (LZFu / MELA)
                    if len(s) >= 16 and s[8:12] in (b"LZFu", b"MELA"):
                        try:
                            unc_rtf = decompress_rtf_lzfu(
                                s,
                                max_output=self._remaining_extract_budget(),
                                deadline=self._deadline(),
                            )
                            if unc_rtf:
                                self._record_extracted(len(unc_rtf))
                                lzfu_loc = f"{myloc}-lzfu"
                                self.analyze(unc_rtf, lzfu_loc)
                                self._capture_stream(lzfu_loc, unc_rtf)
                        except Exception:
                            pass

                    if OPENXML_MAGIC in s:
                        elements = self.carve(s, OPENXML_MAGIC)
                        if elements:
                            elements.pop(0)
                        directory = 0
                        for i, elem in enumerate(elements):
                            if self._is_timed_out() or self._remaining_extract_budget() <= 0:
                                break
                            r = self.analyse_openxml(elem, f"{loc}-{name0}-openxml{i}")
                            if "negative" in str(r):
                                joined = b"".join(elements[directory : i + 1])[: self._remaining_extract_budget()]
                                r = self.analyse_openxml(joined, f"{loc}-{name0}-openxml{directory}-{i}")
                                self._capture_stream(f"{loc}-{name0}-openxml{directory}-{i}", joined)
                                directory = i + 1
                            else:
                                self._capture_stream(f"{loc}-{name0}-openxml{i}", elem)

                    if ZLIB_HEADER_MAGIC in s:
                        elements = self.carve(s, ZLIB_HEADER_MAGIC)
                        if elements:
                            elements.pop(0)
                        for element in elements:
                            if self._is_timed_out() or self._remaining_extract_budget() <= 0:
                                break
                            dc = self.explode_gzuncompress(
                                element,
                                max_output=self._remaining_extract_budget(),
                                deadline=self._deadline(),
                            )
                            self._record_extracted(len(dc))
                            gz_loc = f"{loc}-{name0}-gzinflate"
                            self.analyze(dc, gz_loc)
                            self._capture_stream(gz_loc, dc)

                    if PPT_ATOM_MAGIC in s:
                        elements = self.carve(s, PPT_ATOM_MAGIC)
                        if elements:
                            elements.pop(0)
                        for element in elements:
                            if self._is_timed_out() or self._remaining_extract_budget() <= 0:
                                break
                            try:
                                dc = self.explode_gfinflate(
                                    element,
                                    max_output=self._remaining_extract_budget(),
                                    deadline=self._deadline(),
                                )
                                self._record_extracted(len(dc))
                                atom_loc = f"{loc}-{name0}-atom"
                                self.analyze(dc, atom_loc)
                                self._capture_stream(atom_loc, dc)
                            except Exception as e:
                                self.msg(e)

                    try:
                        if len(s) > 100 and is_ole_file(s):
                            nested_loc = f"{loc}-{name0}-ole{stream_idx}"
                            self.analyse_ole(s, nested_loc)
                            self._capture_stream(nested_loc, s)
                    except Exception:
                        pass

                    self.scan_exploit(s, myloc)
                    self.scan_exec(s, myloc)
                    self._capture_stream(str(myloc), s)

                    if name0 in ("Workbook", "Book"):
                        self.msg("Excel workbook calling BIFF")
                        macro = self.dobiff(name0, s)
                        if macro and len(macro) > 1:
                            macro_text = "\n".join(macro).encode("utf-8", errors="replace")
                            biff_loc = f"{myloc}-biff"
                            self.scan_exploit(macro_text, biff_loc)
                            self._capture_stream(biff_loc, macro_text)

                except Exception as e:
                    self.msg(e)
                    self.msg(f"stream corrupted {name0}")

        except Exception as e:
            self.msg(e)
            self.msg("ole failed to parse")
            self.msg(traceback.format_exc())
            return e

        if OPENXML_MAGIC in doc:
            elements = self.carve(doc, OPENXML_MAGIC)
            if elements:
                elements.pop(0)
            directory = 0
            for i, elem in enumerate(elements):
                if self._is_timed_out() or self._remaining_extract_budget() <= 0:
                    break
                r = self.analyse_openxml(elem, f"{loc}-openxml{i}")
                if "negative" in str(r):
                    joined = b"".join(elements[directory : i + 1])
                    r = self.analyse_openxml(joined, f"{loc}openxml-{directory}-{i}")
                    directory = i + 1
                    self._capture_stream(f"{loc}openxml-{directory}-{i}", joined)
                else:
                    self._capture_stream(f"{loc}-openxml{i}", elem)

        return "ok"

    analyze_ole = analyse_ole

    def metadata(self) -> None:
        """Populate ``self.results`` with cryptographic hashes, file size, header hex, and timestamps."""
        self.results["md5"] = hashlib.md5(self.data).hexdigest()
        self.results["sha1"] = hashlib.sha1(self.data).hexdigest()
        self.results["sha256"] = hashlib.sha256(self.data).hexdigest()
        self.results["sha512"] = hashlib.sha512(self.data).hexdigest()
        self.results["size"] = len(self.data)
        self.results["started"] = time.time()
        self.results["version"] = self.__version__
        try:
            self.results["quicksand_exploits.yara"] = os.path.getmtime(self.exploityara)
            self.results["quicksand_exe.yara"] = os.path.getmtime(self.execyara)
            self.results["quicksand_pdf.yara"] = os.path.getmtime(self.pdfyara)
        except OSError:
            self.results["quicksand_exploits.yara"] = 0
            self.results["quicksand_exe.yara"] = 0
            self.results["quicksand_pdf.yara"] = 0
        self.results["header"] = self.data[0:16].hex()

    @staticmethod
    def sum_string(item: str) -> str:
        """Map a structural token to a single ASCII letter based on its character ordinal sum."""
        val = sum(ord(i) for i in item)
        return string.ascii_letters[int(val % len(string.ascii_letters))]

    def fuzz_structure(self) -> str:
        """Compute the ``struzzy`` fuzzy similarity string from ``self.structure``."""
        return "".join(self.sum_string(element) for element in self.structure.split(",") if element)

    @staticmethod
    def _arm_optional_main_thread_timer(timeout_sec: float) -> Tuple[bool, Any]:
        """Arm a POSIX ITIMER_REAL/SIGALRM timer ONLY when safe in the main thread.

        Degrades gracefully (returning ``(False, None)``) when called from worker threads
        (such as Gunicorn or Functions Framework), Windows, or when another SIGALRM handler
        is active—never raising an uncaught ``ValueError``.
        """
        if timeout_sec <= 0:
            return False, None
        if not hasattr(signal, "SIGALRM"):
            return False, None
        if threading.current_thread() is not threading.main_thread():
            return False, None

        def _alarm_handler(_signum: int, _frame: Any) -> None:
            raise _QuickSandTimeout("QuickSand analysis timeout exceeded")

        try:
            prev_handler = signal.getsignal(signal.SIGALRM)
            if prev_handler not in (signal.SIG_DFL, None):
                return False, None
            signal.signal(signal.SIGALRM, _alarm_handler)
            if hasattr(signal, "setitimer"):
                prev_delay, _prev_interval = signal.setitimer(
                    signal.ITIMER_REAL, float(timeout_sec)
                )
                if prev_delay > 0:
                    # Restore pre-existing timer immediately if one was armed
                    signal.setitimer(signal.ITIMER_REAL, prev_delay)
                    signal.signal(signal.SIGALRM, prev_handler)
                    return False, None
            else:
                signal.alarm(max(1, int(timeout_sec)))
            return True, prev_handler
        except (ValueError, OSError, AttributeError, RuntimeError):
            return False, None

    @staticmethod
    def _disarm_optional_main_thread_timer(armed: bool, prev_handler: Any) -> None:
        """Disarm optional main-thread SIGALRM timer and restore previous signal disposition."""
        if not armed:
            return
        try:
            if hasattr(signal, "setitimer"):
                signal.setitimer(signal.ITIMER_REAL, 0.0)
            elif hasattr(signal, "alarm"):
                signal.alarm(0)
            signal.signal(signal.SIGALRM, prev_handler if prev_handler is not None else signal.SIG_DFL)
        except (ValueError, OSError, AttributeError, RuntimeError):
            pass

    def process(self) -> None:
        """Run full document analysis, compute risk ratings and structural hashes, and finalize ``results``."""
        self.metadata()
        armed, prev_handler = self._arm_optional_main_thread_timer(float(self.timeout))
        try:
            self.analyze(self.data, "root")
        except _QuickSandTimeout:
            self.results["skip"] = 1
        finally:
            self._disarm_optional_main_thread_timer(armed, prev_handler)

        if self.results.get("skip") and self.results["score"] == 0:
            self._record_scan_guardrail(
                "root",
                "extraction_limits_reached",
                "WARNING: Document analysis truncated by extraction byte, stream, or timeout limits",
                rank=1,
            )

        self.results["risk"] = "nothing detected"
        self.results["rating"] = 0

        score = self.results["score"]
        exploits = self.results["exploit"]
        executes = self.results["execute"]

        if score > 0:
            if self.results.get("skip") and exploits == 0 and executes == 0 and score == 1 and "extraction_limits_reached" in self._matched_rules:
                self.results["risk"] = "low: analysis truncated by resource or timeout limits"
            else:
                self.results["risk"] = "risky active content"
            self.results["rating"] = 1

        if score >= 6 or (executes >= 1 and score >= 5):
            self.results["risk"] = "high risk active content"
            self.results["rating"] = 2

        if exploits == 1 and score < 10 and executes == 0:
            self.results["risk"] = "risk of exploit"
            self.results["rating"] = 2

        if (
            (exploits >= 1 and score >= 10)
            or exploits >= 2
            or (executes >= 1 and (exploits >= 1 or score >= 10))
        ):
            self.results["risk"] = "high risk of exploit"
            self.results["rating"] = 3

        if self.aiyara is not None or self._ai_findings:
            ai_exp = len(self._ai_exploit_rules)
            ai_warn = len(self._ai_warning_rules)
            ai_feat = len(self._ai_feature_rules)
            max_sev = "high" if ai_exp > 0 else ("medium" if ai_warn > 0 else ("low" if ai_feat > 0 else "none"))
            self.results["ai_safety"] = {
                "safe": ai_exp == 0 and ai_warn == 0,
                "prompt_injection_detected": ai_exp > 0,
                "encrypted_unreadable": bool(self.results.get("encrypted_unreadable", False)),
                "exploit_count": ai_exp,
                "warning_count": ai_warn,
                "feature_count": ai_feat,
                "max_severity": max_sev,
                "findings": self._ai_findings,
            }
            if ai_exp > 0 and self.results["rating"] < 3:
                self.results["rating"] = 3
                self.results["risk"] = "high: AI prompt injection or active content"

        self.structure = self.structure.rstrip(",")
        self.results["structhash"] = hashlib.md5(self.structure.encode("utf-8")).hexdigest()
        self.results["structure"] = self.structure
        self.results["structhash_version"] = "1.0.3"
        self.results["structhash_elements"] = (self.structure.count(",") + 1) if self.structure else 0
        self.results["struzzy"] = self.fuzz_structure()

        self.results["finished"] = time.time()
        self.results["elapsed"] = self.results["finished"] - self.results["started"]

    def analyze(self, doc: bytes, loc: str) -> None:
        """Detect the format of ``doc`` and dispatch to the corresponding format analyzer.

        Args:
            doc: Raw document or stream bytes to analyze.
            loc: Hierarchical stream location identifier (e.g. ``"root"`` or ``"root-stream-Macros"``).
        """
        if self._is_timed_out() or self._depth > MAX_NESTING_DEPTH:
            return
        self._analyzed_streams += 1
        if self._analyzed_streams > MAX_TOTAL_STREAMS:
            self.results["skip"] = 1
            return
        self._depth += 1
        try:
            doc_type = self.check_header(doc)
            self.msg(f"{doc_type} SCAN {loc}")
            self.structure += f"{doc_type}:{loc},"

            if loc == "root":
                self.results["type"] = doc_type

            if doc_type == "ole":
                self.analyse_ole(doc, loc)
            elif doc_type == "cart":
                self.analyse_cart(doc, loc)
            elif doc_type in ("openxml", "zip"):
                self.analyse_openxml(doc, loc)
            elif doc_type == "rtf":
                self.analyse_rtf(doc, loc)
            elif doc_type == "xdp":
                self.scan_pdf(doc, loc)
                self.analyse_mso(doc, loc)
            elif doc_type == "mso":
                self.analyse_mso(doc, loc)
            elif doc_type == "pdf":
                self.analyse_pdf(doc, loc)
            elif doc_type == "ps":
                self.analyse_ps(doc, loc)
            else:
                self.scan_exploit(doc, loc)
                self.scan_exec(doc, loc)
                # Decompress zlib-compressed Shockwave Flash (CWS) streams within budget
                if len(doc) > 8 and doc[:3] == b"CWS" and self._remaining_extract_budget() > 0:
                    swf_budget = self._remaining_extract_budget()
                    swf_body = self.explode_gzuncompress(
                        doc[8:], max_output=swf_budget, deadline=self._deadline()
                    )
                    if swf_body:
                        swf_unc = (b"FWS" + doc[3:8] + swf_body)[:swf_budget]
                        if len(swf_body) >= swf_budget:
                            self.results["skip"] = 1
                        self._record_extracted(len(swf_unc))
                        swf_loc = f"{loc}-swf_decompressed"
                        self.scan_exploit(swf_unc, swf_loc)
                        self.scan_exec(swf_unc, swf_loc)
                        self._capture_stream(swf_loc, swf_unc)
                # Decompress GZIP (.gz) streams safely within uncompressed output budget
                elif len(doc) > 10 and doc[:3] == GZIP_MAGIC and self._remaining_extract_budget() > 0:
                    gz_budget = self._remaining_extract_budget()
                    try:
                        gz_unc, gz_trunc = _bounded_zlib_decompress(
                            doc, wbits=zlib.MAX_WBITS | 16, max_output=gz_budget, deadline=self._deadline()
                        )
                        if gz_trunc:
                            self.results["skip"] = 1
                        if gz_unc:
                            self._record_extracted(len(gz_unc))
                            gz_loc = f"{loc}-gunzip"
                            self.analyze(gz_unc, gz_loc)
                            self._capture_stream(gz_loc, gz_unc)
                    except Exception:
                        pass
                # Inspect MS Cabinet (.cab) headers, filenames, and bounded NONE/MSZIP streams
                elif len(doc) >= 36 and doc[:8] == CAB_MAGIC and self._remaining_extract_budget() > 0:
                    cab_budget = self._remaining_extract_budget()
                    cab_names, cab_files, cab_exceeded = _inspect_cab_container(
                        doc, max_output=cab_budget, deadline=self._deadline()
                    )
                    if cab_exceeded:
                        self.results["skip"] = 1
                    if cab_names:
                        cab_names_blob = "\n".join(cab_names).encode("utf-8", errors="replace")
                        cab_names_loc = f"{loc}-cab_filenames"
                        self.scan_exploit(cab_names_blob, cab_names_loc)
                        self._capture_stream(cab_names_loc, cab_names_blob)
                    for cab_idx, (cab_fname, cab_bytes) in enumerate(cab_files[:MAX_CARVED_ELEMENTS]):
                        if self._is_timed_out() or self._remaining_extract_budget() <= 0:
                            break
                        capped_cab = cab_bytes[: self._remaining_extract_budget()]
                        self._record_extracted(len(capped_cab))
                        cab_loc = f"{loc}-cab_{cab_idx}_{cab_fname}"
                        self.analyze(capped_cab, cab_loc)
                        self._capture_stream(cab_loc, capped_cab)
                # Inspect Windows Shell Link (.lnk) structural metadata (CVE-2025-9491 / CVE-2024-38217)
                elif len(doc) >= 76 and doc[:20] == LNK_MAGIC:
                    lnk_meta = _inspect_lnk_container(doc)
                    if lnk_meta:
                        lnk_loc = f"{loc}-lnk_meta"
                        self.scan_exploit(lnk_meta, lnk_loc)
                        self.scan_exec(lnk_meta, lnk_loc)
                        self._capture_stream(lnk_loc, lnk_meta)
            norm_doc = normalize_unicode_evasion(doc)
            if norm_doc:
                norm_loc = f"{loc}-unicode_normalized"
                self.scan_exploit(norm_doc, norm_loc)
                self._capture_stream(norm_loc, norm_doc)
        finally:
            self._depth -= 1

    analyse = analyze

    @staticmethod
    def check_header(doc: bytes) -> str:
        """Identify the document container format from its header bytes.

        Args:
            doc: Raw document or stream bytes.

        Returns:
            Format identifier string: ``"rtf"``, ``"ole"``, ``"cart"``, ``"openxml"``,
            ``"zip"``, ``"pdf"``, ``"xdp"``, ``"mso"``, ``"ps"``, or ``"data"``.
        """
        if not doc:
            return "data"
        head256 = doc[:256]
        head1024 = doc[:1024]
        head16k = doc[:16384]
        if RE_RTF_HEADER.search(head256) or doc.startswith(b"{\\rt"):
            return "rtf"
        elif doc[:4] == OLE_MAGIC_SHORT:
            return "ole"
        elif is_cart_file(doc):
            return "cart"
        elif (
            doc[:20] == LNK_MAGIC
            or doc[:8] == CAB_MAGIC
            or doc[:3] == GZIP_MAGIC
            or doc.startswith((b"Rar!", b"MZ", b"CWS", b"FWS", b"7z\xbc\xaf"))
            or doc[7:14] == b"**ACE**"
        ):
            return "data"
        elif doc[:5] == b"%PDF-":
            return "pdf"
        elif OPENXML_MAGIC_SHORT in doc:
            return "openxml"
        elif doc[:2] == b"PK":
            return "zip"
        elif head256.lstrip(b"\xef\xbb\xbf \t\r\n")[:5].lower() == b"<?xml":
            if RE_XDP_HEADER.search(head1024):
                return "xdp"
            return "mso"
        elif RE_PDF_HEADER.search(head1024):
            return "pdf"
        elif RE_XDP_HEADER.search(head1024):
            return "xdp"
        elif doc[:4] == b"%!PS":
            return "ps"
        elif RE_MIME_HEADER.search(head256):
            return "mso"
        else:
            # Restrict extended 16KB MIME/.eml detection strictly to NUL-free RFC 5322 header blocks
            hdr_end = len(head16k)
            for sep in (b"\r\n\r\n", b"\n\n"):
                sep_idx = head16k.find(sep)
                if sep_idx != -1 and sep_idx < hdr_end:
                    hdr_end = sep_idx
            mime_hdr = head16k[:hdr_end]
            if b"\x00" not in mime_hdr and (
                RE_MIME_HEADER_LINE.search(mime_hdr) or RE_MIME_CONTENT_TYPE.search(mime_hdr)
            ):
                return "mso"
            if RE_XML_HEADER.search(head256):
                return "mso"
            return "data"

    checkHeader = check_header


# =====================================================================
# Command-Line Interface (CLI) & Windows Executable Entry Point
# =====================================================================


class BytesDump(json.JSONEncoder):
    """JSON encoder that safely serializes raw ``bytes`` objects to UTF-8 strings."""

    def default(self, obj: Any) -> Any:
        """Convert ``bytes`` to UTF-8 string (replacing invalid sequences) for JSON output."""
        if isinstance(obj, bytes):
            return obj.decode(errors="replace")
        return json.JSONEncoder.default(self, obj)


def keys_string(d: Any) -> Any:
    """Recursively convert ``bytes`` keys inside dictionaries and sequences to strings.

    Args:
        d: Arbitrary dictionary, list, tuple, set, or scalar value.

    Returns:
        Data structure with all dictionary keys normalized to ``str``.
    """
    if not isinstance(d, dict):
        if isinstance(d, (tuple, list, set)):
            return [keys_string(x) for x in d]
        return d

    rval: Dict[str, Any] = {}
    for k, v in d.items():
        if isinstance(k, bytes):
            k = k.decode(errors="replace")
        if isinstance(v, dict):
            v = keys_string(v)
        elif isinstance(v, (tuple, list, set)):
            v = [keys_string(x) for x in v]
        rval[str(k)] = v
    return rval


def txt_out(results: Dict[str, Any]) -> str:
    """Format a QuickSand ``results`` dictionary as a human-readable text report.

    Args:
        results: Completed ``qs.results`` dictionary.

    Returns:
        Formatted multi-line text report string.
    """
    out = f"QuickSand Results {results['version']}\n\nMETADATA\n\n"
    out += f"{'filename':<20}: {results['filename']}\n"
    out += f"{'type':<20}: {results['type']}\n"
    out += f"{'md5':<20}: {results['md5']}\n"
    out += f"{'sha1':<20}: {results['sha1']}\n"
    out += f"{'sha256':<20}: {results['sha256']}\n"
    out += f"{'size':<20}: {results['size']}\n"
    if isinstance(results.get("cart"), dict):
        cart_info = results["cart"]
        if cart_info.get("name"):
            out += f"{'cart_name':<20}: {cart_info['name']}\n"
        if cart_info.get("payload_sha256"):
            out += f"{'payload_sha256':<20}: {cart_info['payload_sha256']}\n"
    if results.get("encrypted_unreadable"):
        out += f"{'encrypted_locked':<20}: True\n"
    out += "\n"
    out += f"{'started':<20}: {results['started']}\n"
    out += f"{'finished':<20}: {results['finished']}\n"
    out += f"{'elapsed':<20}: {results['elapsed']}\n"
    out += f"\n\nSIMILARITY {results['structhash_version']}\n\n"
    out += f"{'structhash':<20}: {results['structhash']}\n"
    out += f"{'struzzy':<20}: {results['struzzy']}\n"
    out += f"{'header':<20}: {results['header']}\n"
    out += "\n\nRESULT\n\n"
    out += f"{'risk':<20}: {results['risk']}\n"
    out += f"{'score':<20}: {results['score']}\n\n"
    out += json.dumps(keys_string(results["results"]), cls=BytesDump, sort_keys=True, indent=4) + "\n"
    return out


def save_streams(streams: Dict[str, bytes], output_dir: Path, prefix: str = "") -> None:
    """Write extracted stream bytes to sanitized filenames inside ``output_dir``.

    Args:
        streams: Mapping of stream location names to raw stream ``bytes``.
        output_dir: Destination directory ``Path``.
        prefix: Optional filename prefix (e.g., ``"<md5>_"`` when scanning a directory).
    """
    safe_prefix = re.sub(r"[^a-zA-Z0-9-_]", "_", str(prefix))[:64]
    for item, content in streams.items():
        safe_name = re.sub(r"[^a-zA-Z0-9-_]", "_", str(item))
        if len(safe_name) > 160:
            digest = hashlib.md5(safe_name.encode("utf-8", errors="replace")).hexdigest()[:12]
            safe_name = f"{safe_name[:145]}_{digest}"
        file_path = output_dir / f"{safe_prefix}{safe_name}"
        with open(file_path, "wb") as f:
            f.write(content if isinstance(content, bytes) else str(content).encode("utf-8", errors="replace"))


def process_file(file_path: str, args: argparse.Namespace) -> None:
    """Analyze a single file from the CLI and write/print the formatted report.

    Args:
        file_path: Path to the document file to analyze.
        args: Parsed CLI ``argparse.Namespace``.
    """
    qs = quicksand(
        file_path,
        debug=args.verbose,
        capture=args.capture,
        strings=args.yara,
        timeout=args.timeout,
        exploityara=args.exploit,
        execyara=args.exe,
        pdfyara=args.pdf,
        rules_dir=getattr(args, "rules_dir", None),
        extrayara=getattr(args, "extra_rules", None),
        aiyara=getattr(args, "ai_rules", None),
        enable_ai=True if getattr(args, "ai_safety", False) else None,
        password=args.password,
    )
    qs.process()

    if args.dropdir:
        drop_dir = Path(args.dropdir)
        if not drop_dir.exists():
            drop_dir.mkdir(parents=True, exist_ok=True)
            print(f"Creating directory {args.dropdir}")

        if drop_dir.is_dir():
            save_streams(qs.results.get("streams", {}), drop_dir)
        else:
            print(f"Unable to write to {args.dropdir}")

    if args.out:
        with open(args.out, "w", encoding="utf-8", errors="replace") as outfile:
            if args.format == "json":
                json.dump(keys_string(qs.results), outfile, cls=BytesDump, sort_keys=True, indent=4)
            else:
                outfile.write(txt_out(qs.results))
    else:
        if args.format == "json":
            print(json.dumps(keys_string(qs.results), cls=BytesDump, sort_keys=True, indent=4))
        else:
            print(txt_out(qs.results))


def process_directory(dir_path: str, args: argparse.Namespace) -> None:
    """Analyze all files in a directory from the CLI and write/print the formatted report.

    Args:
        dir_path: Path to the directory of documents to analyze.
        args: Parsed CLI ``argparse.Namespace``.
    """
    results = quicksand.readDir(
        dir_path,
        debug=args.verbose,
        capture=args.capture,
        strings=args.yara,
        timeout=args.timeout,
        exploityara=args.exploit,
        execyara=args.exe,
        pdfyara=args.pdf,
        rules_dir=getattr(args, "rules_dir", None),
        extrayara=getattr(args, "extra_rules", None),
        aiyara=getattr(args, "ai_rules", None),
        enable_ai=True if getattr(args, "ai_safety", False) else None,
        password=args.password,
    )

    if args.dropdir:
        drop_dir = Path(args.dropdir)
        if not drop_dir.exists():
            drop_dir.mkdir(parents=True, exist_ok=True)
            print(f"Creating directory {args.dropdir}")

        if drop_dir.is_dir():
            for _doc_path, doc_results in results.items():
                if "streams" in doc_results:
                    prefix = f"{doc_results['md5']}_"
                    save_streams(doc_results["streams"], drop_dir, prefix)
        else:
            print(f"Unable to write to {args.dropdir}")

    if args.out:
        with open(args.out, "w", encoding="utf-8", errors="replace") as outfile:
            if args.format == "json":
                json.dump(keys_string(results), outfile, cls=BytesDump, sort_keys=True, indent=4)
            else:
                for _doc_path, doc_results in results.items():
                    outfile.write(txt_out(doc_results))
    else:
        if args.format == "json":
            print(json.dumps(keys_string(results), cls=BytesDump, sort_keys=True, indent=4))
        else:
            for _doc_path, doc_results in results.items():
                print(txt_out(doc_results))
                print("\n\n")


def main(args: Optional[List[str]] = None) -> argparse.Namespace:
    """QuickSand CLI entry point (cross-platform & Windows executable compatible).

    Args:
        args: Optional argument list to parse (defaults to ``sys.argv[1:]``).

    Returns:
        Parsed ``argparse.Namespace`` object.
    """
    if hasattr(sys.stdout, "reconfigure"):
        try:
            sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass

    epilog = (
        "examples:\n"
        "  quicksand suspicious.doc\n"
        "  quicksand -f txt -y invoice.pdf\n"
        "  quicksand -p VelvetSweatshop encrypted.xls\n"
        "  quicksand -p infected1 sample.zip\n"
        "  quicksand sample.doc.cart\n"
        "  quicksand -d extracted_streams/ -o report.json samples_dir/\n"
        "  quicksand --update --api-key $MALWARETRACKER_API_KEY\n"
        "  quicksand --rules-info\n"
    )
    parser = argparse.ArgumentParser(
        prog="quicksand",
        description=(
            f"QuickSand v{quicksand.__version__} - Document and PDF malware analysis tool.\n"
            "Scans nested streams inside Office (OLE2, OpenXML, RTF, VBA, XLM), PDF,\n"
            "ZIP (including ZipCrypto & WinZip AES passwords), CaRT (.cart), MIME/ActiveMime,\n"
            "PostScript, and OneNote files using YARA signatures."
        ),
        epilog=epilog,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "document",
        nargs="?",
        default=None,
        type=str,
        help="path to a document file or directory of documents to scan",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {quicksand.__version__}",
    )

    scan_group = parser.add_argument_group("analysis & extraction options")
    scan_group.add_argument(
        "-v", "--verbose",
        help="enable verbose diagnostic logging during analysis",
        action="store_true",
    )
    scan_group.add_argument(
        "-c", "--capture",
        help="capture decoded stream contents in results",
        action="store_true",
    )
    scan_group.add_argument(
        "-y", "--yara",
        help="include matched YARA string offsets and previews in output",
        action="store_true",
    )
    scan_group.add_argument(
        "-t", "--timeout",
        help="per-file analysis timeout in seconds (default: 0 = unlimited)",
        default=0,
        type=int,
        metavar="SECONDS",
    )
    scan_group.add_argument(
        "-p", "--password",
        help="password for decrypting protected Office documents, ZIP archives, and CaRT files",
        default=None,
        type=str,
        metavar="PASSWORD",
    )
    scan_group.add_argument(
        "-d", "--dropdir",
        help="directory to write extracted binary streams to (implies --capture)",
        default=None,
        type=str,
        metavar="DIR",
    )

    out_group = parser.add_argument_group("output options")
    out_group.add_argument(
        "-f", "--format",
        help="report output format: 'json' or 'txt' (default: json)",
        type=str,
        choices=["json", "txt"],
        default="json",
    )
    out_group.add_argument(
        "-o", "--out",
        help="write report output to FILE instead of stdout",
        default=None,
        type=str,
        metavar="FILE",
    )

    rules_group = parser.add_argument_group("custom YARA signature & feed options")
    rules_group.add_argument(
        "-e", "--exploit",
        help="custom path to exploit YARA rules (default: resolved quicksand_exploits.yara)",
        default=None,
        type=str,
        metavar="FILE",
    )
    rules_group.add_argument(
        "-x", "--exe",
        help="custom path to executable YARA rules (default: resolved quicksand_exe.yara)",
        default=None,
        type=str,
        metavar="FILE",
    )
    rules_group.add_argument(
        "-a", "--pdf",
        help="custom path to PDF YARA rules (default: resolved quicksand_pdf.yara)",
        default=None,
        type=str,
        metavar="FILE",
    )
    rules_group.add_argument(
        "--rules-dir",
        help="directory containing quicksand_{exploits,exe,pdf}.yara (overrides QUICKSAND_RULES_DIR)",
        default=None,
        type=str,
        metavar="DIR",
    )
    rules_group.add_argument(
        "--extra-rules",
        help="additional YARA rule file to scan across all extracted streams (repeatable; also reads QUICKSAND_EXTRA_RULES)",
        action="append",
        default=None,
        type=str,
        metavar="FILE",
    )
    rules_group.add_argument(
        "--ai-safety", "--ai",
        dest="ai_safety",
        help="enable AI/RAG prompt-injection scanning using Pro quicksand_ai_safety.yara (also reads QUICKSAND_ENABLE_AI=1)",
        action="store_true",
    )
    rules_group.add_argument(
        "--ai-rules",
        help="explicit path to quicksand_ai_safety.yara (implies --ai-safety)",
        default=None,
        type=str,
        metavar="FILE",
    )
    rules_group.add_argument(
        "--update", "--update-rules",
        dest="update",
        help="sync latest YARA signatures from the configured signature feed (e.g. api.malwaretracker.com Pro)",
        action="store_true",
    )
    rules_group.add_argument(
        "--force-update",
        help="force re-downloading signatures during --update even if local digests match",
        action="store_true",
    )
    rules_group.add_argument(
        "--feed-url",
        help=f"signature feed base URL (default: QUICKSAND_FEED_URL or {DEFAULT_FEED_URL})",
        default=None,
        type=str,
        metavar="URL",
    )
    rules_group.add_argument(
        "--api-key",
        help="API key for Pro signature feed (default: MALWARETRACKER_API_KEY or QUICKSAND_API_KEY)",
        default=None,
        type=str,
        metavar="KEY",
    )
    rules_group.add_argument(
        "--rules-info",
        help="display active YARA rule paths, sources, hashes, and feed metadata as JSON",
        action="store_true",
    )

    parsed_args = parser.parse_args(args)

    if parsed_args.update:
        try:
            update_result = update_rules(
                api_key=parsed_args.api_key,
                feed_url=parsed_args.feed_url,
                target_dir=parsed_args.rules_dir,
                force=parsed_args.force_update,
            )
            print(json.dumps(update_result, indent=2, sort_keys=True))
        except Exception as exc:
            print(f"Error updating YARA signatures: {exc}", file=sys.stderr)
            sys.exit(1)
        if not parsed_args.document and not parsed_args.rules_info:
            return parsed_args

    if parsed_args.rules_info:
        print(json.dumps(get_rules_info(rules_dir=parsed_args.rules_dir), indent=2, sort_keys=True))
        if not parsed_args.document:
            return parsed_args

    if not parsed_args.document:
        parser.error("the following arguments are required: document")

    if parsed_args.dropdir:
        parsed_args.capture = True

    input_path = Path(parsed_args.document)
    if input_path.is_file():
        process_file(str(input_path), parsed_args)
    elif input_path.is_dir():
        process_directory(str(input_path), parsed_args)
    else:
        print(f"Error: '{parsed_args.document}' is not a valid file or directory")
        sys.exit(1)

    return parsed_args


if __name__ == "__main__":
    main()

