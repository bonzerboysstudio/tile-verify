#!/usr/bin/env python3
"""Verify a numbered Bonzer Boys tile against its record on Bitcoin.

Reads the NXP NTAG 424 DNA chip in the tile with a USB NFC reader (PC/SC), then checks:

  1. Chip: NTAG 424 DNA, its UID and the NXP originality signature (genuine NXP silicon).
  2. Chip record: NDEF record 2, text "BNZR <serial> <batch> tx <txid>"; record 1 (the link) is shown
     by domain only.
  3. Bitcoin: the transaction <txid>, its OP_RETURN note, the block it was confirmed in.
  4. Optional --owner-key: AuthenticateEV2First with key 2 proves the chip holds the owner key.

It never contacts bonzerboys.com or fwdr. Default block explorer: mempool.space (Esplora API).
Use --esplora URL for another explorer or --node URL for your own Bitcoin Core.

Byte values follow the NXP NT4H2421Gx data sheet (Rev. 3.0) and NXP application note AN12196
"NTAG 424 DNA and NTAG 424 DNA TagTamper features and hints" (Rev. 2.0, 4 March 2025).

Python 3.11+. Dependencies: cryptography, requests, and pyscard for the reader (imported only when a
reader is used, so --offline and the tests run without it). MIT licence.
"""
from __future__ import annotations

import argparse
import datetime as _dt
import getpass
import hashlib
import json
import os
import re
import sys
from dataclasses import dataclass, field
from typing import Callable, Optional
from urllib.parse import urlparse

DEFAULT_ESPLORA = "https://mempool.space"
UID_RE = re.compile(r"^[0-9A-F]{14}$")
TXID_RE = re.compile(r"^[0-9a-f]{64}$")
KEY_RE = re.compile(r"^[0-9a-fA-F]{32}$")
# NDEF record 2, written at provisioning: "BNZR <serial> <batch> tx <txid>", serial may contain a space.
CHIP_RECORD_RE = re.compile(r"^BNZR (?P<serial>.+?) (?P<batch>\S+) tx (?P<txid>[0-9a-fA-F]{64})$")
OWNER_KEY_NO = 0x02


class VerifyError(Exception):
    """Something went wrong talking to the chip, a reader or the network."""


# =========================================================================== chip transport

Transmit = Callable[[list[int]], tuple[list[int], int, int]]


class Tag:
    """APDUs to a tag through a PC/SC reader (or a fake transport in the tests)."""

    def __init__(self, transmit: Transmit, atr: Optional[bytes] = None):
        self._tx = transmit
        self.atr = atr

    def send(self, apdu: list[int]) -> tuple[bytes, int, int]:
        data, sw1, sw2 = self._tx(list(apdu))
        if sw1 == 0x61:  # ISO 7816: more data waiting, fetch it with GET RESPONSE
            more, sw1, sw2 = self._tx([0x00, 0xC0, 0x00, 0x00, sw2])
            data = list(data) + list(more)
        return bytes(data), sw1, sw2


class PcscReader:
    """Opens the first contactless reader (ACR122U, ACR1252 and others) and the tag on it."""

    def __init__(self, name: Optional[str] = None):
        self.name = name
        self._conn = None

    def __enter__(self) -> Tag:
        try:
            from smartcard.Exceptions import CardConnectionException, NoCardException
            from smartcard.System import readers
        except ImportError as e:
            raise VerifyError("pyscard is not installed: run  pip install -r requirements.txt") from e
        found = readers()
        if not found:
            raise VerifyError("No NFC reader found. Is the USB reader plugged in?")
        if self.name:
            reader = next((r for r in found if self.name.lower() in str(r).lower()), None)
            if reader is None:
                raise VerifyError(f"No reader matching '{self.name}'. Found: {', '.join(map(str, found))}")
        else:
            # The contactless slot first: the ACR1252 also lists a SAM (card) slot.
            reader = next((r for r in found if "PICC" in str(r)), None) or found[0]
        self._conn = reader.createConnection()
        try:
            self._conn.connect()
        except (NoCardException, CardConnectionException) as e:
            raise VerifyError(f"Reader '{reader}' is there, but no tile is on it. Put the tile on the reader.") from e
        try:
            atr = bytes(self._conn.getATR())
        except Exception:
            atr = None
        return Tag(lambda apdu: self._conn.transmit(apdu), atr)

    def __exit__(self, *exc) -> None:
        try:
            self._conn.disconnect()
        except Exception:
            pass


# =========================================================================== NTAG 424 DNA read path
#
# Commands sent to the chip by the read path (none of them changes the chip):
#   FF CA 00 00 00                      reader: get UID
#   90 3C 00 00 01 00 00                Read_Sig, NXP originality signature (DS 10.10.1, AN12196 Table 30)
#   90 60 00 00 00, 90 AF 00 00 00      GetVersion, three frames (DS 10.5.2, AN12196 Table 12)
#   00 A4 04 0C 07 D2760000850101 00    ISOSelectFile, NDEF application by DF name (AN12196 Table 9)
#   00 A4 00 0C 02 E103 / E104          ISOSelectFile, CC file / NDEF file
#   00 B0 <offset> <length>             ISOReadBinary
# With --owner-key also:
#   90 71 00 00 02 02 00 00, 90 AF ...  AuthenticateEV2First with key 2 (AN12196 section 5.6). Reads nothing,
#                                       writes nothing; it only proves the chip and the reader share the key.

NDEF_APP_DF_NAME = bytes.fromhex("D2760000850101")
FID_CC = 0xE103
FID_NDEF = 0xE104

# NXP originality-signature public key for NTAG 424 DNA: curve secp224r1, SEC1 uncompressed (04 | X | Y).
# Source: NXP AN12196 Rev. 2.0 (4 March 2025), section 7.2 "Asymmetric check", Table 30. The test suite checks
# it against that table's own example (UID 04518DFAA96180). Data sheet NT4H2421Gx Rev. 3.0, 10.10.1: the UID
# is signed directly, without hashing.
NXP_ORIGINALITY_PUBKEY_HEX = (
    "04"
    "8A9B380AF2EE1B98DC417FECC263F8449C7625CECE82D9B916C992DA"
    "209D68422B81EC20B65A66B5102A61596AF3379200599316A00A1410"
)

DESFIRE_STATUS = {
    0x00: "OK", 0x0B: "COMMAND_NOT_FOUND", 0x0C: "COMMAND_FORMAT_ERROR", 0x1C: "ILLEGAL_COMMAND_CODE",
    0x1E: "INTEGRITY_ERROR", 0x40: "NO_SUCH_KEY", 0x7E: "LENGTH_ERROR", 0x9D: "PERMISSION_DENIED",
    0x9E: "PARAMETER_ERROR", 0xAD: "AUTHENTICATION_DELAY", 0xAE: "AUTHENTICATION_ERROR",
    0xAF: "ADDITIONAL_FRAME", 0xBE: "BOUNDARY_ERROR", 0xCA: "COMMAND_ABORTED", 0xEE: "MEMORY_ERROR",
    0xF0: "FILE_NOT_FOUND",
}


def sw_text(sw1: int, sw2: int) -> str:
    if sw1 == 0x91:
        return f"SW 91 {sw2:02X} {DESFIRE_STATUS.get(sw2, '')}".rstrip()
    return f"SW {sw1:02X} {sw2:02X}"


def native(tag: Tag, cmd: int, data: bytes = b"") -> tuple[list[bytes], int, int]:
    """Native command wrapped in ISO 7816 (CLA 90), following 91 AF additional frames."""
    apdu = [0x90, cmd, 0x00, 0x00] + ([len(data)] + list(data) if data else []) + [0x00]
    frames: list[bytes] = []
    sw1 = sw2 = 0
    for _ in range(6):
        out, sw1, sw2 = tag.send(apdu)
        frames.append(out)
        if (sw1, sw2) != (0x91, 0xAF):
            break
        apdu = [0x90, 0xAF, 0x00, 0x00, 0x00]
    return frames, sw1, sw2


def is_ntag424_version(frame1: bytes) -> bool:
    """GetVersion frame 1: vendor 04h (NXP), type 04h (NTAG), storage size 11h."""
    return len(frame1) >= 7 and frame1[0] == 0x04 and frame1[1] == 0x04 and frame1[5] == 0x11


def verify_originality(uid: bytes, signature: bytes, public_key_hex: Optional[str] = None) -> bool:
    """ECDSA on secp224r1 over the raw 7-byte UID (no hash: the UID left-padded to 28 bytes is the digest)."""
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec, utils

    if len(signature) != 56 or len(uid) != 7:
        return False
    key = ec.EllipticCurvePublicKey.from_encoded_point(
        ec.SECP224R1(), bytes.fromhex(public_key_hex or NXP_ORIGINALITY_PUBKEY_HEX))
    der = utils.encode_dss_signature(int.from_bytes(signature[:28], "big"), int.from_bytes(signature[28:], "big"))
    try:
        key.verify(der, uid.rjust(28, b"\x00"), ec.ECDSA(utils.Prehashed(hashes.SHA224())))
        return True
    except InvalidSignature:
        return False


def read_signature(tag: Tag) -> tuple[Optional[bytes], str]:
    frames, sw1, sw2 = native(tag, 0x3C, b"\x00")
    data = b"".join(frames)
    # 91 00 per the data sheet. AN12196 Table 30 prints the answer ending 91 90; the signature decides either way.
    if sw1 == 0x91 and sw2 in (0x00, 0x90) and len(data) == 56:
        return data, ""
    return None, sw_text(sw1, sw2)


def _select_fid(tag: Tag, fid: int) -> tuple[int, int]:
    _, sw1, sw2 = tag.send([0x00, 0xA4, 0x00, 0x0C, 0x02, fid >> 8, fid & 0xFF])
    return sw1, sw2


def _read_binary(tag: Tag, offset: int, length: int) -> bytes:
    out = b""
    while length > 0:
        n = min(length, 0x80)
        data, sw1, sw2 = tag.send([0x00, 0xB0, (offset >> 8) & 0x7F, offset & 0xFF, n])
        if (sw1, sw2) != (0x90, 0x00):
            raise VerifyError(f"reading the chip at byte {offset} failed ({sw_text(sw1, sw2)})")
        if not data:
            break
        out += data
        offset += len(data)
        length -= len(data)
    return out


def read_ndef_message(tag: Tag) -> bytes:
    """Select the NDEF application, find the NDEF file from the CC file, return the NDEF message."""
    _, sw1, sw2 = tag.send([0x00, 0xA4, 0x04, 0x0C, len(NDEF_APP_DF_NAME)] + list(NDEF_APP_DF_NAME) + [0x00])
    if (sw1, sw2) != (0x90, 0x00):
        raise VerifyError(f"selecting the NDEF application failed ({sw_text(sw1, sw2)})")
    fid, max_size = FID_NDEF, 0x100
    if _select_fid(tag, FID_CC) == (0x90, 0x00):
        cc = _read_binary(tag, 0, 0x0F)
        if len(cc) >= 15 and cc[7] == 0x04 and cc[8] >= 6:  # NDEF-File_Ctrl_TLV
            fid = (cc[9] << 8) | cc[10]
            max_size = (cc[11] << 8) | cc[12]
    sw = _select_fid(tag, fid)
    if sw != (0x90, 0x00):
        raise VerifyError(f"selecting NDEF file {fid:04X}h failed ({sw_text(*sw)})")
    nlen_b = _read_binary(tag, 0, 2)
    nlen = int.from_bytes(nlen_b, "big") if len(nlen_b) == 2 else 0
    nlen = min(nlen, max(0, max_size - 2))
    return _read_binary(tag, 2, nlen) if nlen else b""


URI_PREFIXES = {
    0x00: "", 0x01: "http://www.", 0x02: "https://www.", 0x03: "http://", 0x04: "https://",
}


@dataclass
class NdefRecord:
    tnf: int
    rtype: bytes
    payload: bytes

    def uri(self) -> Optional[str]:
        if self.tnf == 0x01 and self.rtype == b"U" and self.payload:
            return URI_PREFIXES.get(self.payload[0], "") + self.payload[1:].decode("utf-8", "replace")
        return None

    def text(self) -> Optional[str]:
        if self.tnf == 0x01 and self.rtype == b"T" and self.payload:
            status = self.payload[0]
            lang_len = status & 0x3F
            enc = "utf-16" if status & 0x80 else "utf-8"
            return self.payload[1 + lang_len:].decode(enc, "replace")
        return None


def parse_ndef(msg: bytes) -> list[NdefRecord]:
    """NFC Forum NDEF message (no TLV wrapper, as stored in a Type 4 tag's NDEF file)."""
    records: list[NdefRecord] = []
    i = 0
    while i < len(msg):
        hdr = msg[i]
        if i + 2 > len(msg):
            raise VerifyError("NDEF message is cut short")
        type_len = msg[i + 1]
        k = i + 2
        if hdr & 0x10:  # SR
            payload_len = msg[k]
            k += 1
        else:
            payload_len = int.from_bytes(msg[k:k + 4], "big")
            k += 4
        id_len = 0
        if hdr & 0x08:  # IL
            id_len = msg[k]
            k += 1
        rtype = msg[k:k + type_len]
        k += type_len + id_len
        payload = msg[k:k + payload_len]
        if len(payload) != payload_len:
            raise VerifyError("NDEF message is cut short")
        records.append(NdefRecord(hdr & 0x07, bytes(rtype), bytes(payload)))
        i = k + payload_len
        if hdr & 0x40:  # ME
            break
    return records


@dataclass
class ChipReading:
    uid: Optional[str] = None
    chip: Optional[str] = None
    is_424: bool = False
    random_id: bool = False
    signature: Optional[bytes] = None
    signature_error: str = ""
    records: list[NdefRecord] = field(default_factory=list)
    ndef_error: str = ""


def read_chip(tag: Tag) -> ChipReading:
    r = ChipReading()
    try:
        reader_uid = tag.send([0xFF, 0xCA, 0x00, 0x00, 0x00])
        if reader_uid[1:] == (0x90, 0x00):
            r.uid = reader_uid[0].hex().upper()
    except Exception:
        pass
    r.signature, r.signature_error = read_signature(tag)
    frames, sw1, sw2 = native(tag, 0x60)
    if (sw1, sw2) == (0x91, 0x00) and len(frames) >= 3:
        r.is_424 = is_ntag424_version(frames[0])
        r.chip = "NTAG 424 DNA" if r.is_424 else f"not an NTAG 424 DNA (GetVersion {frames[0].hex().upper()})"
        if len(frames[2]) >= 7:
            version_uid = frames[2][:7]
            r.random_id = version_uid == bytes(7)
            if not r.random_id:
                r.uid = version_uid.hex().upper()
    else:
        r.chip = f"unknown (GetVersion failed, {sw_text(sw1, sw2)})"
    try:
        r.records = parse_ndef(read_ndef_message(tag))
    except VerifyError as e:
        r.ndef_error = str(e)
    if r.signature is None and not r.signature_error.startswith("SW 91 0B"):
        r.signature, r.signature_error = read_signature(tag)  # once more, inside the NDEF application
    return r


# =========================================================================== AuthenticateEV2First (AN12196 5.6)

def _aes_cbc(key: bytes, data: bytes, decrypt: bool) -> bytes:
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    c = Cipher(algorithms.AES(key), modes.CBC(bytes(16)))
    op = c.decryptor() if decrypt else c.encryptor()
    return op.update(data) + op.finalize()


def aes_cmac(key: bytes, data: bytes) -> bytes:
    from cryptography.hazmat.primitives.cmac import CMAC
    from cryptography.hazmat.primitives.ciphers import algorithms
    c = CMAC(algorithms.AES(key))
    c.update(data)
    return c.finalize()


def session_keys(key: bytes, rnd_a: bytes, rnd_b: bytes) -> tuple[bytes, bytes]:
    """KSesAuthENC, KSesAuthMAC from SV1 / SV2 (AN12196 Table 14, steps 25 to 28)."""
    tail = bytes([0x00, 0x01, 0x00, 0x80]) + rnd_a[0:2] + bytes(a ^ b for a, b in zip(rnd_a[2:8], rnd_b[0:6])) \
        + rnd_b[6:16] + rnd_a[8:16]
    return aes_cmac(key, b"\xA5\x5A" + tail), aes_cmac(key, b"\x5A\xA5" + tail)


@dataclass
class AuthResult:
    ok: bool
    message: str
    ti: Optional[bytes] = None
    ses_enc: Optional[bytes] = None
    ses_mac: Optional[bytes] = None


def authenticate_ev2_first(tag: Tag, key: bytes, key_no: int = OWNER_KEY_NO,
                           rnd_a: Optional[bytes] = None) -> AuthResult:
    """AuthenticateEV2First (AES-128). rnd_a is only for replaying the AN12196 example in the tests."""
    if len(key) != 16:
        raise ValueError("an AES-128 key is 16 bytes (32 hex characters)")
    rnd_a = rnd_a if rnd_a is not None else os.urandom(16)
    enc_rnd_b, sw1, sw2 = tag.send([0x90, 0x71, 0x00, 0x00, 0x02, key_no, 0x00, 0x00])
    if (sw1, sw2) != (0x91, 0xAF) or len(enc_rnd_b) != 16:
        return AuthResult(False, f"the chip refused to start authentication with key {key_no} ({sw_text(sw1, sw2)})")
    rnd_b = _aes_cbc(key, enc_rnd_b, decrypt=True)
    part2 = _aes_cbc(key, rnd_a + rnd_b[1:] + rnd_b[:1], decrypt=False)
    resp, sw1, sw2 = tag.send([0x90, 0xAF, 0x00, 0x00, 0x20] + list(part2) + [0x00])
    if (sw1, sw2) != (0x91, 0x00) or len(resp) != 32:
        return AuthResult(False, f"the chip did not accept the key ({sw_text(sw1, sw2)})")
    plain = _aes_cbc(key, resp, decrypt=True)
    ti, rnd_a_rot = plain[0:4], plain[4:20]
    if rnd_a_rot[-1:] + rnd_a_rot[:-1] != rnd_a:
        return AuthResult(False, "the chip's answer does not match (RndA check failed)")
    enc, mac = session_keys(key, rnd_a, rnd_b)
    return AuthResult(True, "authenticated", ti, enc, mac)


# =========================================================================== Bitcoin transactions

def _sha256d(b: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(b).digest()).digest()


def _varint(b: bytes, i: int) -> tuple[int, int]:
    n = b[i]
    if n < 0xFD:
        return n, i + 1
    size = {0xFD: 2, 0xFE: 4, 0xFF: 8}[n]
    return int.from_bytes(b[i + 1:i + 1 + size], "little"), i + 1 + size


@dataclass
class RawTx:
    txid: str
    outputs: list[tuple[int, bytes]]  # (value in sats, scriptPubKey)


def parse_raw_tx(raw: bytes) -> RawTx:
    """Parse a serialized transaction (legacy or segwit) and compute its txid from the bytes."""
    try:
        i = 4
        segwit = raw[4] == 0x00 and raw[5] == 0x01
        if segwit:
            i = 6
        body_start = i
        n_in, i = _varint(raw, i)
        for _ in range(n_in):
            i += 36
            slen, i = _varint(raw, i)
            i += slen + 4
        n_out, i = _varint(raw, i)
        outputs = []
        for _ in range(n_out):
            value = int.from_bytes(raw[i:i + 8], "little")
            slen, i = _varint(raw, i + 8)
            outputs.append((value, raw[i:i + slen]))
            i += slen
        body_end = i
        if segwit:
            for _ in range(n_in):
                n_items, i = _varint(raw, i)
                for _ in range(n_items):
                    ilen, i = _varint(raw, i)
                    i += ilen
        if i + 4 != len(raw):
            raise ValueError("trailing or missing bytes")
        stripped = raw[0:4] + raw[body_start:body_end] + raw[i:i + 4]
    except (IndexError, KeyError, ValueError) as e:
        raise VerifyError(f"the transaction bytes do not parse ({e})") from e
    return RawTx(_sha256d(stripped)[::-1].hex(), outputs)


def op_return_data(script: bytes) -> Optional[bytes]:
    """The data pushed after OP_RETURN (pushes joined), or None if the script is not an OP_RETURN."""
    if not script or script[0] != 0x6A:
        return None
    out, i = b"", 1
    while i < len(script):
        op = script[i]
        i += 1
        if op == 0x00:
            continue
        if op <= 0x4B:
            n = op
        elif op == 0x4C:
            n, i = script[i], i + 1
        elif op == 0x4D:
            n, i = int.from_bytes(script[i:i + 2], "little"), i + 2
        elif op == 0x4E:
            n, i = int.from_bytes(script[i:i + 4], "little"), i + 4
        else:
            return None  # not a plain data push
        if i + n > len(script):
            return None
        out += script[i:i + n]
        i += n
    return out


@dataclass
class ChainTx:
    txid: str
    raw: bytes
    confirmed: bool = False
    block_height: Optional[int] = None
    block_hash: Optional[str] = None
    block_time: Optional[int] = None
    confirmations: Optional[int] = None
    source: str = ""


HttpGet = Callable[[str], "object"]


class Esplora:
    """Esplora REST API (mempool.space, blockstream.info, your own electrs/mempool instance)."""

    def __init__(self, base: str = DEFAULT_ESPLORA, session=None, timeout: float = 20.0):
        base = base.rstrip("/")
        if base.endswith("/api"):
            base = base[:-4]
        self.base = base
        self.timeout = timeout
        if session is None:
            import requests
            session = requests.Session()
            session.headers["User-Agent"] = "tile-verify"
        self.session = session

    def _get(self, path: str):
        url = f"{self.base}/api{path}"
        try:
            r = self.session.get(url, timeout=self.timeout)
        except Exception as e:
            raise VerifyError(f"could not reach {self.base} ({e.__class__.__name__})") from e
        if r.status_code == 404:
            raise VerifyError(f"{self.base} does not know this transaction (404). Wrong network?")
        if r.status_code != 200:
            raise VerifyError(f"{self.base} answered HTTP {r.status_code} for {path}")
        return r

    def fetch(self, txid: str) -> ChainTx:
        info = self._get(f"/tx/{txid}").json()
        raw = bytes.fromhex(self._get(f"/tx/{txid}/hex").text.strip())
        status = info.get("status") or {}
        tx = ChainTx(txid, raw, bool(status.get("confirmed")), source=self.base)
        if tx.confirmed:
            tx.block_height = status.get("block_height")
            tx.block_hash = status.get("block_hash")
            tx.block_time = status.get("block_time")
            tip = int(self._get("/blocks/tip/height").text.strip())
            tx.confirmations = tip - tx.block_height + 1
        return tx


class CoreRpc:
    """Bitcoin Core JSON-RPC: getrawtransaction <txid> true, then getblockheader for the height.
    Needs -txindex=1 unless the node's wallet knows the transaction."""

    def __init__(self, url: str, session=None, timeout: float = 20.0):
        p = urlparse(url)
        if p.scheme not in ("http", "https") or not p.hostname:
            raise VerifyError("--node wants a URL like http://user:pass@127.0.0.1:8332")
        self.auth = (p.username or "", p.password or "") if p.username else None
        port = f":{p.port}" if p.port else ""
        self.url = f"{p.scheme}://{p.hostname}{port}{p.path or '/'}"
        self.display = f"{p.scheme}://{p.hostname}{port}"
        self.timeout = timeout
        if session is None:
            import requests
            session = requests.Session()
        self.session = session

    def call(self, method: str, params: list):
        body = {"jsonrpc": "1.0", "id": "tile-verify", "method": method, "params": params}
        try:
            r = self.session.post(self.url, json=body, auth=self.auth, timeout=self.timeout)
        except Exception as e:
            raise VerifyError(f"could not reach the node at {self.display} ({e.__class__.__name__})") from e
        if r.status_code == 401:
            raise VerifyError("the node refused the RPC user name or password (HTTP 401)")
        try:
            data = r.json()
        except ValueError as e:
            raise VerifyError(f"the node answered HTTP {r.status_code} without JSON") from e
        if data.get("error"):
            raise VerifyError(f"node: {method} failed: {data['error'].get('message', data['error'])}")
        return data["result"]

    def fetch(self, txid: str) -> ChainTx:
        res = self.call("getrawtransaction", [txid, True])
        tx = ChainTx(txid, bytes.fromhex(res["hex"]), source=self.display)
        if res.get("blockhash") and res.get("confirmations", 0) > 0:
            tx.confirmed = True
            tx.block_hash = res["blockhash"]
            tx.confirmations = res["confirmations"]
            tx.block_time = res.get("blocktime")
            tx.block_height = self.call("getblockheader", [res["blockhash"], True])["height"]
        return tx


# =========================================================================== the record (OP_RETURN note)

@dataclass
class RecordCheck:
    ok: bool
    message: str
    plan: Optional[str] = None
    batch: Optional[str] = None
    date: Optional[str] = None


def serial_digits(serial: str) -> str:
    return re.sub(r"\D", "", serial)


def _lines(text: str) -> list[str]:
    return [ln.strip() for ln in text.replace("\r\n", "\n").split("\n") if ln.strip()]


def _find_tile(lines: list[str], serial: str, uid: str, where: str) -> tuple[bool, str]:
    digits = serial_digits(serial)
    want = f"{digits} {uid}"
    if want in lines:
        return True, f"{where} lists {want}"
    same_serial = [ln for ln in lines if ln.split(" ")[0] == digits]
    if same_serial:
        return False, f"{where} lists serial {digits} with a different chip ({same_serial[0]}), not {uid}"
    same_uid = [ln for ln in lines if ln.endswith(" " + uid)]
    if same_uid:
        return False, f"{where} lists this chip under another serial ({same_uid[0]}), not {digits}"
    return False, f"{where} does not list {want}"


def check_record(data: bytes, serial: str, uid: str, batch: Optional[str],
                 manifest: Optional[bytes]) -> RecordCheck:
    """Plan A: the note is the batch text itself. Plan B: the note is BNZR, the batch and the sha256 of
    manifest.txt (text 'BNZR <batch> <64 hex>' or raw bytes 'BNZR' + batch + 32 bytes)."""
    if not data.startswith(b"BNZR"):
        return RecordCheck(False, "the transaction has no BNZR note")
    sha: Optional[bytes] = None
    rec_batch: Optional[str] = None
    text: Optional[str] = None
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        pass
    if text is not None:
        lines = _lines(text)
        head = lines[0].split()
        if len(head) == 3 and re.fullmatch(r"\d{4}-\d{2}-\d{2}", head[2]):
            rec_batch = head[1]
            if batch and rec_batch != batch:
                return RecordCheck(False, f"the note is for batch {rec_batch}, the chip says {batch}", "A", rec_batch)
            ok, msg = _find_tile(lines[1:], serial, uid, "the note")
            return RecordCheck(ok, msg, "A", rec_batch, head[2])
        if len(head) == 3 and re.fullmatch(r"[0-9a-fA-F]{64}", head[2]) and len(lines) == 1:
            rec_batch, sha = head[1], bytes.fromhex(head[2])
    if sha is None:
        if len(data) < 4 + 1 + 32:
            return RecordCheck(False, "the BNZR note is neither the batch text nor a batch hash")
        rec_batch = data[4:-32].decode("utf-8", "replace").strip(" :|-\x00")
        sha = data[-32:]
    if batch and rec_batch != batch:
        return RecordCheck(False, f"the note is for batch {rec_batch}, the chip says {batch}", "B", rec_batch)
    if manifest is None:
        return RecordCheck(False, f"the note holds only a hash of batch {rec_batch}: download manifest.txt "
                                  "from the batch page and run again with --manifest manifest.txt", "B", rec_batch)
    if hashlib.sha256(manifest).digest() != sha:
        return RecordCheck(False, "manifest.txt does not match the hash recorded on Bitcoin "
                                  "(changed or wrong file)", "B", rec_batch)
    mlines = _lines(manifest.decode("utf-8", "replace"))
    head = mlines[0].split() if mlines else []
    if len(head) != 3 or head[0] != "BNZR" or head[1] != rec_batch:
        return RecordCheck(False, "manifest.txt matches the hash but its first line is not "
                                  f"'BNZR {rec_batch} <date>'", "B", rec_batch)
    ok, msg = _find_tile(mlines[1:], serial, uid, "manifest.txt (sha256 matches the note)")
    return RecordCheck(ok, msg, "B", rec_batch, head[2])


# =========================================================================== the checks and the report

@dataclass
class Check:
    step: str
    status: str  # "pass", "fail", "skip"
    message: str

    def line(self) -> str:
        return f"{self.status.upper():4}  {self.step}: {self.message}"


@dataclass
class Report:
    checks: list[Check] = field(default_factory=list)
    data: dict = field(default_factory=dict)
    summary: str = ""

    def add(self, step: str, status: str, message: str) -> Check:
        c = Check(step, status, message)
        self.checks.append(c)
        return c

    @property
    def ok(self) -> bool:
        return bool(self.checks) and all(c.status != "fail" for c in self.checks) \
            and any(c.status == "pass" for c in self.checks)

    def failed(self) -> list[Check]:
        return [c for c in self.checks if c.status == "fail"]

    def to_json(self) -> dict:
        return {"ok": self.ok, "summary": self.summary,
                "checks": [c.__dict__ for c in self.checks], **self.data}


def _date(ts: Optional[int]) -> str:
    if ts is None:
        return "an unknown date"
    return _dt.datetime.fromtimestamp(ts, _dt.timezone.utc).strftime("%Y-%m-%d")


def chain_checks(report: Report, txid: str, serial: str, uid: str, batch: Optional[str],
                 fetch: Optional[Callable[[str], ChainTx]], raw: Optional[bytes] = None,
                 manifest: Optional[bytes] = None) -> Optional[ChainTx]:
    try:
        tx = fetch(txid) if fetch else ChainTx(txid, raw or b"", source="--tx-hex")
        parsed = parse_raw_tx(tx.raw)
    except VerifyError as e:
        report.add("Bitcoin", "fail", f"could not get transaction {txid}: {e}")
        return None
    if parsed.txid != txid:
        report.add("Bitcoin", "fail", f"the transaction bytes hash to {parsed.txid}, not {txid}")
        return None
    notes = [d for d in (op_return_data(s) for _, s in parsed.outputs) if d is not None]
    bnzr = [d for d in notes if d.startswith(b"BNZR")]
    report.data["bitcoin"] = {"txid": txid, "source": tx.source, "op_return_hex": [d.hex() for d in notes]}
    if not bnzr:
        report.add("Bitcoin", "fail", f"transaction {txid} has no BNZR note (OP_RETURN)")
        return tx
    rec = check_record(bnzr[0], serial, uid, batch, manifest)
    report.data["bitcoin"].update({"plan": rec.plan, "batch": rec.batch, "record_date": rec.date})
    first = bnzr[0].decode("utf-8", "replace").split("\n")[0] if rec.plan == "A" else f"BNZR {rec.batch} <sha256>"
    report.add("Bitcoin", "pass" if rec.ok else "fail",
               f"transaction {txid[:16]}... note \"{first}\": {rec.message}")
    if fetch is None:
        report.add("Block", "skip", "offline: block and confirmations not checked (look the txid up yourself)")
        return tx
    report.data["bitcoin"].update({"confirmed": tx.confirmed, "block_height": tx.block_height,
                                   "block_hash": tx.block_hash, "block_time": tx.block_time,
                                   "block_date": _date(tx.block_time) if tx.confirmed else None,
                                   "confirmations": tx.confirmations})
    if tx.confirmed:
        report.add("Block", "pass", f"born in block {tx.block_height} on {_date(tx.block_time)} "
                                    f"({tx.confirmations} confirmation{'s' if tx.confirmations != 1 else ''}, "
                                    f"per {tx.source})")
    else:
        report.add("Block", "fail", "the transaction is not in a block yet (still waiting in the mempool)")
    return tx


def run_tag(tag: Tag, fetch: Callable[[str], ChainTx], owner_key: Optional[bytes] = None,
            manifest: Optional[bytes] = None, originality_pubkey: Optional[str] = None,
            rnd_a: Optional[bytes] = None) -> Report:
    report = Report()
    try:
        chip = read_chip(tag)
    except VerifyError as e:
        report.add("Chip", "fail", str(e))
        report.summary = "Could not read the chip: " + str(e)
        return report

    uid = chip.uid
    report.data["chip"] = {"uid": uid, "type": chip.chip,
                           "signature": chip.signature.hex().upper() if chip.signature else None}
    if not chip.is_424:
        report.add("Chip", "fail", f"this chip is {chip.chip}")
    elif chip.random_id:
        report.add("Chip", "fail", "NTAG 424 DNA with Random ID on: the real UID is hidden, cannot check it")
    elif not uid or not UID_RE.match(uid):
        report.add("Chip", "fail", "NTAG 424 DNA, but no 7-byte UID to check")
    elif chip.signature is None:
        report.add("Chip", "fail", f"NTAG 424 DNA, UID {uid}, the originality signature could not be read "
                                   f"({chip.signature_error})")
    elif verify_originality(bytes.fromhex(uid), chip.signature, originality_pubkey):
        report.add("Chip", "pass", f"NTAG 424 DNA, UID {uid}, genuine NXP silicon (originality signature verifies)")
    else:
        report.add("Chip", "fail", f"NTAG 424 DNA, UID {uid}, the NXP originality signature does NOT verify")
    report.data["chip"]["genuine"] = report.checks[-1].status == "pass"

    # NDEF: record 1 = link (shown as domain only), record 2 = BNZR text.
    url = next((r.uri() for r in chip.records if r.uri()), None)
    texts = [t for t in (r.text() for r in chip.records) if t is not None]
    bnzr = next((m for m in (CHIP_RECORD_RE.match(t.strip()) for t in texts) if m), None)
    domain = urlparse(url).hostname if url else None
    report.data["chip"]["link_domain"] = domain
    serial = batch = txid = None
    if chip.ndef_error:
        report.add("Chip record", "fail", f"could not read the NDEF message ({chip.ndef_error})")
    elif not bnzr:
        report.add("Chip record", "fail", "no 'BNZR <serial> <batch> tx <txid>' text record on the chip")
    else:
        serial, batch, txid = bnzr.group("serial"), bnzr.group("batch"), bnzr.group("txid").lower()
        link = f"; its link goes to {domain}" if domain else "; no link record"
        report.add("Chip record", "pass", f"{serial}, batch {batch}, transaction {txid}{link}")
        report.data["chip"].update({"serial": serial, "batch": batch, "txid": txid})

    if txid and uid:
        tx = chain_checks(report, txid, serial, uid, batch, fetch, manifest=manifest)
    else:
        tx = None
        report.add("Bitcoin", "skip", "no transaction to look up (see the step above)")

    if owner_key is not None:
        try:
            res = authenticate_ev2_first(tag, owner_key, OWNER_KEY_NO, rnd_a=rnd_a)
        except VerifyError as e:
            res = AuthResult(False, str(e))
        if res.ok:
            report.add("Owner key", "pass", "the chip holds your owner key: this is the physical tile, not a copy")
        else:
            report.add("Owner key", "fail", f"the chip does NOT hold this owner key ({res.message})")
        report.data["owner_key"] = res.ok

    report.summary = _summary(report, serial, tx)
    return report


def _summary(report: Report, serial: Optional[str], tx: Optional[ChainTx]) -> str:
    if report.ok and tx is not None and tx.confirmed:
        chip_part = ""
        if any(c.step == "Chip" and c.status == "pass" for c in report.checks):
            chip_part = "; the chip in front of you is genuine"
        if any(c.step == "Owner key" and c.status == "pass" for c in report.checks):
            chip_part += " and holds the owner key"
        return f"{serial} was recorded in Bitcoin block {tx.block_height} on {_date(tx.block_time)}{chip_part}."
    if report.ok:
        return f"{serial}: the record checks pass (block not checked offline)."
    return "NOT VERIFIED. Failed: " + "; ".join(f"{c.step} ({c.message})" for c in report.failed())


def run_offline(uid: str, serial: str, txid: str, raw: bytes, manifest: Optional[bytes] = None) -> Report:
    report = Report()
    report.add("Chip", "skip", f"offline: chip not read here, UID {uid} as given")
    report.data["chip"] = {"uid": uid, "serial": serial}
    tx = chain_checks(report, txid, serial, uid, None, None, raw=raw, manifest=manifest)
    report.summary = _summary(report, serial, tx)
    return report


# =========================================================================== CLI

def _owner_key(arg: Optional[str]) -> Optional[bytes]:
    if arg is None:
        return None
    if arg == "-":
        arg = getpass.getpass("Owner key (32 hex characters, not shown): ").strip()
    arg = arg.replace(" ", "")
    if not KEY_RE.match(arg):
        raise VerifyError("--owner-key must be 32 hex characters (the key printed on the owner card)")
    return bytes.fromhex(arg)


def _read_hex_arg(value: str) -> bytes:
    if os.path.isfile(value):
        with open(value, encoding="ascii") as f:
            value = f.read()
    try:
        return bytes.fromhex(value.strip())
    except ValueError as e:
        raise VerifyError("--tx-hex must be the raw transaction in hex (or a file holding it)") from e


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="verify.py",
        description="Verify a numbered Bonzer Boys tile against its record on Bitcoin.")
    src = p.add_mutually_exclusive_group()
    src.add_argument("--esplora", metavar="URL", default=None,
                     help=f"Esplora explorer (default {DEFAULT_ESPLORA}; signet: https://mempool.space/signet)")
    src.add_argument("--node", metavar="URL", help="your Bitcoin Core RPC, e.g. http://user:pass@127.0.0.1:8332")
    p.add_argument("--owner-key", metavar="HEX", help="32 hex owner key (or '-' to type it without echo)")
    p.add_argument("--manifest", metavar="FILE", help="manifest.txt from the batch page (needed for Plan B notes)")
    p.add_argument("--reader", metavar="NAME", help="part of the reader's name, if more than one is plugged in")
    p.add_argument("--json", action="store_true", help="print one JSON object instead of text")
    p.add_argument("--offline", nargs=3, metavar=("UID", "SERIAL", "TXID"),
                   help="check the record without a reader (use with --tx-hex)")
    p.add_argument("--tx-hex", metavar="HEX", help="raw transaction in hex, or a file holding it (with --offline)")
    return p


def main(argv: Optional[list[str]] = None, tag: Optional[Tag] = None, session=None) -> int:
    args = build_parser().parse_args(argv)
    try:
        manifest = None
        if args.manifest:
            with open(args.manifest, "rb") as f:
                manifest = f.read()
        if args.offline:
            if not args.tx_hex:
                raise VerifyError("--offline needs --tx-hex with the raw transaction")
            if args.owner_key or args.node or args.esplora:
                raise VerifyError("--offline checks the record only: no --owner-key, --node or --esplora")
            uid, serial, txid = args.offline[0].upper(), args.offline[1], args.offline[2].lower()
            if not UID_RE.match(uid):
                raise VerifyError("UID must be 14 hex characters (7 bytes), e.g. 04DE5F1EACC040")
            if not TXID_RE.match(txid):
                raise VerifyError("txid must be 64 hex characters")
            report = run_offline(uid, serial, txid, _read_hex_arg(args.tx_hex), manifest)
        else:
            if args.tx_hex:
                raise VerifyError("--tx-hex goes with --offline")
            key = _owner_key(args.owner_key)
            source = CoreRpc(args.node, session) if args.node else Esplora(args.esplora or DEFAULT_ESPLORA, session)
            if tag is not None:
                report = run_tag(tag, source.fetch, key, manifest)
            else:
                with PcscReader(args.reader) as t:
                    report = run_tag(t, source.fetch, key, manifest)
    except VerifyError as e:
        if args.json:
            print(json.dumps({"ok": False, "summary": str(e), "checks": []}, indent=2))
        else:
            print(f"error: {e}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(report.to_json(), indent=2))
    else:
        for c in report.checks:
            print(c.line())
        print()
        print(report.summary)
    return 0 if report.ok else 1


if __name__ == "__main__":
    sys.exit(main())
