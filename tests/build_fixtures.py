"""Rebuild the hand-made fixtures in tests/fixtures/.

No Bonzer Boys transaction existed on signet when these tests were written, so the explorer fixture is built
by hand: a segwit transaction with a BNZR OP_RETURN note (Plan A) and a change output. Its input and witness
are placeholder bytes (all zeros), so it would never be valid on any network, but it parses and hashes like a
real one, and the Esplora JSON beside it has the shape mempool.space returns for /api/tx/<txid>.
The chip uses the NXP AN12196 example UID 04DE5F1EACC040.

Run:  python tests/build_fixtures.py
"""
import hashlib
import json
import os

HERE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures")
UID = "04DE5F1EACC040"
BATCH = "btc-01"
NOTE = f"BNZR {BATCH} 2026-12-10\n001 {UID}\n002 04A1B2C3D4E5F6"


def varint(n):
    return bytes([n]) if n < 0xFD else b"\xfd" + n.to_bytes(2, "little")


def push(data):
    if len(data) <= 75:
        return bytes([len(data)]) + data
    return b"\x4c" + bytes([len(data)]) + data


def build_tx(note: bytes):
    op_return = b"\x6a" + push(note)
    change = b"\x00\x14" + bytes(20)
    ins = bytes(32) + (0).to_bytes(4, "little") + b"\x00" + (0xFFFFFFFD).to_bytes(4, "little")
    outs = (0).to_bytes(8, "little") + varint(len(op_return)) + op_return \
        + (48_000).to_bytes(8, "little") + varint(len(change)) + change
    body = varint(1) + ins + varint(2) + outs
    witness = b"\x02" + b"\x47" + bytes(71) + b"\x21" + bytes(33)  # placeholder bytes, not a signature
    version, locktime = (2).to_bytes(4, "little"), (0).to_bytes(4, "little")
    raw = version + b"\x00\x01" + body + witness + locktime
    txid = hashlib.sha256(hashlib.sha256(version + body + locktime).digest()).digest()[::-1].hex()
    return raw, txid, op_return, change


def esplora_json(raw, txid, op_return, change, height, block_time):
    return {
        "txid": txid, "version": 2, "locktime": 0, "size": len(raw), "weight": 0, "fee": 2000,
        "vin": [{"txid": "00" * 32, "vout": 0, "is_coinbase": False, "sequence": 0xFFFFFFFD,
                 "note": "placeholder input, hand-built fixture"}],
        "vout": [
            {"scriptpubkey": op_return.hex(), "scriptpubkey_type": "op_return", "value": 0},
            {"scriptpubkey": change.hex(), "scriptpubkey_type": "v0_p2wpkh", "value": 48000},
        ],
        "status": {"confirmed": True, "block_height": height,
                   "block_hash": "00" * 4 + hashlib.sha256(b"fixture block").hexdigest()[8:],
                   "block_time": block_time},
    }


def ndef_message(url_rest: str, text: str) -> bytes:
    uri_payload = b"\x04" + url_rest.encode()
    rec1 = bytes([0x91, 0x01, len(uri_payload)]) + b"U" + uri_payload        # MB, SR, well-known 'U'
    text_payload = b"\x02en" + text.encode()
    rec2 = bytes([0x51, 0x01, len(text_payload)]) + b"T" + text_payload      # ME, SR, well-known 'T'
    return rec1 + rec2


def main():
    raw, txid, op_return, change = build_tx(NOTE.encode())
    tip, height, block_time = 290_011, 290_000, 1796872447  # 2026-12-10 UTC
    with open(os.path.join(HERE, "signet_tx_plan_a.json"), "w") as f:
        json.dump({"_note": "hand-built, see tests/build_fixtures.py", "tx": esplora_json(
            raw, txid, op_return, change, height, block_time), "hex": raw.hex(), "tip_height": tip}, f, indent=2)

    manifest = f"BNZR {BATCH} 2026-12-10\n001 {UID}\n".encode()
    sha = hashlib.sha256(manifest).hexdigest()
    raw_b, txid_b, op_b, change_b = build_tx(f"BNZR {BATCH} {sha}".encode())
    with open(os.path.join(HERE, "manifest_plan_b.txt"), "wb") as f:
        f.write(manifest)
    with open(os.path.join(HERE, "signet_tx_plan_b.json"), "w") as f:
        json.dump({"_note": "hand-built, see tests/build_fixtures.py", "tx": esplora_json(
            raw_b, txid_b, op_b, change_b, height, block_time), "hex": raw_b.hex(), "tip_height": tip}, f, indent=2)

    ndef = ndef_message("example.org/tile", f"BNZR BTC 001 {BATCH} tx {txid}")
    cc = bytes.fromhex("001720010000FF0406E104010000000506E10500808283000000000000000000")
    frames = [
        # [command hex, answer hex including SW]. "<SIGNATURE>" is filled in by the tests (see test_verify.py).
        ["FFCA000000", UID + "9000"],
        ["903C0000010000", "<SIGNATURE>9100"],
        ["9060000000", "04040830001105" + "91AF"],          # GetVersion frames: AN12196 Table 12 layout
        ["90AF000000", "04040201011105" + "91AF"],
        ["90AF000000", UID + "CD65935D402118" + "9100"],
        ["00A4040C07D276000085010100", "9000"],
        ["00A4000C02E103", "9000"],
        ["00B000000F", cc[:15].hex().upper() + "9000"],
        ["00A4000C02E104", "9000"],
        ["00B0000002", len(ndef).to_bytes(2, "big").hex().upper() + "9000"],
        ["00B00002" + f"{len(ndef):02X}", ndef.hex().upper() + "9000"],
        # AuthenticateEV2First, AN12196 Table 14 (all-zero key, RndA 13C5DB8A5930439FC3DEF9A4C675360F),
        # sent here for key number 02: the key number is not part of the cryptography.
        ["9071000002020000", "A04C124213C186F22399D33AC2A3021591AF"],
        ["90AF00002035C3E05A752E0144BAC0DE51C1F22C56B34408A23D8AEA266CAB947EA8E0118D00",
         "3FA64DB5446D1F34CD6EA311167F5E4985B89690C04A05F17FA7AB2F08120663" + "9100"],
    ]
    with open(os.path.join(HERE, "chip_04DE5F1EACC040.json"), "w") as f:
        json.dump({"_note": "NTAG 424 DNA as a provisioned tile answers; AN12196 example UID; hand-built",
                   "atr": "3B8180018080", "frames": frames}, f, indent=2)
    print("txid plan A", txid)
    print("txid plan B", txid_b)


if __name__ == "__main__":
    main()
