"""Tests for verify.py. No reader, no network: a fake transport replays recorded chip frames and a fake
HTTP session serves recorded explorer JSON (tests/fixtures, built by tests/build_fixtures.py)."""
import hashlib
import json
import os
import sys

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, utils
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import verify  # noqa: E402

FIX = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures")
UID = "04DE5F1EACC040"
AN_RND_A = bytes.fromhex("13C5DB8A5930439FC3DEF9A4C675360F")
ZERO_KEY = bytes(16)
# Only these (CLA, INS) pairs may ever reach the chip: reads, the signature, GetVersion and authentication.
ALLOWED = {(0xFF, 0xCA), (0x90, 0x3C), (0x90, 0x60), (0x90, 0xAF), (0x00, 0xA4), (0x00, 0xB0), (0x90, 0x71)}


def load(name):
    with open(os.path.join(FIX, name)) as f:
        return json.load(f)


# --------------------------------------------------------------------------- fakes

class FakeNxpKey:
    """A throwaway secp224r1 key made fresh for each run, standing in for NXP's factory key: no real chip
    with UID 04DE5F1EACC040 and a known NXP signature is public, so the fixture is signed here."""

    def __init__(self):
        self.priv = ec.generate_private_key(ec.SECP224R1())
        self.pub_hex = self.priv.public_key().public_bytes(Encoding.X962, PublicFormat.UncompressedPoint).hex()

    def sign(self, uid: bytes) -> bytes:
        r, s = utils.decode_dss_signature(
            self.priv.sign(uid.rjust(28, b"\x00"), ec.ECDSA(utils.Prehashed(hashes.SHA224()))))
        return r.to_bytes(28, "big") + s.to_bytes(28, "big")


class FakeChip:
    """Replays recorded [command, answer] frames. A command with no frame left gets 6A 82 (or 91 AE for an
    authentication step, as a chip answers a wrong key)."""

    def __init__(self, frames, signature: bytes, owner_key: bytes = None):
        self.owner_key = owner_key  # if set, key 2 authentication is computed like a chip, not replayed
        self.rnd_b = None
        self.queue = {}
        for cmd, ans in frames:
            self.queue.setdefault(cmd.upper(), []).append(ans.replace("<SIGNATURE>", signature.hex().upper()))
        self.sent = []

    def __call__(self, apdu):
        cmd = bytes(apdu).hex().upper()
        self.sent.append(cmd)
        if self.owner_key is not None:
            if cmd == "9071000002020000":
                self.rnd_b = os.urandom(16)
                return list(verify._aes_cbc(self.owner_key, self.rnd_b, False)), 0x91, 0xAF
            if cmd.startswith("90AF000020") and self.rnd_b is not None:
                plain = verify._aes_cbc(self.owner_key, bytes(apdu[5:37]), True)
                rnd_b, self.rnd_b = self.rnd_b, None
                if plain[16:] != rnd_b[1:] + rnd_b[:1]:
                    return [], 0x91, 0xAE
                rnd_a = plain[:16]
                out = bytes.fromhex("A1B2C3D4") + rnd_a[1:] + rnd_a[:1] + bytes(12)
                return list(verify._aes_cbc(self.owner_key, out, False)), 0x91, 0x00
        answers = self.queue.get(cmd)
        if answers:
            raw = bytes.fromhex(answers.pop(0))
            return list(raw[:-2]), raw[-2], raw[-1]
        if apdu[0] == 0x90 and apdu[1] in (0xAF, 0x71):
            return [], 0x91, 0xAE
        return [], 0x6A, 0x82

    def assert_safe(self):
        for cmd in self.sent:
            b = bytes.fromhex(cmd)
            assert (b[0], b[1]) in ALLOWED, f"unexpected command {cmd}"


class Resp:
    def __init__(self, status, body):
        self.status_code = status
        self._body = body
        self.text = body if isinstance(body, str) else json.dumps(body)

    def json(self):
        return self._body if not isinstance(self._body, str) else json.loads(self._body)


class FakeEsplora:
    def __init__(self, fixture, base="https://mempool.space/signet"):
        self.f, self.base, self.urls = fixture, base, []

    def get(self, url, timeout=None):
        self.urls.append(url)
        txid = self.f["tx"]["txid"]
        routes = {f"{self.base}/api/tx/{txid}": self.f["tx"], f"{self.base}/api/tx/{txid}/hex": self.f["hex"],
                  f"{self.base}/api/blocks/tip/height": str(self.f["tip_height"])}
        return Resp(200, routes[url]) if url in routes else Resp(404, "Transaction not found")


class FakeNode:
    def __init__(self, fixture):
        self.f, self.calls = fixture, []

    def post(self, url, json=None, auth=None, timeout=None):
        self.calls.append((url, json["method"], json["params"], auth))
        tx = self.f["tx"]
        if json["method"] == "getrawtransaction":
            st = tx["status"]
            result = {"txid": tx["txid"], "hex": self.f["hex"], "blockhash": st["block_hash"],
                      "confirmations": self.f["tip_height"] - st["block_height"] + 1, "blocktime": st["block_time"]}
        else:
            result = {"height": tx["status"]["block_height"]}
        return Resp(200, {"result": result, "error": None, "id": "tile-verify"})


@pytest.fixture
def key():
    return FakeNxpKey()


@pytest.fixture
def plan_a():
    return load("signet_tx_plan_a.json")


def chip(key, frames=None, uid=UID, owner_key=None):
    fx = load("chip_04DE5F1EACC040.json")
    fake = FakeChip(frames or fx["frames"], key.sign(bytes.fromhex(uid)), owner_key)
    return fake, verify.Tag(fake, bytes.fromhex(fx["atr"]))


@pytest.fixture
def nxp_key(monkeypatch, key):
    monkeypatch.setattr(verify, "NXP_ORIGINALITY_PUBKEY_HEX", key.pub_hex)


# --------------------------------------------------------------------------- NXP and AN12196 vectors

def test_nxp_originality_key_against_an12196_table30():
    uid = bytes.fromhex("04518DFAA96180")
    sig = bytes.fromhex("D1940D17CFEDA4BFF80359AB975F9F6514313E8F90C1D3CAAF5941AD"
                        "744A1CDF9A83F883CAFE0FE95D1939B1B7E47113993324473B785D21")
    assert verify.verify_originality(uid, sig)
    assert not verify.verify_originality(bytes.fromhex("04518DFAA96181"), sig)
    assert not verify.verify_originality(uid, sig[:55])


def test_session_keys_an12196_table14():
    rnd_b = bytes.fromhex("B9E2FC789B64BF237CCCAA20EC7E6E48")
    enc, mac = verify.session_keys(ZERO_KEY, AN_RND_A, rnd_b)
    assert enc.hex().upper() == "1309C877509E5A215007FF0ED19CA564"
    assert mac.hex().upper() == "4C6626F5E72EA694202139295C7A7FC7"


@pytest.mark.parametrize("key_no,c1,r1,c2,r2,ti,enc,mac,rnd_a", [
    (0x00, "9071000002000000", "A04C124213C186F22399D33AC2A3021591AF",
     "90AF00002035C3E05A752E0144BAC0DE51C1F22C56B34408A23D8AEA266CAB947EA8E0118D00",
     "3FA64DB5446D1F34CD6EA311167F5E4985B89690C04A05F17FA7AB2F081206639100",
     "9D00C4DF", "1309C877509E5A215007FF0ED19CA564", "4C6626F5E72EA694202139295C7A7FC7",
     "13C5DB8A5930439FC3DEF9A4C675360F"),
    (0x03, "9071000002030000", "B875CEB0E66A6C5CD00898DC371F92D191AF",
     "90AF000020FF0306E47DFBC50087C4D8A78E88E62DE1E8BE457AA477C707E2F0874916A8B100",
     "0CC9A8094A8EEA683ECAAC5C7BF20584206D0608D477110FC6B3D5D3F65C3A6A9100",
     "7614281A", "7A93D6571E4B180FCA6AC90C9A7488D4", "FC4AF159B62E549B5812394CAB1918CC",
     "B98F4C50CF1C2E084FD150E33992B048"),
])
def test_authenticate_ev2_first_an12196(key, key_no, c1, r1, c2, r2, ti, enc, mac, rnd_a):
    """AN12196 Tables 14 (key 0) and 19 (key 3), byte for byte."""
    fake = FakeChip([[c1, r1], [c2, r2]], b"")
    res = verify.authenticate_ev2_first(verify.Tag(fake), ZERO_KEY, key_no, rnd_a=bytes.fromhex(rnd_a))
    assert res.ok, res.message
    assert fake.sent == [c1, c2]
    assert (res.ti.hex().upper(), res.ses_enc.hex().upper(), res.ses_mac.hex().upper()) == (ti, enc, mac)


def test_authenticate_wrong_key_fails():
    fake = FakeChip([["9071000002020000", "A04C124213C186F22399D33AC2A3021591AF"]], b"")
    res = verify.authenticate_ev2_first(verify.Tag(fake), bytes([0x11] * 16), 2, rnd_a=AN_RND_A)
    assert not res.ok and "AUTHENTICATION_ERROR" in res.message


# --------------------------------------------------------------------------- Bitcoin parsing

def test_raw_tx_txid_and_op_return(plan_a):
    tx = verify.parse_raw_tx(bytes.fromhex(plan_a["hex"]))
    assert tx.txid == plan_a["tx"]["txid"]
    note = verify.op_return_data(tx.outputs[0][1])
    assert note.decode().startswith("BNZR btc-01 2026-12-10\n001 04DE5F1EACC040")
    assert verify.op_return_data(tx.outputs[1][1]) is None


def test_op_return_pushdata_forms():
    data = b"BNZR " + b"x" * 100
    assert verify.op_return_data(b"\x6a\x4c" + bytes([len(data)]) + data) == data
    assert verify.op_return_data(b"\x6a\x4d" + len(data).to_bytes(2, "little") + data) == data
    assert verify.op_return_data(b"\x6a\x02BN\x03ZR ") == b"BNZR "
    assert verify.op_return_data(b"\x6a\x10short") is None


def test_record_plan_a():
    note = b"BNZR btc-01 2026-12-10\n001 04DE5F1EACC040\n002 04A1B2C3D4E5F6"
    assert verify.check_record(note, "BTC 001", UID, "btc-01", None).ok
    r = verify.check_record(note, "BTC 001", "04A1B2C3D4E5F6", "btc-01", None)
    assert not r.ok and "different chip" in r.message
    r = verify.check_record(note, "BTC 003", UID, "btc-01", None)
    assert not r.ok and "another serial" in r.message
    r = verify.check_record(note, "BTC 001", UID, "btc-02", None)
    assert not r.ok and "batch btc-01" in r.message


def test_record_plan_b_text_and_binary():
    manifest = f"BNZR btc-01 2026-12-10\n001 {UID}\n".encode()
    sha = hashlib.sha256(manifest)
    text_note = f"BNZR btc-01 {sha.hexdigest()}".encode()
    bin_note = b"BNZR" + b"btc-01" + sha.digest()
    for note in (text_note, bin_note):
        assert verify.check_record(note, "001", UID, "btc-01", manifest).ok
        r = verify.check_record(note, "001", UID, "btc-01", None)
        assert not r.ok and "--manifest" in r.message
        r = verify.check_record(note, "001", UID, "btc-01", manifest + b"003 04A1B2C3D4E5F6\n")
        assert not r.ok and "does not match the hash" in r.message


# --------------------------------------------------------------------------- whole runs

def test_full_run_esplora_with_owner_key(key, nxp_key, plan_a, capsys):
    owner = bytes.fromhex("00112233445566778899AABBCCDDEEFF")  # test value, not any tile's key
    fake, tag = chip(key, owner_key=owner)
    http = FakeEsplora(plan_a)
    rc = verify.main(["--esplora", "https://mempool.space/signet", "--owner-key", owner.hex()], tag=tag, session=http)
    out = capsys.readouterr().out
    assert rc == 0, out
    assert "genuine NXP silicon" in out
    assert "BTC 001, batch btc-01" in out and "example.org" in out and "/tile" not in out
    assert "lists 001 04DE5F1EACC040" in out
    assert "born in block 290000 on 2026-12-10 (12 confirmations" in out
    assert "the chip holds your owner key: this is the physical tile, not a copy" in out
    assert out.strip().endswith("BTC 001 was recorded in Bitcoin block 290000 on 2026-12-10; "
                                "the chip in front of you is genuine and holds the owner key.")
    fake.assert_safe()
    assert all(u.startswith("https://mempool.space/signet/api/") for u in http.urls)


def test_owner_key_rnd_a_replay(key, nxp_key, plan_a):
    """The replayed chip answers only the AN12196 RndA, so run_tag is given it; the CLI uses os.urandom."""
    fake, tag = chip(key)
    rep = verify.run_tag(tag, verify.Esplora("https://mempool.space/signet", FakeEsplora(plan_a)).fetch,
                         owner_key=ZERO_KEY, rnd_a=AN_RND_A)
    assert rep.ok and rep.data["owner_key"] is True


def test_wrong_owner_key_exits_nonzero(key, nxp_key, plan_a, capsys):
    fake, tag = chip(key, owner_key=bytes.fromhex("00112233445566778899AABBCCDDEEFF"))
    rc = verify.main(["--esplora", "https://mempool.space/signet", "--owner-key", "11" * 16],
                     tag=tag, session=FakeEsplora(plan_a))
    out = capsys.readouterr().out
    assert rc == 1
    assert "FAIL  Owner key: the chip does NOT hold this owner key" in out
    assert out.strip().splitlines()[-1].startswith("NOT VERIFIED. Failed: Owner key")


def test_json_output(key, nxp_key, plan_a, capsys):
    _, tag = chip(key)
    rc = verify.main(["--json", "--esplora", "https://mempool.space/signet/api"], tag=tag,
                     session=FakeEsplora(plan_a))
    data = json.loads(capsys.readouterr().out)
    assert rc == 0 and data["ok"]
    assert data["chip"]["uid"] == UID and data["chip"]["genuine"]
    assert data["bitcoin"]["block_height"] == 290000 and data["bitcoin"]["confirmations"] == 12
    assert data["bitcoin"]["plan"] == "A"
    assert [c["status"] for c in data["checks"]] == ["pass"] * 4


def test_counterfeit_signature_fails(key, plan_a, capsys):
    """Without the test key patched in, the real NXP key rejects the fixture's signature: a fake chip."""
    _, tag = chip(key)
    rc = verify.main(["--esplora", "https://mempool.space/signet"], tag=tag, session=FakeEsplora(plan_a))
    out = capsys.readouterr().out
    assert rc == 1 and "originality signature does NOT verify" in out


def test_wrong_network_fails(key, nxp_key, plan_a, capsys):
    _, tag = chip(key)
    rc = verify.main([], tag=tag, session=FakeEsplora(plan_a))  # default mainnet mempool.space
    out = capsys.readouterr().out
    assert rc == 1 and "Wrong network?" in out


def test_unconfirmed_fails(key, nxp_key, plan_a, capsys):
    plan_a["tx"]["status"] = {"confirmed": False}
    _, tag = chip(key)
    rc = verify.main(["--esplora", "https://mempool.space/signet"], tag=tag, session=FakeEsplora(plan_a))
    assert rc == 1 and "not in a block yet" in capsys.readouterr().out


def test_tampered_explorer_bytes_fail(key, nxp_key, plan_a, capsys):
    """An explorer that serves other bytes for the txid is caught: the bytes must hash to the txid."""
    plan_a["hex"] = plan_a["hex"].replace("3030312030344445", "3030322030344445")  # "001 04DE" -> "002 04DE"
    _, tag = chip(key)
    rc = verify.main(["--esplora", "https://mempool.space/signet"], tag=tag, session=FakeEsplora(plan_a))
    assert rc == 1 and "hash to" in capsys.readouterr().out


def test_node_rpc(key, nxp_key, plan_a, capsys):
    _, tag = chip(key)
    node = FakeNode(plan_a)
    rc = verify.main(["--node", "http://user:pass@127.0.0.1:38332"], tag=tag, session=node)
    out = capsys.readouterr().out
    assert rc == 0, out
    assert node.calls[0][1:3] == ("getrawtransaction", [plan_a["tx"]["txid"], True])
    assert node.calls[0][3] == ("user", "pass") and node.calls[0][0] == "http://127.0.0.1:38332/"
    assert "pass@" not in out and "born in block 290000" in out


def test_plan_b_needs_manifest(key, nxp_key, capsys):
    plan_b = load("signet_tx_plan_b.json")
    frames = load("chip_04DE5F1EACC040.json")["frames"]
    txid_a = load("signet_tx_plan_a.json")["tx"]["txid"]
    ndef_old = next(a for c, a in frames if a.endswith("9000") and txid_a.encode().hex().upper() in a)
    ndef_new = ndef_old.replace(txid_a.encode().hex().upper(), plan_b["tx"]["txid"].encode().hex().upper())
    frames = [[c, ndef_new if a == ndef_old else a] for c, a in frames]
    _, tag = chip(key, frames)
    rc = verify.main(["--esplora", "https://mempool.space/signet"], tag=tag, session=FakeEsplora(plan_b))
    assert rc == 1 and "--manifest" in capsys.readouterr().out
    _, tag = chip(key, frames)
    rc = verify.main(["--esplora", "https://mempool.space/signet", "--manifest",
                      os.path.join(FIX, "manifest_plan_b.txt")], tag=tag, session=FakeEsplora(plan_b))
    out = capsys.readouterr().out
    assert rc == 0, out
    assert "sha256 matches the note" in out


def test_offline(plan_a, capsys):
    rc = verify.main(["--offline", UID.lower(), "BTC 001", plan_a["tx"]["txid"], "--tx-hex", plan_a["hex"]])
    out = capsys.readouterr().out
    assert rc == 0, out
    assert "SKIP  Chip" in out and "SKIP  Block" in out and "lists 001 04DE5F1EACC040" in out
    rc = verify.main(["--offline", "04A1B2C3D4E5F6", "001", plan_a["tx"]["txid"], "--tx-hex", plan_a["hex"]])
    assert rc == 1


def test_offline_wrong_txid(plan_a, capsys):
    rc = verify.main(["--offline", UID, "001", "ab" * 32, "--tx-hex", plan_a["hex"]])
    assert rc == 1 and "hash to" in capsys.readouterr().out


def test_bad_owner_key_is_usage_error(capsys):
    assert verify.main(["--owner-key", "1234"], tag=verify.Tag(lambda a: ([], 0x6A, 0x82))) == 2
    assert "32 hex" in capsys.readouterr().err
