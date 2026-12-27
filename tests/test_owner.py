"""The rules of OWNERSHIP.md without a network. The whole life of a tile on real Bitcoin Core: tests/try_regtest.py."""
import json
from pathlib import Path

import pytest
from embit import script

import owner
from owner import Out, Step, Tx

UID = "04DE5F1EACC040"
MAKER, OTHER, A, B = "0014" + "11" * 20, "0014" + "22" * 20, "5120" + "33" * 32, "5120" + "44" * 32
WORDS = "abandon " * 11 + "about"          # the public test words of BIP39 and BIP84


def note(text):
    d = text.encode()
    return Out(0, "6a" + (bytes([len(d)]) if len(d) < 76 else bytes([76, len(d)])).hex() + d.hex())


def tx(n, vin, vout, height=10):
    return Tx(f"{n:064x}", vin, vout, height)


BIRTH = tx(1, [("ff" * 32, 0, MAKER)], [note(f"BNZR btc-09 2026-12-27\n001 {UID}\n002 04A1B2C3D4E5F6"), Out(900, MAKER)])
TILE = owner.read_birth(BIRTH, "001")


def test_birth():
    assert (TILE.batch, TILE.uid, TILE.maker) == ("btc-09", UID, [MAKER])
    with pytest.raises(owner.OwnerError):
        owner.read_birth(BIRTH, "003")
    with pytest.raises(owner.OwnerError):
        owner.read_birth(Tx(BIRTH.txid, BIRTH.vin, BIRTH.vout, None), "001")


def opened(text, spk=MAKER, outs=(Out(5000, A), Out(5000, B)), height=11):
    return owner.opening(TILE, tx(2, [("ee" * 32, 0, spk)], [note(text), *outs], height))


def test_opening():
    assert opened("BNZR btc-09 owners\nown 001 1").spk == A
    assert opened("BNZR btc-09 owners\nown 001 1").kind == "owned"
    assert opened("BNZR btc-09 owners\nkey 001 1").kind == "ready"
    assert opened("BNZR btc-09 owners\nown 001 1 x") is None
    assert opened("BNZR btc-09 owners\nown 002 1\nown 001 2").spk == B
    assert opened("BNZR btc-09 owners\nown 001 1", spk=OTHER) is None       # not the maker
    assert opened("BNZR btc-08 owners\nown 001 1") is None                  # another batch
    assert opened("BNZR btc-09 owners\nown 002 1") is None                  # another tile
    assert opened("BNZR btc-09 owners\nown 001 0") is None                  # the note itself can't hold it
    assert opened("BNZR btc-09 owners\nown 001 7") is None                  # no such output
    assert opened("BNZR btc-09 owners\nown 002 1\nown 001 1") is None       # one coin, one tile
    two = [note("BNZR btc-08 owners\nown 001 2"), note("BNZR btc-09 owners\nown 001 2"), Out(5000, A)]
    assert owner.opening(TILE, tx(2, [("ee" * 32, 0, MAKER)], two, 11)) is None     # nor across two notes
    assert opened("BNZR btc-09 owners\nown 001 1", height=9) is None        # before the birth
    same_block = tx(2, [("ee" * 32, 0, MAKER)], [note("BNZR btc-09 owners\nown 001 1"), Out(5000, A)])
    late = owner.read_birth(Tx(BIRTH.txid, BIRTH.vin, BIRTH.vout, 10, 5), "001")
    assert owner.opening(late, same_block) is None                          # same block, but in front of the birth
    assert opened("BNZR btc-09 owners\nown 001 1", height=None) is None     # not in a block


def test_move_follows_the_input():
    s = Step("ready", "aa" * 32, 1, 11, 0, None, A, 5000)
    coin, fee = ("aa" * 32, 1, A), ("bb" * 32, 0, OTHER)
    assert owner.move(TILE, s, tx(3, [coin], [Out(1, B)])).spk == B
    assert owner.move(TILE, s, tx(3, [coin], [Out(1, B)])).kind == "claimed"
    assert owner.move(TILE, Step("owned", "aa" * 32, 1, 11, 0, None, A, 5000), tx(3, [coin], [Out(1, B)])).kind == "passed"
    assert owner.move(TILE, s, tx(3, [fee, coin], [Out(1, OTHER), Out(1, B)])).spk == B
    assert owner.move(TILE, s, tx(3, [fee, coin], [Out(1, B)])).kind == "ended"
    assert owner.move(TILE, s, tx(3, [coin], [note("hello")])).kind == "ended"
    assert owner.move(TILE, s, tx(3, [fee], [Out(1, B)])) is None
    said = owner.move(TILE, s, tx(3, [coin], [Out(1, B), note("BNZR btc-09 001 says @me")]))
    assert said.note == "@me"
    assert owner.move(TILE, s, tx(3, [coin], [Out(1, B), note("BNZR btc-09 002 says @me")])).note == ""


def test_keys():
    k = owner.words_key(WORDS, "mainnet")
    assert owner.address(owner.key_spk(k), "mainnet") == "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu"
    with pytest.raises(owner.OwnerError):
        owner.words_key("abandon " * 12, "mainnet")
    # Fixed for ever: printed owner keys depend on it.
    assert owner.address(owner.key_spk(owner.sheet_key(bytes(range(16)), UID)), "mainnet") == "bc1qwxpxrl3wewml7q325m6897u49xxcaxxf83exqy"


def test_addresses():
    good = "bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr"
    assert owner.address(owner.spk_of(good, "mainnet"), "mainnet") == good
    for bad in (good[:-1] + "q", "hello", "bcrt1pdav8ha8l9up8m54q3wfg5kmcvc7sgctx6ez0l9hxf5vjdvrj6ejskr3ysa"):
        with pytest.raises(owner.OwnerError):
            owner.spk_of(bad, "mainnet")


def test_build_move():
    k = owner.words_key(WORDS, "mainnet")
    t, fee = owner.build_move(k, [("aa" * 32, 1, 5000), ("bb" * 32, 0, 3000)], B, 2, "BNZR btc-09 001 says hi")
    assert t.vout[0].script_pubkey.data.hex() == B and t.vout[0].value == 8000 - fee
    assert t.vin[0].txid.hex() == "aa" * 32
    with pytest.raises(owner.OwnerError, match="topup"):
        owner.build_move(k, [("aa" * 32, 1, 400)], B, 2)
    with pytest.raises(owner.OwnerError, match="shorten"):
        owner.build_move(k, [("aa" * 32, 1, 5000)], B, 2, "x" * 81)


def test_bip322():
    vectors = json.loads((Path(__file__).parent / "fixtures/bip322_basic.json").read_text())["simple"]
    done = 0
    for v in vectors:
        if v["type"] not in ("p2wpkh", "p2tr"):
            continue
        spk = script.address_to_scriptpubkey(v["address"]).data.hex()
        for sig in v["bip322_signatures"]:
            assert owner.verify_message(spk, v["message"], sig)
            assert not owner.verify_message(spk, v["message"] + ".", sig)
            done += 1
    assert done >= 4
    k = owner.words_key(WORDS, "mainnet")
    line = owner.sentence(TILE, "I am @me on X", "2026-12-27")
    sig = owner.sign_message(k, line)
    assert owner.verify_message(owner.key_spk(k), line, sig)
    assert not owner.verify_message(A, line, sig)
    assert owner.parse_proof(f"{line}\n\n addr \n{sig}\n") == (line, "addr", sig)
    for junk in ("", "smp", "smp!!", sig[:-8], sig + "AAAA"):
        assert not owner.verify_message(owner.key_spk(k), line, junk)


def test_watch_a_pruned_node():
    """Tile 001 is older than the blocks the node still has: it catches up from the explorer, 002 from the node."""
    second = owner.read_birth(BIRTH, "002")
    asked = []

    class Node:
        def call(self, method, params):
            asked.append((method, *params))
            return {"getblockchaininfo": {"blocks": 52, "pruneheight": 40}, "getblockhash": "h",
                    "getblock": {"tx": [], "time": 0}}[method]

    class Src:
        def tx(self, txid):
            return BIRTH

        def first_opening(self, tile, max_height):
            assert (tile.serial, max_height) == ("001", 50)
            return Step("ready", "aa" * 32, 1, 20, 0, 0, A, 5000)

        def spender(self, txid, vout):
            return None

    state = {"tiles": [{"tile": owner.asdict(TILE), "steps": [], "checked": 9},
                       {"tile": owner.asdict(second), "steps": [], "checked": 48}]}
    got = []
    assert owner.watch_once(state, Src(), Node(), 3, "mainnet", got.append) == 1
    assert (got[0]["serial"], got[0]["event"]) == ("001", "tile.ready")
    assert [r["checked"] for r in state["tiles"]] == [50, 50]
    assert [p[1] for p in asked if p[0] == "getblockhash"] == [49, 50]


def test_watch_an_explorer_that_is_down_holds_up_nobody_else():
    """001 needs the explorer, which fails; 002 comes from the node and is reported all the same."""
    second = owner.read_birth(BIRTH, "002")
    step = Step("ready", "aa" * 32, 1, 50, 0, 0, A, 5000)

    class Node:
        def call(self, method, params):
            return {"blocks": 5000}

    class Src:
        def tx(self, txid):
            raise owner.VerifyError("could not reach the explorer")

    state = {"tiles": [{"tile": owner.asdict(TILE), "steps": [], "checked": 9},
                       {"tile": owner.asdict(second), "steps": [], "checked": 4997}]}
    got, real = [], owner.advance_from_node
    owner.advance_from_node = lambda rpc, tiles, tip: [[step]]
    try:
        with pytest.raises(owner.OwnerError, match="001: could not reach"):
            owner.watch_once(state, Src(), Node(), 3, "mainnet", got.append)
    finally:
        owner.advance_from_node = real
    assert [e["serial"] for e in got] == ["002"]
    assert [r["checked"] for r in state["tiles"]] == [9, 4998]          # 001 is tried again on the next run


def test_watch_does_not_read_weeks_of_blocks():
    class Node:
        def call(self, method, params):
            assert method == "getblockchaininfo", "a tile far behind is not read block by block"
            return {"blocks": 5000}

    class Src:
        def tx(self, txid):
            return BIRTH

        def first_opening(self, tile, max_height):
            return None

    state = {"tiles": [{"tile": owner.asdict(TILE), "steps": [], "checked": 9}]}
    assert owner.watch_once(state, Src(), Node(), 3, "mainnet", None) == 0
    assert state["tiles"][0]["checked"] == 4998


def test_list_of_tiles():
    t = "ab" * 32
    assert owner.tiles_to_watch({"tiles": [{"txid": t, "serial": "001"}, {"txid": "x", "serial": "1"}, 5,
                                           {"txid": t, "serial": "1; rm"}, {"txid": t}]}) == [(t, "001")]
    for bad in ([], {}, {"tiles": 3}):
        with pytest.raises(owner.OwnerError):
            owner.tiles_to_watch(bad)


def test_words_on_paper(monkeypatch, capsys):
    """The BIP84 test words show the BIP84 test address; a wrong word is refused."""
    words = "abandon " * 11 + "about"
    monkeypatch.setattr(owner.getpass, "getpass", lambda _: words)
    assert owner.main(["words"]) == 0
    out = capsys.readouterr().out
    assert "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu" in out and "abandon" not in out
    monkeypatch.setattr(owner.getpass, "getpass", lambda _: "abandon " * 12)
    assert owner.main(["words"]) == 2
