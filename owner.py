#!/usr/bin/env python3
"""Who owns a numbered Bonzer Boys tile, according to Bitcoin alone. The rules are in OWNERSHIP.md.

    owner.py who    TXID SERIAL                       the history and the owner's address today
    owner.py new                                      make your own key: a seed phrase, shown once, saved nowhere
    owner.py words                                    are the words on paper right? shows the address they belong to
    owner.py claim  TXID SERIAL --to ADDRESS          move the tile from the printed owner key to your address
    owner.py give   TXID SERIAL --to ADDRESS          pass the tile on (asks for your seed phrase)
    owner.py prove  TXID SERIAL --say "I am @me on X" sign a sentence with the owner's key; nothing goes on chain
    owner.py check  TXID SERIAL FILE                  check such a signed sentence against today's owner
    owner.py address UID                              the address that belongs to a printed owner key
    owner.py watch  STATE.json                        report new owners, for example to a webhook

TXID is the transaction that recorded the tile (it is on the chip and on the birth certificate), SERIAL its number
in that record, for example 001. Keys and words are only ever typed into a hidden prompt: never an argument, never
a file, never sent anywhere. It never contacts bonzerboys.com or fwdr, except a webhook you name yourself.

Python 3.11+. Dependencies: embit, requests. MIT licence.
"""
from __future__ import annotations

import argparse
import base64
import datetime as dt
import getpass
import hashlib
import hmac
import json
import math
import os
import re
import secrets
import sys
import time
from dataclasses import asdict, dataclass
from io import BytesIO
from typing import Optional

from embit import bip32, bip39, compact, ec, hashes, script
from embit.networks import NETWORKS
from embit.transaction import SIGHASH, Transaction, TransactionInput, TransactionOutput

from verify import CoreRpc, Esplora, VerifyError, op_return_data

NETS = {"mainnet": "main", "signet": "signet", "regtest": "regtest"}
API = {"mainnet": "https://mempool.space", "signet": "https://mempool.space/signet", "regtest": None}
TXID_RE = re.compile(r"^[0-9a-f]{64}$")
UID_RE = re.compile(r"^[0-9A-F]{14}$")
OWN_RE = re.compile(r"^(own|key) (\d{1,6}) (\d{1,4})$")
SHEET_TAG = "BNZR/owner-key/v1"
SMALLEST_COIN = 330        # sats; nodes do not pass on smaller outputs to these addresses
MAX_FEE = 20_000           # sats; more than this needs --max-fee
CATCH_UP = 144              # blocks, a day: further behind, a tile catches up from the explorer, not block by block
MAX_NOTE = 80              # bytes, so that every node passes the note on
SEQUENCE_RBF = 0xFFFFFFFD


class OwnerError(Exception):
    """Said to the user in one sentence."""


# =========================================================================== the rules (OWNERSHIP.md)

@dataclass
class Out:
    value: int
    spk: str                # scriptPubKey, hex


@dataclass
class Tx:
    txid: str
    vin: list[tuple[str, int, str]]     # (txid, vout, scriptPubKey hex of the coin spent)
    vout: list[Out]
    height: Optional[int] = None        # None: not in a block yet
    pos: int = 0                        # place in the block
    time: Optional[int] = None


@dataclass
class Tile:
    txid: str
    serial: str
    batch: str
    uid: str
    maker: list[str]        # scriptPubKeys that signed the birth transaction
    height: int = 0         # the block of the birth transaction and its place in it
    pos: int = 0


@dataclass
class Step:
    kind: str               # "ready" (printed key), "owned" (own key), "claimed", "passed" or "ended"
    txid: str
    vout: int
    height: int
    pos: int
    time: Optional[int]
    spk: str = ""
    value: int = 0
    note: str = ""


def notes(tx: Tx) -> list[str]:
    out = []
    for o in tx.vout:
        data = op_return_data(bytes.fromhex(o.spk))
        if data and data.startswith(b"BNZR "):
            try:
                out.append(data.decode("utf-8"))
            except UnicodeDecodeError:
                pass
    return out


def can_hold(tx: Tx, vout: int) -> bool:
    return vout < len(tx.vout) and not tx.vout[vout].spk.startswith("6a")


def read_birth(tx: Tx, serial: str) -> Tile:
    if tx.height is None:
        raise OwnerError("the birth transaction is not in a block yet")
    for note in notes(tx):
        lines = note.split("\n")
        head = lines[0].split(" ")
        if len(head) != 3 or not re.fullmatch(r"\d{4}-\d{2}-\d{2}", head[2]):
            continue
        for ln in lines[1:]:
            s, _, uid = ln.partition(" ")
            if s == serial and UID_RE.match(uid):
                return Tile(tx.txid, serial, head[1], uid, sorted({spk for _, _, spk in tx.vin}), tx.height, tx.pos)
    raise OwnerError(f"transaction {tx.txid} is not the birth record of tile {serial}")


def opening(tile: Tile, tx: Tx) -> Optional[Step]:
    """Rule 1. A note 'BNZR <batch> ...' with a line 'own <serial> <output>' (the owner's own key) or
    'key <serial> <output>' (the printed key, to be claimed), signed by the maker of the birth record: in the birth
    transaction itself or in a later one. The caller takes the first one on the chain."""
    if tx.height is None:
        return None
    if tx.txid != tile.txid and ((tx.height, tx.pos) < (tile.height, tile.pos)
                                 or not any(spk in tile.maker for _, _, spk in tx.vin)):
        return None
    taken = set()
    for note in notes(tx):
        lines = note.split("\n")
        for ln in lines[1:]:
            m = OWN_RE.match(ln)
            if not m or int(m[3]) in taken or not can_hold(tx, int(m[3])):
                continue
            taken.add(int(m[3]))
            if m[2] == tile.serial and lines[0].split(" ")[1:2] == [tile.batch]:
                o = tx.vout[int(m[3])]
                return Step("ready" if m[1] == "key" else "owned", tx.txid, int(m[3]), tx.height, tx.pos, tx.time, o.spk, o.value)
    return None


def move(tile: Tile, last: Step, tx: Tx) -> Optional[Step]:
    """Rule 2. The coin is spent by input i: the tile goes to output i. No such output: the record ends there."""
    if tx.height is None:
        return None
    for i, (txid, vout, _) in enumerate(tx.vin):
        if (txid, vout) == (last.txid, last.vout):
            if not can_hold(tx, i):
                return Step("ended", tx.txid, i, tx.height, tx.pos, tx.time)
            said = next((n.split(" says ", 1)[1] for n in notes(tx)
                         if n.startswith(f"BNZR {tile.batch} {tile.serial} says ")), "")
            return Step("claimed" if last.kind == "ready" else "passed", tx.txid, i, tx.height, tx.pos, tx.time,
                        tx.vout[i].spk, tx.vout[i].value, said)
    return None


# =========================================================================== where the transactions come from

class Explorer:
    """Any Esplora explorer. It is trusted to answer honestly; ask two of them, or use your own node."""

    def __init__(self, base: str, network: str = "mainnet", session=None):
        self.api = Esplora(base, session)
        self.network = network

    def tip(self) -> int:
        return int(self.api._get("/blocks/tip/height").text)

    def _tx(self, j: dict) -> Tx:
        st = j["status"]
        t = Tx(j["txid"], [(v["txid"], v["vout"], (v.get("prevout") or {}).get("scriptpubkey", "")) for v in j["vin"]],
               [Out(o["value"], o["scriptpubkey"]) for o in j["vout"]],
               st.get("block_height") if st.get("confirmed") else None, 0, st.get("block_time"))
        return t

    def tx(self, txid: str) -> Tx:
        return self._tx(self.api._get(f"/tx/{txid}").json())

    def pos(self, txid: str) -> int:
        return int(self.api._get(f"/tx/{txid}/merkle-proof").json()["pos"])

    def birth(self, txid: str, serial: str) -> Tile:
        t = self.tx(txid)
        t.pos = self.pos(txid) if t.height is not None else 0
        return read_birth(t, serial)

    def spender(self, txid: str, vout: int) -> Optional[Tx]:
        j = self.api._get(f"/tx/{txid}/outspend/{vout}").json()
        return self.tx(j["txid"]) if j.get("spent") else None

    def first_opening(self, tile: Tile, max_height: int) -> Optional[Step]:
        found = {}
        for spk in tile.maker:
            addr, last = address(spk, self.network), ""
            while True:
                page = self.api._get(f"/address/{addr}/txs/chain{last}").json()
                for j in page:
                    t = self._tx(j)
                    if t.height == tile.height:
                        t.pos = self.pos(t.txid)
                    if t.height is not None and t.height <= max_height and opening(tile, t):
                        found[t.txid] = t
                if len(page) < 25:
                    break
                last = "/" + page[-1]["txid"]
        if not found:
            return None
        low = min(t.height for t in found.values())
        same = [t for t in found.values() if t.height == low]
        for t in same:
            t.pos = self.pos(t.txid)
        return opening(tile, min(same, key=lambda t: t.pos))

    def fee_rate(self) -> float:
        try:
            return float(self.api._get("/v1/fees/recommended").json()["halfHourFee"])
        except VerifyError:
            est = self.api._get("/fee-estimates").json()
            if "3" not in est:
                raise OwnerError("this explorer gives no fee estimate: add --fee-rate N")
            return float(est["3"])

    def broadcast(self, raw: str) -> str:
        r = self.api.session.post(f"{self.api.base}/api/tx", data=raw, timeout=30)
        if r.status_code != 200:
            raise OwnerError(f"the explorer refused the transaction: {r.text.strip()[:300]}")
        return r.text.strip()


def advance(src: Explorer, tile: Tile, steps: list[Step], max_height: int) -> list[Step]:
    """The steps after the ones already known, up to a block height."""
    steps, new = list(steps), []
    if not steps:
        first = opening(tile, src.tx(tile.txid)) or src.first_opening(tile, max_height)
        if not first:
            return []
        steps.append(first)
        new.append(first)
    while steps[-1].kind != "ended":
        t = src.spender(steps[-1].txid, steps[-1].vout)
        s = move(tile, steps[-1], t) if t and t.height is not None and t.height <= max_height else None
        if not s:
            break
        steps.append(s)
        new.append(s)
    return new


def advance_from_node(rpc: CoreRpc, tiles: list[tuple[Tile, list[Step], int]], tip: int) -> list[list[Step]]:
    """The same from your own Bitcoin Core (25 or newer), block by block: works on a pruned node, trusts nobody.
    `tiles` holds each tile, its steps so far and the height up to which they were checked."""
    known = [list(s) for _, s, _ in tiles]
    new: list[list[Step]] = [[] for _ in tiles]
    for h in range(min(c for _, _, c in tiles) + 1, tip + 1):
        block = rpc.call("getblock", [rpc.call("getblockhash", [h]), 3])
        for pos, j in enumerate(block["tx"]):
            t = Tx(j["txid"], [(v["txid"], v["vout"], v["prevout"]["scriptPubKey"]["hex"])
                               for v in j["vin"] if "txid" in v],
                   [Out(round(o["value"] * 1e8), o["scriptPubKey"]["hex"]) for o in j["vout"]],
                   h, pos, block["time"])
            for k, (tile, _, checked) in enumerate(tiles):
                if h <= checked or (known[k] and known[k][-1].kind == "ended"):
                    continue
                s = move(tile, known[k][-1], t) if known[k] else opening(tile, t)
                if s:
                    known[k].append(s)
                    new[k].append(s)
    return new


# =========================================================================== keys and addresses

def sheet_key(owner_key: bytes, uid: str) -> ec.PrivateKey:
    """The Bitcoin key that belongs to a printed owner key: a one-way hash of it and the chip's UID."""
    return ec.PrivateKey(hashes.tagged_hash(SHEET_TAG, owner_key + bytes.fromhex(uid)))


def words_key(words: str, network: str, index: int = 0) -> ec.PrivateKey:
    """BIP84, m/84'/0'/0'/0/index: Sparrow and other wallets show the same address for the same words."""
    words = " ".join(words.lower().split())
    if not bip39.mnemonic_is_valid(words):
        raise OwnerError("these words are not a valid key: check the spelling and the order")
    root = bip32.HDKey.from_seed(bip39.mnemonic_to_seed(words))
    return root.derive(f"m/84h/{0 if network == 'mainnet' else 1}h/0h/0/{index}").key


def address(spk: str, network: str) -> str:
    try:
        return script.Script(bytes.fromhex(spk)).address(NETWORKS[NETS[network]]) or f"script {spk}"
    except Exception:
        return f"script {spk}"


def spk_of(addr: str, network: str) -> str:
    try:
        spk = script.address_to_scriptpubkey(addr).data.hex()
    except Exception as e:
        raise OwnerError(f"{addr!r} is not a Bitcoin address (a typo?)") from e
    if address(spk, network) != addr:
        raise OwnerError(f"{addr} is not an address on {network}")
    return spk


def key_spk(key: ec.PrivateKey) -> str:
    """A bc1q address: it shows a hash of the public key, not the key itself, until the coin moves. That is what keeps
    a coin that lies still out of reach of a quantum computer; bc1p (taproot) shows the key from the first day."""
    return script.p2wpkh(key.get_public_key()).data.hex()


# =========================================================================== moving the tile

def build_move(key: ec.PrivateKey, coins: list[tuple[str, int, int]], to_spk: str, rate: float,
               note: str = "") -> tuple[Transaction, int]:
    """coins[0] is the ownership coin, any others are extra postage at the same address. Output 0 is the new owner."""
    pub, spk = key.get_public_key(), script.Script(bytes.fromhex(key_spk(key)))
    total = sum(v for _, _, v in coins)
    outs = [TransactionOutput(total, script.Script(bytes.fromhex(to_spk)))]
    if note:
        data = note.encode()
        if len(data) > MAX_NOTE:
            raise OwnerError(f"the note is {len(data)} bytes, {MAX_NOTE} at most: shorten it")
        push = bytes([len(data)]) if len(data) < 0x4C else bytes([0x4C, len(data)])
        outs.append(TransactionOutput(0, script.Script(b"\x6a" + push + data)))
    tx = Transaction(2, [TransactionInput(bytes.fromhex(t), n, sequence=SEQUENCE_RBF) for t, n, _ in coins], outs)
    base = len(tx.serialize())
    weight = base * 4 + 2 + 108 * len(coins)     # the longest signature there is, and the public key
    fee = math.ceil(math.ceil(weight / 4) * rate)
    if total - fee < SMALLEST_COIN:
        raise OwnerError(f"the ownership coin holds {total} sats, too little for a fee of {fee}. Wait for lower fees, "
                         "or send a few thousand sats to the same address and add them with --topup TXID:OUTPUT")
    tx.vout[0].value = total - fee
    for i, (_, _, value) in enumerate(coins):
        digest = tx.sighash_segwit(i, script.p2pkh(pub), value, SIGHASH.ALL)
        sig = key.sign(digest)
        if not pub.verify(sig, digest):
            raise OwnerError("the signature did not check out; nothing was sent")
        tx.vin[i].witness = script.witness_p2wpkh(sig, pub)
    return tx, fee


# =========================================================================== signed sentences (BIP 322, "simple")

def _to_sign(message: str, spk: str) -> Transaction:
    h = hashes.tagged_hash("BIP0322-signed-message", message.encode())
    spend = Transaction(0, [TransactionInput(bytes(32), 0xFFFFFFFF, script.Script(b"\x00\x20" + h), sequence=0)],
                        [TransactionOutput(0, script.Script(bytes.fromhex(spk)))])
    return Transaction(0, [TransactionInput(spend.txid(), 0, sequence=0)],
                       [TransactionOutput(0, script.Script(b"\x6a"))])


def sign_message(key: ec.PrivateKey, message: str) -> str:
    pub = key.get_public_key()
    sig = key.sign(_to_sign(message, key_spk(key)).sighash_segwit(0, script.p2pkh(pub), 0, SIGHASH.ALL))
    return "smp" + base64.b64encode(script.witness_p2wpkh(sig, pub).serialize()).decode()


def verify_message(spk: str, message: str, signature: str) -> bool:
    """bc1q and bc1p addresses with one key, so hardware wallets that sign BIP 322 work too."""
    try:
        raw = base64.b64decode(signature.strip().removeprefix("smp"), validate=True)
        stream = BytesIO(raw)
        items = [stream.read(compact.read_from(stream)) for _ in range(compact.read_from(stream))]
        if script.Witness(items).serialize() != raw:
            return False
        s, tx = bytes.fromhex(spk), _to_sign(message, spk)
        if len(s) == 34 and s[:2] == b"\x51\x20" and len(items) == 1:
            sig = items[0]
            kind = SIGHASH.DEFAULT if len(sig) == 64 else sig[64]
            if len(sig) not in (64, 65) or (len(sig) == 65 and kind != SIGHASH.ALL):
                return False
            digest = tx.sighash_taproot(0, [script.Script(s)], [0], kind)
            return bool(ec.PublicKey.from_xonly(s[2:]).schnorr_verify(ec.SchnorrSig(sig[:64]), digest))
        if len(s) == 22 and s[:2] == b"\x00\x14" and len(items) == 2:
            sig, pub = items
            if sig[-1] != SIGHASH.ALL or len(pub) != 33 or hashes.hash160(pub) != s[2:]:
                return False
            digest = tx.sighash_segwit(0, script.Script(b"\x76\xa9\x14" + s[2:] + b"\x88\xac"), 0, SIGHASH.ALL)
            return bool(ec.PublicKey.parse(pub).verify(ec.Signature.parse(sig[:-1]), digest))
    except Exception:
        return False
    return False


def sentence(tile: Tile, say: str, day: str) -> str:
    """One line, so that a post on X carries it unchanged and within 280 characters."""
    say = " ".join(say.split())
    if not say or "|" in say:
        raise OwnerError("say something, in one line, without the | sign")
    return f"BNZR {tile.batch} {tile.serial} | {say} | {day}"


def parse_proof(text: str) -> tuple[str, str, str]:
    lines = [ln.strip() for ln in text.strip().splitlines() if ln.strip()]
    if len(lines) != 3 or not lines[0].startswith("BNZR "):
        raise OwnerError("a signed sentence has three lines: the sentence, the address, the signature")
    return lines[0], lines[1], lines[2]


# =========================================================================== watching

def watch_once(state: dict, src: Optional[Explorer], rpc: Optional[CoreRpc], confirmations: int, network: str,
               deliver) -> int:
    """Finds new steps for every tile in `state`, hands each to `deliver`, and only then remembers it, so a webhook
    that was down gets the event on the next run. A receiver uses `id` to ignore repeats."""
    chain = rpc.call("getblockchaininfo", []) if rpc else None
    settled = (chain["blocks"] if chain else src.tip()) - confirmations + 1
    rows = [r for r in state["tiles"] if r["checked"] < settled]
    parsed = [(Tile(**r["tile"]), [Step(**s) for s in r["steps"]], r["checked"]) for r in rows]
    if not rows:
        return 0
    # Reading weeks of blocks takes hours, and a pruned node may not have them: a tile that far behind (a new one, or
    # after a long break) catches up from the explorer in seconds. From then on everything is read from the node.
    oldest = max(chain.get("pruneheight", 0), settled - CATCH_UP) if chain else math.inf
    both = list(zip(rows, parsed))
    near = [(r, p) for r, p in both if p[2] + 1 >= oldest]
    far = [(r, p) for r, p in both if p[2] + 1 < oldest]

    def found():        # the node's tiles first: an explorer that is down must not hold them up
        if near:
            for (r, p), steps in zip(near, advance_from_node(rpc, [p for _, p in near], settled)):
                yield r, p[0], steps
        for r, (tile, steps, _) in far:
            if rpc:
                log(f"tile {tile.batch} {tile.serial}: catching up from the explorer")
            try:
                new = advance(src, tile, steps, settled)
            except (OwnerError, VerifyError, ValueError) as e:
                failed.append(f"tile {tile.batch} {tile.serial}: {e}")
                continue
            yield r, tile, new
    count, failed = 0, []
    for r, tile, steps in found():
        for s in steps:
            deliver({"id": f"{s.txid}:{s.vout}:{tile.batch}:{tile.serial}", "event": f"tile.{s.kind}",
                     "batch": tile.batch, "serial": tile.serial, "uid": tile.uid, "birth_txid": tile.txid,
                     "txid": s.txid, "vout": s.vout, "block_height": s.height, "block_time": s.time,
                     "owner_address": address(s.spk, network) if s.spk else None, "says": s.note or None})
            r["steps"].append(asdict(s))
            count += 1
            if rpc:
                log(f"tile {tile.batch} {tile.serial}: {s.kind} in block {s.height}, reported")
        r["checked"] = settled
    if failed:          # these stay where they were and are tried again on the next run
        raise OwnerError("; ".join(failed))
    return count


def log(line: str) -> None:
    print(f"{time.strftime('%Y-%m-%d %H:%M:%S', time.gmtime())} {line}", file=sys.stderr, flush=True)


def patient(session) -> None:
    """Public explorers hang up or say 'too many requests' now and then: ask again a few times, a little later."""
    from requests.adapters import HTTPAdapter
    from urllib3.util import Retry
    session.mount("https://", HTTPAdapter(max_retries=Retry(
        total=4, backoff_factor=2, status_forcelist=(429, 502, 503, 504), allowed_methods=("GET",),
        raise_on_status=False, respect_retry_after_header=False)))


def tiles_to_watch(j) -> list[tuple[str, str]]:
    """A list published by whoever makes the tiles: {"tiles": [{"txid": "...", "serial": "001"}]}. It is only a hint
    where to look: each tile is then read from its birth transaction, and nothing is ever dropped from the state."""
    rows = j.get("tiles") if isinstance(j, dict) else None
    if not isinstance(rows, list):
        raise OwnerError("the list of tiles has no 'tiles'")
    return [(r["txid"], r["serial"]) for r in rows if isinstance(r, dict) and TXID_RE.match(str(r.get("txid")))
            and re.fullmatch(r"\d{1,6}", str(r.get("serial")))]


def fetch(url: str):
    import requests
    try:
        r = requests.get(url, timeout=20)
        r.raise_for_status()
        return r
    except requests.RequestException as e:
        raise OwnerError(f"{url.split('?')[0]} does not answer ({e.__class__.__name__})") from e


def webhook(url: str, secret: bytes, session=None):
    """POST with X-Tile-Signature: sha256=<HMAC of the body>, so the receiver knows it is from this watcher."""
    import requests
    session = session or requests.Session()

    def deliver(event: dict) -> None:
        body = json.dumps(event, separators=(",", ":")).encode()
        sig = hmac.new(secret, body, hashlib.sha256).hexdigest()
        try:
            r = session.post(url, data=body, timeout=20,
                             headers={"Content-Type": "application/json", "X-Tile-Signature": f"sha256={sig}"})
        except requests.RequestException as e:
            raise OwnerError(f"the webhook does not answer ({e.__class__.__name__}); "
                             "it is tried again on the next run") from e
        if not 200 <= r.status_code < 300:
            raise OwnerError(f"the webhook answered HTTP {r.status_code}; it is tried again on the next run")
    return deliver


def save(path: str, state: dict) -> None:
    with open(path + ".tmp", "w", encoding="utf-8") as f:
        json.dump(state, f, indent=1)
    os.replace(path + ".tmp", path)


# =========================================================================== command line

def day(ts: Optional[int]) -> str:
    return dt.datetime.fromtimestamp(ts, dt.timezone.utc).strftime("%Y-%m-%d") if ts else "?"


def load(src: Explorer, a) -> tuple[Tile, list[Step], int]:
    txid, serial = a.txid.lower(), a.serial
    if not TXID_RE.match(txid):
        raise OwnerError("TXID must be the 64 characters of the birth transaction")
    tile, tip = src.birth(txid, serial), src.tip()
    return tile, advance(src, tile, [], tip), tip


def current(tile: Tile, steps: list[Step]) -> Step:
    if not steps:
        raise OwnerError(f"tile {tile.batch} {tile.serial} has no owner record on Bitcoin yet")
    if steps[-1].kind == "ended":
        raise OwnerError("the owner record of this tile has ended: its coin was spent without a next owner")
    return steps[-1]


def cmd_who(src: Explorer, a) -> int:
    tile, steps, tip = load(src, a)
    waiting = src.spender(steps[-1].txid, steps[-1].vout) if steps and steps[-1].kind != "ended" else None
    if a.json:
        print(json.dumps({"tile": asdict(tile), "steps": [dict(asdict(s), address=address(s.spk, a.network) if s.spk
                          else None) for s in steps], "waiting_txid": waiting.txid if waiting else None}, indent=1))
        return 0
    print(f"Tile {tile.serial} of batch {tile.batch}, chip {tile.uid}")
    for s in steps:
        what = {"ready": "ready to claim", "owned": "first owner", "claimed": "claimed", "passed": "passed on",
                "ended": "RECORD ENDED"}[s.kind]
        print(f"  block {s.height}  {day(s.time)}  {what:<14}  {address(s.spk, a.network) if s.spk else ''}".rstrip())
        if s.note:
            print(f"      the giver wrote: {json.dumps(s.note, ensure_ascii=False)} (words, not a proof)")
    s = current(tile, steps)
    n = tip - s.height + 1
    print(f"Owner today: {address(s.spk, a.network)}\n  {n} confirmation{'s' * (n != 1)}"
          + ("" if n >= 6 else "; wait for 6 before you pay for a tile"))
    if s.kind == "ready":
        print("  NOT CLAIMED YET: that is the printed owner key. Whoever has it can claim the tile, and Bonzer Boys "
              "has a sealed copy.")
    if waiting:
        print(f"  WAITING: transaction {waiting.txid} wants to pass it on and is not in a block yet")
    return 0


def cmd_new(src, a) -> int:
    words = bip39.mnemonic_from_bytes(secrets.token_bytes(32))
    addr = address(key_spk(words_key(words, a.network)), a.network)
    print("Your seed phrase, 24 words. Write it on paper now, it is saved nowhere:\n")
    w = words.split()
    for i in range(0, 24, 4):
        print("   " + "  ".join(f"{i + k + 1:2}. {w[i + k]:<9}" for k in range(4)))
    print(f"\nYour address (safe to give to anyone):\n\n   {addr}\n\n"
          "Whoever has the words owns the tile. If you lose them, nobody can bring them back, us included.")
    return 0


def cmd_words(src, a) -> int:
    words = getpass.getpass("Your seed phrase, 24 words with spaces (not shown): ")
    print(f"These words belong to:\n\n   {address(key_spk(words_key(words, a.network)), a.network)}\n\n"
          "The same address as before? Then the paper is right.")
    return 0


def ask_sheet(tile_uid: str) -> ec.PrivateKey:
    k = re.sub(r"\s", "", getpass.getpass("Owner key from the printed sheet (32 characters, not shown): "))
    if not re.fullmatch(r"[0-9a-fA-F]{32}", k):
        raise OwnerError("the owner key is 32 characters, 0 to 9 and A to F")
    return sheet_key(bytes.fromhex(k), tile_uid)


def ask_words(a, spk: str) -> ec.PrivateKey:
    words = getpass.getpass("Your seed phrase, 24 words with spaces (not shown): ")
    for i in range(20):
        key = words_key(words, a.network, i)
        if key_spk(key) == spk:
            return key
    raise OwnerError("these words do not own this tile today")


def cmd_address(src, a) -> int:
    uid = a.uid.upper()
    if not UID_RE.match(uid):
        raise OwnerError("the chip UID is 14 characters")
    print(address(key_spk(ask_sheet(uid)), a.network))
    return 0


def cmd_move(src: Explorer, a) -> int:
    tile, steps, _ = load(src, a)
    s = current(tile, steps)
    to = spk_of(a.to, a.network)
    if a.cmd == "claim":
        key = ask_sheet(tile.uid)
        if key_spk(key) != s.spk:
            raise OwnerError("this owner key does not own the tile today: wrong key, or the tile is already claimed")
        if to == s.spk:
            raise OwnerError("that is the address of the printed key itself: use your own (owner.py new)")
    else:
        key = ask_words(a, s.spk)
    coins = [(s.txid, s.vout, s.value)]
    for t in a.topup or []:
        txid, _, n = t.partition(":")
        if not TXID_RE.match(txid) or not n.isdigit():
            raise OwnerError("--topup wants TXID:OUTPUT")
        extra = src.tx(txid)
        if int(n) >= len(extra.vout) or extra.vout[int(n)].spk != s.spk or (txid, int(n)) == (s.txid, s.vout):
            raise OwnerError("--topup must be another coin on the owner's own address")
        coins.append((txid, int(n), extra.vout[int(n)].value))
    rate = a.fee_rate or src.fee_rate()
    if not (math.isfinite(rate) and rate > 0):
        raise OwnerError("the fee rate must be above 0")
    note = f"BNZR {tile.batch} {tile.serial} says {' '.join(a.say.split())}" if a.say else ""
    tx, fee = build_move(key, coins, to, rate, note)
    if fee > a.max_fee:
        raise OwnerError(f"the fee would be {fee} sats, above {a.max_fee} (--max-fee)")
    print(f"Tile {tile.batch} {tile.serial}\n  from {address(s.spk, a.network)}\n  to   {a.to}\n"
          f"  fee  {fee} sats ({rate:g} sat/vB), paid from the coin; {tx.vout[0].value} sats stay with the tile")
    if to.startswith("5120"):
        print("  note: a bc1p address shows its public key while the coin lies there. A bc1q address hides it, which is "
              "safer\n        against quantum computers")
    if note:
        print(f"  note {note!r}: public, for ever")
    raw = tx.serialize().hex()
    if a.dry_run:
        print(f"Nothing sent. The signed transaction, valid as soon as anyone sends it:\n{raw}")
        return 0
    if input("Check the address letter by letter. This cannot be undone. Send it? [y/N] ").strip().lower() != "y":
        print("Nothing sent.")
        return 1
    print(f"Sent: {src.broadcast(raw)}\nIt counts once it is in a block. Stuck? Run the same command with a higher "
          "--fee-rate.")
    return 0


def cmd_prove(src: Explorer, a) -> int:
    tile, steps, _ = load(src, a)
    s = current(tile, steps)
    text = sentence(tile, a.say, dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d"))
    if a.unsigned:
        print(f"Sign this line with BIP 322 in the wallet that holds {address(s.spk, a.network)}:\n{text}")
        return 0
    print("\n".join([text, address(s.spk, a.network), sign_message(ask_words(a, s.spk), text)]))
    return 0


def cmd_check(src: Explorer, a) -> int:
    with (sys.stdin if a.file == "-" else open(a.file, encoding="utf-8")) as f:
        text, addr, sig = parse_proof(f.read())
    tile, steps, _ = load(src, a)
    s = current(tile, steps)
    if not text.startswith(f"BNZR {tile.batch} {tile.serial} | "):
        raise OwnerError("this sentence is about another tile")
    if not verify_message(spk_of(addr, a.network), text, sig):
        print("FAIL  The signature does not fit this sentence and address.")
        return 1
    print("PASS  Signed by the key of " + addr)
    if addr != address(s.spk, a.network):
        print("FAIL  That address does not own the tile today.")
        return 1
    print("PASS  That address owns the tile today, according to Bitcoin.")
    said = text.split(" | ")
    print(f"The owner said on {said[-1]}: {json.dumps(' | '.join(said[1:-1]), ensure_ascii=False)}\n"
          "A name in it is proven only if the same three lines are posted from that account.")
    return 0


def cmd_watch(src: Explorer, a) -> int:
    state = {"network": a.network, "tiles": []}
    if os.path.exists(a.state):
        with open(a.state, encoding="utf-8") as f:
            state = json.load(f)
        if state["network"] != a.network:
            raise OwnerError(f"{a.state} is for {state['network']}")

    def add(txid, serial):
        if not any((r["tile"]["txid"], r["tile"]["serial"]) == (txid, serial) for r in state["tiles"]):
            tile = src.birth(txid, serial)
            state["tiles"].append({"tile": asdict(tile), "steps": [], "checked": tile.height - 1})
            save(a.state, state)
    for txid, serial in a.add or []:
        add(txid, serial)
    if a.webhook:
        secret = os.environ.get("TILE_WATCH_SECRET", "")
        if len(secret) < 32:
            raise OwnerError("set TILE_WATCH_SECRET (32 characters or more), the same one as at the receiver")
        deliver = webhook(a.webhook, secret.encode())
    else:
        def deliver(e):
            print(json.dumps(e), flush=True)
    rpc = CoreRpc(a.node, timeout=120) if a.node else None
    patient(src.api.session)
    while True:
        try:
            problem = None
            if a.list:      # a list that is down, or a tile in it that cannot be read yet, must not stop the others
                try:
                    for txid, serial in tiles_to_watch(fetch(a.list).json()):
                        try:
                            add(txid, serial)
                        except (OwnerError, VerifyError) as e:
                            problem = OwnerError(f"tile {serial} of {txid[:8]}: {e}")
                except (OwnerError, ValueError) as e:
                    problem = OwnerError(f"list of tiles: {e}")
            watch_once(state, src, rpc, a.confirmations, a.network, deliver)
            if problem:
                raise problem
            if a.ping:
                fetch(a.ping)
        except (OwnerError, VerifyError, OSError) as e:
            if not a.every:
                raise
            log(f"{e}; trying again in {a.every} s")
        finally:
            save(a.state, state)
        if not a.every:
            return 0
        time.sleep(a.every)


def parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="owner.py", description="Who owns a numbered Bonzer Boys tile, from Bitcoin alone.")
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--network", choices=list(NETS), default="mainnet")
    common.add_argument("--esplora", metavar="URL", help="another Esplora explorer than mempool.space")
    sub = p.add_subparsers(dest="cmd", required=True)

    def add(name, fn, tile=True):
        s = sub.add_parser(name, parents=[common])
        s.set_defaults(fn=fn)
        if tile:
            s.add_argument("txid", metavar="TXID")
            s.add_argument("serial", metavar="SERIAL")
        return s
    add("who", cmd_who).add_argument("--json", action="store_true")
    add("new", cmd_new, tile=False)
    add("words", cmd_words, tile=False)
    add("address", cmd_address, tile=False).add_argument("uid", metavar="UID")
    for name in ("claim", "give"):
        s = add(name, cmd_move)
        s.add_argument("--to", required=True, metavar="ADDRESS")
        s.add_argument("--say", metavar="TEXT", help="a few public words written into the block for ever")
        s.add_argument("--fee-rate", type=float, metavar="N", help="sats per vbyte")
        s.add_argument("--max-fee", type=int, default=MAX_FEE, metavar="SATS")
        s.add_argument("--topup", action="append", metavar="TXID:OUTPUT", help="another coin on the same address")
        s.add_argument("--dry-run", action="store_true")
    s = add("prove", cmd_prove)
    s.add_argument("--say", required=True, metavar="TEXT")
    s.add_argument("--unsigned", action="store_true", help="print the line, to sign it in your own wallet")
    add("check", cmd_check).add_argument("file", metavar="FILE")
    s = add("watch", cmd_watch, tile=False)
    s.add_argument("state", metavar="STATE.json")
    s.add_argument("--add", nargs=2, action="append", metavar=("TXID", "SERIAL"))
    s.add_argument("--list", metavar="URL", help='also watch the tiles in this JSON: {"tiles": [{"txid", "serial"}]}')
    s.add_argument("--ping", metavar="URL", help="open this address after each round without a problem (for a monitor)")
    s.add_argument("--node", metavar="URL", help="read the blocks from your own Bitcoin Core (a pruned one is fine)")
    s.add_argument("--webhook", metavar="URL", help="send each change there; without it they are printed")
    s.add_argument("--confirmations", type=int, default=3)
    s.add_argument("--every", type=int, metavar="SECONDS", help="keep running")
    return p


def main(argv=None) -> int:
    a = parser().parse_args(argv)
    try:
        base = a.esplora or API[a.network]
        if not base:
            raise OwnerError("regtest needs --esplora URL")
        return a.fn(Explorer(base, a.network), a)
    except (OwnerError, VerifyError) as e:
        print(f"Error: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
