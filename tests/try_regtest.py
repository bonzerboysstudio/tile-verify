#!/usr/bin/env python3
"""The whole life of a tile's owner record on a private Bitcoin network (regtest): real Bitcoin Core, a real Esplora
explorer, test keys, worthless coins. Needs Docker.   python tests/try_regtest.py

Born, first owner recorded, claimed with the printed key, sold, and everything that must fail along the way.
"""
import http.server
import json
import hashlib
import hmac
import os
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from functools import partial
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import owner  # noqa: E402
from verify import CoreRpc  # noqa: E402

RPC, ESPLORA = "http://try:try@127.0.0.1:18443", "http://127.0.0.1:3003"
UID, UID2 = "04DE5F1EACC040", "04A1B2C3D4E5F6"
SHEET = bytes(range(16))                   # a made-up owner key
SECRET = "s" * 32


class Api(http.server.BaseHTTPRequestHandler):
    """electrs answers at /, public explorers at /api: the same thing one folder up."""

    def do_GET(self, body=None):
        try:
            with urllib.request.urlopen("http://127.0.0.1:3002" + self.path.removeprefix("/api"), body, 20) as r:
                code, data = r.status, r.read()
        except urllib.error.HTTPError as e:
            code, data = e.code, e.read()
        except OSError:
            code, data = 503, b""
        self.send_response(code)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):
        self.do_GET(self.rfile.read(int(self.headers["Content-Length"])))

    def log_message(self, *_):
        pass


def docker(*a, check=True):
    return subprocess.run(["docker", *a], check=check, capture_output=True, text=True).stdout.strip()


def cli(*a, typed="", env=None):
    r = subprocess.run([sys.executable, str(ROOT / "owner.py"), a[0], "--network", "regtest", "--esplora", ESPLORA, *a[1:]],
                       input=typed, capture_output=True, text=True, env={**os.environ, **(env or {})})
    return r.returncode, r.stdout, "\n".join(x for x in r.stderr.splitlines() if x.startswith("Error"))


def step(title):
    print(f"\n== {title}")


def expect(cond, what):
    print(("  ok    " if cond else "  WRONG ") + what)
    if not cond:
        raise SystemExit(1)


def main():
    tmp = tempfile.mkdtemp()
    node = CoreRpc(RPC)
    wallet = CoreRpc(RPC + "/wallet/maker")
    explorer = owner.Explorer(ESPLORA, "regtest")
    miner = ""

    def mine(n=1):
        node.call("generatetoaddress", [n, miner])
        tip = node.call("getblockcount", [])
        for _ in range(100):
            try:
                if explorer.tip() == tip:
                    return tip
            except Exception:
                pass
            time.sleep(0.2)
        raise SystemExit("the explorer does not follow the node\n" + docker("logs", "--tail", "5", "tile-explorer"))

    def send(coin, outputs):
        """One coin in, the outputs as given, the rest back to where it came from."""
        raw = wallet.call("createrawtransaction", [[{"txid": coin["txid"], "vout": coin["vout"]}], outputs])
        return node.call("sendrawtransaction", [wallet.call("signrawtransactionwithwallet", [raw])["hex"]])

    def coin_at(addr, amount):
        txid = wallet.call("sendtoaddress", [addr, amount])
        mine()
        return next(u for u in wallet.call("listunspent", [1, 999, [addr]]) if u["txid"] == txid)

    def note(text):
        return {"data": text.encode().hex()}

    api = http.server.ThreadingHTTPServer(("127.0.0.1", 3003), Api)
    threading.Thread(target=api.serve_forever, daemon=True).start()
    try:
        docker("run", "-d", "--rm", "--name", "tile-node", "--network", "host", "bitcoin/bitcoin:30.0", "-regtest",
               "-server", "-txindex", "-rpcuser=try", "-rpcpassword=try", "-fallbackfee=0.00002")
        for _ in range(60):
            try:
                node.call("getblockcount", [])
                break
            except Exception:
                time.sleep(0.5)
        node.call("createwallet", ["maker"])
        miner = wallet.call("getnewaddress", ["", "bech32"])
        node.call("generatetoaddress", [103, miner])
        docker("run", "-d", "--rm", "--name", "tile-explorer", "--network", "host", "--entrypoint", "electrs",
               "mempool/electrs:latest", "--network", "regtest", "--daemon-rpc-addr", "127.0.0.1:18443", "--cookie",
               "try:try", "--http-addr", "127.0.0.1:3002", "--jsonrpc-import", "--db-dir", "/tmp/db")
        mine()

        step("Two tiles are born")
        maker = wallet.call("getnewaddress", ["", "bech32"])
        c = coin_at(maker, 0.001)
        birth = send(c, [note(f"BNZR tst-01 2026-12-27\n001 {UID}\n002 {UID2}"),
                         {wallet.call("getrawchangeaddress", []): 0.0009}])
        born = mine()
        code, _, err = cli("who", birth, "001")
        expect(code == 2 and "no owner record" in err, "nobody owns tile 001 yet")

        step("A stranger tries to name the first owner")
        stranger = wallet.call("getnewaddress", ["", "bech32"])
        printed = owner.address(owner.key_spk(owner.sheet_key(SHEET, UID)), "regtest")
        send(coin_at(stranger, 0.001), [note("BNZR tst-01 owners\nown 001 1"), {stranger: 0.0009}])
        mine()
        expect(cli("who", birth, "001")[0] == 2, "ignored: not signed by the maker of the birth record")

        step("The maker records the printed key as the first owner")
        _, out, _ = cli("address", UID, typed=SHEET.hex() + "\n")
        expect(out.strip() == printed, "the sheet's address is " + printed)
        opened = send(coin_at(maker, 0.001), [note("BNZR tst-01 owners\nkey 001 1"), {printed: 0.00005}, {maker: 0.0009}])
        mine()
        code, out, _ = cli("who", birth, "001")
        expect(code == 0 and f"Owner today: {printed}" in out and "NOT CLAIMED YET" in out, "tile 001 is ready to claim")

        step("The maker tries to name another first owner afterwards")
        again = next(u for u in wallet.call("listunspent", [1, 999, [maker]]) if u["txid"] == opened)
        send(again, [note("BNZR tst-01 owners\nown 001 1"), {stranger: 0.0008}])
        mine()
        expect(f"Owner today: {printed}" in cli("who", birth, "001")[1], "ignored: the first record counts")

        step("The new owner makes a key and claims the tile")
        def new_key():
            out = cli("new")[1]
            words = [w for ln in out.splitlines() if ln.startswith("   ") and ". " in ln
                     for w in ln.split() if not w.rstrip(".").isdigit()]
            return " ".join(words), next(w for w in out.split() if w.startswith("bcrt1q"))
        kw, ka = new_key()
        bw, ba = new_key()
        expect(ba in cli("words", typed=bw + "\n")[1], "the words from the paper show the same address")
        code, _, err = cli("claim", birth, "001", "--to", ka, "--fee-rate", "2", typed="ff" * 16 + "\ny\n")
        expect(code == 2 and "wrong key" in err, "refused with a wrong printed key")
        code, out, err = cli("claim", birth, "001", "--to", ka, "--fee-rate", "2", "--say", "@tester",
                             typed=SHEET.hex() + "\ny\n")
        print("      " + out.replace("\n", "\n      ").rstrip() + err)
        expect(code == 0 and "Sent:" in out, "claimed with the printed key")
        expect("WAITING" in cli("who", birth, "001")[1], "seen before it is in a block, but it does not count yet")
        mine()
        expect(f"Owner today: {ka}" in cli("who", birth, "001")[1], "the tile belongs to the new owner's own key")

        step("Someone with a copy of the printed key tries to take it back")
        code, _, err = cli("claim", birth, "001", "--to", ba, "--fee-rate", "2", typed=SHEET.hex() + "\ny\n")
        expect(code == 2 and "already claimed" in err, "refused by the tool: the printed key owns nothing now")
        key = owner.sheet_key(SHEET, UID)
        forged, _ = owner.build_move(key, [(opened, 1, 5000)], owner.spk_of(ba, "regtest"), 20)
        try:
            node.call("sendrawtransaction", [forged.serialize().hex()])
            expect(False, "Bitcoin refuses it too")
        except Exception as e:
            expect(True, f"refused by Bitcoin itself: {e}")

        step("The owner signs a sentence")
        code, proof, err = cli("prove", birth, "001", "--say", "I am @tester on X", typed=kw + "\n")
        print("      " + proof.replace("\n", "\n      ").rstrip() + err)
        expect(len(proof.strip()) <= 280, f"it fits in one post on X ({len(proof.strip())} characters)")
        expect(cli("check", birth, "001", "-", typed=proof)[0] == 0, "anyone can check it")
        expect(cli("check", birth, "001", "-", typed=proof.replace("@tester", "@thief"))[0] == 1, "a changed name fails")

        step("The owner sells the tile")
        code, _, err = cli("give", birth, "001", "--to", ba, "--fee-rate", "2", typed=bw + "\ny\n")
        expect(code == 2 and "do not own" in err, "the buyer can't take it")
        code, _, err = cli("give", birth, "001", "--to", ba, "--fee-rate", "2", typed=kw + "\ny\n")
        expect(code == 0, "the owner passes it on " + err)
        code, _, err = cli("give", birth, "001", "--to", ba, "--fee-rate", "6", typed=kw + "\ny\n")
        expect(code == 0 and len(node.call("getrawmempool", [])) == 1, "a higher fee replaces the waiting one " + err)
        mine()
        expect(f"Owner today: {ba}" in cli("who", birth, "001")[1], "the tile belongs to the buyer")
        expect(cli("check", birth, "001", "-", typed=proof)[0] == 1, "the seller's old sentence no longer passes")

        step("Tile 002: the buyer's own key is there from the start")
        send(coin_at(maker, 0.001), [note("BNZR tst-01 owners\nown 002 1"), {ka: 0.00005}, {maker: 0.0009}])
        mine()
        expect(f"Owner today: {ka}" in cli("who", birth, "002")[1], "no printed key was ever the owner")
        both = send(coin_at(maker, 0.001), [note(f"BNZR tst-02 2026-12-27\n003 {UID}\nown 003 1"), {ka: 0.00005},
                                            {maker: 0.0009}])
        mine()
        expect(f"Owner today: {ka}" in cli("who", both, "003")[1], "born and owned in one transaction works too")

        step("The watcher")
        got = []

        class Hook(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                body = self.rfile.read(int(self.headers["Content-Length"]))
                sig = "sha256=" + hmac.new(SECRET.encode(), body, hashlib.sha256).hexdigest()
                got.append((hmac.compare_digest(sig, self.headers["X-Tile-Signature"]), json.loads(body)))
                self.send_response(204)
                self.end_headers()

            def log_message(self, *_):
                pass
        srv = http.server.HTTPServer(("127.0.0.1", 8099), Hook)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        mine(3)
        env = {"TILE_WATCH_SECRET": SECRET}
        hook = ["--webhook", "http://127.0.0.1:8099/"]
        runs = {}
        for name, extra in (("explorer", []), ("own node", ["--node", RPC])):
            f = f"{tmp}/{name.replace(' ', '')}.json"
            got.clear()
            code, _, err = cli("watch", f, "--add", birth, "001", "--add", birth, "002", *hook, *extra, env=env)
            runs[name] = sorted((e["block_height"], e["event"], e["serial"], e["owner_address"]) for _, e in got)
            expect(code == 0 and all(ok for ok, _ in got), f"{name}: {len(got)} events, every signature right {err}")
            n = len(got)
            cli("watch", f, *hook, *extra, env=env)
            expect(len(got) == n, f"{name}: nothing is sent twice")
        (Path(tmp) / "list.json").write_text(json.dumps({"tiles": [{"txid": birth, "serial": "001"}, {"txid": "00" * 32, "serial": "009"},
                                                                   {"txid": birth, "serial": "002"}]}))
        files = http.server.ThreadingHTTPServer(("127.0.0.1", 8098), partial(http.server.SimpleHTTPRequestHandler, directory=tmp))
        threading.Thread(target=files.serve_forever, daemon=True).start()
        got.clear()
        code, _, err = cli("watch", f"{tmp}/list-state.json", "--list", "http://127.0.0.1:8098/list.json", *hook, "--node", RPC, env=env)
        expect(len(got) == 4 and code == 2 and "009" in err, "tiles from a list: the one that is wrong is named, the others are watched")
        files.shutdown()
        expect(runs["explorer"] == runs["own node"] and len(runs["explorer"]) == 4, "both ways report the same")
        for r in runs["own node"]:
            print("      block %s  %s  tile %s  %s" % r)
        cli("give", birth, "001", "--to", ka, "--fee-rate", "2", typed=bw + "\ny\n")
        mine()
        got.clear()
        cli("watch", f"{tmp}/ownnode.json", *hook, "--node", RPC, env=env)
        expect(not got, "a new owner is not reported before 3 blocks")
        mine(2)
        srv.shutdown()
        srv.server_close()
        code, _, err = cli("watch", f"{tmp}/ownnode.json", *hook, "--node", RPC, env=env)
        expect(code == 2, "the receiver is down: " + err)
        srv = http.server.HTTPServer(("127.0.0.1", 8099), Hook)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        cli("watch", f"{tmp}/ownnode.json", *hook, "--node", RPC, env=env)
        expect(len(got) == 1 and got[0][1]["owner_address"] == ka, "reported on the next run")
        srv.shutdown()

        step("An owner with another wallet: Bitcoin Core's own, without owner.py")
        theirs = wallet.call("getnewaddress", ["", "bech32"])
        cli("give", birth, "001", "--to", theirs, "--fee-rate", "2", typed=kw + "\ny\n")
        mine()
        coin = wallet.call("listunspent", [1, 999, [theirs]])[0]
        wallet.call("sendall", [[ba], None, "unset", 2, {"inputs": [{"txid": coin["txid"], "vout": coin["vout"]}]}])
        mine()
        expect(f"Owner today: {ba}" in cli("who", birth, "001")[1], "it holds the tile and passes it on: one coin in, one address out")

        step("The history of tile 001")
        print("      " + cli("who", birth, "001")[1].replace("\n", "\n      ").rstrip())
        print(f"\nAll good. The tile was born in block {born}.")
    finally:
        docker("rm", "-f", "tile-explorer", "tile-node", check=False)


if __name__ == "__main__":
    main()
