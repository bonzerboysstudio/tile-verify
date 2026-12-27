# tile-verify

Verify a numbered [Bonzer Boys](https://bonzerboys.com) tile against Bitcoin, with nothing but the tile, a USB NFC reader and a Bitcoin node or block explorer. This tool never talks to bonzerboys.com or fwdr, and needs no account anywhere.

Every numbered tile carries an NXP NTAG 424 DNA chip. Before the tile is printed, its serial number and chip ID are written into one Bitcoin transaction (an OP_RETURN note). The block number is printed on the back of the tile.

`verify.py` reads the chip, fetches that transaction and checks:

1. the chip is genuine NXP silicon (originality signature),
2. the chip says which serial, batch and transaction it belongs to,
3. that transaction exists, is confirmed, and its note contains this serial and this chip ID,
4. with `--owner-key`, that the chip holds the owner's key (that is the physical tile, not a copy).

## What it proves, and what it doesn't

It proves: this chip and this serial were recorded on Bitcoin, the tile was born in block N, and nobody has changed that record since. The chip is real NXP silicon, and its ID is the one in the record.

It doesn't prove ownership. The record is not a coin, not a token and not a title deed. Bitcoin doesn't know who owns the tile, and the record can't be sold or sent. Whoever holds the tile holds the tile; the owner key (below) only shows that the chip in front of you is the one that was made, not a copy.

Status: v1 (December 2026). The first numbered tile is BTC 001; how it was made, step by step: https://bonzerboys.com/lab-notes/how-we-wrote-a-tile-into-bitcoin

## Three ways to verify

1. **Tap it.** Hold a phone to the tile. The link on the chip opens the tile's page, which shows the transaction and the block.
2. **By hand, on any block explorer.** Read the chip with a phone app such as NFC Tools: the second record reads `BNZR <serial> <batch> tx <txid>`, and the app shows the chip's serial number (UID). Look the txid up on mempool.space or any other explorer, open the OP_RETURN output and read the text: it lists the serial and that UID. The block number is on the back of the tile.
3. **This script.** It does all of the above, plus the NXP originality signature, which a phone app can't check for you.

## Install

You need Python 3.11 or newer and a PC/SC NFC reader.

**Readers that work:** ACS ACR122U and ACS ACR1252U (USB). Other PC/SC contactless readers that speak ISO 14443-4 should work too. The script picks the contactless (PICC) slot by itself; use `--reader NAME` if more than one reader is plugged in.

**macOS**

```
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
```

PC/SC is built in. The ACR122U needs no driver; the ACR1252U works with the driver from ACS if macOS doesn't see it.

**Linux (Debian, Ubuntu)**

```
sudo apt install pcscd libpcsclite-dev swig python3-venv
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
```

If `pcscd` can't use an ACR122U because the kernel grabbed it as an NFC device, blacklist `pn533_usb` (and `pn533`, `nfc`) in `/etc/modprobe.d/` and replug.

**Windows**

```
py -3 -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
```

The Windows smart card service handles the reader; install the ACS driver if the reader isn't listed.

## Use

Put the tile on the reader, then:

```
python verify.py
```

Output, one line per check, then a summary:

```
PASS  Chip: NTAG 424 DNA, UID 04DE5F1EACC040, genuine NXP silicon (originality signature verifies)
PASS  Chip record: BTC 001, batch btc-01, transaction f7a1c1de...; its link goes to example.org
PASS  Bitcoin: transaction f7a1c1dea1e963d1... note "BNZR btc-01 2026-12-10": the note lists 001 04DE5F1EACC040
PASS  Block: born in block 290000 on 2026-12-10 (12 confirmations, per https://mempool.space)

BTC 001 was recorded in Bitcoin block 290000 on 2026-12-10; the chip in front of you is genuine.
```

(That is the test fixture, with the example UID from NXP's application note; a real tile shows its own numbers.)

The exit code is 0 only when every check passes, 1 when a check fails, 2 when the script couldn't run (no reader, bad arguments).

| Option | What it does |
| --- | --- |
| `--esplora URL` | Use another Esplora explorer instead of `https://mempool.space`, e.g. `https://blockstream.info` or `https://mempool.space/signet` for signet. |
| `--node URL` | Use your own Bitcoin Core instead of an explorer: `http://user:pass@127.0.0.1:8332`. Runs `getrawtransaction <txid> true` and `getblockheader`; needs `txindex=1`. |
| `--owner-key HEX` | Check the owner key (see below). Pass `-` to type it without it showing on screen. |
| `--manifest FILE` | `manifest.txt` from the batch page, for a Plan B record (see the format below). |
| `--json` | One JSON object for machines, same checks. |
| `--offline UID SERIAL TXID --tx-hex HEX` | Check the record without a reader, for people who read the chip with a phone and fetched the raw transaction themselves. `--tx-hex` takes the hex or a file holding it. The chip and the block are not checked in this mode, and the output says so. |

**What you trust.** The script checks that the transaction bytes it receives hash to the txid on the chip, so an explorer can't change the note. It does take the block height and confirmations from the explorer; use `--node` with your own node to trust nobody.

## The owner key

Each numbered tile comes with an owner card holding a 32-character key. The chip holds the same key (key number 2, AES-128) and never gives it out. With

```
python verify.py --owner-key -
```

the script runs NXP's AuthenticateEV2First with key 2 (NXP AN12196, section 5.6). If the chip proves it holds the key, you see "the chip holds your owner key: this is the physical tile, not a copy". If not, it says so and exits with 1. The key is never sent to the chip or anywhere else, and nothing on the chip is changed.

Keep the key private. A copied chip can't pass anyway (a new chip has its own factory UID, which is not in the record), but anyone holding your tile and your key can show it as theirs.

## Who owns it

`owner.py` adds an owner record to a tile, with nothing but Bitcoin: claim a tile with the printed owner key, pass it on with your own key, prove it is yours, and look up who owns it. BTC 001 was the first tile claimed this way, in block 981,829. The idea, the commands and the exact rules: [OWNERSHIP.md](OWNERSHIP.md). Selling a tile or giving it away, step by step: [PASS-IT-ON.md](PASS-IT-ON.md).

## The record format

One OP_RETURN output, UTF-8 text (Plan A):

```
BNZR <batch> <YYYY-MM-DD>
<serial> <chip UID, 14 hex>
...
```

Example: `BNZR btc-01 2026-12-10` followed by `001 04A1B2C3D4E5F6`. Lines are separated by `\n`. The serial is the tile's number, digits only (`001` for BTC 001); the UID is the chip's 7-byte serial number in upper-case hex. Anyone can check it by hand on a block explorer.

If a batch is too long to relay as text, the note holds a hash instead (Plan B):

```
BNZR <batch> <sha256 of manifest.txt, 64 hex>
```

(or the raw bytes `BNZR`, the batch, and the 32-byte hash). `manifest.txt`, published on the batch page, is exactly the Plan A text; hash the file as downloaded and compare.

On the chip, NDEF record 1 is the tile's link and record 2 is a text record:

```
BNZR <serial> <batch> tx <txid>
```

for example `BNZR BTC 001 btc-01 tx <64 hex>`.

### Your own checker in ten lines

```python
import requests, sys
uid, serial, txid = sys.argv[1].upper(), sys.argv[2], sys.argv[3]   # from the chip
tx = requests.get(f"https://mempool.space/api/tx/{txid}").json()
for out in tx["vout"]:
    if out["scriptpubkey_type"] == "op_return":
        script = bytes.fromhex(out["scriptpubkey"])
        note = script[3:] if script[1] == 0x4C else script[2:]   # skip OP_RETURN and the push
        lines = note.decode().split("\n")
        print(lines[0], "| found:", f"{serial} {uid}" in lines[1:])
print("block", tx["status"].get("block_height"))
```

(This trusts the explorer; `verify.py` also checks the bytes against the txid and checks the chip.)

## Development

```
pip install -r requirements-dev.txt
python -m pytest
```

The tests need no reader and no network: a fake transport replays the frames of a provisioned chip (`tests/fixtures/chip_04DE5F1EACC040.json`) and a fake HTTP session serves recorded explorer JSON. Authentication is checked byte for byte against NXP AN12196 Tables 14 and 19, and the NXP originality key against Table 30. `tests/build_fixtures.py` rebuilds the fixtures.

## Licence

MIT.
