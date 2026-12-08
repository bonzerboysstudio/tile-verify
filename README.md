# tile-verify

Verify a numbered [Bonzer Boys](https://bonzerboys.com) tile against Bitcoin, with nothing but the tile, a USB NFC reader and a Bitcoin node or block explorer. This tool never talks to bonzerboys.com or fwdr.

Every numbered tile carries an NXP NTAG 424 DNA chip. Before the tile is printed, its serial number and chip ID are written into one Bitcoin transaction (an OP_RETURN note). The block number is printed on the back of the tile.

`verify.py` reads the chip, fetches that transaction and checks:

1. the chip is genuine NXP silicon (originality signature),
2. the chip says which serial, batch and transaction it belongs to,
3. that transaction exists, is confirmed, and its note contains this serial and this chip ID,
4. with `--owner-key`, that the chip holds the owner's key (that is the physical tile, not a copy).

What it proves: this chip and this serial were recorded in Bitcoin in block N, and nobody has changed that record since. What it doesn't: it is not a coin, a token or a title deed. Bitcoin doesn't know who owns the tile.

Status: being built (December 2026). The first numbered tile is BTC 001.

## The record format

One OP_RETURN output, UTF-8 text:

```
BNZR <batch> <YYYY-MM-DD>
<serial> <chip UID, 14 hex>
...
```

Example: `BNZR btc-01 2026-12-10` followed by `001 04A1B2C3D4E5F6`. Anyone can check it by hand on a block explorer.

## Licence

MIT.
