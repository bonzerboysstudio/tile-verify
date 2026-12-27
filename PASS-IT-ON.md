# Pass a tile on

You own a numbered tile and want it to belong to someone else: sold, swapped or given away. The tile changes hands, and its sats on Bitcoin move too. You need a computer with Python 3.11 or newer and git. No account, no wallet app, and nobody has to ask Bonzer Boys.

Two people take part. The **new owner** makes a key and gives you an address. **You** send the tile's sats to that address. That's all.

## Once, on both computers

```
git clone https://github.com/bonzerboysstudio/tile-verify
cd tile-verify
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements-owner.txt
```

In a new Terminal window later: `cd tile-verify && source .venv/bin/activate`.

`TXID` below is the tile's birth transaction. It is on the birth certificate, and `001` is the tile's number.

## 1. The new owner makes a key

```
python owner.py new
```

It shows a seed phrase, which is 24 words, and one address that starts with `bc1q`. The words are picked at random. The number of possible phrases has 78 digits, so nobody can guess yours. But whoever reads it owns the tile.

- Write the words on paper. They are saved nowhere. Whoever has them owns the tile, and nobody can bring them back.
- Check the paper before anything is sent. This asks for the words and must show the same address:

```
python owner.py words
```

- Give the current owner **the address**. Never the words.

Someone who already has a Bitcoin wallet of their own can use a fresh `bc1q` address from it. An address at an exchange doesn't work: the exchange has the key, so the exchange would be the owner.

## 2. The new owner checks that you own it

Skip this between friends. For a sale, the buyer picks a sentence that you can't have signed before, and you sign it:

```
python owner.py prove TXID 001 --say "for Sam, Tuesday"
```

It asks for your seed phrase and prints three lines. Send them over. The buyer saves them as `proof.txt` and runs:

```
python owner.py check TXID 001 proof.txt
```

## 3. You send the sats

First without sending anything:

```
python owner.py give TXID 001 --to NEW_OWNERS_ADDRESS --dry-run
```

It asks for **your** seed phrase (hidden while you type) and shows from, to and the fee, and a long line of numbers. That line is the finished move, so don't send it to anyone. Read the address to each other, letter by letter, on the phone or in person. A message can be changed on its way.

Then for real:

```
python owner.py give TXID 001 --to NEW_OWNERS_ADDRESS
```

It shows the same again and asks. `y` sends it, and **that can't be undone**: an address with a mistake that belongs to nobody means a tile that belongs to nobody.

You can add a few public words with `--say "For Sam, with love"`. They stay in the block for ever, so no surname and no address.

## 4. Wait for the block

```
python owner.py who TXID 001
```

It may take ten minutes or a few hours. When the last line says `Owner today:` and the new address, the tile is passed on. For a sale, wait for 6 blocks before the money and the tile change hands, or use someone you both trust. If it doesn't move, run the `give` command again with a higher `--fee-rate`.

## 5. Hand over the tile

The printed owner key goes along with it. It still proves that the chip is the real one, but it moves nothing any more. Keep your own seed phrase to yourself: it owns nothing now, unless you have another tile on it.

## Good to know

- **The printed key was never claimed?** Then there is no seed phrase yet. The new owner makes a key, and you run `claim` in place of `give`; it asks for the printed key. The history then shows the new owner as the one who claimed it. If you want your own name in the history first, claim it to your own address and then pass it on.
- **The fee** comes out of the tile's sats, usually a few hundred sats. You need no other bitcoin. If they run low, see `--topup` in [OWNERSHIP.md](OWNERSHIP.md).
- **Tile sold, sats forgotten?** Then you are still the owner on record. You can do it any time later.
- **The record is not a title deed.** It says who holds the tile's key, not what a court would say.

The rules behind all this are in [OWNERSHIP.md](OWNERSHIP.md).
