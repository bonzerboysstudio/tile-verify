# Who owns a tile

Status: version 1, December 2026. In use: BTC 001 was claimed in block 981,829 on 27 December 2026. Since a real tile depends on them, the rules below don't change any more. The whole life of a tile can be tried on a private Bitcoin test network: `python tests/try_regtest.py`, needs Docker.

The birth record says that a tile exists: serial, chip, block. It doesn't say whose it is. This page adds that, with nothing but Bitcoin: no Bonzer Boys server, no account, no company that has to stay in business.

## The idea

Each tile gets a few thousand sats of its own, in one unspent output (Bitcoin people say UTXO, or coin; this page says coin for short). **Whoever holds the key to that coin is the owner on record.** Passing the tile on means sending those sats to the next owner's address. Bitcoin already makes sure that a coin has one holder at a time, that nobody can move it without the key, and that every move is in a block for ever.

```
 birth record          first owner             claim                    sale
 (signed by us)        (signed by us)          (signed with the         (signed with the
                                                printed owner key)       owner's own key)
┌───────────────┐     ┌────────────────┐      ┌────────────────┐       ┌────────────────┐
│ 001 <chip ID> │     │ key 001 1      │      │                │       │                │
│               │ ··> │ coin ──────────┼────> │ coin ──────────┼─────> │ coin ──────────┼──> ...
└───────────────┘     └────────────────┘      └────────────────┘       └────────────────┘
                       address of the          address of the           address of the
                       printed owner key       owner's own key          buyer's own key
```

## Three secrets, three jobs

| | Who has it | What it does |
| --- | --- | --- |
| The chip in the tile | whoever holds the tile | shows that this is the real tile |
| The printed owner key | the owner, and a sealed copy at Bonzer Boys | checks the chip (`verify.py --owner-key`) and claims the tile, once |
| The owner's own key, a seed phrase of 24 words | only the owner | owns the tile and passes it on |

Until a tile is claimed, anyone with the printed key can claim it, and Bonzer Boys has a copy. After the claim the printed key owns nothing: the coin has moved to a key we have never seen.

## Commands

```
pip install -r requirements-owner.txt

python owner.py who   TXID 001                       who owns it, and the history
python owner.py new                                  make your own key: a seed phrase of 24 words, for paper
python owner.py words                                are the words on paper right?
python owner.py claim TXID 001 --to YOUR_ADDRESS     asks for the printed owner key
python owner.py give  TXID 001 --to THEIR_ADDRESS    asks for your seed phrase
python owner.py prove TXID 001 --say "I am @me on X" asks for your seed phrase; nothing goes on chain
python owner.py check TXID 001 proof.txt             checks such a proof
```

`TXID` is the tile's birth transaction: it is on the chip and on the birth certificate. Keys are typed into a hidden prompt and never leave your computer. `--dry-run` shows the signed transaction and sends nothing.

`owner.py new` follows BIP39 and BIP84, so Sparrow and others show the same address for the same words (type: Native Segwit).

**Fees** come out of the tile's coin, so an owner needs no other bitcoin. If it runs low, send some sats to the same address and add them with `--topup TXID:OUTPUT`.

## With your own wallet (Sparrow, a hardware wallet)

The tile's coin is a normal Bitcoin coin, so any wallet can hold it if you have its keys and can pick single coins in it. An address at an exchange doesn't work: the exchange has the keys, so it would be the owner.

1. **Make a new, empty wallet for the tile**, type Native Segwit, and copy its receive address (`bc1q…`).
2. **Get the tile into it.** A new tile: give us that address, the first coin goes straight there. A tile with a printed key: `owner.py claim TXID 001 --to THAT_ADDRESS`, once. A tile you buy: give the seller the address.
3. **Leave the coin alone.** If the wallet has other coins, freeze the tile's coin. A wallet that spends it as money passes the tile on to whoever gets that money.
4. **Pass it on:** pick the tile's coin and nothing else, send all of it (Max) to the one address of the next owner. One coin in, one address out, no change. The fee comes out of the coin.

`python tests/try_regtest.py` does step 4 with Bitcoin Core's own wallet. Other wallets haven't been tried yet.

## Buying a tile that is already made

Every command, step by step: [PASS-IT-ON.md](PASS-IT-ON.md).

1. The buyer makes a key and gives the seller the address.
2. The seller shows the tile, and signs a sentence that the buyer picks (`prove --say "for Sam, Tuesday"`). The buyer runs `check`. Now the buyer knows that this person owns it today.
3. The seller runs `give`. Wait for 6 confirmations before the money changes hands, or use someone you both trust.
4. The printed key goes along with the tile: it still checks the chip.

## Buying a tile before it is made

The buyer makes a key first and gives us only the address. The first owner's coin goes straight to it, and no printed key ever owns the tile.

## "That's me"

Bitcoin knows keys, not people. To tie a name to a tile, the link has to go both ways:

1. The owner's key signs a sentence that names the account: `prove --say "I am @me on X"`. It is three lines and fits in one post. Write the name exactly as X shows it, capital letters too: X changes it otherwise, and lines copied from the post no longer fit the signature.
2. The account posts those three lines.

Only the owner can do the first, only the account can do the second. This proves the account and the key belong together, not what is in a passport. It is voluntary and can be done again any time. `claim --say "@me"` also writes the words into the block, but there they can never be removed, and they prove nothing until the account posts the signature.

## The rules, exactly

A checker needs only these. `owner.py` is one; anyone can write another.

0. **Birth.** The birth transaction carries `BNZR <batch> <date>` and a line `<serial> <chip UID>`. The scripts its inputs spent from are the *maker's*.
1. **First owner.** A confirmed transaction that has an input spending from one of the maker's scripts, and an OP_RETURN note whose first line starts `BNZR <batch> ` with a line `key <serial> <output>` (the printed owner key, waiting to be claimed) or `own <serial> <output>` (the owner's own key from the start). That output, which must exist and not be an OP_RETURN, is the ownership coin. The birth transaction itself may carry the line; any other must come after it on the chain. An output counts only for the first tile that names it, across all notes of the transaction. If several transactions qualify, the first on the chain counts and the others mean nothing.
2. **Next owner.** When input number *i* of a confirmed transaction spends the ownership coin, output number *i* of that transaction is the new ownership coin. No note is needed. The first such move after a `key` line is the claim.
3. **The end.** If there is no output *i*, or it is an OP_RETURN, the owner record has ended. Nobody can restart it.
4. **Words.** `BNZR <batch> <serial> says <text>` in the transaction of a move is something the giver wrote. It is shown as words, never as a fact.

The address of a printed owner key K (16 bytes) on chip UID (7 bytes) is the BIP84-style address (P2WPKH, `bc1q…`) of the private key `tagged_hash("BNZR/owner-key/v1", K || UID)` (BIP340's tagged hash).

Signed sentences are BIP322 "simple" signatures of `BNZR <batch> <serial> | <text> | <date>`.

**Checking by hand.** Rule 1 makes this possible on any block explorer. Open the birth transaction, open the address it was paid from, and find the first later transaction there with a `key` or `own` line for your tile. Then click from spent coin to spent coin until one is unspent. That address is the owner.

## Quantum computers

Everything here that has to last lies behind a hash. What signs is still an elliptic curve key, because Bitcoin accepts nothing else today.

- **The records** are plain text in the blockchain, held by SHA-256. A quantum computer can't rewrite them.
- **A coin that lies still** is on a `bc1q…` address, which shows only a hash of the public key. A quantum computer needs the key itself. `bc1p…` (taproot) addresses show it from the first day, so the tools don't make them.
- **The key shows when it is used**: from the moment a move is sent until it is in a block, and in every `prove`. The old key owns nothing after a move, so each owner should use a fresh address. After a `prove`, the key stays known. Once quantum computers can break such keys, move the coin to a fresh address after proving.
- **Later**: when Bitcoin accepts hash-based signatures (drafts today: BIP 360 for the addresses, BIP 363 for the signatures), the owner sends the coin to such an address with a normal `give`. Rule 2 doesn't care what kind of address it is, so the history goes on.
- **First owners**: the maker's key is already public, because it signed the birth record. The first owner record counts, so tiles should get theirs well before such computers exist.

## What it doesn't do

- **It can't see the tile.** If a tile is stolen, the record still names the owner; the thief has a tile without its record. If an owner sells the tile and never moves the coin, the record is wrong. Only people can fix that.
- **It is not a title deed.** What a court says about who owns an object is up to the law where you live.
- **Nobody can reset it.** Lose the seed phrase and the record stays where it is for ever.
- **The chip can't sign for the public.** It uses a shared secret (AES), so it can convince someone who holds the printed key, but nobody else. A chip that signs with a public key could show "the tile was here" to anyone; that would be a new kind of tile.
- **Why no zero-knowledge proof?** A signature already does that job: it shows that you have the key and gives nothing of it away. A zero-knowledge proof about the *printed* key would only show that you are the owner *or* Bonzer Boys.
- **It is public.** Anyone can see that tile 001 moved, when, and to which address. Use a fresh address for each tile, and pay into it from nowhere you want to keep private.

## Watching for new owners

```
python owner.py watch state.json --add TXID 001 --add TXID 002      then again, or with --every 60
    --node http://user:pass@127.0.0.1:8332                          read blocks from your own Bitcoin Core, pruned is fine
    --webhook https://example.org/tile-owner                        send each change there
    --list https://example.org/tiles.json                           also watch every tile in this list, new ones too
```

A new tile, or one that is more than a day behind, catches up from the explorer once: reading weeks of blocks takes hours, and a pruned node may not have them. From then on every change is read from your own node. The list is JSON, `{"tiles": [{"txid": "…", "serial": "001"}]}`, and only says where to look: each tile is read from its birth transaction, and a tile that is once watched stays watched. As a container next to a node in Docker: `watch/compose.yml`.

It reports a change after 3 blocks, as JSON: `{"id", "event": "tile.ready" | "tile.owned" | "tile.claimed" | "tile.passed" | "tile.ended", "batch", "serial", "uid", "birth_txid", "txid", "vout", "block_height", "block_time", "owner_address", "says"}`. The body is signed: `X-Tile-Signature: sha256=<HMAC-SHA256 with TILE_WATCH_SECRET>`. If the receiver is down, the event is sent again on the next run; `id` stays the same.
