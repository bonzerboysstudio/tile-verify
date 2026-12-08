# Rules for this repo

Public, MIT. Anyone on the internet reads this code; treat every commit as published.

- Nothing private: no keys, no slugs, no customer or recipient names, no internal URLs, no copies of private repos. Fixtures use the AN12196 example UID or a chip from a Bonzer Boys test batch only.
- Self-contained: no imports from bonzerboys-operations. Copy what you need, keep it small.
- Python 3.11+, `pyscard` for the reader, `cryptography` or `pycryptodome` for AES-CMAC, `requests`. Pin versions in `requirements.txt`.
- The script must run with no account anywhere: default explorer mempool.space, `--esplora URL` and `--node URL` overrides.
- Plain-English output, one line per check, exit code 0 only when everything passes. `--json` for machines.
- Wording in README and messages: "recorded on Bitcoin", "born in block N". Never "tokenised", "NFT", "asset", and no em dashes.
- Tests run without hardware (fake transport replaying recorded frames, recorded explorer JSON).
- Spec: issue #1 in this repo. Branch per change, PR into main, Christian merges.
