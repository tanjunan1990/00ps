# YARA anchors — 00ps Electrum POC demo

`anchors.yar` contains the five known anchors of the **disposable Electrum demo
wallet**, encoded as YARA hex strings. It is committed here only because this
repository is a private course POC and the wallet holds no funds and no real
keys. Do not reuse this wallet, seed, password or rule file for anything real.

## Treat the rule file as secret-equivalent

The hex strings are the password, the 12-word seed and three wallet keys. Hex is
reversible, so anyone with this file can recover the demo secrets. Keep the repo
private; do not paste the file into reports, slides, chat or public gists.

## Rules

One exact-byte rule per anchor:

- `anchor_PASSWORD` (33 bytes)
- `anchor_SEED_JOINED` (72 bytes)
- `anchor_ONCHAIN_ZPRV` (111 bytes)
- `anchor_ZPUB` (111 bytes)
- `anchor_LIGHTNING_ZPRV` (111 bytes)

Generated from the lab's `anchors.hex` with YARA 4.5.5.

## Usage

```sh
yara anchors.yar /path/to/dump.lime
```

- No output: none of the five exact anchors is present.
- One line per matching rule: that anchor is present.

`-s` also prints the matched bytes, which are the demo secrets; avoid using it
on a screen being recorded.

The matching is exact and contiguous, not regex: the test asks whether these
known byte strings survived in the image, not whether any key-shaped string
exists.
