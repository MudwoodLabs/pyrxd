A minor release with many breaking-class fixes, most of them in the signing agent, the network sources and input parsing. Read the "Changed (breaking)" section of the CHANGELOG before upgrading code that uses the signing agent, `ElectrumXClient.get_balance`, `AgentClient.lock()` or the BTC funding readers.

```
pip install --upgrade pyrxd
```

## Changed (breaking): highlights

- **Signing agent.** `--auto-confirm-under` now bounds payees plus fee, not payees alone. The approve prompt shows each payee as an address and each change output with its address and wallet path, and asks for a per-prompt code instead of `y`. The agent signs only final transactions (nLockTime 0, every sequence 0xffffffff). An unanswered prompt declines; Ctrl-Z locks the agent.
- **`pyrxd wallet send` through the agent** refuses to broadcast a signed transaction other than the one it built.
- **Watch-only discovery** reads each UTXO's value from its source transaction and refuses a disputed one.
- **Network sources fail closed in more cases:** `MultiSourceBtcFundingReader` on a disagreement without quorum, `ChainTracker` with a single header source, and `get_balance` now returns a signed unconfirmed delta.
- **Stricter parsing:** hex validators, `check_tx_hash` and the HTLC outpoint parser refuse whitespace, signs, underscores and non-ASCII digits.

## Added

- **`pyrxd swap build-eth-refund`** signs the taker's refund of an ETH or ERC-20 counter leg and prints it.
- **`pyrxd glyph list` asks a second operator** whether each token output is unspent, and exits 2 on a disagreement.

## Fixed

Watchtower escalation after a restart, claim pages that name the executor's outcome, the autonomous claim after a broadcast echo mismatch, HD wallet paths, seeds and saves, Glyph FT amounts read from the chain, and many smaller fixes. Several came from the release review.

## Checkpoints

The newest shipped checkpoint is block 485,856 (0.28.0 shipped 477,792). So `pyrxd verify` and the pages can prove a mark's block up to block 489,888, and the swap taker gate up to block 506,016. On 2026-12-03 the scheduled freshness check read tip 487,073 from electrumx.radiantcore.org, electrumx.radiant4people.com and electrumx2.radiant4people.com.

PROJECTED, not measured: at the nominal 300 s per block, the 2,815 blocks from 487,073 to 489,888 take about 9.8 days, so the limit would be reached around 2026-12-12 or 2026-12-13. A later checkpoint-only release will extend it. `pyrxd headers sync` moves the CLI's limit forward by caching newer headers; the pages do not use the cache.

The full list is in [CHANGELOG.md](https://github.com/MudwoodLabs/pyrxd/blob/main/CHANGELOG.md).
