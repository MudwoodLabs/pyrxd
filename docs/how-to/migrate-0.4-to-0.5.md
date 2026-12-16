# Breaking changes since pyrxd 0.4.x

**Scope:** this page documents the **0.5.0** break — three signature changes on
the V1 dMint mint path. It is not the whole upgrade story. Under
[the versioning policy](../versioning-and-deprecation-policy.md) a `0.N → 0.N+1`
minor may carry breaking-class changes, and several have shipped since 0.5.0;
each is named in its release's **"Breaking-class changes"** section of
[`CHANGELOG.md`](../../CHANGELOG.md). **Read those before upgrading across a
minor.** The largest is a hard removal:

> **0.15.0 removed `GlyphBuilder.prepare_container_reveal(child_ref=...)`.**
> Passing `child_ref` now raises `ValidationError`. From 0.9.0 to 0.14.0 that
> argument built a 100-byte output that was permanently unspendable *and*
> destroyed the child NFT's singleton ref in the act of creating it. There is no
> migration for an output already built that way — it cannot be spent. Collection
> membership is metadata on the **child**; see
> [Create a token collection](create-a-token-collection.md).

**Who this page is for:** anyone upgrading from a **0.4.x** pin who imports
`build_pow_preimage`, `build_mint_scriptsig`, or `build_dmint_v1_mint_preimage`
from `pyrxd.glyph.dmint`. If you only use the CLI, the higher-level
`GlyphBuilder` API, or the inspect tool, **0.5.0 specifically** is a drop-in
upgrade for you — but the 0.15.0 removal above is a `GlyphBuilder` change, so
read that one either way.

0.5.0 makes three signature changes to the V1 dMint mint path. They
are deliberately **hard breaks with loud errors** — no deprecation
shim, no compatibility wrapper — because the 0.4.x signatures could
silently produce on-chain-rejected transactions. The fix is documented
in [`docs/solutions/logic-errors/dmint-v1-mint-scriptsig-divergence.md`](../solutions/logic-errors/dmint-v1-mint-scriptsig-divergence.md);
this page is the user-facing migration table.

The new path is validated against two independent mainnet golden
vectors: the snk-token mint at
`146a4d688ba3fc1ea9588e406cc6104be2c9321738ea093d6db8e1b83581af3c`
(Photonic's reference) and pyrxd's own first successful mint at
`c9fdcd3488f3e396bec3ce0b766bb8070963e7e75bb513b8820b6663e469e530`
(2026-05-11, the fix verification).

---

## TL;DR — the three changes

| #   | Symbol                          | Before (0.4.x)                                       | After (0.5.0)                                                    |
| --- | ------------------------------- | ---------------------------------------------------- | ---------------------------------------------------------------- |
| 1   | `build_pow_preimage`            | returns `bytes` (64-byte preimage)                   | returns `PowPreimageResult(preimage, input_hash, output_hash)`   |
| 2   | `build_mint_scriptsig`          | `(nonce, preimage, *, nonce_width)`                  | `(nonce, input_hash, output_hash, *, nonce_width=8)`             |
| 3   | `build_dmint_v1_mint_preimage`  | returns `bytes`                                      | returns `PowPreimageResult`                                      |

The new `PowPreimageResult` is a frozen dataclass exported from
`pyrxd.glyph`. Calling any of the three with the old positional
arguments raises `TypeError` or `ValidationError` immediately — there
is no path where old-style code silently produces wrong bytes.

---

## Why the break

The V1 dMint covenant inspects two values pushed onto the mint
scriptSig: a 32-byte `inputHash` and a 32-byte `outputHash`. Each must
equal `SHA256d` of the corresponding script bytes (the funding-input
locking script and the `vout[2]` `OP_RETURN` script). The covenant
recomputes `SHA256(inputHash || outputHash)` on-chain and folds the
result into the PoW hash the miner solved.

In 0.4.x, `build_mint_scriptsig` accepted the 64-byte PoW preimage and
pushed its two 32-byte halves as `inputHash` and `outputHash`. But the
preimage's second half is already `SHA256(SHA256d(input_script) ||
SHA256d(output_script))` — not the raw script hashes the covenant
expects. The two builders were self-consistent (round-trip tests
passed), but every signed mint tx pyrxd produced was rejected by the
covenant with `mandatory-script-verify-flag-failed (code 16)`. The
rejection was further masked by pyrxd's ElectrumX client
reclassifying it as a generic `NetworkError`.

0.5.0 forces the two scriptSig pushes and the preimage to come from a
single helper call, with the script hashes returned alongside the
preimage. Splitting the sources is no longer possible at the type
level.

---

## Migration walkthrough

### 1. `build_pow_preimage` — new return type

**0.4.x:**

```python
from pyrxd.glyph.dmint import build_pow_preimage

preimage = build_pow_preimage(
    txid_le=txid_le,
    contract_ref_bytes=contract_ref,
    input_script=funding_locking_script,
    output_script=op_return_script,
)
# preimage: bytes (64 bytes)
```

**0.5.0:**

```python
from pyrxd.glyph.dmint import build_pow_preimage

result = build_pow_preimage(
    txid_le=txid_le,
    contract_ref_bytes=contract_ref,
    input_script=funding_locking_script,
    output_script=op_return_script,
)
# result: PowPreimageResult
# result.preimage:    bytes (64) — feed to mine_solution
# result.input_hash:  bytes (32) — push as scriptSig inputHash
# result.output_hash: bytes (32) — push as scriptSig outputHash
```

If you only need the preimage bytes (e.g. you compute the script
hashes elsewhere — which you almost certainly shouldn't, see "Why the
break" above), read `result.preimage`. The dataclass is frozen, so
`result.preimage` is the original `bytes` object — no copy cost.

### 2. `build_mint_scriptsig` — new signature

**0.4.x:**

```python
from pyrxd.glyph.dmint import build_mint_scriptsig

scriptsig = build_mint_scriptsig(
    nonce,          # 4 bytes for V1, 8 for V2
    preimage,       # 64-byte PoW preimage
    nonce_width=4,  # 4 → V1, 8 → V2
)
```

**0.5.0:**

```python
from pyrxd.glyph.dmint import build_mint_scriptsig

scriptsig = build_mint_scriptsig(
    nonce,                  # 4 bytes for V1, 8 for V2
    result.input_hash,      # from build_pow_preimage above
    result.output_hash,     # from build_pow_preimage above
    nonce_width=4,          # 4 → V1, 8 → V2 (default 8)
)
```

The two hashes **must** come from the same `build_pow_preimage` call
that produced the preimage the miner solved. Splitting the sources
across separate `sha256d(...)` calls is what produced the M1
covenant-rejection bug — feeding a `PowPreimageResult` through is the
only safe pattern.

`nonce_width` is keyword-only and typed `Literal[4, 8]`. A stray
positional value (e.g. `build_mint_scriptsig(nonce, h1, h2, 4)`)
raises a type error rather than silently confusing V1 and V2.

### 3. `build_dmint_v1_mint_preimage` — new return type

The V1-specific helper that builds the preimage directly from a
contract UTXO, funding UTXO, and unsigned tx (validating the
4-output mainnet-canonical shape) follows the same pattern.

**0.4.x:**

```python
from pyrxd.glyph.dmint import build_dmint_v1_mint_preimage

preimage = build_dmint_v1_mint_preimage(contract_utxo, funding_utxo, unsigned_tx)
# preimage: bytes (64 bytes)

# ... mine ...

scriptsig = build_mint_scriptsig(nonce, preimage, nonce_width=4)
```

**0.5.0:**

```python
from pyrxd.glyph.dmint import build_dmint_v1_mint_preimage

pow_result = build_dmint_v1_mint_preimage(contract_utxo, funding_utxo, unsigned_tx)
# pow_result: PowPreimageResult

# ... mine using pow_result.preimage ...

scriptsig = build_mint_scriptsig(
    nonce,
    pow_result.input_hash,
    pow_result.output_hash,
    nonce_width=4,
)
```

This is the canonical V1 mint path; `examples/dmint_claim_demo.py` is
the runnable reference.

---

## End-to-end V1 mint snippet

The full mint loop, following
[`examples/dmint_claim_demo.py`](https://github.com/MudwoodLabs/pyrxd/tree/main/examples/dmint_claim_demo.py)
(the runnable reference — check it against
[`src/pyrxd/glyph/dmint/miner.py`](https://github.com/MudwoodLabs/pyrxd/tree/main/src/pyrxd/glyph/dmint/miner.py)
for the current signatures rather than trusting this transcription):

```python
from pyrxd.glyph.dmint import (
    build_dmint_mint_tx,
    build_dmint_v1_mint_preimage,
    build_mint_scriptsig,
    mine_solution,
)
from pyrxd.script.script import Script

# 1. Build the unsigned 4-output mint tx (vout[2] MUST be an OP_RETURN msg).
#    `nonce` here is a PLACEHOLDER of the right width: the tx has to exist
#    before the preimage can bind to its outputs, and the real nonce is
#    spliced into vin[0]'s scriptSig at step 4. build_dmint_mint_tx only
#    validates the nonce's LENGTH, so a zero placeholder is safe.
#    `current_time` is V2's DAA locktime; V1 has no DAA, so pass 0.
result = build_dmint_mint_tx(
    contract_utxo=contract_utxo,
    nonce=b"\x00" * 4,
    miner_pkh=miner_pkh,
    current_time=0,
    fee_rate=fee_rate,
    funding_utxo=funding_utxo,
    op_return_msg=b"pyrxd mint",
)                        # -> DmintMintResult; result.tx is the Transaction

# 2. Compute the preimage + the two script hashes from the unsigned TX —
#    note the third argument is `result.tx`, not the DmintMintResult.
pow_result = build_dmint_v1_mint_preimage(contract_utxo, funding_utxo, result.tx)

# 3. Mine. `pow_result.preimage` is the 64-byte input to SHA256d.
#    mine_solution returns a DmintMineResult; unwrap .nonce.
#    (The demo calls mine_solution_dispatch, which additionally routes to an
#    external miner when EXTERNAL_MINER is set. Same return type.)
mine_result = mine_solution(
    pow_result.preimage,
    contract_utxo.state.target,
    nonce_width=4,
    algo=contract_utxo.state.algo,  # the contract's: BLAKE3/K12 are refused, not ground as SHA256d
)

# 4. Build the scriptSig — pushes MUST come from pow_result, not recomputed.
scriptsig = build_mint_scriptsig(
    mine_result.nonce,
    pow_result.input_hash,
    pow_result.output_hash,
    nonce_width=4,
)

# 5. Attach the scriptSig to vin[0], sign vin[1] (the funding input), broadcast.
result.tx.inputs[0].unlocking_script = Script(scriptsig)
```

The three arguments this snippet used to omit — `nonce`, `miner_pkh` and
`current_time` — are positional and required, so the old version raised
`TypeError: build_dmint_mint_tx() missing 3 required positional arguments`
before reaching the chain.

---

## What happens if you don't migrate

Old-style calls produce a `TypeError` or `pyrxd.errors.ValidationError`
immediately at the call site. Neither error is silenced or downgraded,
and neither requires a broadcast to surface — pyrxd does not ship a
shim that would let 0.4.x code silently produce wrong bytes.

If you have a forked or vendored miner that wraps the 0.4.x signature,
the migration is mechanical:

1. Replace `preimage = build_pow_preimage(...)` with `result = build_pow_preimage(...)`.
2. Pass `result.preimage` everywhere you previously passed `preimage`.
3. Replace `build_mint_scriptsig(nonce, preimage, nonce_width=...)` with
   `build_mint_scriptsig(nonce, result.input_hash, result.output_hash, nonce_width=...)`.

There are no other public-API breaks in 0.5.0. The deploy-side
`GlyphBuilder.prepare_dmint_deploy` (given a `DmintV1DeployParams`) and the
`DmintV1DeployParams` / `DmintV1DeployResult` types are new additions — see
[V1 dMint deploys](../concepts/dmint-v1-deploy.md) for the deploy-side
concept page.

---

## References

- [CHANGELOG entry for 0.5.0](https://github.com/MudwoodLabs/pyrxd/blob/main/CHANGELOG.md)
- [V1 dMint deploys concept page](../concepts/dmint-v1-deploy.md)
- [Runnable V1 mint demo: `examples/dmint_claim_demo.py`](https://github.com/MudwoodLabs/pyrxd/tree/main/examples/dmint_claim_demo.py)
- [Mainnet golden-vector tests: `tests/test_dmint_v1_mint.py`](https://github.com/MudwoodLabs/pyrxd/tree/main/tests/test_dmint_v1_mint.py)
- Fix verification txid: `c9fdcd3488f3e396bec3ce0b766bb8070963e7e75bb513b8820b6663e469e530`
- Photonic reference txid: `146a4d688ba3fc1ea9588e406cc6104be2c9321738ea093d6db8e1b83581af3c`
