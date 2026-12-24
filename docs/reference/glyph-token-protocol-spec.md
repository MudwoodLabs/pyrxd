# Glyph token protocol — normative specification

This document specifies the Glyph token protocol on Radiant **as pyrxd implements
it**: the CBOR metadata envelope, the commit/reveal mint, reference (`ref`)
derivation, the locking-script templates for each token type, and the validation
rules a conforming implementation applies. It is written so that an independent
implementation in another language can produce byte-identical envelopes, scripts,
and refs.

Terms are defined in the [glossary](../concepts/glossary.md); this page does not
redefine them. For the narrative introduction to the same material see
[Understanding Glyph structures and terminology](../concepts/glyph-structures-and-terminology.md)
and [Radiant FTs are on-chain](../concepts/radiant-fts-are-on-chain.md).

## 1. Status, scope, and how to read this

**Specification revision:** 2 — describes pyrxd **0.15.0** (unreleased)
(`pyproject.toml:9`).

Revision 2 rewrote §7.5 (CONTAINER) after putting its claims to a regtest node,
added the `in` / `by` envelope fields to §4.3, and retired §16.2. See §17.1.

**Source of truth.** Every normative statement below was derived from the pyrxd
source, and where possible from a test or conformance vector that pins the
behaviour. Each statement carries a citation of the form `path:line`. Where an
existing pyrxd document and the code disagreed, the code was taken as
authoritative and the disagreement is recorded in §16. Statements that could not
be verified against code, a test, or a chain artifact are labelled explicitly as
unverified — there are none presented as fact.

**Key words.** The key words MUST, MUST NOT, REQUIRED, SHALL, SHALL NOT, SHOULD,
SHOULD NOT, RECOMMENDED, MAY, and OPTIONAL in this document are to be interpreted
as described in [RFC 2119](https://www.rfc-editor.org/rfc/rfc2119) and
[RFC 8174](https://www.rfc-editor.org/rfc/rfc8174), and only when they appear in
all capitals.

**Two distinct authorities.** This specification separates:

- **Consensus rules** — enforced by Radiant nodes. Violating one produces an
  invalid transaction that no node will accept.
- **Protocol rules** — this specification's conventions. Violating one produces a
  transaction that confirms perfectly well but that other implementations will
  classify differently, or not at all.

Conflating the two is the single most common error in token-protocol
documentation, so every rule below says which kind it is. Where nothing enforces
a property, §9.4 and §11 say so plainly.

**Out of scope.** Radiant consensus itself, the ElectrumX/RXinDexer network
protocols, wallet key management, and the Gravity/RSWP swap stack. dMint contract
bytecode is summarised in §7.6 and specified by the machine-readable vectors in
`conformance/dmint-v2-contract-vectors.json`.

**Security posture.** The Glyph primitives described here are consensus-validated
on regtest and several are proven on Radiant mainnet, but the stack has not had an
external security audit. This specification documents behaviour; it is not a
safety endorsement.

## 2. Notation

- Hex strings are lowercase and represent bytes in transmission order.
- `<name:N>` denotes an `N`-byte field.
- **Display order** for a txid is the reversed (big-endian-looking) form printed
  by wallets and explorers. **Wire order** is the byte order used inside scripts
  and transaction serialisation. They are reverses of each other.
- `SHA256d(x)` means `SHA256(SHA256(x))`.
- Script byte values are given as opcodes; push-data is written as the literal
  push opcode followed by the payload.
- "photon" is the indivisible unit of RXD. An output's `satoshis` field is
  denominated in photons.

### 2.1 Radiant-specific opcodes used by this specification

Radiant extends the Bitcoin script opcode set. The values below are taken from
`src/pyrxd/constants.py:414-468`. These are **not** assumed knowledge; every
Glyph script template is built from them.

| Opcode | Byte | Behaviour |
|---|---|---|
| `OP_STATESEPARATOR` | `0xbd` | Marks the boundary between the *state script* (before) and the *code script* (after) of a locking script. Execution is unaffected; the split is what the `…_CODESCRIPT…` and `…_STATESCRIPT…` introspection opcodes read. At most one per script. |
| `OP_PUSHINPUTREF` | `0xd0` | Followed by a 36-byte ref operand. Pushes the ref onto the stack **and** requires that the same ref appear in some input of the spending transaction. Ref type NORMAL. |
| `OP_PUSHINPUTREFSINGLETON` | `0xd8` | As above, ref type SINGLETON: consensus additionally enforces uniqueness — no other unspent output may carry the same ref. |
| `OP_REQUIREINPUTREF` | `0xd1` | Asserts a ref is present in an input without pushing it. |
| `OP_REFTYPE_OUTPUT` | `0xda` | Pops a 36-byte ref; pushes `0` (absent), `1` (NORMAL), or `2` (SINGLETON) describing how that ref appears across the spending transaction's outputs. |
| `OP_REFOUTPUTCOUNT_OUTPUTS` | `0xde` | Pops a ref; pushes the number of outputs carrying it. |
| `OP_CODESCRIPTBYTECODE_UTXO` | `0xe9` | Pops an input index; pushes that input's code script (the bytes after `OP_STATESEPARATOR`). |
| `OP_CODESCRIPTHASHVALUESUM_UTXOS` | `0xe3` | Pops a code-script hash; pushes the summed photon value of all *inputs* whose code script hashes to it. |
| `OP_CODESCRIPTHASHVALUESUM_OUTPUTS` | `0xe4` | Same, over *outputs*. |
| `OP_CODESCRIPTHASHOUTPUTCOUNT_OUTPUTS` | `0xe6` | Pops a code-script hash; pushes the number of outputs whose code script hashes to it. |
| `OP_INPUTINDEX` | `0xc0` | Pushes the index of the input currently being evaluated. |
| `OP_OUTPOINTTXHASH` | `0xc8` | Pops an input index; pushes that input's outpoint txid in **wire order** (32 bytes). |
| `OP_OUTPOINTINDEX` | `0xc9` | Pops an input index; pushes that input's outpoint vout as a script number. |

The full opcode family (`0xd0`–`0xec`) is enumerated at
`src/pyrxd/constants.py:436-468`.

### 2.2 Ref-opcode scanning

A ref operand is 36 raw bytes following the opcode; it is **not** a push. An
implementation that needs to enumerate the refs in a script MUST walk the script
as an opcode stream — consuming each push opcode's payload — rather than scanning
for bytes in the ref-opcode range, because roughly half of random 20-byte
public-key hashes contain such a byte.

Exactly **five** opcodes are followed by a 36-byte operand, and the set is
**not** the contiguous `0xd0`–`0xd8` range:

| Opcode | Byte | Operand |
|---|---|---|
| `OP_PUSHINPUTREF` | `0xd0` | 36 bytes |
| `OP_REQUIREINPUTREF` | `0xd1` | 36 bytes |
| `OP_DISALLOWPUSHINPUTREF` | `0xd2` | 36 bytes |
| `OP_DISALLOWPUSHINPUTREFSIBLING` | `0xd3` | 36 bytes |
| `OP_REFHASHDATASUMMARY_UTXO` | `0xd4` | **none** |
| `OP_REFHASHVALUESUM_UTXOS` | `0xd5` | **none** |
| `OP_REFHASHDATASUMMARY_OUTPUT` | `0xd6` | **none** |
| `OP_REFHASHVALUESUM_OUTPUTS` | `0xd7` | **none** |
| `OP_PUSHINPUTREFSINGLETON` | `0xd8` | 36 bytes |

`0xd4`–`0xd7` are operand-less stack operations that happen to sit inside the
same byte range (`Radiant-Core/src/script/script.h:281-284`). Radiant's opcode
stepper `GetScriptOp` advances the program counter by 36 for the other five only
(`Radiant-Core/src/script/script.cpp:710-716`), and `CScript::GetPushRefs`
collects refs for that same five (`:586-590`). A walker that treats the range as
contiguous desynchronizes from consensus after any `0xd4`–`0xd7`: it either
rejects a valid script or — when the byte it resumes on happens to be a valid
single-byte opcode — silently resynchronizes, reporting a **phantom** ref and
dropping the real one. Implementations MUST use the five-opcode set.

pyrxd's walker is `iter_input_refs` (`src/pyrxd/glyph/script.py:1147-1169`) over
the constant `REF_OPCODES` (`:1102`); the differential test against a port of the
consensus rule is `TestRefWalkerConsensusDifferential` in `tests/test_glyph.py`.
A script that ends mid-push or mid-ref-operand has ambiguous length;
implementations MUST refuse it rather than guess (`TruncatedScriptError`,
`src/pyrxd/glyph/script.py:1105-1111`).

## 3. Identifiers

### 3.1 `GlyphRef` — the 36-byte wire form

A ref is an outpoint encoded for embedding in a script:

```
<txid in wire order:32> || <vout as uint32 little-endian:4>     = 36 bytes
```

`src/pyrxd/glyph/types.py:99-101`. The txid bytes are the reverse of the display
form. `vout` MUST be in `[0, 2^32-1]` (`src/pyrxd/glyph/types.py:82-83`).

### 3.2 Contract id — the 72-hex display form

Wallets and explorers display a token's genesis ref as:

```
<txid in DISPLAY order:64 hex> || <vout as uint32 BIG-endian:8 hex>   = 72 hex chars
```

`src/pyrxd/glyph/types.py:112-151`. Both halves are in human-readable order, so the
trailing `00000004` reads as `4`. This form is **not** the wire form: the txid is
not reversed and the vout is big-endian. Confusing the two silently produces a
wrong-vout ref; `tests/test_glyph.py:315` pins that the two encodings differ.

## 4. The metadata envelope

### 4.1 Framing

The envelope is a CBOR map. In the reveal transaction it is carried in the
scriptSig of the input that spends the commit output, as two consecutive pushes
appended after the standard P2PKH unlock:

```
<sig> <pubkey> PUSH3 "gly" PUSH(n) <CBOR:n>
```

The 3-byte ASCII marker `gly` (`0x67 0x6c 0x79`) is **not** part of the CBOR
bytes and is **not** covered by the payload hash
(`src/pyrxd/glyph/payload.py:28, 72-73`).

The push opcode for the CBOR body MUST be selected by length
(`src/pyrxd/glyph/payload.py:616-631`; pinned across boundary lengths at
`tests/test_glyph_cbor_roundtrip.py:400-420`):

| CBOR length `n` | Push encoding |
|---|---|
| `n ≤ 75` | direct push: `n` |
| `76 ≤ n ≤ 255` | `0x4c` (`OP_PUSHDATA1`) `n:1` |
| `256 ≤ n ≤ 65535` | `0x4d` (`OP_PUSHDATA2`) `n:2` little-endian |
| `65536 ≤ n ≤ 262144` | `0x4e` (`OP_PUSHDATA4`) `n:4` little-endian |

`OP_PUSHDATA4` is not hypothetical: the mainnet Glyph Protocol reveal
`b965b32dba8628c339bc39a3369d0c46d645a77828aeb941904c77323bb99dd6` carries a
65,569-byte body and uses it (`tests/test_glyph.py:523-541`).

A parser MUST locate the envelope by walking the scriptSig's pushes and taking the
push immediately **after** a push equal to `gly`
(`src/pyrxd/glyph/inspector.py` `GlyphInspector._parse_reveal_scriptsig`, over `GlyphInspector._walk_pushes`). It MUST NOT assume the marker is at a
fixed offset, and it MUST support all four push opcodes — a walker that stops at
`0x4e` never reaches the marker on the mainnet token above.

The envelope MAY appear on an input other than input 0; pyrxd searches every
input (`src/pyrxd/glyph/inspector.py:319-332`).

### 4.2 The CBOR profile — a producer rule, not a validity rule

This is the most consequential detail in the envelope, and it is easy to get
backwards.

**Producer rule.** pyrxd encodes with `cbor2.dumps(payload, canonical=True)`
(`src/pyrxd/glyph/payload.py:72`) — RFC 8949 deterministic form: map keys sorted
length-first then bytewise, shortest-form integer and length encodings, shortest
unambiguous floats. Producers SHOULD use this form. It makes an envelope a pure
function of its logical content, independent of field-declaration order in the
source. `tests/test_golden_vectors.py:41-150` freezes the resulting bytes and
proves that reordering the constructor arguments does not change them.

**Consumer rule.** A decoder MUST NOT require canonical form. Verified against the
repository's own mainnet fixture: `tests/fixtures/glyph_reveal_cbor.bin` — the
65,569-byte envelope from the flagship mainnet Glyph Protocol reveal — is **not**
canonical on two counts:

- Its map header is `b9 0006` (a 16-bit length encoding of `map(6)`); canonical
  form requires the shortest header, `a6`.
- Its keys appear in producer insertion order `p, ticker, name, desc, by, main`;
  canonical order would be `p, by, desc, main, name, ticker`.

Re-encoding it canonically yields 65,565 bytes — four bytes shorter, and therefore
a different payload hash. Measured by decoding the fixture and comparing
`cbor2.dumps(cbor2.loads(raw), canonical=True)` against `raw`.

Three normative consequences follow:

1. An implementation MUST compute the payload hash over the **bytes received on
   chain**, never over a re-encoding of a decoded object. A verifier that decodes
   and re-encodes will reject every non-canonically-produced token, which today
   includes the reference mainnet deployment.
2. An implementation MUST NOT reject an envelope for being non-canonical.
3. Canonical encoding is a **pyrxd producer choice**, listed among the deliberate
   divergences from Photonic in §15.

### 4.3 Fields

All fields are OPTIONAL except `p`. Unknown fields MUST be ignored by a decoder
rather than treated as an error (see §16.1 for what pyrxd does with them today).
Field names, decoder types, and limits are from
`src/pyrxd/glyph/payload.py:392-562` and `src/pyrxd/glyph/types.py:364-482`.

| Key | CBOR type | Required | Max length | Meaning |
|---|---|---|---|---|
| `p` | array of uint | **yes** | — | Protocol markers (§8.1) |
| `v` | uint | no | — | Envelope version. Absent = V1; `2` = V2 |
| `name` | text | no | 200 | Display name. 200 is the cap RXinDexer's glyph index applies (`electrumx/server/glyph_index.py:1465` at `ca8a6a4e`, which truncates; pyrxd's decoder drops). It was 64 until #728, which dropped the qualified name of every WAVE claim with a 61-63 character label: the label plus `.rxd` is up to 67 characters, and Photonic writes it |
| `ticker` | text | no | 16 | FT ticker symbol |
| `desc` | text | no | 1000 | Description |
| `type` | text | no | 64 | Free-form NFT type tag |
| `main` | map | no | — | Embedded media, `{"t": <mime>, "b": <bytes>}` |
| `attrs` | map | no | 64 entries | Free-form attributes. Values are scalars (string, int, float, bool) or lists of scalars, **not strings only** — Photonic's authority tokens carry a boolean `revocable` and a `permissions` list. pyrxd's decoder coerced every value to `str` until 0.24.0, which turned `false` into the truthy `"False"`; anything nested is still flattened to a string. |
| `loc` | text | no | 512 | External URI (IPFS or other) |
| `loc_hash` | text | no | 128 | Integrity hash for `loc` |
| `decimals` | uint | no | `0..18` | Display precision only |
| `image` | text | no | 512 | HTTPS image URL |
| `image_ipfs` | text | no | 128 | IPFS CID |
| `image_sha256` | text | no | 64 | Lowercase hex SHA-256 of the image bytes |
| `dmint` | map | no | — | dMint configuration (§7.6.3) |
| `creator` | map | no | — | Creator identity + optional signature (§10) |
| `royalty` | map | no | — | Royalty hint (§11) |
| `policy` | map | no | — | Behaviour flags |
| `rights` | map | no | — | Licence and attribution |
| `created` | text | no | 64 | Creation timestamp |
| `commit_outpoint` | text | no | 128 | Self-declared commit outpoint |
| `in` | array of byte strings | no | — | Containers this token is a member of (§7.5) |
| `by` | array of byte strings | no | — | Author / issuer tokens |

Notes on individual fields:

- **`in` / `by`** each hold 36-byte refs in the **same wire form the locking
  script uses** — `txid` reversed, then `vout` little-endian — NOT the 72-char
  display form of §5. That is what lets a reader intersect a claimed ref against
  the refs it parsed out of the reveal's *output* scripts, which is the only
  check either field admits (§7.5, §9.4). Entries MAY be raw byte strings or
  wrapped in **CBOR tag 64**, like `main.b`; a decoder MUST accept both
  (`src/pyrxd/glyph/payload.py:242-281`). pyrxd emits raw byte strings.
  A decoder SHOULD drop a malformed entry rather than fail the whole envelope —
  this is advisory metadata on an attacker-controlled payload.

- **`main.b`** MAY be a raw byte string or a byte string wrapped in **CBOR tag 64**
  (uint8 array). Photonic emits tag 64; a decoder MUST unwrap it
  (`src/pyrxd/glyph/payload.py:412-418`). The mainnet fixture uses tag 64 for a
  65,430-byte PNG (verified by decoding the fixture).
- **`decimals`** is display metadata only. On chain, one photon is one FT unit;
  nothing scales by `decimals`. A decoder MUST reject a float or boolean here —
  CBOR floats truncate silently (`src/pyrxd/glyph/payload.py:284-294`).
- **`policy.transferable = false`** is an advisory soulbound marker. It is not
  enforced by any script pyrxd builds for an ordinary NFT; see §9.4.
- **`commit_outpoint`** is self-declared metadata. Nothing checks it against the
  transaction that actually created the token. The authoritative genesis ref is
  the one embedded in the locking script (§5).
- **`royalty.enforced`** means "wallets should honour this", never "the chain
  will". See §11.

### 4.4 Size limits

| Limit | Value | Source |
|---|---|---|
| CBOR body | 262,144 bytes (256 KiB) | `src/pyrxd/glyph/payload.py` `_MAX_CBOR_PAYLOAD_BYTES` |
| `attrs` entries | 64 | `src/pyrxd/glyph/payload.py` `_MAX_ATTRS_COUNT` |
| `main.t` (MIME type) | 256 characters | `src/pyrxd/glyph/payload.py` `_MAX_MIME_TYPE_CHARS` |
| `main.b` (media) | bounded only by the CBOR body cap | — |

The 256 KiB body cap is a DoS bound chosen above the largest known real payload
(the 65,569-byte mainnet body); it is a pyrxd policy limit, not a consensus one.

**Reading is not writing.** The body cap is the only size bound applied on
decode. There is no separate `main.b` ceiling: media is whatever the enclosing
body can hold.

An earlier revision of this section said pyrxd "decodes media it would refuse to
construct" — which was correct — and it was then changed to match a 100,000-byte
cap in `GlyphMedia.__post_init__`. That cap was a write-side policy that fired
only on decode, because the decoder is the only code that constructs a
`GlyphMedia`; it refused real mainnet tokens (webp payloads of 153,650 / 178,608
/ 236,726 bytes, measured), and it made the 256 KiB body budget unreachable for
any media-bearing token. **The spec was right and the code was made authoritative
over it.** The cap is gone; this sentence is restored.

### 4.5 What a decoder MUST reject

`src/pyrxd/glyph/payload.py:392-562`:

- A body larger than 262,144 bytes.
- Bytes that are not decodable CBOR.
- A top-level value that is not a map.
- A map with no `p` key, or whose `p` is not an array.
- A `main.t` that is not a text string, or longer than 256 characters.

A decoder MUST NOT reject the whole payload for an unusable OPTIONAL field. A
text field that is the wrong type, or longer than its §4.3 cap, is **dropped**
(the decoder logs it and returns the empty string) so that the rest of the token
still decodes. Dropping preserves both properties the caps exist for — nothing is
coerced (`42` never becomes `"42"`), and nothing oversized reaches a caller —
while a rejection additionally discarded every other field. Measured on live
mainnet: 6 of 25 sampled payloads were rejected outright by the previous
behaviour, including Photonic-minted glyphs carrying `loc` as an integer.
- An `attrs` map with more than 64 entries.
- A `decimals` that is a float or boolean.

A decoder SHOULD NOT reject the whole envelope because one optional sub-object is
malformed. pyrxd logs and drops a malformed `creator`, `royalty`, `policy`, or
`rights` and keeps the rest (`src/pyrxd/glyph/payload.py:460-487`). A malformed
`dmint` object, by contrast, raises (`src/pyrxd/glyph/payload.py:453-458`) — an
asymmetry that is deliberate for a field indexers price tokens from, but it is an
asymmetry, and an interoperating implementation should know about it.

Any string field decoded from an envelope is attacker-controlled. An
implementation that renders these to a terminal or a UI MUST strip Unicode
categories `Cc`, `Cf`, `Cn`, `Co`, `Zl`, `Zp`, `Mn`, `Me` first — ANSI escapes,
bidi overrides, zero-width joiners, and combining marks are all reachable through
`name`, `desc`, `ticker`, and `attrs`
(the categories at `src/pyrxd/glyph/_inspect_core.py:290`, applied by
`src/pyrxd/glyph/_inspect_core.py:410-450`).

### 4.6 The payload hash

```
payload_hash = SHA256d(cbor_bytes)          # 32 bytes
```

`hash_payload` (`src/pyrxd/glyph/script.py:782-784`). The `gly` marker is excluded. This is a
**double** SHA-256 — it matches `OP_HASH256`, which is what the commit script
executes.

## 5. Genesis ref derivation

**The rule.** A Glyph token's permanent identity — its genesis ref — is the
**outpoint of the commit output**, `commit_txid:commit_vout`. It is **not** the
reveal txid.

This is not a convention layered on top of the chain; it is what the commit
covenant enforces. Walking `build_commit_locking_script`
(`src/pyrxd/glyph/script.py:254-294`) with the reveal's scriptSig on the stack:

```
stack: [sig, pubkey, "gly", cbor]
c0                OP_INPUTINDEX                → i
c8                OP_OUTPOINTTXHASH  (pops i)  → this input's outpoint txid, wire order (32 B)
c0                OP_INPUTINDEX                → i
c9                OP_OUTPOINTINDEX   (pops i)  → this input's outpoint vout, as a number
54 80             OP_4 OP_NUM2BIN              → vout as 4-byte little-endian
7e                OP_CAT                       → txid_wire || vout_le  = the 36-byte ref
da                OP_REFTYPE_OUTPUT  (pops ref)→ 0 / 1 / 2
51 | 52           OP_1 (NORMAL) | OP_2 (SINGLETON)
9d                OP_NUMEQUALVERIFY
```

The input being evaluated is the one spending the commit output, so its outpoint
*is* the commit outpoint. The script therefore requires the reveal transaction to
produce an output carrying exactly that ref, at the required ref type. pyrxd
builds the matching locking script by constructing
`GlyphRef(commit_txid, commit_vout)` and embedding it
(`src/pyrxd/glyph/builder.py` `GlyphBuilder.prepare_reveal`), and reads it back with
`extract_ref_from_{nft,ft}_script` (`src/pyrxd/glyph/script.py:924-935`).

**Requirements.**

- An implementation MUST derive a token's identity from the ref embedded in its
  locking script, not from any transaction id.
- An implementation MUST NOT report the reveal txid as the token's ref. pyrxd's
  CLI did exactly this through 0.11.x and printed an identifier its own transfer
  commands could never resolve; corrected in 0.12.0 (commit `465bc4b`, PR #348)
  with round-trip tests at `tests/cli/test_glyph_cmds.py` asserting the reported
  ref equals the ref extracted from the reveal output, starts with the commit
  txid, and does not start with the reveal txid.
- The ref is invariant across transfers: a transfer re-emits the same 36 bytes
  (`tests/test_glyph_transfer.py:120-129`).

**Chain corroboration.** On the mainnet Glyph Protocol deploy, the reveal's 32
dMint contracts all carry `tokenRef = a443d9df…878b:0` and
`contractRef[i] = a443d9df…878b:(i+1)` — commit outpoints, in a reveal transaction
whose own txid is `b965b32d…9dd6`
([`docs/dmint-research-photonic-deploy.md`](../dmint-research-photonic-deploy.md), §3).

**Where the metadata lives.** Because the ref names the commit, fetching
`ref.txid` finds only the commit — whose inputs are plain funding spends and carry
no envelope. The envelope is in the transaction that **spends**
`ref.txid:ref.vout` (`src/pyrxd/glyph/scanner.py:449-484`). An implementation
resolving metadata from a ref MUST follow the spend, not the ref transaction.

## 6. The two-phase mint

### 6.1 Phase 1 — commit

The minter encodes the envelope, hashes it, and creates an output whose locking
script is the 75-byte commit script of §7.3. The CBOR bytes are **not** published
in this phase.

The commit output is a hashlock with **no owner-only escape path**: the only way
to spend it is a transaction whose scriptSig pushes bytes hashing to the committed
value. Losing the CBOR bytes between the two phases makes the output permanently
unspendable. An implementation MUST persist the exact CBOR bytes before
broadcasting the commit; re-deriving them from the logical metadata is not
sufficient in general, because metadata routinely carries timestamps
(`src/pyrxd/glyph/mint.py:19-56`).

The commit script's ref-type byte is derived from the envelope's `p` field, not
chosen independently: NFT (`2` present in `p`) produces the `OP_2`/SINGLETON
variant, anything else the `OP_1`/NORMAL variant
(`src/pyrxd/glyph/builder.py` `GlyphBuilder.prepare_commit`).

### 6.2 Phase 2 — reveal

The reveal spends the commit output with

```
<sig> <pubkey> PUSH3 "gly" PUSH(n) <CBOR>
```

and produces at least one output carrying the ref `commit_txid:commit_vout` at the
required ref type. Ordering of the script's own checks, with the stack shown after
each step:

```
                                       [sig, pubkey, "gly", cbor]
aa   OP_HASH256                        [sig, pubkey, "gly", SHA256d(cbor)]
20 <payload_hash:32>                   [sig, pubkey, "gly", h, payload_hash]
88   OP_EQUALVERIFY                    [sig, pubkey, "gly"]
03 "gly"                               [sig, pubkey, "gly", "gly"]
88   OP_EQUALVERIFY                    [sig, pubkey]
… ref reconstruction + OP_REFTYPE_OUTPUT check (§5) …
76 a9 14 <pkh:20> 88 ac  P2PKH tail    [true]
```

So the reveal is bound to three things at once: the exact CBOR bytes, the literal
marker `gly`, and the existence of a correctly-typed output carrying the commit
outpoint as a ref. It is bound to the spender's key by the P2PKH tail.

### 6.3 Ordering constraints

- The commit MUST be broadcast before the reveal; the reveal spends it.
- The reveal's scriptSig MUST push `gly` before the CBOR body. The commit script
  consumes them in the order `cbor` then `"gly"` from the top of the stack, which
  is push order `"gly"` then `cbor`.
- Whether the commit must be **confirmed** before the reveal is broadcast is a
  protocol rule of *no* kind — it is neither consensus nor Glyph. The ref rule the
  commit covenant relies on is purely intra-transaction. pyrxd waits for
  confirmation for operational reasons (propagation, mempool eviction of an
  unconfirmed parent), and its own source says so explicitly
  (`src/pyrxd/glyph/mint.py:143-175`). Implementations SHOULD wait; they are not
  required to.
- The reveal's recipient MAY differ from the key that signs the reveal. pyrxd
  performs no authorisation check on recipient selection; mint-to-recipient is a
  supported flow (`src/pyrxd/glyph/builder.py` `RevealParams`).

## 7. Locking-script templates

Every template below is pinned byte-for-byte against a mainnet transaction in the
test suite; the anchors are listed in §17.

### 7.1 NFT singleton — 63 bytes

```
d8 <ref:36>                OP_PUSHINPUTREFSINGLETON <ref>
75                         OP_DROP
76 a9 14 <owner_pkh:20>    OP_DUP OP_HASH160 PUSH20 <pkh>
88 ac                      OP_EQUALVERIFY OP_CHECKSIG
```

`build_nft_locking_script` (`src/pyrxd/glyph/script.py:236-241`). Total length MUST be 63 bytes; the builder
asserts it. Classifier regex: `^d8[0-9a-f]{72}7576a914[0-9a-f]{40}88ac$`
(`src/pyrxd/glyph/script.py:146`).

The ref is pushed and immediately dropped — its only purpose is to invoke the
opcode's consensus effect. After the drop the remainder is an ordinary P2PKH, so a
standard `<sig> <pubkey>` scriptSig unlocks it. **There is no covenant logic in
this script**; see §9.3.

### 7.2 FT — 75 bytes

```
76 a9 14 <owner_pkh:20> 88 ac    P2PKH prologue                (25 bytes)
bd                               OP_STATESEPARATOR             (1 byte)
d0 <token_ref:36>                OP_PUSHINPUTREF <ref>         (37 bytes)
de c0 e9 aa 76 e3 78 e4 a2 69 e6 9d   conservation epilogue    (12 bytes)
```

`build_ft_locking_script` (`src/pyrxd/glyph/script.py:244-251`); offset-by-offset assertions at
`tests/test_dmint_module.py:614-628`. Classifier regex at
`src/pyrxd/glyph/script.py:154`.

The token quantity carried by an FT output **is** the output's `satoshis` value:
one photon is one FT unit. There is no separate amount field.

The code script — everything after `OP_STATESEPARATOR` — is
`d0 <token_ref> de c0 e9 aa 76 e3 78 e4 a2 69 e6 9d`. Its `SHA256d` is what the
conservation check keys on, so it is unique per token and identical across every
holding of that token. §9.2 walks the epilogue.

### 7.3 Commit — 75 bytes

```
aa                              OP_HASH256
20 <payload_hash:32>            PUSH32 <SHA256d(cbor)>
88                              OP_EQUALVERIFY
03 67 6c 79                     PUSH3 "gly"
88                              OP_EQUALVERIFY
c0 c8 c0 c9                     OP_INPUTINDEX OP_OUTPOINTTXHASH OP_INPUTINDEX OP_OUTPOINTINDEX
54 80 7e                        OP_4 OP_NUM2BIN OP_CAT
da                              OP_REFTYPE_OUTPUT
51 | 52                         OP_1 (NORMAL / FT) | OP_2 (SINGLETON / NFT)
9d                              OP_NUMEQUALVERIFY
76 a9 14 <owner_pkh:20> 88 ac   P2PKH tail
```

`src/pyrxd/glyph/script.py:254-294`. The FT and NFT variants are byte-identical
except for the ref-type opcode at **offset 48**: `0x51` for FT, `0x52` for NFT.
That single byte is pinned against both shapes appearing in one mainnet
transaction at `tests/test_glyph_dmint.py:229-242`.

An implementation MUST choose the ref-type byte to match the token type it is
minting. Emitting an FT-shaped reveal output against an NFT-shaped commit (or vice
versa) makes the reveal unspendable — the `OP_NUMEQUALVERIFY` fails.

### 7.4 Mutable NFT contract — 174 bytes

```
20 <payload_hash:32>       PUSH32 <SHA256d(cbor)>
75                         OP_DROP
bd                         OP_STATESEPARATOR
d8 <mutable_ref:36>        OP_PUSHINPUTREFSINGLETON <ref>
<body:102>                 fixed body
```

`src/pyrxd/glyph/script.py:1024-1048`. The 102-byte body is a fixed constant
(`src/pyrxd/glyph/script.py:982-1006`) derived from Photonic Wallet's
`parseMutableScript` regex with the `gly` magic bytes substituted, and pinned at
`tests/test_glyph_v2.py:112-121`.

A MUT reveal produces **two** outputs: the 63-byte NFT singleton the owner holds,
and this 174-byte contract UTXO that holds the mutable state
(`src/pyrxd/glyph/builder.py` `GlyphBuilder.prepare_mutable_reveal`). Both carry the same ref.

The contract is spent with a scriptSig of the shape

```
PUSH3 "gly" PUSH <cbor> PUSH <op> <contract_output_index> <ref_hash_index> <ref_index> <token_output_index>
```

where `op` is `"mod"` (update the payload hash) or `"sl"` (seal — burn the
contract). Index integers use minimal push encoding
(`src/pyrxd/glyph/payload.py:634-653`).

This specification reproduces the body as a constant and does not restate a
stack-level derivation of it. Note that pyrxd's own size constant is **174**
bytes, while Photonic Wallet documents 175; pyrxd's value is the one that matches
the regex and the built script (`src/pyrxd/glyph/script.py:1010-1011`).

### 7.5 CONTAINER

A container's locking script is the **63-byte NFT singleton of §7.1, unchanged**
(`src/pyrxd/glyph/builder.py` `GlyphBuilder.prepare_container_reveal`). There is no container script shape.
Container-ness is the `7` marker in the envelope's `p` field, and it is invisible
on chain — exactly as in Photonic Wallet, which has a single `nftScript` and no
container variant (`packages/lib/src/script.ts`).

Membership points **child → parent** and lives in the *child's* envelope, in the
`in` field (§4.3). Nothing links a container to its members from the container
side.

#### 7.5.1 Why membership cannot be a script-level ref

This is a consensus property, not an implementation choice, and it constrains
every implementation equally.

`OP_PUSHINPUTREFSINGLETON` (`0xd8`) files its ref into **three** sets, not one —
`foundPushRefs`, `foundSingletonRefs`, and `foundDisallowedSiblingRefs`
(Radiant-Core `src/script/script.cpp:600-607`). The last one means: within a
single transaction, a ref pushed as a singleton by output *i* may not appear in
the push-ref set of **any** output *j ≠ i*
(`validateDisallowedSiblingsRefRule`, `src/validation.h:997-1020`).

So a transaction that both (a) creates an output carrying `0xd0 <child_ref>` and
(b) keeps the child NFT alive as `0xd8 <child_ref>` is rejected with
`bad-txns-inputs-outputs-invalid-transaction-reference-operations`. And the
mirror image — a child whose script names a live container — fails for the same
reason. The only accepted form **consumes** the child's singleton, and because a
singleton ref re-enters `inputSingletonRefSet` only from an input's `0xd8` push
or an input outpoint (`src/validation.h:1046-1050`), a ref that has been consumed
into a `0xd0` push can never be minted as a singleton again. Naming a child in a
container's script therefore destroys that child, permanently.

The FT route is closed too: an FT input's own epilogue requires the ref's output
count to equal the FT code-script-hash output count (§9.2), and a container
output carrying the token ref breaks that equality — `OP_NUMEQUALVERIFY` fails.

All four behaviours are proven against a Radiant Core v3.1.1 regtest node in
`tests/test_container_regtest_e2e.py`; the reject reasons are quoted in §17.1.

#### 7.5.2 The removed 100-byte shape (pyrxd 0.9.0 – 0.14.0)

`prepare_container_reveal(child_ref=...)` used to emit:

```
d0 <child_ref:36>          OP_PUSHINPUTREF <child_ref>
d8 <ref:36> 75             the 63-byte NFT body of §7.1
76 a9 14 <pkh:20> 88 ac
```

An implementation that encounters one of these outputs on chain should know two
things about it:

1. **It cannot be spent by anyone.** `OP_PUSHINPUTREF` pushes the 36-byte ref and
   nothing drops it, so `OP_DUP OP_HASH160` runs over the ref rather than the
   pubkey and the `OP_EQUALVERIFY` against `<pkh>` fails for every possible
   scriptSig — the failing item is pushed by the *locking* script, so no unlock
   can influence it. Observed:
   `mandatory-script-verify-flag-failed (Script failed an OP_EQUALVERIFY operation)`.
   (Contrast Photonic's `delegateTokenScript`, which is `OP_PUSHINPUTREF <ref>
   OP_DROP` + P2PKH — the `OP_DROP` is what pyrxd's prefix was missing. Repairing
   it makes the output spendable but does not rescue the design: §7.5.1 still
   applies, and the holder can drop the ref at any transfer.)
2. **Creating one destroyed a real NFT** (§7.5.1).

pyrxd 0.15.0 removed the parameter — passing it raises `ValidationError` — and
recognises the shape only to report it: `_inspect_script` returns
`type: "container-legacy"` with `spendable: false`,
`GlyphInspector.find_glyphs` returns a `container-legacy` entry with
`spendable=False`, `GlyphScanner` logs it and does not hand it back as a token,
and `build_nft_transfer_tx` refuses it by name
(`src/pyrxd/glyph/script.py:802-845`).

### 7.6 dMint contracts

#### 7.6.1 V1 — 241 bytes for typical parameters

State script (`src/pyrxd/glyph/dmint/builders.py` `build_dmint_v1_state_script`):

```
04 <height:4 LE>
d8 <contract_ref:36>
d0 <token_ref:36>
<max_height minimal push>
<reward minimal push>
<target minimal push>
```

followed by the 145-byte code epilogue, which begins with `0xbd`
(`OP_STATESEPARATOR`) and is byte-identical across every V1 deployment except one
selector byte at epilogue offset 19: `0xaa` = SHA256d, `0xee` = BLAKE3,
`0xef` = K12 (`src/pyrxd/glyph/dmint/builders.py` `build_dmint_v1_code_script`).

`target` MUST be in `[1, 0x7fffffffffffffff]`. Script integers are signed, so a
value with the high bit set is negative on the stack and the on-chain comparison
misbehaves (`src/pyrxd/glyph/dmint/builders.py` `build_dmint_v1_state_script`).

`target` MUST be pushed minimally, as Photonic's V1-era `dMintScript` does
(`pushMinimal`, `packages/lib/src/script.ts` at `c8540a6`). The epilogue compares
the pushed item as it stands with the proof-of-work number (`81 76 00 a2 69 a2 69`:
`OP_BIN2NUM` is applied to the hash window, not to the target), and Radiant reads
that operand only if it is minimally encoded. The minimal push is 8 bytes for a
target of at least 2^55 (difficulty 255 or less), shorter below that, and
`OP_1`…`OP_16` for 1…16. Until 2026-09-23 pyrxd pushed every V1 target as `08` +
8 bytes, which is not minimal below 2^55, so a V1 contract pyrxd deployed at
difficulty 256 or more can never be minted; pyrxd refuses to mint or estimate one
(`src/pyrxd/glyph/dmint/miner.py` `_unreadable_target_reason`). A reader MUST
accept every width: mainnet V1 contracts carry 6-, 7- and 8-byte targets
(`tests/test_dmint_v1_target_push.py`).

The reward output a V1 mint pays is the 75-byte FT lock of §7.2, bound to
`token_ref` (`src/pyrxd/glyph/dmint/builders.py` `build_dmint_v1_ft_output_script`). Producing a plain
P2PKH instead breaks the conservation check and the mint is rejected.

#### 7.6.2 V2 — 10-item state

```
<height minimal push>
d8 <contract_ref:36>
d0 <token_ref:36>
<max_height> <reward> <algo_id> <daa_mode> <target_time>     (minimal pushes)
04 <last_time:4 LE>
<target minimal push>
bd  OP_STATESEPARATOR
<code script>
```

`src/pyrxd/glyph/dmint/builders.py` `build_dmint_state_script`. `height` and `target` use **minimal**
pushes: a fixed-width height push is rejected by Radiant's MINIMALDATA mempool
policy (`src/pyrxd/glyph/dmint/builders.py` `build_dmint_state_script`). `last_time` stays a 4-byte
push because the covenant reconstructs it from `OP_TXLOCKTIME` with a fixed-width
`OP_NUM2BIN`.

`algo_id` is carried, not read: the proof-of-work hash the covenant runs is the
opcode right after Part A in the code script (`aa` SHA256d, `ee` BLAKE3, `ef`
K12). A reader MUST take the algorithm from that opcode. pyrxd refuses a script
whose `algo_id` names a different one (`src/pyrxd/glyph/dmint/chain.py`
`DmintState._walk_v2`); on a 2026-09-22 survey of mainnet V2 scripts none did.

The five difficulty-adjustment modes (`FIXED`, `EPOCH`, `ASERT`, `LWMA`,
`SCHEDULE`) each contribute a distinct bytecode block. The authoritative,
machine-readable definition is
[`conformance/dmint-v2-contract-vectors.json`](https://github.com/MudwoodLabs/pyrxd/blob/main/conformance/dmint-v2-contract-vectors.json):
six vectors covering all five modes, each giving `params` and the expected
`contract_script_hex`, re-derived and byte-compared on every CI run by
`tests/test_dmint_conformance_vectors.py`.

An honesty note carried over from that suite's own docstring
(`tests/test_dmint_conformance_vectors.py:7-12`): only the `v2-fixed-mainnet`
vector is anchored to an independent artifact (mainnet deploy
`95335028…bb16fb09` vout 0). The other five are pyrxd-produced regression locks,
not cross-implementation agreement, and MUST NOT be cited as such.

#### 7.6.3 The `dmint` envelope object

Field names mirror Photonic's `DmintPayload` (`packages/lib/src/types.ts`;
`src/pyrxd/glyph/dmint/types.py` `DmintCborPayload`):

```
{ "algo": uint, "numContracts": uint, "maxHeight": uint, "reward": uint,
  "premine": uint, "diff": uint,
  "daa": { "mode": uint, "targetBlockTime": uint,
           "halfLife": uint?, "asymptote": uint?,           // ASERT
           "windowSize": uint?,                              // LWMA
           "epochLength": uint?, "maxAdjustment": uint?,     // EPOCH
           "schedule": [{ "height": uint, "difficulty": uint }]? }? }  // SCHEDULE
```

Every optional `daa` key is emitted only when set, so a payload that does not use
one is byte-identical to what pyrxd emitted before 2026-09-16, when `asymptote`,
`epochLength`, `maxAdjustment` and `schedule` were added. `maxAdjustment` is
carried as the raw payload number: Photonic's builder reads 1..4 as a log2 shift
count and 8/16 as multipliers (`script.ts` `maxAdjustmentToLog2`), so the value
alone does not determine the clamp a contract bakes — the bytecode does.

`daa` is omitted when the mode is `FIXED`. **Nothing on chain reconciles
`premine` against the photons a deploy actually emits.** pyrxd refuses a deploy
whose metadata advertises a premine it does not emit
(`src/pyrxd/glyph/builder.py` `_assert_declared_dmint_matches`) — a deliberate addition, not shared with
Photonic, and therefore not something an implementation may rely on other
producers to have done.

### 7.7 Mint scriptSig (dMint claim)

A dMint mint spends a contract UTXO with exactly four pushes
(`src/pyrxd/glyph/inspector.py` `GlyphInspector.parse_mint_scriptsig`):

```
<nonce:4 or 8> <input_hash:32> <output_hash:32> OP_0
```

- `nonce` — little-endian PoW nonce, 4 or 8 bytes. Its width does NOT tell V1 from
  V2: neither covenant checks it (each concatenates the nonce into the proof-of-work
  preimage: V1 epilogue `5a 7a 7e`, V2 Part A `5e 7a 7e`), and V1 mints on mainnet
  use both widths — 465 of 473 mints of V1 contracts in a sample collected on
  2026-09-23 push 8 bytes. pyrxd's V1 builder writes 4 bytes and its V2 builder 8.
  The scriptSig alone does not say which version it spends; the contract script
  does (§13).
- `input_hash` — `SHA256d(funding_input_locking_script)`.
- `output_hash` — `SHA256d(OP_RETURN script at vout[2])`.
- `OP_0` — the sentinel the covenant requires.

Total 72 bytes (4-byte nonce) or 76 bytes (8-byte nonce).

## 8. Token types

### 8.1 Protocol markers

`p` is an array of integers drawn from `src/pyrxd/glyph/types.py:27-38`:

| Value | Name | Meaning |
|---|---|---|
| 1 | `FT` | Fungible token |
| 2 | `NFT` | Non-fungible singleton |
| 3 | `DAT` | Data storage |
| 4 | `DMINT` | Proof-of-work distributed mint |
| 5 | `MUT` | Mutable metadata |
| 6 | `BURN` | Explicit burn |
| 7 | `CONTAINER` | Collection |
| 8 | `ENCRYPTED` | Encrypted content |
| 9 | `TIMELOCK` | Timelocked reveal |
| 10 | `AUTHORITY` | Issuer authority |
| 11 | `WAVE` | On-chain naming |

Producer-side combination rules enforced by pyrxd
(`src/pyrxd/glyph/types.py:504-547`):

- `p` MUST be non-empty and every value MUST be one of the above.
- `FT` and `NFT` are mutually exclusive.
- `DMINT` requires `FT`.
- `MUT`, `CONTAINER`, `ENCRYPTED`, `AUTHORITY` each require `NFT`.
- `TIMELOCK` requires `ENCRYPTED`.
- `WAVE` requires both `NFT` and `MUT`.

These are **protocol rules**, not consensus rules. A transaction carrying an
envelope that violates them confirms normally. A decoder MAY apply them as a
sanity check but MUST be prepared to encounter tokens that do not satisfy them —
pyrxd's own decoder does not re-check the combination rules on the decode path.

**WAVE registration fee.** A reveal that registers a WAVE name pays the
protocol's registration fee: an output of the name's price to the P2PKH of the
WAVE treasury, `1GrwkQNJfjbEJjH25heszNZLpbZou8nfXG`. The price is set by the
length of the bare label: 100 RXD for 3 characters, 50 for 4, 10 for 5, and 5
for 6 to 63. The WAVE protocol says registration is "a one-time, length-based
fee" and that renewal pays "the name's registration price to the protocol
treasury" (Radiant-Core/WAVE-Protocol `ANNOUNCEMENT.md:51-52` at `c05b8e7a`);
the amounts and the address are Photonic's (`calculateNameCost`,
`packages/lib/src/wave.ts:55-66`;
`packages/app/src/pages/WaveRegister.tsx:132-152`) and RXinDexer's
(`WAVE_TREASURY_ADDRESS_DEFAULT` and `wave_name_price`,
`electrumx/server/wave_index.py:65` and `:73-86` at `ca8a6a4e`). Both sources price 1-2
character names at the 3-character tier (100 RXD); pyrxd writes no label under 3
characters. Photonic puts the output after the token outputs and before change
(`packages/lib/src/mint.ts:877-881`), so vout 2 for a WAVE claim, after the NFT
and the mutable contract, and funds it from wallet inputs at reveal time
(`mint.ts:883-904`): mainnet claim `f644794b…` pays 5 RXD at vout 2, from a third
input that is its commit transaction's vout 2, not the commit output.

Neither consensus nor RXinDexer's claim path checks the fee: the indexer's
`process_tx` registers the name without reading the outputs
(`electrumx/server/wave_index.py:706-807`), and it checks the treasury payment only on renewal,
when a transaction spends the name's claim token (`_maybe_process_renewal`,
`electrumx/server/wave_index.py:581-642`). A WAVE-marked update of a name that is
held and live is a duplicate to the indexer, not a registration; a treasury
payment in a transaction that spends the claim token is a renewal.

pyrxd's builders RETURN the fee; the CLI pays it. Each `GlyphBuilder` reveal
builder that can register a name returns the output as `registration_fee_output`
(`src/pyrxd/glyph/wave_rules.py`, `wave_registration_fee_for`) for the caller to
add to the reveal, funded from a plain wallet input as Photonic funds it; the
commit output carries only the token carrier and the reveal's miner fee. Whether
a payload registers a name, and so owes the fee, is decided by RXinDexer's rule
(`validate_wave_name`, `electrumx/server/wave_index.py:287-310`, applied to
`attrs.name`, else `app.data.name`), not by pyrxd's stricter write rule: a 1-2
character or upper-case label revealed under `allow_unregistrable_wave=True` owes
the fee, and a dotted `alice.rxd` label, which the indexer refuses, owes none. The
fee estimator sizes the funding input and the fee output, and
`measure_reveal_fee` / `assert_reveal_balances` refuse a registering reveal that
does not carry exactly one treasury output at exactly the tier value, or does not
balance. `pyrxd glyph mint-nft` pays it: it asks the indexer
(`wave.check_available`; one server's answer, from mined blocks only — a rival
claim still in the mempool is not seen) before the commit, before the reveal's
confirmation and again after it, immediately before the broadcast; refuses a
name the indexer reports taken, and one no indexer vouches for unless
`--allow-unverified-wave-name` is given; its reveal spends the commit and the
commit's change, pays the fee at vout 1 (that reveal carries no mutable contract)
and returns change. If the indexer reports the name taken after the commit, it
pays nothing and prints how to reveal the commit without the fee (`pyrxd glyph
resume-mint <txid> --no-wave-registration-fee`); if that report was wrong and the
name has no registration, such a reveal registers the name without paying.
`resume-mint` takes the fee choice from its own command line
(`--wave-registration-fee`, `--wave-treasury ADDRESS` or
`--no-wave-registration-fee`), never from the pending record, which only
cross-checks it; no command pyrxd prints pays a treasury other than the published
one. `GlyphMinter` mints no WAVE claims.
`pay_registration_fee=False` (`--no-wave-registration-fee`) registers without
paying. The published treasury is a mainnet address; no testnet or regtest
treasury is published.

### 8.2 On-chain distinguishability

This is the part that matters for an indexer, and the honest summary is that the
envelope carries more type information than the chain does.

| Type | Distinguished on chain by | Classifier |
|---|---|---|
| FT | 75-byte script, `0xbd 0xd0` at offsets 25–26, FT epilogue at 63–75 | `is_ft_script` |
| NFT | 63-byte script starting `0xd8`, `0x75` at offset 37 | `is_nft_script` |
| dMint contract | parses as a V1 or V2 state+code layout | `DmintState.from_script` |
| MUT contract | 174-byte script, fixed 102-byte body | `MUTABLE_NFT_SCRIPT_RE` |
| commit (FT / NFT) | 75-byte script, `aa 20` prefix, byte 48 = `0x51` / `0x52` | `is_commit_{ft,nft}_script` |
| container-legacy (dead, pre-0.15.0) | 100-byte script, `0xd0`+36 then the 63-byte NFT body | `is_legacy_container_script` |
| CONTAINER | **not distinguishable** — byte-identical to an NFT by design (§7.5) | envelope only |
| DAT, BURN, ENCRYPTED, TIMELOCK, AUTHORITY, WAVE | **not distinguishable** — envelope markers only | envelope only |

`src/pyrxd/glyph/_inspect_core.py:1078-1250` is the dispatch order pyrxd uses — NFT, FT,
container-legacy, MUT, commit-NFT, commit-FT, in that order — and
`src/pyrxd/glyph/_inspect_core.py:1428-1492` is the envelope-side classification, which returns
the highest-specificity marker present.

(Both pointers were re-derived, not shifted. The previous pair named lines 210-322 and 325-369,
which land in `_is_exact_timelock_script`'s and `_ref_summary`'s docstrings — prose about a
64-hex-string preference and about ref counting, not either of the things this sentence claims.
The citation guard checks that a cited line is non-blank, which those were, so the pointers
resolved cleanly while naming the wrong code.)

An implementation classifying a *token* (rather than an output) MUST read the
envelope. An implementation classifying an *output* can only report the script
shapes above.

## 9. Ref semantics — what is enforced, and what is not

### 9.1 Consensus: induction and singleton uniqueness

Every ref appearing in an output script MUST also appear in some input of the same
transaction. Radiant rejects a violation with
`bad-txns-inputs-outputs-invalid-transaction-reference-operations`. Refs cannot be
created from nothing — only carried forward
(`src/pyrxd/glyph/script.py:68-81`).

A `0xd8` SINGLETON ref additionally may not appear in more than one unspent
output.

Two consequences a specification must state plainly:

- **Consensus enforces uniqueness, not provenance.** A node auto-inserts every
  input's own prevout into the input ref set. A script carrying
  `d8 <arbitrary outpoint>` therefore satisfies every ref rule while referring to
  a plain wallet UTXO that was never a Glyph mint. A consensus-valid singleton ref
  need not be a genuinely minted token. Anyone accepting "the advertised asset"
  MUST resolve the ref off-chain against a trusted indexer — checking the genesis
  outpoint, a real `gly` envelope, the agreed payload hash, and a minimum genesis
  confirmation depth. This is documented with its live-node reproduction in
  [covenant building blocks](../concepts/covenant-building-blocks.md), §3.
- **Nothing requires a token to survive.** Burning is permitted at consensus
  level; zero carrying outputs is legal.

### 9.2 What the FT epilogue actually enforces

Executing the FT lock of §7.2 as the spending input's scriptPubKey, with
`<sig> <pubkey>` supplied:

```
… P2PKH …                                        [true]
bd   OP_STATESEPARATOR                           (no stack effect)
d0 <ref:36>  OP_PUSHINPUTREF                     [true, ref]
de   OP_REFOUTPUTCOUNT_OUTPUTS   (pops ref)      [true, n_ref]
c0   OP_INPUTINDEX                               [true, n_ref, i]
e9   OP_CODESCRIPTBYTECODE_UTXO  (pops i)        [true, n_ref, codescript]
aa   OP_HASH256                                  [true, n_ref, csh]
76   OP_DUP                                      [true, n_ref, csh, csh]
e3   OP_CODESCRIPTHASHVALUESUM_UTXOS  (pops)     [true, n_ref, csh, sum_in]
78   OP_OVER                                     [true, n_ref, csh, sum_in, csh]
e4   OP_CODESCRIPTHASHVALUESUM_OUTPUTS (pops)    [true, n_ref, csh, sum_in, sum_out]
a2   OP_GREATERTHANOREQUAL                       [true, n_ref, csh, sum_in >= sum_out]
69   OP_VERIFY                                   [true, n_ref, csh]
e6   OP_CODESCRIPTHASHOUTPUTCOUNT_OUTPUTS (pops) [true, n_ref, n_csh]
9d   OP_NUMEQUALVERIFY                           [true]
```

Two rules, and exactly two:

1. **`sum_in ≥ sum_out`.** The total photons on outputs bearing this token's code
   script may not exceed the total on the inputs. Inflation is impossible;
   **burning is permitted.** This is `≥`, not `=` — opcode `0xa2` is
   `OP_GREATERTHANOREQUAL` (`src/pyrxd/constants.py:379`).
2. **`n_ref == n_csh`.** The number of outputs carrying the token's ref equals the
   number of outputs whose code script hashes to the FT code script. This is what
   prevents the ref being smuggled into an output of any other shape — including
   an arbitrary covenant — while spending an FT.

Because the code script hash covers `d0 <token_ref> || <12-byte epilogue>`, it is
per-token: two different tokens never share a sum.

### 9.3 What the NFT script enforces

Nothing beyond §9.1. The 63-byte script is `OP_PUSHINPUTREFSINGLETON <ref>
OP_DROP` followed by a bare P2PKH. There is no value check, no output-count check,
and no continuation check. "Exactly one NFT output must exist" is **not** a
property of this script; it is something a covenant can impose, and pyrxd's
soulbound and HTLC covenants do
([covenant building blocks](../concepts/covenant-building-blocks.md), §1).

### 9.4 What is not enforced anywhere

An implementer building on this specification MUST NOT present any of the
following as guarantees:

| Property | Reality |
|---|---|
| Royalties | Advisory only. See §11. |
| `policy.transferable = false` (soulbound) | Advisory metadata. An ordinary NFT script has no transfer restriction. A consensus-enforced version requires a purpose-built covenant (`src/pyrxd/glyph/soulbound_covenant.py`). |
| Container membership | The child's `in` field is a claim. Nothing on chain binds a token to a container, nothing stops a token naming a container it never touched, and nothing stops the same claim being made by any number of tokens. The strongest available check is that the container's ref also appears among the refs of the child's reveal outputs — see §7.5. A script-level link is not an option: consensus forbids it (§7.5.1). |
| `dmint.premine` matching the emitted supply | Nothing on chain reconciles them. pyrxd checks at build time; other producers need not. |
| `commit_outpoint` in the envelope | Self-declared; nothing verifies it. |
| Ref provenance | Consensus never checks that a ref was ever a Glyph mint. §9.1. |
| Token supply after a burn | Burning is legal, so "total supply" is an upper bound, not an invariant. |
| Creator signature covering the on-chain bytes | It covers pyrxd's decoded field set, not the received bytes. §10.3. |

## 10. Creator signature (OPTIONAL)

### 10.1 Algorithm

`src/pyrxd/glyph/creator.py:164-207`:

1. Build the envelope map with `creator` set to
   `{"pubkey": <hex>, "sig": "", "algo": <algo>}` — `sig` empty, `algo` always
   present.
2. `commit_hash = SHA256d(cbor_bytes_of_that_map)`.
3. `message = SHA256("glyph-v2-creator:" || commit_hash)` — 32 bytes.
4. `sig = ECDSA(private_key, message)`, low-S, DER-encoded, no further hashing.
5. Store the DER hex in `creator.sig`.

`creator.pubkey` MUST be a 33-byte compressed secp256k1 public key, hex-encoded
with an `02` or `03` prefix (`src/pyrxd/glyph/types.py:211-219`).

### 10.2 The canonicalisation rule

The signing encoder is `cbor2.dumps(d, canonical=True)`
(`src/pyrxd/glyph/creator.py:111`) — the **same** canonical form the on-chain
envelope is encoded with (`src/pyrxd/glyph/payload.py:72`). Signing and
publication therefore agree byte-for-byte for a pyrxd-minted token, which is
what makes such a signature verifiable from the chain at all.

To verify a pyrxd-produced creator signature, an interoperating implementation:

1. takes the metadata map **as published**;
2. sets `creator.sig` to the empty string **in place** — changing nothing else:
   not the other fields, not the map's key order, and not the remaining keys of
   the `creator` sub-map;
3. re-encodes and applies the §10.1 commit-hash and prefix steps to the result.

For a pyrxd-minted token the bytes produced by step 3 are canonical, because the
published bytes were.

An implementation MUST NOT rebuild the map in pyrxd's source-declaration order.
`to_cbor_dict` emits `p, name, desc, …` (`src/pyrxd/glyph/types.py:593-662`)
whereas the signed and published form is canonical `p, desc, name, …`; the two
differ for any token carrying more than one optional field, so reconstructing
declaration order yields a different message and a **false forgery verdict**.

The `creator` sub-map used for signing is derived from the same rule as the
published one (`src/pyrxd/glyph/types.py:221-227`): `sig` present with an empty
value, `algo` omitted when it equals the default. Measured: the signed key set
equals the published key set, so the only difference between the signed map and
the published map is the *value* of `sig`.

Third-party tokens are treated differently, deliberately. When pyrxd holds the
original bytes it rebuilds from those, non-canonically, preserving whatever key
order the writer used (`src/pyrxd/glyph/creator.py:114-161`). A writer that
signed its own insertion order still verifies: pyrxd does not re-canonicalise
another implementation's bytes and then report the mismatch as a forgery.

> **Changed after 0.23.0 — earlier revisions of this section stated the opposite
> rule.** Signing was previously non-canonical, over a hand-built three-key
> `creator` sub-map. That form could not survive publication: measured against
> the pre-change code, a single-field NFT verified and an NFT carrying a
> `description` did not, because the envelope was already published canonically
> while the signature was taken over declaration order. A signature produced by
> the older code does not verify under the current code. No conformance vector,
> pinned mainnet anchor, or checked-in fixture in this repository carries a
> creator signature, so no signature this project can point at was invalidated;
> a third party that implemented the older rule must update.

### 10.3 What the signature covers

For metadata decoded from chain, verification rebuilds the signing input from the
**original on-chain bytes**, not from the decoded object
(`src/pyrxd/glyph/creator.py:114-161`, called at `:261`). Only `creator.sig` is
blanked, in place. Metadata built in memory, with no source bytes, falls back to
the canonical encoding of the object. Measured behaviour:

- Adding an unknown top-level CBOR field to a signed payload **does** invalidate
  the signature: the field is in the bytes the verifier hashes, so the result is
  `(False, "signature mismatch")`.
- A signed payload whose `main.b` uses CBOR tag 64 verifies, because the verifier
  never re-encodes the decoded copy. The decoder does not model that tag, so the
  decoded object differs from the signed bytes, and the verifier says so (next
  paragraph).

A valid signature over the on-chain bytes does not by itself mean the creator
signed what pyrxd *displays*: the decoder normalises some fields (a wrong-typed
`loc`, tag-64 `main.b`). When the canonical form of the decoded object differs
from the signed bytes, `verify_creator_signature` returns `True` with a non-empty
reason saying the shown metadata is not byte-identical to what was signed
(`src/pyrxd/glyph/creator.py:285-291`). An implementation MUST NOT present such a
result as "the creator signed the metadata shown".

> **Changed after 0.23.0.** Earlier revisions of this section described a verifier
> that re-encoded the decoded object, so an unknown field did not invalidate a
> signature and the signature attested only to the field set pyrxd models. That
> verifier also reported honest tokens with a normalised field as forged.

## 11. Royalties are advisory

A royalty on an ordinary Glyph transfer is a social convention. Nothing in Radiant
consensus, and nothing in any script this specification defines, requires a
royalty output to exist. The evidence, checked rather than assumed
(`src/pyrxd/glyph/royalty.py:1-45`):

- Transfer outputs are P2PKH-gated. The FT epilogue constrains *how much of the
  token* may exist on the output side (§9.2); it says nothing about where **value**
  goes, so it cannot require a payment to anyone. The NFT script constrains
  nothing at all (§9.3).
- No covenant that ships in pyrxd references a royalty.
- Photonic Wallet — the default reference implementation — reaches the same
  structural conclusion. In `packages/lib/src/royaltyCovenant.ts` the NFT at rest
  lives in the ordinary `nftScript`; enforcement exists only once a holder
  *voluntarily* lists the token into a sale covenant, and that file's own "Honest
  scope" note records that the covenant cannot stop a malicious seller crafting a
  non-compliant listing, nor a holder gifting the token out of band.

A royalty **can** be made binding on a *buyer*, by locking the token into a
covenant that releases it only against required outputs. It **cannot** be made
binding on a *holder* who simply transfers, because the holder chooses the
transaction. pyrxd does not ship a listing covenant.

Arithmetic, for implementations that choose to honour a royalty
(`src/pyrxd/glyph/royalty.py:153-175`):

```
due = min(max(minimum, floor(sale_price * bps / 10_000)), sale_price)
```

with `bps` in `[0, 10000]`. The outer `min` caps the total at the sale price.
`minimum` is any integer `>= 0` the creator chose at mint, and the payment comes
from the funding inputs of whoever moves the token, so without the cap a declared
`minimum` could spend an unbounded amount of an honest wallet's RXD. Photonic has
no cap (§15). With `splits`, each recipient receives
`floor(due * split_bps / bps)` and the residue goes to the top-level `address`, so
`sum(payouts) == due` exactly. Payouts are plain 25-byte P2PKH outputs carrying no
ref — which is precisely what makes a royalty safe to attach to an FT transfer: a
ref-free output contributes nothing to any conservation sum, so the royalty comes
out of the transaction's RXD side, never out of the token side
(`src/pyrxd/glyph/royalty.py:245-254`).

`sale_price` is the consideration the seller receives. There is no royalty on a
gift: with `sale_price = 0` the cap makes `due = 0` whatever `minimum` says, so
pyrxd cannot express a flat per-transfer fee. A `minimum` raises the payment on a
sale toward the sale price, never past it.

Whether a builder pays at all follows `royalty.enforced` by default
(`src/pyrxd/glyph/ft.py:504-531`): with `pay_royalty=None` it pays only when
`enforced` is true, `pay_royalty=True` pays regardless, and `pay_royalty=False`
never pays.

## 12. Conformance requirements

Consolidated. Each entry cites the section that justifies it.

### 12.1 Producers

- MUST encode the envelope as a CBOR map with a `p` array (§4.3).
- MUST push `gly` before the CBOR body in the reveal scriptSig, and MUST select the
  push opcode by the length table in §4.1.
- MUST commit `SHA256d(cbor_bytes)` — excluding the marker — into the commit script
  (§4.6, §7.3).
- MUST set the commit script's ref-type byte to `0x52` for an NFT and `0x51`
  otherwise (§7.3).
- MUST embed `GlyphRef(commit_txid, commit_vout)` in the reveal's locking script
  (§5).
- MUST persist the exact CBOR bytes before broadcasting the commit (§6.1).
- MUST NOT exceed the size limits of §4.4.
- SHOULD encode canonically per RFC 8949 (§4.2).
- SHOULD wait for the commit to confirm before revealing (§6.3).
- SHOULD apply the protocol-marker combination rules of §8.1.
- MAY mint to a recipient other than the reveal signer (§6.3).

### 12.2 Decoders and indexers

- MUST hash received bytes, never a re-encoding, when checking a payload against a
  commit (§4.2).
- MUST NOT reject an envelope for non-canonical encoding (§4.2).
- MUST reject the inputs listed in §4.5.
- MUST unwrap CBOR tag 64 around `main.b` (§4.3).
- MUST walk scriptSig pushes to find the `gly` marker, supporting all four push
  opcodes, and MUST NOT assume a fixed offset (§4.1).
- MUST treat the ref extracted from the locking script as the token identity, and
  MUST resolve metadata from the transaction that spends the ref outpoint (§5).
- MUST walk scripts as an opcode stream when enumerating refs (§2.2).
- MUST sanitise attacker-controlled strings before display (§4.5).
- MUST NOT present the properties in §9.4 as guarantees.
- SHOULD ignore unknown envelope fields rather than fail.
- SHOULD resolve ref provenance against a trusted indexer before accepting a
  token as the advertised asset (§9.1).

### 12.3 Wallets accepting or moving tokens

- MUST filter to correctly-shaped token UTXOs before building a transfer. Feeding a
  plain P2PKH UTXO into an FT transfer produces a transaction that violates
  induction and is rejected (`src/pyrxd/glyph/script.py:68-81`).
- MUST size FT outputs from the unit count, because an FT output's value *is* its
  unit count (§7.2).
- MUST NOT take a transfer fee out of a token output — that burns units. Fees come
  from separate plain-RXD inputs.
- SHOULD honour a declared royalty when the transfer is a sale (§11), and MUST NOT
  describe doing so as enforcement.

## 13. Versioning

**Envelope version (`v`).** Absent means V1; `2` means V2. V2 adds `dmint`,
`creator`, `royalty`, `policy`, `rights`, `created`, and `commit_outpoint`.
Indexers use `v` to select a parser. A V1 dMint deploy MUST NOT carry a `v` field;
pyrxd refuses one at build time (`src/pyrxd/glyph/builder.py` `GlyphBuilder._prepare_dmint_v1_deploy`).

**dMint contract version.** V1 and V2 are distinguished structurally, not by a
version field: V1 has six state items followed by its 145-byte epilogue, which
opens with `0xbd` where V2's seventh state item (`daaMode`) would be; V2 has ten
(`src/pyrxd/glyph/dmint/chain.py` `DmintState._walk_v1`, `DmintState._walk_v2`).
The width of the target push is not a discriminator: both versions push it
minimally. Nor is anything in a mint scriptSig: the nonce's width is not, since
neither covenant checks it and V1 mints use both 4 and 8 bytes (§7.7).

**Relation to the pyrxd version.** This specification revision describes pyrxd
0.15.0. pyrxd is 0.x: the API and on-chain formats are **not yet stable**. Under
[the versioning and deprecation policy](../versioning-and-deprecation-policy.md),
"the Glyph CBOR envelope" is named explicitly as a wire format whose change is
**breaking-class**, so:

- A change to the envelope, to a locking-script template, or to ref derivation is
  breaking-class and MUST be called out in the CHANGELOG.
- A minor bump (`0.N → 0.N+1`) MAY carry such a change pre-1.0.
- A patch bump carries only backward-compatible fixes.
- At 1.0, breaking-class changes will require a major bump.

**What compatibility is promised today.** Tokens already on chain are permanent;
nothing in a pyrxd release can change bytes that are already mined. What a release
may change is what pyrxd *builds*. The mainnet-anchored golden tests listed in §17
are the mechanism that makes such a change loud: any drift in the FT, NFT, commit,
mutable, or dMint templates fails CI against real chain bytes.

## 14. Worked example

Anchored to the Radiant Glyph Protocol ("GLYPH") deployment on Radiant mainnet at
block 228604, whose CBOR body is checked into this repository as
`tests/fixtures/glyph_reveal_cbor.bin`. Every value below was produced by running
pyrxd against that fixture; none is illustrative.

**Transactions.**

```
commit: a443d9df469692306f7a2566536b19ed7909d8bf264f5a01f5a9b171c7c3878b
reveal: b965b32dba8628c339bc39a3369d0c46d645a77828aeb941904c77323bb99dd6
```

**Step 1 — the envelope.** `tests/fixtures/glyph_reveal_cbor.bin`, 65,569 bytes.
Its first 12 bytes are

```
b90006617082010466746963
```

`b9 0006` is a `map(6)` header using a 16-bit length; `61 70` is the text key `p`;
`82 01 04` is the array `[1, 4]` — FT + DMINT. Decoded top-level keys, in the order
they appear on chain:

```
p, ticker, name, desc, by, main
```

`ticker = "GLYPH"`, `name = "Glyph Protocol"`, `main.t = "image/png"`, and `main.b`
is CBOR tag 64 wrapping 65,430 bytes beginning `89504e470d0a1a0a` — a PNG. There
is no `v` key, so this is a V1 envelope. Note both non-canonicalities from §4.2 in
one artifact: the non-minimal `b9 0006` header and the unsorted key order.

**Step 2 — the payload hash.**

```
SHA256d(fixture) = 68d8f755ac95f399b3ea9d54978ebe20d71bfce50a2a8bc2771621de7c1af2ca
```

For contrast, the single SHA-256 is
`d22e1a8472bcb00f9cfba2c024879d30c852e46149919be58c5d7e091361355b` — it is not the
committed value. The commit uses `OP_HASH256`, which is the double hash.

**Step 3 — the commit output.** Deploy commit vout 0, the FT commit, owner PKH
`7d6c507735322c6bac9398317a65b4597072f0a6` — 75 bytes:

```
aa2068d8f755ac95f399b3ea9d54978ebe20d71bfce50a2a8bc2771621de7c1af2ca8803676c7988c0
c8c0c954807eda519d76a9147d6c507735322c6bac9398317a65b4597072f0a688ac
```

The payload hash at offset 2 is exactly the value from step 2 — this is the
commit → reveal linkage. Byte 48 is `0x51` (`OP_1`, NORMAL): an FT commit.

The same transaction's vout 33 is the NFT commit for the companion token, byte-identical
except the payload hash and byte 48 = `0x52`:

```
aa20ab4fed5bedc8864371751d6b8e04d2ac32c1495c25807a97c8537969626fcdcc8803676c7988c0
c8c0c954807eda529d76a9147d6c507735322c6bac9398317a65b4597072f0a688ac
```

Both are pinned at `tests/test_glyph_dmint.py:171-242`.

**Step 4 — the reveal scriptSig framing.** After `<sig> <pubkey>`, at offset 108 of
the live scriptSig:

```
03 67 6c 79        PUSH3 "gly"
4e 21 00 01 00     OP_PUSHDATA4, length 0x00010021 = 65569
<65569 bytes>      the CBOR body
```

Reproduced by `build_reveal_scriptsig_suffix(fixture)`, which yields 65,578 bytes
beginning `03676c794e21000100`. Pinned at `tests/test_glyph.py:523-541`.

**Step 5 — ref derivation.** The commit's FT commit output is
`a443d9df…878b:0`, so the token's genesis ref is that outpoint. In wire form:

```
GlyphRef(txid="a443d9df…878b", vout=0).to_bytes()
  = 8b87c3c771b1a9f5015a4f26bfd80979ed196b5366257a6f30929646dfd943a4 00000000
```

The txid is reversed; the vout is little-endian. This is the `tokenRef` that
appears in all 32 dMint contracts of the reveal, and in every FT output of the
token thereafter. The companion NFT commit at vout 33 gives
`…:33` → `8b87c3c7…43a4 21000000`, which is the singleton ref in the reveal's
public-facing NFT output.

**Step 6 — the resulting locking scripts.** Reveal vout 32 is the public-facing NFT
singleton for the companion token, of the shape
`d8 <commit:33 wire> 75 76a914 <pkh> 88ac`
([`docs/dmint-research-photonic-deploy.md`](../dmint-research-photonic-deploy.md), §3
vout table). Constructing that shape with the deploy PKH used above gives the
63-byte script

```
d88b87c3c771b1a9f5015a4f26bfd80979ed196b5366257a6f30929646dfd943a4210000007576a914
7d6c507735322c6bac9398317a65b4597072f0a688ac
```

The recipient PKH of the live vout 32 was not read from chain here, so treat the
final 25 bytes as constructed rather than observed; the first 38 are the ref
binding and are fixed by the commit outpoint.

The FT lock for any holding of the token is the 75-byte script

```
76a914<owner_pkh>88ac bd d08b87c3c771b1a9f5015a4f26bfd80979ed196b5366257a6f30929646
dfd943a400000000 dec0e9aa76e378e4a269e69d
```

Note the two encodings of the same outpoint side by side: `…43a4 21000000` (wire,
vout 33 little-endian) versus the contract id an explorer would print,
`a443d9df…878b` + `00000021`.

**Step 7 — the first dMint contract.** Reveal vout 0, 241 bytes, state portion:

```
04 00000000                              height = 0
d8 8b87c3c7…43a4 01000000                contractRef = commit:1
d0 8b87c3c7…43a4 00000000                tokenRef    = commit:0
03 689009                                max_height  = 625000
03 50c300                                reward      = 50000
08 74da40a70d74da00                      target      = 0x00da740da740da74
```

then the 145-byte code epilogue beginning `bd`. The full bytes are pinned at
`tests/test_dmint_v1_deploy.py` `TestV1GoldenVectorGlyphPattern._GLYPH_CONTRACT_0_HEX`.

**Verifying this yourself.** Every value above is reproducible from the repository:

```python
import cbor2
from pyrxd.glyph.payload import build_reveal_scriptsig_suffix, decode_payload
from pyrxd.glyph.script import build_commit_locking_script, hash_payload
from pyrxd.glyph.types import GlyphRef
from pyrxd.security.types import Hex20

raw = open("tests/fixtures/glyph_reveal_cbor.bin", "rb").read()
assert hash_payload(raw).hex() == (
    "68d8f755ac95f399b3ea9d54978ebe20d71bfce50a2a8bc2771621de7c1af2ca"
)
assert list(cbor2.loads(raw)) == ["p", "ticker", "name", "desc", "by", "main"]
assert cbor2.dumps(cbor2.loads(raw), canonical=True) != raw    # §4.2
assert build_reveal_scriptsig_suffix(raw)[:9].hex() == "03676c794e21000100"

owner = Hex20(bytes.fromhex("7d6c507735322c6bac9398317a65b4597072f0a6"))
commit = build_commit_locking_script(hash_payload(raw), owner, is_nft=False)
assert commit[48] == 0x51 and len(commit) == 75

ref = GlyphRef(txid="a443d9df469692306f7a2566536b19ed7909d8bf264f5a01f5a9b171c7c3878b", vout=0)
assert ref.to_bytes().hex().endswith("00000000")
```

## 15. Deliberate divergences from Photonic Wallet

Photonic Wallet is the reference TypeScript implementation and pyrxd's default
reference. It is not treated as infallible. Where pyrxd diverges, it does so
deliberately and for a stated reason; an interoperating implementation needs to
know which behaviour it will encounter.

**Photonic behaviour below is stated as of `becf41a`** and is a claim about that
commit, not a standing one. Photonic is actively maintained, so a row may
describe history rather than a live difference — the EPOCH/LWMA row already does.
The last three rows were reported upstream as H15, M27 and M26; when a fix lands,
mark the row rather than deleting it, because tokens written under the old
behaviour stay on chain and a reader still has to handle them.

| Area | Photonic | pyrxd | Reason |
|---|---|---|---|
| Envelope encoding | Producer-order CBOR (the mainnet fixture is non-canonical — §14) | RFC 8949 canonical | Determinism across source refactors and re-encoders (`src/pyrxd/glyph/payload.py:33-73`). Consumers on both sides must accept either (§4.2). |
| Royalty `minimum` with `splits` | Each split computed independently; `minimum` never consulted, so a royalty declaring `bps=100, minimum=50000` pays the minimum with one recipient and ignores it with two | Total computed once, then divided | Photonic's version can pay the creator less than the recorded terms (`src/pyrxd/glyph/royalty.py:76-81`). |
| Royalty total | `max(minimum, floor(sale_price * bps / 10_000))`, uncapped | Same, capped at `sale_price`; `sale_price = 0` pays nothing | `minimum` is unbounded and paid from the mover's inputs, so a royalty larger than the sale is refused as a spend (`src/pyrxd/glyph/royalty.py:153-175`). |
| Royalty residue | Flooring loss and any uncovered bps are dropped | Routed to the top-level address; `sum(payouts) == due` exactly | Same reason. |
| Royalty `enforced` flag | Returns *no* outputs when `enforced` is false, with no override — making an advisory royalty mean "never paid" | Pays iff `enforced` by default; `pay_royalty=True` pays an advisory royalty anyway, `pay_royalty=False` never pays | The default follows the creator's stated terms, and a caller can still choose to honour an advisory royalty (`src/pyrxd/glyph/royalty.py:88-109`). |
| `dmint.premine` consistency | No bounds or consistency checks at all | Deploy refused if the advertised premine ≠ the emitted premine | A mismatch is a permanently mis-reported supply and it is silent (`src/pyrxd/glyph/builder.py` `_assert_declared_dmint_matches`). |
| Mutable NFT script size | Documented as 175 bytes | 174 bytes | 174 is what the regex and the built script actually are (`src/pyrxd/glyph/script.py:1010-1011`). |
| V2 dMint Part A | Older shape prefixed `51 75` (`OP_1 OP_DROP`) | Opens directly at `c0 c8`, matching the post-2026-05-26 canonical redesign | Byte-matched to the current canonical source and validated by golden vector (`src/pyrxd/glyph/dmint/builders.py` `_PART_A`). |
| V2 dMint deploy target, BLAKE3/K12 | `dMintDiffToTarget`: `MAX_TARGET / difficulty` for every algorithm | The same, since 2026-09-23. Before then pyrxd deployed BLAKE3/K12 with `(2^256 - 1) // difficulty`, wider than the 8 bytes Part B2 reads as a number, so those contracts could never be minted | Part B1 compares the same 8-byte hash window whatever the hash opcode (`src/pyrxd/glyph/dmint/types.py` `target_for_difficulty`; the BLAKE3/K12 mainnet deploys rebuild byte for byte in `tests/test_dmint_deploy_bounds.py`). |
| V2 dMint numeric deploy parameters | `dMintScript` bounds none of `maxHeight`, `reward`, `targetTime`, `halfLife`, `epochLength` or schedule heights above, and `pushMinimal` emits any width (the Mint form's inputs carry min/max hints) | Refused: a number wider than 8 bytes, a reward above Radiant's money supply, a difficulty whose target is 0, and, in ASERT/LWMA/EPOCH, a target time above 0xFFFFFFFF s. FIXED and SCHEDULE only carry the target time as bytes, so there it is held only to pyrxd's 8-byte encoder limit. In-range bytes are identical | Past those bounds a deploy builds a number the covenant cannot read, a reward no transaction can pay, a target only an all-zero hash meets, or a target spacing no mint can meet (the retarget compares it with the gap between two timestamps, each below 2^31 in any mint the covenant accepts) (`src/pyrxd/glyph/dmint/types.py` `check_v2_numeric_bounds`, `DAA_MODES_READING_TARGET_TIME`). |
| V1 dMint `maxHeight` at deploy | `dMintScript` builds any `maxHeight`; mainnet has V1 contracts above 2^31 (`$BRO`: 696,969,000,000) | Refused above 2^31. Such contracts are still read and minted up to height 2^31 − 1, and the mint from there is refused | A V1 contract's height is a 4-byte field that every mint but the last rewrites as `NUM2BIN(height + 1, 4)`, which cannot encode 2^31, so above that `maxHeight` the contract stops at height 2^31 − 1 with mints left (`src/pyrxd/glyph/dmint/types.py` `MAX_V1_MAX_HEIGHT`, `check_dmint_v1_bounds`). |
| V2 EPOCH difficulty adjustment | Pre-fix bytecode overflows int64 and bricks the contract at a boundary mint | Divide-first with a 2^48 clamp on both sides of the multiply | Upstream fix (Radiant-Core/Photonic-Wallet#2), which pyrxd byte-matches (`src/pyrxd/glyph/dmint/builders.py` `_build_epoch_daa`). |
| V2 ASERT / LWMA difficulty adjustment (history) | Integer power-of-2 ASERT stepper (unrolled `OP_2MUL`/`OP_2DIV` after an earlier `OP_LSHIFT`/`OP_RSHIFT` shape that was wrong for the little-endian target); unity-gain LWMA `target × timeDelta / targetTime`, later floored at `timeDelta ≥ 0` (#2). Replaced upstream by the fractional, damped ASERT-v2 (`ed53cd41`, 2026-06-19) and LWMA-v2 (`c90e6506`, 2026-06-20). | Same as current Photonic for every NEW deploy (byte-matched at `becf41a7`, `_build_asert_daa_v2` / `_build_linear_daa_v2`). The retired builders are kept frozen (`_build_asert_daa_legacy`, `_build_linear_daa_legacy`, `_build_linear_daa_legacy_prefloor`) and `detect_contract_daa_bytecode` reads which generation a deployed contract bakes, so the mint builder recomputes the target with the matching formula. | pyrxd resynced on 2026-09-16 after three months on the retired formulas; a covenant's bytecode is immutable, so contracts deployed in between — including the mainnet LWMA deploy `dea3beb9…`, whose on-chain mint `e7b52f16…` the builder recreates byte-for-byte — must keep mining under the formula they bake (`tests/test_dmint_daa_v2_resync.py`). A contract matching no known generation is refused before the PoW grind. |
| WAVE name location | Bare label in `attrs.name`, domain in `attrs.domain`, qualified name at top-level `name`, plus `v: 2` and `type: "wave_name"` (`createWaveNameMetadata`, `packages/lib/src/wave.ts`). Its `validateWaveName` refuses a label under 3 characters (`packages/lib/src/wave.ts:32`) | The same fields since #728 (`attrs.expires` only when asked). The bytes equal those of mainnet claim `f644794b…`, which the public indexer resolves; that claim is canonical CBOR and was not encoded by Photonic's `cbor-x`, so this is a field-level match with Photonic, not a byte-level one (`tests/test_wave_claim_registers_with_the_indexer.py`). **Through 0.24.0 pyrxd put the qualified name in `attrs.name` and left top-level `name` empty.** RXinDexer's `validate_wave_name` refuses the `.`, so by its source no claim `build_wave_metadata` built from a qualified name was indexed; given a bare label (`"alice"`) it wrote `attrs.name = "alice"`, which registers `alice.rxd` (both checked by running the indexer's own code at `ca8a6a4e`, `tests/test_wave_fee_matches_the_pinned_indexer.py`; no pyrxd-built claim has been checked against a live indexer). Readers still accept that shape and report it verbatim. Every write door now holds a WAVE claim to one rule (`src/pyrxd/glyph/wave_rules.py`): a 3-63 character label of lowercase `a-z`, `0-9` and `-`, no leading or trailing `-`, `--` only after `xn--`, domain exactly `rxd`, a name in `attrs.name`, and no top-level or `app.data` name naming another claim. A top-level-only `name` (older pyrxd) is refused: RXinDexer's LIVE claim path skips it (`electrumx/server/wave_index.py:719-721`), and only a backfill of an empty index would register it. `allow_unregistrable_wave=True` on the reveal paths reveals a commit pyrxd ≤0.24.0 already broadcast; that claim registers only if the indexer's own rule accepts it (the dotted `alice.rxd` does not; a bare `ab` or `Alice` does, and owes the fee) | RXinDexer registers from `attrs.name` and rebuilds from the top-level name on a backfill; pyrxd's shape was checked against neither until #728. The label rule is the intersection of the WAVE protocol (Radiant-Core/WAVE-Protocol `ANNOUNCEMENT.md:65`, 3-63), Photonic, and RXinDexer (whose own minimum, 1, is the outlier). Photonic always writes `attrs.expires` (now + 2 years); pyrxd writes it only when given, since RXinDexer takes the term from the block time. |
| Delegate base parsing | `parseDelegateBaseScript` matches `/^((d1[0-9a-f]{72}75)+).*/`; the trailing `.*` ignores everything after the ref run, so an authority-gated NFT parses as a base authorising the very authority it is gated on | Walks the opcode stream and refuses a tail that CARRIES a ref (`0xd0`/`0xd8`) | A gated item opens with the same `OP_REQUIREINPUTREF <ref> OP_DROP` pair, so under the regex it is byte-indistinguishable from a genuine base — a provenance forgery, reported as **H15**. A real base holds no token, so refusing a pushed ref costs honest callers nothing, and unlike a pinned P2PKH tail it does not refuse bases paying to other script shapes. An opcode walk rather than a regex so a `0xd0` byte inside pushdata cannot be misread (`src/pyrxd/glyph/script.py:731-748`, `:1114-1144`). |
| Burn proof verification | `validateBurn` checks the proof's shape and that the ref is ABSENT from the transaction's outputs | `verify_burn` additionally REQUIRES the spent output scripts, and checks one of them carried the ref under `0xd0`/`0xd8` | Absence from the outputs is a condition every unrelated transaction on the chain satisfies, so the weaker check calls a transaction that never held the token a valid burn of it — reported as **M27**. pyrxd makes the spent scripts a required argument rather than an optional one, so there is no call shape that reaches the weak answer (`src/pyrxd/glyph/burn.py:392-396`). |
| `by` authority claims | `verifyAuthorityChain` compares the token's `by` field against a candidate authority's ref and reports success on a match; a `hasPermission` helper reads the same `attrs` | `verify_authority_claim` takes relationship VERDICTS, not metadata; pyrxd ships no `has_permission` | `by` is operator-supplied CBOR that anyone can write, so ref-equality distinguishes "claims X" from nothing at all — a forger copying a real issuer's ref passes it. Whether the claim was AUTHORISED is answerable only from the reveal transaction's refs or a resolved delegate burn. Reported as **M26**; the same reasoning removes `has_permission`, which read permissions off the unauthenticated claim (`src/pyrxd/glyph/authority.py:338-341`). |

## 16. Underspecified and implementation-defined

Recorded rather than invented. An implementation that needs one of these settled
should treat the current pyrxd behaviour as observed fact, not as a rule.

### 16.1 Envelope round-tripping is lossy

`decode_payload` builds a fixed-field object, so any key it does not know is
dropped. Measured: an unknown top-level key does not survive a decode. Combined
with the tag-64 media asymmetry (§10.3), **decode-then-encode is not an identity**
and MUST NOT be used to verify a payload against a commit hash.

`in` and `by` were part of this loss until 0.15.0 — observable on the reference
mainnet token, whose `by` refs (CBOR tag 64-wrapped) had no representation in
pyrxd's metadata type. Both now decode
(`GlyphMetadata.container_refs` / `.author_refs`) and re-encode as raw byte
strings. That last asymmetry is deliberate and matches how pyrxd already handles
`main.b`: it decodes tag 64 and emits untagged, so a tag-64 producer's payload
still does not round-trip byte-for-byte.

### 16.2 Container membership carries no on-chain guarantee

Settled since 0.15.0, and recorded here because the shape of what is *not*
specified matters: a container is a plain NFT (§7.5), membership is the child's
`in` claim, and the only check available to a reader is the output-ref
intersection of §7.5. What remains genuinely unspecified is what a reader should
do with a token whose `in` names a container that has since been burned, and
whether a container may be a member of another container (nothing forbids it;
nothing implements it either).

### 16.3 A second, incompatible envelope shape for ENCRYPTED / TIMELOCK

`EncryptedContentStub.to_dict()` (`src/pyrxd/glyph/encrypted_content.py`) produces
`{p, type, name, main, crypto}` where `main` is
`{type, hash, enc, size, chunks, scheme}` — a completely different shape from the
`{t, b}` media map of §4.3 — and adds a top-level `crypto` object. **The
relationship between the two `main` shapes is still unspecified**, which is what
keeps this entry open.

What has changed since this entry was written is the reachability, in both
directions, and unevenly:

- **Encoding.** `GlyphMetadata` carries the shape in `encrypted_main` and `crypto`,
  and `to_cbor_dict()` emits both, so the canonical-encoding rule of §4.2 now does
  apply to it — `pyrxd.glyph.timelock.build_timelock_mint` produces such an
  envelope and `GlyphClient.mint_timelocked_nft` / `pyrxd glyph timelock-mint` mint
  it. The emitted dict is asserted equal to `EncryptedContentStub.to_dict()` and to
  Photonic's own block-mode vector in
  `tests/test_glyph_timelock_write_side_is_reachable.py`.
- **Decoding.** `decode_payload` reads `crypto.timelock` and nothing else from the
  `crypto` object; `main` in the encrypted shape still has no `t`/`b` keys, so it
  still decodes to `main = None`. This asymmetry is deliberate rather than an
  oversight — the per-recipient wraps in `crypto.recipients` are key material, and
  surfacing them through the inspect path is not something to do incidentally — but
  it does mean `decode(encode(x)) != x` for an encrypted envelope. A caller that
  needs the exact bytes a token arrived as reads `GlyphMetadata.source_cbor`.

### 16.4 Commit script ref-type byte (validated since 0.25.0)

`COMMIT_SCRIPT_RE` (`src/pyrxd/glyph/script.py:164`) accepts only `0x51` (`OP_1`,
an FT commit) or `0x52` (`OP_2`, an NFT commit) at the ref-type position. Before
0.25.0 it matched any byte there, so a script with, say, `0x53` classified as a
commit while describing a ref type Radiant does not define. Such a script is now
not a commit to pyrxd: `is_commit_script` returns `False` for it, and the commit
field extractors raise `ValidationError`.

### 16.5 Carrier values

No consensus rule fixes the photon value of a commit, contract, or NFT carrier
output. Radiant-Core has no dust threshold — `GetDustThreshold` returns 1 and
`IsDust` is `nValue <= 0` — so any output worth at least one photon is standard
(`src/pyrxd/glyph/builder.py` `_validate_premine`, citing `src/policy/policy.cpp:19-25` at
`v3.1.2`). The 1-photon value on dMint contract outputs is pinned by the
**covenant** (`OP_OUTPUTVALUE OP_1 OP_NUMEQUALVERIFY`,
`src/pyrxd/glyph/dmint/builders.py` `_build_part_c`), not by the chain. The 546-photon floors
in pyrxd are wallet policy, not chain rules, and are labelled as such at
`src/pyrxd/glyph/ft.py:112`.

### 16.6 Envelope placement on multi-input reveals

The commit covenant only constrains the input that spends it. Whether an envelope
on some *other* input is meaningful is unspecified; pyrxd's scanner will find and
use it (`src/pyrxd/glyph/scanner.py:537-548`), which is lenient rather than
normative.

## 17. Provenance of the claims in this document

Every script template here is pinned byte-for-byte against a real mainnet
transaction in CI. The anchors:

| Artifact | Anchor transaction | Test |
|---|---|---|
| FT lock (75 B) | `ac7f1f70…0ae4` vout 0 (RBG transfer) | `tests/test_dmint_module.py:636+` |
| NFT lock (63 B) | `27390efa…be7e` vout 0 | `tests/test_glyph.py:130-196` |
| Commit script, both variants (75 B) | `a443d9df…878b` vouts 0 and 33 | `tests/test_glyph_dmint.py:171-242` |
| CBOR envelope + reveal framing (65,569 B) | `b965b32d…9dd6` vin 0 | `tests/test_glyph.py:452-541` |
| dMint V1 contract (241 B) | `b965b32d…9dd6` vout 0 | `tests/test_dmint_v1_deploy.py` `TestV1GoldenVectorGlyphPattern` |
| dMint V1 mint reward output (75 B) | `146a4d68…f3c` vout 1 | `tests/test_dmint_v1_mint.py` `TestBuildDmintV1FtOutputScript` |
| dMint V2 contract, FIXED (380 B) | `95335028…bb16fb09` vout 0 | `tests/test_dmint_v2_mainnet_golden.py:23-68` |
| Mutable NFT body (102 B) | Photonic `parseMutableScript` reference | `tests/test_glyph_v2.py:112-121` |
| Container lock (63 B) + `in` envelope | frozen goldfile | `tests/test_golden_vectors.py`, `TestFrozenContainerVectors` |
| Canonical CBOR determinism | frozen goldfile | `tests/test_golden_vectors.py:41-150` |
| Envelope push framing across boundaries | property-based | `tests/test_glyph_cbor_roundtrip.py:400-420` |
| Genesis ref = commit outpoint | round-trip through the built reveal | `tests/cli/test_glyph_cmds.py`, `tests/test_glyph_mint_facade.py:628-634` |

Measurements stated in this document that are **not** covered by an existing test —
the non-canonicality of the mainnet fixture (§4.2, §14) and the signature's
indifference to unknown fields (§10.3) — were produced by running pyrxd against the
checked-in fixture and builders while writing this specification. They are
reproducible from the snippets given, but they are not yet regression-locked in CI.

§10.2 was on that list, and it is the reason the list is worth taking seriously: the
section went stale, in the direction that breaks an interoperating implementation, and
nothing failed. It is now regression-locked by
`tests/test_spec_10_2_recipe_verifies_a_creator_signature.py`, which does not read the
prose — it EXECUTES the recipe §10.2 gives and asserts a second implementer verifies an
honest token, and separately that the reconstruction §10.2 forbids really does fail.

### 17.1 Consensus behaviour verified on a node

The CONTAINER claims of §7.5 are not derived from reading Radiant-Core; they were
put to a **Radiant Core v3.1.1 regtest node** and the reject reasons recorded.
`tests/test_container_regtest_e2e.py` (opt-in: `RADIANT_REGTEST=1 pytest -m
integration`) reproduces every row.

| Transaction | Result | Node's reason |
|---|---|---|
| Container + member reveal: spend the container UTXO, output `[child NFT, container re-created]` | **accepted** | — |
| Container transferred with `build_nft_transfer_tx` | **accepted** | — |
| Output carrying `0xd0 <child_ref>` **and** a sibling output re-creating the child as `0xd8 <child_ref>` | rejected | `bad-txns-inputs-outputs-invalid-transaction-reference-operations` |
| Same, with the child **not** re-created (the child NFT is consumed) | **accepted** — which is the hazard | — |
| Any spend of the resulting 100-byte output | rejected | `mandatory-script-verify-flag-failed (Script failed an OP_EQUALVERIFY operation)` |
| Re-minting the consumed child as `0xd8 <child_ref>` from that output | rejected | `bad-txns-inputs-outputs-invalid-transaction-reference-operations` |
| Container naming an **FT** ref, with the FT kept alive in a sibling output | rejected | `mandatory-script-verify-flag-failed (Script failed an OP_NUMEQUALVERIFY operation)` |
| A token claiming `in` for a container it never spent | **accepted** — membership is advisory (§9.4) | — |

## See also

- [Glossary](../concepts/glossary.md) — term definitions
- [Understanding Glyph structures and terminology](../concepts/glyph-structures-and-terminology.md)
- [Radiant FTs are on-chain](../concepts/radiant-fts-are-on-chain.md)
- [Covenant building blocks](../concepts/covenant-building-blocks.md) — what covenants can and cannot enforce
- [V1 dMint deploys](../concepts/dmint-v1-deploy.md) and [V1 dMint mint mechanics](../concepts/v1-mint-mechanics.md)
- [Versioning and deprecation policy](../versioning-and-deprecation-policy.md)
- [`conformance/README.md`](https://github.com/MudwoodLabs/pyrxd/blob/main/conformance/README.md) — the machine-readable vector suites
