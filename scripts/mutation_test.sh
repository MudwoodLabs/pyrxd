#!/usr/bin/env bash
# Mutation-test the consensus-critical and value-moving modules with cosmic-ray.
#
# Usage:
#   scripts/mutation_test.sh                # default: spv (the original scope)
#   scripts/mutation_test.sh script         # script/ primitives
#   scripts/mutation_test.sh transaction    # transaction/ serialization, inputs, outputs
#   scripts/mutation_test.sh txpreimage     # the FORKID sighash preimage (sharded in CI)
#   scripts/mutation_test.sh dmint          # glyph/dmint/builders.py — the covenant builders (sharded in CI)
#   scripts/mutation_test.sh dmintchain     # glyph/dmint/chain.py — state re-derivation parse
#   scripts/mutation_test.sh dmintminer     # glyph/dmint/types.py + miner.py (sharded in CI)
#   scripts/mutation_test.sh fee            # fee_sizing.py — the one fee-sizing rule
#   scripts/mutation_test.sh wallet         # wallet.py — the flat-key send/sweep builders
#   scripts/mutation_test.sh hdwallet       # hd/wallet.py — the BIP32/44 send/sweep builders
#   scripts/mutation_test.sh glyph          # glyph/ft.py + glyph/builder.py — token builders
#   scripts/mutation_test.sh mint           # glyph/mint.py + transfer.py + client.py — the mint/move facade
#   scripts/mutation_test.sh glyphscript    # glyph/script.py + glyph/payload.py — token script + CBOR bytes
#   scripts/mutation_test.sh verdicts       # the verification modules — authority, burn and relationship verdicts
#   scripts/mutation_test.sh mutchain       # the mutable-chain walk and its discovery from the chain
#   scripts/mutation_test.sh waveverdicts   # WAVE identity and HashMark anchor verdicts
#   scripts/mutation_test.sh markblock      # verifying a mark's block — Radiant header PoW, checkpoints, the verifier, the header cache and `pyrxd headers sync`
#   scripts/mutation_test.sh btcleg        # the BTC HTLC leg — taproot refund/claim leafs, payment parse, key handling
#   scripts/mutation_test.sh covenants     # consensus-enforced covenant bytes — the Gravity covenant, soulbound
#   scripts/mutation_test.sh htlccovenant  # gravity/htlc_covenant.py — the HTLC covenant bytes (sharded in CI)
#   scripts/mutation_test.sh radiantleg    # gravity/radiant_leg.py — the Radiant HTLC leg (sharded in CI)
#   scripts/mutation_test.sh fundingspv    # gravity/funding_spv.py — the swap taker gate (sharded in CI)
#   scripts/mutation_test.sh rswpcovenant  # swap/rswp/covenant.py — the RSWP covenant bytes (sharded in CI)
#   scripts/mutation_test.sh gravitycore   # gravity/transactions.py — the Gravity transaction builders (sharded in CI)
#   scripts/mutation_test.sh gravitystate  # the Gravity swap state and trade
#   scripts/mutation_test.sh gravitymaker  # maker, fee policy, finality
#   scripts/mutation_test.sh gravitylegs   # reorg cost, the counter-chain legs, receive, ref authenticity, codehash
#   scripts/mutation_test.sh cryptoprim    # crypto primitives — AEAD, KEM, AES-CBC, curve
#   scripts/mutation_test.sh cryptokeys    # keys.py — signing and key handling
#   scripts/mutation_test.sh cryptosec     # secret handling — RNG, reveal, validated types, unit tags
#   scripts/mutation_test.sh cryptoutils   # utils.py — DER encode/decode, address/WIF decode, script numbers (sharded in CI)
#   scripts/mutation_test.sh cryptohash    # hash.py — incl. the pure-Python RIPEMD160/SHA-512/256 (sharded in CI)
#   scripts/mutation_test.sh glyphverify   # creator signatures, credential binding, royalties
#   scripts/mutation_test.sh glyphscan     # glyph scanner, spentness cross-check and glyph types
#   scripts/mutation_test.sh glyphinspector # glyph inspector, WAVE parsing, confusables
#   scripts/mutation_test.sh waverules     # WAVE name rules
#   scripts/mutation_test.sh inspectcore   # glyph/_inspect_core.py — the classification core (sharded in CI)
#   scripts/mutation_test.sh glyphlock     # timelocked glyph content — reveal tx, encryption envelope, fee sizing
#   scripts/mutation_test.sh wire          # wire encodings and proofs — compactsize, merkle path, consensus walk, message
#   scripts/mutation_test.sh hashmark      # script/hashmark.py — the HashMark encoder/decoder
#   scripts/mutation_test.sh wiretx        # hashmark_tx.py + swap/rswp/wire.py
#   scripts/mutation_test.sh hdseed        # BIP39 mnemonics, BIP44 paths, and account discovery
#   scripts/mutation_test.sh feecore       # the fee models beneath fee_sizing
#   scripts/mutation_test.sh walletcore    # consensus constants and the partial/resolve swap halves
#   scripts/mutation_test.sh markcli       # cli/hashmark_cmds.py — what `pyrxd mark`/`verify` print
#   scripts/mutation_test.sh inspectcli    # cli/glyph_inspect.py — what `pyrxd glyph inspect` prints (sharded in CI)
#   scripts/mutation_test.sh swap           # gravity/htlc_spend.py + swap/rswp/orders.py
#   scripts/mutation_test.sh coordinator    # gravity/swap_coordinator.py — the swap state machine
#   scripts/mutation_test.sh network        # network/ — RPC/ElectrumX response parsing + failover
#   scripts/mutation_test.sh consensus      # the original four groups (seven since the 2026-09-29 split)
#   scripts/mutation_test.sh value          # every value-moving group (VALUE_GROUPS)
#   scripts/mutation_test.sh all            # every group, sequentially (many hours)
#
# Scope by group (why these files — the verification/byte-exact arithmetic):
#   spv          pow.py (PoW/difficulty), merkle.py (proof), chain.py (header-chain link +
#                nBits pin), payment.py (output parse). The parser modules proof.py/witness.py
#                are intentionally excluded: covered by the fuzz harness
#                (tests/test_fuzz_spv_parsers.py) and ~30x slower per mutant.
#   script       script.py (push parse/encode), timelock.py (CLTV/CSV), type.py (P2PKH &c.
#                lock/unlock builders). __init__/unlocking_template are trivial re-exports.
#   transaction  serialization, txid, input/output wire parse, and the Radiant FORKID
#                sighash preimage (transaction_preimage.py) — the fund-loss surface.
#   dmint        builders.py (covenant script bytes), chain.py (state re-derivation parse),
#                types.py (params validation/CBOR), miner.py (DAA target arithmetic + mint
#                tx/preimage construction).
#
# The value-moving groups below were added because every guard audited in 2026-08 that shipped
# correct with nothing able to detect its removal sat in a module mutation testing had never
# touched. Consensus-critical byte arithmetic was covered; the code that decides *how much* moves
# and *to whom* was not.
#
#   fee          fee_sizing.py — the single implementation of "how many photons must this tx pay".
#                Radiant has neither RBF nor CPFP, so an under-sized fee strands the inputs for
#                8 hours; this rule previously existed as three drifting copies.
#   wallet       wallet.py — the flat-key send/send-max/sweep builders: input selection, change,
#                and the two-pass trial/final fee sizing.
#   hdwallet     hd/wallet.py — the same builders over BIP32/44 derivation, plus gap-limit
#                discovery and the change/receive chain split.
#   glyph        glyph/ft.py + glyph/builder.py — FT/NFT transfer and mint builders. ft.py is the
#                module the 0.15.0 whole-balance-send fund-safety bug lived in.
#   mint         glyph/mint.py (the two-phase commit/reveal — the commit output is a hashlock with
#                no owner-only spend path, so a defect here strands value rather than losing a
#                transaction), glyph/transfer.py (the FT/NFT transfer path and its fee guards) and
#                glyph/client.py (the facade both go through). Added after 0.19.0, where the
#                26 RXD fee-ceiling burn and a commit-stranding facade default both lived in
#                modules mutation testing had never touched — the same reason the value groups
#                exist at all. See docs/solutions/logic-errors/glyph-mint-fee-ceiling-*.md.
#   glyphscript  glyph/script.py (the locking scripts every token is held under) and
#                glyph/payload.py (the CBOR a Glyph carries). Distinct from the `script` group,
#                which is the Bitcoin script PRIMITIVES. These bytes are an interop surface: they
#                must match what Photonic's indexer and the network expect, and a mutation that
#                changes them CONSISTENTLY on both the write and read side is invisible to a
#                round-trip test — only frozen-byte vectors can see it. `build_ft_locking_script`
#                in particular is compared against real bytes in exactly one place
#                (test_dmint_premine_regtest_e2e.py), which is integration-marked and therefore
#                excluded from every mutation run by `-m 'not integration'`.
#   swap         gravity/htlc_spend.py (hashlock claim + CSV refund spends) and
#                swap/rswp/orders.py (the on-chain orderbook wire format).
#   coordinator  gravity/swap_coordinator.py — the cross-chain HTLC state machine that decides
#                when it is safe to claim, refund, or abort.
#   network      network/ — every remote response this SDK trusts: RPC/ElectrumX parsing,
#                endpoint failover, TLS pinning, confirmation counting. A hostile or buggy server
#                is a trust boundary, so a deleted guard here is a fund-safety issue.
#
# Mechanism: cosmic-ray mutates src/pyrxd/<path>.py IN PLACE (the editable install picks it up),
# runs the module-targeted tests, then we restore the file via git. A trap restores exactly the
# files the requested groups touch, on any exit. Do NOT run concurrent git ops on src/pyrxd while
# this runs — prefer running the whole thing in a detached worktree (see
# docs/how-to/mutation-testing.md).
#
# Env:
#   MUTATION_SESSION_DIR   keep cosmic-ray session .sqlite files here (default: mktemp, deleted
#                          on exit). Set it to triage survivors afterwards with cr-report/cr-html.
#   MUTATION_REPORT_DIR    where the per-group Markdown survivor lists are written
#                          (default: .mutation-reports/ in the repo root, gitignored).
#   MUTATION_MIN_KILL_PCT  opt-in gate: fail if total kill rate is below this percentage.
#   MUTATION_SHARD         1-based shard index for a group listed in group_shards; that job then
#                          runs every N-th mutant only. Unset: the whole group. CI sets it.
#   MUTATION_MEM_LIMIT_MB  address-space cap for the baseline and every mutant's test run
#                          (default 4096; 0 = no cap). See "Memory cap" below.
set -uo pipefail

# Two steps, not one: `cd "$(git rev-parse --show-toplevel)"` outside a repo has the
# substitution fail, but the command substitution still expands to the EMPTY string, and
# `cd ""` succeeds (returns 0, no-op) rather than erroring — so the guard never fired.
root="$(git rev-parse --show-toplevel)" || { echo "not in a git repo"; exit 1; }
cd "$root" || { echo "cannot cd to repo root: $root"; exit 1; }

PYTEST="$(command -v pytest || true)"
if [ -z "$PYTEST" ]; then echo "pytest not found — run inside the project venv (poetry run task mutate)"; exit 1; fi
if ! command -v cosmic-ray >/dev/null 2>&1; then echo "cosmic-ray not installed — poetry install --with dev"; exit 1; fi

# Shared fast test files that hold the long-tail assertions for core primitives.
GAPS="tests/test_coverage_gaps.py tests/test_coverage_gaps2.py tests/test_coverage_gaps3.py tests/test_coverage_gaps4.py tests/test_coverage_gaps5.py tests/test_coverage_gaps6.py tests/test_coverage_gaps7.py tests/test_coverage_gaps8.py"

group_files() {
  case "$1" in
    spv)         echo "spv/pow spv/merkle spv/chain spv/payment" ;;
    script)      echo "script/script script/timelock script/type" ;;
    # `transaction` and `dmint` were each ONE group until 2026-09-29. Scheduled run 36558376548
    # ran every group: `dmint` was cancelled at the 330-minute job timeout with only
    # glyph/dmint/builders scored (13,165 s), and `transaction` finished 11 minutes under it.
    # Split by module, and sharded where one module is close to a job on its own; each child keeps
    # its parent's test list, marker and timeout (tests/test_mutation_groups_are_wired.py pins
    # it). docs/how-to/mutation-testing.md has the per-job minutes.
    transaction) echo "transaction/transaction transaction/transaction_input transaction/transaction_output" ;;
    txpreimage)  echo "transaction/transaction_preimage" ;;
    dmint)       echo "glyph/dmint/builders" ;;
    dmintchain)  echo "glyph/dmint/chain" ;;
    dmintminer)  echo "glyph/dmint/types glyph/dmint/miner" ;;
    fee)         echo "fee_sizing" ;;
    wallet)      echo "wallet" ;;
    hdwallet)    echo "hd/wallet" ;;
    glyph)       echo "glyph/ft glyph/builder" ;;
    mint)        echo "glyph/mint glyph/transfer glyph/client" ;;
    glyphscript) echo "glyph/script glyph/payload" ;;
    # `verdicts`, `glyphverify` and `wire` were each ONE group until 2026-09-29, when run 36521398529
    # cancelled all three at the 330-minute job timeout with no score. They are split by module,
    # using that run's per-module seconds (and cosmic-ray init counts for the modules it never
    # reached); every split keeps its parent's full test list, so no module is tested by less
    # than before. docs/how-to/mutation-testing.md has the arithmetic.
    verdicts)    echo "glyph/authority glyph/burn glyph/relationships" ;;
    mutchain)    echo "glyph/mutable_chain glyph/mutable_chain_discovery" ;;
    waveverdicts) echo "glyph/wave_identity glyph/mark_anchor" ;;
    markblock)   echo "spv/radiant spv/radiant_checkpoints spv/asert glyph/mark_block glyph/header_cache cli/headers_cmds cli/header_store" ;;
    btcleg)      echo "btc_wallet/taproot btc_wallet/htlc_leg btc_wallet/payment btc_wallet/keys btc_wallet/chains btc_wallet/validate btc_wallet/disposition" ;;
    # `covenants`, `gravitycore` and `cryptoprim` were each ONE group until 2026-09-29, when
    # scheduled run 36558376548 cancelled all three at the 330-minute job timeout, having scored 2
    # of 5, 3 of 12 and 5 of 11 modules. Split the same way as `transaction` and `dmint` above.
    covenants)   echo "gravity/covenant glyph/soulbound_covenant" ;;
    htlccovenant) echo "gravity/htlc_covenant" ;;
    radiantleg)  echo "gravity/radiant_leg gravity/covenant_selection" ;;
    # The taker gate (#809) went into `radiantleg` beside radiant_leg, with its test file added to all
    # four `covenants` lists; that put `radiantleg` at an ESTIMATED 317-379 minutes against the
    # 330-minute timeout. It is its own group now, with a test list of its own.
    fundingspv)  echo "gravity/funding_spv" ;;
    rswpcovenant) echo "swap/rswp/covenant" ;;
    gravitycore) echo "gravity/transactions" ;;
    gravitystate) echo "gravity/swap_state gravity/trade" ;;
    gravitymaker) echo "gravity/maker gravity/fee_policy gravity/finality" ;;
    gravitylegs) echo "gravity/reorg_cost gravity/eth_leg gravity/counter_chain_leg gravity/receive gravity/ref_authenticity gravity/codehash gravity/eth_counter_disposition" ;;
    # utils.py added 2026-09-13: PR #669 moved the DER framing (serialize_ecdsa_der,
    # deserialize_ecdsa_der — the consensus-strict DER parser every signature now goes
    # through) out of keys.py and INTO utils.py, along with decode_address, decode_wif,
    # encode_script_num/decode_script_num and encode_pushdata. It had been carrying an
    # "exempt — trivial helpers" backlog entry that PR made false; it belongs beside `keys`.
    # Both were in this group until the 2026-09-29 split; they are now `cryptokeys` and
    # `cryptoutils`, below, with this group's test list.
    cryptoprim)  echo "crypto/aead crypto/kem aes_cbc curve" ;;
    cryptokeys)  echo "keys" ;;
    # security/units is NewType tags only: cosmic-ray finds 0 mutants in it, and
    # scripts/mutation_shard.py refuses an empty session, so it must stay in an UNSHARDED group.
    cryptosec)   echo "security/rng security/reveal security/types security/units" ;;
    cryptoutils) echo "utils" ;;
    cryptohash)  echo "hash" ;;
    glyphverify) echo "glyph/creator glyph/credential_binding glyph/royalty" ;;
    glyphscan)   echo "glyph/scanner glyph/spentness glyph/types" ;;
    glyphinspector) echo "glyph/inspector glyph/wave glyph/confusables" ;;
    waverules)   echo "glyph/wave_rules" ;;
    # 2,334 mutants: too many for one job on its own, so it is also SHARDED — see group_shards.
    inspectcore) echo "glyph/_inspect_core" ;;
    glyphlock)   echo "glyph/timelock glyph/timelock_reveal_tx glyph/encrypted_content glyph/fees glyph/dmint/estimate" ;;
    wire)        echo "compactsize merkle_path script/consensus script/message" ;;
    hashmark)    echo "script/hashmark" ;;
    wiretx)      echo "hashmark_tx swap/rswp/wire" ;;
    hdseed)      echo "hd/bip39 hd/bip44 hd/discovery" ;;
    feecore)     echo "fee_model fee_models/satoshis_per_kilobyte" ;;
    walletcore)  echo "constants swap/partial swap/resolve" ;;
    swap)        echo "gravity/htlc_spend swap/rswp/orders" ;;
    coordinator) echo "gravity/swap_coordinator" ;;
    network)     echo "network/bitcoin network/electrumx network/failover network/confirm security/json_guards network/tls_pin network/registry network/source_identity network/rxindexer network/chaintracker network/redaction network/quorum_depth" ;;
    keys)        echo "security/errors security/secrets base58 hd/bip32 hd/descriptor gravity/watch/cli_secrets" ;;
    # The EVM counter leg. Added 2026-08-27 after a six-reviewer panel found that essentially every
    # defect of that review lived in these 3,593 lines — and that they had ZERO mutation coverage,
    # because the group list never grew when the ETH leg was added. Cosmic-ray does mechanically
    # what that panel did by hand: plant a defect, see whether any test notices. Every "test that
    # passes for the wrong reason" it found is a surviving mutant this group would have listed.
    ethleg)      echo "eth_wallet/htlc_leg eth_wallet/erc20_leg eth_wallet/multi_rpc eth_wallet/erc20 eth_wallet/tokens eth_wallet/chains eth_wallet/rpc eth_wallet/locator eth_wallet/keys eth_wallet/private_submit eth_wallet/secret eth_wallet/events eth_wallet/disposition" ;;
    # The cross-clock timelock arithmetic. Separate group because it is pure computation with a
    # fast, dense test set, and because two off-by-ones shipped here inside one week.
    ethtimelock) echo "gravity/eth_rxd_timelock" ;;
    # The two CLI modules that PRINT verdicts, mutated despite the cli/ rule in
    # tests/test_every_module_is_mutation_tested_or_on_the_backlog.py (Click wiring is out of
    # scope there). These are not plumbing: `pyrxd mark`/`verify` and `pyrxd glyph inspect`
    # are where a correct verdict can still reach a human as the wrong sentence. Two groups,
    # not a line added to `wire`/`verdicts`/`glyphverify`: 1,106 and 1,428 mutants (cosmic-ray
    # init, 2026-09-28) would push those groups past the workflow's 330-minute job timeout.
    markcli)     echo "cli/hashmark_cmds" ;;
    inspectcli)  echo "cli/glyph_inspect" ;;
    *)           return 1 ;;
  esac
}

group_tests() {
  # tests/test_mutation_hardening.py leads each list: it holds the targeted
  # mutant-killing assertions and runs in ~0.05s, so `-x` exits cheapest on
  # the mutants it pins. The property/differential suites close each list
  # (the expensive net for whatever the unit files miss).
  case "$1" in
    spv)         echo "tests/test_spv.py tests/test_merkle_path.py tests/test_spv_validation_hardening.py" ;;
    script)      echo "tests/test_mutation_hardening.py tests/test_script.py tests/test_timelock.py tests/test_covenant.py tests/test_glyph_timelock.py tests/test_transaction.py tests/test_preimage.py tests/test_htlc_spend_spike_conformance.py $GAPS" ;;
    transaction) echo "tests/test_mutation_hardening.py tests/test_transaction.py tests/test_preimage.py tests/test_htlc_spend_spike_conformance.py tests/test_glyph_transfer.py tests/test_ft_transfer.py tests/test_swap_partial.py tests/test_swap_resolve.py $GAPS tests/test_fuzz_parsers.py tests/test_preimage_differential.py" ;;
    txpreimage)  echo "tests/test_mutation_hardening.py tests/test_transaction.py tests/test_preimage.py tests/test_htlc_spend_spike_conformance.py tests/test_glyph_transfer.py tests/test_ft_transfer.py tests/test_swap_partial.py tests/test_swap_resolve.py $GAPS tests/test_fuzz_parsers.py tests/test_preimage_differential.py" ;;
    dmint)       echo "tests/test_mutation_hardening.py tests/test_dmint_module.py tests/test_glyph_dmint.py tests/test_dmint_v2_canonical.py tests/test_dmint_v2_daa_canonical.py tests/test_dmint_conformance_vectors.py tests/test_dmint_v2_mainnet_golden.py tests/test_dmint_daa_offchain_onchain_differential.py tests/test_dmint_v1_deploy.py tests/test_dmint_v1_mint.py tests/test_dmint_end_to_end.py tests/test_dmint_deploy_integration.py $GAPS tests/test_dmint_vector_derivations.py" ;;
    dmintchain)  echo "tests/test_mutation_hardening.py tests/test_dmint_module.py tests/test_glyph_dmint.py tests/test_dmint_v2_canonical.py tests/test_dmint_v2_daa_canonical.py tests/test_dmint_conformance_vectors.py tests/test_dmint_v2_mainnet_golden.py tests/test_dmint_daa_offchain_onchain_differential.py tests/test_dmint_v1_deploy.py tests/test_dmint_v1_mint.py tests/test_dmint_end_to_end.py tests/test_dmint_deploy_integration.py $GAPS tests/test_dmint_vector_derivations.py" ;;
    dmintminer)  echo "tests/test_mutation_hardening.py tests/test_dmint_module.py tests/test_glyph_dmint.py tests/test_dmint_v2_canonical.py tests/test_dmint_v2_daa_canonical.py tests/test_dmint_conformance_vectors.py tests/test_dmint_v2_mainnet_golden.py tests/test_dmint_daa_offchain_onchain_differential.py tests/test_dmint_v1_deploy.py tests/test_dmint_v1_mint.py tests/test_dmint_end_to_end.py tests/test_dmint_deploy_integration.py $GAPS tests/test_dmint_vector_derivations.py" ;;
    # The value-moving lists are ordered cheapest-first (measured per-file, 2026-08) so `-x`
    # exits soonest on the mutants each file pins; the slow-but-decisive suites close each list.
    fee)         echo "tests/test_capped_fee_source.py tests/cli/test_swap_fee_sizing.py tests/test_htlc_spend_fee_floor.py tests/test_wallet_send_fee_control_offline.py tests/test_glyph_reveal_fees.py tests/test_remaining_builder_relay_fee_floors.py tests/test_swap_and_nft_fee_floors.py tests/test_regtest_relay_floor_declarations.py tests/test_builder_relay_fee_floors.py $GAPS tests/test_wallet_fee_sizing.py" ;;
    # tests/cli/* stay CONTIGUOUS and last. Splitting files from a sub-package across the arg list
    # makes pytest 9.1.1 drop that directory's conftest.py for the later ones — `tests/cli/`'s
    # `runner` fixture goes missing and 32 tests ERROR. Green suite, wrong reason: cosmic-ray reads
    # the non-zero exit as "killed" and would have scored hd/wallet.py 100%.
    #
    # wallet.py and hd/wallet.py are separate groups, not one: their decisive suites are nearly
    # disjoint (test_wallet.py vs test_hd_wallet.py + the BIP44 vectors), so a combined list made
    # every hd/wallet.py mutant pay for the wallet.py tests and vice versa — a 15s clean suite
    # instead of ~8s, on 1 496 mutants. Split, each keeps its coverage (96% / 93%) and the two
    # halves can run on separate runners.
    wallet)      echo "tests/test_wallet.py tests/test_wallet_send_fee_control_offline.py tests/test_wallet_fee_sizing.py $GAPS tests/cli/test_wallet_send.py tests/cli/test_wallet_sweep.py tests/cli/test_wallet_cmds.py" ;;
    hdwallet)    echo "tests/test_keys.py tests/test_hd.py tests/test_hd_descriptor.py tests/test_bip44_conformance_vectors.py tests/test_hd_discovery.py $GAPS tests/test_hd_wallet.py tests/cli/test_wallet_recover.py tests/cli/test_wallet_cmds.py" ;;
    glyph)       echo "tests/test_ft_transfer.py tests/test_ft_airdrop.py tests/test_glyph_ft_red_team.py tests/test_glyph.py tests/test_glyph_transfer.py tests/test_glyph_red_team.py tests/test_mut_container_wave_builders.py tests/test_glyph_reveal_fees.py tests/test_glyph_dmint.py tests/test_glyph_scanner.py $GAPS tests/test_golden_vectors.py" ;;
    # Ordered cheapest-first (measured per file, 2026-08) so `-x` exits soonest. The single
    # tests/cli/ entry is LAST, which is both the cheapest-first answer (1.47s, the most
    # expensive) and the required one: see the contiguity note above — a tests/cli/ file that is
    # not contiguous-and-last loses that directory's conftest and its `runner` fixture.
    #
    # test_glyph_mint_facade.py cost 30.8s until `poll_interval_s` was exposed; two reveal waits
    # slept a 10s default nothing could shorten. At 31s this group was ~11 hours and not worth
    # running. Keep an eye on it: this group's whole viability is that clean-suite number.
    # Cheapest-first matters more here than usual: with `-x`, a killed mutant exits at the first
    # failing file, so the two ~1s files at the end only run for mutants that survived everything
    # cheaper. No tests/cli/ entry, so the contiguity rule does not bite this list.
    glyphscript) echo "tests/test_mutation_hardening.py tests/test_glyph_v2.py tests/test_glyph_dmint.py tests/test_golden_vectors.py tests/test_glyph_red_team.py tests/test_glyph_security_red_team.py tests/test_glyph_v2_metadata.py tests/test_dmint_module.py tests/test_mut_container_wave_builders.py tests/test_glyph.py tests/test_glyph_scanner.py tests/test_script_encoder_consolidation.py tests/test_glyph_mint_facade.py tests/test_dmint_v1_mint.py tests/test_glyph_cbor_roundtrip.py tests/test_fuzz_parsers.py" ;;
    verdicts)    echo "tests/test_authority_tokens.py tests/test_inspect_core_classification.py tests/test_fuzz_parsers.py tests/test_dat_and_burn.py tests/test_hashmark_attestation.py tests/test_delegate_refs_authorise_in_and_by.py tests/test_relationship_claims_are_verified.py tests/cli/test_glyph_inspect_cmds.py tests/test_form2_security_hardening.py tests/test_wave_identity_form2.py tests/test_mutable_chain_walk.py tests/test_mark_anchor.py tests/test_wave_fold_fixture_discriminates.py tests/test_multi_glyph_reveal_attribution.py tests/test_mutable_chain_is_discovered_from_the_chain.py tests/test_name_at_mark_reaches_the_cli.py" ;;
    mutchain)    echo "tests/test_authority_tokens.py tests/test_inspect_core_classification.py tests/test_fuzz_parsers.py tests/test_dat_and_burn.py tests/test_hashmark_attestation.py tests/test_delegate_refs_authorise_in_and_by.py tests/test_relationship_claims_are_verified.py tests/cli/test_glyph_inspect_cmds.py tests/test_form2_security_hardening.py tests/test_wave_identity_form2.py tests/test_mutable_chain_walk.py tests/test_mark_anchor.py tests/test_wave_fold_fixture_discriminates.py tests/test_multi_glyph_reveal_attribution.py tests/test_mutable_chain_is_discovered_from_the_chain.py tests/test_name_at_mark_reaches_the_cli.py" ;;
    markblock)   echo "tests/test_radiant_spv_primitives.py tests/test_radiant_checkpoints.py tests/test_asert_difficulty_rule.py tests/test_mark_block_verification.py tests/test_header_cache.py tests/network/test_get_transaction_merkle_real_data.py" ;;
    waveverdicts) echo "tests/test_authority_tokens.py tests/test_inspect_core_classification.py tests/test_fuzz_parsers.py tests/test_dat_and_burn.py tests/test_hashmark_attestation.py tests/test_delegate_refs_authorise_in_and_by.py tests/test_relationship_claims_are_verified.py tests/cli/test_glyph_inspect_cmds.py tests/test_form2_security_hardening.py tests/test_wave_identity_form2.py tests/test_mutable_chain_walk.py tests/test_mark_anchor.py tests/test_wave_fold_fixture_discriminates.py tests/test_multi_glyph_reveal_attribution.py tests/test_mutable_chain_is_discovered_from_the_chain.py tests/test_name_at_mark_reaches_the_cli.py" ;;
    btcleg)      echo "tests/test_watch_claim_executor.py tests/test_watch_v2_execute_invariants.py tests/test_swap_coordinator.py tests/test_btc_htlc_leg.py tests/test_btc_maker_counter_funding_adversarial.py tests/test_builder_relay_fee_floors.py tests/test_btc_wallet.py tests/test_btc_chains.py tests/test_two_host_recovery_phases.py tests/test_watchtower_dust_run_harness.py tests/test_remaining_builder_relay_fee_floors.py tests/test_btc_taproot.py tests/test_taker_asset_funding_gate_adversarial.py tests/test_swap_gate_binding.py tests/test_btc_counter_disposition.py tests/test_btc_spender_reads.py tests/test_btc_counter_refund_coordinator.py" ;;
    covenants)   echo "tests/test_rswp_covenant.py tests/test_gravity_red_team.py tests/test_covenant.py tests/test_gravity_maker.py tests/cli/test_swap_recovery_cmds.py tests/test_radiant_leg.py tests/test_ref_walker_differential.py tests/test_taker_asset_funding_gate_adversarial.py tests/test_radiant_confirmations_fail_closed.py tests/test_rswp_covenant_ft_demand.py tests/test_swap_reserve_floor_covers_its_refund.py tests/test_inspect_script_shapes.py tests/test_soulbound_covenant.py tests/test_two_host_recovery_phases.py" ;;
    htlccovenant) echo "tests/test_rswp_covenant.py tests/test_gravity_red_team.py tests/test_covenant.py tests/test_gravity_maker.py tests/cli/test_swap_recovery_cmds.py tests/test_radiant_leg.py tests/test_ref_walker_differential.py tests/test_taker_asset_funding_gate_adversarial.py tests/test_radiant_confirmations_fail_closed.py tests/test_rswp_covenant_ft_demand.py tests/test_swap_reserve_floor_covers_its_refund.py tests/test_inspect_script_shapes.py tests/test_soulbound_covenant.py tests/test_two_host_recovery_phases.py" ;;
    # `radiantleg` runs the `covenants` list plus the taker gate's test file: on a 30-mutant sample of
    # radiant_leg (seed 20260930) that file killed 12, 4 of which nothing else in the list killed. The
    # `covenants` family no longer runs it: it executes no function in soulbound_covenant or
    # swap/rswp/covenant and only gravity/covenant's import-time lines, and on a 40-mutant sample of
    # htlc_covenant it killed 8, every one also killed by the rest of the list.
    radiantleg)  echo "tests/test_rswp_covenant.py tests/test_gravity_red_team.py tests/test_covenant.py tests/test_gravity_maker.py tests/cli/test_swap_recovery_cmds.py tests/test_radiant_leg.py tests/test_ref_walker_differential.py tests/test_taker_asset_funding_gate_adversarial.py tests/test_radiant_confirmations_fail_closed.py tests/test_rswp_covenant_ft_demand.py tests/test_swap_reserve_floor_covers_its_refund.py tests/test_inspect_script_shapes.py tests/test_soulbound_covenant.py tests/test_two_host_recovery_phases.py tests/test_taker_funding_spv_gate.py" ;;
    # The taker gate's own test file, the adversarial suite it replaced the server's word in, and the
    # two runner suites that drive it through the scripts (the elapsed-bound model, the room check).
    fundingspv)  echo "tests/test_taker_funding_spv_gate.py tests/test_taker_asset_funding_gate_adversarial.py tests/test_runners_build_the_coordinator_first.py tests/test_value_bearing_runners_pass_the_fast_tail.py" ;;
    rswpcovenant) echo "tests/test_rswp_covenant.py tests/test_gravity_red_team.py tests/test_covenant.py tests/test_gravity_maker.py tests/cli/test_swap_recovery_cmds.py tests/test_radiant_leg.py tests/test_ref_walker_differential.py tests/test_taker_asset_funding_gate_adversarial.py tests/test_radiant_confirmations_fail_closed.py tests/test_rswp_covenant_ft_demand.py tests/test_swap_reserve_floor_covers_its_refund.py tests/test_inspect_script_shapes.py tests/test_soulbound_covenant.py tests/test_two_host_recovery_phases.py" ;;
    gravitycore) echo "tests/test_gravity_trade.py tests/test_gravity_maker.py tests/test_gravity_fee_policy.py tests/test_gravity_maker_offer.py tests/test_remaining_builder_relay_fee_floors.py tests/test_gravity_red_team.py tests/test_swap_coordinator.py tests/test_two_host_recovery_phases.py tests/test_watch_decide.py tests/gravity/test_trade_wait_confirmations.py tests/test_wait_for_claim_respects_wall_clock.py tests/test_builder_relay_fee_floors.py tests/test_watch_pages_name_state_valid_steps.py tests/test_watch_claim_executor.py tests/test_reorg_cost_measurement.py tests/test_stablecoin_value_floor.py tests/test_eth_leg.py tests/test_erc20_verify_funded_reads_the_freeze.py tests/test_swap_record_erc20_migration.py tests/test_swap_gate_binding.py tests/test_gravity_audit_fixes.py tests/test_gravity.py tests/test_watch_eth_disposition_table.py" ;;
    gravitystate) echo "tests/test_gravity_trade.py tests/test_gravity_maker.py tests/test_gravity_fee_policy.py tests/test_gravity_maker_offer.py tests/test_remaining_builder_relay_fee_floors.py tests/test_gravity_red_team.py tests/test_swap_coordinator.py tests/test_two_host_recovery_phases.py tests/test_watch_decide.py tests/gravity/test_trade_wait_confirmations.py tests/test_wait_for_claim_respects_wall_clock.py tests/test_builder_relay_fee_floors.py tests/test_watch_pages_name_state_valid_steps.py tests/test_watch_claim_executor.py tests/test_reorg_cost_measurement.py tests/test_stablecoin_value_floor.py tests/test_eth_leg.py tests/test_erc20_verify_funded_reads_the_freeze.py tests/test_swap_record_erc20_migration.py tests/test_swap_gate_binding.py tests/test_gravity_audit_fixes.py tests/test_gravity.py tests/test_watch_eth_disposition_table.py" ;;
    gravitymaker) echo "tests/test_gravity_trade.py tests/test_gravity_maker.py tests/test_gravity_fee_policy.py tests/test_gravity_maker_offer.py tests/test_remaining_builder_relay_fee_floors.py tests/test_gravity_red_team.py tests/test_swap_coordinator.py tests/test_two_host_recovery_phases.py tests/test_watch_decide.py tests/gravity/test_trade_wait_confirmations.py tests/test_wait_for_claim_respects_wall_clock.py tests/test_builder_relay_fee_floors.py tests/test_watch_pages_name_state_valid_steps.py tests/test_watch_claim_executor.py tests/test_reorg_cost_measurement.py tests/test_stablecoin_value_floor.py tests/test_eth_leg.py tests/test_erc20_verify_funded_reads_the_freeze.py tests/test_swap_record_erc20_migration.py tests/test_swap_gate_binding.py tests/test_gravity_audit_fixes.py tests/test_gravity.py tests/test_watch_eth_disposition_table.py" ;;
    gravitylegs) echo "tests/test_gravity_trade.py tests/test_gravity_maker.py tests/test_gravity_fee_policy.py tests/test_gravity_maker_offer.py tests/test_remaining_builder_relay_fee_floors.py tests/test_gravity_red_team.py tests/test_swap_coordinator.py tests/test_two_host_recovery_phases.py tests/test_watch_decide.py tests/gravity/test_trade_wait_confirmations.py tests/test_wait_for_claim_respects_wall_clock.py tests/test_builder_relay_fee_floors.py tests/test_watch_pages_name_state_valid_steps.py tests/test_watch_claim_executor.py tests/test_reorg_cost_measurement.py tests/test_stablecoin_value_floor.py tests/test_eth_leg.py tests/test_erc20_verify_funded_reads_the_freeze.py tests/test_swap_record_erc20_migration.py tests/test_swap_gate_binding.py tests/test_gravity_audit_fixes.py tests/test_gravity.py tests/test_watch_eth_disposition_table.py" ;;
    cryptoprim)  echo "tests/test_crypto_aead.py tests/test_crypto_kem.py tests/test_aes_cbc.py tests/test_curve.py tests/test_keys.py tests/test_sign_custom_k_emits_strict_der.py tests/test_consensus_parser_strictness.py tests/test_coverage_gaps3.py tests/test_coverage_gaps8.py tests/test_script_encoder_consolidation.py tests/test_hash.py tests/security/test_rng.py tests/security/test_types.py tests/test_glyph_timelock_write_side_is_reachable.py tests/test_timelock_irreversible_paths_are_gated_and_visible.py tests/test_glyph_timelock_e2e.py tests/test_coverage_gaps2.py tests/security/test_secret_material_error_paths.py tests/test_bip44_conformance_vectors.py tests/test_agent_watch_only.py tests/web/test_inspect_imports_pyodide_clean.py tests/test_hd_wallet.py tests/test_glyph_mint_facade.py tests/test_ripemd160_fallback.py tests/test_btc_htlc_leg.py tests/test_watch_claim_executor.py tests/test_btc_wallet.py tests/security/test_reveal_boundary_survives_cancellation.py tests/test_claim_is_confirmed_not_assumed.py tests/test_swap_coordinator.py tests/security/test_hostile_server_responses.py tests/test_ft_transfer.py" ;;
    cryptokeys)  echo "tests/test_crypto_aead.py tests/test_crypto_kem.py tests/test_aes_cbc.py tests/test_curve.py tests/test_keys.py tests/test_sign_custom_k_emits_strict_der.py tests/test_consensus_parser_strictness.py tests/test_coverage_gaps3.py tests/test_coverage_gaps8.py tests/test_script_encoder_consolidation.py tests/test_hash.py tests/security/test_rng.py tests/security/test_types.py tests/test_glyph_timelock_write_side_is_reachable.py tests/test_timelock_irreversible_paths_are_gated_and_visible.py tests/test_glyph_timelock_e2e.py tests/test_coverage_gaps2.py tests/security/test_secret_material_error_paths.py tests/test_bip44_conformance_vectors.py tests/test_agent_watch_only.py tests/web/test_inspect_imports_pyodide_clean.py tests/test_hd_wallet.py tests/test_glyph_mint_facade.py tests/test_ripemd160_fallback.py tests/test_btc_htlc_leg.py tests/test_watch_claim_executor.py tests/test_btc_wallet.py tests/security/test_reveal_boundary_survives_cancellation.py tests/test_claim_is_confirmed_not_assumed.py tests/test_swap_coordinator.py tests/security/test_hostile_server_responses.py tests/test_ft_transfer.py" ;;
    cryptosec)   echo "tests/test_crypto_aead.py tests/test_crypto_kem.py tests/test_aes_cbc.py tests/test_curve.py tests/test_keys.py tests/test_sign_custom_k_emits_strict_der.py tests/test_consensus_parser_strictness.py tests/test_coverage_gaps3.py tests/test_coverage_gaps8.py tests/test_script_encoder_consolidation.py tests/test_hash.py tests/security/test_rng.py tests/security/test_types.py tests/test_glyph_timelock_write_side_is_reachable.py tests/test_timelock_irreversible_paths_are_gated_and_visible.py tests/test_glyph_timelock_e2e.py tests/test_coverage_gaps2.py tests/security/test_secret_material_error_paths.py tests/test_bip44_conformance_vectors.py tests/test_agent_watch_only.py tests/web/test_inspect_imports_pyodide_clean.py tests/test_hd_wallet.py tests/test_glyph_mint_facade.py tests/test_ripemd160_fallback.py tests/test_btc_htlc_leg.py tests/test_watch_claim_executor.py tests/test_btc_wallet.py tests/security/test_reveal_boundary_survives_cancellation.py tests/test_claim_is_confirmed_not_assumed.py tests/test_swap_coordinator.py tests/security/test_hostile_server_responses.py tests/test_ft_transfer.py" ;;
    cryptoutils) echo "tests/test_crypto_aead.py tests/test_crypto_kem.py tests/test_aes_cbc.py tests/test_curve.py tests/test_keys.py tests/test_sign_custom_k_emits_strict_der.py tests/test_consensus_parser_strictness.py tests/test_coverage_gaps3.py tests/test_coverage_gaps8.py tests/test_script_encoder_consolidation.py tests/test_hash.py tests/security/test_rng.py tests/security/test_types.py tests/test_glyph_timelock_write_side_is_reachable.py tests/test_timelock_irreversible_paths_are_gated_and_visible.py tests/test_glyph_timelock_e2e.py tests/test_coverage_gaps2.py tests/security/test_secret_material_error_paths.py tests/test_bip44_conformance_vectors.py tests/test_agent_watch_only.py tests/web/test_inspect_imports_pyodide_clean.py tests/test_hd_wallet.py tests/test_glyph_mint_facade.py tests/test_ripemd160_fallback.py tests/test_btc_htlc_leg.py tests/test_watch_claim_executor.py tests/test_btc_wallet.py tests/security/test_reveal_boundary_survives_cancellation.py tests/test_claim_is_confirmed_not_assumed.py tests/test_swap_coordinator.py tests/security/test_hostile_server_responses.py tests/test_ft_transfer.py" ;;
    cryptohash)  echo "tests/test_crypto_aead.py tests/test_crypto_kem.py tests/test_aes_cbc.py tests/test_curve.py tests/test_keys.py tests/test_sign_custom_k_emits_strict_der.py tests/test_consensus_parser_strictness.py tests/test_coverage_gaps3.py tests/test_coverage_gaps8.py tests/test_script_encoder_consolidation.py tests/test_hash.py tests/security/test_rng.py tests/security/test_types.py tests/test_glyph_timelock_write_side_is_reachable.py tests/test_timelock_irreversible_paths_are_gated_and_visible.py tests/test_glyph_timelock_e2e.py tests/test_coverage_gaps2.py tests/security/test_secret_material_error_paths.py tests/test_bip44_conformance_vectors.py tests/test_agent_watch_only.py tests/web/test_inspect_imports_pyodide_clean.py tests/test_hd_wallet.py tests/test_glyph_mint_facade.py tests/test_ripemd160_fallback.py tests/test_btc_htlc_leg.py tests/test_watch_claim_executor.py tests/test_btc_wallet.py tests/security/test_reveal_boundary_survives_cancellation.py tests/test_claim_is_confirmed_not_assumed.py tests/test_swap_coordinator.py tests/security/test_hostile_server_responses.py tests/test_ft_transfer.py" ;;
    glyphverify) echo "tests/test_glyph_royalty.py tests/test_glyph_scanner.py tests/test_glyph_wave.py tests/test_creator_signature_verifies_the_signed_bytes.py tests/test_signature_survives_the_wire.py tests/test_glyph_security_red_team.py tests/test_credential_binding.py tests/test_swap_coordinator_credential_gate.py tests/test_soulbound_detect.py tests/test_ft_airdrop.py tests/test_ft_transfer.py tests/test_timelock_reveal_evidence_and_durability.py tests/test_glyph_timelock_write_side_is_reachable.py tests/test_form2_security_hardening.py tests/test_wave_identity_form2.py tests/test_inspect_script_shapes.py tests/test_inspect_core_classification.py tests/test_glyph_mint_facade.py tests/test_dmint_v1_deploy.py tests/test_glyph_update_reaches_a_human.py tests/test_confusables.py tests/test_confusables_check_is_actually_wired.py tests/test_wave_claim_registers_with_the_indexer.py tests/test_wave_mint_refuses_a_homograph.py tests/cli/test_glyph_inspect_cmds.py tests/cli/test_glyph_cmds.py tests/test_balance_and_glyph_list_scan_by_default.py" ;;
    glyphscan)   echo "tests/test_glyph_royalty.py tests/test_glyph_scanner.py tests/test_glyph_wave.py tests/test_creator_signature_verifies_the_signed_bytes.py tests/test_signature_survives_the_wire.py tests/test_glyph_security_red_team.py tests/test_credential_binding.py tests/test_swap_coordinator_credential_gate.py tests/test_soulbound_detect.py tests/test_ft_airdrop.py tests/test_ft_transfer.py tests/test_timelock_reveal_evidence_and_durability.py tests/test_glyph_timelock_write_side_is_reachable.py tests/test_form2_security_hardening.py tests/test_wave_identity_form2.py tests/test_inspect_script_shapes.py tests/test_inspect_core_classification.py tests/test_glyph_mint_facade.py tests/test_dmint_v1_deploy.py tests/test_glyph_update_reaches_a_human.py tests/test_confusables.py tests/test_confusables_check_is_actually_wired.py tests/test_wave_claim_registers_with_the_indexer.py tests/test_wave_mint_refuses_a_homograph.py tests/cli/test_glyph_inspect_cmds.py tests/cli/test_glyph_cmds.py tests/test_balance_and_glyph_list_scan_by_default.py" ;;
    glyphinspector) echo "tests/test_glyph_royalty.py tests/test_glyph_scanner.py tests/test_glyph_wave.py tests/test_creator_signature_verifies_the_signed_bytes.py tests/test_signature_survives_the_wire.py tests/test_glyph_security_red_team.py tests/test_credential_binding.py tests/test_swap_coordinator_credential_gate.py tests/test_soulbound_detect.py tests/test_ft_airdrop.py tests/test_ft_transfer.py tests/test_timelock_reveal_evidence_and_durability.py tests/test_glyph_timelock_write_side_is_reachable.py tests/test_form2_security_hardening.py tests/test_wave_identity_form2.py tests/test_inspect_script_shapes.py tests/test_inspect_core_classification.py tests/test_glyph_mint_facade.py tests/test_dmint_v1_deploy.py tests/test_glyph_update_reaches_a_human.py tests/test_confusables.py tests/test_confusables_check_is_actually_wired.py tests/test_wave_claim_registers_with_the_indexer.py tests/test_wave_mint_refuses_a_homograph.py tests/cli/test_glyph_inspect_cmds.py tests/cli/test_glyph_cmds.py tests/test_balance_and_glyph_list_scan_by_default.py" ;;
    waverules)   echo "tests/test_glyph_royalty.py tests/test_glyph_scanner.py tests/test_glyph_wave.py tests/test_creator_signature_verifies_the_signed_bytes.py tests/test_signature_survives_the_wire.py tests/test_glyph_security_red_team.py tests/test_credential_binding.py tests/test_swap_coordinator_credential_gate.py tests/test_soulbound_detect.py tests/test_ft_airdrop.py tests/test_ft_transfer.py tests/test_timelock_reveal_evidence_and_durability.py tests/test_glyph_timelock_write_side_is_reachable.py tests/test_form2_security_hardening.py tests/test_wave_identity_form2.py tests/test_inspect_script_shapes.py tests/test_inspect_core_classification.py tests/test_glyph_mint_facade.py tests/test_dmint_v1_deploy.py tests/test_glyph_update_reaches_a_human.py tests/test_confusables.py tests/test_confusables_check_is_actually_wired.py tests/test_wave_claim_registers_with_the_indexer.py tests/test_wave_mint_refuses_a_homograph.py tests/cli/test_glyph_inspect_cmds.py tests/cli/test_glyph_cmds.py tests/test_balance_and_glyph_list_scan_by_default.py" ;;
    inspectcore) echo "tests/test_glyph_royalty.py tests/test_glyph_scanner.py tests/test_glyph_wave.py tests/test_creator_signature_verifies_the_signed_bytes.py tests/test_signature_survives_the_wire.py tests/test_glyph_security_red_team.py tests/test_credential_binding.py tests/test_swap_coordinator_credential_gate.py tests/test_soulbound_detect.py tests/test_ft_airdrop.py tests/test_ft_transfer.py tests/test_timelock_reveal_evidence_and_durability.py tests/test_glyph_timelock_write_side_is_reachable.py tests/test_form2_security_hardening.py tests/test_wave_identity_form2.py tests/test_inspect_script_shapes.py tests/test_inspect_core_classification.py tests/test_glyph_mint_facade.py tests/test_dmint_v1_deploy.py tests/test_glyph_update_reaches_a_human.py tests/test_confusables.py tests/test_confusables_check_is_actually_wired.py tests/test_wave_claim_registers_with_the_indexer.py tests/test_wave_mint_refuses_a_homograph.py tests/cli/test_glyph_inspect_cmds.py tests/cli/test_glyph_cmds.py tests/test_balance_and_glyph_list_scan_by_default.py" ;;
    glyphlock)   echo "tests/test_glyph_timelock.py tests/test_glyph_timelock_reveal_tx.py tests/test_dmint_estimate.py tests/test_glyph_timelock_write_side_is_reachable.py tests/test_timelock_irreversible_paths_are_gated_and_visible.py tests/test_timelock_reveal_evidence_and_durability.py tests/test_glyph_mint_facade.py tests/test_glyph_reveal_fees.py tests/cli/test_glyph_cmds.py tests/cli/test_glyph_estimate_cmds.py tests/test_encrypted_content_types.py tests/test_decode_survives_a_hostile_crypto_block.py tests/test_glyph_client_transfer.py tests/test_glyph_timelock_read_side_is_reachable.py" ;;
    wire)        echo "tests/test_compactsize.py tests/test_merkle_path.py tests/test_script_consensus.py tests/test_rswp_wire.py tests/test_watch_claim_executor.py tests/test_coverage_gaps4.py tests/test_coverage_gaps5.py tests/test_ref_walker_differential.py tests/test_radiant_leg.py tests/test_hashmark_attestation.py tests/test_hashmark_mainnet_vectors.py tests/test_hashmark_decoder.py tests/test_hashmark_encoder.py tests/test_hashmark_mark_cli.py tests/test_hashmark_mark_mutant_killers.py tests/test_message_data_carrier.py tests/test_op_return_push_encoding.py tests/web/test_inspect_imports_pyodide_clean.py tests/test_rswp_orders.py tests/test_rswp_covenant_ft_demand.py tests/cli/test_glyph_cmds.py tests/cli/test_swap_recovery_cmds.py" ;;
    hashmark)    echo "tests/test_compactsize.py tests/test_merkle_path.py tests/test_script_consensus.py tests/test_rswp_wire.py tests/test_watch_claim_executor.py tests/test_coverage_gaps4.py tests/test_coverage_gaps5.py tests/test_ref_walker_differential.py tests/test_radiant_leg.py tests/test_hashmark_attestation.py tests/test_hashmark_mainnet_vectors.py tests/test_hashmark_decoder.py tests/test_hashmark_encoder.py tests/test_hashmark_mark_cli.py tests/test_hashmark_mark_mutant_killers.py tests/test_message_data_carrier.py tests/test_op_return_push_encoding.py tests/web/test_inspect_imports_pyodide_clean.py tests/test_rswp_orders.py tests/test_rswp_covenant_ft_demand.py tests/cli/test_glyph_cmds.py tests/cli/test_swap_recovery_cmds.py" ;;
    wiretx)      echo "tests/test_compactsize.py tests/test_merkle_path.py tests/test_script_consensus.py tests/test_rswp_wire.py tests/test_watch_claim_executor.py tests/test_coverage_gaps4.py tests/test_coverage_gaps5.py tests/test_ref_walker_differential.py tests/test_radiant_leg.py tests/test_hashmark_attestation.py tests/test_hashmark_mainnet_vectors.py tests/test_hashmark_decoder.py tests/test_hashmark_encoder.py tests/test_hashmark_mark_cli.py tests/test_hashmark_mark_mutant_killers.py tests/test_message_data_carrier.py tests/test_op_return_push_encoding.py tests/web/test_inspect_imports_pyodide_clean.py tests/test_rswp_orders.py tests/test_rswp_covenant_ft_demand.py tests/cli/test_glyph_cmds.py tests/cli/test_swap_recovery_cmds.py" ;;
    hdseed)      echo "tests/test_hd_discovery.py tests/test_bip44_conformance_vectors.py tests/test_hd_wallet.py tests/test_hd_descriptor.py tests/test_hd.py tests/cli/test_wallet_recover.py tests/cli/test_wallet_sweep.py tests/cli/test_wallet_cmds.py tests/cli/test_glyph_cmds.py tests/cli/test_query_cmds.py tests/cli/test_security_paths.py tests/test_agent_signer.py tests/security/test_key_material_never_echoed.py tests/test_agent_watch_only.py" ;;
    feecore)     echo "tests/web/test_inspect_imports_pyodide_clean.py tests/test_glyph_mint_facade.py tests/cli/test_glyph_cmds.py tests/test_glyph_reveal_fees.py tests/test_timelock_reveal_evidence_and_durability.py tests/test_glyph_timelock_write_side_is_reachable.py tests/test_coverage_gaps.py tests/test_glyph_nft_transfer.py tests/test_glyph_client_transfer.py tests/test_timelock_irreversible_paths_are_gated_and_visible.py tests/test_dmint_v1_deploy.py tests/test_coverage_gaps2.py tests/test_false_consensus_premises.py" ;;
    walletcore)  echo "tests/test_swap_partial.py tests/test_swap_resolve.py tests/test_hd_wallet.py tests/web/test_inspect_imports_pyodide_clean.py tests/test_swap_partial_nft.py tests/test_rswp_orders.py tests/test_rswp_rxindexer_source.py tests/test_rswp_tracker.py tests/test_swap_and_nft_fee_floors.py tests/test_rswp_book.py tests/test_remaining_builder_relay_fee_floors.py tests/cli/test_config.py tests/cli/test_swap_fee_sizing.py tests/cli/test_swap_book_cmds.py" ;;
    mint)        echo "tests/test_glyph_transfer.py tests/test_glyph_nft_transfer.py tests/test_ft_transfer_demo_example.py tests/test_glyph_client_transfer.py tests/test_ft_transfer.py tests/test_ft_airdrop.py tests/test_glyph_mint_facade.py tests/cli/test_glyph_cmds.py" ;;
    swap)        echo "tests/test_htlc_spend_productized.py tests/test_htlc_spend_fee_floor.py tests/test_rswp_orders.py tests/test_rswp_wire.py tests/test_rswp_book.py tests/test_rswp_quoting.py tests/test_rswp_tracker.py tests/test_swap_order.py tests/test_htlc_covenant.py tests/test_rswp_covenant.py $GAPS tests/test_rswp_conformance_vectors.py" ;;
    # 2026-09-29: the four tests/test_eth_wallet_*.py files lead (targeted killers from a local run
    # of this group, ~0.1-1s each), and six existing files that exercise these modules' internals
    # but sat in no group were appended — the in-flight/resume logic of erc20_leg._push_and_bind
    # and locator.check_tx_hash were each tested only by a file this list never ran.
    ethleg)      echo "tests/test_eth_wallet_secret.py tests/test_eth_event_topics.py tests/test_eth_wallet_locator.py tests/test_eth_wallet_htlc_leg.py tests/test_eth_wallet_erc20_leg.py tests/test_eth_rpc_client.py tests/test_eth_leg.py tests/test_erc20_leg.py tests/test_multi_source_eth_rpc.py tests/test_claim_deadline_guard.py tests/test_claim_is_confirmed_not_assumed.py tests/test_erc20_freeze_gate.py tests/test_erc20_prefund_freeze_gate.py tests/test_erc20_freeze_fn_per_token.py tests/test_erc20_tokens.py tests/test_eth_chains.py tests/test_deployed_contract_is_durable_before_funding.py tests/test_deploy_receipt_address_is_never_trusted.py tests/test_preimage_survives_pre_broadcast_failure.py tests/test_eoa_recipient_policy.py tests/test_eth_private_submit.py tests/test_finality_verdict.py tests/test_502_txhash_shape_and_probe_scope.py tests/test_durable_push_tx_hash.py tests/test_inflight_nonce_is_quorumd.py tests/test_resume_replaces_its_own_pending_push.py tests/test_sign_then_send_ordering.py tests/security/test_reveal_boundary_survives_cancellation.py tests/test_eth_counter_disposition.py" ;;
    # EVERY test that executes the module or imports it, not a capped top-14. Derived by
    # scripts/derive_mutation_test_lists.py with the cap lifted (999) over a full-suite
    # --cov-context=test run (2026-09-28), unioned with every test file that imports the module
    # (`grep -rlE 'pyrxd\.cli\.<mod>|from pyrxd\.cli import .*\b<mod>\b' tests/`), minus the
    # `-m integration` test_hashmark_regtest_e2e.py. The cap of 14 had dropped tests that assert on
    # the module's internals, such as test_delegate_refs_authorise_in_and_by.py
    # (`_inspect_txid_inner`) and test_hashmark_attestation.py (`_resolve_one_wave_identity`), so
    # their survivors could be false. Cheapest-first by per-file junit time; tests/cli/ last.
    # 2026-09-29: + test_verify_names_the_output_you_gave.py, which #765 added after the list was
    # derived — its 63 tests drive `_verify_target`/`_named_output`, so every mutant there was
    # scored against a list that could not see them — and + test_hashmark_mark_mutant_killers.py.
    markcli)     echo "tests/test_mark_cli_says_what_it_checked.py tests/test_form2_binding_names_the_mint.py tests/test_mark_anchor_is_bound_to_its_block.py tests/test_form2_step_heights_need_two_sources.py tests/test_hashmark_verify_cli.py tests/test_name_at_mark_sees_which_server_answered.py tests/test_name_at_mark_survives_a_hostile_target.py tests/test_hashmark_verify_one_record.py tests/test_signature_backend_differential.py tests/test_verify_names_the_output_you_gave.py tests/test_hashmark_mark_mutant_killers.py tests/test_hashmark_mark_cli.py tests/web/test_verify_page.py" ;;
    inspectcli)  echo "tests/test_glyph_timelock_read_side_is_reachable.py tests/test_hashmark_attestation.py tests/test_authority_tokens.py tests/test_hashmark_wave_identity.py tests/test_confusables_check_is_actually_wired.py tests/test_delegate_refs_authorise_in_and_by.py tests/test_dmint_state_judgement.py tests/test_op_return_verdicts_reach_a_human.py tests/test_attestation_degrades_without_secp256k1.py tests/test_mark_cli_says_what_it_checked.py tests/test_name_at_mark_reaches_the_cli.py tests/test_form2_binding_names_the_mint.py tests/test_mark_anchor_is_bound_to_its_block.py tests/test_form2_step_heights_need_two_sources.py tests/test_hashmark_verify_cli.py tests/test_name_at_mark_sees_which_server_answered.py tests/test_name_at_mark_survives_a_hostile_target.py tests/test_form2_security_hardening.py tests/web/test_a_payload_is_counted_as_minted_only_when_it_is.py tests/web/test_a_multi_glyph_reveal_is_described_once.py tests/test_hashmark_verify_one_record.py tests/test_indexer_reads_fail_over.py tests/test_glyph_update_reaches_a_human.py tests/test_reveal_metadata_says_what_binds_it.py tests/web/test_hashmark_panel_verdict.py tests/web/test_the_headline_prefers_a_bound_payload.py tests/web/test_verify_page.py tests/web/test_inspect_page_is_bounded.py tests/cli/test_glyph_inspect_spent_binding.py tests/cli/test_main.py tests/cli/test_glyph_inspect_cmds.py tests/cli/test_glyph_inspect_hostile_integers.py" ;;
    ethtimelock) echo "tests/test_eth_timelock_mutant_killers.py tests/test_eth_rxd_timelock.py tests/test_t_rxd_sizer_and_gate_agree.py tests/test_eth_swap_run_timelock_bounds.py" ;;
    # + the taker gate's test file, LAST (with -x it then runs only for mutants the rest of the list
    # left alive). It drives the coordinator's negotiation-time check and steps 3/6/7, and kills
    # swap_coordinator mutants nothing else here kills: 2026-10-01 local samples, 1 of 30 mutants in the
    # gate's functions and 2 of 30 across the whole module (all in `_funding_proof_room_failure`).
    coordinator) echo "tests/test_swap_coordinator.py tests/test_swap_coordinator_credential_gate.py tests/test_max_protected_value.py tests/test_finality_verdict.py tests/test_taker_asset_funding_gate_adversarial.py tests/test_btc_maker_counter_funding_adversarial.py tests/test_radiant_leg.py tests/test_btc_htlc_leg.py tests/test_btc_counter_refund_coordinator.py $GAPS tests/test_htlc_handshake_conformance_vectors.py tests/test_taker_funding_spv_gate.py" ;;
    # tests/test_glyph_wave.py and tests/test_hashmark_wave_identity.py are glyph-side files that
    # exercise network/rxindexer.py through its production caller (WaveResolver -> RxinDexerClient
    # -> call_extension). They were under `glyphverify` / no group, so the 2026-09-16 network run
    # never executed them and rxindexer.py scored 12% killed with every wave_reverse_lookup branch
    # "untested". tests/network/test_rxindexer.py holds the boundary cases those two still miss.
    # 2026-09-21: merged with main, which had added tests/security/test_json_guards.py
    # here (security/json_guards moved under the 100%-coverage package and its tests had
    # to run in the group that mutates it). Both additions are kept: they are disjoint.
    # 2026-10-01: network/redaction joined this group (from the unmutated backlog) with its unit tests
    # and the endpoint-naming sites' file (0.4 s and 1.2 s locally). NOT with
    # tests/cli/test_endpoint_secrets_never_printed.py: it took 28.8 s locally, against this group's
    # 30 s per-mutant timeout below, so every mutant that reached it would time out.
    network)     echo "tests/network/test_guards.py tests/network/test_redaction.py tests/test_endpoint_urls_are_named_redacted.py tests/network/test_registry.py tests/network/test_bitcoin.py tests/network/test_confirm.py tests/network/test_tls_pin.py tests/network/test_chaintracker.py tests/network/test_rxindexer.py tests/test_glyph_wave.py tests/test_hashmark_wave_identity.py tests/test_mempool_adapters.py tests/test_endpoint_diversity.py tests/test_one_source_identity.py tests/network/test_failover.py tests/network/test_get_transaction_merkle_real_data.py tests/test_network_bitcoin.py tests/security/test_hostile_server_responses.py $GAPS tests/network/test_electrumx.py tests/test_rxindexer_discovery.py tests/security/test_json_guards.py tests/test_watch_single_source_residuals.py" ;;
    keys)        echo "tests/security/ tests/test_keys.py tests/test_base58.py tests/test_hd_wallet.py tests/test_hd_descriptor.py tests/cli/test_swap_recovery.py tests/cli/test_swap_cmds.py tests/test_watch_secret_and_ack_hardening.py tests/security/test_errors.py tests/security/test_secrets.py" ;;
  esac
}

# Per-mutant timeout: ~5-8x the group's clean-suite wall time, so a slowed (not hung)
# mutant still gets a fair run while true hangs are bounded. The value-group numbers come from
# the measured clean-suite times recorded in docs/how-to/mutation-testing.md; fee and wallet are
# the slow lists (~9-11s clean) because ECDSA signing dominates them.
group_timeout() {
  case "$1" in
    spv)         echo "30.0" ;;
    script)      echo "30.0" ;;
    fee)         echo "60.0" ;;
    wallet)      echo "60.0" ;;
    hdwallet)    echo "60.0" ;;
    glyph)       echo "30.0" ;;
    mint)        echo "20.0" ;;
    glyphscript) echo "60.0" ;;
    verdicts)    echo "45.0" ;;
    mutchain)    echo "45.0" ;;
    waveverdicts) echo "45.0" ;;
    markblock)   echo "30.0" ;;
    btcleg)      echo "60.0" ;;
    covenants)   echo "60.0" ;;
    htlccovenant) echo "60.0" ;;
    radiantleg)  echo "60.0" ;;
    fundingspv)  echo "60.0" ;;
    rswpcovenant) echo "60.0" ;;
    gravitycore) echo "60.0" ;;
    gravitystate) echo "60.0" ;;
    gravitymaker) echo "60.0" ;;
    gravitylegs) echo "60.0" ;;
    cryptoprim)  echo "60.0" ;;
    cryptokeys)  echo "60.0" ;;
    cryptosec)   echo "60.0" ;;
    cryptoutils) echo "60.0" ;;
    cryptohash)  echo "60.0" ;;
    glyphverify) echo "60.0" ;;
    glyphscan)   echo "60.0" ;;
    glyphinspector) echo "60.0" ;;
    waverules)   echo "60.0" ;;
    inspectcore) echo "60.0" ;;
    glyphlock)   echo "60.0" ;;
    wire)        echo "60.0" ;;
    hashmark)    echo "60.0" ;;
    wiretx)      echo "60.0" ;;
    hdseed)      echo "60.0" ;;
    feecore)     echo "60.0" ;;
    walletcore)  echo "60.0" ;;
    swap)        echo "30.0" ;;
    ethleg)      echo "30.0" ;;
    ethtimelock) echo "20.0" ;;
    # Clean suites measured 2026-09-28 via this script: markcli 5s, inspectcli 19s.
    markcli)     echo "45.0" ;;
    inspectcli)  echo "90.0" ;;
    coordinator) echo "60.0" ;;  # ~6x the clean list with the taker gate's file (~2.6 s + ~7 s, 2026-10-01)
    network)     echo "30.0" ;;
    *)           echo "45.0" ;;
  esac
}

# The value-moving groups run with `-m "not integration"`. The test command sets `-o addopts=`,
# which drops this repo's default `-m 'not integration'` filter, so without re-adding it these
# lists would try to reach a regtest node — thousands of times over. The original four groups
# keep their historical command verbatim so their published baselines stay comparable.
# Emits the literal text spliced into the TOML test-command; cosmic-ray shlex-splits it, so the
# single quotes survive to make "not integration" one argument.
group_marker() {
  case "$1" in
    spv|script|transaction|txpreimage|dmint|dmintchain|dmintminer) echo "" ;;
    *) echo "-m 'not integration'" ;;
  esac
}

# How many CI jobs one group's mutants are spread over; a group not listed runs as one job. This is
# for a group whose SINGLE module cannot fit in one job's 330-minute timeout, so splitting by module
# (above) cannot help. scripts/mutation_groups.py reads this table and emits one matrix entry per
# shard, and each job sets MUTATION_SHARD to its 1-based index; scripts/mutation_shard.py then keeps
# every N-th mutant of the fresh session. Run without MUTATION_SHARD, a sharded group runs all of its
# mutants in one go, as before.
#
# Sized from runs 36521398529 and 36558376548 (see docs/how-to/mutation-testing.md): `inspectcli`
# ran 330 minutes without finishing its one module, and `glyph/_inspect_core` holds 2,334 mutants.
# A sharded group may hold several modules; each one's mutants are split N ways.
group_shards() {
  # RE-SIZED 2026-12-15 from the five scheduled runs 2026-11-10 to 2026-12-08 (42820230127,
  # 44019244963, 45328439981, 46578596588, 47988846705). Rule: the slowest job time seen, or the
  # projection for a group that never finished, split so each shard needs at most ~165 minutes,
  # half the 330-minute timeout. The same group ran up to 1.65x slower from one week to the next
  # (btc_wallet/taproot 8,929 s vs 14,729 s), so half is the margin. Mutant counts are from
  # `cosmic-ray init` on 0ff5a13 (2026-12-15); several modules grew a lot since the sizes below
  # the line were set (swap_coordinator 2,960 -> 5,426, radiant_leg 970 -> 1,666).
  case "$1" in
    # Measured: cancelled at 330 minutes in all 5 runs, both shards. A 31-mutant local sample ran
    # 10.8 s/mutant against 13.4 s for network/bitcoin, whose runner rate is 8.9 s (15,728 s for
    # 1,775 mutants, run 47988846705). ESTIMATED from that: ~7.2 s x 5,426 = ~650 minutes.
    coordinator) echo "6" ;;
    # Cancelled at 330 minutes in all 5 runs. Only network/bitcoin ever finished (1,775 mutants,
    # 262 minutes). ESTIMATED at the same rate for the group's 4,817 mutants: ~710 minutes.
    network)     echo "7" ;;
    # Both shards cancelled in the last 3 runs, finished in 253-273 minutes before the module grew.
    # ESTIMATED: 1,689 mutants at the rate of those runs = ~930 minutes.
    radiantleg)  echo "6" ;;
    # Sum of the module times one run printed: btcleg 21,121 s (47988846705 plus disposition from
    # 44019244963) and up to 1.65x that; ethleg 18,297 s for 12 modules plus disposition (1,141
    # mutants, never reached, ESTIMATED ~4,850 s); keys 14,221 s for 4 of 6 modules plus ~9,100 s
    # ESTIMATED for hd/descriptor and gravity/watch/cli_secrets.
    btcleg)      echo "4" ;;
    ethleg)      echo "4" ;;
    keys)        echo "4" ;;
    # Measured: ~341 minutes of module time in 47988846705 (spv/asert scaled from 742 of 952).
    markblock)   echo "3" ;;
    # Measured: glyph/wave_rules alone took 17,188 s (286 minutes); cancelled at 330 in 45328439981.
    waverules)   echo "3" ;;
    # Measured: shard 1 ran 94-142 minutes in 4 runs and was cancelled at 330 in 44019244963.
    gravitycore) echo "3" ;;
    # Measured worst job times, 260-320 minutes: too close to 330.
    gravitystate) echo "2" ;;
    glyphlock)   echo "2" ;;
    hdwallet)    echo "2" ;;
    glyphscript) echo "2" ;;
    gravitylegs) echo "2" ;;
    glyphscan)   echo "2" ;;
    glyphinspector) echo "2" ;;
    # Measured: the 4 shards took up to 263-268 minutes each.
    inspectcore) echo "7" ;;
    # ---- sizes set before 2026-12-15, unchanged ----
    inspectcli)  echo "4" ;;
    # Run 36558376548 (scheduled, every group): these modules measured 204-219 minutes alone,
    # too close to 330 given that the same module ran up to 1.53x slower in another run.
    txpreimage)  echo "2" ;;
    dmint)       echo "2" ;;
    htlccovenant) echo "2" ;;
    # ESTIMATED, not measured: that run was cancelled before reaching them. Sized from a 30-mutant
    # local sample of each module, scaled to the runner by a control module of the same group.
    dmintminer)  echo "3" ;;
    rswpcovenant) echo "2" ;;
    # ESTIMATED from a 30-mutant local sample (2026-09-30), NOT scaled to the runner:
    # funding_spv 2,860 x 3.42 s = ~163 minutes. (It has 3,440 now; its jobs stop on a runner
    # shutdown, not the timeout: see "Runner shutdowns" in docs/how-to/mutation-testing.md.)
    fundingspv)  echo "2" ;;
    cryptoutils) echo "3" ;;
    cryptohash)  echo "6" ;;
    *)           echo "1" ;;
  esac
}

CONSENSUS_GROUPS="spv script transaction txpreimage dmint dmintchain dmintminer"
# `keys` was in NEITHER meta-group, so `task mutate all` silently skipped the module set that
# holds secrets, base58 and BIP32 derivation. Reachable only by exact name until now.
VALUE_GROUPS="fee wallet hdwallet glyph mint glyphscript swap coordinator network keys ethleg ethtimelock verdicts mutchain waveverdicts markblock btcleg covenants htlccovenant radiantleg fundingspv rswpcovenant gravitycore gravitystate gravitymaker gravitylegs cryptoprim cryptokeys cryptosec cryptoutils cryptohash glyphverify glyphscan glyphinspector waverules inspectcore glyphlock wire hashmark wiretx hdseed feecore walletcore markcli inspectcli"

GROUPS_REQUESTED="${*:-spv}"
case "$GROUPS_REQUESTED" in
  all)       GROUPS_REQUESTED="$CONSENSUS_GROUPS $VALUE_GROUPS" ;;
  consensus) GROUPS_REQUESTED="$CONSENSUS_GROUPS" ;;
  value)     GROUPS_REQUESTED="$VALUE_GROUPS" ;;
esac
for g in $GROUPS_REQUESTED; do
  group_files "$g" >/dev/null || {
    echo "unknown group: $g (use $CONSENSUS_GROUPS $VALUE_GROUPS consensus|value|all)"; exit 2; }
done

# MUTATION_SHARD selects one shard of a sharded group (group_shards). It is refused for a group that
# is not sharded rather than ignored: ignoring it would run the whole group while the job's name
# says it ran a slice.
SHARD="${MUTATION_SHARD:-}"
if [ -n "$SHARD" ]; then
  case "$SHARD" in *[!0-9]*) echo "MUTATION_SHARD must be a positive integer, got '$SHARD'" >&2; exit 2 ;; esac
  for g in $GROUPS_REQUESTED; do
    n="$(group_shards "$g")"
    if [ "$n" -lt 2 ] || [ "$SHARD" -lt 1 ] || [ "$SHARD" -gt "$n" ]; then
      echo "MUTATION_SHARD=$SHARD, but group '$g' has $n shard(s) in group_shards" >&2; exit 2
    fi
  done
fi

# Exactly the files the requested groups will mutate. Restoring this list (rather than whole
# directories) is both complete — cosmic-ray only ever rewrites its own module-path — and safer,
# since it cannot discard unrelated work in a neighbouring file.
TARGET_FILES=""
for g in $GROUPS_REQUESTED; do
  for path in $(group_files "$g"); do TARGET_FILES="$TARGET_FILES src/pyrxd/$path.py"; done
done

# --- Preflight ------------------------------------------------------------------------------
# Three ways this run can silently produce a meaningless number, all cheap to rule out first.

# 1. A dirty target file means the "restore" at the end would destroy uncommitted work, and the
#    baseline would not be the committed code. Refuse rather than gamble.
DIRTY="$(git status --porcelain -- $TARGET_FILES 2>/dev/null)"
if [ -n "$DIRTY" ]; then
  echo "ERROR: target sources have uncommitted changes — commit or stash them first." >&2
  echo "$DIRTY" >&2
  echo "(this script restores mutated files with 'git checkout --', which would discard them)" >&2
  exit 1
fi

# 2. The tests must import THIS checkout's src. A shared virtualenv whose editable install points
#    at another clone (a .pth naming a different repo root) would have cosmic-ray mutate files
#    nobody imports: every mutant "survives" and the run reports ~0% killed for healthy code.
#    pytest's own `pythonpath = ["src"]` ini setting normally wins, so this asserts the result
#    under pytest rather than under a bare interpreter.
EXPECTED_SRC="$(cd "$(pwd -P)/src/pyrxd" && pwd -P)"
IMPORTED="$(PYTHONPATH="$(pwd -P)/src" python -c \
            'import pyrxd,os;print(os.path.realpath(os.path.dirname(pyrxd.__file__)))' 2>/dev/null)"
if [ -n "$IMPORTED" ] && [ "$IMPORTED" != "$EXPECTED_SRC" ]; then
  echo "ERROR: 'import pyrxd' resolves to $IMPORTED, not this checkout's $EXPECTED_SRC." >&2
  echo "       cosmic-ray would mutate files the tests never import — every mutant would" >&2
  echo "       'survive' and the score would be meaningless. Fix the environment first." >&2
  exit 1
fi

WORK="${MUTATION_SESSION_DIR:-$(mktemp -d)}"
mkdir -p "$WORK"
REPORT_DIR="${MUTATION_REPORT_DIR:-.mutation-reports}"
mkdir -p "$REPORT_DIR"
cleanup() {
  git checkout -- $TARGET_FILES 2>/dev/null
  [ -z "${MUTATION_SESSION_DIR:-}" ] && rm -rf "$WORK"
}
# EXIT alone is not enough: bash does not run an EXIT trap when it is killed by an *untrapped*
# signal, so a `kill`, a Ctrl-C, or a CI step timeout would leave a half-mutated source file in
# the tree — silently, and looking exactly like a hand edit. Trapping the signals explicitly and
# re-raising with the default disposition restores first and still reports the right exit status.
# (Observed for real: a run killed at ~9 minutes left src/pyrxd/swap/rswp/orders.py mutated.)
trap cleanup EXIT
for sig in INT TERM HUP; do
  # shellcheck disable=SC2064 # $sig must expand now, at trap-installation time
  trap "cleanup; trap - $sig EXIT; kill -s $sig \$\$" "$sig"
done

# Memory cap. A mutant that swaps an operator for `**` or `<<` can build an integer of gigabytes:
# replayed locally (2026-12-15), `return (compact | (size << 24)) << 0xFFFFFFFF` in spv/asert grew
# to 4,189 MB inside its 30 s timeout, and `(target ** _UINT64) << ...` to 1,875 MB. Several such
# mutants overlapping their test files' memory is the likeliest reason, not proven on a runner,
# for the jobs that stop with "The runner has received a shutdown signal" (fundingspv in all 5
# runs 2026-11-10..12-08) and for `cosmic-ray exec` quitting part-way (spv/asert INCOMPLETE in 4
# of them). Under this cap the 4,189 MB mutant raises MemoryError at 3,166 MB, after 8.8 s, and is
# scored killed like any other failing test run. The cap applies to the clean baseline too, so a
# group whose honest tests need more fails loudly at step 3 instead of scoring under it.
MEM_LIMIT_MB="${MUTATION_MEM_LIMIT_MB:-4096}"
case "$MEM_LIMIT_MB" in
  ''|*[!0-9]*) echo "MUTATION_MEM_LIMIT_MB must be a whole number of MB (0 = no cap): $MEM_LIMIT_MB" >&2; exit 2 ;;
esac
if [ "$MEM_LIMIT_MB" -gt 0 ]; then
  ulimit -S -v $((MEM_LIMIT_MB * 1024)) || { echo "could not set the ${MEM_LIMIT_MB} MB memory cap" >&2; exit 1; }
  echo "(memory cap: ${MEM_LIMIT_MB} MB of address space per process)"
fi

# No assertion counting in mutation runs. tests/conftest.py's assertion floor (N13) needs pytest's
# enable_assertion_pass_hook, and with it on Python 3.12 (the CI runner's) ran the `transaction` test
# list in 145 s instead of 11 s (local, 2026-12-15); the 2026-12-15 runs' baseline took 135-159 s
# against 16 s on 2026-12-08, and groups that finished in 100-200 minutes hit 330. Both test commands
# below pass `-o enable_assertion_pass_hook=false`, and this variable tells the conftest that the
# floor is off on purpose (it needs both; see _audit_is_off_for_a_mutation_run).
export PYRXD_MUTATION_RUN=1
# pytest caches each rewritten test module, and the cache does not record whether the pass hook was
# on: a cache written by a normal run (hook on) would turn it back on here. Keep this run's own.
export PYTHONPYCACHEPREFIX="$WORK/pycache"

total=0; killed=0; surv=0; incomplete=0; no_report=0
for g in $GROUPS_REQUESTED; do
  # Sessions and the report of a shard carry its index, so shards can never resume or overwrite
  # each other's sessions (MUTATION_RESUME is keyed by the session path).
  sfx=""; [ -n "$SHARD" ] && sfx=".shard${SHARD}of$(group_shards "$g")"
  TESTS="$(group_tests "$g")"
  TIMEOUT="$(group_timeout "$g")"
  MARKER="$(group_marker "$g")"
  g_total=0; g_surv=0
  echo "== group: $g${sfx:+ ($sfx)} =="

  # 3. The group's own test list must be GREEN on unmutated source. cosmic-ray reads a non-zero
  #    exit as "mutant killed", so a red or uncollectable list scores 100% killed on every module
  #    — the most flattering possible number and a complete fiction. Time it too: the clean wall
  #    time is what a surviving mutant costs, and it is the basis for group_timeout above.
  base_t0=$(date +%s)
  # shellcheck disable=SC2086 # TESTS/MARKER are deliberately word-split argument lists
  if ! eval "\"$PYTEST\" $TESTS -q -p no:randomly -p no:cacheprovider -o addopts= -o enable_assertion_pass_hook=false --no-cov $MARKER" \
       >"$WORK/baseline-$g.log" 2>&1; then
    echo "ERROR: group '$g' clean-suite baseline is NOT green — every mutant would be scored" >&2
    echo "       'killed' and the result would be meaningless. See $WORK/baseline-$g.log" >&2
    tail -15 "$WORK/baseline-$g.log" >&2
    exit 1
  fi
  base_t1=$(date +%s)
  echo "  (clean-suite baseline green in $((base_t1 - base_t0))s)"

  for path in $(group_files "$g"); do
    name="${path//\//-}"
    cfg="$WORK/cr-$name$sfx.toml"; sess="$WORK/$name$sfx.sqlite"
    # `cosmic-ray exec` only runs jobs that have no result yet, so an existing session resumes
    # where it stopped. That is opt-in (MUTATION_RESUME=1) rather than automatic because the
    # session's mutation specs were computed from the source as it was at `init` time: resuming
    # across an edit to the module would mix results from two different files under one score.
    # Default is wipe-and-init, which is always correct. Resume is for picking a multi-hour group
    # back up after a timeout or a kill, when the tree has not moved.
    if [ -z "${MUTATION_RESUME:-}" ] || [ ! -s "$sess" ]; then
      rm -f "$sess"
    else
      echo "  (resuming existing session $sess)"
    fi
    cat > "$cfg" <<EOF
[cosmic-ray]
module-path = "src/pyrxd/$path.py"
timeout = $TIMEOUT
excluded-modules = []
test-command = "$PYTEST $TESTS -x -q -p no:randomly -p no:cacheprovider -o addopts= -o enable_assertion_pass_hook=false --no-cov $MARKER"

[cosmic-ray.distributor]
name = "local"
EOF
    f_t0=$(date +%s)
    # Skip `init` when the session already exists. cosmic-ray was observed (on 8.4.6, before the floor moved to 8.7.0) to leave both the
    # specs and the stored results intact when re-init'd over a populated session, so this is
    # belt-and-braces rather than a fix for a known wipe — but re-deriving specs is exactly the
    # step that would silently renumber them if the module had changed, so don't run it.
    if [ ! -s "$sess" ]; then
      cosmic-ray init "$cfg" "$sess" >/dev/null 2>&1
      # Shard straight after init, and only then: a resumed session was sharded when it was made.
      if [ -n "$SHARD" ]; then
        python "$(dirname "$0")/mutation_shard.py" "$sess" "$SHARD" "$(group_shards "$g")" || {
          echo "ERROR: could not shard $sess" >&2; exit 1; }
      fi
    fi
    # Its log is kept, not discarded: `cosmic-ray exec` quitting early left nothing to read.
    cosmic-ray exec "$cfg" "$sess" >"$WORK/exec-$name$sfx.log" 2>&1
    exec_rc=$?
    git checkout -- "src/pyrxd/$path.py" 2>/dev/null
    f_t1=$(date +%s)
    rep="$(cr-report "$sess" 2>/dev/null)"
    t="$(echo "$rep" | grep -oE 'total jobs: [0-9]+' | grep -oE '[0-9]+')"
    # `complete` is the number of mutants that actually RAN. It is not the same as `total jobs`
    # whenever a run was interrupted — and killed MUST be derived from it. Deriving killed as
    # (total - survived), as this script used to, counts every mutant that never executed as a
    # kill: a sweep stopped at 34% reported "87% killed" instead of the true 64% over the third
    # of the file it had reached. Observed on hd/wallet.py, 411 of 1201 complete.
    c="$(echo "$rep" | grep -oE 'complete: [0-9]+' | grep -oE '[0-9]+' | head -1)"
    s="$(echo "$rep" | grep -oE 'surviving mutants: [0-9]+' | grep -oE '[0-9]+' | head -1)"
    : "${t:=0}"; : "${c:=0}"; : "${s:=0}"
    pct=0; [ "$c" -gt 0 ] && pct=$(( (c - s) * 100 / c ))
    if [ "$c" -lt "$t" ]; then
      printf '  %-28s %4d/%d RAN  %4d killed  %4d survived  (%d%% of those run)  %ds  ** INCOMPLETE **\n' \
        "$path" "$c" "$t" "$((c - s))" "$s" "$pct" "$((f_t1 - f_t0))"
      incomplete=$((incomplete + 1))
      echo "    cosmic-ray exec exited $exec_rc; the end of its log:" >&2
      tail -5 "$WORK/exec-$name$sfx.log" | cut -c1-200 >&2
      # An OOM kill shows only in the kernel log. GitHub's runners allow `sudo -n`; elsewhere it
      # just prints nothing.
      { sudo -n dmesg 2>/dev/null || dmesg 2>/dev/null; } | grep -iE 'out of memory|oom-kill|killed process' | tail -3 >&2
    else
      printf '  %-28s %4d mutants  %4d killed  %4d survived  (%d%% killed)  %ds\n' \
        "$path" "$t" "$((c - s))" "$s" "$pct" "$((f_t1 - f_t0))"
    fi
    g_total=$((g_total + c)); g_surv=$((g_surv + s))
  done
  # g_total is the count that RAN, not the count that exists — see the per-file note above.
  gpct=0; [ "$g_total" -gt 0 ] && gpct=$(( (g_total - g_surv) * 100 / g_total ))
  printf '  %-28s %4d ran      %4d killed  %4d survived  (%d%% killed)\n' "[$g total]" "$g_total" "$((g_total - g_surv))" "$g_surv" "$gpct"
  total=$((total + g_total)); killed=$((killed + g_total - g_surv)); surv=$((surv + g_surv))

  # Persist the survivors. A count in a terminal tells the next person nothing actionable; this
  # writes file:line + enclosing definition + the exact source change, ready to triage.
  sessions=""
  for path in $(group_files "$g"); do sessions="$sessions $WORK/${path//\//-}$sfx.sqlite"; done
  # This was `|| true`, so a sweep that finished could end with no survivor list and still pass.
  # The list is the job's whole output (see the workflow's report-only note), so its absence fails.
  report="$REPORT_DIR/survivors-$g$sfx.md"
  # shellcheck disable=SC2086 # sessions is a deliberately word-split path list
  if ! python "$(dirname "$0")/mutation_survivors.py" "$report" $sessions || [ ! -s "$report" ]; then
    echo "ERROR: group '$g' finished its sweep but wrote no survivor list at $report" >&2
    no_report=$((no_report + 1))
  fi
done
# Fail closed on a broken run: zero mutants means cosmic-ray init/exec silently no-op'd (missing tool,
# wrong module path, env breakage) and the redirected stderr hid it — otherwise this would print
# "0% killed" and exit 0, indistinguishable from a healthy run to a CI consumer.
if [ "$total" -eq 0 ]; then
  echo "ERROR: cosmic-ray produced 0 mutants — the run is broken (tool missing, wrong path, or every step no-op'd). Failing." >&2
  exit 1
fi
tpct=$(( killed * 100 / total ))
printf 'TOTAL: %d mutants run, %d killed, %d survived (%d%% killed)\n' "$total" "$killed" "$surv" "$tpct"

# An interrupted sweep is not a baseline. The numbers above are honest about the mutants that ran,
# but they describe a fraction of the file, and cosmic-ray executes jobs grouped by operator rather
# than at random — so the fraction is not a representative sample and the rate cannot be quoted as
# the module's score. Fail, so a CI consumer cannot mistake a truncated run for a passing one;
# MUTATION_RESUME=1 picks the session back up rather than starting over.
if [ "$incomplete" -gt 0 ]; then
  echo "ERROR: $incomplete module(s) did not run to completion — the rates above cover only the" >&2
  echo "       mutants that ran and are NOT the modules' scores. Re-run with MUTATION_RESUME=1" >&2
  echo "       (and MUTATION_SESSION_DIR set) to finish them." >&2
  exit 1
fi

if [ "$no_report" -gt 0 ]; then
  echo "ERROR: $no_report group(s) have no survivor list; the run produced nothing to triage." >&2
  exit 1
fi

# Opt-in gate: when MUTATION_MIN_KILL_PCT is set, exit non-zero if the total kill rate is below it.
# Unset (the default) => report-only measurement. The score includes known equivalent mutants that
# cannot be killed (see docs/how-to/mutation-testing.md), so pick a threshold below 100.
MIN_KILL="${MUTATION_MIN_KILL_PCT:-}"
if [ -n "$MIN_KILL" ] && [ "$tpct" -lt "$MIN_KILL" ]; then
  echo "FAIL: total kill rate ${tpct}% < threshold ${MIN_KILL}% (MUTATION_MIN_KILL_PCT)" >&2
  exit 1
fi
