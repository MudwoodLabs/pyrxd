# How to use the local signing agent

**Who this page is for:** you're running several wallet commands in a session
and don't want to retype your mnemonic for each one — and you'd rather the seed
live in exactly one place you can see, not get re-entered at every prompt. The
`pyrxd agent` group unlocks the wallet **once** into a small foreground process;
the key never leaves it, and signing requests are served over a local socket.

```
unlock once  →  agent holds the seed  →  pyrxd wallet send … (signed by the agent)  →  lock
```

The seed is held in one process, is zeroized when you lock it (or on idle
timeout, or Ctrl-C), and every non-trivial spend is approved in the agent's own
terminal — not the terminal that asked for the signature.

---

## Start the agent

```console
$ pyrxd agent unlock
Mnemonic (input hidden):
pyrxd agent: unlocked. Serving on ~/.pyrxd/agent.sock.
  Per-spend confirmations appear in THIS terminal. Ctrl-C to lock and exit.
```

`unlock` prompts for the mnemonic once, then runs in the **foreground**, serving
signing requests on `<wallet dir>/agent.sock` (the socket sits next to the
wallet file, so `--wallet PATH` co-locates it). Leave this terminal open — spend
confirmations appear **here**, where you can see them. Press Ctrl-C to lock.
Ctrl-Z locks too: a suspended agent could not auto-lock, so it does not suspend.
Run the agent in a terminal (or tab) of its own and use another for your shell.
Unlock it with the same `--network` you send with (`pyrxd --network testnet agent
unlock`; it is a global option, written before `agent`): the prompt shows each
payee as an address on that network, so you can check it against the one you typed.

Two options worth knowing:

| Option | Default | What it does |
|---|---|---|
| `--idle-timeout SECONDS` | `900` | Auto-lock (zeroize the seed) after this many seconds with no activity. |
| `--auto-confirm-under PHOTONS` | `0` | A **budget for the whole unlock**: spends skip the approval while everything they pay to external payees **plus the network fee**, added up, stays **at or below** this. A spend whose change is more than one index past change you approved at the prompt is always asked. `0` = always confirm. |

So `pyrxd agent unlock --auto-confirm-under 100000` waves through small payments
until 100,000 photons in total have left the wallet unprompted, fee included, and
asks for everything after that. Spends you approve at the prompt do not use up the
budget. Change is checked too: a spend is let through unprompted only when each
change output goes at most one index past the highest change index you have
approved **at the prompt** in this unlock, on the same wallet chain; spends let
through without a prompt do not move that mark. The first spend with change is
therefore always asked, change sent without a prompt stays where a normal balance
scan finds it, and since `wallet send` moves change to a new index each time, about
every second spend with change is asked. Lock and unlock again to reset the budget.

---

## Use it from another terminal

With the agent live, run wallet commands as usual in a **second** terminal —
they detect the agent automatically (no flag, no env var). Today this is wired
into `wallet send`:

```console
$ pyrxd wallet send --to 1Qq…recipient --amount 50000

  Send:
    to address:  1Qq…recipient
    amount:      50,000 photons (0.00050000 RXD)
    network fee: …
    inputs:      1 UTXO(s)
    signed by:   agent

  Approve the spend in the agent's terminal to broadcast.
  If the agent asks, approve only if its prompt shows exactly these lines (after its header):
    send            50,000 photons  →  1Qq…recipient
    change      …  photons  →  1Ch…change (wallet 1/4)
    inputs      …
    fee         …
  Any other payee, change or fee means the request changed on its way to the agent: decline it.
```

Compare the agent's prompt with those lines before you type the code. A program
running as you can sit between `wallet send` and the agent and change the request
on the way (a different payee, an extra one, the change sent to the fee or to
another of your addresses). The agent's prompt shows each payee, each change
output with its address and wallet path, the inputs total and the fee of what it
would sign, and it refuses a transaction with a locktime it could not show, so a
difference there is the sign of it. It does not show which of your coins are
spent, only their total. If the agent signs something other than what `wallet send`
built, `wallet send` refuses to broadcast it and tells you to lock the agent.

When the agent is live, `wallet send` builds the transaction **watch-only** from
the account xpub (no mnemonic prompt), hands it to the agent to sign, and the
**agent's terminal** shows the authoritative confirmation prompt. To approve,
type the short code that prompt shows (for example `K7MQ`) and press Enter;
anything else, or no answer within the idle timeout, declines. The code is new
for every prompt, so an answer typed for an earlier prompt cannot approve a
later one. Then the send broadcasts. If no agent is running, `wallet send` falls back
to the in-process path and prompts for the mnemonic as normal.

> **Scope, honestly:** the agent currently signs for `wallet send`. Other
> signing commands (token transfers, deploys) still prompt for the mnemonic
> in-process — the agent-backed path is being extended outward from `send`.

---

## Check and stop the agent

```console
$ pyrxd agent status
agent: LIVE  (~/.pyrxd/agent.sock)
  account xpub: xpub…

$ pyrxd agent lock
agent locked (seed zeroized)
```

`status` reports whether an agent is live on this wallet's socket; `lock` tells
a running agent to zeroize the seed and shut down. The seed is also zeroized
automatically on the idle timeout and on Ctrl-C in the agent's terminal.

---

## What the agent does and doesn't protect

- **The seed lives in one process.** Other commands talk to it over a local Unix
  socket and never receive key material — they get *signatures*, not the seed.
- **You approve spends where the key is.** The confirmation prompt is on the
  agent's terminal, so a command that only talks to the agent's socket can't
  approve its own spend — a human at the agent has to. `--auto-confirm-under` is
  the one deliberate exception: a program running as you can spend up to the
  whole budget without being asked, so keep it at 0 unless you need it. It cannot
  send unprompted change further than one index past change you approved.
- **It does not defend against your own user account.** A program running as
  you can reach the agent's terminal: it can redraw the summary, read what you
  type, and, if the agent runs inside tmux, screen or an X11 terminal, read the
  code and type it itself. Run the agent in a plain terminal you are watching,
  and treat anything that runs as your user as able to approve a spend.
- **It is not a hardware wallet or an HSM.** The key is in your machine's
  memory while unlocked. The agent reduces *re-entry* and *exposure surface*
  (one process, zeroized on lock/idle); it does not move the key off the host.
  Lock it when you're done.

---

## See also

- [Your first Radiant transaction](../tutorials/your-first-radiant-transaction.md)
  — the in-process `wallet send` flow the agent replaces.
- [Receive funds and check your balance](receive-and-check-balance.md) — the
  read-only commands need no agent and no mnemonic.
