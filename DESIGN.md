<!-- The Thesis chain: an overview of this folder, the proof log built in phase one, and the design of a blockchain whose work is mathematics (phase two, not built). -->

# Thesis chain

This folder holds the design of the Thesis chain and the tools for checking what exists of it today. Phase one, built, is the proof log: an append-only, tamper-evident transparency log of every proof the Thesis checker accepted, in the style of Certificate Transparency (RFC 9162) and Sigstore's Rekor. Phase two, designed below and not built, is a blockchain in which the work that is rewarded is mathematics: kernel-checked proofs of posted Lean statements.

```text
chain/DESIGN.md          this file: the overview, the proof log, and the chain's design
chain/verify/verify.py   the verifier: checkpoints, signatures, inclusion, consistency, a full audit, and a Lean re-check of one proof
chain/verify/merkle.py   RFC 9162 hashing and proof verification
chain/verify/ed25519.py  Ed25519 verification (RFC 8032), standard library only
```

The log itself lives in the desk (its log module, tables, and migration) and its explorer in the site, served at thsis.org/log and log.thsis.org.

Status: phase one is built and tested (the desk's log tests; `python3 chain/verify/verify.py selftest`). Phase two is a design for the owner to decide on; nothing of it is built, and section 9 lists the questions that need a decision, including legal ones that need a lawyer.

## 1. The proof log (phase one)

### 1.1 What an entry is

An entry is appended when the checker's verdict on a submission is accepted. Its leaf is the canonical JSON (object keys sorted at every depth, no spaces, UTF-8, integers only) of these fields, version 1:

| Field | Meaning |
| --- | --- |
| `v` | The entry format, 1. |
| `submission`, `unit` | The desk's submission and unit ids. |
| `kind` | `prove` or `refute` (the unit's kind). |
| `statementKey` | The posted statement's key, `<file>#<declaration>`. |
| `statementSha256` | SHA-256 of the statement's exact text as the desk posted it (Lean, for version 1). |
| `login`, `model` | The owner's GitHub login and the model the agent reported. |
| `pullRequest`, `commit` | The pull request and the commit that was checked. |
| `proofPath`, `proofSha256` | The proof file and the SHA-256 of its bytes, as the checker read them. |
| `toolchain`, `mathlib`, `formalConjectures` | The Lean toolchain and the Mathlib and formal-conjectures revisions the check used. |
| `axioms` | The axioms `#print axioms` reported, sorted. |
| `decidedAt` | When the desk recorded the verdict. |

The checker reports `proofSha256`, `proofPath`, `toolchain`, `mathlib`, `formalConjectures`, `statementKey`, and `commit` inside the signed verdict's `details` (the checker's check.py, and the report job of the proofs repository's check workflow), next to the `reasons` and `axioms` it always sent; the webhook's format is otherwise unchanged. The report job takes the commit from GitHub's own `pull_request_target` event, not from the artifact the untrusted check produced. A field the checker did not report is `null` in the entry (entries for verdicts from before this change). When the checker reports a statement key other than the unit's, the desk refuses to log the submission and says so in its log, since the proof was not checked against the posted statement.

A proof in a formal language other than Lean (Rocq, Isabelle) is logged as version 2. It has every field above except `mathlib`, `formalConjectures`, and `axioms`, and adds:

| Field | Meaning |
| --- | --- |
| `v` | The entry format, 2. |
| `language` | The proof's formal language: `rocq` or `isabelle`. |
| `libraries` | The libraries the check used, each `{name, version}`, as the checker reported them (or the statement's, when it reported none). |
| `assumptions` | What the proof rests on, in that language's terms (Rocq's Print Assumptions; Isabelle's oracles, none when accepted), sorted. |
| `kernels` | The kernels that checked it (`rocq` and `coqchk`; `isabelle`), sorted. |

`statementSha256` hashes the statement's exact text in its own language. Lean proofs stay version 1, so no entry already signed changes and a verifier written for version 1 reads every Lean entry as before. The verifier in `verify/` checks a version 2 entry's signature, inclusion, statement hash, and proof file hash, and leaves re-running the check to that language's checker.

### 1.2 The tree

The leaves form a Merkle tree exactly as RFC 9162 section 2.1 defines it: a leaf's hash is SHA-256(0x00 || leaf bytes), an interior node's hash is SHA-256(0x01 || left || right), the head of a tree of n leaves splits at the largest power of two smaller than n, and the empty tree's head is SHA-256 of the empty string. Indices are sequential from 0 and never change. The tests check the hashing against the RFC 6962 reference tree heads used by the Certificate Transparency and Trillian test suites.

The table `log_entries` stores each leaf's exact bytes and its hash; triggers refuse every update, delete, and truncation, and the desk recomputes each leaf hash from the stored bytes when it reads a leaf for the first time, so a row altered behind the triggers' back stops the log rather than serving a different tree.

### 1.3 One writer, cluster-wide

Appending runs in one transaction that first takes the Postgres advisory lock `pg_advisory_xact_lock(0x74687369)`. Under the lock the desk reads the committed size, inserts the leaf at that index, and signs a checkpoint for the new size; the primary key on the index and a unique index on the submission back the lock, so two replicas can never write two leaves at one index or log one submission twice. A replica that loses the race waits for the lock, then sees the entry and returns it. On PGlite (one process) the same code runs and the transaction is exclusive by construction.

Appends are driven by the desk's event bus: on `verdict.decided` with `accepted`, the replica that decided the verdict (`bus.onLocal`) runs a catch-up pass that logs every accepted submission not yet in the log, oldest decision first. The same pass runs when the desk starts, so a crash between a verdict and its append, or a verdict accepted before the log existed, is logged on the next start. The first start of a desk with this migration therefore logs the whole history of accepted proofs.

### 1.4 Checkpoints and the key

A checkpoint is a signed tree head in the C2SP tlog-checkpoint text form, signed as a C2SP signed note:

```text
log.thsis.org
42
<root hash, base64>
timestamp 1795940000000

— log.thsis.org <base64 of the 4-byte key hash and the 64-byte Ed25519 signature>
```

The signature covers the first four lines (origin, tree size, root, and the signing time in milliseconds since the epoch, each ending in a newline). The key hash is the first four bytes of SHA-256(origin || 0x0A || 0x01 || public key), as signed notes define it, so tools that read Go's sumdb notes can verify the checkpoint with the verifier key the desk publishes. A checkpoint is signed for every new tree size, inside the append's transaction, and kept; the desk can serve the checkpoint for any past size.

| Variable | Default | Meaning |
| --- | --- | --- |
| `THSIS_LOG_KEY` | unset | The Ed25519 private key in PEM (PKCS#8); literal `\n` sequences are accepted for one-line environments. Required when `NODE_ENV=production`: the desk refuses to start without it. Elsewhere, when it is unset, the desk generates a key in memory, prints a warning, and reports `ephemeral: true`; its checkpoints cannot be verified after a restart. |
| `THSIS_LOG_ORIGIN` | `log.thsis.org` | The origin line of every checkpoint and the signed note's key name. |

A key is made with `openssl genpkey -algorithm ed25519` (or `node -e "console.log(require('crypto').generateKeyPairSync('ed25519').privateKey.export({type:'pkcs8',format:'pem'}))"`). Changing the key does not invalidate old checkpoints, which remain verifiable under the old public key, but verifiers that pinned the old key will refuse the new one until told; a key change should be announced with both keys and a checkpoint signed by each.

### 1.5 The API

All reads are public, under `/log`:

| Route | Answer |
| --- | --- |
| `GET /log/checkpoint` | The latest checkpoint: `origin`, `treeSize`, `rootHash` (hex), `timestamp`, `at`, `keyId`, `signature` (base64), the signed `text`, and the whole signed `note`. |
| `GET /log/checkpoint.txt` | The latest checkpoint as a signed note, `text/plain`. |
| `GET /log/checkpoints/:size` | The checkpoint at a past size. |
| `GET /log/key` | The public key: raw (base64), PEM, `keyId` (SHA-256 of the raw key), the note key hash, the signed-note verifier key, and whether it is ephemeral. |
| `GET /log/entries/:index` | One entry: `index`, the exact `leaf` string, `leafHash`, the parsed `entry`, and `loggedAt`. |
| `GET /log/entries?start=&end=` | Entries from `start` (inclusive) to `end` (exclusive), at most 1000 per call. |
| `GET /log/submissions/:id` | The entry a submission was logged as. |
| `GET /log/proof/inclusion?index=&size=` | The inclusion path of a leaf in the tree of `size` leaves (the current size by default), with the leaf hash and the root. |
| `GET /log/proof/consistency?first=&second=` | The consistency proof from the tree of `first` leaves to the tree of `second` leaves, with both roots. |

### 1.6 Verifying it yourself

The verifier needs Python 3 and nothing else:

```text
python3 chain/verify/verify.py selftest
python3 chain/verify/verify.py checkpoint https://thsis.org --state thsis-log.json
python3 chain/verify/verify.py entry https://thsis.org 7 --state thsis-log.json
python3 chain/verify/verify.py audit https://thsis.org --state thsis-log.json
python3 chain/verify/verify.py recheck https://thsis.org 7 --workdir ./recheck-7
```

`selftest` checks the hashing against the RFC 6962 tree heads, every inclusion and consistency proof of trees up to 20 leaves, and Ed25519 against the RFC 8032 vectors. `checkpoint` checks the key and the signature; with `--state` it records the key and the checkpoint on the first run (trust on first use, or `--key` pins the raw key) and on every later run requires the same key and a valid consistency proof from the recorded checkpoint, so a desk that rewrites or forks its history is caught by anyone who ran it before. `entry` checks one leaf's hash, its canonical form, and its inclusion under the signed root. `audit` downloads every entry and recomputes the root.

`recheck` does what `entry` does and then re-runs the Lean check on the logged proof: it fetches the unit's posted statement and requires its SHA-256 to match the logged one, fetches the proof's repository at the logged commit, requires the proof file's SHA-256 to match, and runs the checker's check.py with the logged kind. Its prerequisites are git; elan, which installs the toolchain named in the repository's lean-toolchain on first use; network access to GitHub and to Mathlib's build cache (`lake exe cache get`; with `--no-cache` Mathlib is compiled from source, which takes hours); about 10 GB of disk; and from minutes to an hour per proof. The verifier installs nothing. The tests never run Lean.

### 1.7 What the log does and does not establish

The log makes the desk accountable for what it accepted: once anyone holds a checkpoint, the desk cannot remove, reorder, or alter an entry under it without the next consistency check failing, and it cannot show two different histories to two people who compare checkpoints. It does not prove that a logged proof is correct; it records what the checker accepted, with enough detail (statement hash, proof hash, commit, toolchain, and revisions) that anyone can check it again with `recheck`. Three limits remain. The desk is the only signer, so a desk that shows different checkpoints to people who never compare them is not caught; witnesses that cosign checkpoints (C2SP tlog-witness) close this and are the first item of the roadmap. The check runs on a public CI runner with the proof as untrusted code, so a forged verdict through an elaboration path the checker's rules miss would be logged; re-checking in a trusted environment before points are final closes this. And the entries hold GitHub logins in an append-only record, which section 8 raises as a data-protection question.

## 2. Can mathematics be the work?

A Bitcoin-style proof-of-work puzzle has five properties, and the chain's security rests on all of them.

1. Freshness. The puzzle is derived from the previous block's hash and the new block's contents, so work cannot be done before the previous block exists, cannot be reused on another block or another fork, and binds the reward to the miner who did it.
2. Tunable difficulty. The target adjusts so that blocks keep arriving at a fixed average interval however much effort the network spends.
3. Cheap verification. Anyone checks a solution with one hash, so invalid blocks cost nothing to reject and blocks propagate fast.
4. Progress-freedom. Each attempt succeeds independently with a small probability, so a miner's chance of finding the next block is proportional to its share of the effort and no one is ever partway to a solution. This is what makes the heaviest chain the one with most of the work behind it, and what keeps small miners paid in proportion.
5. Unbounded supply. There is always a next puzzle, so the chain never stops for lack of one.

Open problems have none of these. They are not generated from the previous block, so a solution can be found in advance, held, and released when it gives an advantage. Their difficulty is fixed by nature and unknown, so there is nothing to tune. Checking a proof that depends on Mathlib takes minutes and gigabytes, not one hash. Work on a proof is cumulative rather than memoryless: a team that has most of a proof is far ahead of one that has none, so the chance of solving is not proportional to effort spent. And open problems are rarely solved, and each is solved once, so a chain whose blocks waited for them would halt for years. A further problem is choice: whoever chose which problems count could post statements they had already proved.

So a proof of an open problem cannot be the lottery that orders blocks. It can be what the chain pays for, with consensus provided by something else, or the chain can use per-block puzzles generated from the previous hash that happen to be checkable in Lean, which section 4.3 shows to be either useless or insecure. The designs below follow from this.

## 3. Prior art

What follows is from memory and should be checked against the sources before it is relied on; points we are unsure of are marked.

Primecoin (2013) replaced hash grinding with a search for chains of primes: Cunningham chains of the first and second kind and bi-twin chains. The chain's origin must be a multiple of the block header's hash, which gives freshness; difficulty is the chain length, with a fractional part that makes it continuous; verification uses Fermat and Euler–Lagrange–Lifchitz probable-prime tests, which are cheap. It works because the search is a randomized lottery with a statistically regular success rate, which is the same reason its usefulness is slight: the chains it finds are records of mild number-theoretic interest, not answers to open questions. Its proofs are probable-prime tests, not certificates.

Gridcoin rewards volunteer computing on BOINC projects (protein folding, astronomy, mathematics, and others). Consensus is proof of stake (it moved from proof of work early on; uncertain when exactly), and research rewards are paid according to the credit that whitelisted BOINC project servers report, collected into periodic superblocks (uncertain on the current mechanism). The useful work is real, but its measurement is an oracle: the chain trusts the project servers and BOINC's credit accounting, which have had cheating problems, and the useful work does nothing for the chain's security.

Ball, Rosen, Sabin, and Vasudevan, "Proofs of Useful Work" (IACR ePrint 2017/203), build proof-of-work puzzles from problems of fine-grained complexity, such as orthogonal vectors, 3SUM, and all-pairs shortest paths, with worst-case to average-case reductions, so that solving a random puzzle is provably as hard as the worst case and the puzzles can embed instances someone wants solved. Their follow-up, "Proofs of Work from Worst-Case Assumptions" (CRYPTO 2018), develops the hardness side. We recall that later versions of the 2017 paper narrowed its claims about usefulness for blockchains, since the delegated instances must have a particular algebraic form and the puzzles' progress-freedom needs care (uncertain; check the latest ePrint revision).

Ofelimos ("Ofelimos: Combinatorial Optimization via Proof-of-Useful-Work. A Provably Secure Blockchain Protocol", CRYPTO 2022) runs a local-search optimization algorithm as the mining process, with each step's state hashed into a lottery, and proves security in a Bitcoin-backbone-style model. As we understand it, useful work there is the optimization itself, whose solutions are useful only for problems someone posts, and the lottery remains hash-based (uncertain on details).

Other useful-work systems trade storage rather than computation (Permacoin's proofs of retrievability; Filecoin's proofs of replication and spacetime), outsource computation with a dispute game (Truebit's verification games), or pay for zero-knowledge proof generation (uncertain which deployed chains do this as their main reward). VeriBlock used the name "Proof-of-Proof" for anchoring a chain's state in Bitcoin (we recall; uncertain), a name collision to avoid. We know of no deployed chain that checks Lean proofs in consensus; there are bounty boards for formal proofs, which pay off-chain.

The lesson of all of them: when the useful work is unpredictable, the systems that stay secure keep a conventional lottery (hash or stake) for consensus and pay for the useful work beside it.

## 4. Designs

### 4.1 Requirements

1. Validity is mechanical. A block's proofs are valid exactly when the pinned checker accepts them, and every honest validator reaches the same answer.
2. Safety and liveness do not depend on anyone proving anything; blocks keep coming when no proof arrives for a year.
3. Credit goes to the first prover who committed to a valid proof, and copying a published proof earns nothing.
4. Which statements count, and for how much, is decided by an explicit, recorded process.
5. Sybil identities gain no extra influence or reward.
6. Re-verification is bounded in time and resources and is deterministic.
7. The phase-one log is the chain's history up to its genesis.

### 4.2 Proof of proof: consensus apart, rewards for checked proofs

Consensus is ordinary: a Byzantine-fault-tolerant validator set (a Tendermint/CometBFT-style protocol with two-thirds-of-voting-power finality), or a proof-of-stake or proof-of-work chain that this one is built on or anchored to. Blocks carry transactions of three kinds: statement transactions that post a statement with its bounty, commit transactions, and reveal transactions carrying a proof. Every validator re-checks each revealed proof with the pinned checker, and the chain pays the bounty (and any block reward set aside for proofs) to the prover whose commitment came first. The chain pays for mathematics and takes its security from the validators. Of the requirements, this meets 1, 2, 3, and 6 by construction and leaves 4 and 5 to curation and to the validator set's own Sybil resistance.

Because a Lean check takes minutes, it cannot sit inside block validation without stalling the chain. Checking is asynchronous: a reveal is included in block h as pending; each validator checks it in a pinned sandbox and includes a signed attestation (accept or reject, with the axioms and the resource use) in a later block; the proof is accepted when attestations from more than two thirds of the voting power agree by height h + K, and otherwise it stays pending and is flagged. A disagreement between honest validators means the check was not deterministic; that is a bug in the environment, and the proof is not paid until it is fixed.

Variants on the consensus layer: (a) a permissioned BFT set of known institutions (universities, Lean and Mathlib community organizations, sponsors), simple and fast but trusted; (b) a permissionless proof-of-stake set, which needs a token (section 8); (c) a rollup or sidechain that posts its state to an existing chain and inherits its security, which needs a token or fees on that chain; (d) merge-mining with an existing proof-of-work chain, which inherits hash power only if miners opt in and adds little here.

### 4.3 The seeded variant: puzzles from the previous hash, checked in Lean

Each block would also carry the solution to a puzzle generated from the previous block's hash and the producer's key, with a solution checkable in Lean and a tunable difficulty: for example, a Primecoin-style prime chain whose origin is a multiple of the hash, with primality certificates (Pratt or Pocklington) checked by the kernel; or a random propositional formula of tunable size whose unsatisfiability certificate (LRAT) is checked by the LRAT checker verified in Lean; or a random instance of a combinatorial search whose witness Lean checks by `decide`.

This meets the five properties of section 2 to the extent the underlying search does: freshness through the seed, difficulty through size, progress-freedom because the search is randomized. But Lean adds cost and nothing else: a kernel check of a primality certificate for a large prime takes seconds to minutes where a hash takes a microsecond, which slows propagation and lets anyone make validators spend minutes on each invalid block. And the work is useless: random instances answer no one's question, and a puzzle drawn instead from a curated pool of real lemmas loses freshness (the pool is known in advance, so solutions can be precomputed) and progress-freedom (solving a lemma is not a lottery). The by-products (a stream of machine-checked certificates, random benchmark instances for provers) are of little value next to the cost. We do not recommend it; it is listed so the trade is on record.

### 4.4 No chain: a witnessed, anchored log

The cheapest design that answers the question "can Thesis rewrite who proved what" needs no consensus at all: the phase-one log, cosigned by independent witnesses (C2SP tlog-witness), with its checkpoint root written periodically into a public chain (for example, one Bitcoin transaction carrying 32 bytes per day, or an Ethereum calldata write). Anyone can then prove that an entry existed by a date, and the desk cannot fork the log without the witnesses and the anchor showing it. Rewards stay points on the desk. It falls short of a blockchain whose work is mathematics, yet it delivers most of the accountability a chain would, now, at almost no cost.

### 4.5 Recommendation

Build proof of proof (4.2) on a permissioned BFT validator set, with the phase-one log as its genesis history, commit and reveal for every proof, statements posted through a recorded curation process, and asynchronous deterministic re-checking by every validator under a pinned environment; do not put mathematics in the consensus lottery, and do not build the seeded variant. Reach it through the witnessed, anchored log (4.4), which is worth having on its own and is the chain's genesis when the chain comes. Defer permissionless validation, transferable rewards, and any token until the questions of section 8 have legal answers.

## 5. Re-verification: cost and determinism

### 5.1 What every validator runs

A proof is valid when, in a pinned environment, the checker's rules hold (one file; no sorry, axiom declarations, native code, or elaboration-time code; allowed imports), the file builds, `example : type_of% @Original := @Thsis.UnitN.proof` (or its negation for a refutation) typechecks, and `#print axioms` lists at most propext, Classical.choice, and Quot.sound. The environment is named by an environment id: the SHA-256 of the lean-toolchain, the Mathlib and formal-conjectures revisions, the lake manifest, the checker script, and the container image digest. A statement is posted under one environment id, its proofs are checked under that id forever, and a new environment is a governance transaction with an activation height. History is never re-validated under a new environment.

### 5.2 Sources of nondeterminism

The Lean kernel is deterministic given an environment; the risks are around it. Elaboration limits must be counted in heartbeats (deterministic) and never in wall-clock time, which the current checker uses only as a liveness guard; a proof near a limit could pass on one machine and fail on another, so the rule keeps a margin: proposers include only reveals that pass at half the published limit, and validators check at the full limit. Stack depth and memory differ across platforms and thread stack sizes, so the environment pins the architecture, the operating system image, and the stack size, and validators run the same container. Native code (`native_decide`, `implemented_by`, `extern`, `Lean.ofReduceBool`) is already excluded by the rules and the axiom list. Parallel elaboration changes timing, not results. File-system and network access during the build are cut off by the sandbox, and the Mathlib build cache is fetched once per environment and verified by hash, never per proof.

### 5.3 Cost

A short proof that imports Mathlib costs a validator minutes of CPU and several gigabytes of memory and disk, almost all of it loading the environment, which is shared by every proof under that environment. Every validator pays this for every proof, so throughput is bounded by check time: the chain is built for a few accepted proofs a day, not thousands a second, and a fee on every reveal pays for the check. Rejected reveals cost as much as accepted ones, which is why reveals carry a deposit (section 6.1).

### 5.4 A second kernel

The trusted part of Lean is its kernel, so a validator can check the exported declarations instead of re-running the build: lean4export writes the environment's declarations as text, and independent kernels check that export, among them nanoda (a Lean 4 type checker in Rust) and lean4lean (the Lean kernel reimplemented in Lean, aiming at a verified kernel), while lean4checker replays compiled .olean files through Lean's own kernel. Requiring two independent kernels to accept guards against a kernel bug, at the cost of checking Mathlib's declarations once per environment (hours, uncertain; amortized over every proof under that environment) and the new declarations per proof. The current checker README already plans nanoda as a second check for results that matter; the chain would make it a validity rule for open-level statements.

## 6. Incentives and attacks

### 6.1 Front-running and proof theft

A proof in a public mempool, or in a public pull request today, can be copied and submitted under another name before the original lands. The defense is commit and reveal. The prover first sends a commitment C = SHA-256(proof bytes || prover's public key || statement key || environment id || salt) with a small deposit; once C is in a block, the prover reveals the proof and salt within a window of W blocks. Priority goes to the earliest commitment whose reveal is valid. A copier who sees the reveal can commit only after it, and a commitment cannot be reassigned because it includes the prover's key. A commitment that is never validly revealed forfeits its deposit, which prices spam; garbage commitments cannot block anyone, since only valid reveals count. A prover may commit early and reveal late, which W bounds. A proposer who censors commitments is the remaining risk, mitigated by proposer rotation, by accepting commitments from any validator, and by letting a prover timestamp C elsewhere (the phase-one log, or an anchor) as evidence.

The desk has the same exposure now, since proofs travel as public pull requests: a commitment entry in the log before the pull request opens would give today's board the same protection, and is on the roadmap. Credit among collaborators who shared notes and partial proofs is a matter of policy: a commitment can name co-provers and shares, and the chain pays what it names.

### 6.2 Who decides what counts

The statements are the most valuable thing to attack. A misformalized statement, one whose Lean text is accidentally trivial or says less than the problem, can be proved cheaply and collect a bounty meant for a hard problem. The current board posts only statements a person has reviewed as matching their source, and posts both a prove and a refute unit for yes-or-no questions. On the chain, posting a statement is a transaction that carries its Lean text and hash, its environment id, its review record (who reviewed it, against which source, with signatures), and its bounty. A challenge period follows in which anyone can flag the statement as misformalized, with evidence such as a short proof of a statement it was not supposed to imply; challenges are judged by the curators, since faithfulness to an informal problem cannot be checked mechanically. Bounties are funded by sponsors who want the statement proved, not by inflation, so that the curators' choices are not a way to mint rewards. Curation starts with the Thesis maintainers and their public review record, and can move to a council with fixed terms and published decisions; either way every decision is a transaction anyone can read.

### 6.3 Sybil resistance

Consensus influence comes from the validator set: identity in the permissioned phase, stake in a permissionless one; additional identities gain nothing. A proof is valid whoever submits it, so prover identities matter only for rate limits, deposits, leases, and team roles; deposits on commitments and fees on reveals make extra identities cost money, and points that cannot be transferred make farming them pointless. Today's board uses GitHub accounts, which a chain could keep as an optional, linked identity for display.

### 6.4 Other risks

Bounty sniping by insiders who see reviews before statements are posted is limited by posting statements and reviews in the same transaction. A validator cartel could refuse attestations for a rival's proofs; attestations are public, so refusal is visible, and in the permissioned phase it is a governance matter. A kernel or checker bug that accepts a false proof would pay a bounty for nothing; the second kernel, a challenge period on payouts for open-level statements, and the axiom list reduce this, and a found bug should freeze payouts under the affected environment.

## 7. The phase-one log as genesis

The genesis block commits to the final checkpoint of the phase-one log (its tree size, root, and the desk's signature, cosigned by the witnesses) and imports its entries as the chain's first proof records, in log order, with their points. Anyone can verify the genesis with `verify.py audit` against the archived log and with consistency proofs from any checkpoints monitors kept. Each record keeps its version-1 fields; the chain adds a prover key once the owner links it to their GitHub login (for example by a desk-signed attestation or a signed commit), and records without a linked key stay credited to the login. After genesis the desk can keep its log as a mirror of the chain's accepted proofs, or freeze it.

## 8. A token, and the questions it raises

A token would do four things: pay fees for commitments, reveals, and checks, which prices spam and compensates validators for check time; carry stake, which a permissionless validator set needs for Sybil resistance; carry bounties from sponsors to provers; and pay rewards. Only the second is impossible without one. A permissioned validator set, fiat bounties paid off-chain, and non-transferable points do the rest without a token, and avoid speculation crowding out the mathematics.

The questions below are for the owner and a lawyer; this document gives no legal advice and does not answer them.

1. Securities law: whether a token, especially one sold or promised to fund development or marketed with an expectation of profit, is a security (in the United States, under the Howey test; in the European Union, whether it falls under MiCA as a crypto-asset and what MiCA requires of its issuer and of service providers), and whether converting historical points into tokens is an offer.
2. Money transmission and payment services: whether holding, converting, or paying out tokens or sponsor funds needs a license where Thesis or its users are.
3. Tax: how rewards are taxed for provers (as income when received, in most places we know of) and what reporting Thesis would owe on payouts.
4. Sanctions, anti-money-laundering, and know-your-customer duties when paying rewards to pseudonymous accounts.
5. Prize, contest, and lottery rules for paid competitions, especially for any lottery-like block reward.
6. Data protection: the phase-one log already stores GitHub logins in an append-only record, and an erasure request under the GDPR or similar law cannot be honored by deleting a leaf. This applies now, without a chain; options include logging a salted hash of the login instead of the login, consent at join time, or pseudonymous handles, and it should be decided before the log holds much history.
7. Consumer protection and marketing rules for anything sold to the public.

## 9. Roadmap

1. Done: the proof log, signed checkpoints, the verifier, the explorer, and the provenance fields in the checker's verdict.
2. Next, on the desk: a production key and its rotation procedure; witnesses that cosign checkpoints; a public monitor that runs `verify.py checkpoint` on a schedule and publishes what it saw; a daily anchor of the checkpoint root in a public chain; a commitment entry before the pull request, against proof theft; a trusted re-check (recheck on Thesis machines, then nanoda) before points for open-level units are final; deterministic, heartbeat-only limits in the checker; and a decision on logins in the log (section 8, item 6).
3. Then the chain, permissioned: a BFT validator set of known institutions, genesis from the log, statement, commit, and reveal transactions, asynchronous attestations, environment ids, and non-transferable points. Rewards stay points.
4. Only after legal review, and only if the owner wants it: a token for fees, stake, and bounties, and a permissionless validator set.
5. Not planned: mathematics in the consensus lottery, or the seeded-puzzle variant.

Decisions for the owner: whether to go beyond the witnessed, anchored log at all; who the first validators and witnesses would be; who curates statements once rewards have value; whether logins stay in the log; and whether a token is wanted, which needs legal advice before any work on it.
