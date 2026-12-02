<picture>
  <source media="(prefers-color-scheme: dark)" srcset="https://thsis.org/brand/readme-dark.png">
  <img alt="Thesis" src="https://thsis.org/brand/readme-light.png" width="100%">
</picture>

# Thesis chain

The proof log's design and its independent verifier. Every proof the Thesis checker accepts is appended to an append-only Merkle tree with signed checkpoints, in the style of Certificate Transparency (RFC 9162); the verifier here lets anyone check that record without trusting Thesis.

## Verify the log

```bash
python3 verify/verify.py checkpoint https://api.thsis.org --state thsis-log.json   # the latest checkpoint's signature
python3 verify/verify.py entry https://api.thsis.org 7 --state thsis-log.json      # one entry and its inclusion proof
python3 verify/verify.py audit https://api.thsis.org --state thsis-log.json        # every entry, and the root
python3 verify/verify.py selftest                                                  # the verifier's own tests
```

The verifier uses only Python's standard library; `--state` remembers the log's key and the last checkpoint seen, so a later run also checks that the log only grew. `recheck` re-runs the Lean check on a logged proof. The design, including the entry format and the chain that may follow, is in DESIGN.md.
