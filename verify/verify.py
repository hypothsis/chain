# The Thesis proof log verifier: fetches checkpoints and entries from a desk, checks signatures, inclusion, and consistency, audits the whole tree, and re-checks a logged proof with the Lean checker (Python 3 standard library only).
"""Verify the Thesis proof log yourself.

Usage (DESK is the desk's API base, for example https://thsis.org or http://localhost:3176):

  python3 chain/verify/verify.py selftest
  python3 chain/verify/verify.py checkpoint DESK [--state FILE] [--key BASE64]
  python3 chain/verify/verify.py entry DESK INDEX [--state FILE] [--key BASE64]
  python3 chain/verify/verify.py audit DESK [--state FILE] [--key BASE64]
  python3 chain/verify/verify.py recheck DESK INDEX --workdir DIR [--checker checker/scripts/check.py] [--no-cache] [--timeout SECONDS]

checkpoint: fetches the desk's key and latest signed checkpoint and checks the Ed25519 signature. With --state, the first run records the key and the checkpoint (trust on first use, unless --key pins the raw public key in base64); every later run requires the same key and a valid consistency proof from the recorded checkpoint to the new one, so a desk that rewrites or forks its history is caught. The state file is then advanced.

entry: checks a checkpoint as above, fetches entry INDEX, recomputes its leaf hash from the exact leaf bytes, checks that the leaf is canonical JSON, and checks its inclusion proof against the signed root.

audit: downloads every entry up to the signed tree size, recomputes every leaf hash and the root, and compares the root with the signed checkpoint.

recheck: everything `entry` does, then re-runs the Lean check on the logged proof. It fetches the unit's posted statement from the desk and requires its SHA-256 to match the logged one, fetches the proof's repository at the logged commit, requires the proof file's SHA-256 to match the logged one, and runs the checker (checker/scripts/check.py) on it with the logged kind. Prerequisites: git; elan (https://github.com/leanprover/elan), which installs the Lean toolchain named in the repository's lean-toolchain on first use; network access to GitHub and to the Mathlib build cache (`lake exe cache get`, skipped with --no-cache, in which case Mathlib is built from source, which takes hours); about 10 GB of disk for Mathlib's build; and from a few minutes to an hour for the check. Nothing here installs Lean for you.

Exit status: 0 when everything checked holds, 1 when a check fails, 2 on a usage or network error.
"""

import argparse
import base64
import hashlib
import json
import re
import subprocess
import sys
import urllib.error
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import ed25519  # noqa: E402
import merkle  # noqa: E402

UA = {"user-agent": "thsis-verify", "accept": "application/json"}


class Failed(Exception):
    """A check that did not hold."""


def fetch(desk: str, path: str):
    url = desk.rstrip("/") + path
    req = urllib.request.Request(url, headers=UA)
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            return json.loads(r.read())
    except urllib.error.HTTPError as e:
        raise SystemExit(f"error: {url} answered {e.code}: {e.read()[:300].decode(errors='replace')}")
    except (urllib.error.URLError, OSError) as e:
        raise SystemExit(f"error: could not reach {url}: {e}")


def ok(msg: str):
    print(f"ok    {msg}")


def check(cond: bool, msg: str):
    if not cond:
        raise Failed(msg)
    ok(msg)


def b64(s: str) -> bytes:
    return base64.b64decode(s, validate=True)


def checkpoint_text(origin: str, size: int, root_hex: str, timestamp: int) -> str:
    return f"{origin}\n{size}\n{base64.b64encode(bytes.fromhex(root_hex)).decode()}\ntimestamp {timestamp}\n"


def verify_note(note: str, origin: str, raw_key: bytes, text: str) -> bool:
    """The C2SP signed note: the text, a blank line, then `— <origin> base64(keyhash4 || signature)` lines; one must verify."""
    if not note.startswith(text + "\n"):
        return False
    key_hash = merkle.sha256(origin.encode() + b"\n\x01" + raw_key)[:4]
    for line in note[len(text) + 1 :].splitlines():
        m = re.fullmatch(r"— (\S+) (\S+)", line)
        if not m or m.group(1) != origin:
            continue
        blob = b64(m.group(2))
        if blob[:4] == key_hash and ed25519.verify(raw_key, text.encode(), blob[4:]):
            return True
    return False


def verified_checkpoint(desk: str, pinned_key: str | None, state_file: Path | None):
    """The latest checkpoint, its signature checked, and, with a state file, its consistency with the last one seen."""
    key = fetch(desk, "/log/key")
    raw = b64(key["publicKey"])
    check(len(raw) == 32 and ed25519.raw_from_spki_pem(key["pem"]) == raw, "the desk's raw key and PEM are the same Ed25519 key")
    check(hashlib.sha256(raw).hexdigest() == key["keyId"], f"the key id is SHA-256 of the key ({key['keyId'][:16]}…)")
    state = json.loads(state_file.read_text()) if state_file and state_file.exists() else None
    if pinned_key:
        check(b64(pinned_key) == raw, "the desk's key is the pinned key")
    if state:
        check(state["publicKey"] == key["publicKey"], "the desk's key is the one recorded in the state file")
    if key.get("ephemeral"):
        print("warn  the desk says its key is ephemeral (no THSIS_LOG_KEY): its checkpoints die with the process")
    cp = fetch(desk, "/log/checkpoint")
    text = checkpoint_text(key["origin"], cp["treeSize"], cp["rootHash"], cp["timestamp"])
    check(text == cp["text"], "the checkpoint's text is built from its fields")
    check(ed25519.verify(raw, text.encode(), b64(cp["signature"])), f"the checkpoint's Ed25519 signature holds (size {cp['treeSize']}, root {cp['rootHash'][:16]}…)")
    check(verify_note(cp["note"], key["origin"], raw, text), "the C2SP signed note verifies")
    if state:
        first, second = state["treeSize"], cp["treeSize"]
        check(first <= second, f"the log did not shrink ({first} -> {second})")
        proof = fetch(desk, f"/log/proof/consistency?first={first}&second={second}")
        good = merkle.verify_consistency(first, second, bytes.fromhex(state["rootHash"]), bytes.fromhex(cp["rootHash"]), [bytes.fromhex(h) for h in proof["proof"]])
        check(good, f"the checkpoint at {second} extends the one recorded at {first} (consistency proof)")
    if state_file:
        state_file.write_text(json.dumps({"desk": desk, "origin": key["origin"], "publicKey": key["publicKey"], "keyId": key["keyId"], "treeSize": cp["treeSize"], "rootHash": cp["rootHash"], "timestamp": cp["timestamp"]}, indent=1) + "\n")
        ok(f"recorded size {cp['treeSize']} in {state_file}")
    return cp


def verified_entry(desk: str, index: int, cp: dict):
    check(0 <= index < cp["treeSize"], f"entry {index} is inside the signed tree of {cp['treeSize']}")
    e = fetch(desk, f"/log/entries/{index}")
    leaf = e["leaf"].encode("utf-8")
    h = merkle.leaf_hash(leaf)
    check(h.hex() == e["leafHash"], "the leaf hash is SHA-256(0x00 || leaf)")
    parsed = json.loads(e["leaf"])
    check(merkle.canonical_json(parsed) == e["leaf"], "the leaf is canonical JSON")
    proof = fetch(desk, f"/log/proof/inclusion?index={index}&size={cp['treeSize']}")
    good = merkle.verify_inclusion(index, cp["treeSize"], h, [bytes.fromhex(x) for x in proof["path"]], bytes.fromhex(cp["rootHash"]))
    check(good, f"entry {index} is included under the signed root (path of {len(proof['path'])})")
    return parsed


def cmd_checkpoint(a):
    verified_checkpoint(a.desk, a.key, a.state)


def cmd_entry(a):
    cp = verified_checkpoint(a.desk, a.key, a.state)
    entry = verified_entry(a.desk, a.index, cp)
    print(json.dumps(entry, indent=1, ensure_ascii=False))


def cmd_audit(a):
    cp = verified_checkpoint(a.desk, a.key, a.state)
    hashes, start = [], 0
    while start < cp["treeSize"]:
        page = fetch(a.desk, f"/log/entries?start={start}&end={cp['treeSize']}")
        if not page["entries"]:
            raise Failed(f"the desk returned no entries from {start}")
        for e in page["entries"]:
            if e["index"] != len(hashes):
                raise Failed(f"expected entry {len(hashes)}, got {e['index']}")
            h = merkle.leaf_hash(e["leaf"].encode("utf-8"))
            if h.hex() != e["leafHash"]:
                raise Failed(f"entry {e['index']}: the leaf does not hash to its leaf hash")
            if merkle.canonical_json(json.loads(e["leaf"])) != e["leaf"]:
                raise Failed(f"entry {e['index']}: the leaf is not canonical JSON")
            hashes.append(h)
        start = len(hashes)
    ok(f"all {len(hashes)} leaves hash correctly and are canonical")
    check(merkle.root(hashes[: cp["treeSize"]]).hex() == cp["rootHash"], "the root recomputed from every leaf is the signed root")


def run(cmd, cwd, timeout=3600):
    print(f"run   {' '.join(cmd)}")
    p = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=timeout)
    return p.returncode, (p.stdout or "") + (p.stderr or "")


def cmd_recheck(a):
    cp = verified_checkpoint(a.desk, a.key, a.state)
    entry = verified_entry(a.desk, a.index, cp)
    unit = fetch(a.desk, f"/units/{entry['unit']}")
    st = unit["statement"]
    check(st["key"] == entry["statementKey"], f"the unit still posts {entry['statementKey']}")
    # The desk serves a statement's text as `text`, and a Lean statement's also as `lean` (its only name before statements had a language).
    check(hashlib.sha256((st.get("text") or st["lean"]).encode("utf-8")).hexdigest() == entry["statementSha256"], "the posted statement's text hashes to the logged statementSha256")
    m = re.fullmatch(r"https://github\.com/([^/]+)/([^/]+)/pull/(\d+)", entry["pullRequest"])
    if not m or not entry.get("commit"):
        raise Failed("the entry has no GitHub pull request and commit to fetch")
    repo = f"https://github.com/{m.group(1)}/{m.group(2)}.git"
    work = a.workdir.resolve()
    work.mkdir(parents=True, exist_ok=True)
    if not (work / ".git").exists():
        code, out = run(["git", "init", "-q"], work, 60)
        if code:
            raise SystemExit(f"error: git init failed: {out}")
    code, out = run(["git", "fetch", "-q", "--depth", "1", repo, entry["commit"]], work, 600)
    if code:
        code, out = run(["git", "fetch", "-q", repo, f"refs/pull/{m.group(3)}/head"], work, 600)
    if code:
        raise SystemExit(f"error: could not fetch {entry['commit']} from {repo}: {out.strip()}")
    code, out = run(["git", "checkout", "-q", "--force", entry["commit"]], work, 120)
    if code:
        raise Failed(f"commit {entry['commit']} is not in {repo}: {out.strip()}")
    proof = work / entry["proofPath"]
    check(proof.is_file(), f"{entry['proofPath']} exists at {entry['commit'][:12]}")
    if entry.get("proofSha256"):
        check(hashlib.sha256(proof.read_bytes()).hexdigest() == entry["proofSha256"], "the proof file hashes to the logged proofSha256")
    else:
        print("warn  the entry records no proofSha256 (logged before the checker reported it)")
    # A version 2 entry is a proof in another formal language; this verifier re-runs only the Lean check, so for one it stops at the file's hash.
    language = entry.get("language", "lean") if entry.get("v") == 2 else "lean"
    if language != "lean":
        print(f"warn  this is a {language} proof; re-run its check with that language's checker (check_{language}.py from the checker's site) on {work}")
        return
    toolchain = (work / "lean-toolchain").read_text().strip() if (work / "lean-toolchain").exists() else None
    if toolchain != entry.get("toolchain"):
        print(f"warn  lean-toolchain at the commit is {toolchain}, the entry says {entry.get('toolchain')}")
    statements = work / ".lake" / f"thsis-statements-{entry['unit']}.json"
    statements.parent.mkdir(exist_ok=True)
    statements.write_text(json.dumps({"commit": st["commit"], "toolchain": st["toolchain"], "statements": [{"key": st["key"], "declaration": st["declaration"], "module": st["module"]}]}))
    if not a.no_cache:
        code, out = run(["lake", "exe", "cache", "get"], work, a.timeout)
        if code:
            print(f"warn  lake exe cache get failed; the build will compile Mathlib: {out.strip()[-500:]}")
    checker = a.checker.resolve()
    code, out = run([sys.executable, str(checker), "--project", str(work), "--unit", str(entry["unit"]), "--statements", str(statements), "--statement-key", st["key"], "--kind", entry["kind"], "--timeout", str(a.timeout)], work, a.timeout + 600)
    try:
        verdict = json.loads(out.strip().splitlines()[-1])
    except (ValueError, IndexError):
        raise Failed(f"the checker printed no verdict: {out[-2000:]}")
    for field in ("mathlib", "formalConjectures"):
        if entry.get(field) and verdict.get(field) and entry[field] != verdict[field]:
            print(f"warn  {field} resolved to {verdict[field]}, the entry says {entry[field]}")
    check(verdict.get("accepted") is True, f"the Lean checker accepts the proof again (axioms: {', '.join(verdict.get('axioms') or []) or 'none'})")
    if sorted(verdict.get("axioms") or []) != sorted(entry.get("axioms") or []):
        print(f"warn  the axioms differ from the logged ones: {verdict.get('axioms')} vs {entry.get('axioms')}")


def cmd_selftest(_a):
    # RFC 6962 reference vectors (the certificate-transparency and Trillian test suites).
    leaves = [bytes.fromhex(h) for h in ["", "00", "10", "2021", "3031", "40414243", "5051525354555657", "606162636465666768696a6b6c6d6e6f"]]
    roots = ["6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d", "fac54203e7cc696cf0dfcb42c92a1d9dbaf70ad9e621f4bd8d98662f00e3c125", "aeb6bcfe274b70a14fb067a5e5578264db0fa9b51af5e0ba159158f329e06e77", "d37ee418976dd95753c1c73862b9398fa2a2cf9b4ff0fdfe8b30cd95209614b7", "4e3bbb1f7b478dcfe71fb631631519a3bca12c9aefca1612bfce4c13a86264d4", "76e67dadbcdf1e10e1b74ddc608abd2f98dfb16fbce75277b5232a127f2087ef", "ddb89be403809e325750d3d263cd78929c2942b7942a34b77e122c9594a74c8c", "5dc9da79a70659a9ad559cb701ded9a2ab9d823aad2f4960cfe370eff4604328"]
    hashes = [merkle.leaf_hash(l) for l in leaves]
    check(merkle.root([]).hex() == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", "the empty tree's head")
    check(all(merkle.root(hashes[:n]).hex() == roots[n - 1] for n in range(1, 9)), "RFC 6962 tree heads for sizes 1 to 8")

    # Every inclusion path and consistency proof of trees up to 20, built here by the RFC's recursive definitions.
    def path(m, lo, hi):
        if hi - lo == 1:
            return []
        k = 1
        while k * 2 < hi - lo:
            k *= 2
        return path(m, lo, lo + k) + [merkle.root(hs, lo + k, hi)] if m < k else path(m - k, lo + k, hi) + [merkle.root(hs, lo, lo + k)]

    def sub(m, lo, hi, whole):
        if m == hi - lo:
            return [] if whole else [merkle.root(hs, lo, hi)]
        k = 1
        while k * 2 < hi - lo:
            k *= 2
        return sub(m, lo, lo + k, whole) + [merkle.root(hs, lo + k, hi)] if m <= k else sub(m - k, lo + k, hi, False) + [merkle.root(hs, lo, lo + k)]

    hs = [merkle.leaf_hash(f"leaf {i}".encode()) for i in range(20)]
    for n in range(1, 21):
        r = merkle.root(hs, 0, n)
        for m in range(n):
            if not merkle.verify_inclusion(m, n, hs[m], path(m, 0, n), r):
                raise Failed(f"inclusion {m}/{n}")
        for m in range(1, n + 1):
            proof = [] if m == n else sub(m, 0, n, True)
            if not merkle.verify_consistency(m, n, merkle.root(hs, 0, m), r, proof):
                raise Failed(f"consistency {m} -> {n}")
            if m < n and merkle.verify_consistency(m, n, merkle.leaf_hash(b"fork"), r, proof):
                raise Failed(f"forged consistency {m} -> {n}")
    ok("inclusion and consistency proofs for every tree up to 20 verify, and a forked prefix does not")

    # RFC 8032 section 7.1, tests 1 and 2.
    t1 = ("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "", "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b")
    t2 = ("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c", "72", "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00")
    for pub, msg, sig in (t1, t2):
        if not ed25519.verify(bytes.fromhex(pub), bytes.fromhex(msg), bytes.fromhex(sig)):
            raise Failed("RFC 8032 test vector")
        bad = bytearray(bytes.fromhex(sig))
        bad[0] ^= 1
        if ed25519.verify(bytes.fromhex(pub), bytes.fromhex(msg), bytes(bad)):
            raise Failed("a corrupted RFC 8032 signature verified")
    ok("Ed25519 verifies the RFC 8032 vectors and rejects corrupted signatures")
    check(merkle.canonical_json({"b": 1, "a": [True, None, "x\né"]}) == '{"a":[true,null,"x\\né"],"b":1}', "canonical JSON")


def main():
    ap = argparse.ArgumentParser(prog="verify.py", description="Verify the Thesis proof log.")
    sp = ap.add_subparsers(dest="cmd", required=True)
    sp.add_parser("selftest", help="check the hashing, proof, and signature code against published vectors").set_defaults(fn=cmd_selftest)
    for name, fn, help_ in (("checkpoint", cmd_checkpoint, "verify the latest signed checkpoint"), ("entry", cmd_entry, "verify one entry's inclusion"), ("audit", cmd_audit, "recompute the whole tree"), ("recheck", cmd_recheck, "re-run the Lean check on a logged proof")):
        p = sp.add_parser(name, help=help_)
        p.add_argument("desk", help="the desk's API base, e.g. https://thsis.org")
        if name in ("entry", "recheck"):
            p.add_argument("index", type=int)
        p.add_argument("--state", type=Path, help="a JSON file recording the last verified checkpoint")
        p.add_argument("--key", help="pin the desk's raw Ed25519 public key (base64)")
        if name == "recheck":
            p.add_argument("--workdir", type=Path, required=True, help="where to fetch the proofs repository")
            p.add_argument("--checker", type=Path, default=Path(__file__).resolve().parents[2] / "checker" / "scripts" / "check.py")
            p.add_argument("--no-cache", action="store_true", help="skip `lake exe cache get`")
            p.add_argument("--timeout", type=int, default=3600)
        p.set_defaults(fn=fn)
    a = ap.parse_args()
    try:
        a.fn(a)
    except Failed as e:
        print(f"FAIL  {e}")
        sys.exit(1)


if __name__ == "__main__":
    main()
