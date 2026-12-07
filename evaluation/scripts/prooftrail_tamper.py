"""Changes to a ProofTrail package that A3's harness/tamper.py does not make.

    python3 prooftrail_tamper.py MODE SRC DST
    python3 prooftrail_tamper.py ledger-tip SRC

Runs inside the baseline image with the standard library only. Each mode
copies SRC to DST with one change, the ProofTrail counterpart of an A4
scenario (scripts/baseline_cases.csv):

    c1   flip one bit of manifest.json.sig
    c2   change the actor of the first custody event
    c3   change the exhibit, put its new digests and size in manifest.json and
         SHA256SUMS (and SHA256SUMS's own row), and keep the old signature
    s1   add a member named ../outside.txt
    s2   add a second member named cover.md
    s3   add a 64 MiB member of zero bytes, deflated (expansion about 1000:1)

ledger-tip prints the package's last ledger entry as a checkpoint,
entry_no:entry_hash, the form `prooftrail ledger checkpoint` prints (F3).

Owner: Saeed Alzahrani (@salza93), task SAE-8
Design: A4 Appendix B.2 and B.3, issue #46
"""

import hashlib
import json
import sys
import warnings
import zipfile

S3_BYTES = 64 * 1024 * 1024


def members(path):
    """Every member of a ZIP with its bytes, in order."""
    with zipfile.ZipFile(path) as package:
        return [(info, package.read(info)) for info in package.infolist()]


def write(path, items):
    """Write members to a new deflated ZIP."""
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as package, warnings.catch_warnings():
        warnings.simplefilter("ignore")  # zipfile warns on the duplicate name S2 adds
        for info, data in items:
            package.writestr(info, data)


def first_exhibit(items):
    """The name of the package's first exhibit member."""
    return next(info.filename for info, _ in items if info.filename.startswith("exhibits/"))


def digests(data):
    """The digests and size ProofTrail's manifest records for a member."""
    return {
        "sha256": hashlib.sha256(data).hexdigest(),
        "sha3_256": hashlib.sha3_256(data).hexdigest(),
        "size_bytes": len(data),
    }


def replace_digests(text, old, new):
    """Swap each old digest and size for the new one in a manifest or SHA256SUMS."""
    for key in ("sha256", "sha3_256"):
        text = text.replace(old[key].encode(), new[key].encode())
    return text.replace(
        b'"size_bytes": %d' % old["size_bytes"], b'"size_bytes": %d' % new["size_bytes"]
    )


def c3(items):
    """C3: change the exhibit and its recorded digests, keeping the old signature."""
    exhibit = first_exhibit(items)
    data = {info.filename: body for info, body in items}
    changed = b"X" + data[exhibit][1:] if data[exhibit][:1] != b"X" else b"Y" + data[exhibit][1:]
    sums = replace_digests(data["SHA256SUMS"], digests(data[exhibit]), digests(changed))
    manifest = replace_digests(data["manifest.json"], digests(data[exhibit]), digests(changed))
    manifest = replace_digests(manifest, digests(data["SHA256SUMS"]), digests(sums))
    new = {exhibit: changed, "SHA256SUMS": sums, "manifest.json": manifest}
    return [(info, new.get(info.filename, body)) for info, body in items]


def c2(items):
    """C2: change the actor of the first custody event."""

    def change(body):
        lines = body.split(b"\n")
        event = json.loads(lines[0])
        event["actor"] = event["actor"] + "-changed"
        lines[0] = json.dumps(event, separators=(",", ":"), sort_keys=True).encode()
        return b"\n".join(lines)

    return [
        (info, change(body) if info.filename == "custody/events.jsonl" else body)
        for info, body in items
    ]


def c1(items):
    """C1: flip one bit of the manifest signature."""

    def flip(body):
        return bytes([body[0] ^ 0x01]) + body[1:]

    return [
        (info, flip(body) if info.filename == "manifest.json.sig" else body) for info, body in items
    ]


def added(items, name, data):
    """The members with one more appended."""
    return [*items, (zipfile.ZipInfo(name, date_time=(2026, 12, 1, 0, 0, 0)), data)]


MODES = {
    "c1": c1,
    "c2": c2,
    "c3": c3,
    "s1": lambda items: added(items, "../outside.txt", b"outside the package\n"),
    "s2": lambda items: added(items, "cover.md", b"# A second cover.md\n"),
    "s3": lambda items: added(items, "padding.bin", bytes(S3_BYTES)),
}


def ledger_tip(path):
    """The package's last ledger entry as a ProofTrail checkpoint."""
    with zipfile.ZipFile(path) as package:
        lines = package.read("ledger/entries.jsonl").decode().strip().splitlines()
    tip = json.loads(lines[-1])
    return f"{tip['entry_no']}:{tip['entry_hash']}"


def main():
    """Apply one mode to a package."""
    mode = sys.argv[1]
    if mode == "ledger-tip":
        print(ledger_tip(sys.argv[2]))
        return
    if mode not in MODES:
        sys.exit("unknown mode: " + mode)
    write(sys.argv[3], MODES[mode](members(sys.argv[2])))


if __name__ == "__main__":
    main()
