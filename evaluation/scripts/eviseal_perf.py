"""Time eviSeal's intake, export and verify phases for one input (A4 PF).

    python /scripts/eviseal_perf.py INPUT OUT

Runs inside the eviSeal evaluation image, from /opt/eviseal. N1 is built
around the input with fresh keys, through build_n1's exhibit and keys options
(A4 section 5.3).
The phases, as A4 section 5.4 lists them, each timed apart, setup excluded:

    hashing       codec.digest_stream over the input, as intake hashes uploads
    indexing      indexing.index_copy, which lists a raw ext4 image (CFReDS);
                  other inputs are opaque and return at once
    certificate   signing the intake certificate, and the inventory if indexed
    intake        the sum of the three above
    export        build_package on N1 built around the input
    verify        the eviseal verify CLI under GNU time and faketime
    receipt_signing  sign_receipt on the report verify published, timed apart
                  (A4 section 5.3: "Time signing separately")

The intake phases time the functions register_item runs, not its database
writes or upload staging. ZIP overhead is the ZIP's bytes minus the input's.

The work files (N1, the exported ZIP, the receiver files and the store) are in
a temporary folder inside the container, as prooftrail_perf.sh keeps
ProofTrail's, so both tools read and write under the same conditions (A4
section 5.2, #75). Export and verify are measured that way. Only
measure.json and the CLI's output go to OUT.

Owner: Saeed Alzahrani (@salza93), task SAE-8
Design: A4 sections 5.3 and 5.4, Appendix B.5 (PF), issue #46
"""

import sys
import tempfile
import time
import zipfile
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

TESTS = Path.cwd() / "tests"  # run from /opt/eviseal in the image
if str(TESTS) not in sys.path:
    sys.path.insert(0, str(TESTS))

from common import write_json  # noqa: E402
from eviseal_case import timed_verify  # noqa: E402
from eviseal_inputs import fresh_n1_keys  # noqa: E402

import support.transfers as transfers  # noqa: E402 - after the path above
from eviseal.core import codec  # noqa: E402
from eviseal.core.clock import format_timestamp  # noqa: E402
from eviseal.core.keys import load_signing_key  # noqa: E402
from eviseal.core.receipt import sign_receipt  # noqa: E402
from eviseal.core.records import Coverage, IntakeCertificate, VerificationReport  # noqa: E402
from eviseal.server.services import indexing  # noqa: E402
from eviseal.server.services.packaging import build_package  # noqa: E402
from support.policies import (  # noqa: E402
    RECEIVER_PASSPHRASE,
    trust_server_keys,
    write_receiver_files,
)
from support.receiver_runs import run_time  # noqa: E402


def timed[T](phases: dict[str, Any], name: str, action: Callable[[], T]) -> T:
    """Run ``action`` and record its wall time under ``name``."""
    started = time.perf_counter_ns()
    result = action()
    phases[name] = {"wall_s": (time.perf_counter_ns() - started) / 1e9, "exit_code": 0}
    return result


def intake(source: Path, phases: dict[str, Any], key: Any) -> None:
    """Hash, index and certify the input as intake does."""

    def digest() -> tuple[str, int]:
        with source.open("rb") as stream:
            return codec.digest_stream(stream)

    sha256, size = timed(phases, "hashing", digest)
    indexed = timed(phases, "indexing", lambda: indexing.index_copy(source))
    opaque = indexed.coverage == Coverage.OPAQUE

    def certify() -> None:
        codec.sign(
            IntakeCertificate(
                signer_key_id=key.key_id,
                case_id=transfers.CASE_ID,
                item_id=transfers.ITEM_ID,
                version=transfers.VERSION,
                file_name=transfers.FILE_NAME,
                size=size,
                sha256=sha256,
                intake_time=format_timestamp(datetime.now(UTC)),
                officer=transfers.OFFICER,
                coverage=indexed.coverage,
                profile=None if opaque else indexed.profile,
                leaf_count=None if opaque else indexed.leaf_count,
                merkle_root=None if opaque else indexed.merkle_root,
            ),
            key,
        )
        if not opaque:
            indexing.build_inventory(
                transfers.CASE_ID, transfers.ITEM_ID, transfers.VERSION, sha256, indexed, key
            )

    timed(phases, "certificate", certify)
    phases["intake"] = {
        "wall_s": sum(phases[name]["wall_s"] for name in ("hashing", "indexing", "certificate")),
        "exit_code": 0,
    }
    phases["indexing"]["coverage"] = str(indexed.coverage)
    phases["indexing"]["leaf_count"] = indexed.leaf_count


def main() -> None:
    """Time every phase for one input and write measure.json."""
    source, out = Path(sys.argv[1]), Path(sys.argv[2])
    out.mkdir(parents=True, exist_ok=True)
    # The work files stay inside the container, as prooftrail_perf.sh's do, not
    # on the /out bind mount (A4 section 5.2, #75).
    with tempfile.TemporaryDirectory(prefix="eviseal-perf-") as temporary:
        measure(source, out, Path(temporary))


def measure(source: Path, out: Path, work: Path) -> None:
    """Time every phase with the work files in ``work``; write measure.json to ``out``."""
    data = source.read_bytes()
    phases: dict[str, Any] = {}

    n1 = transfers.build_n1(work, keys=fresh_n1_keys(), exhibit=data)  # setup, not timed
    intake(source, phases, n1.system_key)
    exported = work / "export.zip"
    timed(phases, "export", lambda: build_package(n1.request, n1.system_key, exported))

    files = trust_server_keys(
        write_receiver_files(_folder(work / "receiver")), n1.system_key, n1.checkpoint_key
    )
    checkpoint = work / "checkpoint.json"
    checkpoint.write_bytes(codec.canonicalize(n1.checkpoint))
    store = work / "store"
    phases["verify"] = timed_verify(
        exported,
        policy=files.policy_path,
        signing_key=files.signing_key_path,
        store=store,
        checkpoint=checkpoint,
        clock=run_time(n1).isoformat(),
        out=out,
    )
    published = sorted((store / "published").glob("*/report.json"))
    if published:
        report = codec.parse_record(published[-1].read_bytes(), VerificationReport)
        key = load_signing_key(files.signing_key_path, RECEIVER_PASSPHRASE.encode())
        timed(
            phases,
            "receipt_signing",
            lambda: sign_receipt(
                report,
                receipt_id="receipt-perf",
                receiver_id="receiving-team",
                case_id=transfers.CASE_ID,
                transfer_id=transfers.TRANSFER_ID,
                time=format_timestamp(run_time(n1)),
                key=key,
            ),
        )
    with zipfile.ZipFile(exported) as archive:
        compression = sorted({info.compress_type for info in archive.infolist()})
        members = len(archive.infolist())
    zip_bytes = exported.stat().st_size
    write_json(
        out / "measure.json",
        {
            "input_bytes": len(data),
            "zip_bytes": zip_bytes,
            "zip_overhead_bytes": zip_bytes - len(data),
            "zip_members": members,
            "zip_compression": compression,
            "items": 1,
            "phases": phases,
        },
    )


def _folder(path: Path) -> Path:
    path.mkdir()
    return path


if __name__ == "__main__":
    main()
