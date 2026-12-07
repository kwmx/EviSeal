"""Build the inputs of receiver scenarios from N1: a ZIP, a checkpoint, a store.

make_n1 builds N1 in its own folder, with build_n1's options. lab_zip copies
N1's ZIP with some members changed and the manifest rows to match, and signs
the manifest again with a given key, as A4 Appendix B.7 does for a wrong count
and a wrong root; B.4 calls such a ZIP a separately prepared signed lab ZIP.
later_log, checkpoint_over and checkpoint_file make the checkpoints the
freshness scenarios supply, and trust_earlier commits an earlier run of the
same case and sender, so a run starts after a restart.

Owner: Saeed Alzahrani (@salza93), task SAE-7
Design: A4 Appendix B.4 and B.7, docs/testing.md (building scenario inputs)
"""

from collections.abc import Mapping
from pathlib import Path
from typing import Any, Final

from eviseal.cli.store import ReceiverStore
from eviseal.core import codec, custody, package
from eviseal.core.custody import CustodyEvent
from eviseal.core.keys import SigningKey
from eviseal.core.records import (
    Checkpoint,
    CustodyAction,
    CustodyEntry,
    CustodyResult,
    Manifest,
)
from eviseal.core.results import Decision
from support.receiver_runs import rewrite_zip
from support.stores import commit_run
from support.transfers import (
    APPROVAL_ID,
    CASE_ID,
    INVESTIGATOR,
    ITEM_ID,
    SENDER,
    VERSION,
    N1Transfer,
    build_n1,
)

EXHIBIT: Final = package.exhibit_path(ITEM_ID, VERSION)
APPROVAL: Final = package.approval_path(APPROVAL_ID)
EARLIER_TRANSFER_ID: Final = "transfer-000"


def make_n1(tmp_path: Path, **options: Any) -> N1Transfer:
    """Build N1 in ``tmp_path``/n1, passing ``options`` to build_n1."""
    folder = tmp_path / "n1"
    folder.mkdir(parents=True)
    return build_n1(folder, **options)


def checkpoint_file(tmp_path: Path, data: bytes) -> Path:
    """Write a checkpoint file for eviseal verify's --checkpoint."""
    path = tmp_path / "checkpoint.json"
    path.write_bytes(data)
    return path


def lab_zip(
    n1: N1Transfer,
    target: Path,
    changes: Mapping[str, bytes | None] | None = None,
    *,
    rows: Mapping[str, Mapping[str, object]] | None = None,
    manifest: Mapping[str, object] | None = None,
    key: SigningKey | None,
) -> Path:
    """A copy of N1's ZIP with some members changed and the manifest rows to match.

    The rows, member count and package root are recomputed from the changed
    members. ``key`` signs the new manifest (A4 Appendix B.7); None keeps
    N1's old signature on it, as in C3.
    """
    changes = changes or {}
    members = []
    for member in n1.package.manifest.members:
        data = changes.get(member.path, b"")
        if member.path in changes and data is None:
            continue
        update: dict[str, object] = dict((rows or {}).get(member.path, {}))
        if member.path in changes and data is not None:
            update |= {"size": len(data), "sha256": codec.digest_bytes(data)}
        members.append(member.model_copy(update=update))
    ordered = package.order(members)
    rewritten = Manifest.model_validate(
        n1.package.manifest.model_copy(
            update={
                "members": ordered,
                "member_count": len(ordered),
                "package_root": package.root(ordered),
                **(manifest or {}),
            }
        ).model_dump(by_alias=True)
    )
    signed = rewritten if key is None else codec.sign(rewritten, key)
    return rewrite_zip(
        n1.zip_path, target, {**changes, package.MANIFEST_PATH: codec.canonicalize(signed)}
    )


def later_log(n1: N1Transfer, *, replace_tip: bool = False) -> list[CustodyEntry]:
    """N1's log with one more entry, or with its last entry replaced (a fork)."""
    base = n1.custody_log[:-1] if replace_tip else n1.custody_log
    event = CustodyEvent(
        case_id=CASE_ID,
        time="2026-12-08T09:35:00Z",
        actor=INVESTIGATOR,
        action=CustodyAction.EXPORT,
        result=CustodyResult.SUCCESS,
    )
    return [*base, custody.append(base, event, n1.system_key)]


def checkpoint_over(n1: N1Transfer, log: list[CustodyEntry]) -> Checkpoint:
    """A checkpoint at the tip of ``log``, signed with N1's checkpoint key."""
    return custody.checkpoint(
        log, n1.checkpoint_key, issuer=SENDER, issue_time=n1.checkpoint.issue_time
    )


def trust_earlier(
    store_dir: Path, checkpoint: Checkpoint, decision: Decision = Decision.HOLD
) -> None:
    """Commit an earlier run of the same case and sender that trusted ``checkpoint``.

    It carries another transfer ID, so N1's run is not its X2 conflict. Each
    run_verify opens the store again, as after a restart.
    """
    with ReceiverStore.open(store_dir) as store:
        commit_run(
            store,
            b"earlier archive",
            decision,
            sender=SENDER,
            transfer_id=EARLIER_TRANSFER_ID,
            trusted=checkpoint,
        )
