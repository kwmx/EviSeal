"""build_n1's keys and exhibit options, used by the SAE-8 runs.

The runs start with fresh keys, and the performance and image runs build N1
around other exhibit bytes. The defaults stay the seeded keys and
EXHIBIT_BYTES, so N1's pinned hash does not move; other keys or bytes give
other ZIP bytes.

Owner: Saeed Alzahrani (@salza93), task SAE-8
Design: A4 section 5.3 (fresh keys in each repetition), issue #46
"""

from pathlib import Path

from eviseal.core import codec
from eviseal.core.keys import KeyRole, generate_signing_key
from support.transfers import N1_ZIP_SHA256, N1Keys, build_n1


def test_default_keys_keep_the_pinned_hash(tmp_path: Path) -> None:
    n1 = build_n1(tmp_path)
    assert n1.package.sha256 == N1_ZIP_SHA256


def test_given_keys_sign_n1(tmp_path: Path) -> None:
    keys = N1Keys(
        system=generate_signing_key("system-test", KeyRole.SYSTEM),
        checkpoint=generate_signing_key("checkpoint-test", KeyRole.CHECKPOINT),
    )
    n1 = build_n1(tmp_path, keys=keys)
    assert n1.system_key is keys.system
    assert n1.checkpoint_key is keys.checkpoint
    assert n1.trusted_keys.keys() == {"system-test", "checkpoint-test"}
    assert n1.package.sha256 != N1_ZIP_SHA256


def test_given_exhibit_bytes_are_the_exhibit(tmp_path: Path) -> None:
    data = b"other exhibit bytes\n"
    n1 = build_n1(tmp_path, exhibit=data)
    assert n1.exhibit_source.read_bytes() == data
    assert n1.certificate.sha256 == codec.digest_bytes(data)
    assert n1.package.sha256 != N1_ZIP_SHA256
