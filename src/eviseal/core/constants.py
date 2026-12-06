"""Fixed values from the eviSeal record format.

Every value here is part of the format that both ends must agree on. Changing one
either changes the bytes that get hashed or signed, or lets one end produce what
the other refuses. After the freeze, treat any edit as a schema change: update
docs/records.md and bump SCHEMA_VERSION in the same pull request.

Owner: Faisal Alhisan (@kwmx)
Design: A4 Appendix A, docs/records.md
"""

from typing import Final

# Schema name carried in the "schema" field of every typed record (A4 section A.1).
SCHEMA_VERSION: Final = "eviseal-0.1"

# The first custody entry has no predecessor, so its previous_entry_hash is 64
# zeros (A4 section 3.2).
ZERO_HASH: Final = "0" * 64

# Custody entries are numbered from 1. A manifest's log excerpt always starts here.
FIRST_ENTRY_NUMBER: Final = 1

# Signed JSON allows integers only within +/-(2**53 - 1) and no floats at all
# (A4 section 3.1). Larger numbers lose precision in some JSON parsers, which would
# change the canonical bytes.
MAX_SAFE_INTEGER: Final = 2**53 - 1
MIN_SAFE_INTEGER: Final = -MAX_SAFE_INTEGER

# Lengths of lowercase hex encodings.
SHA256_HEX_LENGTH: Final = 64
ED25519_SIGNATURE_HEX_LENGTH: Final = 128

# RFC 9162 section 2.1.1 prefixes. A leaf hash and an internal node hash can never
# collide because they start with different bytes.
MERKLE_LEAF_PREFIX: Final = b"\x00"
MERKLE_NODE_PREFIX: Final = b"\x01"

# Pilot proposal for the oldest checkpoint a receiver accepts, in seconds (A4
# section 3.2). Ages from 0 to this value inclusive are in bounds. The receiver's
# own policy file sets the value it actually uses.
DEFAULT_MAX_CHECKPOINT_AGE_SECONDS: Final = 86_400

# Largest record members in an export ZIP. The receiver reads each one whole into
# memory, so these caps are fixed here rather than in the receiver policy, and the
# package builder refuses to write a larger member. At the receiver, a member over
# its cap fails the archive screen with reason S3 (docs/security.md, ZIP handling).
# The manifest, each intake certificate and each approval. A manifest row is at
# most 908 bytes without an image claim, so 1,000 members fit.
MAX_RECORD_MEMBER_BYTES: Final = 1024 * 1024
# records/custody.jsonl: about 15,000 entries at roughly 540 bytes each.
MAX_CUSTODY_LOG_BYTES: Final = 8 * 1024 * 1024
# Each inventory.
MAX_INVENTORY_BYTES: Final = 16 * 1024 * 1024
