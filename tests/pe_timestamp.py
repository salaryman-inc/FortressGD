"""Check that a Windows template carries no link time (DESIGN.md §14).

MinGW ld writes the time of the link into the PE header's TimeDateStamp unless it
is given --no-insert-timestamp, and then two relinks of one project differ. The
entrypoint passes the flag; CI runs this on the Windows template it builds:

    python -m tests.pe_timestamp path/to/template
"""

from __future__ import annotations

import struct
import sys
from pathlib import Path


def pe_timestamp(data: bytes) -> int:
    """The COFF header's TimeDateStamp of a PE image."""
    if len(data) < 0x40 or data[:2] != b"MZ":
        raise ValueError("not a PE image (no MZ header)")
    (offset,) = struct.unpack_from("<I", data, 0x3C)
    if offset + 12 > len(data) or data[offset:offset + 4] != b"PE\0\0":
        raise ValueError("not a PE image (no PE signature at 0x{0:x})".format(offset))
    # Signature (4), Machine (2), NumberOfSections (2), then TimeDateStamp (4).
    (stamp,) = struct.unpack_from("<I", data, offset + 8)
    return stamp


def main(argv: list[str]) -> int:
    if len(argv) != 1:
        sys.stderr.write(__doc__)
        return 2
    path = Path(argv[0])
    stamp = pe_timestamp(path.read_bytes())
    if stamp != 0:
        print("{0}: PE TimeDateStamp is {1}, not 0; the link was not reproducible".format(path, stamp))
        return 1
    print("{0}: PE TimeDateStamp is 0".format(path))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
