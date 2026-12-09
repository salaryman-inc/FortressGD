"""The IVs Godot's exporter gives encrypted pack files (Godot 4.6.2 and 4.7.2).

EditorExportPlatform::_encrypt_and_store_data draws a fresh random IV for every
encrypted file when the export preset's `seed` is 0, Godot's default. Every export
then changes every byte of every encrypted file, and a chunk-based updater such as
Steam's SteamPipe sends the whole pack again. With a non-zero seed Godot derives
the IV from the seed and the file's plaintext:

    seed' = fold of seed over the plaintext bytes: seed = seed * 33 ^ byte (mod 2**64)
    iv[i] = RandomPCG(seed').rand() % 256, for i in 0..15

so an unchanged file encrypts to the same bytes in every export. `fortressgd
export` sets that seed (kdf.pack_iv_seed) and `verify` checks it was used. This
module mirrors the engine code so verify can recompute an IV without Godot
(DESIGN.md §5.2, §10 check 5f).
"""

from __future__ import annotations

_M64 = (1 << 64) - 1
_M32 = (1 << 32) - 1
_PCG_MULT = 6364136223846793005
# RandomPCG::DEFAULT_INC (PCG_DEFAULT_INC_64 in thirdparty/misc/pcg.h).
_PCG_DEFAULT_INC = 1442695040888963407
IV_LEN = 16


def fold_seed(seed: int, data: bytes) -> int:
    """seed = ((seed << 5) + seed) ^ byte over data, in uint64 arithmetic."""
    value = seed & _M64
    for byte in data:
        value = ((value * 33) & _M64) ^ byte
    return value


class _Pcg32:
    """pcg32_srandom_r / pcg32_random_r from Godot's thirdparty/misc/pcg.cpp."""

    def __init__(self, initstate: int, initseq: int = _PCG_DEFAULT_INC) -> None:
        self.state = 0
        self.inc = ((initseq << 1) | 1) & _M64
        self.next()
        self.state = (self.state + initstate) & _M64
        self.next()

    def next(self) -> int:
        old = self.state
        self.state = (old * _PCG_MULT + (self.inc | 1)) & _M64
        xorshifted = (((old >> 18) ^ old) >> 27) & _M32
        rot = old >> 59
        return ((xorshifted >> rot) | (xorshifted << ((-rot) & 31))) & _M32


def file_iv(seed: int, plaintext: bytes) -> bytes:
    """The IV Godot writes for an encrypted file with this preset seed (seed != 0)."""
    if seed == 0:
        raise ValueError("Godot draws a random IV when the seed is 0")
    rng = _Pcg32(fold_seed(seed, plaintext))
    return bytes(rng.next() % 256 for _ in range(IV_LEN))
