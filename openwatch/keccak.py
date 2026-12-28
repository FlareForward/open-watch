"""Ethereum Keccak-256, with 64-bit lanes indexed by x + 5*y."""

_RATE = 136
_MASK = (1 << 64) - 1
# fmt: off
_ROTATIONS = (
     0,  1, 62, 28, 27,
    36, 44,  6, 55, 20,
     3, 10, 43, 25, 39,
    41, 45, 15, 21,  8,
    18,  2, 61, 56, 14,
)
_ROUND_CONSTANTS = (
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A,
    0x8000000080008000, 0x000000000000808B, 0x0000000080000001,
    0x8000000080008081, 0x8000000000008009, 0x000000000000008A,
    0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089,
    0x8000000000008003, 0x8000000000008002, 0x8000000000000080,
    0x000000000000800A, 0x800000008000000A, 0x8000000080008081,
    0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
)
# fmt: on


def _rotate(word: int, count: int) -> int:
    return ((word << count) | (word >> (64 - count))) & _MASK


def _permute(state: list[int]) -> None:
    for constant in _ROUND_CONSTANTS:
        # Theta mixes column parities. Rho rotates each lane and Pi moves it.
        parity = [
            state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20]
            for x in range(5)
        ]
        moved = [0] * 25
        for x in range(5):
            delta = parity[x - 1] ^ _rotate(parity[(x + 1) % 5], 1)
            for y in range(5):
                i = x + 5 * y
                target = y + 5 * ((2 * x + 3 * y) % 5)
                moved[target] = _rotate(state[i] ^ delta, _ROTATIONS[i])

        # Chi combines neighbors in each row. Iota adds the round constant.
        for offset in range(0, 25, 5):
            row = moved[offset : offset + 5]
            for x in range(5):
                state[offset + x] = row[x] ^ (~row[(x + 1) % 5] & row[(x + 2) % 5])
        state[0] ^= constant


def keccak256(data: bytes) -> bytes:
    """Return the 32-byte digest using original Keccak padding."""
    padded = bytearray(data)
    padded.append(0x01)
    padded.extend(bytes(-len(padded) % _RATE))
    padded[-1] |= 0x80

    state = [0] * 25
    for start in range(0, len(padded), _RATE):
        for i in range(_RATE // 8):
            offset = start + 8 * i
            state[i] ^= int.from_bytes(padded[offset : offset + 8], "little")
        _permute(state)
    return b"".join(word.to_bytes(8, "little") for word in state[:4])
