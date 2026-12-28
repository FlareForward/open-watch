import unittest

from openwatch.keccak import keccak256


class KeccakTests(unittest.TestCase):
    def test_ethereum_vectors(self):
        vectors = (
            (b"", "0xc5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"),
            (b"abc", "0x4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45"),
            # Foundry cast keccak on 135, 136 and 200 ASCII 'a' characters.
            (b"a" * 135, "0x34367dc248bbd832f4e3e69dfaac2f92638bd0bbd18f2912ba4ef454919cf446"),
            (b"a" * 136, "0xa6c4d403279fe3e0af03729caada8374b5ca54d8065329a3ebcaeb4b60aa386e"),
            (b"a" * 200, "0x96ea54061def936c4be90b518992fdc6f12f535068a256229aca54267b4d084d"),
        )
        for message, expected in vectors:
            with self.subTest(size=len(message)):
                self.assertEqual("0x" + keccak256(message).hex(), expected)
