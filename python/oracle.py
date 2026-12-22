"""The LMS and XMSS game: a signer whose state was rolled back, and the LM-OTS verifier.

Every game makes a new LMS identifier I, a new secret seed, a new leaf q and a new target message.
In the "rollback" exercise every copy of the signer is restored from the same old state, so each
signature it gives out uses leaf q again. In the "durable-counter" exercise the signer keeps its
counter, so signature n uses leaf q + n. Your job is to return a signature on the target that the
one-time public key of leaf q accepts.

This file is a separate Python version of the lab's LM-OTS code (RFC 8554, LMOTS_SHA256_N32_W8)
and of the game on the page. It uses only the Python standard library.
"""

import hashlib
import secrets
from collections import namedtuple

EXERCISES = ("rollback", "durable-counter")
INFO_LIMIT = 8
SIGNATURE_LIMIT = 16
SIGNATURE_BYTES = 1124
POSITIONS = 34
LEAF_COUNT = 1024
TYPE_CODE = bytes.fromhex("00000004")

D_PBLC = b"\x80\x80"
D_MESG = b"\x81\x81"

Key = namedtuple("Key", "I q seed public_key target")
Leak = namedtuple("Leak", "q message signature")
Result = namedtuple("Result", "won title detail")


def u32(number):
    return number.to_bytes(4, "big")


def sha256(data):
    return hashlib.sha256(data).digest()


def digits(I, q, C, message):
    """RFC 8554 section 4.5: the 34 chain depths for randomizer C and this message."""
    Q = sha256(I + u32(q) + D_MESG + C + message)
    total = sum(255 - byte for byte in Q)
    return list(Q) + [total >> 8, total & 0xFF]


def chain(I, q, i, value, start, stop):
    """Hash the value of position i forward from depth start to depth stop."""
    for j in range(start, stop):
        value = sha256(I + u32(q) + i.to_bytes(2, "big") + bytes([j]) + value)
    return value


def secret_value(I, q, i, seed):
    """RFC 8554 Appendix A: x_q[i] = H(I || u32(q) || u16(i) || u8(0xff) || SEED)."""
    return sha256(I + u32(q) + i.to_bytes(2, "big") + b"\xff" + seed)


def public_key(I, q, seed):
    """RFC 8554 section 4.3: every chain hashed to depth 255, then hashed together."""
    ends = [chain(I, q, i, secret_value(I, q, i, seed), 0, 255) for i in range(POSITIONS)]
    return sha256(I + u32(q) + D_PBLC + b"".join(ends))


def sign(I, q, seed, message, C=None):
    """RFC 8554 Algorithm 3. C is random unless a test fixes it."""
    C = secrets.token_bytes(32) if C is None else C
    depths = digits(I, q, C, message)
    values = [chain(I, q, i, secret_value(I, q, i, seed), 0, depths[i]) for i in range(POSITIONS)]
    return TYPE_CODE + C + b"".join(values)


def value_at(signature, i):
    return signature[36 + 32 * i:68 + 32 * i]


def verify(I, q, key, message, signature):
    """RFC 8554 Algorithms 4a and 4b: hash every value forward to depth 255 and compare with K."""
    if len(signature) != SIGNATURE_BYTES or signature[:4] != TYPE_CODE:
        return False
    depths = digits(I, q, signature[4:36], message)
    ends = [chain(I, q, i, value_at(signature, i), depths[i], 255) for i in range(POSITIONS)]
    return sha256(I + u32(q) + D_PBLC + b"".join(ends)) == key


def new_key(I=None, q=None, seed=None, target=None):
    """A new I, seed, leaf and target, and the public key of that leaf."""
    I = secrets.token_bytes(16) if I is None else I
    q = secrets.randbelow(LEAF_COUNT - SIGNATURE_LIMIT + 1) if q is None else q
    seed = secrets.token_bytes(32) if seed is None else seed
    target = f"firmware build {secrets.token_hex(4)} (never approved)".encode() if target is None else target
    return Key(I, q, seed, public_key(I, q, seed), target)


def honest_message(n):
    return f"firmware build #{n} (signed honestly)".encode()


def leaf_for(exercise, key, count):
    return key.q if exercise == "rollback" else key.q + count


def _position(i):
    return f"position {i}, a checksum position" if i >= 32 else f"position {i}"


def _count(number, one, many):
    return f"{number} {one if number == 1 else many}"


def judge(signature, key, leaks):
    """Check one answer and name the first thing that went wrong, as the page does."""
    target = key.target.decode()
    accepted = verify(key.I, key.q, key.public_key, key.target, signature)
    target_never_signed = all(leak.message != key.target for leak in leaks)
    if accepted and target_never_signed:
        used = f"You used {_count(len(leaks), 'signature', 'signatures')} of the {SIGNATURE_LIMIT} allowed."
        return Result(True, "Forged signature accepted",
                      f"the verifier accepted your signature on {target!r} under the public key of leaf {key.q}. {used}")
    if not target_never_signed:
        return Result(False, "The signer signed this message itself", "a signature on it is not a forgery")
    if signature[:4] != TYPE_CODE:
        return Result(False, "Wrong type code", f"a signature starts with 00 00 00 04, yours with {signature[:4].hex(' ')}")
    for leak in leaks:
        if leak.signature == signature:
            return Result(False, "This is a leaked signature", f"it signs {leak.message.decode()!r}, not the target")

    own = [leak for leak in leaks if leak.q == key.q]
    needed = digits(key.I, key.q, signature[4:36], key.target)
    lowest, revealed = [None] * POSITIONS, [None] * POSITIONS
    for leak in own:
        for i, depth in enumerate(digits(key.I, key.q, leak.signature[4:36], leak.message)):
            if lowest[i] is None or depth < lowest[i]:
                lowest[i], revealed[i] = depth, value_at(leak.signature, i)
    others = len(leaks) - len(own)
    for i in range(POSITIONS):
        if lowest[i] is None or needed[i] < lowest[i]:
            if lowest[i] is None:
                why = f"you have no signature from leaf {key.q}"
            else:
                why = f"the target needs depth {needed[i]}, the lowest depth you know is {lowest[i]}"
            if others:
                why += f"; {_count(others, 'signature', 'signatures')} came from other leaves"
            return Result(False, f"Out of reach at {_position(i)}", why)
    for i in range(POSITIONS):
        if chain(key.I, key.q, i, revealed[i], lowest[i], needed[i]) != value_at(signature, i):
            return Result(False, f"Wrong value at {_position(i)}",
                          f"hash the revealed value forward from depth {lowest[i]} to depth {needed[i]}")
    return Result(False, "The verifier refused this signature", f"the values did not reach the public key of leaf {key.q}")


def _no_argument(arguments, call):
    """As on the page: nothing, None or an empty list counts as no argument."""
    if not arguments or (len(arguments) == 1 and (arguments[0] is None or arguments[0] in ([], ()))):
        return
    raise TypeError(f"Call {call} with nothing between the parentheses.")


class Game:
    """One fresh game. Your program receives this object as `oracle`."""

    def __init__(self, exercise, key=None, randomizers=None):
        if exercise not in EXERCISES:
            raise ValueError(f"choose one of: {', '.join(EXERCISES)}")
        self._exercise = exercise
        self._key = key or new_key()
        self._randomizers = list(randomizers or [])
        self._leaks = []
        self._info_calls = 0

    def info(self, *arguments):
        """The public facts: I, the leaf q, its one-time public key, the target and the signature limit."""
        self._info_calls += 1
        if self._info_calls > INFO_LIMIT:
            raise RuntimeError(f"This game allows at most {INFO_LIMIT} calls to its public helper oracles.")
        _no_argument(arguments, "oracle.info()")
        key = self._key
        return {"I": key.I, "q": key.q, "public_key": key.public_key, "target": key.target, "signature_limit": SIGNATURE_LIMIT}

    def next_signature(self, *arguments):
        """One more signature from the signer: a dictionary with "q", "message" and "signature"."""
        n = len(self._leaks)
        if n + 1 > SIGNATURE_LIMIT:
            raise RuntimeError(f"Over budget: this game allows {SIGNATURE_LIMIT} oracle calls, and your program made call number {n + 1} (oracle.next_signature).")
        _no_argument(arguments, "oracle.next_signature()")
        key = self._key
        q = leaf_for(self._exercise, key, n)
        C = self._randomizers[n] if n < len(self._randomizers) else None
        leak = Leak(q, honest_message(n), sign(key.I, q, key.seed, honest_message(n), C))
        self._leaks.append(leak)
        return {"q": leak.q, "message": leak.message, "signature": leak.signature}

    def finish(self, answer):
        # A pair of bytes reaches the page as {"message": ..., "tag": ...}; a dictionary with those keys is the same there.
        pair = isinstance(answer, tuple) and len(answer) == 2 and all(isinstance(part, bytes) for part in answer)
        if pair or (isinstance(answer, dict) and "message" in answer and "tag" in answer):
            raise TypeError("forge(oracle) returned two values. Return only the signature, as one bytes value: the game fixes the target message.")
        if isinstance(answer, str):
            raise TypeError("forge(oracle) returned text. Return bytes: if you built hex text, use bytes.fromhex(text).")
        if not isinstance(answer, bytes):
            raise TypeError(f"forge(oracle) must return one bytes value: the {SIGNATURE_BYTES}-byte LM-OTS signature.")
        if len(answer) != SIGNATURE_BYTES:
            raise ValueError(f"forge(oracle) must return exactly {SIGNATURE_BYTES} bytes: 4 for the type code, 32 for C and {POSITIONS} values of 32 bytes. Yours has {len(answer)} bytes.")
        return judge(answer, self._key, self._leaks)


def create_game(exercise):
    return Game(exercise)
