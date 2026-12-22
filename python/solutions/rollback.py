import hashlib
import os

TRIES = 1000  # random C values to try after each new signature


def digits(I: bytes, q: int, C: bytes, message: bytes) -> list:
    """The 34 depths that a signature with randomizer C must show for this message."""
    Q = hashlib.sha256(I + q.to_bytes(4, "big") + b"\x81\x81" + C + message).digest()
    total = sum(255 - byte for byte in Q)
    return list(Q) + [total >> 8, total & 0xFF]


def chain(I: bytes, q: int, i: int, value: bytes, start: int, stop: int) -> bytes:
    """Hash the value of position i forward, from depth start to depth stop."""
    for j in range(start, stop):
        value = hashlib.sha256(I + q.to_bytes(4, "big") + i.to_bytes(2, "big") + bytes([j]) + value).digest()
    return value


def parse(signature: bytes):
    return signature[4:36], [signature[36 + 32 * i:68 + 32 * i] for i in range(34)]


def pack(C: bytes, values: list) -> bytes:
    return bytes.fromhex("00000004") + C + b"".join(values)


def forge(oracle) -> bytes:
    info = oracle.info()
    I, q, target = info["I"], info["q"], info["target"]

    # For each of the 34 positions: the lowest depth seen so far, and the value at that depth.
    lowest = [256] * 34
    known = [b""] * 34

    for count in range(info["signature_limit"]):
        # Every copy of the signer was restored from the same old state, so it signs with leaf q again.
        leak = oracle.next_signature()
        C, values = parse(leak["signature"])
        for i, depth in enumerate(digits(I, q, C, leak["message"])):
            if depth < lowest[i]:
                lowest[i], known[i] = depth, values[i]

        # We choose C. Look for one that puts every depth of the target at or after a depth we know.
        # One signature is never enough: if no message depth goes down and one goes up, the checksum goes down.
        for attempt in range(TRIES):
            C = os.urandom(32)
            needed = digits(I, q, C, target)
            if all(need >= low for need, low in zip(needed, lowest)):
                break
        else:
            continue  # no C found yet: collect one more signature
        break

    # Hash each known value forward to the depth that the target needs.
    return pack(C, [chain(I, q, i, known[i], lowest[i], needed[i]) for i in range(34)])
