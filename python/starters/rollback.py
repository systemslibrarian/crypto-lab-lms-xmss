import hashlib

# RFC 8554 helpers for LMOTS_SHA256_N32_W8. They are complete: you do not need to change them.


def digits(I: bytes, q: int, C: bytes, message: bytes) -> list:
    """The 34 depths that a signature with randomizer C must show for this message.

    32 depths are the bytes of SHA-256(I || q || 8181 || C || message). The last two are the
    checksum: the sum of (255 - depth) over those 32 bytes, high byte first.
    """
    Q = hashlib.sha256(I + q.to_bytes(4, "big") + b"\x81\x81" + C + message).digest()
    total = sum(255 - byte for byte in Q)
    return list(Q) + [total >> 8, total & 0xFF]


def chain(I: bytes, q: int, i: int, value: bytes, start: int, stop: int) -> bytes:
    """Hash the value of position i forward, from depth start to depth stop."""
    for j in range(start, stop):
        value = hashlib.sha256(I + q.to_bytes(4, "big") + i.to_bytes(2, "big") + bytes([j]) + value).digest()
    return value


def parse(signature: bytes):
    """Split a 1124-byte signature into C and its 34 values of 32 bytes."""
    return signature[4:36], [signature[36 + 32 * i:68 + 32 * i] for i in range(34)]


def pack(C: bytes, values: list) -> bytes:
    """Join the type code 00 00 00 04, C and the 34 values into one signature."""
    return bytes.fromhex("00000004") + C + b"".join(values)


def forge(oracle) -> bytes:
    info = oracle.info()
    I, q, target = info["I"], info["q"], info["target"]
    print("leaf q:", q)
    print("target:", target.decode())

    leak = oracle.next_signature()
    C, values = parse(leak["signature"])
    print("leaf", leak["q"], "signed:", leak["message"].decode())
    print("its depths:", digits(I, leak["q"], C, leak["message"]))

    # TODO: return a signature on the target that the public key of leaf q accepts.
    # You may only hash chain values forward. You choose C, and you choose how many
    # times to call oracle.next_signature().
    # For now this returns the signature you were given. It signs another message.
    return leak["signature"]
