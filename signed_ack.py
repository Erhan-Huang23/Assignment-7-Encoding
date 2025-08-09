import hashlib
from dataclasses import dataclass
from typing import Dict, Any

ALICE_PUBLIC_KEY  = (65537, 14146087)     # (e, n)
ALICE_PRIVATE_KEY = (12593473, 14146087)  # (d, n)

BOB_PUBLIC_KEY    = (65537, 13976621)
BOB_PRIVATE_KEY   = (  946289, 13976621)


def sha256_int(msg: bytes) -> int:
    return int.from_bytes(hashlib.sha256(msg).digest(), "big")

def rsa_sign(private_key: tuple[int, int], message: bytes) -> int:
    d, n = private_key
    h = sha256_int(message) % n
    return pow(h, d, n)

def rsa_verify(public_key: tuple[int, int], message: bytes, signature: int) -> bool:
    e, n = public_key
    h = sha256_int(message) % n
    check = pow(signature, e, n)
    return h == check


@dataclass
class Message:
    sender: str
    receiver: str
    body: str
    metadata: Dict[str, Any]


def send_signed_message(sender: str, receiver: str, body: str,
                        signer_private_key: tuple[int, int]) -> Message:

    body_bytes = body.encode("utf-8")
    sig = rsa_sign(signer_private_key, body_bytes)
    meta = {
        "type": "signed",
        "hash_algo": "SHA-256",
        "hash_hex": hashlib.sha256(body_bytes).hexdigest(),
        "signature": sig,
        "signer": sender,
    }
    return Message(sender=sender, receiver=receiver, body=body, metadata=meta)


def receive_and_ack_signed_message(
    incoming: Message,
    expected_signer_public_key: tuple[int, int],
    ack_sender: str,
    ack_receiver: str,
    ack_private_key: tuple[int, int],
) -> Message:

    orig_body_bytes = incoming.body.encode("utf-8")
    orig_sig = int(incoming.metadata["signature"])
    ok = rsa_verify(expected_signer_public_key, orig_body_bytes, orig_sig)

    status = "validated" if ok else "failed validation"
    ack_body = f"ACK: Received message from {incoming.sender} and {status}."

    ack_body_bytes = ack_body.encode("utf-8")
    ack_sig = rsa_sign(ack_private_key, ack_body_bytes)

    ack_meta = {
        "type": "signed_ack",
        "orig_signature": orig_sig,
        "orig_hash_hex": incoming.metadata.get("hash_hex"),
        "ack_hash_hex": hashlib.sha256(ack_body_bytes).hexdigest(),
        "ack_signature": ack_sig,
        "ack_signer": ack_sender,
        "validated": ok, 
    }
    return Message(sender=ack_sender, receiver=ack_receiver, body=ack_body, metadata=ack_meta)


if __name__ == "__main__":
    m = send_signed_message(
        sender="alice",
        receiver="bob",
        body="Meet at 10:30 by the north gate.",
        signer_private_key=ALICE_PRIVATE_KEY,
    )

    ack = receive_and_ack_signed_message(
        incoming=m,
        expected_signer_public_key=ALICE_PUBLIC_KEY,
        ack_sender="bob",
        ack_receiver="alice",
        ack_private_key=BOB_PRIVATE_KEY,
    )

    ack_ok = rsa_verify(BOB_PUBLIC_KEY, ack.body.encode("utf-8"), ack.metadata["ack_signature"])

    print("=== Original Signed Message ===")
    print("From:", m.sender, "To:", m.receiver)
    print("Body:", m.body)
    print("Meta:", m.metadata)
    print()
    print("=== Signed ACK ===")
    print("From:", ack.sender, "To:", ack.receiver)
    print("Body:", ack.body)
    print("Meta:", ack.metadata)
    print()
    print("ACK signature valid (with Bob's public key):", ack_ok)

    
