import oqs


def new_session_key(peer_public_key: bytes) -> tuple[bytes, bytes]:
    with oqs.KeyEncapsulation("ML-KEM-768") as kem:
        return kem.encap_secret(peer_public_key)
