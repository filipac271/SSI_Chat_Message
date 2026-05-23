import base64
import hashlib
import json
import os
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa, padding
from cryptography.hazmat.primitives.serialization import load_pem_public_key
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def create_ec_keys():
    private_key = ec.generate_private_key(ec.SECP256R1())
    public_key = private_key.public_key()
    return private_key, public_key


def derive_shared_key(private_key, peer_public_key):
    shared_key = private_key.exchange(ec.ECDH(), peer_public_key)

    # Salt canónico: hash das duas chaves públicas ordenadas → mesmo valor em ambos os lados
    my_pub = private_key.public_key().public_bytes(
        serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint
    )
    peer_pub = peer_public_key.public_bytes(
        serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint
    )
    salt = hashlib.sha256(b"".join(sorted([my_pub, peer_pub]))).digest()

    derived_key = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        info=b'ecdh-session-key',
    ).derive(shared_key)

    return derived_key


def derive_shared_key_from_encoded_public_key(private_key, peer_public_key_b64):
    peer_key_bytes = base64.b64decode(peer_public_key_b64)
    peer_key = load_pem_public_key(peer_key_bytes)
    return derive_shared_key(private_key, peer_key)


def create_rsa_keys():
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048
    )
    public_key = private_key.public_key()
    return private_key, public_key


def encrypt_message(key, message: bytes, aad: bytes = b"session-msg"):
    aesgcm = AESGCM(key)
    nonce = os.urandom(12)
    ciphertext = aesgcm.encrypt(nonce, message, aad)
    return nonce + ciphertext


def decrypt_message(key, ciphertext: bytes, aad: bytes = b"session-msg"):
    aesgcm = AESGCM(key)
    nonce = ciphertext[:12]
    real_ciphertext = ciphertext[12:]
    return aesgcm.decrypt(nonce, real_ciphertext, aad)


def encrypt_json_message(key, dados: dict) -> bytes:
    return encrypt_message(key, json.dumps(dados).encode("utf-8"))


def decrypt_json_message(key, ciphertext: bytes) -> dict:
    return json.loads(decrypt_message(key, ciphertext).decode("utf-8"))



def encrypt_key(public_key, symmetric_key: bytes):
    return public_key.encrypt(
        symmetric_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )


def decrypt_key(private_key, encrypted_key: bytes):
    return private_key.decrypt(
        encrypted_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )


def _recv_exactly(conn, n: int) -> bytes:
    """Lê exactamente n bytes do socket, bloqueando até os ter todos."""
    data = b''
    while len(data) < n:
        chunk = conn.recv(n - len(data))
        if not chunk:
            raise ConnectionError("Conexão fechada")
        data += chunk
    return data


_MAX_MSG_BYTES = 10 * 1024 * 1024  # 10 MB — rejeita mensagens absurdamente grandes


def recv_framed_message(conn) -> bytes:
    """Lê uma mensagem com prefixo de comprimento (4 bytes big-endian)."""
    length_bytes = _recv_exactly(conn, 4)
    length = int.from_bytes(length_bytes, 'big')
    if length > _MAX_MSG_BYTES:
        raise ValueError(f"Mensagem demasiado grande: {length} bytes (máx. {_MAX_MSG_BYTES})")
    return _recv_exactly(conn, length)


def send_message_with_session_key(conn_target, derived_session_key_target, dados_client):
    data = encrypt_json_message(derived_session_key_target, dados_client)
    conn_target.sendall(len(data).to_bytes(4, 'big') + data)
