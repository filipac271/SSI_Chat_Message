import os
import sys
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives import hashes
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives.serialization import load_pem_private_key
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

def create_keys():
  private_key = ec.generate_private_key(
    ec.SECP256R1()
  )
  public_key = private_key.public_key()

  return private_key, public_key


def compute_session_key(private_key, peer_public_key):
  shared_key = private_key.exchange(ec.ECDH(), peer_public_key)
  derived_key = HKDF(
      algorithm=hashes.SHA256(),
      length=32,
      salt=None,
      info=b'',
  ).derive(shared_key)
  return derived_key

def encrypt_message(key, message):
  aesgcm = AESGCM(key)
  nonce = os.urandom(12)
  cyphered_message = aesgcm.encrypt(nonce, message, None)
  final_message = nonce + cyphered_message
  return final_message

def decrypt_message(key, ciphertext):
  aesgcm = AESGCM(key)
  nonce = ciphertext[:12]
  cyphered_message = ciphertext[12:]
  clean_message = aesgcm.decrypt(nonce, cyphered_message, None)
  return clean_message
