import os
import sys
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives.serialization import load_pem_private_key
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
import cryptography
import json
import base64
# base64.b64encode(bytes_data).decode("utf-8")  # bytes -> string para JSON
# base64.b64decode(string_data)  # string -> bytes para verificar


def register_client(username, password, client_cert):
    if os.path.exists("../data/users.json"):
        with open("../data/users.json", "r") as f:
            users = json.load(f)
    else:
        users = {}

    salt = os.urandom(16)

    kdf = Argon2id(
      salt=salt,
      length=32,
      iterations=1,
      lanes=4,
      memory_cost=64 * 1024,
      ad=None,
      secret=None,
    )
    #NOTA: a kdf.derive só funciona quando recebe bytes por isso é que se está a usar um encode aqui
    password_hashed = kdf.derive(password.encode('utf-8'))
    
    #Adicionar o novo cliente
    users[username] = {
        #NOTA: o json nao gosta de bytes entao tivemos de passar 
        # as coisas para string e é por isso que temos estas linahs estranhas
        "password": base64.b64encode(password_hashed).decode("utf-8"),
        "salt": base64.b64encode(salt).decode("utf-8"),
        "certificate": base64.b64encode((client_cert).public_bytes(serialization.Encoding.PEM)).decode("utf-8")
    }

    with open("../data/users.json", "w") as f:
      json.dump(users, f)




def verify_user_info(username, password):
  if user_exists(username):
    user_info = get_user(username)
    #O verify quer as coisas em bytes
    salt_em_bytes = base64.b64decode(user_info["salt"])
    password_guardada_em_bytes = base64.b64decode(user_info["password"])

    kdf = Argon2id(
      salt=salt_em_bytes,  
      length=32,
      iterations=1,
      lanes=4,
      memory_cost=64 * 1024,
      ad=None,
      secret=None,
    )
    
    try:
      kdf.verify(password.encode('utf-8'), password_guardada_em_bytes)
      return True
    except cryptography.exceptions.InvalidKey:
      return False
  else:
    return False



def get_user(username):
  if os.path.exists("../data/users.json"):
      with open("../data/users.json", "r") as f:
          users = json.load(f)
  else:
      users = {}
      return None
  return users[username]



def user_exists(username):
  if os.path.exists("../data/users.json"):
      with open("../data/users.json", "r") as f:
          users = json.load(f)
  else:
      users = {}
      return False

  if username in users:
      return True
  else:
      return False



def get_other_client_certificate(username):
  if user_exists(username):
    user_info = get_user(username)
    return user_info["certificate"]
  else:
    return None

