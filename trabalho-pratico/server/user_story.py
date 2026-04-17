import os
import hmac
from cryptography.hazmat.primitives import serialization
import json
import base64
# base64.b64encode(bytes_data).decode("utf-8")  # bytes -> string para JSON
# base64.b64decode(string_data)  # string -> bytes para verificar


def generate_salt() -> bytes:
    print("O salt está a ser gerado \n")
    return os.urandom(16)


def register_client(username, salt: bytes, password_hash: bytes, client_cert):
    # Guarda o utilizador com o salt gerado pelo servidor e o hash recebido do cliente.
    if os.path.exists("../data/users.json"):
        with open("../data/users.json", "r") as f:
            users = json.load(f)
    else:
        users = {}

    users[username] = {
        "password": base64.b64encode(password_hash).decode("utf-8"),
        "salt": base64.b64encode(salt).decode("utf-8"),
        "certificate": base64.b64encode((client_cert).public_bytes(serialization.Encoding.PEM)).decode("utf-8")
    }

    with open("../data/users.json", "w") as f:
      json.dump(users, f)




def get_salt(username) -> bytes | None:
    # Devolve o salt do utilizador para enviar ao cliente antes do login.
    if user_exists(username):
        user_info = get_user(username)
        return base64.b64decode(user_info["salt"])
    return None


def verify_user_info(username, password_hash: bytes) -> bool:
    # Compara o hash recebido do cliente com o hash guardado.
   
    if user_exists(username):
        user_info = get_user(username)
        password_guardada_em_bytes = base64.b64decode(user_info["password"])
        return hmac.compare_digest(password_hash, password_guardada_em_bytes)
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

