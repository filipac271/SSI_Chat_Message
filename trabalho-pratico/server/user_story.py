import os
import hmac
from cryptography import x509
from cryptography.hazmat.primitives import serialization
import json
import base64
# base64.b64encode(bytes_data).decode("utf-8")  # bytes -> string para JSON
# base64.b64decode(string_data)  # string -> bytes para verificar


# Lê o ficheiro de utilizadores uma vez e devolve o dicionário.
# Todas as funções que precisam de aceder aos dados usam esta função,
# evitando múltiplas leituras do ficheiro na mesma operação.
def _load_users() -> dict:
    path = "../data/users.json"
    if not os.path.exists(path):
        return {}
    try:
        with open(path, "r") as f:
            return json.load(f)
    except json.JSONDecodeError:
        return {}


def generate_salt() -> bytes:
    print("O salt está a ser gerado \n")
    return os.urandom(16)


def register_client(username, salt: bytes, password_hash: bytes, client_cert):
    # Guarda o utilizador com o salt gerado pelo servidor e o hash recebido do cliente.
    users = _load_users()

    users[username] = {
        "password": base64.b64encode(password_hash).decode("utf-8"),
        "salt": base64.b64encode(salt).decode("utf-8"),
        "certificate": base64.b64encode((client_cert).public_bytes(serialization.Encoding.PEM)).decode("utf-8")
    }
    #TODO: Encrypt and change the permissions
    with open("../data/users.json", "w") as f:
        json.dump(users, f)


def get_user(username):
    return _load_users().get(username)


def user_exists(username):
    return username in _load_users()


def get_salt(username) -> bytes | None:
    # Devolve o salt do utilizador para enviar ao cliente antes do login.
    user_info = get_user(username)
    if not user_info:
        return None
    return base64.b64decode(user_info["salt"])


def verify_user_info(username, password_hash: bytes) -> bool:
    # Compara o hash recebido do cliente com o hash guardado.
    user_info = get_user(username)
    if not user_info:
        return False
    password_guardada_em_bytes = base64.b64decode(user_info["password"])
    return hmac.compare_digest(password_hash, password_guardada_em_bytes)


def get_other_client_certificate(username):
    user_info = get_user(username)
    if user_info:
        return user_info["certificate"]
    return None


def get_other_client_certificate_decoded(username):
    user_info = get_user(username)
    if user_info and "certificate" in user_info:
        cert_b64 = user_info["certificate"]
        cert_bytes = base64.b64decode(cert_b64)
        return x509.load_pem_x509_certificate(cert_bytes)
    return None


def register_message_to_offline_user(username, dados_client, from_user):
    if os.path.exists("../data/offline_msg.json"):
        with open("../data/offline_msg.json", "r") as f:
            offline_msg = json.load(f)
    else:
        offline_msg = {}

    if username not in offline_msg:
        offline_msg[username] = []

    offline_msg[username].append({**dados_client,
                                    "from_username": from_user})

    with open("../data/offline_msg.json", "w") as f:
        json.dump(offline_msg, f)


def offline_messages_exist(username):
    path = "../data/offline_msg.json"
    if os.path.exists(path):
        with open(path, "r") as f:
            try:
                offline_msg = json.load(f)
            except json.JSONDecodeError:
                return False
    else:
        return False

    exists = username in offline_msg
    return exists


def get_offline_messages(username):
    if not os.path.exists("../data/offline_msg.json"):
        return []
    with open("../data/offline_msg.json", "r") as f:
        offline_msg = json.load(f)
    mensagens = offline_msg.pop(username, [])
    with open("../data/offline_msg.json", "w") as f:
        json.dump(offline_msg, f)
    return mensagens
