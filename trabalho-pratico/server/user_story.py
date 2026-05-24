import os
import tempfile
import hmac
import threading
from cryptography import x509
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import json
import base64

# Chaves AES-256 derivadas da passphrase do servidor para cifrar ficheiros em repouso.
# Inicializadas em init_users_key() antes de qualquer acesso aos ficheiros.
_users_key: bytes | None = None
_groups_key: bytes | None = None


def init_users_key(passphrase: str) -> None:
    """Deriva as chaves AES-256 para cifrar users.json e groups.json a partir da passphrase do servidor."""
    global _users_key, _groups_key
    ikm = passphrase.encode("utf-8")
    _users_key = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=b"users-file-key",
    ).derive(ikm)
    _groups_key = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=b"groups-file-key",
    ).derive(ikm)


def _encrypt_users(data: dict) -> bytes:
    nonce = os.urandom(12)
    ciphertext = AESGCM(_users_key).encrypt(nonce, json.dumps(data).encode("utf-8"), b"users-file")
    return nonce + ciphertext


def _decrypt_users(raw: bytes) -> dict:
    nonce, ciphertext = raw[:12], raw[12:]
    plaintext = AESGCM(_users_key).decrypt(nonce, ciphertext, b"users-file")
    return json.loads(plaintext.decode("utf-8"))


def _atomic_write_users(data: dict) -> None:
    """Escreve users.json cifrado de forma atómica."""
    abs_path = os.path.abspath(_USERS_FILE)
    dir_name = os.path.dirname(abs_path)
    tmp_path = None
    try:
        with tempfile.NamedTemporaryFile(mode='wb', dir=dir_name, delete=False, suffix='.tmp') as tmp:
            tmp.write(_encrypt_users(data))
            tmp_path = tmp.name
        os.replace(tmp_path, abs_path)
    except Exception:
        if tmp_path:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
        raise

_BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_DATA_DIR = os.path.join(_BASE_DIR, "data")
os.makedirs(_DATA_DIR, exist_ok=True)
_USERS_FILE = os.path.join(_DATA_DIR, "users.json")
_OFFLINE_FILE = os.path.join(_DATA_DIR, "offline_msg.json")
_GROUPS_FILE = os.path.join(_DATA_DIR, "groups.json")


def _atomic_write_json(path: str, data, **json_kwargs):
    """Escreve `data` como JSON em `path` de forma atómica usando um ficheiro temporário."""
    abs_path = os.path.abspath(path)
    dir_name = os.path.dirname(abs_path)
    tmp_path = None
    try:
        with tempfile.NamedTemporaryFile(mode='w', dir=dir_name, delete=False, suffix='.tmp') as tmp:
            json.dump(data, tmp, **json_kwargs)
            tmp_path = tmp.name
        os.replace(tmp_path, abs_path)
    except Exception:
        if tmp_path:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
        raise
# base64.b64encode(bytes_data).decode("utf-8")  # bytes -> string para JSON
# base64.b64decode(string_data)  # string -> bytes para verificar

_users_lock = threading.Lock()
_offline_lock = threading.Lock()


# Lê o ficheiro de utilizadores uma vez e devolve o dicionário.
# Todas as funções que precisam de aceder aos dados usam esta função,
# evitando múltiplas leituras do ficheiro na mesma operação.
def _load_users() -> dict:
    if not os.path.exists(_USERS_FILE):
        return {}
    if _users_key is not None:
        with open(_USERS_FILE, "rb") as f:
            raw = f.read()
        try:
            return _decrypt_users(raw)
        except Exception:
            # Migração: ficheiro ainda em JSON claro — re-encripta imediatamente
            try:
                data = json.loads(raw.decode("utf-8"))
                _atomic_write_users(data)
                return data
            except (json.JSONDecodeError, UnicodeDecodeError):
                return {}
    else:
        try:
            with open(_USERS_FILE, "r") as f:
                return json.load(f)
        except json.JSONDecodeError:
            return {}




def generate_salt() -> bytes:
    # print("O salt está a ser gerado \n")
    return os.urandom(16)


def register_client(username, salt: bytes, password_hash: bytes, client_cert):
    # Guarda o utilizador com o salt gerado pelo servidor e o hash recebido do cliente.
    with _users_lock:
        users = _load_users()
        users[username] = {
            "password": base64.b64encode(password_hash).decode("utf-8"),
            "salt": base64.b64encode(salt).decode("utf-8"),
            "certificate": base64.b64encode((client_cert).public_bytes(serialization.Encoding.PEM)).decode("utf-8")
        }
        _atomic_write_users(users)



def get_user(username):
    with _users_lock:
        return _load_users().get(username)


def user_exists(username):
    with _users_lock:
        return username in _load_users()


def get_salt(username) -> bytes | None:
    # Devolve o salt do utilizador para enviar ao cliente antes do login.
    with _users_lock:
        user_info = _load_users().get(username)
    if not user_info:
        return None
    return base64.b64decode(user_info["salt"])


def verify_user_info(username, password_hash: bytes) -> bool:
    # Compara o hash recebido do cliente com o hash guardado.
    with _users_lock:
        user_info = _load_users().get(username)
    if not user_info:
        return False
    password_guardada_em_bytes = base64.b64decode(user_info["password"])
    return hmac.compare_digest(password_hash, password_guardada_em_bytes)


def get_other_client_certificate(username):
    with _users_lock:
        user_info = _load_users().get(username)
    if user_info:
        return user_info["certificate"]
    return None


def get_other_client_certificate_decoded(username):
    with _users_lock:
        user_info = _load_users().get(username)
    if user_info and "certificate" in user_info:
        cert_b64 = user_info["certificate"]
        cert_bytes = base64.b64decode(cert_b64)
        return x509.load_pem_x509_certificate(cert_bytes)
    return None


def register_message_to_offline_user(username, dados_client, from_user):
    with _offline_lock:
        if os.path.exists(_OFFLINE_FILE):
            with open(_OFFLINE_FILE, "r") as f:
                offline_msg = json.load(f)
        else:
            offline_msg = {}

        if username not in offline_msg:
            offline_msg[username] = []

        offline_msg[username].append({**dados_client, "from_username": from_user})
        _atomic_write_json(_OFFLINE_FILE, offline_msg)

# FUNCAO NAO USADA EM LADO NENHUM, MAS FOI FEITA ENTAO VAI FICAR AQUI QUE AINDA PODE VIR A DAR JEITO
# def offline_messages_exist(username):
#     path = "../data/offline_msg.json"
#     if os.path.exists(path):
#         with open(path, "r") as f:
#             try:
#                 offline_msg = json.load(f)
#             except json.JSONDecodeError:
#                 return False
#     else:
#         return False

#     exists = username in offline_msg
#     return exists


def get_offline_messages(username):
    with _offline_lock:
        if not os.path.exists(_OFFLINE_FILE):
            return []
        with open(_OFFLINE_FILE, "r") as f:
            offline_msg = json.load(f)
        mensagens = offline_msg.get(username, [])
        _atomic_write_json(_OFFLINE_FILE, offline_msg)
        return mensagens

def delete_message_from_offline_sender(username, sender):
    with _offline_lock:
        if not os.path.exists(_OFFLINE_FILE):
            return
        with open(_OFFLINE_FILE, "r") as f:
            offline_msg = json.load(f)
        if username not in offline_msg:
            return
        offline_msg[username] = [m for m in offline_msg[username] if m.get("from_username") != sender]
        if not offline_msg[username]:
            del offline_msg[username]
        _atomic_write_json(_OFFLINE_FILE, offline_msg)


_groups_lock = threading.Lock()


def _encrypt_groups(data: dict) -> bytes:
    nonce = os.urandom(12)
    ciphertext = AESGCM(_groups_key).encrypt(nonce, json.dumps(data).encode("utf-8"), b"groups-file")
    return nonce + ciphertext


def _decrypt_groups(raw: bytes) -> dict:
    nonce, ciphertext = raw[:12], raw[12:]
    plaintext = AESGCM(_groups_key).decrypt(nonce, ciphertext, b"groups-file")
    return json.loads(plaintext.decode("utf-8"))


def _atomic_write_groups(data: dict) -> None:
    """Escreve groups.json cifrado de forma atómica."""
    abs_path = os.path.abspath(_GROUPS_FILE)
    dir_name = os.path.dirname(abs_path)
    tmp_path = None
    try:
        with tempfile.NamedTemporaryFile(mode='wb', dir=dir_name, delete=False, suffix='.tmp') as tmp:
            tmp.write(_encrypt_groups(data))
            tmp_path = tmp.name
        os.replace(tmp_path, abs_path)
    except Exception:
        if tmp_path:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
        raise


def load_groups() -> dict:
    if not os.path.exists(_GROUPS_FILE):
        return {}
    if _groups_key is not None:
        with open(_GROUPS_FILE, "rb") as f:
            raw = f.read()
        try:
            return _decrypt_groups(raw)
        except Exception:
            # Migração: ficheiro ainda em JSON claro — re-encripta imediatamente
            try:
                data = json.loads(raw.decode("utf-8"))
                _atomic_write_groups(data)
                return data
            except (json.JSONDecodeError, UnicodeDecodeError):
                return {}
    else:
        try:
            with open(_GROUPS_FILE, "r") as f:
                return json.load(f)
        except (json.JSONDecodeError, OSError):
            return {}


def register_group(group_id, name, admin, members, sub_admin=None):
    with _groups_lock:
        groups = load_groups()
        groups[group_id] = {
            "name": name,
            "admin": admin,
            "sub_admin": sub_admin,
            "members": members,
            "needs_rekey": False,
            "invited": [],
        }
        _atomic_write_groups(groups)


def add_invited_member(group_id, username):
    with _groups_lock:
        groups = load_groups()
        if group_id in groups:
            invited = groups[group_id].setdefault("invited", [])
            if username not in invited:
                invited.append(username)
            _atomic_write_groups(groups)


def is_member_invited(group_id, username) -> bool:
    with _groups_lock:
        group = load_groups().get(group_id)
    if not group:
        return False
    return username in group.get("invited", [])


def remove_invited_member(group_id, username):
    with _groups_lock:
        groups = load_groups()
        if group_id in groups:
            invited = groups[group_id].get("invited", [])
            if username in invited:
                invited.remove(username)
            _atomic_write_groups(groups)


def get_group(group_id):
    with _groups_lock:
        return load_groups().get(group_id)


def add_member_to_group(group_id, new_member):
    with _groups_lock:
        groups = load_groups()
        if group_id in groups:
            if new_member not in groups[group_id]["members"]:
                groups[group_id]["members"].append(new_member)
                _atomic_write_groups(groups)
                return True
        return False


def clear_rekey_flag(group_id):
    with _groups_lock:
        groups = load_groups()
        if group_id in groups:
            groups[group_id]["needs_rekey"] = False
            _atomic_write_groups(groups)


def promote_to_admin(group_id, new_admin):
    with _groups_lock:
        groups = load_groups()
        if group_id in groups:
            groups[group_id]["admin"] = new_admin
            groups[group_id]["sub_admin"] = None
            groups[group_id]["needs_rekey"] = True
            _atomic_write_groups(groups)


def delete_group(group_id):
    with _groups_lock:
        groups = load_groups()
        if group_id in groups:
            del groups[group_id]
            _atomic_write_groups(groups)


def remove_member_from_group(group_id, member_to_remove):
    with _groups_lock:
        groups = load_groups()
        if group_id in groups:
            if member_to_remove in groups[group_id]["members"]:
                groups[group_id]["members"].remove(member_to_remove)
                # CRÍTICO: Alguém saiu, o Admin PRECISA de gerar nova chave
                groups[group_id]["needs_rekey"] = True
                _atomic_write_groups(groups)
                return True
        return False


def register_group_control_to_offline_user(username, dados_client, from_user):
    # Guarda um group_control offline, substituindo qualquer controlo anterior para o mesmo grupo.
    # Garante que o utilizador só processa o estado mais recente (ex: último invite) quando voltar online.
    with _offline_lock:
        if os.path.exists(_OFFLINE_FILE):
            with open(_OFFLINE_FILE, "r") as f:
                offline_msg = json.load(f)
        else:
            offline_msg = {}

        if username not in offline_msg:
            offline_msg[username] = []

        # Substituir qualquer group_control anterior para o mesmo grupo - o mais recente prevalece
        group_id = dados_client.get("group_id")
        offline_msg[username] = [
            m for m in offline_msg[username]
            if not (m.get("type") == "group_control" and m.get("group_id") == group_id)
        ]

        offline_msg[username].append({**dados_client, "from_username": from_user})
        _atomic_write_json(_OFFLINE_FILE, offline_msg, indent=4)
