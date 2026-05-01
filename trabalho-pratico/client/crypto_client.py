from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography import x509
from cryptography.exceptions import InvalidSignature
import sys
import json
import os
import base64
import socket
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
import getpass




# 1. Pega no caminho absoluto da pasta 'server'
current_dir = os.path.dirname(os.path.abspath(__file__))
# 2. Sobe um nível para a pasta 'projeto'
parent_dir = os.path.dirname(current_dir)
# 3. Adiciona a pasta 'projeto' ao radar do Python
sys.path.append(parent_dir)
# 4. Importa o módulo partilhado
from common import crypto_utils


file_path_caserver = '../certs/ca_cert.pem'


def verify_server_certificate(ca_server_sent):

  with open(file_path_caserver, "rb") as f:
      server_ca = f.read()

  cert_server_original = x509.load_pem_x509_certificate(server_ca)

  #ir buscar a public key ao ca original
  server_public_original = cert_server_original.public_key()

  try:
    #assinatura, dados, algoritmo de comparacao
    server_public_original.verify(ca_server_sent.signature ,ca_server_sent.tbs_certificate_bytes ,ec.ECDSA(hashes.SHA256()))
    return True
  except InvalidSignature:
    sys.exit("Servidor não confiavel. A encerrar ligação")

def ask_for_other_client_server(username, derived_session_key, sock):
    pedido = {
          "type": "get_cert",
          "target_user": username
    }
    crypto_utils.send_message_with_session_key(sock, derived_session_key, pedido)
    print(f"CLIENTE: A pedir o certificado de {username} ao servidor...")


def reserve_p2p_port() -> int:
    probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    probe.bind(("0.0.0.0", 0))
    port = probe.getsockname()[1]
    probe.close()
    return port


def build_p2p_request_payload(target_user: str, p2p_state, state_lock) -> dict:
    ec_private_key, ec_public_key = crypto_utils.create_ec_keys()
    ec_public_key_bytes = ec_public_key.public_bytes(encoding=serialization.Encoding.PEM, format=serialization.PublicFormat.SubjectPublicKeyInfo)
    ec_public_key_b64 = base64.b64encode(ec_public_key_bytes).decode("utf-8")
    with state_lock:
        p2p_state["mode"] = "p2p_pending"
        p2p_state["peer"] = target_user
        p2p_state["ec_private_key"] = ec_private_key
        p2p_state["ec_public_key"] = ec_public_key_b64
    return {"type": "p2p_request", "target_user": target_user, "listen_ip": p2p_state["listen_ip"], "listen_port": p2p_state["listen_port"], "ec_public_key": ec_public_key_b64}


def ask_p2p_server(target_user: str, derived_session_key, sock, p2p_state, state_lock) -> None:
    payload = build_p2p_request_payload(target_user, p2p_state, state_lock)
    crypto_utils.send_message_with_session_key(sock, derived_session_key, payload)
    print(f"Pedido P2P enviado para {target_user}.")


def create_p2p_listener_socket(listen_port: int) -> socket.socket:
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("0.0.0.0", listen_port))
    listener.listen()
    listener.settimeout(1.0)
    return listener

def verify_other_client_certificate(cert_string):
    cert_bytes = base64.b64decode(cert_string)
    
    cert_cliente = x509.load_pem_x509_certificate(cert_bytes)
    
    with open(file_path_caserver, "rb") as f:
        server_ca_bytes = f.read()
        
    cert_server_original = x509.load_pem_x509_certificate(server_ca_bytes)
    
    server_public_original = cert_server_original.public_key()
    
    try:
        server_public_original.verify(
            cert_cliente.signature,
            cert_cliente.tbs_certificate_bytes,
            ec.ECDSA(hashes.SHA256())
        )
        print("\n Verificação concluída: O certificado é autêntico!")
        
        return cert_cliente
        
    except InvalidSignature:
        print("\n Assinatura inválida! Possíve ataque.")
        return None   





def hash_password(password: str, salt: bytes) -> bytes:
    """Faz Argon2id da password com o salt recebido do servidor."""
    kdf = Argon2id(
        salt=salt,
        length=32,
        iterations=1,
        lanes=4,
        memory_cost=64 * 1024,
        ad=None,
        secret=None,
    )
    return kdf.derive(password.encode("utf-8"))


def create_new_account_client(sock: socket.socket, derived_session_key):
    username = input("Insira o seu username: ")
    file_path = f"../certs/pk_{username}.pem"
    file_path_ca = f"../certs/ca_{username}.pem"
    password = getpass.getpass(prompt="Insira a sua password: ")

    private_key_client, public_key_client = crypto_utils.create_rsa_keys()
    with open(file_path, "wb") as f:
        f.write(
            private_key_client.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.TraditionalOpenSSL,
                encryption_algorithm=serialization.BestAvailableEncryption(
                    password.encode("utf-8")
                ),
            )
        )

    dados = {
        "type": "register",
        "username": username,
        "public_key": public_key_client.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        ).decode("utf-8"),
    }

    crypto_utils.send_message_with_session_key(sock, derived_session_key, dados)

    resposta_cifrada = sock.recv(4096)
    resposta_salt = json.loads(
        crypto_utils.decrypt_message(
            derived_session_key,
            resposta_cifrada
        ).decode("utf-8")
    )

    if resposta_salt.get("status") != "ok":
        print(f"\nErro no Registo: {resposta_salt.get('mensagem')}")
        sys.exit(1)

    salt = base64.b64decode(resposta_salt["salt"])
    password_hash = hash_password(password, salt)

    dados_hash = {
        "password_hash": base64.b64encode(password_hash).decode("utf-8")
    }

    crypto_utils.send_message_with_session_key(sock, derived_session_key, dados_hash)

    resposta_cifrada = sock.recv(4096)
    resposta_json = json.loads(
        crypto_utils.decrypt_message(
            derived_session_key,
            resposta_cifrada
        ).decode("utf-8")
    )

    if resposta_json.get("status") == "sucesso":
        cert_bytes = base64.b64decode(resposta_json["certificado"])

        with open(file_path_ca, "wb") as f:
            f.write(cert_bytes)

        print("Registo efetuado com sucesso!")
        return username, private_key_client, public_key_client

    print("Erro no registo.")
    sys.exit(1)


def login(sock, derived_session_key):
    username = input("Insira o seu username: ")
    password = getpass.getpass(prompt="Insira a sua password: ")
    file_path = f"../certs/pk_{username}.pem"
    dados_login = {
        "type": "login",
        "username": username
    }

    crypto_utils.send_message_with_session_key(sock, derived_session_key, dados_login)

    resposta_cifrada = sock.recv(1024)
    resposta_salt = json.loads(
        crypto_utils.decrypt_message(
            derived_session_key,
            resposta_cifrada
        ).decode("utf-8")
    )

    if resposta_salt.get("status") != "ok":
        print(f"\nErro no Login: {resposta_salt.get('mensagem')}")
        sys.exit(1)

    salt = base64.b64decode(resposta_salt["salt"])
    password_hash = hash_password(password, salt)
    dados_hash = {
        "password_hash": base64.b64encode(password_hash).decode("utf-8")
    }
    crypto_utils.send_message_with_session_key(sock, derived_session_key, dados_hash)

    resposta_cifrada = sock.recv(1024)
    resposta_json = json.loads(
        crypto_utils.decrypt_message(
            derived_session_key,
            resposta_cifrada
        ).decode("utf-8")
    )

    if resposta_json.get("status") != "sucesso":
        print(f"\nErro no Login: {resposta_json.get('mensagem')}")
        sys.exit(1)

    with open(file_path, "rb") as f:
        private_key_client = serialization.load_pem_private_key(
            f.read(),
            password=password.encode("utf-8")
        )
    public_key_client = private_key_client.public_key()
    print("\nLogin efetuado com sucesso!")
    return username, private_key_client, public_key_client



def re_send_ec_keys(sock, derived_session_key, state_lock):
    new_ec_private_key, new_ec_public_key = crypto_utils.create_ec_keys()

    dados = {
        "type": "new_ephemeral_keys",
        "ec_public_key": new_ec_public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        ).decode("utf-8"),
    }
    crypto_utils.send_message_with_session_key(sock, derived_session_key, dados)

    return new_ec_public_key, new_ec_private_key