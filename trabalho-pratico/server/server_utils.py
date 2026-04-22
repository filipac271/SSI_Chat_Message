import json

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.serialization import load_pem_public_key
import user_story
import base64
import ca
import os
import sys
# 1. Pega no caminho absoluto da pasta 'server'
current_dir = os.path.dirname(os.path.abspath(__file__))
# 2. Sobe um nível para a pasta 'projeto'
parent_dir = os.path.dirname(current_dir)
# 3. Adiciona a pasta 'projeto' ao radar do Python
sys.path.append(parent_dir)
# 4. Importa o módulo partilhado

from common import crypto_utils
#Como queremos mudar para o ser o server a mandar o salt ao client entao, a primeira coisa que o server vai fazer é
#enviar o salt, depois o client cifra e manda a passwors cifrada e o server guarda tanto a password como o salt
#cada vez que esse cliente quiser fazer login, então vai se buscar o salt e enviasse ao client
# com o salt, o cliente manda a pass cifrada e o server compara essas cifras se forem iguais está okay
def handle_login(dados, conn, derived_session_key):
    username = dados["username"]

    #Buscar o salt e enviar ao cliente
    salt = user_story.get_salt(username)
    if salt is None:
        resposta_salt = {"status": "erro", "mensagem": "Username ou Password inválidos"}
        crypto_utils.send_message_with_session_key(conn, derived_session_key, resposta_salt)
        return False

    resposta_salt = {"status": "ok", "salt": base64.b64encode(salt).decode("utf-8")}
    crypto_utils.send_message_with_session_key(conn, derived_session_key, resposta_salt)
    print("Salt foi enviado ao client em Login")

    # Receber o hash calculado pelo cliente com esse salt
    bytes_cifrados = conn.recv(1024)
    dados_hash = json.loads(crypto_utils.decrypt_message(derived_session_key, bytes_cifrados).decode("utf-8"))
    password_hash = base64.b64decode(dados_hash["password_hash"])
    print("Password hashead recebida")

    if user_story.verify_user_info(username, password_hash):
        dados_resposta = {"status": "sucesso"}
        login = True
    else:
        dados_resposta = {"status": "erro", "mensagem": "Username ou Password inválidos"}
        login = False

    crypto_utils.send_message_with_session_key(conn, derived_session_key, dados_resposta)
    return login



def handle_register(dados, conn, derived_session_key, server_pk, server_ca):
    username = dados["username"]
    if user_story.user_exists(username):
        resposta_salt = {"status": "erro", "mensagem": "Username já existe"}
        crypto_utils.send_message_with_session_key(conn, derived_session_key, resposta_salt)
        return False

    #Gerar salt e enviar ao cliente
    salt = user_story.generate_salt()
    resposta_salt = {"status": "ok", "salt": base64.b64encode(salt).decode("utf-8")}
    crypto_utils.send_message_with_session_key(conn, derived_session_key, resposta_salt)
    print("O salt foi enviado ao client.\n")

    # Receber o hash calculado pelo cliente com esse salt
    bytes_cifrados = conn.recv(4096)
    dados_hash = json.loads(crypto_utils.decrypt_message(derived_session_key, bytes_cifrados).decode("utf-8"))
    password_hash = base64.b64decode(dados_hash["password_hash"])
    print("Password do cliente recebida\n")

    # Criar certificado e guardar utilizador
    client_cert = ca.create_client_certificate(username, load_pem_public_key(dados["public_key"].encode("utf-8")), server_pk, server_ca)
    user_story.register_client(username, salt, password_hash, client_cert)
    print("A criar password\n")

    client_cert_bytes = client_cert.public_bytes(serialization.Encoding.PEM)
    dados_resposta = {
        "status": "sucesso",
        "certificado": base64.b64encode(client_cert_bytes).decode("utf-8")
    }
    print("certificado vai ser enviado ao cliente")
    crypto_utils.send_message_with_session_key(conn, derived_session_key, dados_resposta)
    return True


def get_and_send_client_certificate_and_pk(conn, target_user, derived_session_key):
    cert_decoded = user_story.get_other_client_certificate_decoded(target_user)
    if cert_decoded:
        cert_b64 = base64.b64encode(cert_decoded.public_bytes(serialization.Encoding.PEM)).decode("utf-8")
        public_key_bytes = cert_decoded.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        )
        public_key_client64 = base64.b64encode(public_key_bytes).decode("utf-8")
        resposta = {
            "type": "resposta_cert",
            "status": "sucesso",
            "certificado": cert_b64,
            "target_user": target_user,
            "public_key_client64": public_key_client64
        }
    else:
        resposta = {
            "type": "resposta_cert",
            "status": "erro",
            "mensagem": "Utilizador não encontrado"
        }

    crypto_utils.send_message_with_session_key(conn, derived_session_key, resposta)


