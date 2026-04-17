import socket
import threading
import getpass
import ca 
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.serialization import load_pem_public_key
import sys
import os
import json
import user_story
import base64

# 1. Pega no caminho absoluto da pasta 'server'
current_dir = os.path.dirname(os.path.abspath(__file__))

# 2. Sobe um nível para a pasta 'projeto'
parent_dir = os.path.dirname(current_dir)

# 3. Adiciona a pasta 'projeto' ao radar do Python
sys.path.append(parent_dir)

# 4. Importa o módulo partilhado
from common import crypto_utils




HOST = "127.0.0.1"
PORT = 9000

clients: list[tuple[socket.socket, str]] = []
clients_lock = threading.Lock()


def broadcast(message: str, sender_addr: str) -> None:
    with clients_lock:
        for client_sock, addr in clients:
            if addr != sender_addr:
                try:
                    client_sock.sendall(f"[{sender_addr}] {message}".encode())
                except OSError:
                    pass


def handle_client(conn: socket.socket, addr: str, server_ca, server_pk) -> None:
    print(f" Cliente ligado: {addr}")
    with clients_lock:
        clients.append((conn, addr))

    try:
        #enviar o certificado do server ao client
        conn.sendall(server_ca.public_bytes(serialization.Encoding.PEM))

        #recever chave publica do cliente
        public_key_client_bytes = conn.recv(4096)
        public_key_client = load_pem_public_key(public_key_client_bytes);
        print("Public key do CLIENT recebida")

        #estabelecer ligação segura entre o cliente e o servidor com chaves temproarias
        temporary_priv_key, temporary_publi_key = crypto_utils.create_keys()
        print("Foram criadas private e public keys temporarias no SERVER")
        endoded_publi_key = temporary_publi_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        )
        conn.sendall(endoded_publi_key)
        print("SERVER: Public key enviada ")

        #calcular a derived_session_key
        derived_session_key = crypto_utils.compute_session_key(temporary_priv_key,public_key_client)

        bytes_recebidos_cifrados = conn.recv(4096)
        bytes_decifrados = crypto_utils.decrypt_message(derived_session_key,bytes_recebidos_cifrados)

        dados = json.loads(bytes_decifrados.decode("utf-8"))
        print(dados)

        authenticated_sucess = handle_register_or_login(dados, conn, derived_session_key, server_pk, server_ca)

        if not authenticated_sucess:
            return

        while True:
            bytes_cifrados = conn.recv(4096)
            if not bytes_cifrados:
                break
            bytes_limpos = crypto_utils.decrypt_message(derived_session_key, bytes_cifrados)
            dados_client = json.loads(bytes_limpos.decode("utf-8"))

            if dados_client["type"] == "get_cert":
                target_user = dados_client["target_user"]
                print(f"[{addr}] pediu o certificado de {target_user}...")
                get_client_certificate(conn,target_user, derived_session_key)

            elif dados_client["type"] == "chat_msg":
                # O cliente enviou uma mensagem de chat normal
                print(f"[{addr}] enviou uma mensagem de chat.")

    except ConnectionResetError:
        pass
    except Exception as e:
        print(f"Erro na ligação com {addr}: {e}")
    finally:
        with clients_lock:
            clients[:] = [(s, a) for s, a in clients if a != addr]
        conn.close()
        print(f" Cliente desligado: {addr}")


def handle_register_or_login(dados, conn, derived_session_key, server_pk, server_ca):
    if(dados["type"] == "login"):
        return handle_login(dados,conn, derived_session_key)

    elif(dados["type"] == "register"):
        return handle_register(dados, conn, derived_session_key, server_pk, server_ca)

    else:
        return False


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
        conn.sendall(crypto_utils.encrypt_message(derived_session_key, json.dumps(resposta_salt).encode("utf-8")))
        return False

    resposta_salt = {"status": "ok", "salt": base64.b64encode(salt).decode("utf-8")}
    conn.sendall(crypto_utils.encrypt_message(derived_session_key, json.dumps(resposta_salt).encode("utf-8")))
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

    conn.sendall(crypto_utils.encrypt_message(derived_session_key, json.dumps(dados_resposta).encode("utf-8")))
    return login



def handle_register(dados, conn, derived_session_key, server_pk, server_ca):
    username = dados["username"]

    if user_story.user_exists(username):
        resposta_salt = {"status": "erro", "mensagem": "Username já existe"}
        conn.sendall(crypto_utils.encrypt_message(derived_session_key, json.dumps(resposta_salt).encode("utf-8")))
        return False

    #Gerar salt e enviar ao cliente
    salt = user_story.generate_salt()
    resposta_salt = {"status": "ok", "salt": base64.b64encode(salt).decode("utf-8")}
    conn.sendall(crypto_utils.encrypt_message(derived_session_key, json.dumps(resposta_salt).encode("utf-8")))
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
    conn.sendall(crypto_utils.encrypt_message(derived_session_key, json.dumps(dados_resposta).encode("utf-8")))
    return True
    

def get_client_certificate(conn, username, derived_session_key):
    client_cert = user_story.get_other_client_certificate(username)
    if client_cert :
        resposta = {
            "type": "resposta_cert", 
            "status": "sucesso", 
            "certificado": client_cert
        }
    else:
        resposta = {
            "type": "resposta_cert", 
            "status": "erro", 
            "mensagem": "Utilizador não encontrado"
        }

    bytes_para_enviar = json.dumps(resposta).encode("utf-8")
    conn.sendall(crypto_utils.encrypt_message(derived_session_key,bytes_para_enviar))



def main() -> None:
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind((HOST, PORT))
    server.listen()
    print(f"Servidor à escuta em {HOST}:{PORT} ...")
    passphrase = getpass.getpass(prompt='Enter server password: ')
    server_pk, server_ca = ca.verify_server_info(passphrase)

    try:
        while True:
            conn, addr = server.accept()
            addr_str = f"{addr[0]}:{addr[1]}"
            thread = threading.Thread(target=handle_client, args=(conn, addr_str, server_ca, server_pk), daemon=True)
            thread.start()
    except KeyboardInterrupt:
        print("\nServidor encerrado.")
    finally:
        server.close()


if __name__ == "__main__":
    main()







