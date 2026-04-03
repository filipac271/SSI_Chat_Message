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


clients: dict[str, tuple[socket.socket, bytes]] = {}
clients_lock = threading.Lock()




def handle_client(conn: socket.socket, addr: str, server_ca, server_pk) -> None:
    print(f" Cliente ligado: {addr}")

    #enviar o certificado do server ao client
    # enviar tambem a publickey que é para eles estabelecerem um difie helman?
    conn.sendall(server_ca.public_bytes(serialization.Encoding.PEM))

    #recever chave publica do cliente 
    public_key_client_bytes = conn.recv(4096)
    public_key_client = load_pem_public_key(public_key_client_bytes);
    print("Public key do CLIENT recebida")

    #estabelecer ligação segura entre o cliente e o servidor com chaves temporarias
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
    #Verificar se o user já existe

    bytes_recebidos_cifrados = conn.recv(1024)
    bytes_decifrados = crypto_utils.decrypt_message(derived_session_key,bytes_recebidos_cifrados)
    
    dados = json.loads(bytes_decifrados.decode("utf-8"))

    authenticated_sucess = handle_register_or_login(dados, conn, derived_session_key, server_pk, server_ca)
    print(dados)
    username = dados["username"]
    #Estamos aqui a dar um return para enviar o cleinte embora 
    # caso ele não tenha sido autenticado com sucesso para nao
    # chegar ao try
    if not authenticated_sucess:
        return


    with clients_lock:
        clients[username] = (conn, derived_session_key)
    try:
        while True:
            bytes_cifrados = conn.recv(4096)
            if not bytes_cifrados:
                break
            bytes_limpos = crypto_utils.decrypt_message(derived_session_key, bytes_cifrados)
            dados_client = json.loads(bytes_limpos.decode("utf-8"))
            target_user = dados_client["target_user"]

            if dados_client["type"] == "get_cert":
                print(f"[{addr}] pediu o certificado de {target_user}...")
                get_client_certificate(conn,target_user, derived_session_key)
            else :
                with clients_lock:
                    destino = clients.get(target_user)
                if destino is None:
                    print("O user n está disponivel")
                    return
                conn_target,derived_session_key_target = destino
                mensagem_reencaminhado = {**dados_client, "from_username": username}
                send_message(conn_target, derived_session_key_target, mensagem_reencaminhado)

    except ConnectionResetError:
        pass
    except Exception as e:
        print(f"Erro na ligação com {addr}: {e}")
    finally:
        with clients_lock:
            clients.pop(username, None)
        conn.close()
        print(f" Cliente desligado: {addr}")


def handle_register_or_login(dados, conn, derived_session_key, server_pk, server_ca):
    if(dados["type"] == "login"):
        return handle_login(dados,conn, derived_session_key)

    elif(dados["type"] == "register"):
        return handle_register(dados, conn, derived_session_key, server_pk, server_ca)



def handle_login(dados, conn, derived_session_key):
    #Se é para login entao é só usar a funcao de verificar as informações
    if user_story.verify_user_info(dados["username"],dados["password"]):
        dados_resposta = {
            "status": "sucesso"
        }
        login = True
    else:
        dados_resposta = {
            "status": "erro",
            "mensagem": "Username ou Password inválidos"
        }
        login = False
    
    bytes_para_enviar = json.dumps(dados_resposta).encode("utf-8")
    conn.sendall(crypto_utils.encrypt_message(derived_session_key,bytes_para_enviar))
    return login



def handle_register(dados, conn, derived_session_key, server_pk, server_ca):

    if user_story.user_exists(dados["username"]):
        dados_resposta = {
            "status": "erro"
        }
        register = False
    else:
        client_cert = ca.create_client_certificate(dados["username"], load_pem_public_key(dados["public_key"].encode("utf-8")), server_pk, server_ca)
        user_story.register_client(dados["username"], dados["password"], client_cert)

        client_cert_bytes = (client_cert).public_bytes(serialization.Encoding.PEM)

        dados_resposta = {
            "status": "sucesso",
            "certificado":  base64.b64encode(client_cert_bytes).decode("utf-8")
        }
        register = True

        print("certificado vai ser enviado ao cliente")

        #Enviar certificado ao client
        # conn.sendall(crypto_utils.encrypt_message(derived_session_key, dados_resposta))
    bytes_para_enviar = json.dumps(dados_resposta).encode("utf-8")
    conn.sendall(crypto_utils.encrypt_message(derived_session_key,bytes_para_enviar))
    return register
    

def get_client_certificate(conn, target_user, derived_session_key):
    client_cert = user_story.get_other_client_certificate(target_user)
    if client_cert :
        resposta = {
            "type": "resposta_cert", 
            "status": "sucesso", 
            "certificado": client_cert,
            "target_user": target_user
        }
    else:
        resposta = {
            "type": "resposta_cert", 
            "status": "erro", 
            "mensagem": "Utilizador não encontrado"
        }

    bytes_para_enviar = json.dumps(resposta).encode("utf-8")
    conn.sendall(crypto_utils.encrypt_message(derived_session_key,bytes_para_enviar))

def send_message(conn_target, derived_session_key_target, dados_client):
    bytes_para_enviar = json.dumps(dados_client).encode("utf-8")
    conn_target.sendall(crypto_utils.encrypt_message(derived_session_key_target, bytes_para_enviar))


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







