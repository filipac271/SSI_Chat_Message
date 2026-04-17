import socket
import threading
import sys
import crypto_client
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.serialization import load_pem_public_key
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
import os
import getpass
import base64

# 1. Pega no caminho absoluto da pasta 'server'
current_dir = os.path.dirname(os.path.abspath(__file__))
# 2. Sobe um nível para a pasta 'projeto'
parent_dir = os.path.dirname(current_dir)
# 3. Adiciona a pasta 'projeto' ao radar do Python
sys.path.append(parent_dir)
# 4. Importa o módulo partilhado
from common import crypto_utils

import json


HOST = "127.0.0.1"
PORT = 9000

#Como agora as mensagens sao todas em json, o receive_loop foi alterado

#NOTAS: o CLIENTE PODE SERVER 3 TYPES DE 
    # resposta_cert -> depois de dizer que quer falar com alguem é fieto o pedido do certificado e o server manda a respota
    # convite -> quando alguem diz que quer falar com o cliente
    # chat_msg -> mensagem normal VER MELHOR ESTA

def receive_loop(sock: socket.socket, derived_session_key) -> None:
    print("\n Cliente entrou no recieve loop")
    while True:
        try:
            bytes_cifrados_server = sock.recv(4096)
            bytes_limpos_server = crypto_utils.decrypt_message(derived_session_key, bytes_cifrados_server)
            dados_server = json.loads(bytes_limpos_server.decode("utf-8"))
            if dados_server["type"]== "resposta_cert":
                #O server mandou o certificado do outro cliente
                if dados_server["status"] == "sucesso":
                    print("\n certificado recebido. A proceder para verificação...")
                    #função que verifica o certificado do outro cliente
                    certificado_validado = crypto_client.verify_other_client_certificate(dados_server["certificado"] )
                    if certificado_validado:
                        print("Podem começar a conversa")
                else:
                    print(f"\n ERRO: {dados_server['mensagem']}")
                
            elif dados_server["type"] == "convite":
                print(f"O {dados_server['from_username']} quer falar consigo!")
                #funcao para pedir automaticamente o certificado do from_username
                crypto_client.ask_for_other_client_server(dados_server['from_username'],derived_session_key,sock)
            
            elif dados_server["type"] == "chat_msg":
                # Recebeste uma mensagem de chat
                print(f"\n[{dados_server['from']}]: {dados_server['mensagem']}")

                # print("\n Servidor encerrou a ligação.")
                # break
        except OSError:
            break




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

    password = getpass.getpass(prompt='Insira a sua password: ')

    # criar as keys definitivas
    private_key_client_definitiva, public_key_client_definitiva = crypto_utils.create_keys()
    with open(file_path, "wb") as f:
        f.write(private_key_client_definitiva.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.BestAvailableEncryption(password.encode("utf-8")),
        ))

    # Enviar pedido de registo com username e public key sem password
    dados = {
        "type": "register",
        "username": username,
        "public_key": public_key_client_definitiva.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        ).decode("utf-8")
    }
    sock.sendall(crypto_utils.encrypt_message(derived_session_key, json.dumps(dados).encode("utf-8")))

    # Receber o salt gerado pelo servidor
    resposta_cifrada = sock.recv(4096)
    resposta_salt = json.loads(crypto_utils.decrypt_message(derived_session_key, resposta_cifrada).decode("utf-8"))

    if resposta_salt.get("status") != "ok":
        print(f"\nErro no Registo: {resposta_salt.get('mensagem', 'erro desconhecido')}")
        print("A desligar...")
        sys.exit(1)

    salt = base64.b64decode(resposta_salt["salt"])

    # hash da password com o salt e enviar ao servidor
    password_hash = hash_password(password, salt)
    dados_hash = {"password_hash": base64.b64encode(password_hash).decode("utf-8")}
    sock.sendall(crypto_utils.encrypt_message(derived_session_key, json.dumps(dados_hash).encode("utf-8")))

    # Receber certificado
    resposta_cifrada = sock.recv(4096)
    resposta_json = json.loads(crypto_utils.decrypt_message(derived_session_key, resposta_cifrada).decode("utf-8"))

    if resposta_json.get("status") == "sucesso":
        print("Registo efetuado e certificado recebido!")
        cert_bytes = base64.b64decode(resposta_json.get("certificado"))
        with open(file_path_ca, "wb") as f:
            f.write(cert_bytes)
    else:
        print("\nErro no Registo: O username já existe ou ocorreu um erro.")
        print("A desligar...")
        sys.exit(1)


def login(sock, derived_session_key):
    username = input("Insira o seu username: ")
    password = getpass.getpass(prompt='Insira a sua password: ')

    # Enviar pedido de login  só com username sem password
    dados_login = {"type": "login", "username": username}
    sock.sendall(crypto_utils.encrypt_message(derived_session_key, json.dumps(dados_login).encode("utf-8")))

    # Receber o salt guardado 
    resposta_cifrada = sock.recv(1024)
    resposta_salt = json.loads(crypto_utils.decrypt_message(derived_session_key, resposta_cifrada).decode("utf-8"))

    if resposta_salt.get("status") != "ok":
        print(f"\nErro no Login: {resposta_salt.get('mensagem')}")
        print("A desligar...")
        sys.exit(1)

    salt = base64.b64decode(resposta_salt["salt"])

    # hash da password com o salt e enviar ao servidor
    password_hash = hash_password(password, salt)
    dados_hash = {"password_hash": base64.b64encode(password_hash).decode("utf-8")}
    sock.sendall(crypto_utils.encrypt_message(derived_session_key, json.dumps(dados_hash).encode("utf-8")))

    resposta_cifrada = sock.recv(1024)
    resposta_json = json.loads(crypto_utils.decrypt_message(derived_session_key, resposta_cifrada).decode("utf-8"))

    if resposta_json.get("status") == "sucesso":
        print("\nLogin efetuado com sucesso!")
        return
    else:
        print(f"\nErro no Login: {resposta_json.get('mensagem')}")
        print("A desligar...")
        sys.exit(1)



def main() -> None:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.connect((HOST, PORT))
    except ConnectionRefusedError:
        print(f"Não foi possível ligar a {HOST}:{PORT}")
        sys.exit(1)

    print(f"Ligado ao servidor {HOST}:{PORT}. Escreve mensagens (Ctrl+C para sair).")
    
    #um certificado PEM tem  normalmente menos de 1000 bytes mas colocar a mais para prevenir
    recv_cert = sock.recv(4096)
    cert_server_sent = x509.load_pem_x509_certificate(recv_cert)
    crypto_client.verify_server_certificate(cert_server_sent)
    print("\n O server é confiavél")

    #estabelecer ligação segura entre o cliente e o servidor com chaves temproarias
    temporary_priv_key, temporary_publi_key = crypto_utils.create_keys()
    print("Foram criadas private e public keys temporarias no CLIENTE")
    endoded_publi_key = temporary_publi_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )
    sock.sendall(endoded_publi_key)
    print("CLIENTE: Public key enviada")

    #recever chave publica do server 
    public_key_server_bytes = sock.recv(4096)
    public_key_server = load_pem_public_key(public_key_server_bytes);
    print("CLIENTE: Public key do SERVER recebida")

    #calcular a derived_session_key
    derived_session_key = crypto_utils.compute_session_key(temporary_priv_key,public_key_server)

    # a partir daqui a ligação é segura
    
    #Verificar se o cliente se quer registar ou quer fazer login
    tipo_acao = ""
    while tipo_acao not in ["1", "2"]:
        tipo_acao = input("Se pretende fazer Login insira 1, se pretender Registar-se insira 2: ")
        if tipo_acao not in ["1", "2"]:
            print("Opção inválida. Tenta novamente.")

    if tipo_acao == "1":
        login(sock, derived_session_key)
        #lembrete para mim propria, a PASSWORD É PEDIDA NO LOGIN
    else:
        create_new_account_client(sock, derived_session_key)

    #O RECEIVE LOOP ESTA AQUI
    recv_thread = threading.Thread(target=receive_loop, args=(sock,derived_session_key, ), daemon=True)
    recv_thread.start()

    print("Caso pretenda falar com alguem escreva 'Falar [nome]' caso contrario, espere até ser contactado/a  \n")
    try:
        while True:
            msg = input("> ")

            if not msg:
                continue

                #Vai buscar o que vem a seguir ao espaço depois de Falar que 
                #deve ser o nome da pessoa
            if msg.startswith("Falar "):
                partes = msg.split(" ")
                if len(partes) > 1 and partes[1] != "":
                    target_user = partes[1]
                    crypto_client.ask_for_other_client_server(target_user, derived_session_key, sock)
                else:
                    print("Tem de inserir um nome! Ex: Falar Alice")

                #O bob quer falar com a alice e primeiro precisa que o server
                #lhe dê o certificado da alice para ele depois quando estiver a
                #falar com ela poder verificar que é mesmo a alice e assim

                #criar o dicionario do pedido
                crypto_client.ask_for_other_client_server(target_user,derived_session_key, sock)
            
            else:
                #Se nao quer falar com ningem vou assumir que esta a falar com alguem
                #VER MELHOR ISTO SE É ASSIM
                #NESTE MOMENTO ESTE ELSE VAI ENVIAR A MENSAGEM AO SERVER COM A DERIVED_SESSION_KEY 
                # QUE FOI CRIADA ENTRE O SERVER E O CLIENTE, NO ENTANTO NÃO É SUPSOTO SER ISTO QUE SE FAZ ACHO EU
                # AQUI DEVIA SER A PARTE DE FALAR COM A ALICE. 

                msg_to_send_other_client = {
                                    "type": "chat_msg",
                                    "texto": msg
                                }
                bytes_para_enviar = json.dumps(msg_to_send_other_client).encode("utf-8")
                sock.sendall(crypto_utils.encrypt_message(derived_session_key, bytes_para_enviar))

    except (KeyboardInterrupt, EOFError):
        print("\nDesligado.")
    finally:
        sock.close()


if __name__ == "__main__":
    main()

