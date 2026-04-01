import socket
import threading
import sys
import crypto_client
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.serialization import load_pem_public_key
import cryptography
print("Versão:", cryptography.__version__)
print("Caminho:", cryptography.__file__)
import os
import getpass
import json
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


def receive_loop(sock: socket.socket) -> None:
    print("\n Cliente entrou no recieve loop")
    while True:
        try:
            data = sock.recv(1024)
            if not data:
                print("\n Servidor encerrou a ligação.")
                break
            print(f"\n{data.decode().strip()}")
        except OSError:
            break




def create_new_account_client(sock: socket.socket, derived_session_key):
    username = input("Insira o seu username: ")

    file_path = f"../certs/pk_{username}.pem"
    file_path_ca = f"../certs/ca_{username}.pem"


    password = getpass.getpass(prompt='Insira a sua password: ')

    #criar as keys definitivas
    private_key_client_definitiva, public_key_client_definitiva = crypto_utils.create_keys()
    #Guardar a private key numa pasta porque é a defenitiva entao queremos que se mantenha essa
    with open(file_path, "wb") as f:
        f.write(private_key_client_definitiva.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.TraditionalOpenSSL,
        encryption_algorithm=serialization.BestAvailableEncryption(password.encode("utf-8")),
        ))

    #Dados necessários para o server fazer o certificado
    dados = {
        "type": "register",
        "username": username,
        "password":password,
        "public_key": public_key_client_definitiva.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        ).decode("utf-8")
    }

    bytes_para_enviar = json.dumps(dados).encode("utf-8")
    sock.sendall(crypto_utils.encrypt_message(derived_session_key,bytes_para_enviar))
# estou aqui neste momento
    # receber a resposta
    resposta_cifrada = sock.recv(4096)
    resposta_limpa = crypto_utils.decrypt_message(derived_session_key, resposta_cifrada)
    resposta_json = json.loads(resposta_limpa.decode("utf-8"))

    if resposta_json.get("status") == "sucesso":
        print("Registo efetuado e certificado recebido!")
        
        # 1. Tirar a string base64 do dicionário
        cert_b64_string = resposta_json.get("certeficado")
        
        # 2. Transformar de volta em bytes puros
        cert_bytes = base64.b64decode(cert_b64_string)

        # 3. Guardar no ficheiro
        with open(file_path_ca, "wb") as f:
            # Como já são os bytes do PEM, podes escrever diretamente
            f.write(cert_bytes) 
            
    else:
        print("\nErro no Registo: O username já existe ou ocorreu um erro.")
        print("A desligar...")
        sys.exit(1)

    # #receber o certificado
    # certificado_cifrado = sock.recv(4096)
    # certificado_clean = crypto_utils.decrypt_message(derived_session_key, certificado_cifrado)
    # print("O certificado foi recebido")

    # #guardar o certificado
    # with open(file_path_ca, "wb") as f:
    #     f.write((x509.load_pem_x509_certificate(certificado_clean)).public_bytes(serialization.Encoding.PEM))

def login(sock, derived_session_key):
    username = input("Insira o seu username: ")

    password = getpass.getpass(prompt='Insira a sua password: ')
    
    dados_login ={
        "type": "login",
        "username": username,
        "password": password,
    }

    bytes_para_verificar = json.dumps(dados_login).encode("utf-8")
    sock.sendall(crypto_utils.encrypt_message(derived_session_key,bytes_para_verificar))

    resposta_cifrada = sock.recv(1024)
    resposta_limpa = crypto_utils.decrypt_message(derived_session_key, resposta_cifrada)
    resposta_json = json.loads(resposta_limpa.decode("utf-8"))

    if resposta_json.get("status") == "sucesso":
        print("\nLogin efetuado com sucesso!")
        return # Sai da função e deixa o programa avançar para o chat
    else:
        print(f"\nErro no Login: {resposta_json.get('mensagem')}")
        print("A desligar...")
        sys.exit(1) # Fecha o cliente imediatamente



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


    recv_thread = threading.Thread(target=receive_loop, args=(sock,), daemon=True)
    recv_thread.start()

    try:
        while True:
            msg = input("> ")
            if msg:
                sock.sendall(msg.encode())
    except (KeyboardInterrupt, EOFError):
        print("\nDesligado.")
    finally:
        sock.close()


if __name__ == "__main__":
    main()

