import socket
import threading
import sys
import crypto_client
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.serialization import load_pem_public_key
import os
import getpass
import json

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
 
 
def main() -> None:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.connect((HOST, PORT))
    except ConnectionRefusedError:
        print(f"Não foi possível ligar a {HOST}:{PORT}")
        sys.exit(1)
 
    print(f"Ligado ao servidor {HOST}:{PORT}. Escreve mensagens (Ctrl+C para sair).")
    
    #um certeficado PEM tem  normalmente menos de 1000 bytes mas colocar a mais para prevenir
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
    username = input("Insira o seu username: ")
    password = getpass.getpass(prompt='Insira a sua password: ')

    #criar as keys definitivas
    private_key_client_definitiva, public_key_client_definitiva = crypto_utils.create_keys()
    file_path = f"../certs/pk_{username}.pem"
    with open(file_path, "wb") as f:
      f.write(private_key_client_definitiva.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.TraditionalOpenSSL,
        encryption_algorithm=serialization.BestAvailableEncryption(password.encode("utf-8")),
      ))

    dados = {
    "username": username,
    "password":password,
    "public_key": public_key_client_definitiva.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode("utf-8")
    }

    bytes_para_enviar = json.dumps(dados).encode("utf-8")
    sock.sendall(crypto_utils.encrypt_message(derived_session_key,bytes_para_enviar))

    #receber o certeficado
    certeficado_cifrado = sock.recv(4096)
    certeficado_clean = crypto_utils.decrypt_message(derived_session_key, certeficado_cifrado)

    print("O certeficado foi recebido")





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
 
