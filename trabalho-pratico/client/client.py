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
CYAN = "\033[96m"
RESET = "\033[0m"

#Como agora as mensagens sao todas em json, o receive_loop foi alterado

#NOTAS: o CLIENTE PODE SERVER 3 TYPES DE 
    # resposta_cert -> depois de dizer que quer falar com alguem é fieto o pedido do certificado e o server manda a respota
    # convite -> quando alguem diz que quer falar com o cliente
    # chat_msg -> mensagem normal VER MELHOR ESTA

def receive_loop(sock: socket.socket, derived_session_key, talking_with) -> None:
    print("\n Cliente entrou no receive loop")
    while True:
        try:
            bytes_cifrados_server = sock.recv(4096)
            bytes_limpos_server = crypto_utils.decrypt_message(derived_session_key, bytes_cifrados_server)
            dados_server = json.loads(bytes_limpos_server.decode("utf-8"))
            if dados_server["type"] == "resposta_cert":
                if dados_server["status"] == "sucesso":
                    print("\n certificado recebido. A proceder para verificação...")
                    certificado_validado = crypto_client.verify_other_client_certificate(dados_server["certificado"])
                    if certificado_validado:
                        if talking_with[0] is None:
                            talking_with[0] = dados_server["target_user"]
                            convite = {
                                "type": "convite",
                                "target_user": dados_server["target_user"]
                            }
                            bytes_convite = json.dumps(convite).encode("utf-8")
                            sock.sendall(crypto_utils.encrypt_message(derived_session_key, bytes_convite))
                            print("> ", end="", flush=True)
                        else:
                            print(f"\n Pronto para conversar com {talking_with[0]}")
                            print("> ", end="", flush=True) 
                else:
                    print(f"\n ERRO: {dados_server['mensagem']}")

            elif dados_server["type"] == "convite":
                from_username = dados_server['from_username']
                print(f"O {from_username} quer falar consigo!")
                talking_with[0] = from_username
                crypto_client.ask_for_other_client_server(from_username, derived_session_key, sock)

            elif dados_server["type"] == "chat_msg":
                print(f"\n{CYAN}[{dados_server['from_username']}]: {dados_server['mensagem']}{RESET}")
                print("> ", end="", flush=True)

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
        
        cert_b64_string = resposta_json.get("certificado")
        
        cert_bytes = base64.b64decode(cert_b64_string)

        with open(file_path_ca, "wb") as f:
            f.write(cert_bytes) 
            
    else:
        print("\nErro no Registo: O username já existe ou ocorreu um erro.")
        print("A desligar...")
        sys.exit(1)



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
        return
    else:
        print(f"\nErro no Login: {resposta_json.get('mensagem')}")
        print("A desligar...")
        sys.exit(1) # Fecha o cliente imediatamente para prevenir



def main() -> None:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    talking_with = [None] 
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

    #estabelecer ligação segura entre o cliente e o servidor com chaves temporarias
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
    public_key_server = load_pem_public_key(public_key_server_bytes)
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
    recv_thread = threading.Thread(target=receive_loop, args=(sock,derived_session_key,talking_with ), daemon=True)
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
                #falar com ela poder verificar que é mesmo a alice

                #criar o dicionario do pedido
                # crypto_client.ask_for_other_client_server(target_user,derived_session_key, sock)
            
            else:
                #Se nao quer falar com ninguem vou assumir que esta a falar com alguem
                #VER MELHOR ISTO SE É ASSIM
                #NESTE MOMENTO ESTE ELSE VAI ENVIAR A MENSAGEM AO SERVER COM A DERIVED_SESSION_KEY 
                # QUE FOI CRIADA ENTRE O SERVER E O CLIENTE, NO ENTANTO NÃO É SUPSOTO SER ISTO QUE SE FAZ ACHO EU
                # AQUI DEVIA SER A PARTE DE FALAR COM A ALICE. 

                if talking_with[0] is not None:
                    msg_to_send_other_client = {
                                    "type": "chat_msg",
                                    "target_user":talking_with[0],
                                    "mensagem": msg
                                }
                    bytes_para_enviar = json.dumps(msg_to_send_other_client).encode("utf-8")
                    sock.sendall(crypto_utils.encrypt_message(derived_session_key, bytes_para_enviar))

    except (KeyboardInterrupt, EOFError):
        print("\nDesligado.")
    finally:
        sock.close()


if __name__ == "__main__":
    main()

