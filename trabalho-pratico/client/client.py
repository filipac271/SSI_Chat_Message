import socket
import threading
import sys
import crypto_client
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.serialization import load_pem_public_key
import os
import base64
import json
import client_utils
# 1. Pega no caminho absoluto da pasta 'server'
current_dir = os.path.dirname(os.path.abspath(__file__))
# 2. Sobe um nível para a pasta 'projeto'
parent_dir = os.path.dirname(current_dir)
# 3. Adiciona a pasta 'projeto' ao radar do Python
sys.path.append(parent_dir)
# 4. Importa o módulo partilhado
from common import crypto_utils, p2p_utils



HOST = "127.0.0.1"
PORT = 9000
#Como agora as mensagens sao todas em json, o receive_loop foi alterado

#NOTAS: o CLIENTE PODE SERVER 3 TYPES DE 
    # resposta_cert -> depois de dizer que quer falar com alguem é fieto o pedido do certificado e o server manda a respota
    # convite -> quando alguem diz que quer falar com o cliente
    # chat_msg -> mensagem normal VER MELHOR ESTA



def show_help():
    print("\nComandos disponíveis:")
    print("/ajuda")
    print("/falar <user>")
    print("/p2p <user>")
    print("/msg <texto>")
    print("/voltar")
    print("/caixa")
    print("/ler <user>")
    print("/sair\n")






def p2p_receive_loop(p2p_state, current_target, inbox, state_lock, print_lock, running) -> None:
    closed_by_peer = False
    while running[0]:
        with state_lock:
            p2p_sock = p2p_state.get("socket")
            shared_key = p2p_state.get("shared_key")
            peer = p2p_state.get("peer")
            is_active = p2p_state.get("active")
        if not is_active or p2p_sock is None or shared_key is None:
            break
        try:
            payload_bytes = p2p_sock.recv(4096)
            if not payload_bytes:
                client_utils.safe_print(print_lock, "\nSessão P2P terminada pelo peer.", show_prompt=True)
                break
            dados = crypto_utils.decrypt_json_message(shared_key, payload_bytes)
            if dados.get("type") == "p2p_key_rotation":
                client_utils.safe_print(print_lock, f"[DEBUG][P2P] Pedido de rotação de chave recebido de {peer}. A processar...")
                p2p_utils.handle_p2p_key_rotation(dados, p2p_state, state_lock)
                continue
            if dados.get("type") == "p2p_key_rotation_ack":
                p2p_utils.handle_p2p_key_rotation_ack(dados, p2p_state, state_lock)
                continue
            if dados.get("type") == "p2p_close":
                closed_by_peer = True
                client_utils.safe_print(print_lock, f"\nPeer terminou P2P: {dados.get('reason', 'peer_left')}", show_prompt=True)
                break
            if dados.get("type") != "p2p_msg":
                continue
            from_user = dados.get("from_user", peer)
            mensagem = dados.get("mensagem", "")
            client_utils.append_inbox_message_and_print(from_user, mensagem, current_target, inbox, state_lock, print_lock, from_p2p=True)

        except OSError:
            break
        except (ValueError, TypeError, json.JSONDecodeError) as exc:
            client_utils.safe_print(print_lock, f"\nErro no canal P2P: {exc}", show_prompt=True)
            break
    p2p_utils.close_p2p_session(p2p_state, state_lock, reason="peer_left" if closed_by_peer else "socket_closed", notify_peer=False)
    with state_lock:
        current_target[0] = None


def p2p_listener_loop(p2p_state, current_target, inbox, state_lock, print_lock, running) -> None:
    while running[0]:
        with state_lock:
            listener = p2p_state.get("listener_socket")
        if listener is None:
            break
        try:
            p2p_sock, _ = listener.accept()
        except socket.timeout:
            continue
        except OSError:
            break
        try:
            with state_lock:
                shared_key = p2p_state.get("shared_key")
                expected_peer = p2p_state.get("peer")
                role = p2p_state.get("role")
            if role != "listener" or shared_key is None:
                p2p_sock.close()
                continue
            hello_bytes = p2p_sock.recv(4096)
            if not hello_bytes:
                p2p_sock.close()
                continue
            hello = crypto_utils.decrypt_json_message(shared_key, hello_bytes)
            if hello.get("type") != "p2p_hello" or hello.get("from_user") != expected_peer:
                p2p_sock.close()
                continue
            p2p_utils.activate_p2p_socket(p2p_sock, p2p_state, current_target, state_lock, print_lock, inbox, running, p2p_receive_loop, client_utils.safe_print)
        except (ValueError, TypeError, json.JSONDecodeError) as exc:
            client_utils.safe_print(print_lock, f"\nHandshake P2P inválido: {exc}", show_prompt=True)
            try:
                p2p_sock.close()
            except OSError:
                pass
        except OSError as exc:
            client_utils.safe_print(print_lock, f"\nFalha no listener P2P: {exc}", show_prompt=True)
            try:
                p2p_sock.close()
            except OSError:
                pass


def receive_loop(sock: socket.socket, derived_session_key, current_target, pending_target, peer_keys, inbox, p2p_state, private_key_rsa, public_key_rsa, state_lock, print_lock, running, ready, offline_senders, ephemeral_key_interval, msg_count, pending_ephemeral_ec_private_key) -> None:
    client_utils.safe_print(print_lock, "\n Cliente entrou no receive loop")
    ready.wait()
    while running[0]:
        try:
            bytes_cifrados_server = sock.recv(4096)
            if not bytes_cifrados_server:
                break
            dados_server = crypto_utils.decrypt_json_message(derived_session_key[0], bytes_cifrados_server)
            server_type = dados_server.get("type")
            if isinstance(server_type, str) and server_type.startswith("p2p_"):
                handled = p2p_utils.handle_p2p_server_message(dados_server, p2p_state, state_lock, print_lock, client_utils.safe_print)
                if server_type == "p2p_connect_info":
                    with state_lock:
                        role = p2p_state.get("role")
                    if role == "connector":
                        p2p_utils.connect_as_p2p_connector(p2p_state, current_target, inbox, state_lock, print_lock, running, p2p_receive_loop, client_utils.safe_print)
                if handled:
                    continue
            if server_type == "resposta_cert":
                client_utils.handle_resposta_cert_message(dados_server, sock, derived_session_key[0], current_target, pending_target, peer_keys, public_key_rsa, state_lock, print_lock)
                continue
            if server_type == "convite":
                client_utils.handle_convite_message(dados_server, sock, derived_session_key[0], peer_keys, state_lock, print_lock)
                continue
            if server_type == "chat_msg":
                client_utils.handle_chat_msg_message(dados_server, private_key_rsa, current_target, inbox, state_lock, print_lock)
                msg_count[0] += 1
            elif server_type == "offline":
                client_utils.handle_offline_message(dados_server, private_key_rsa, current_target, inbox, state_lock, print_lock, offline_senders)
            elif server_type == "new_ephemeral_keys":
                client_utils.handle_new_ephemeral_keys(dados_server, derived_session_key, msg_count, pending_ephemeral_ec_private_key, state_lock, print_lock)

        except OSError as osExc:
            client_utils.safe_print(print_lock, f"\nErro ao processar mensagem: {osExc}")
            break
        except (ValueError, TypeError, json.JSONDecodeError) as exc:
            client_utils.safe_print(print_lock, f"\nMensagem inválida do servidor: {exc}", show_prompt=True)
        except Exception as exc:
            client_utils.safe_print(print_lock, f"\nErro inesperado ao processar mensagem: {exc}", show_prompt=True)
    running[0] = False


def send_loop(sock: socket.socket, derived_session_key, current_target, pending_target, peer_keys, inbox, p2p_state, running, state_lock, print_lock, ready, offline_senders, ephemeral_key_interval, msg_count, pending_ephemeral_ec_private_key) -> None:
    show_help()
    ready.set()
    try:
        while running[0]:
            msg = input("> ").strip()
            if not msg:
                continue
            if msg == "/ajuda":
                show_help()
            elif msg.startswith("/p2p "):
                client_utils.handle_p2p(msg, sock, derived_session_key[0], p2p_state, state_lock)
            elif msg.startswith("/falar "):
                client_utils.handle_falar(msg, sock, derived_session_key[0], current_target, pending_target, peer_keys, p2p_state, state_lock)
            elif msg.startswith("/msg "):
                client_utils.handle_msg(msg, sock, derived_session_key[0], current_target, pending_target, peer_keys, p2p_state, state_lock, ephemeral_key_interval, msg_count, pending_ephemeral_ec_private_key)
            elif msg == "/voltar":
                client_utils.handle_voltar(p2p_state, current_target, pending_target, state_lock)
            elif msg == "/caixa":
                client_utils.handle_caixa(inbox, state_lock)
            elif msg.startswith("/ler "):
                client_utils.handle_ler(msg, inbox, state_lock, sock, derived_session_key[0], offline_senders)
            elif msg == "/sair":
                client_utils.handle_sair(p2p_state, running, state_lock)
                break
            else:
                print("Comando inválido. Usa /ajuda.")
    except (KeyboardInterrupt, EOFError):
        print("\nDesligado.")
        running[0] = False



# Liga ao servidor, verifica o certificado e faz a troca de chaves EC temporárias.
# Devolve a derived_session_key que cifra toda a comunicação a partir deste ponto.
def connect_and_handshake(sock) -> bytes:
    try:
        sock.connect((HOST, PORT))
    except ConnectionRefusedError:
        print(f"Não foi possível ligar a {HOST}:{PORT}")
        sys.exit(1)

    print(f"Ligado ao servidor {HOST}:{PORT}. Escreve mensagens (Ctrl+C para sair).")

    #um certificado PEM tem normalmente menos de 1000 bytes mas colocar a mais para prevenir
    recv_cert = sock.recv(4096)
    cert_server_sent = x509.load_pem_x509_certificate(recv_cert)
    crypto_client.verify_server_certificate(cert_server_sent)
    print("\n O server é confiavél")

    #estabelecer ligação segura entre o cliente e o servidor com chaves temporarias
    temporary_priv_key, temporary_public_key = crypto_utils.create_ec_keys()
    print("Foram criadas private e public keys temporarias no CLIENTE")
    encoded_public_key = temporary_public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )
    sock.sendall(encoded_public_key)
    print("CLIENTE: Public key enviada")

    #receber chave publica do server
    public_key_server_bytes = sock.recv(4096)
    public_key_server = load_pem_public_key(public_key_server_bytes)
    print("CLIENTE: Public key do SERVER recebida")

    #calcular a derived_session_key
    derived_session_key = crypto_utils.derive_shared_key(temporary_priv_key, public_key_server)

    # a partir daqui a ligação é segura
    return derived_session_key


# Pergunta ao utilizador se quer fazer login ou registar e executa a ação escolhida.
# Devolve o username e as chaves RSA do cliente.
def authenticate(sock, derived_session_key):
    #Verificar se o cliente se quer registar ou quer fazer login
    tipo_acao = ""
    while tipo_acao not in ["1", "2"]:
        tipo_acao = input("Se pretende fazer Login insira 1, se pretender Registar-se insira 2: ")
        if tipo_acao not in ["1", "2"]:
            print("Opção inválida. Tenta novamente.")

    if tipo_acao == "1":
        username, private_key, public_key_rsa = crypto_client.login(sock, derived_session_key[0])
        # lembrete para mim própria, a PASSWORD É PEDIDA NO LOGIN
    else:
        username, private_key, public_key_rsa = crypto_client.create_new_account_client(sock, derived_session_key[0])
    
    # MUDAR OS INTERVALOS É AQUI
    #ephemeral_key_interval = int(input("Insere o numero de mensagens entre rotações de chave (cliente-servidor): "))
    ephemeral_key_interval = 2
    #p2p_key_interval = int(input("Insere o numero de mensagens entre rotações de chave P2P: "))
    p2p_key_interval = 2

    return username, private_key, public_key_rsa, ephemeral_key_interval, p2p_key_interval


def main() -> None:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    current_target = [None]
    pending_target = [None]
    p2p_state = {"mode": "normal", "peer": None, "listen_ip": HOST, "listen_port": crypto_client.reserve_p2p_port(), "ec_private_key": None, "ec_public_key": None, "peer_ip": None, "peer_port": None, "peer_ec_public_key": None, "role": None, "shared_key": None, "active": False, "socket": None, "listener_socket": None, "self_user": None, "p2p_msg_count": 0, "p2p_key_interval": 5, "pending_p2p_ec_private_key": None}
    peer_keys = {}
    inbox = {}
    offline_senders = set()
    running = [True]
    state_lock = threading.Lock()
    print_lock = threading.Lock()
    msg_count = [0]
    pending_ephemeral_ec_private_key = [None]

    derived_session_key = [connect_and_handshake(sock)]
    p2p_state["listen_ip"] = sock.getsockname()[0]

    username, private_key, public_key_rsa, ephemeral_key_interval, p2p_key_interval = authenticate(sock, derived_session_key)
    p2p_state["self_user"] = username
    p2p_state["p2p_key_interval"] = p2p_key_interval

    try:
        p2p_state["listener_socket"] = crypto_client.create_p2p_listener_socket(p2p_state["listen_port"])
        p2p_listener_thread = threading.Thread(target=p2p_listener_loop, args=(p2p_state, current_target, inbox, state_lock, print_lock, running), daemon=True)
        p2p_listener_thread.start()
    except OSError as exc:
        print(f"Aviso: listener P2P não iniciou ({exc}).")

    ready = threading.Event()

    recv_thread = threading.Thread(target=receive_loop, args=(sock, derived_session_key, current_target, pending_target, peer_keys, inbox, p2p_state, private_key, public_key_rsa, state_lock, print_lock, running, ready, offline_senders, ephemeral_key_interval, msg_count, pending_ephemeral_ec_private_key), daemon=True)
    recv_thread.start()

    send_loop(sock, derived_session_key, current_target, pending_target, peer_keys, inbox, p2p_state, running, state_lock, print_lock, ready, offline_senders, ephemeral_key_interval, msg_count, pending_ephemeral_ec_private_key)
    running[0] = False
    p2p_utils.close_p2p_session(p2p_state, state_lock, reason="user_left", notify_peer=True)
    listener = p2p_state.get("listener_socket")
    if listener is not None:
        try:
            listener.close()
        except OSError:
            pass
    sock.close()


if __name__ == "__main__":
    main()
