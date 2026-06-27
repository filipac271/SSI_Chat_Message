import signal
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



def show_help(group_admin_ids=None, state_lock=None):
    print("\nComandos disponíveis:")
    print("/ajuda")
    print("/falar <user>")
    print("/p2p <user>")
    print("/msg <texto>")
    print("/create_group <nome_grupo> <user1> ...")
    print("/aceitar [nome]     — aceitar convite de grupo")
    print("/grupo [nome]       — entrar num grupo (sem args: listar grupos)")
    print("/rekey <nome>       — renovar chave do grupo")
    print("/sair_grupo [nome]  — sair de um grupo")
    is_admin = False
    if group_admin_ids is not None and state_lock is not None:
        with state_lock:
            is_admin = bool(group_admin_ids)
    if is_admin:
        print("/add_membro <grupo> <user>  — adicionar membro (só admin)")
        print("/expulsar <grupo> <user>    — expulsar membro (só admin)")
    print("/voltar")
    print("/caixa")
    print("/ler <user>")
    print("/historico [user/grupo] — ver histórico de conversas")
    print("/ver_mais               — ver mensagens anteriores da conversa ativa")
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
                # client_utils.safe_print(print_lock, f"[DEBUG][P2P] Pedido de rotação de chave recebido de {peer}. A processar...")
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


def p2p_listener_loop(p2p_state, current_target, inbox, state_lock, print_lock, running, current_group=None) -> None:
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
            p2p_utils.activate_p2p_socket(p2p_sock, p2p_state, current_target, state_lock, print_lock, inbox, running, p2p_receive_loop, client_utils.safe_print, current_group=current_group)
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


def receive_loop(sock: socket.socket, derived_session_key, current_target, current_group, pending_target, peer_keys, group_keys, group_names, group_admin_ids, group_join_times, pending_invites, pending_group_distribution, inbox, p2p_state, private_key_rsa, public_key_rsa, username, history_key, history_offset, state_lock, print_lock, running, ready, offline_senders, ephemeral_key_interval, msg_count, pending_ephemeral_ec_private_key, client_cert_pem=None) -> None:
    # client_utils.safe_print(print_lock, "\n Cliente entrou no receive loop")
    ready.wait()
    while running[0]:
        try:
            bytes_cifrados_server = crypto_utils.recv_framed_message(sock)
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
                        p2p_utils.connect_as_p2p_connector(p2p_state, current_target, inbox, state_lock, print_lock, running, p2p_receive_loop, client_utils.safe_print, current_group=current_group)
                if handled:
                    continue
            if server_type == "resposta_cert":
                client_utils.handle_resposta_cert_message(dados_server, sock, derived_session_key[0], current_target, pending_target, peer_keys, group_keys, pending_group_distribution, private_key_rsa, public_key_rsa, state_lock, print_lock, current_group=current_group, username=username, history_key=history_key, history_offset=history_offset, group_names=group_names, client_cert_pem=client_cert_pem)
                continue
            if server_type == "convite":
                client_utils.handle_convite_message(dados_server, sock, derived_session_key[0], peer_keys, state_lock, print_lock)
                continue
            
            # Grupo 
            if server_type == "group_created":
                client_utils.handle_group_created(dados_server, group_keys, group_names, group_admin_ids, group_join_times, state_lock, print_lock, username, public_key_rsa)
                continue
            if server_type == "group_promoted_admin":
                client_utils.handle_group_promoted_admin(dados_server, group_names, group_admin_ids, state_lock, print_lock)
                continue
            if server_type == "group_kicked":
                client_utils.handle_group_kicked(dados_server, current_group, group_keys, group_names, group_admin_ids, state_lock, print_lock, username)
                continue
            if server_type == "group_msg_blocked":
                client_utils.handle_group_msg_blocked(dados_server, print_lock)
                continue
            if server_type == "group_invite":
                client_utils.handle_group_invite(dados_server, pending_invites, state_lock, print_lock)
                continue
            if server_type == "group_accept":
                client_utils.handle_group_accept_received(dados_server, sock, derived_session_key[0], group_keys, pending_group_distribution, state_lock, print_lock)
                continue
            if server_type == "group_key_delivery":
                client_utils.handle_group_key_delivery(dados_server, private_key_rsa, public_key_rsa, group_keys, group_names, pending_invites, group_join_times, state_lock, print_lock, username)
                continue
            if server_type == "group_msg":
                client_utils.handle_group_msg_received(dados_server, group_keys, group_names, current_group, inbox, state_lock, print_lock, username=username, history_key=history_key)
                continue
            if server_type == "group_member_left":
                client_utils.handle_group_member_left(dados_server, group_names, print_lock)
                continue
            if server_type == "rekey_required":
                client_utils.handle_rekey_required(dados_server, group_names, print_lock)
                continue
            if server_type == "group_members_response":
                client_utils.handle_group_members_response(dados_server, sock, derived_session_key[0], group_keys, group_names, pending_group_distribution, state_lock, print_lock, username=username, public_key_rsa=public_key_rsa)
                continue
            if server_type == "chat_msg":
                client_utils.handle_chat_msg_message(dados_server, private_key_rsa, current_target, inbox, state_lock, print_lock, username=username, history_key=history_key)
                msg_count[0] += 1
            elif server_type == "offline":
                client_utils.handle_offline_message(dados_server, private_key_rsa, current_target, current_group, inbox, group_keys, group_names, pending_invites, state_lock, print_lock, offline_senders, username=username, history_key=history_key)
            elif server_type == "new_ephemeral_keys":
                client_utils.handle_new_ephemeral_keys(dados_server, derived_session_key, msg_count, pending_ephemeral_ec_private_key, state_lock, print_lock)

        except OSError:
            client_utils.safe_print(print_lock, "\nSessão fechada.")
            break
        except (ValueError, TypeError, json.JSONDecodeError) as exc:
            client_utils.safe_print(print_lock, f"\nMensagem inválida do servidor: {exc}", show_prompt=True)
        except Exception as exc:
            client_utils.safe_print(print_lock, f"\nErro inesperado ao processar mensagem: {exc}", show_prompt=True)
    running[0] = False
    client_utils.safe_print(print_lock, "\nLigação encerrada. A sair...")
    os.kill(os.getpid(), signal.SIGINT)


def send_loop(sock: socket.socket, derived_session_key, current_target, current_group, pending_target, peer_keys, group_keys, group_names, group_admin_ids, group_join_times, pending_invites, inbox, p2p_state, running, state_lock, print_lock, ready, offline_senders, ephemeral_key_interval, msg_count, pending_ephemeral_ec_private_key, username, history_key, history_offset) -> None:
    show_help(group_admin_ids, state_lock)
    ready.set()
    try:
        while running[0]:
            msg = input("> ").strip()
            if not msg:
                continue
            if msg == "/ajuda":
                show_help(group_admin_ids, state_lock)
            elif msg.startswith("/p2p "):
                client_utils.handle_p2p(msg, sock, derived_session_key[0], p2p_state, state_lock)
            elif msg.startswith("/falar "):
                client_utils.handle_falar(msg, sock, derived_session_key[0], current_target, pending_target, peer_keys, p2p_state, state_lock, current_group=current_group, username=username, history_key=history_key, history_offset=history_offset, group_names=group_names)
            elif msg.startswith("/create_group "):
                client_utils.handle_create_group(msg, sock, derived_session_key[0])
            elif msg.startswith("/aceitar"):
                client_utils.handle_aceitar_grupo(msg, sock, derived_session_key[0], pending_invites, state_lock)
            elif msg.startswith("/grupo"):
                client_utils.handle_grupo(msg, current_target, current_group, group_keys, group_names, group_admin_ids, state_lock, username=username, history_key=history_key, history_offset=history_offset, group_join_times=group_join_times)
            elif msg.startswith("/rekey"):
                client_utils.handle_rekey(msg, sock, derived_session_key[0], group_keys, group_names, state_lock)
            elif msg.startswith("/add_membro"):
                client_utils.handle_add_membro(msg, sock, derived_session_key[0], group_names, group_admin_ids, state_lock)
            elif msg.startswith("/expulsar"):
                client_utils.handle_expulsar(msg, sock, derived_session_key[0], group_names, group_admin_ids, state_lock)
            elif msg.startswith("/sair_grupo"):
                client_utils.handle_sair_grupo(msg, sock, derived_session_key[0], current_group, group_keys, group_names, group_admin_ids, state_lock, username)
            elif msg.startswith("/historico"):
                client_utils.handle_historico(msg, username, history_key, group_names, state_lock)
            elif msg == "/ver_mais":
                client_utils.handle_ver_mais(current_target, current_group, group_names, username, history_key, history_offset, state_lock, group_join_times=group_join_times)
            elif msg.startswith("/msg "):
                client_utils.handle_msg(msg, sock, derived_session_key[0], current_target, pending_target, peer_keys, group_keys, current_group, p2p_state, state_lock, ephemeral_key_interval, msg_count, pending_ephemeral_ec_private_key, username=username, history_key=history_key)
            elif msg == "/voltar":
                client_utils.handle_voltar(p2p_state, current_target, current_group, pending_target, state_lock, history_offset=history_offset)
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
    print("\n Servidor verificado. Ligação segura estabelecida.")

    #estabelecer ligação segura entre o cliente e o servidor com chaves temporarias
    temporary_priv_key, temporary_public_key = crypto_utils.create_ec_keys()
    # print("Foram criadas private e public keys temporarias no CLIENTE")
    encoded_public_key = temporary_public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )
    sock.sendall(encoded_public_key)
    # print("CLIENTE: Public key enviada")

    #receber chave publica do server
    public_key_server_bytes = sock.recv(4096)
    public_key_server = load_pem_public_key(public_key_server_bytes)
    # print("CLIENTE: Public key do SERVER recebida")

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
        username, private_key, public_key_rsa, client_cert_pem = crypto_client.login(sock, derived_session_key[0])
    else:
        username, private_key, public_key_rsa, client_cert_pem = crypto_client.create_new_account_client(sock, derived_session_key[0])

    ephemeral_key_interval = 2
    p2p_key_interval = 2

    return username, private_key, public_key_rsa, ephemeral_key_interval, p2p_key_interval, client_cert_pem


def main() -> None:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    current_target = [None]
    current_group = [None]  # grupo ativo 
    pending_target = [None]
    p2p_state = {"mode": "normal", "peer": None, "listen_ip": HOST, "listen_port": 0, "ec_private_key": None, "ec_public_key": None, "peer_ip": None, "peer_port": None, "peer_ec_public_key": None, "role": None, "shared_key": None, "active": False, "socket": None, "listener_socket": None, "self_user": None, "p2p_msg_count": 0, "p2p_key_interval": 5, "pending_p2p_ec_private_key": None}
    peer_keys = {}
    group_keys = {}         # {group_id: bytes} chave simétrica Kg de cada grupo
    group_names = {}        # {group_id: str} nome de cada grupo
    group_admin_ids = set() # group_ids onde o utilizador é admin
    group_join_times = {}   # {group_id: str} tempo de entrada no grupo
    pending_invites = {}    # {group_id: {"from": str, "name": str}}  convites por aceitar
    pending_group_distribution = {} # {username: group_id}
    inbox = {}
    offline_senders = set()
    running = [True]
    state_lock = threading.Lock()
    print_lock = threading.Lock()
    msg_count = [0]
    pending_ephemeral_ec_private_key = [None]

    derived_session_key = [connect_and_handshake(sock)]
    p2p_state["listen_ip"] = sock.getsockname()[0]

    username, private_key, public_key_rsa, ephemeral_key_interval, p2p_key_interval, client_cert_pem = authenticate(sock, derived_session_key)
    p2p_state["self_user"] = username
    p2p_state["p2p_key_interval"] = p2p_key_interval

    # Carregar grupos persistidos do disco antes de iniciar o receive_loop
    client_utils.load_group_state_from_disk(username, private_key, group_keys, group_names, group_admin_ids, group_join_times, state_lock)
    history_key = client_utils.load_or_create_history_key(username, private_key, public_key_rsa)
    history_offset = [0]

    try:
        listener_socket, listen_port = crypto_client.create_p2p_listener_socket(p2p_state["listen_ip"])
        p2p_state["listener_socket"] = listener_socket
        p2p_state["listen_port"] = listen_port
        p2p_listener_thread = threading.Thread(target=p2p_listener_loop, args=(p2p_state, current_target, inbox, state_lock, print_lock, running, current_group), daemon=True)
        p2p_listener_thread.start()
    except OSError as exc:
        print(f"Aviso: listener P2P não iniciou ({exc}).")

    ready = threading.Event()

    recv_thread = threading.Thread(target=receive_loop, args=(sock, derived_session_key, current_target, current_group, pending_target, peer_keys, group_keys, group_names, group_admin_ids, group_join_times, pending_invites, pending_group_distribution, inbox, p2p_state, private_key, public_key_rsa, username, history_key, history_offset, state_lock, print_lock, running, ready, offline_senders, ephemeral_key_interval, msg_count, pending_ephemeral_ec_private_key, client_cert_pem), daemon=True)
    recv_thread.start()

    send_loop(sock, derived_session_key, current_target, current_group, pending_target, peer_keys, group_keys, group_names, group_admin_ids, group_join_times, pending_invites, inbox, p2p_state, running, state_lock, print_lock, ready, offline_senders, ephemeral_key_interval, msg_count, pending_ephemeral_ec_private_key, username, history_key, history_offset)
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
