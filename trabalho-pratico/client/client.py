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
CYAN = "\033[96m"
RESET = "\033[0m"

#Como agora as mensagens sao todas em json, o receive_loop foi alterado

#NOTAS: o CLIENTE PODE SERVER 3 TYPES DE 
    # resposta_cert -> depois de dizer que quer falar com alguem é fieto o pedido do certificado e o server manda a respota
    # convite -> quando alguem diz que quer falar com o cliente
    # chat_msg -> mensagem normal VER MELHOR ESTA

def safe_print(print_lock, message, show_prompt=False):
    with print_lock:
        print(message)
        if show_prompt:
            print("> ", end="", flush=True)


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


def append_inbox_message_and_print(from_user, mensagem, current_target, inbox, state_lock, print_lock, from_p2p: bool) -> None:
    with state_lock:
        is_current_target = current_target[0] == from_user
        if not is_current_target:
            inbox.setdefault(from_user, []).append(mensagem)
    if is_current_target and from_p2p:
        safe_print(print_lock, f"\n{CYAN}[{from_user} P2P]: {mensagem}{RESET}", show_prompt=True)
        return
    if is_current_target:
        safe_print(print_lock, f"\n{CYAN}[{from_user}]: {mensagem}{RESET}", show_prompt=True)
        return
    if from_p2p:
        safe_print(print_lock, f"\nNova mensagem P2P de {from_user} (usa /falar {from_user})", show_prompt=True)
    else:
        safe_print(print_lock, f"\nNova mensagem de {from_user} (usa /falar {from_user})", show_prompt=True)


def handle_resposta_cert_message(dados_server: dict, sock: socket.socket, derived_session_key, current_target, pending_target, peer_keys, public_key_rsa, state_lock, print_lock) -> None:
    if dados_server.get("status") != "sucesso":
        with state_lock:
            pending_target[0] = None
        safe_print(print_lock, f"\n ERRO: {dados_server.get('mensagem', 'erro desconhecido')}", show_prompt=True)
        return
    safe_print(print_lock, "\n certificado recebido. A proceder para verificação...")
    certificado_validado = crypto_client.verify_other_client_certificate(dados_server.get("certificado"))
    if not certificado_validado:
        safe_print(print_lock, "\nFalha na validação do certificado recebido.", show_prompt=True)
        return
    target_user = dados_server.get("target_user")
    target_public_key = load_pem_public_key(base64.b64decode(dados_server.get("public_key_client64")))
    with state_lock:
        peer_keys[target_user] = target_public_key
        should_activate = pending_target[0] == target_user
        if should_activate:
            current_target[0] = target_user
            pending_target[0] = None
    if not should_activate:
        safe_print(print_lock, f"\nCertificado de {target_user} validado. Usa /falar {target_user} para iniciar conversa.", show_prompt=True)
        return
    public_key_bytes = public_key_rsa.public_bytes(encoding=serialization.Encoding.PEM, format=serialization.PublicFormat.SubjectPublicKeyInfo)
    public_key_client64 = base64.b64encode(public_key_bytes).decode("utf-8")
    convite = {"type": "convite", "target_user": target_user, "public_key_client64": public_key_client64}
    crypto_utils.send_message_with_session_key(sock, derived_session_key, convite)
    safe_print(print_lock, f"\n Pronto para conversar com {target_user}", show_prompt=True)


def handle_convite_message(dados_server: dict, sock: socket.socket, derived_session_key, peer_keys, state_lock, print_lock) -> None:
    from_username = dados_server.get("from_username")
    public_key = load_pem_public_key(base64.b64decode(dados_server.get("public_key_client64")))
    with state_lock:
        peer_keys[from_username] = public_key
    crypto_client.ask_for_other_client_server(from_username, derived_session_key, sock)
    safe_print(print_lock, f"\nO {from_username} quer falar consigo! Use /falar {from_username} para responder.", show_prompt=True)


def handle_chat_msg_message(dados_server: dict, private_key_rsa, current_target, inbox, state_lock, print_lock, silent=False) -> None:
    encrypted_symmetric_key = base64.b64decode(dados_server.get("symmetric_key_encrypted"))
    symmetric_key = crypto_utils.decrypt_key(private_key_rsa, encrypted_symmetric_key)
    encrypted_message = base64.b64decode(dados_server.get("mensagem"))
    decrypted_message = crypto_utils.decrypt_message(symmetric_key, encrypted_message).decode("utf-8")
    from_user = dados_server.get("from_username")
    if silent:
        with state_lock:
            inbox.setdefault(from_user, []).append(decrypted_message)
    else:
        append_inbox_message_and_print(from_user, decrypted_message, current_target, inbox, state_lock, print_lock, from_p2p=False)

def handle_offline_message(dados_server: dict, private_key_rsa, current_target, inbox, state_lock, print_lock) -> None:
    for msg in dados_server.get("messages", []):
        handle_chat_msg_message(msg, private_key_rsa, current_target, inbox, state_lock, print_lock, silent=True)
    for sender in dados_server.get("senders", []):
        safe_print(print_lock, f"\nTem mensagens por ler de {sender} (usa /ler {sender})", show_prompt=True)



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
                safe_print(print_lock, "\nSessão P2P terminada pelo peer.", show_prompt=True)
                break
            dados = crypto_utils.decrypt_json_message(shared_key, payload_bytes)
            if dados.get("type") == "p2p_close":
                closed_by_peer = True
                safe_print(print_lock, f"\nPeer terminou P2P: {dados.get('reason', 'peer_left')}", show_prompt=True)
                break
            if dados.get("type") != "p2p_msg":
                continue
            from_user = dados.get("from_user", peer)
            mensagem = dados.get("mensagem", "")
            append_inbox_message_and_print(from_user, mensagem, current_target, inbox, state_lock, print_lock, from_p2p=True)
        except OSError:
            break
        except (ValueError, TypeError, json.JSONDecodeError) as exc:
            safe_print(print_lock, f"\nErro no canal P2P: {exc}", show_prompt=True)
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
            p2p_utils.activate_p2p_socket(p2p_sock, p2p_state, current_target, state_lock, print_lock, inbox, running, p2p_receive_loop, safe_print)
        except (ValueError, TypeError, json.JSONDecodeError) as exc:
            safe_print(print_lock, f"\nHandshake P2P inválido: {exc}", show_prompt=True)
            try:
                p2p_sock.close()
            except OSError:
                pass
        except OSError as exc:
            safe_print(print_lock, f"\nFalha no listener P2P: {exc}", show_prompt=True)
            try:
                p2p_sock.close()
            except OSError:
                pass


def receive_loop(sock: socket.socket, derived_session_key, current_target, pending_target, peer_keys, inbox, p2p_state, private_key_rsa, public_key_rsa, state_lock, print_lock, running) -> None:
    safe_print(print_lock, "\n Cliente entrou no receive loop")
    while running[0]:
        try:
            bytes_cifrados_server = sock.recv(4096)
            if not bytes_cifrados_server:
                break
            dados_server = crypto_utils.decrypt_json_message(derived_session_key, bytes_cifrados_server)
            server_type = dados_server.get("type")
            if isinstance(server_type, str) and server_type.startswith("p2p_"):
                handled = p2p_utils.handle_p2p_server_message(dados_server, p2p_state, state_lock, print_lock, safe_print)
                if server_type == "p2p_connect_info":
                    with state_lock:
                        role = p2p_state.get("role")
                    if role == "connector":
                        p2p_utils.connect_as_p2p_connector(p2p_state, current_target, inbox, state_lock, print_lock, running, p2p_receive_loop, safe_print)
                if handled:
                    continue
            if server_type == "resposta_cert":
                handle_resposta_cert_message(dados_server, sock, derived_session_key, current_target, pending_target, peer_keys, public_key_rsa, state_lock, print_lock)
                continue
            if server_type == "convite":
                handle_convite_message(dados_server, sock, derived_session_key, peer_keys, state_lock, print_lock)
                continue
            if server_type == "chat_msg":
                handle_chat_msg_message(dados_server, private_key_rsa, current_target, inbox, state_lock, print_lock)
            if server_type == "offline":
                handle_offline_message(dados_server, private_key_rsa, current_target, inbox, state_lock, print_lock)

        except OSError as osExc:
            safe_print(print_lock, f"\nErro ao processar mensagem: {osExc}")
            break
        except (ValueError, TypeError, json.JSONDecodeError) as exc:
            safe_print(print_lock, f"\nMensagem inválida do servidor: {exc}", show_prompt=True)
        except Exception as exc:
            safe_print(print_lock, f"\nErro inesperado ao processar mensagem: {exc}", show_prompt=True)
    running[0] = False






def send_loop(sock: socket.socket, derived_session_key, current_target, pending_target, peer_keys, inbox, p2p_state, running, state_lock, print_lock=None) -> None:
    if print_lock:
        with print_lock:
            show_help()
    else:
        show_help()
    try:
        while running[0]:
            msg = input("> ").strip()
            if not msg:
                continue

            if msg == "/ajuda":
                show_help()
            elif msg.startswith("/p2p "):
                target_user = msg[5:].strip()
                if not target_user:
                    print("Uso: /p2p <user>")
                    continue
                with state_lock:
                    p2p_mode = p2p_state.get("mode")
                if p2p_mode == "p2p_active":
                    print("Já existe sessão P2P ativa. Usa /voltar primeiro.")
                    continue
                try:
                    crypto_client.ask_p2p_server(target_user, derived_session_key, sock, p2p_state, state_lock)
                except OSError as exc:
                    print(f"Falha de rede ao pedir P2P: {exc}")
            elif msg.startswith("/falar "):
                #Vai buscar o que vem a seguir ao espaço depois de /falar que
                #deve ser o nome da pessoa
                target_user = msg[7:].strip()
                if target_user:
                    with state_lock:
                        p2p_active = p2p_state.get("active")
                        p2p_peer = p2p_state.get("peer")
                        has_key = target_user in peer_keys
                    if p2p_active and p2p_peer != target_user:
                        print(f"Sessão P2P ativa com {p2p_peer}. Usa /voltar para mudar de canal.")
                        continue
                    with state_lock:
                        if has_key:
                            current_target[0] = target_user
                            pending_target[0] = None
                        else:
                            pending_target[0] = target_user
                    #O bob quer falar com a alice e primeiro precisa que o server
                    #lhe dê o certificado da alice para ele depois quando estiver a
                    #falar com ela poder verificar que é mesmo a alice
                    if has_key:
                        print(f"Conversa ativa com {target_user}")
                    else:
                        try:
                            crypto_client.ask_for_other_client_server(target_user, derived_session_key, sock)
                            print(f"A pedir chave/certificado de {target_user}...")
                        except OSError as exc:
                            print(f"Falha de rede ao pedir certificado: {exc}")
                else:
                    print("Tem de inserir um nome! Ex: /falar Alice")
            elif msg.startswith("/msg "):
                texto = msg[5:].strip()
                if not texto:
                    print("Mensagem vazia.")
                    continue
                with state_lock:
                    target_user = current_target[0]
                    p2p_active = p2p_state.get("active")
                    p2p_peer = p2p_state.get("peer")
                    target_pk = peer_keys.get(target_user) if target_user else None
                if target_user is None:
                    print("Sem conversa ativa. Usa /falar <user>.")
                    continue
                if p2p_active and p2p_peer != target_user:
                    print(f"Sessão P2P ativa com {p2p_peer}. Usa /voltar antes de enviar para outro utilizador.")
                    continue
                try:
                    if p2p_active and p2p_peer == target_user:
                        if p2p_utils.send_p2p_message(texto, p2p_state, state_lock):
                            continue
                        print("Sessão P2P indisponível. Usa /voltar e tenta novamente.")
                        continue
                    if target_pk is None:
                        with state_lock:
                            pending_target[0] = target_user
                        crypto_client.ask_for_other_client_server(target_user, derived_session_key, sock)
                        print(f"Conversa com {target_user} ainda não está pronta.")
                        continue
                    symmetric_key = os.urandom(16)
                    msg_encrypted = crypto_utils.encrypt_message(symmetric_key, texto.encode("utf-8"))
                    symmetric_key_encrypted = crypto_utils.encrypt_key(target_pk, symmetric_key)
                    msg_to_send_other_client = {"type": "chat_msg", "target_user": target_user, "mensagem": base64.b64encode(msg_encrypted).decode("utf-8"), "symmetric_key_encrypted": base64.b64encode(symmetric_key_encrypted).decode("utf-8")}
                    crypto_utils.send_message_with_session_key(sock, derived_session_key, msg_to_send_other_client)
                except OSError as exc:
                    print(f"Falha de rede ao enviar mensagem: {exc}")
                except (ValueError, TypeError) as exc:
                    print(f"Mensagem inválida: {exc}")
            elif msg == "/voltar":
                with state_lock:
                    p2p_was_active = p2p_state.get("active")
                p2p_utils.close_p2p_session(p2p_state, state_lock, reason="user_left", notify_peer=True)
                with state_lock:
                    current_target[0] = None
                    pending_target[0] = None
                if p2p_was_active:
                    print("Sessão P2P terminada. Usa /falar <user> para voltar ao modo normal.")
                else:
                    print("Conversa ativa removida.")
            elif msg == "/caixa":
               with state_lock:
                    resumo = []
                    for user, msgs in inbox.items():
                        if msgs:
                            resumo.append((user, len(msgs))) 

               if not resumo:
                    print("Caixa vazia.")
               else:
                    print("Mensagens pendentes:")
                    for user, total in resumo:
                        print(f"- {user}: {total}")
            elif msg.startswith("/ler "):
                user = msg[5:].strip()
                if not user:
                    print("Uso: /ler <user>")
                    continue
                with state_lock:
                    mensagens = list(inbox.get(user, []))
                    if mensagens:
                        inbox[user] = []
                if not mensagens:
                    print(f"Sem mensagens de {user}.")
                else:
                    print(f"Mensagens de {user}:")
                    for idx, texto in enumerate(mensagens, 1):
                        print(f"{idx}. {texto}")
            elif msg == "/sair":
                p2p_utils.close_p2p_session(p2p_state, state_lock, reason="user_left", notify_peer=True)
                running[0] = False
                print("A sair...")
                break
            else:
                print("Comando inválido. Usa /ajuda.")
    except (KeyboardInterrupt, EOFError):
        print("\nDesligado.")
        running[0] = False


def main() -> None:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    current_target = [None]
    pending_target = [None]
    p2p_state = {"mode": "normal", "peer": None, "listen_ip": HOST, "listen_port": crypto_client.reserve_p2p_port(), "ec_private_key": None, "ec_public_key": None, "peer_ip": None, "peer_port": None, "peer_ec_public_key": None, "role": None, "shared_key": None, "active": False, "socket": None, "listener_socket": None, "self_user": None}
    peer_keys = {}
    inbox = {}
    running = [True]
    state_lock = threading.Lock()
    print_lock = threading.Lock()
    try:
        sock.connect((HOST, PORT))
        p2p_state["listen_ip"] = sock.getsockname()[0]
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
    temporary_priv_key, temporary_publi_key = crypto_utils.create_ec_keys()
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
    derived_session_key = crypto_utils.derive_shared_key(temporary_priv_key,public_key_server)

    # a partir daqui a ligação é segura
    
    #Verificar se o cliente se quer registar ou quer fazer login
    tipo_acao = ""
    while tipo_acao not in ["1", "2"]:
        tipo_acao = input("Se pretende fazer Login insira 1, se pretender Registar-se insira 2: ")
        if tipo_acao not in ["1", "2"]:
            print("Opção inválida. Tenta novamente.")

    if tipo_acao == "1":
        username, private_key, public_key_rsa = crypto_client.login(sock, derived_session_key)
        # lembrete para mim própria, a PASSWORD É PEDIDA NO LOGIN
    else:
        username, private_key, public_key_rsa = crypto_client.create_new_account_client(sock,derived_session_key)
    p2p_state["self_user"] = username

    try:
        p2p_state["listener_socket"] = crypto_client.create_p2p_listener_socket(p2p_state["listen_port"])
        p2p_listener_thread = threading.Thread(target=p2p_listener_loop, args=(p2p_state, current_target, inbox, state_lock, print_lock, running), daemon=True)
        p2p_listener_thread.start()
    except OSError as exc:
        print(f"Aviso: listener P2P não iniciou ({exc}).")

    # O RECEIVE LOOP ESTÁ AQUI
    recv_thread = threading.Thread(target=receive_loop, args=(sock, derived_session_key, current_target, pending_target, peer_keys, inbox, p2p_state, private_key, public_key_rsa, state_lock, print_lock, running), daemon=True)
    recv_thread.start()


    send_loop(sock, derived_session_key, current_target, pending_target, peer_keys, inbox, p2p_state, running, state_lock, print_lock)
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
