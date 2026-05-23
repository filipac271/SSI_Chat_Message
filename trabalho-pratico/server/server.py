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
import server_utils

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


clients: dict[str, tuple[socket.socket, bytes, str]] = {}
clients_lock = threading.Lock()



def send_to_online_user(username: str, dados: dict) -> bool:
    with clients_lock:
        destino = clients.get(username)
    if destino is None:
        return False
    conn_target, derived_session_key_target, _ = destino
    crypto_utils.send_message_with_session_key(conn_target, derived_session_key_target, dados)
    return True


def is_user_online(username: str) -> bool:
    with clients_lock:
        return clients.get(username) is not None


# Envia o certificado do servidor, troca chaves EC temporárias com o cliente
# e devolve a derived_session_key que cifra toda a comunicação a seguir.
def do_handshake(conn: socket.socket, server_ca) -> bytes:
    #enviar o certificado do server ao client
    conn.sendall(server_ca.public_bytes(serialization.Encoding.PEM))

    #receber chave publica do cliente
    temporary_public_key_client_bytes = conn.recv(4096)
    temporary_public_key_client = load_pem_public_key(temporary_public_key_client_bytes)
    # print("Public key do CLIENT recebida")

    #estabelecer ligação segura entre o cliente e o servidor com chaves temporarias
    temporary_priv_key, temporary_public_key = crypto_utils.create_ec_keys()
    # print("Foram criadas private e public keys temporarias no SERVER")
    encoded_public_key = temporary_public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )
    conn.sendall(encoded_public_key)
    # print("SERVER: Public key enviada")

    #calcular a derived_session_key
    derived_session_key = crypto_utils.derive_shared_key(temporary_priv_key, temporary_public_key_client)
    return derived_session_key


# Recebe e valida as credenciais do cliente (login ou registo).
# Envia mensagens offline pendentes após autenticação com sucesso.
# Devolve (username, public_key64) em caso de sucesso, ou None se falhar.
def do_auth_and_register(conn: socket.socket, derived_session_key, server_pk, server_ca):
    login_bytes_recebidos_cifrados = crypto_utils.recv_framed_message(conn)
    login_bytes_decifrados = crypto_utils.decrypt_message(derived_session_key, login_bytes_recebidos_cifrados)
    login_dados = json.loads(login_bytes_decifrados.decode("utf-8"))

    # auth_result:
    # -1 -> erro (login/register falhou ou request inválido)
    #  0 -> login com sucesso
    #  1 -> register com sucesso
    # Rejeitar sessão duplicada antes de qualquer troca de credenciais
    if login_dados.get("type") == "login":
        username_check = login_dados.get("username", "")
        with clients_lock:
            already_online = username_check in clients
        if already_online:
            crypto_utils.send_message_with_session_key(conn, derived_session_key, {
                "status": "erro",
                "mensagem": "Já existe uma sessão ativa com este utilizador."
            })
            print(f"[AUTH] Sessão duplicada rejeitada para '{username_check}'.")
            return None

    auth_result = handle_register_or_login(login_dados, conn, derived_session_key, server_pk, server_ca)
    if auth_result == -1:
        return None

    username = login_dados["username"]
    cert = user_story.get_other_client_certificate_decoded(username)
    if not cert:
        return None
    public_key_bytes = cert.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )
    public_key64 = base64.b64encode(public_key_bytes).decode("utf-8")

    offline_msgs = user_story.get_offline_messages(username)
    if offline_msgs:
        from_users = list(set(m['from_username'] for m in offline_msgs))
        crypto_utils.send_message_with_session_key(conn, derived_session_key, {
            "type": "offline",
            "messages": offline_msgs,
            "senders": from_users
        })

    # Notificar o Admin se houver grupos que precisem de re-keying (Fase 3)
    all_groups = user_story.load_groups()
    rekey_needed = [
        {"group_id": gid, "group_name": g.get("name", gid)}
        for gid, g in all_groups.items()
        if g["admin"] == username and g.get("needs_rekey")
    ]
    if rekey_needed:
        crypto_utils.send_message_with_session_key(conn, derived_session_key, {
            "type": "rekey_required",
            "groups": rekey_needed
        })

    return username, public_key64


# Loop principal de mensagens após autenticação.
# Recebe, desencripta e encaminha mensagens entre clientes.
def message_loop(conn: socket.socket, addr: str, username: str, derived_session_key) -> None:
    while True:
        bytes_cifrados = crypto_utils.recv_framed_message(conn)
        if not bytes_cifrados:
            break
        bytes_limpos = crypto_utils.decrypt_message(derived_session_key, bytes_cifrados)
        dados_client = json.loads(bytes_limpos.decode("utf-8"))
        msg_type = dados_client.get("type")

        # P2P é tratado à parte — delega para p2p_utils e salta o resto do loop
        if msg_type == "p2p_request":
            client_ip = addr.rsplit(":", 1)[0]
            p2p_utils.handle_p2p_request(username, dados_client, send_to_online_user, is_user_online, client_ip)
            continue

        if msg_type == "ack_offline":
            from_user = dados_client.get("from_user")
            if from_user:
                user_story.delete_message_from_offline_sender(username, from_user)
            continue

        if msg_type == "new_ephemeral_keys":
            new_client_ec_ephemeral_key = load_pem_public_key(dados_client["ec_public_key"].encode())
            new_server_private_ephemeral_key, new_server_public_ephemeral_key = crypto_utils.create_ec_keys()
            dados = {
                "type": "new_ephemeral_keys",
                "ec_public_key": new_server_public_ephemeral_key.public_bytes(
                    encoding=serialization.Encoding.PEM,
                    format=serialization.PublicFormat.SubjectPublicKeyInfo,
                ).decode("utf-8"),
            }
            crypto_utils.send_message_with_session_key(conn, derived_session_key, dados)
            derived_session_key = crypto_utils.derive_shared_key(new_server_private_ephemeral_key, new_client_ec_ephemeral_key)
            with clients_lock:
                _, _, public_key64 = clients[username]
                clients[username] = (conn, derived_session_key, public_key64)
            continue

        # Mensagens de Grupo (Fase 1 e 2)
        if msg_type == "group_create":
            server_utils.handle_group_create(dados_client, username, conn, derived_session_key, send_to_online_user)
            continue

        if msg_type == "group_msg":
            server_utils.handle_group_msg(dados_client, username, is_user_online, send_to_online_user, conn, derived_session_key)
            continue

        if msg_type == "group_accept":
            server_utils.handle_group_accept(dados_client, username, send_to_online_user)
            continue

        if msg_type == "group_leave":
            server_utils.handle_group_leave(dados_client, username, send_to_online_user)
            continue

        if msg_type == "group_control":
            server_utils.handle_group_control(dados_client, username, is_user_online, send_to_online_user)
            continue

        if msg_type == "group_get_members":
            server_utils.handle_group_get_members(dados_client, username, conn, derived_session_key)
            continue

        # Todas as outras mensagens precisam de saber o destinatário
        target_user = dados_client.get("target_user")
        if not target_user:
            crypto_utils.send_message_with_session_key(conn, derived_session_key, {"type": "erro", "mensagem": "target_user em falta"})
            continue

        # get_cert não precisa que o destinatário esteja online — o certificado está no disco
        if msg_type == "get_cert":
            print(f"[{addr}] pediu o certificado de {target_user}...")
            server_utils.get_and_send_client_certificate_and_pk(conn, target_user, derived_session_key)
            continue
        # Verificar se o destinatário está online para reencaminhar
        with clients_lock:
            destino = clients.get(target_user)
        if destino is None:
            if msg_type in ("chat_msg", "group_invite"):
                user_story.register_message_to_offline_user(target_user, dados_client, username)
                print(f"Mensagem ({msg_type}) para {target_user} guardada (offline).")
            else:
                print(f"{target_user} não está disponível.")
            continue

        # Apenas tipos legítimos de mensagens peer-to-peer são reencaminhados
        _PEER_MESSAGE_TYPES = {"chat_msg", "convite", "group_invite", "group_key_delivery", "group_accept"}
        if msg_type not in _PEER_MESSAGE_TYPES:
            print(f"[WARN] {username} tentou reencaminhar tipo não permitido: '{msg_type}' — ignorado.")
            continue

        # Reencaminhar mensagem ao destinatário (chat_msg, convite, etc.)
        conn_target, derived_session_key_target, _ = destino
        print(f"[{username}] mandou msg a {target_user}")
        mensagem_reencaminhado = {**dados_client, "from_username": username}
        crypto_utils.send_message_with_session_key(conn_target, derived_session_key_target, mensagem_reencaminhado)


def handle_client(conn: socket.socket, addr: str, server_ca, server_pk) -> None:
    conn.settimeout(300)  # 5 minutos sem atividade → fecha ligação
    print(f" Cliente ligado: {addr}")
    username = ""
    try:
        derived_session_key = do_handshake(conn, server_ca)

        result = do_auth_and_register(conn, derived_session_key, server_pk, server_ca)
        if result is None:
            return
        username, public_key64 = result

        with clients_lock:
            clients[username] = (conn, derived_session_key, public_key64)

        message_loop(conn, addr, username, derived_session_key)

    except TimeoutError:
        print(f"[{addr}] Timeout por inatividade.")
    except ConnectionResetError:
        pass
    except Exception as e:
        print(f"Erro na ligação com {addr}: {e}")
    finally:
        with clients_lock:
            clients.pop(username, None)
        if username:
            p2p_utils.remove_user_p2p_requests(username)
        conn.close()
        print(f" Cliente desligado: {addr}")


def handle_register_or_login(dados, conn, derived_session_key, server_pk, server_ca):
    if dados["type"] == "login":
        success = server_utils.handle_login(dados, conn, derived_session_key)
        return 0 if success else -1
    elif dados["type"] == "register":
        success = server_utils.handle_register(dados, conn, derived_session_key, server_pk, server_ca)
        return 1 if success else -1
    else:
        return -1




def main() -> None:
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind((HOST, PORT))
    server.listen()
    print(f"Servidor à escuta em {HOST}:{PORT} ...")
    passphrase = getpass.getpass(prompt='Enter server password: ')
    server_pk, server_ca = ca.verify_server_info(passphrase)
    user_story.init_users_key(passphrase)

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
