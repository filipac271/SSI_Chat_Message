import socket
import threading
from cryptography.hazmat.primitives.serialization import load_pem_public_key
import base64
from cryptography.hazmat.primitives import serialization
from common import crypto_utils


p2p_requests: dict[str, dict] = {}
p2p_lock = threading.Lock()


def validate_p2p_request(username, target_user, listen_ip, listen_port, ec_public_key, is_online, client_ip=None):
    if not target_user:
        return False, {"type": "p2p_error", "mensagem": "target_user em falta"}
    if username == target_user:
        return False, {"type": "p2p_error", "mensagem": "Não pode pedir P2P para si próprio"}
    if not listen_ip or not ec_public_key or not isinstance(listen_port, int) or listen_port <= 0:
        return False, {"type": "p2p_error", "mensagem": "Dados P2P inválidos (ip/porta/chave)"}
    if client_ip and listen_ip != client_ip:
        return False, {"type": "p2p_error", "mensagem": "listen_ip não coincide com o IP de origem"}
    if not is_online(target_user):
        return False, {"type": "p2p_error", "mensagem": "Utilizador offline"}
    return True, None


def register_p2p_request(from_user, target_user, listen_ip, listen_port, ec_public_key) -> dict:
    with p2p_lock:
        current_request = {"target_user": target_user, "listen_ip": listen_ip, "listen_port": listen_port, "ec_public_key": ec_public_key}
        reverse_request = p2p_requests.get(target_user)
        # Caso 1: já existe pedido inverso -> match
        if reverse_request and reverse_request.get("target_user") == from_user:
            p2p_requests.pop(target_user, None)
            p2p_requests.pop(from_user, None)
            return {"status": "matched", "first_user": target_user, "first_request": reverse_request, "second_user": from_user, "second_request": current_request}
        existing_request = p2p_requests.get(from_user)
        # Caso 2: pedido igual já está pendente
        if existing_request and existing_request.get("target_user") == target_user:
            return {"status": "already_pending", "peer_user": target_user}
        # Caso 3: pedido novo fica pendente
        p2p_requests[from_user] = current_request
        return {"status": "pending", "peer_user": target_user}


def remove_user_p2p_requests(username: str) -> None:
    with p2p_lock:
        p2p_requests.pop(username, None)
        for requester, request in list(p2p_requests.items()):
            if request.get("target_user") == username:
                p2p_requests.pop(requester, None)


def handle_p2p_request(username: str, dados_client: dict, send_to_user, is_online, client_ip: str = None) -> None:
    target_user = dados_client.get("target_user")
    listen_ip = dados_client.get("listen_ip")
    listen_port = dados_client.get("listen_port")
    ec_public_key = dados_client.get("ec_public_key")
    ok, error = validate_p2p_request(username, target_user, listen_ip, listen_port, ec_public_key, is_online, client_ip)
    if not ok:
        send_to_user(username, error)
        return
    result = register_p2p_request(username, target_user, listen_ip, listen_port, ec_public_key)
    if result["status"] == "already_pending":
        send_to_user(username, {"type": "p2p_pending", "target_user": target_user, "mensagem": "Pedido já pendente"})
        return
    if result["status"] == "pending":
        send_to_user(username, {"type": "p2p_pending", "target_user": target_user, "mensagem": f"Aguardando /p2p {username} do outro lado"})
        send_to_user(target_user, {"type": "p2p_incoming_request", "from_user": username, "mensagem": f"{username} quer iniciar P2P contigo. Usa /p2p {username} para aceitar."})
        return
    if result["status"] == "matched":
        first_user = result["first_user"]
        second_user = result["second_user"]
        first_request = result["first_request"]
        second_request = result["second_request"]
        send_to_user(first_user, {"type": "p2p_connect_info", "peer_user": second_user, "peer_ip": second_request["listen_ip"], "peer_port": second_request["listen_port"], "peer_ec_public_key": second_request["ec_public_key"], "role": "connector", "mensagem": "Match P2P encontrado. Prepara ligação direta."})
        send_to_user(second_user, {"type": "p2p_connect_info", "peer_user": first_user, "peer_ip": first_request["listen_ip"], "peer_port": first_request["listen_port"], "peer_ec_public_key": first_request["ec_public_key"], "role": "listener", "mensagem": "Match P2P encontrado. Prepara ligação direta."})


def close_p2p_session(p2p_state, state_lock, reason: str, notify_peer: bool) -> None:
    sock_to_close = None
    shared_key = None
    was_active = False
    with state_lock:
        sock_to_close = p2p_state.get("socket")
        shared_key = p2p_state.get("shared_key")
        was_active = p2p_state.get("active")
        p2p_state["mode"] = "normal"
        p2p_state["peer"] = None
        p2p_state["peer_ip"] = None
        p2p_state["peer_port"] = None
        p2p_state["peer_ec_public_key"] = None
        p2p_state["role"] = None
        p2p_state["shared_key"] = None
        p2p_state["active"] = False
        p2p_state["socket"] = None
        p2p_state["ec_private_key"] = None
        p2p_state["ec_public_key"] = None
        p2p_state["p2p_msg_count"] = 0
        p2p_state["pending_p2p_ec_private_key"] = None
    if sock_to_close is not None:
        try:
            if notify_peer and was_active and shared_key is not None:
                payload = {"type": "p2p_close", "reason": reason}
                sock_to_close.sendall(crypto_utils.encrypt_json_message(shared_key, payload))
        except OSError:
            pass
        try:
            sock_to_close.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        try:
            sock_to_close.close()
        except OSError:
            pass


def activate_p2p_socket(p2p_sock: socket.socket, p2p_state, current_target, state_lock, print_lock, inbox, running, p2p_receive_loop, safe_print, current_group=None) -> None:
    with state_lock:
        p2p_state["socket"] = p2p_sock
        p2p_state["active"] = True
        p2p_state["mode"] = "p2p_active"
        current_target[0] = p2p_state["peer"]
        if current_group is not None:
            current_group[0] = None  # sair do modo grupo ao ativar canal P2P
        peer = p2p_state["peer"]
    safe_print(print_lock, f"\nCanal P2P ativo com {peer}", show_prompt=True)
    thread = threading.Thread(target=p2p_receive_loop, args=(p2p_state, current_target, inbox, state_lock, print_lock, running), daemon=True)
    thread.start()


def connect_as_p2p_connector(p2p_state, current_target, inbox, state_lock, print_lock, running, p2p_receive_loop, safe_print, current_group=None) -> None:
    with state_lock:
        peer = p2p_state.get("peer")
        peer_ip = p2p_state.get("peer_ip")
        peer_port = p2p_state.get("peer_port")
        shared_key = p2p_state.get("shared_key")
        self_user = p2p_state.get("self_user")
    if not peer or not peer_ip or not peer_port or shared_key is None:
        return
    try:
        p2p_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        p2p_sock.connect((peer_ip, int(peer_port)))
        hello = {"type": "p2p_hello", "from_user": self_user}
        p2p_sock.sendall(crypto_utils.encrypt_json_message(shared_key, hello))
        activate_p2p_socket(p2p_sock, p2p_state, current_target, state_lock, print_lock, inbox, running, p2p_receive_loop, safe_print, current_group=current_group)
    except OSError as exc:
        safe_print(print_lock, f"\nFalha ao ligar P2P com {peer}: {exc}", show_prompt=True)
    except Exception as exc:
        safe_print(print_lock, f"\nErro ao iniciar P2P com {peer}: {exc}", show_prompt=True)


def send_p2p_message(texto: str, p2p_state, state_lock) -> bool:
    with state_lock:
        p2p_sock = p2p_state.get("socket")
        shared_key = p2p_state.get("shared_key")
        self_user = p2p_state.get("self_user")
        is_active = p2p_state.get("active")
        rotation_pending = p2p_state.get("pending_p2p_ec_private_key") is not None
    if not is_active or p2p_sock is None or shared_key is None:
        return False
    if rotation_pending:
        print("Rotação de chave P2P em curso. Re-envia a mensagem em breve.")
        return False
    payload = {"type": "p2p_msg", "from_user": self_user, "mensagem": texto}
    p2p_sock.sendall(crypto_utils.encrypt_json_message(shared_key, payload))
    with state_lock:
        p2p_state["p2p_msg_count"] += 1
        should_rotate = p2p_state["p2p_msg_count"] >= p2p_state["p2p_key_interval"]
    if should_rotate:
        # print(f"[DEBUG][P2P] Intervalo de rotação atingido. A iniciar troca de chave efémera P2P com {self_user}...")
        exchange_ephemeral_p2p_key(p2p_state, state_lock)
    return True


def exchange_ephemeral_p2p_key(p2p_state, state_lock):
    new_p2p_private, new_p2p_public = crypto_utils.create_ec_keys()
    new_public_b64 = base64.b64encode(
        new_p2p_public.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    ).decode()
    with state_lock:
        p2p_sock = p2p_state.get("socket")
        shared_key = p2p_state.get("shared_key")
        p2p_state["pending_p2p_ec_private_key"] = new_p2p_private
        p2p_state["p2p_msg_count"] = 0
    payload = {"type": "p2p_key_rotation", "ec_public_key": new_public_b64}
    p2p_sock.sendall(crypto_utils.encrypt_json_message(shared_key, payload))

def handle_p2p_server_message(dados_server: dict, p2p_state, state_lock, print_lock, safe_print) -> bool:
    msg_type = dados_server.get("type")
    if msg_type == "p2p_error":
        safe_print(print_lock, f"\nP2P erro: {dados_server.get('mensagem', 'erro desconhecido')}", show_prompt=True)
        close_p2p_session(p2p_state, state_lock, reason="server_error", notify_peer=False)
        return True
    if msg_type == "p2p_pending":
        target_user = dados_server.get("target_user")
        with state_lock:
            p2p_state["mode"] = "p2p_pending"
            p2p_state["peer"] = target_user
        safe_print(print_lock, f"\n{dados_server.get('mensagem', 'Pedido P2P pendente.')}", show_prompt=True)
        return True
    if msg_type == "p2p_incoming_request":
        safe_print(print_lock, f"\n{dados_server.get('mensagem', 'Pedido P2P recebido.')}", show_prompt=True)
        return True
    if msg_type == "p2p_match":
        peer_user = dados_server.get("peer_user")
        with state_lock:
            p2p_state["mode"] = "p2p_pending"
            p2p_state["peer"] = peer_user
        safe_print(print_lock, f"\nP2P aceite com {peer_user}. {dados_server.get('mensagem', '')}", show_prompt=True)
        return True
    if msg_type == "p2p_connect_info":
        peer_user = dados_server.get("peer_user")
        try:
            with state_lock:
                local_private_key = p2p_state.get("ec_private_key")
            shared_key = crypto_utils.derive_shared_key_from_encoded_public_key(local_private_key, dados_server.get("peer_ec_public_key"))
        except Exception as exc:
            safe_print(print_lock, f"\nErro ao derivar chave P2P: {exc}", show_prompt=True)
            close_p2p_session(p2p_state, state_lock, reason="key_derivation_error", notify_peer=False)
            return True
        with state_lock:
            p2p_state["mode"] = "p2p_pending"
            p2p_state["peer"] = peer_user
            p2p_state["peer_ip"] = dados_server.get("peer_ip")
            p2p_state["peer_port"] = dados_server.get("peer_port")
            p2p_state["peer_ec_public_key"] = dados_server.get("peer_ec_public_key")
            p2p_state["role"] = dados_server.get("role")
            p2p_state["shared_key"] = shared_key
        safe_print(print_lock, f"\nDados P2P recebidos com {peer_user}: role={dados_server.get('role')} endpoint={dados_server.get('peer_ip')}:{dados_server.get('peer_port')}", show_prompt=True)
        return True
    return False

def handle_p2p_key_rotation(dados, p2p_state, state_lock):
    # print("[DEBUG][P2P] Rotação de chave recebida. A derivar nova chave partilhada e enviar ACK...")
    peer_public_b64 = dados.get("ec_public_key")
    new_private, new_public = crypto_utils.create_ec_keys()
    new_shared_key = crypto_utils.derive_shared_key_from_encoded_public_key(new_private, peer_public_b64)
    new_public_b64 = base64.b64encode(
        new_public.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    ).decode()
    with state_lock:
        p2p_sock = p2p_state.get("socket")
        old_shared_key = p2p_state.get("shared_key")
    # envia o ack com a chave ANTIGA antes de atualizar — garante que qualquer
    # mensagem enviada pelo peer B antes da atualização ainda usa a chave velha
    ack = {"type": "p2p_key_rotation_ack", "ec_public_key": new_public_b64}
    p2p_sock.sendall(crypto_utils.encrypt_json_message(old_shared_key, ack))
    with state_lock:
        p2p_state["shared_key"] = new_shared_key
        p2p_state["p2p_msg_count"] = 0


def handle_p2p_key_rotation_ack(dados, p2p_state, state_lock):
    peer_public_b64 = dados.get("ec_public_key")
    with state_lock:
        pending_private = p2p_state.get("pending_p2p_ec_private_key")
    if pending_private is None:
        return
    new_shared_key = crypto_utils.derive_shared_key_from_encoded_public_key(pending_private, peer_public_b64)
    with state_lock:
        p2p_state["shared_key"] = new_shared_key
        p2p_state["pending_p2p_ec_private_key"] = None
