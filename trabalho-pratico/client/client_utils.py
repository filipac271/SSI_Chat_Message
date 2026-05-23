import socket
import sys
import json
import tempfile
import crypto_client
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.serialization import load_pem_public_key
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.exceptions import InvalidSignature
import os
import base64
from datetime import datetime, timezone


def _atomic_write_json(path: str, data, **json_kwargs):
    """Escreve `data` como JSON em `path` de forma atómica usando um ficheiro temporário."""
    abs_path = os.path.abspath(path)
    dir_name = os.path.dirname(abs_path)
    tmp_path = None
    try:
        with tempfile.NamedTemporaryFile(mode='w', dir=dir_name, delete=False, suffix='.tmp') as tmp:
            json.dump(data, tmp, **json_kwargs)
            tmp_path = tmp.name
        os.replace(tmp_path, abs_path)
    except Exception:
        if tmp_path:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
        raise

current_dir = os.path.dirname(os.path.abspath(__file__))
parent_dir = os.path.dirname(current_dir)
sys.path.append(parent_dir)
from common import crypto_utils, p2p_utils

_BASE_DIR = parent_dir
_CERTS_DIR = os.path.join(_BASE_DIR, "certs")

CYAN = "\033[96m"
PINK = "\033[38;5;218m"
RESET = "\033[0m"

_GROUP_MEMBER_COLORS = [
    "\033[38;5;39m",   # azul
    "\033[38;5;208m",  # laranja
    "\033[38;5;82m",   # verde
    "\033[38;5;213m",  # rosa
    "\033[38;5;227m",  # amarelo
    "\033[38;5;51m",   # ciano
    "\033[38;5;203m",  # vermelho
    "\033[38;5;141m",  # lilás
    "\033[38;5;43m",   # verde-azulado
    "\033[38;5;215m",  # salmão
]

_member_color_cache: dict[str, str] = {}
_member_color_counter = 0

def _member_color(username: str) -> str:
    global _member_color_counter
    if username not in _member_color_cache:
        _member_color_cache[username] = _GROUP_MEMBER_COLORS[_member_color_counter % len(_GROUP_MEMBER_COLORS)]
        _member_color_counter += 1
    return _member_color_cache[username]

# Imprime uma mensagem de forma segura entre threads, usando o print_lock para evitar
# que o output de duas threads se misture no terminal.
def safe_print(print_lock, message, show_prompt=False):
    with print_lock:
        print(message)
        if show_prompt:
            print("> ", end="", flush=True)


# Decide o que fazer com uma mensagem recebida (via servidor ou P2P):
# - Se o remetente for a conversa ativa, imprime a mensagem diretamente no terminal.
# - Se não for, guarda no inbox e notifica o utilizador que tem mensagem pendente.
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


# Trata a resposta do servidor ao pedido de certificado de outro cliente.
# Verifica o certificado recebido e, se válido, guarda a chave pública do peer.
# Se o pedido tinha como objetivo iniciar conversa (pending_target), envia o convite ao peer.
def handle_resposta_cert_message(dados_server: dict, sock: socket.socket, derived_session_key, current_target, pending_target, peer_keys, group_keys, pending_group_distribution, private_key_rsa, public_key_rsa, state_lock, print_lock, current_group=None, username=None, history_key=None, history_offset=None, group_names=None, client_cert_pem=None) -> None:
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
        # Verifica se este cert foi pedido para distribuição de chave de grupo
        group_id_for_key = pending_group_distribution.pop(target_user, None)
        should_activate = pending_target[0] == target_user and group_id_for_key is None
        if should_activate:
            current_target[0] = target_user
            pending_target[0] = None
            if current_group is not None:
                current_group[0] = None  # sair do grupo ativo ao ativar conversa 1:1

    # Distribuição de chave de grupo: o admin recebeu o cert de um membro que aceitou
    # → cifra a Kg com a chave pública do membro e envia via servidor
    if group_id_for_key:
        with state_lock:
            kg = group_keys.get(group_id_for_key)
        if kg:
            encrypted_kg = crypto_utils.encrypt_key(target_public_key, kg)

            # Assinar (group_id + target_user + encrypted_kg) com a chave privada do admin
            data_to_sign = group_id_for_key.encode() + target_user.encode() + encrypted_kg
            signature = private_key_rsa.sign(
                data_to_sign,
                padding.PSS(
                    mgf=padding.MGF1(hashes.SHA256()),
                    salt_length=padding.PSS.MAX_LENGTH
                ),
                hashes.SHA256()
            )
            payload = {
                "type": "group_key_delivery",
                "target_user": target_user,
                "group_id": group_id_for_key,
                "key": base64.b64encode(encrypted_kg).decode("utf-8"),
                "signature": base64.b64encode(signature).decode("utf-8"),
                "admin_cert": base64.b64encode(client_cert_pem).decode("utf-8") if client_cert_pem else None
            }
            crypto_utils.send_message_with_session_key(sock, derived_session_key, payload)
            safe_print(print_lock, f"\n[ADMIN] Chave do grupo {group_id_for_key} enviada a {target_user} (assinada).", show_prompt=True)
        return

    if not should_activate:
        safe_print(print_lock, f"\nCertificado de {target_user} validado. Usa /falar {target_user} para iniciar conversa.", show_prompt=True)
        return
    public_key_bytes = public_key_rsa.public_bytes(encoding=serialization.Encoding.PEM, format=serialization.PublicFormat.SubjectPublicKeyInfo)
    public_key_client64 = base64.b64encode(public_key_bytes).decode("utf-8")
    convite = {"type": "convite", "target_user": target_user, "public_key_client64": public_key_client64}
    crypto_utils.send_message_with_session_key(sock, derived_session_key, convite)
    safe_print(print_lock, f"\n Pronto para conversar com {target_user}", show_prompt=True)
    if username and history_key and history_offset is not None:
        history_offset[0] = 0
        shown = show_history_preview(username, history_key, target_user, group_names or {}, state_lock, offset=0)
        history_offset[0] = shown


# Trata um convite recebido de outro cliente que quer iniciar conversa.
# Guarda a chave pública do remetente e pede o seu certificado ao servidor para validação.
def handle_convite_message(dados_server: dict, sock: socket.socket, derived_session_key, peer_keys, state_lock, print_lock) -> None:
    from_username = dados_server.get("from_username")
    public_key = load_pem_public_key(base64.b64decode(dados_server.get("public_key_client64")))
    with state_lock:
        peer_keys[from_username] = public_key
    crypto_client.ask_for_other_client_server(from_username, derived_session_key, sock)
    safe_print(print_lock, f"\nO {from_username} quer falar consigo! Use /falar {from_username} para responder.", show_prompt=True)


# Desencripta e processa uma mensagem de chat recebida.
# Usa a chave privada RSA para desencriptar a chave simétrica, e essa chave para desencriptar a mensagem.
# Se silent=True, guarda apenas no inbox sem imprimir (usado para mensagens offline).
def handle_chat_msg_message(dados_server: dict, private_key_rsa, current_target, inbox, state_lock, print_lock, silent=False, username=None, history_key=None) -> None:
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
    if username and history_key:
        append_to_history(username, history_key, from_user, from_user, decrypted_message)


# Trata o pacote de mensagens offline enviado pelo servidor no momento do login.
# Desencripta cada mensagem e guarda no inbox, notificando o utilizador por remetente.
# Despacha pelo campo "type": chat_msg vai para handle_chat_msg_message,
# group_msg vai para handle_group_msg_received (decifra com Kg).
def handle_offline_message(dados_server: dict, private_key_rsa, current_target, current_group, inbox, group_keys, group_names, pending_invites, state_lock, print_lock, offline_senders, username=None, history_key=None) -> None:
    chat_senders = set()
    for msg in dados_server.get("messages", []):
        t = msg.get("type")
        if t == "group_msg":
            handle_group_msg_received(msg, group_keys, group_names, current_group, inbox, state_lock, print_lock, username=username, history_key=history_key)
        elif t == "group_invite":
            handle_group_invite(msg, pending_invites, state_lock, print_lock)
        else:
            handle_chat_msg_message(msg, private_key_rsa, current_target, inbox, state_lock, print_lock, silent=True, username=username, history_key=history_key)
            sender = msg.get("from_username")
            if sender:
                chat_senders.add(sender)
    for sender in chat_senders:
        offline_senders.add(sender)
        safe_print(print_lock, f"\nTem mensagens por ler de {sender} (usa /ler {sender})", show_prompt=True)


# Trata o comando /p2p <user>: pede ao servidor para iniciar uma sessão P2P com o utilizador indicado.
def handle_p2p(msg, sock, derived_session_key, p2p_state, state_lock):
    target_user = msg[5:].strip()
    if not target_user:
        print("Uso: /p2p <user>")
        return
    with state_lock:
        p2p_mode = p2p_state.get("mode")
    if p2p_mode == "p2p_active":
        print("Já existe sessão P2P ativa. Usa /voltar primeiro.")
        return
    try:
        crypto_client.ask_p2p_server(target_user, derived_session_key, sock, p2p_state, state_lock)
    except OSError as exc:
        print(f"Falha de rede ao pedir P2P: {exc}")


# Trata o comando /falar <user>: define o utilizador alvo da conversa ativa.
def handle_falar(msg, sock, derived_session_key, current_target, pending_target, peer_keys, p2p_state, state_lock, current_group=None, username=None, history_key=None, history_offset=None, group_names=None):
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
            return
        if p2p_active and p2p_peer == target_user:
            # Sair do modo P2P e voltar ao canal servidor para este utilizador
            p2p_utils.close_p2p_session(p2p_state, state_lock, reason="user_left", notify_peer=True)
            print(f"Sessão P2P encerrada. A voltar ao canal servidor com {target_user}.")
        with state_lock:
            if has_key:
                current_target[0] = target_user
                pending_target[0] = None
                if current_group is not None:
                    current_group[0] = None  # sair do grupo ativo ao mudar para conversa 1:1
            else:
                pending_target[0] = target_user
        #O bob quer falar com a alice e primeiro precisa que o server
        #lhe dê o certificado da alice para ele depois quando estiver a
        #falar com ela poder verificar que é mesmo a alice
        if has_key:
            print(f"Conversa ativa com {target_user}")
            if username and history_key and history_offset is not None:
                history_offset[0] = 0
                shown = show_history_preview(username, history_key, target_user, group_names or {}, state_lock, offset=0)
                history_offset[0] = shown
        else:
            try:
                crypto_client.ask_for_other_client_server(target_user, derived_session_key, sock)
                print(f"A pedir chave/certificado de {target_user}...")
            except OSError as exc:
                print(f"Falha de rede ao pedir certificado: {exc}")
    else:
        print("Tem de inserir um nome! Ex: /falar Alice")


# Trata o comando /msg <texto>: encripta e envia uma mensagem para a conversa ativa.
# Se estiver em modo grupo (current_group ativo): cifra com Kg e envia group_msg.
# Se estiver em modo 1:1: cifra com RSA do peer e envia via servidor (ou P2P se ativo).
def handle_msg(msg, sock, derived_session_key, current_target, pending_target, peer_keys, group_keys, current_group, p2p_state, state_lock, ephemeral_key_interval, msg_count, pending_ephemeral_ec_private_key, username=None, history_key=None):
    texto = msg[5:].strip()
    if not texto:
        print("Mensagem vazia.")
        return
    with state_lock:
        group_id = current_group[0]
        target_user = current_target[0]
        p2p_active = p2p_state.get("active")
        p2p_peer = p2p_state.get("peer")
        target_pk = peer_keys.get(target_user) if target_user else None

    # Modo grupo: cifra com a chave de grupo simétrica (Kg) e envia type=group_msg
    # O servidor distribui a mensagem a todos os membros; cada um decifra com a sua cópia de Kg
    if group_id:
        with state_lock:
            kg = group_keys.get(group_id)
        if kg is None:
            print(f"Sem chave para o grupo {group_id}. Aguarda a entrega da chave pelo administrador.")
            return
        try:
            msg_encrypted = crypto_utils.encrypt_message(kg, texto.encode("utf-8"), aad=group_id.encode())
            payload = {
                "type": "group_msg",
                "group_id": group_id,
                "mensagem": base64.b64encode(msg_encrypted).decode("utf-8")
            }
            crypto_utils.send_message_with_session_key(sock, derived_session_key, payload)
            if username and history_key:
                append_to_history(username, history_key, group_id, username, texto)
        except OSError as exc:
            print(f"Falha de rede ao enviar mensagem de grupo: {exc}")
        return

    if target_user is None:
        print("Sem conversa ativa. Usa /falar <user> ou /grupo <id>.")
        return
    if p2p_active and p2p_peer != target_user:
        print(f"Sessão P2P ativa com {p2p_peer}. Usa /voltar antes de enviar para outro utilizador.")
        return
    try:
        if p2p_active and p2p_peer == target_user:
            if p2p_utils.send_p2p_message(texto, p2p_state, state_lock):
                return
            print("Mensagem não enviada. Re-envia com /msg.")
            return
        if target_pk is None:
            with state_lock:
                pending_target[0] = target_user
            crypto_client.ask_for_other_client_server(target_user, derived_session_key, sock)
            print(f"Conversa com {target_user} ainda não está pronta.")
            return
        symmetric_key = os.urandom(32)
        msg_encrypted = crypto_utils.encrypt_message(symmetric_key, texto.encode("utf-8"))
        symmetric_key_encrypted = crypto_utils.encrypt_key(target_pk, symmetric_key)
        msg_to_send_other_client = {"type": "chat_msg", "target_user": target_user, "mensagem": base64.b64encode(msg_encrypted).decode("utf-8"), "symmetric_key_encrypted": base64.b64encode(symmetric_key_encrypted).decode("utf-8")}
        crypto_utils.send_message_with_session_key(sock, derived_session_key, msg_to_send_other_client)
        if username and history_key:
            append_to_history(username, history_key, target_user, username, texto)
        msg_count[0] += 1
        if msg_count[0] >= ephemeral_key_interval:
            _, new_ephemeral_private_key = crypto_client.re_send_ec_keys(sock, derived_session_key, state_lock)
            pending_ephemeral_ec_private_key[0] = new_ephemeral_private_key
            msg_count[0] = 0
    except OSError as exc:
        print(f"Falha de rede ao enviar mensagem: {exc}")
    except (ValueError, TypeError) as exc:
        print(f"Mensagem inválida: {exc}")


# Trata o comando /voltar: termina a sessão P2P ativa (se existir) e limpa a conversa ativa.
# Também sai do modo de grupo se estiver ativo.
def handle_voltar(p2p_state, current_target, current_group, pending_target, state_lock, history_offset=None):
    with state_lock:
        p2p_was_active = p2p_state.get("active")
        in_group = current_group[0] is not None
    p2p_utils.close_p2p_session(p2p_state, state_lock, reason="user_left", notify_peer=True)
    with state_lock:
        current_target[0] = None
        current_group[0] = None
        pending_target[0] = None
    if history_offset is not None:
        history_offset[0] = 0
    if in_group:
        print("Saiu do modo de grupo. Usa /falar <user> ou /grupo <id>.")
    elif p2p_was_active:
        print("Sessão P2P terminada. Usa /falar <user> para voltar ao modo normal.")
    else:
        print("Conversa ativa removida.")


# Trata o comando /caixa: mostra um resumo de quantas mensagens por ler existem no inbox, por remetente.
def handle_caixa(inbox, state_lock):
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


# Trata o comando /ler <user>: mostra e limpa as mensagens do inbox do utilizador indicado.
def handle_ler(msg, inbox, state_lock, sock, derived_session_key, offline_senders):
    user = msg[5:].strip()
    if not user:
        print("Uso: /ler <user>")
        return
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
    if user in offline_senders:
        offline_senders.discard(user)
        crypto_utils.send_message_with_session_key(sock, derived_session_key, {"type": "ack_offline", "from_user": user})


# Trata o comando /sair: fecha a sessão P2P se estiver ativa, e sinaliza o programa para terminar.
def handle_sair(p2p_state, running, state_lock):
    p2p_utils.close_p2p_session(p2p_state, state_lock, reason="user_left", notify_peer=True)
    running[0] = False
    print("A sair...")


# --- PERSISTÊNCIA DE GRUPOS NO DISCO ---

def _group_state_path(username):
    return os.path.join(_CERTS_DIR, f"groups_{username}.json")


def save_group_to_disk(username, group_id, group_name, kg, public_key_rsa, is_admin=False, joined_at=None):
    """Guarda grupo no disco com a Kg cifrada com a chave pública RSA do utilizador."""
    path = _group_state_path(username)
    try:
        state = {}
        if os.path.exists(path):
            with open(path, "r") as f:
                state = json.load(f)
        encrypted_kg = crypto_utils.encrypt_key(public_key_rsa, kg)
        if joined_at is None:
            joined_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S")
        state[group_id] = {
            "name": group_name,
            "key_encrypted": base64.b64encode(encrypted_kg).decode(),
            "is_admin": is_admin,
            "joined_at": joined_at
        }
        _atomic_write_json(path, state, indent=2)
    except Exception:
        pass  # não fatal — a sessão atual continua a funcionar em memória


def remove_group_from_disk(username, group_id):
    """Remove um grupo do ficheiro de grupos persistidos."""
    path = _group_state_path(username)
    try:
        if not os.path.exists(path):
            return
        with open(path, "r") as f:
            state = json.load(f)
        state.pop(group_id, None)
        _atomic_write_json(path, state, indent=2)
    except Exception:
        pass


def load_group_state_from_disk(username, private_key_rsa, group_keys, group_names, group_admin_ids, group_join_times, state_lock):
    """Carrega grupos do disco e decifra as chaves com a chave privada RSA do utilizador."""
    path = _group_state_path(username)
    if not os.path.exists(path):
        return
    try:
        with open(path, "r") as f:
            state = json.load(f)
        loaded = []
        for group_id, info in state.items():
            try:
                encrypted_kg = base64.b64decode(info["key_encrypted"])
                kg = crypto_utils.decrypt_key(private_key_rsa, encrypted_kg)
                with state_lock:
                    group_keys[group_id] = kg
                    group_names[group_id] = info["name"]
                    if info.get("is_admin"):
                        group_admin_ids.add(group_id)
                    if info.get("joined_at"):
                        group_join_times[group_id] = info["joined_at"]
                loaded.append(info["name"])
            except Exception:
                pass
        if loaded:
            print(f"Grupos carregados do disco: {', '.join(loaded)}")
    except Exception:
        pass


# --- HISTÓRICO DE CONVERSAS ---

def _history_path(username):
    return os.path.join(_CERTS_DIR, f"history_{username}.json")


def load_or_create_history_key(username, private_key_rsa, public_key_rsa):
    """Carrega ou cria a chave AES usada para cifrar o histórico.
    A chave é guardada cifrada com RSA-OAEP no próprio ficheiro de histórico."""
    path = _history_path(username)
    if os.path.exists(path):
        try:
            with open(path, "r") as f:
                data = json.load(f)
            encrypted_key = base64.b64decode(data["_key"])
            return crypto_utils.decrypt_key(private_key_rsa, encrypted_key)
        except Exception:
            pass
    history_key = os.urandom(32)
    encrypted_key = crypto_utils.encrypt_key(public_key_rsa, history_key)
    data = {"_key": base64.b64encode(encrypted_key).decode(), "conversations": {}}
    _atomic_write_json(path, data, indent=2)
    return history_key


def append_to_history(username, history_key, peer, from_label, text):
    """Cifra e guarda uma mensagem no histórico do utilizador."""
    path = _history_path(username)
    try:
        if os.path.exists(path):
            with open(path, "r") as f:
                data = json.load(f)
        else:
            return
        ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S")
        encrypted_msg = crypto_utils.encrypt_message(history_key, text.encode("utf-8"))
        entry = {
            "from": from_label,
            "msg": base64.b64encode(encrypted_msg).decode(),
            "ts": ts
        }
        data.setdefault("conversations", {}).setdefault(peer, []).append(entry)
        _atomic_write_json(path, data, indent=2)
    except Exception:
        pass


def show_history_preview(username, history_key, peer, group_names, state_lock, offset=0, count=5, join_time=None):
    """Mostra `count` mensagens do histórico com `peer` a partir de `offset` do fim.
    Se join_time for fornecido, filtra mensagens anteriores à entrada no grupo.
    Devolve o número de mensagens efetivamente mostradas."""
    path = _history_path(username)
    if not os.path.exists(path):
        return 0
    try:
        with open(path, "r") as f:
            data = json.load(f)
        msgs = data.get("conversations", {}).get(peer, [])
        if join_time:
            msgs = [m for m in msgs if m.get("ts", "") >= join_time]
        total = len(msgs)
        if total == 0:
            return 0
        end = total - offset
        start = max(0, end - count)
        shown = msgs[start:end]
        if not shown:
            print("Sem mais mensagens.")
            return 0
        with state_lock:
            peer_display = group_names.get(peer, peer)
            is_group = peer in group_names
        if offset == 0:
            print(f"--- Últimas mensagens com {peer_display} ---")
        else:
            print(f"--- Mensagens anteriores ---")
        for entry in shown:
            try:
                text = crypto_utils.decrypt_message(history_key, base64.b64decode(entry["msg"])).decode("utf-8")
                sender = entry.get('from', '?')
                line = f"[{entry.get('ts', '?')}] {sender}: {text}"
                if sender != username:
                    color = _member_color(sender) if is_group else PINK
                    line = f"{color}{line}{RESET}"
                print(line)
            except Exception:
                print(f"[{entry.get('ts', '?')}] (mensagem corrompida)")
        remaining = start
        if remaining > 0:
            print(f"(usa /ver_mais para ver até {min(count, remaining)} mensagem(ns) anterior(es))")
        print("---")
        return len(shown)
    except Exception:
        return 0


def handle_ver_mais(current_target, current_group, group_names, username, history_key, history_offset, state_lock, group_join_times=None):
    """Mostra as próximas 5 mensagens mais antigas do histórico da conversa ativa."""
    with state_lock:
        group_id = current_group[0]
        target_user = current_target[0]
    peer = group_id or target_user
    if not peer:
        print("Sem conversa ativa. Usa /falar <user> ou /grupo <nome> primeiro.")
        return
    join_time = (group_join_times or {}).get(group_id) if group_id else None
    shown = show_history_preview(username, history_key, peer, group_names, state_lock, offset=history_offset[0], count=5, join_time=join_time)
    if shown > 0:
        history_offset[0] += shown


def handle_historico(msg, username, history_key, group_names, state_lock):
    """Mostra o histórico de conversas. Sem args: lista. Com arg: mostra mensagens."""
    parts = msg.split(None, 1)
    path = _history_path(username)
    if not os.path.exists(path):
        print("Sem histórico guardado.")
        return
    try:
        with open(path, "r") as f:
            data = json.load(f)
        conversations = data.get("conversations", {})
    except Exception:
        print("Erro ao ler histórico.")
        return

    if len(parts) < 2:
        if not conversations:
            print("Sem histórico guardado.")
        else:
            print("Histórico disponível:")
            with state_lock:
                name_map = dict(group_names)
            for peer, msgs in conversations.items():
                display = name_map.get(peer, peer)
                print(f"  - {display} ({len(msgs)} mensagem(ns))")
        return

    peer_input = parts[1].strip()
    with state_lock:
        peer_key = next((gid for gid, name in group_names.items() if name == peer_input), peer_input)
    msgs = conversations.get(peer_key, [])
    if not msgs:
        print(f"Sem histórico com '{peer_input}'.")
        return
    print(f"--- Histórico com {peer_input} ---")
    for entry in msgs:
        try:
            text = crypto_utils.decrypt_message(history_key, base64.b64decode(entry["msg"])).decode("utf-8")
            print(f"[{entry.get('ts', '?')}] {entry.get('from', '?')}: {text}")
        except Exception:
            print(f"[{entry.get('ts', '?')}] (mensagem corrompida)")
    print(f"--- Fim do histórico ---")


# --- COMANDOS DE GRUPO ---

def handle_create_group(msg, sock, derived_session_key):
    """Pede ao servidor para criar um grupo. O servidor gera o group_id e envia os convites."""
    parts = msg.split()
    if len(parts) < 3:
        print("Use: /create_group <nome_grupo> <user1> <user2> ...")
        return
    group_name = parts[1]
    members_to_invite = parts[2:]
    payload = {
        "type": "group_create",
        "group_name": group_name,
        "initial_members": members_to_invite
    }
    crypto_utils.send_message_with_session_key(sock, derived_session_key, payload)
    print(f"A criar grupo '{group_name}'...")


def handle_group_created(dados_server, group_keys, group_names, group_admin_ids, group_join_times, state_lock, print_lock, username, public_key_rsa):
    """Recebe o group_id gerado pelo servidor, gera a Kg e guarda o grupo localmente."""
    group_id = dados_server.get("group_id")
    group_name = dados_server.get("group_name")
    kg = os.urandom(32)
    joined_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S")
    with state_lock:
        group_keys[group_id] = kg
        group_names[group_id] = group_name
        group_admin_ids.add(group_id)
        group_join_times[group_id] = joined_at
    save_group_to_disk(username, group_id, group_name, kg, public_key_rsa, is_admin=True, joined_at=joined_at)
    safe_print(print_lock, f"\n[GRUPO] Grupo '{group_name}' criado! Convites enviados pelo servidor. Usa /grupo {group_name} para entrar.", show_prompt=True)


def handle_aceitar_grupo(msg, sock, derived_session_key, pending_invites, state_lock):
    """Aceita um convite de grupo pelo nome. Sem args, lista convites pendentes."""
    parts = msg.split(None, 1)

    if len(parts) < 2:
        with state_lock:
            invites = list(pending_invites.items())
        if not invites:
            print("Sem convites pendentes.")
        else:
            print("Convites pendentes:")
            for _, info in invites:
                print(f"  - '{info['name']}' (de {info['from']})")
        return

    group_name_input = parts[1].strip()
    with state_lock:
        group_id = next((gid for gid, info in pending_invites.items() if info["name"] == group_name_input), None)

    if not group_id:
        print(f"Sem convite pendente para '{group_name_input}'. Usa /aceitar para ver os convites.")
        return

    payload = {"type": "group_accept", "group_id": group_id}
    crypto_utils.send_message_with_session_key(sock, derived_session_key, payload)
    print(f"Aceitaste o convite para '{group_name_input}'. A aguardar chave do administrador...")


# --- HANDLERS DE RECEÇÃO DE GRUPO ---

def handle_group_invite(dados_server, pending_invites, state_lock, print_lock):
    """Regista e notifica um convite de grupo recebido."""
    from_user = dados_server.get("from_username")
    group_name = dados_server.get("group_name")
    group_id = dados_server.get("group_id")
    with state_lock:
        if group_id not in pending_invites:
            pending_invites[group_id] = {"from": from_user, "name": group_name}
    safe_print(print_lock, f"\n[CONVITE] {from_user} convidou-te para o grupo '{group_name}'!")
    safe_print(print_lock, f"Usa /aceitar {group_name} para entrar.", show_prompt=True)


def handle_group_accept_received(dados_server, sock, derived_session_key, group_keys, pending_group_distribution, state_lock, print_lock):
    """O Admin recebe a aceitação de um membro e envia a chave do grupo."""
    user_who_accepted = dados_server.get("from_username")
    group_id = dados_server.get("group_id")
    
    with state_lock:
        kg = group_keys.get(group_id)
        if kg:
            pending_group_distribution[user_who_accepted] = group_id
    
    if kg:
        crypto_client.ask_for_other_client_server(user_who_accepted, derived_session_key, sock)
        safe_print(print_lock, f"\n[ADMIN] {user_who_accepted} aceitou entrar no grupo {group_id}. A pedir certificado para enviar chave...")
    else:
        safe_print(print_lock, f"\n[ERRO] Recebeu aceitação para grupo {group_id} mas não tem a chave.")


def handle_group_key_delivery(dados_server, private_key_rsa, public_key_rsa, group_keys, group_names, pending_invites, group_join_times, state_lock, print_lock, username):
    """Membro recebe a chave do grupo, verifica a assinatura do admin e guarda-a."""
    group_id = dados_server.get("group_id")
    target_user = dados_server.get("target_user", "")
    wrapped_kg_b64 = dados_server.get("key")
    signature_b64 = dados_server.get("signature")
    admin_cert_b64 = dados_server.get("admin_cert")

    if not signature_b64 or not admin_cert_b64:
        safe_print(print_lock, f"\n[ERRO] Chave do grupo {group_id} rejeitada: assinatura ou certificado do admin em falta.", show_prompt=True)
        return

    try:
        wrapped_kg = base64.b64decode(wrapped_kg_b64)
        signature = base64.b64decode(signature_b64)

        # Verificar o certificado do admin contra a CA (assinatura + expiração)
        admin_cert = crypto_client.verify_other_client_certificate(admin_cert_b64)
        if not admin_cert:
            safe_print(print_lock, f"\n[ERRO] Chave do grupo {group_id} rejeitada: certificado do admin inválido ou expirado!", show_prompt=True)
            return

        # Extrair a chave pública do certificado verificado — não confiar na chave vinda na mensagem
        admin_pubkey = admin_cert.public_key()

        # Verificar a assinatura sobre (group_id + target_user + encrypted_kg)
        data_to_verify = group_id.encode() + target_user.encode() + wrapped_kg
        admin_pubkey.verify(
            signature,
            data_to_verify,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH
            ),
            hashes.SHA256()
        )
    except InvalidSignature:
        safe_print(print_lock, f"\n[ERRO] Chave do grupo {group_id} rejeitada: assinatura inválida! Possível ataque.", show_prompt=True)
        return
    except Exception as e:
        safe_print(print_lock, f"\n[ERRO] Falha ao verificar chave do grupo {group_id}: {e}", show_prompt=True)
        return

    try:
        kg = crypto_utils.decrypt_key(private_key_rsa, wrapped_kg)
        joined_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S")
        with state_lock:
            group_keys[group_id] = kg
            invite_info = pending_invites.pop(group_id, None)
            if invite_info:
                group_names[group_id] = invite_info["name"]
            group_join_times[group_id] = joined_at
        group_name = group_names.get(group_id, group_id)
        save_group_to_disk(username, group_id, group_name, kg, public_key_rsa, joined_at=joined_at)
        safe_print(print_lock, f"\n[GRUPO] Chave do grupo '{group_name}' recebida e verificada! Usa /grupo {group_name} para participar.", show_prompt=True)
    except Exception as e:
        safe_print(print_lock, f"\n[ERRO] Falha ao desencriptar chave do grupo {group_id}: {e}", show_prompt=True)


def handle_new_ephemeral_keys(dados_server, derived_session_key, msg_count, pending_ephemeral_ec_private_key, state_lock, print_lock):
    private_key = pending_ephemeral_ec_private_key[0]
    if private_key is None:
        safe_print(print_lock, "\n[CLIENT]: Não há chave privada.", show_prompt=True)
        return
    server_ec_public_key_b64 = dados_server.get("ec_public_key")
    if not server_ec_public_key_b64:
        safe_print(print_lock, "\n[CLIENT]: chave pública do servidor em falta.", show_prompt=True)
        return
    server_ec_public_key = load_pem_public_key(server_ec_public_key_b64.encode())
    new_key = crypto_utils.derive_shared_key(private_key, server_ec_public_key)
    with state_lock:
        derived_session_key[0] = new_key
        msg_count[0] = 0
        pending_ephemeral_ec_private_key[0] = None
    safe_print(print_lock, "\nChaves efémeras rotacionadas com sucesso.", show_prompt=True)




# --- NOVOS COMANDOS DE GRUPO ---

def handle_grupo(msg, current_target, current_group, group_keys, group_names, group_admin_ids, state_lock, username=None, history_key=None, history_offset=None, group_join_times=None):
    """Entra no modo de chat de grupo pelo nome. Sem args, lista os grupos disponíveis."""
    parts = msg.split(None, 1)

    if len(parts) < 2:
        with state_lock:
            groups = [(gid, group_names.get(gid, gid), gid in group_admin_ids) for gid in group_keys]
        if not groups:
            print("Sem grupos disponíveis.")
        else:
            print("Grupos disponíveis:")
            for _, name, is_admin in groups:
                tag = " [Admin]" if is_admin else ""
                print(f"  - {name}{tag}")
        return

    name_or_id = parts[1].strip()
    with state_lock:
        group_id = next((gid for gid, n in group_names.items() if n == name_or_id and gid in group_keys), None)
        if group_id is None and name_or_id in group_keys:
            group_id = name_or_id
        if group_id:
            current_group[0] = group_id
            current_target[0] = None

    if group_id:
        display = group_names.get(group_id, group_id)
        print(f"Modo de grupo ativo: '{display}'. Usa /msg para enviar. /voltar para sair.")
        if username and history_key and history_offset is not None:
            history_offset[0] = 0
            join_time = (group_join_times or {}).get(group_id)
            shown = show_history_preview(username, history_key, group_id, group_names, state_lock, offset=0, join_time=join_time)
            history_offset[0] = shown
    else:
        print(f"Sem chave para o grupo '{name_or_id}'. Aceita o convite com /aceitar {name_or_id}.")


def handle_sair_grupo(msg, sock, derived_session_key, current_group, group_keys, group_names, group_admin_ids, state_lock, username):
    """Sai voluntariamente de um grupo pelo nome. Sem args, sai do grupo ativo."""
    parts = msg.split(None, 1)

    if len(parts) >= 2:
        name_or_id = parts[1].strip()
        with state_lock:
            group_id = next((gid for gid, n in group_names.items() if n == name_or_id), None)
            if group_id is None:
                group_id = name_or_id
    else:
        with state_lock:
            group_id = current_group[0]
        if not group_id:
            print("Uso: /sair_grupo <nome> ou entra num grupo com /grupo <nome> primeiro.")
            return

    with state_lock:
        display = group_names.get(group_id, group_id)

    payload = {"type": "group_leave", "group_id": group_id}
    crypto_utils.send_message_with_session_key(sock, derived_session_key, payload)

    with state_lock:
        if current_group[0] == group_id:
            current_group[0] = None
        group_keys.pop(group_id, None)
        group_names.pop(group_id, None)
        group_admin_ids.discard(group_id)

    remove_group_from_disk(username, group_id)
    print(f"Saíste do grupo '{display}'.")


def handle_add_membro(msg, sock, derived_session_key, group_names, group_admin_ids, state_lock):
    """Admin adiciona um novo membro a um grupo existente."""
    parts = msg.split()
    if len(parts) < 3:
        print("Uso: /add_membro <nome_grupo> <user>")
        return
    group_name = parts[1]
    target_user = parts[2]
    with state_lock:
        group_id = next((gid for gid, n in group_names.items() if n == group_name and gid in group_admin_ids), None)
    if not group_id:
        print(f"Não és administrador do grupo '{group_name}' ou o grupo não existe.")
        return
    payload = {
        "type": "group_control",
        "action": "invite_update",
        "group_id": group_id,
        "target_user": target_user
    }
    crypto_utils.send_message_with_session_key(sock, derived_session_key, payload)
    print(f"Convite enviado a {target_user} para o grupo '{group_name}'.")


def handle_expulsar(msg, sock, derived_session_key, group_names, group_admin_ids, state_lock):
    """Admin remove um membro de um grupo existente."""
    parts = msg.split()
    if len(parts) < 3:
        print("Uso: /expulsar <nome_grupo> <user>")
        return
    group_name = parts[1]
    target_user = parts[2]
    with state_lock:
        group_id = next((gid for gid, n in group_names.items() if n == group_name and gid in group_admin_ids), None)
    if not group_id:
        print(f"Não és administrador do grupo '{group_name}' ou o grupo não existe.")
        return
    payload = {
        "type": "group_control",
        "action": "remove_member",
        "group_id": group_id,
        "target_user": target_user
    }
    crypto_utils.send_message_with_session_key(sock, derived_session_key, payload)
    print(f"{target_user} removido do grupo '{group_name}'. Faz /rekey {group_name} para renovar a chave.")


# --- NOVOS HANDLERS DE RECEÇÃO DE GRUPO ---


def handle_group_kicked(dados_server, current_group, group_keys, group_names, group_admin_ids, state_lock, print_lock, username):
    """Notifica o utilizador que foi expulso de um grupo e limpa o estado local."""
    group_id = dados_server.get("group_id")
    group_name = dados_server.get("group_name", group_id)
    with state_lock:
        if current_group[0] == group_id:
            current_group[0] = None
        group_keys.pop(group_id, None)
        group_names.pop(group_id, None)
        group_admin_ids.discard(group_id)
    remove_group_from_disk(username, group_id)
    safe_print(print_lock, f"\n[GRUPO] Foste removido do grupo '{group_name}'.", show_prompt=True)

def append_group_message_and_print(group_id, from_user, mensagem, current_group, group_names, inbox, state_lock, print_lock) -> None:
    RESET = "\033[0m"
    with state_lock:
        is_active_group = current_group[0] == group_id
        group_name = group_names.get(group_id, group_id)
        if not is_active_group:
            inbox.setdefault(group_id, []).append(f"[{from_user}] {mensagem}")
    if is_active_group:
        color = _member_color(from_user)
        safe_print(print_lock, f"\n{color}[{group_name}][{from_user}]: {mensagem}{RESET}", show_prompt=True)
    else:
        safe_print(print_lock, f"\nNova mensagem no grupo '{group_name}' de {from_user} (usa /grupo {group_name})", show_prompt=True)


def handle_group_msg_received(dados_server, group_keys, group_names, current_group, inbox, state_lock, print_lock, username=None, history_key=None):
    """Recebe uma mensagem de grupo, decifra com Kg e apresenta ou guarda no inbox."""
    group_id = dados_server.get("group_id")
    from_user = dados_server.get("from_username")
    with state_lock:
        kg = group_keys.get(group_id)
        group_name = group_names.get(group_id, group_id)
    if kg is None:
        safe_print(print_lock, f"\n[AVISO] Mensagem do grupo '{group_name}' mas sem chave. Aguarda entrega da chave.", show_prompt=True)
        return
    try:
        encrypted_message = base64.b64decode(dados_server.get("mensagem"))
        mensagem = crypto_utils.decrypt_message(kg, encrypted_message, aad=group_id.encode()).decode("utf-8")
        append_group_message_and_print(group_id, from_user, mensagem, current_group, group_names, inbox, state_lock, print_lock)
        if username and history_key:
            append_to_history(username, history_key, group_id, from_user, mensagem)
    except Exception as e:
        safe_print(print_lock, f"\n[ERRO] Falha ao desencriptar mensagem do grupo '{group_name}': {e}", show_prompt=True)


def handle_group_member_left(dados_server, group_names, print_lock):
    """Admin é notificado em tempo real que um membro saiu (admin estava online)."""
    member = dados_server.get("member")
    group_id = dados_server.get("group_id")
    group_name = group_names.get(group_id, group_id)
    safe_print(print_lock, f"\n[ADMIN] {member} saiu do grupo '{group_name}'. Gera nova chave com /rekey {group_name}.", show_prompt=True)


def handle_group_promoted_admin(dados_server, group_names, group_admin_ids, state_lock, print_lock):
    """Notifica o utilizador que foi promovido a administrador do grupo."""
    group_id = dados_server.get("group_id")
    group_name = dados_server.get("group_name") or group_names.get(group_id, group_id)
    with state_lock:
        group_admin_ids.add(group_id)
    safe_print(print_lock, f"\n[GRUPO] Foste promovido a administrador do grupo '{group_name}'!", show_prompt=True)
    safe_print(print_lock, f"[GRUPO] Usa /rekey {group_name} para renovar a chave do grupo.", show_prompt=True)


def handle_group_msg_blocked(dados_server, print_lock):
    """Notifica o utilizador que a mensagem foi bloqueada por rekey pendente."""
    group_name = dados_server.get("group_name", dados_server.get("group_id", "?"))
    safe_print(print_lock, f"\n[GRUPO] Mensagem bloqueada no grupo '{group_name}': rekey pendente. Usa /rekey {group_name}.", show_prompt=True)


def handle_rekey_required(dados_server, group_names, print_lock):
    """Admin é notificado ao fazer login que grupos precisam de nova chave (alguém saiu offline)."""
    groups_needing_rekey = dados_server.get("groups", [])
    for item in groups_needing_rekey:
        if isinstance(item, dict):
            group_id = item.get("group_id")
            group_name = item.get("group_name") or group_names.get(group_id, group_id)
        else:
            group_id = item
            group_name = group_names.get(group_id, group_id)
        safe_print(print_lock, f"\n[ADMIN] O grupo '{group_name}' precisa de nova chave (membro saiu enquanto offline).", show_prompt=True)
    safe_print(print_lock, "\n[ADMIN] Usa /rekey <nome> para regenerar a chave dos grupos afetados.", show_prompt=True)


def handle_rekey(msg, sock, derived_session_key, group_keys, group_names, state_lock):
    """Admin pede a lista de membros ao servidor para distribuir nova Kg."""
    parts = msg.split(None, 1)
    if len(parts) < 2:
        print("Uso: /rekey <nome_grupo>")
        return
    name_or_id = parts[1].strip()
    with state_lock:
        group_id = next((gid for gid, n in group_names.items() if n == name_or_id), None)
        if group_id is None and name_or_id in group_keys:
            group_id = name_or_id
    if not group_id:
        print(f"Grupo '{name_or_id}' não encontrado.")
        return
    payload = {"type": "group_get_members", "group_id": group_id}
    crypto_utils.send_message_with_session_key(sock, derived_session_key, payload)
    print(f"A pedir lista de membros para renovar chave do grupo '{name_or_id}'...")


def handle_group_members_response(dados_server, sock, derived_session_key, group_keys, group_names, pending_group_distribution, state_lock, print_lock, username=None, public_key_rsa=None):
    """Recebe lista de membros do servidor e distribui nova Kg a cada um."""
    group_id = dados_server.get("group_id")
    members = dados_server.get("members", [])
    error = dados_server.get("error")
    if error:
        safe_print(print_lock, f"\n[REKEY] Erro: {error}", show_prompt=True)
        return
    new_kg = os.urandom(32)
    with state_lock:
        group_keys[group_id] = new_kg
        for member in members:
            pending_group_distribution[member] = group_id
    group_name = group_names.get(group_id, group_id)
    if username and public_key_rsa:
        save_group_to_disk(username, group_id, group_name, new_kg, public_key_rsa, is_admin=True)
    safe_print(print_lock, f"\n[REKEY] Nova chave gerada para '{group_name}'. A enviar para {len(members)} membro(s)...", show_prompt=True)
    for member in members:
        crypto_client.ask_for_other_client_server(member, derived_session_key, sock)
