import socket
import sys
import crypto_client
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.serialization import load_pem_public_key
import os
import base64

# 1. Pega no caminho absoluto da pasta 'server'
current_dir = os.path.dirname(os.path.abspath(__file__))
# 2. Sobe um nível para a pasta 'projeto'
parent_dir = os.path.dirname(current_dir)
# 3. Adiciona a pasta 'projeto' ao radar do Python
sys.path.append(parent_dir)
# 4. Importa o módulo partilhado
from common import crypto_utils, p2p_utils

CYAN = "\033[96m"
RESET = "\033[0m"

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


# Trata o pacote de mensagens offline enviado pelo servidor no momento do login.
# Desencripta cada mensagem e guarda no inbox, notificando o utilizador por remetente.
def handle_offline_message(dados_server: dict, private_key_rsa, current_target, inbox, state_lock, print_lock, offline_senders) -> None:
    for msg in dados_server.get("messages", []):
        handle_chat_msg_message(msg, private_key_rsa, current_target, inbox, state_lock, print_lock, silent=True)
    for sender in dados_server.get("senders", []):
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
def handle_falar(msg, sock, derived_session_key, current_target, pending_target, peer_keys, p2p_state, state_lock):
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


# Trata o comando /msg <texto>: encripta e envia uma mensagem para o utilizador da conversa ativa.
# Se a sessão P2P estiver ativa com esse utilizador, envia pelo canal direto.
# Caso contrário, encripta com a chave pública do destinatário e envia via servidor.
def handle_msg(msg, sock, derived_session_key, current_target, pending_target, peer_keys, p2p_state, state_lock, ephemeral_key_interval, msg_count, pending_ephemeral_ec_private_key):
    texto = msg[5:].strip()
    if not texto:
        print("Mensagem vazia.")
        return
    with state_lock:
        target_user = current_target[0]
        p2p_active = p2p_state.get("active")
        p2p_peer = p2p_state.get("peer")
        target_pk = peer_keys.get(target_user) if target_user else None
    if target_user is None:
        print("Sem conversa ativa. Usa /falar <user>.")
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
        symmetric_key = os.urandom(16)
        msg_encrypted = crypto_utils.encrypt_message(symmetric_key, texto.encode("utf-8"))
        symmetric_key_encrypted = crypto_utils.encrypt_key(target_pk, symmetric_key)
        msg_to_send_other_client = {"type": "chat_msg", "target_user": target_user, "mensagem": base64.b64encode(msg_encrypted).decode("utf-8"), "symmetric_key_encrypted": base64.b64encode(symmetric_key_encrypted).decode("utf-8")}
        crypto_utils.send_message_with_session_key(sock, derived_session_key, msg_to_send_other_client)
        msg_count[0] += 1
        if msg_count[0] >= ephemeral_key_interval:
            new_ephemeral_publi_key, new_ephemeral_private_key = crypto_client.re_send_ec_keys(sock, derived_session_key, state_lock)
            pending_ephemeral_ec_private_key[0] = new_ephemeral_private_key
            msg_count[0] = 0
    except OSError as exc:
        print(f"Falha de rede ao enviar mensagem: {exc}")
    except (ValueError, TypeError) as exc:
        print(f"Mensagem inválida: {exc}")


# Trata o comando /voltar: termina a sessão P2P ativa (se existir) e limpa a conversa ativa.
def handle_voltar(p2p_state, current_target, pending_target, state_lock):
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



