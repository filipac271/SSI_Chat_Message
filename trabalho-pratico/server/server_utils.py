import json
import re

from cryptography.hazmat.primitives import serialization

_USERNAME_RE = re.compile(r'^[a-zA-Z0-9_-]{1,64}$')

def _is_valid_username(username) -> bool:
    return isinstance(username, str) and bool(_USERNAME_RE.match(username))
from cryptography.hazmat.primitives.serialization import load_pem_public_key
import user_story
import base64
import ca
import os
import sys
import server
# 1. Pega no caminho absoluto da pasta 'server'
current_dir = os.path.dirname(os.path.abspath(__file__))
# 2. Sobe um nível para a pasta 'projeto'
parent_dir = os.path.dirname(current_dir)
# 3. Adiciona a pasta 'projeto' ao radar do Python
sys.path.append(parent_dir)
# 4. Importa o módulo partilhado
from common import crypto_utils

#Como queremos mudar para o ser o server a mandar o salt ao client entao, a primeira coisa que o server vai fazer é
#enviar o salt, depois o client cifra e manda a passwors cifrada e o server guarda tanto a password como o salt
#cada vez que esse cliente quiser fazer login, então vai se buscar o salt e enviasse ao client
# com o salt, o cliente manda a pass cifrada e o server compara essas cifras se forem iguais está okay
def handle_login(dados, conn, derived_session_key):
    username = dados.get("username", "")
    if not _is_valid_username(username):
        crypto_utils.send_message_with_session_key(conn, derived_session_key, {"status": "erro", "mensagem": "Username inválido"})
        return False

    salt = user_story.get_salt(username)
    if salt is None:
        resposta_salt = {"status": "erro", "mensagem": "Username ou Password inválidos"}
        crypto_utils.send_message_with_session_key(conn, derived_session_key, resposta_salt)
        return False

    resposta_salt = {"status": "ok", "salt": base64.b64encode(salt).decode("utf-8")}
    crypto_utils.send_message_with_session_key(conn, derived_session_key, resposta_salt)
    # print("Salt foi enviado ao client em Login")

    # Receber o hash calculado pelo cliente com esse salt
    bytes_cifrados = crypto_utils.recv_framed_message(conn)
    dados_hash = json.loads(crypto_utils.decrypt_message(derived_session_key, bytes_cifrados).decode("utf-8"))
    password_hash = base64.b64decode(dados_hash["password_hash"])
    # print("Password hashead recebida")

    if user_story.verify_user_info(username, password_hash):
        dados_resposta = {"status": "sucesso"}
        login = True
    else:
        dados_resposta = {"status": "erro", "mensagem": "Username ou Password inválidos"}
        login = False

    crypto_utils.send_message_with_session_key(conn, derived_session_key, dados_resposta)
    return login



def handle_register(dados, conn, derived_session_key, server_pk, server_ca):
    username = dados.get("username", "")
    if not _is_valid_username(username):
        crypto_utils.send_message_with_session_key(conn, derived_session_key, {"status": "erro", "mensagem": "Username inválido"})
        return False
    if user_story.user_exists(username):
        resposta_salt = {"status": "erro", "mensagem": "Username já existe"}
        crypto_utils.send_message_with_session_key(conn, derived_session_key, resposta_salt)
        return False

    #Gerar salt e enviar ao cliente
    salt = user_story.generate_salt()
    resposta_salt = {"status": "ok", "salt": base64.b64encode(salt).decode("utf-8")}
    crypto_utils.send_message_with_session_key(conn, derived_session_key, resposta_salt)
    # print("O salt foi enviado ao client.\n")

    # Receber o hash calculado pelo cliente com esse salt
    bytes_cifrados = crypto_utils.recv_framed_message(conn)
    dados_hash = json.loads(crypto_utils.decrypt_message(derived_session_key, bytes_cifrados).decode("utf-8"))
    password_hash = base64.b64decode(dados_hash["password_hash"])
    # print("Password do cliente recebida\n")

    # Criar certificado e guardar utilizador
    client_cert = ca.create_client_certificate(username, load_pem_public_key(dados["public_key"].encode("utf-8")), server_pk, server_ca)
    user_story.register_client(username, salt, password_hash, client_cert)
    # print("A criar password\n")

    client_cert_bytes = client_cert.public_bytes(serialization.Encoding.PEM)
    dados_resposta = {
        "status": "sucesso",
        "certificado": base64.b64encode(client_cert_bytes).decode("utf-8")
    }
    # print("certificado vai ser enviado ao cliente")
    crypto_utils.send_message_with_session_key(conn, derived_session_key, dados_resposta)
    return True


def get_and_send_client_certificate_and_pk(conn, target_user, derived_session_key):
    cert_decoded = user_story.get_other_client_certificate_decoded(target_user)
    if cert_decoded:
        cert_b64 = base64.b64encode(cert_decoded.public_bytes(serialization.Encoding.PEM)).decode("utf-8")
        public_key_bytes = cert_decoded.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        )
        public_key_client64 = base64.b64encode(public_key_bytes).decode("utf-8")
        resposta = {
            "type": "resposta_cert",
            "status": "sucesso",
            "certificado": cert_b64,
            "target_user": target_user,
            "public_key_client64": public_key_client64
        }
    else:
        resposta = {
            "type": "resposta_cert",
            "status": "erro",
            "mensagem": "Utilizador não encontrado"
        }

    crypto_utils.send_message_with_session_key(conn, derived_session_key, resposta)


def handle_group_create(dados, admin_username, conn, derived_session_key, send_to_online_func):
    import secrets
    group_id = "group_" + secrets.token_hex(16)
    group_name = dados.get("group_name")
    initial_members = dados.get("initial_members", [])
    sub_admin = initial_members[0] if initial_members else None

    user_story.register_group(group_id, group_name, admin_username, [admin_username], sub_admin)
    print(f"[SERVER] Grupo {group_id} ('{group_name}') criado por {admin_username}")

    # Devolve o group_id gerado ao admin
    crypto_utils.send_message_with_session_key(conn, derived_session_key, {
        "type": "group_created",
        "group_id": group_id,
        "group_name": group_name,
        "initial_members": initial_members
    })

    # Envia convites a todos os membros iniciais
    for member in initial_members:
        if not _is_valid_username(member):
            continue
        user_story.add_invited_member(group_id, member)
        invite = {
            "type": "group_invite",
            "group_id": group_id,
            "group_name": group_name,
            "from_username": admin_username
        }
        if not send_to_online_func(member, invite):
            user_story.register_message_to_offline_user(member, invite, admin_username)

    return True


def handle_group_accept(dados, member_username, send_to_online_func):
    # Membro aceitou o convite: adiciona-o ao grupo e notifica o admin para enviar a Kg
    group_id = dados.get("group_id")
    group = user_story.get_group(group_id)
    if not group:
        print(f"[SERVER] group_accept para grupo inexistente: {group_id}")
        return
    if not user_story.is_member_invited(group_id, member_username):
        print(f"[SERVER] {member_username} tentou aceitar convite para '{group_id}' sem ter sido convidado.")
        return
    user_story.remove_invited_member(group_id, member_username)
    user_story.add_member_to_group(group_id, member_username)
    admin = group["admin"]
    # Reencaminha ao admin (que vai enviar a chave cifrada com a chave pública do membro)
    send_to_online_func(admin, {**dados, "from_username": member_username, "type": "group_accept"})
    print(f"[SERVER] {member_username} aceitou convite para '{group_id}', admin '{admin}' notificado")


def handle_group_leave(dados, member_username, send_to_online_func):
    # Membro saiu voluntariamente: remove-o do grupo e notifica o admin para fazer rekey.
    group_id = dados.get("group_id")
    group = user_story.get_group(group_id)
    if not group:
        return

    user_story.remove_member_from_group(group_id, member_username)
    admin = group["admin"]

    if admin == member_username:
        # Admin saiu: promover sub-admin ou primeiro membro disponível
        remaining = [m for m in group["members"] if m != member_username]
        sub_admin = group.get("sub_admin")
        new_admin = sub_admin if (sub_admin and sub_admin in remaining) else (remaining[0] if remaining else None)

        if new_admin:
            user_story.promote_to_admin(group_id, new_admin)
            send_to_online_func(new_admin, {
                "type": "group_promoted_admin",
                "group_id": group_id,
                "group_name": group.get("name", group_id)
            })
            print(f"[SERVER] {new_admin} promovido a admin do grupo '{group_id}'")
        else:
            user_story.delete_group(group_id)
            print(f"[SERVER] Grupo '{group_id}' eliminado (sem membros)")
    else:
        send_to_online_func(admin, {
            "type": "group_member_left",
            "group_id": group_id,
            "member": member_username
        })

    print(f"[SERVER] {member_username} saiu do grupo '{group_id}'")


def handle_group_msg(dados, sender_username, is_user_online_func, send_to_online_func, conn, derived_session_key):
    group_id = dados.get("group_id")
    group = user_story.get_group(group_id)

    if not group or sender_username not in group["members"]:
        print(f"[SERVER] Erro: {sender_username} tentou enviar msg para grupo {group_id} mas não é membro.")
        return

    if group.get("needs_rekey"):
        crypto_utils.send_message_with_session_key(conn, derived_session_key, {
            "type": "group_msg_blocked",
            "group_id": group_id,
            "group_name": group.get("name", group_id),
            "reason": "rekey_pending"
        })
        print(f"[SERVER] Mensagem bloqueada no grupo {group_id}: rekey pendente.")
        return

    for member in group["members"]:
        if member != sender_username:
            if is_user_online_func(member):
                send_to_online_func(member, {**dados, "from_username": sender_username})
            else:
                user_story.register_message_to_offline_user(member, dados, sender_username)


def handle_group_get_members(dados, admin_username, conn, derived_session_key):
    # Admin pede a lista de membros actuais para fazer rekey.
    group_id = dados.get("group_id")
    group = user_story.get_group(group_id)
    if not group or group["admin"] != admin_username:
        crypto_utils.send_message_with_session_key(conn, derived_session_key, {
            "type": "group_members_response",
            "group_id": group_id,
            "members": [],
            "error": "Não és o administrador deste grupo ou o grupo não existe."
        })
        return
    members = [m for m in group["members"] if m != admin_username]
    user_story.clear_rekey_flag(group_id)
    crypto_utils.send_message_with_session_key(conn, derived_session_key, {
        "type": "group_members_response",
        "group_id": group_id,
        "members": members
    })
    print(f"[SERVER] Lista de membros do grupo {group_id} enviada a {admin_username} para rekey.")


def handle_group_control(dados, sender_username, is_user_online_func, send_to_online_func):
    group_id = dados.get("group_id")
    group = user_story.get_group(group_id)
    
    if not group or group["admin"] != sender_username:
        print(f"[SERVER] O {sender_username} no grupo {group_id} nao é administrador nao pode fazer essas operações.")
        return

    action = dados.get("action")
    target = dados.get("target_user")

    if not _is_valid_username(target):
        print(f"[SERVER] handle_group_control: target_user inválido '{target}'")
        return

    if action == "invite_update":
        user_story.add_invited_member(group_id, target)
        invite = {
            "type": "group_invite",
            "group_id": group_id,
            "group_name": group.get("name", group_id),
            "from_username": sender_username
        }
        if is_user_online_func(target):
            send_to_online_func(target, invite)
        else:
            user_story.register_group_control_to_offline_user(target, invite, sender_username)
        print(f"[SERVER] Convite enviado a {target} para grupo {group_id} por {sender_username}")

    elif action == "remove_member":
        user_story.remove_member_from_group(group_id, target)
        kicked_msg = {
            "type": "group_kicked",
            "group_id": group_id,
            "group_name": group.get("name", group_id),
            "by": sender_username
        }
        if is_user_online_func(target):
            send_to_online_func(target, kicked_msg)
        else:
            user_story.register_message_to_offline_user(target, kicked_msg, sender_username)
        print(f"[SERVER] Membro {target} removido do grupo {group_id} por {sender_username}")

