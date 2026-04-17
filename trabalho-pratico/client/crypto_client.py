from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography import x509
from cryptography.exceptions import InvalidSignature
import sys
import json
import os
import base64


# 1. Pega no caminho absoluto da pasta 'server'
current_dir = os.path.dirname(os.path.abspath(__file__))
# 2. Sobe um nível para a pasta 'projeto'
parent_dir = os.path.dirname(current_dir)
# 3. Adiciona a pasta 'projeto' ao radar do Python
sys.path.append(parent_dir)
# 4. Importa o módulo partilhado
from common import crypto_utils


file_path_caserver = '../certs/ca_cert.pem'


def verify_server_certificate(ca_server_sent):

  with open(file_path_caserver, "rb") as f:
      server_ca = f.read()

  cert_server_original = x509.load_pem_x509_certificate(server_ca)

  #ir buscar a public key ao ca original
  server_public_original = cert_server_original.public_key()

  try:
    #assinatura, dados, algoritmo de comapracao
    server_public_original.verify(ca_server_sent.signature ,ca_server_sent.tbs_certificate_bytes ,ec.ECDSA(hashes.SHA256()))
    return True
  except InvalidSignature:
    sys.exit("Servidor não confiavel. A encerrar ligação")

def ask_for_other_client_server(username, derived_session_key, sock):
    pedido = {
          "type": "get_cert",
          "target_user": username
    }
    bytes_para_enviar = json.dumps(pedido).encode("utf-8")
    sock.sendall(crypto_utils.encrypt_message(derived_session_key, bytes_para_enviar))
    print(f"CLIENTE: A pedir o certificado de {username} ao servidor...")

def verify_other_client_certificate(cert_string):
    cert_bytes = base64.b64decode(cert_string)
    
    cert_cliente = x509.load_pem_x509_certificate(cert_bytes)
    
    with open(file_path_caserver, "rb") as f:
        server_ca_bytes = f.read()
        
    cert_server_original = x509.load_pem_x509_certificate(server_ca_bytes)
    
    server_public_original = cert_server_original.public_key()
    
    try:
        server_public_original.verify(
            cert_cliente.signature,
            cert_cliente.tbs_certificate_bytes,
            ec.ECDSA(hashes.SHA256())
        )
        print("\n Verificação concluída: O certificado é autêntico!")
        
        return cert_cliente
        
    except InvalidSignature:
        print("\n Assinatura inválida! Possíve ataque.")
        return None   


