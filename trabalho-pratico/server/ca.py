import os
import sys
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives.serialization import load_pem_private_key
import datetime




_BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_CERTS_DIR = os.path.join(_BASE_DIR, "certs")
os.makedirs(_CERTS_DIR, exist_ok=True)
file_path_pkserver = os.path.join(_CERTS_DIR, "ca_pkey.pem")
file_path_caserver = os.path.join(_CERTS_DIR, "ca_cert.pem")

def verify_server_info(passfrase:str):
  # Check if the file exists
  if os.path.exists(file_path_pkserver) and os.path.exists(file_path_caserver):
    pk_server, ca_server = load_ca(passfrase)
  else:
    pk_server, ca_server = create_ca(passfrase)
  return pk_server, ca_server

def create_ca(passphrase:str) :
  #criar a private key com ec
  server_pk = ec.generate_private_key(
    ec.SECP256R1()
  )
  
  #guardar no disco em ca_pkey.pem
  with open(file_path_pkserver, "wb") as f:
      f.write(server_pk.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.TraditionalOpenSSL,
        encryption_algorithm=serialization.BestAvailableEncryption( passphrase.encode("utf-8")),
      ))

  subject = issuer = x509.Name([
    #atributos de quem nos somos
    x509.NameAttribute(NameOID.COMMON_NAME, "server_ssi"),
    x509.NameAttribute(NameOID.ORGANIZATION_NAME, "SSI_G22")
  ])

  #criar o csr
  server_ca = x509.CertificateBuilder().subject_name(
    subject
    ).issuer_name(
        issuer
    ).public_key(
        server_pk.public_key()
    ).serial_number(
        x509.random_serial_number()
    ).not_valid_before(
        datetime.datetime.now(datetime.timezone.utc)
    ).not_valid_after(
        # Our certificate will be valid for ~6 months
        datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=365*0.5)
    ).add_extension(
        x509.BasicConstraints(ca=True, path_length=None),
        critical=True,
    ).sign(server_pk, hashes.SHA256())

  #guardar o certeficado no disco
  with open(file_path_caserver, "wb") as f:
      f.write(server_ca.public_bytes(serialization.Encoding.PEM))
  
  return server_pk, server_ca

#NOTA: ao usar o encryption_algorithm=serialization.BestAvailableEncryption( passphrase.encode("utf-8")),
# na parte de guarar a privatekey, a chave privada foi encriptada com a passphrase antes de ser guardada em disco. 
# O load_pem_private_key precisa da passphrase para a desencriptar ao carregar.

def load_ca(passphrase:str) :
    with open(file_path_pkserver, "rb") as f:
      server_pk = f.read()
  
      try:
        private_key_server = load_pem_private_key(server_pk, password=passphrase.encode("utf-8"))
      except ValueError:
        #Escolheu-se terminar em vez de voltar a pedir a passphrase por causa da segurança
        sys.exit("Wrong Password")

    with open(file_path_caserver, "rb") as f:
      server_ca = f.read()

    cert_server = x509.load_pem_x509_certificate(server_ca)

    return private_key_server, cert_server

def create_client_certificate(username, public_key, server_pk, ca_cert):
  subject = x509.Name([
    #atributos de quem nos somos
    x509.NameAttribute(NameOID.COMMON_NAME, username),
    x509.NameAttribute(NameOID.ORGANIZATION_NAME, username)
  ])
  
  issuer = ca_cert.subject
  
  
  client_ca = x509.CertificateBuilder().subject_name(
    subject
    ).issuer_name(
      issuer
    ).public_key(
      public_key
    ).serial_number(
      x509.random_serial_number()
    ).not_valid_before(
      datetime.datetime.now(datetime.timezone.utc)
    ).not_valid_after(
      # Our certificate will be valid for ~6 months
      datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=365*0.5)
    ).add_extension(
        x509.BasicConstraints(ca=False, path_length=None),
        critical=True,
    ).sign(server_pk, hashes.SHA256())
  
  return client_ca



