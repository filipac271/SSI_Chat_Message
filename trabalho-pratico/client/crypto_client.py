from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography import x509
from cryptography.exceptions import InvalidSignature
import sys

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


