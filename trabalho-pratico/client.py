import socket
import threading
import sys
 
HOST = "127.0.0.1"
PORT = 9000
 
 
def receive_loop(sock: socket.socket) -> None:
    while True:
        try:
            data = sock.recv(1024)
            if not data:
                print("\n Servidor encerrou a ligação.")
                break
            print(f"\n{data.decode().strip()}")
        except OSError:
            break
 
 
def main() -> None:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.connect((HOST, PORT))
    except ConnectionRefusedError:
        print(f"Não foi possível ligar a {HOST}:{PORT}")
        sys.exit(1)
 
    print(f"Ligado ao servidor {HOST}:{PORT}. Escreve mensagens (Ctrl+C para sair).")
 
    recv_thread = threading.Thread(target=receive_loop, args=(sock,), daemon=True)
    recv_thread.start()
 
    try:
        while True:
            msg = input("> ")
            if msg:
                sock.sendall(msg.encode())
    except (KeyboardInterrupt, EOFError):
        print("\nDesligado.")
    finally:
        sock.close()
 
 
if __name__ == "__main__":
    main()
 
