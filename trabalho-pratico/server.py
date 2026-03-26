import socket
import threading

HOST = "127.0.0.1"
PORT = 9000

clients: list[tuple[socket.socket, str]] = []
clients_lock = threading.Lock()


def broadcast(message: str, sender_addr: str) -> None:
    with clients_lock:
        for client_sock, addr in clients:
            if addr != sender_addr:
                try:
                    client_sock.sendall(f"[{sender_addr}] {message}".encode())
                except OSError:
                    pass


def handle_client(conn: socket.socket, addr: str) -> None:
    print(f" Cliente ligado: {addr}")
    with clients_lock:
        clients.append((conn, addr))

    try:
        while True:
            data = conn.recv(1024)
            if not data:
                break
            message = data.decode().strip()
            print(f"[{addr}] {message}")
            broadcast(message, addr)
    except ConnectionResetError:
        pass
    finally:
        with clients_lock:
            clients[:] = [(s, a) for s, a in clients if a != addr]
        conn.close()
        print(f" Cliente desligado: {addr}")


def main() -> None:
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind((HOST, PORT))
    server.listen()
    print(f"Servidor à escuta em {HOST}:{PORT} ...")

    try:
        while True:
            conn, addr = server.accept()
            addr_str = f"{addr[0]}:{addr[1]}"
            thread = threading.Thread(target=handle_client, args=(conn, addr_str), daemon=True)
            thread.start()
    except KeyboardInterrupt:
        print("\nServidor encerrado.")
    finally:
        server.close()


if __name__ == "__main__":
    main()
