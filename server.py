import socket
import threading
import json_control
import config
from rate_limiter import RateLimiter


class ChatServer:
    def __init__(self):
        self.__server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.__clients = {}
        self.__running = False
        self.__lock = threading.Lock()
        
        # Rate limiter: 10 messages per second per client
        self.__rate_limiter = RateLimiter(
            max_requests=getattr(config, 'RATE_LIMIT_MESSAGES', 10),
            window_seconds=getattr(config, 'RATE_LIMIT_WINDOW', 1.0)
        )

    def start(self):
        self.__running = True

        self.__server.bind((config.HOST, config.PORT))
        self.__server.listen()

        print(f"Server running on {config.HOST}:{config.PORT}")

        self.__accept_loop()

    def __accept_loop(self):
        while self.__running:
            try:
                client, addr = self.__server.accept()
                print("Connected:", addr)

                thread = threading.Thread(
                    target=self.__handle_client,
                    args=(client,),
                    daemon=True
                )
                thread.start()

            except Exception as e:
                print("Accept error:", e)

    def __handle_client(self, client):
        username = None

        while self.__running:
            try:
                msg = json_control.recv_message(client)

                if not msg:
                    break

                msg_type = msg.get("type")

                if msg_type == "join":
                    username = msg.get("username")
                    public_key = msg.get("public_key")

                    with self.__lock:
                        self.__clients[client] = {
                            "username": username,
                            "public_key": public_key
                        }

                    print(f"{username} joined")

                    send_error = False

                    # Send this new client info about all existing clients
                    with self.__lock:
                        for other_client in list(self.__clients.keys()):
                            if other_client != client:
                                try:
                                    json_control.send_message(client, {
                                        "type": "join",
                                        "username": self.__clients[other_client]["username"],
                                        "public_key": self.__clients[other_client]["public_key"]
                                    })
                                except Exception as e:
                                    print(f"Error sending join info: {e}")
                                    send_error = True

                    if send_error:
                        break

                    # Broadcast this new client's info to all other clients
                    with self.__lock:
                        other_clients = [c for c in self.__clients.keys() if c != client]

                    for other_client in other_clients:
                        try:
                            json_control.send_message(other_client, {
                                "type": "join",
                                "username": username,
                                "public_key": public_key
                            })
                        except Exception as e:
                            print(f"Error broadcasting join: {e}")
                            self.__remove_client(other_client)

                elif msg_type == "message":
                    # Rate limiting check
                    allowed, reason = self.__rate_limiter.is_allowed(username or str(id(client)))
                    
                    if not allowed:
                        print(f"[RATE LIMIT] {username}: {reason}")
                        try:
                            json_control.send_message(client, {
                                "type": "error",
                                "message": reason
                            })
                        except:
                            pass
                        continue
                    
                    self.__broadcast(msg, sender=client)

            except Exception as e:
                print("Client error:", e)
                break

        self.__disconnect_client(client)

    def __broadcast(self, message, sender=None):
        with self.__lock:
            clients_to_send = [c for c in self.__clients.keys() if c != sender]

        for client in clients_to_send:
            try:
                json_control.send_message(client, message)
            except Exception as e:
                print(f"Broadcast error: {e}")
                self.__remove_client(client)

    def __disconnect_client(self, client):
        with self.__lock:
            userdata = self.__clients.get(client)

        if userdata:
            username = userdata["username"]
            print(f"{username} disconnected")

            self.__broadcast({
                "type": "leave",
                "username": username
            }, sender=client)

        self.__remove_client(client)

        try:
            client.close()
        except:
            pass

    def __remove_client(self, client):
        with self.__lock:
            if client in self.__clients:
                del self.__clients[client]


if __name__ == "__main__":
    server = ChatServer()
    server.start()
