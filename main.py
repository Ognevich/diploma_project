import sys


def main():
    if len(sys.argv) < 2:
        print("Usage: python main.py [server|client]")
        sys.exit(1)

    mode = sys.argv[1].lower()

    if mode == "server":
        from server import ChatServer
        server = ChatServer()
        server.start()
    elif mode == "client":
        from client import ChatClient
        client = ChatClient()
        client.start()
    else:
        print("Unknown mode. Use 'server' or 'client'")
        sys.exit(1)


if __name__ == "__main__":
    main()
