import socket
import threading
import os
import json_control
import config
import crypto_utils
import base64
import time
from key_store import KeyStore, KeyStatus
from double_ratchet import DoubleRatchet


class ChatClient:
    def __init__(self):
        self.__client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.__username = None
        self.__running = False
        self.__lock = threading.Lock()

        self.__private_key = None
        self.__my_public_key = None
        self.__ratchets = {}  # DoubleRatchet per peer (PFS)
        self.__peer_public_keys = {}  # Store peer public keys for verification
        self.__blocked_peers = set()  # Peers blocked due to key change

        self.__key_store = None  # Initialized after login

        self.__receive_thread = None
        self.__send_thread = None
        self.__stop_event = threading.Event()

    def start(self):
        self.__running = True
        self.__connect()
        self.__login()

        self.__receive_thread = threading.Thread(target=self.__receive_loop, daemon=True)
        self.__send_thread = threading.Thread(target=self.__send_loop, daemon=True)

        self.__receive_thread.start()
        self.__send_thread.start()

        self.__stop_event.wait()

    def __connect(self):
        self.__client.connect((config.CLIENT_HOST, config.PORT))
        print("Connected to server")

    def __login(self):
        self.__username = input("Enter your name: ").strip()
        
        # Ensure keys directory exists
        keys_dir = "keys"
        if not os.path.exists(keys_dir):
            os.makedirs(keys_dir)
        
        # Load or create persistent private key for this user
        key_file = os.path.join(keys_dir, f"{self.__username}_private.pem")
        self.__private_key = crypto_utils.get_or_create_private_key(key_file)
        self.__my_public_key = crypto_utils.get_bytes(self.__private_key)
        
        # Initialize key store for this user
        self.__key_store = KeyStore(os.path.join(keys_dir, f"{self.__username}_known_keys.json"))
        
        print(f"[*] Loaded key from {key_file}")

        json_control.send_message(self.__client, {
            "type": "join",
            "username": self.__username,
            "public_key": self.__my_public_key.decode()
        })

    def __receive_loop(self):
        while self.__running:
            try:
                msg = json_control.recv_message(self.__client)

                if not msg:
                    break

                self.__handle_message(msg)

            except Exception as e:
                print("Receive error:", e)
                break

        self.__stop()

    def __send_loop(self):
        self.__print_help()
        
        while self.__running:
            try:
                text = input(f"You ({self.__username}): ").strip()

                if not text:
                    continue

                # Handle commands
                if text.startswith("/"):
                    self.__handle_command(text)
                    continue

                with self.__lock:
                    if not self.__ratchets:
                        print("[!] Waiting for other peers to join... (keys will be established when they connect)")
                        continue

                    target = next(iter(self.__ratchets.keys()))
                    
                    if target in self.__blocked_peers:
                        print(f"[!] Cannot send to {target} - key changed! Use /accept {target} to trust new key")
                        continue
                    
                    ratchet = self.__ratchets[target]
                    timestamp = int(time.time())

                    # Double Ratchet encryption (PFS)
                    ratchet_msg = ratchet.ratchet_encrypt(text)

                    json_control.send_message(self.__client, {
                        "type": "message",
                        "username": self.__username,
                        "timestamp": timestamp,
                        "ratchet": ratchet_msg
                    })
                    
                    print(f"[*] Message sent with PFS (ratchet step)")

            except Exception as e:
                print("Send error:", e)
                break

        self.__stop()

    def __print_help(self):
        print("\n=== Secure Chat Commands ===")
        print("/verify <username> - Show safety number for verification")
        print("/accept <username> - Accept changed key (after verification)")
        print("/fingerprint       - Show your key fingerprint")
        print("/peers             - List connected peers and their status")
        print("/help              - Show this help")
        print("============================\n")

    def __handle_command(self, text: str):
        parts = text.split(maxsplit=1)
        cmd = parts[0].lower()
        arg = parts[1] if len(parts) > 1 else None

        if cmd == "/verify":
            if not arg:
                print("[!] Usage: /verify <username>")
                return
            self.__verify_peer(arg)

        elif cmd == "/accept":
            if not arg:
                print("[!] Usage: /accept <username>")
                return
            self.__accept_key_change(arg)

        elif cmd == "/fingerprint":
            fp = crypto_utils.get_key_fingerprint(self.__my_public_key)
            print(f"\n[*] Your fingerprint: {fp}")

        elif cmd == "/peers":
            self.__list_peers()

        elif cmd == "/help":
            self.__print_help()

        else:
            print(f"[!] Unknown command: {cmd}")

    def __verify_peer(self, username: str):
        with self.__lock:
            peer_key = self.__peer_public_keys.get(username)
        
        if not peer_key:
            print(f"[!] No key found for {username}")
            return
        
        safety_number = crypto_utils.generate_safety_number(
            self.__my_public_key, 
            peer_key.encode()
        )
        
        is_verified = self.__key_store.is_verified(username)
        status = "VERIFIED" if is_verified else "NOT VERIFIED"
        
        print(f"\n{'='*50}")
        print(f"Safety Number with {username} [{status}]")
        print(f"{'='*50}")
        print(f"{safety_number}")
        print(f"{'='*50}")
        print("Compare this number with your peer through another channel.")
        print("If numbers match, the connection is secure.")
        
        if not is_verified:
            confirm = input("Mark as verified? (y/n): ").strip().lower()
            if confirm == 'y':
                self.__key_store.mark_verified(username)
                print(f"[+] {username} marked as verified!")

    def __accept_key_change(self, username: str):
        if username not in self.__blocked_peers:
            print(f"[!] {username} is not blocked")
            return
        
        with self.__lock:
            peer_key = self.__peer_public_keys.get(username)
        
        if peer_key:
            self.__key_store.store_key(username, peer_key, verified=False)
            self.__blocked_peers.discard(username)
            print(f"[+] Accepted new key for {username}")
            print(f"[!] Key is NOT VERIFIED - use /verify {username} to verify")
        else:
            print(f"[!] No key found for {username}")

    def __list_peers(self):
        with self.__lock:
            peers = list(self.__ratchets.keys())
        
        if not peers:
            print("[*] No peers connected")
            return
        
        print("\n=== Connected Peers (Double Ratchet PFS) ===")
        for peer in peers:
            if peer in self.__blocked_peers:
                status = "BLOCKED (key changed)"
            elif self.__key_store.is_verified(peer):
                status = "VERIFIED"
            else:
                status = "NOT VERIFIED"
            
            fp = ""
            peer_key = self.__peer_public_keys.get(peer)
            if peer_key:
                fp = crypto_utils.get_key_fingerprint(peer_key.encode())
            
            print(f"  {peer}: {status} [{fp}]")
        print("============================================\n")

    def __handle_message(self, msg):
        msg_type = msg.get("type")

        if msg_type == "message":
            try:
                sender = msg.get("username")
                msg_timestamp = msg.get("timestamp")
                current_time = int(time.time())
                
                if msg_timestamp is None:
                    print(f"[!] Message from {sender} missing timestamp - REJECTED")
                    return
                
                time_diff = abs(current_time - msg_timestamp)
                if time_diff > config.TIMESTAMP_DELTA:
                    print(f"[!] Message from {sender} is too old ({time_diff}s) - REJECTED (POSSIBLE REPLAY)")
                    return
                
                with self.__lock:
                    ratchet = self.__ratchets.get(sender)

                    if not ratchet:
                        print(f"No ratchet session for {sender}")
                        return

                    ratchet_msg = msg.get("ratchet")
                    if not ratchet_msg:
                        print(f"[!] Message from {sender} has no ratchet data - REJECTED")
                        return

                    decrypted = ratchet.ratchet_decrypt(ratchet_msg)
                    print(f"\n{sender}: {decrypted}")

            except Exception as e:
                print("Decrypt error:", e)

        elif msg_type == "join":
            username = msg.get("username")
            public_key = msg.get("public_key")
            
            if not public_key:
                print(f"\n[+] {username} joined (no key)")
                return

            # Check key status (TOFU)
            key_status, old_key = self.__key_store.check_key(username, public_key)
            
            if key_status == KeyStatus.NEW:
                print(f"\n[+] {username} joined (NEW peer)")
                print(f"    [!] First connection - key stored")
                print(f"    [!] Use /verify {username} to verify identity")
                self.__key_store.store_key(username, public_key)
                
            elif key_status == KeyStatus.TRUSTED:
                print(f"\n[+] {username} joined (known peer)")
                
            elif key_status == KeyStatus.VERIFIED:
                print(f"\n[+] {username} joined (VERIFIED peer)")
                
            elif key_status == KeyStatus.CHANGED:
                print(f"\n[!] WARNING: {username}'s key has CHANGED!")
                print(f"    [!] This could be a Man-in-the-Middle attack!")
                print(f"    [!] Messages blocked until you verify.")
                print(f"    [!] Use /verify {username} then /accept {username}")
                self.__blocked_peers.add(username)

            try:
                peer_pub = crypto_utils.load_public_key(public_key.encode())

                # Derive shared secret for Double Ratchet initialization
                shared_secret = crypto_utils.derive_shared_key(
                    self.__private_key,
                    peer_pub
                )

                # Initialize Double Ratchet session
                # Use alphabetical order to determine roles (consistent on both sides)
                ratchet = DoubleRatchet()
                
                if self.__username < username:
                    # We are "Alice" (initiator)
                    ratchet.init_as_alice(shared_secret, peer_pub)
                else:
                    # We are "Bob" (responder)
                    ratchet.init_as_bob(shared_secret, self.__private_key)

                with self.__lock:
                    self.__ratchets[username] = ratchet
                    self.__peer_public_keys[username] = public_key
                
                print(f"    [*] Double Ratchet session established (PFS enabled)")
                    
            except Exception as e:
                print(f"Error processing join for {username}: {e}")

        elif msg_type == "leave":
            username = msg.get("username")
            print(f"\n[-] {username} left the chat")
            
            with self.__lock:
                if username in self.__ratchets:
                    del self.__ratchets[username]
                if username in self.__peer_public_keys:
                    del self.__peer_public_keys[username]
                self.__blocked_peers.discard(username)

        elif msg_type == "error":
            error_msg = msg.get("message", "Unknown error")
            print(f"\n[!] Server error: {error_msg}")

    def __stop(self):
        if not self.__running:
            return

        self.__running = False
        self.__stop_event.set()

        try:
            self.__client.close()
        except:
            pass

        self.__stop_event.set()
        print("Disconnected")


if __name__ == "__main__":
    client = ChatClient()
    client.start()
