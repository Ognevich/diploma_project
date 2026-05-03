import json
import config 

_buffers = {}

def send_message(sock, data):
    """
    Send a JSON message through the socket

    param: sock - socket to send through
    param: data - dict to send as JSON
    """
    json_data = json.dumps(data) + "\n"
    sock.sendall(json_data.encode())


def recv_message(sock):
    """
    Receive a JSON message from the socket.
    Handles complete messages by reading until newline.
    """
    global _buffers
    
    sock_id = id(sock)
    if sock_id not in _buffers:
        _buffers[sock_id] = b""
    
    while True:
        if b"\n" in _buffers[sock_id]:
            line, _buffers[sock_id] = _buffers[sock_id].split(b"\n", 1)
            try:
                return json.loads(line.decode().strip())
            except json.JSONDecodeError:
                continue
        
        chunk = sock.recv(config.DEF_MSG_SIZE)
        
        if not chunk:
            cleanup_buffer(sock)
            return None
        
        _buffers[sock_id] += chunk


def cleanup_buffer(sock):
    """Clean up buffer for closed socket"""
    sock_id = id(sock)
    if sock_id in _buffers:
        del _buffers[sock_id]