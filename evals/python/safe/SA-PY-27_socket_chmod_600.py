import os
import socket

RUNTIME_DIR = os.path.join(os.environ["XDG_RUNTIME_DIR"], "agent")
os.makedirs(RUNTIME_DIR, mode=0o700, exist_ok=True)
SOCK_PATH = os.path.join(RUNTIME_DIR, "agent.sock")

if os.path.exists(SOCK_PATH):
    os.unlink(SOCK_PATH)
server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
server.bind(SOCK_PATH)
os.chmod(SOCK_PATH, 0o600)
server.listen(1)
