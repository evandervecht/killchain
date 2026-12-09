import os
import socket

SOCK_PATH = "/tmp/agent.sock"

if os.path.exists(SOCK_PATH):
    os.unlink(SOCK_PATH)
server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
server.bind(SOCK_PATH)
os.chmod(SOCK_PATH, 0o777)
server.listen(1)
