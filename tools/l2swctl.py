#!/usr/bin/env python3
"""Query a running l2swd over its control socket.

    tools/l2swctl.py /run/l2sw/sw1.sock {fdb|info|ports|stp|flush}
"""
import socket
import sys

if len(sys.argv) != 3:
    sys.exit(__doc__)
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.connect(sys.argv[1])
s.sendall(sys.argv[2].encode() + b"\n")
while chunk := s.recv(65536):
    sys.stdout.write(chunk.decode())
