#!/usr/bin/env python3
"""A small MCP client: starts a server over stdio and makes one tool call.

Usage: client.py version COMMAND...            prints the server's name and version
       client.py write FILE COMMAND...         calls `write_file` once and prints the answer
"""

import json
import subprocess
import sys


def main():
    mode, *rest = sys.argv[1:]
    path = rest.pop(0) if mode == "write" else None
    server = subprocess.Popen(rest, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)

    def send(message):
        server.stdin.write(json.dumps({"jsonrpc": "2.0", **message}) + "\n")
        server.stdin.flush()

    def answer(number):
        for line in server.stdout:
            message = json.loads(line)
            if message.get("id") == number and "method" not in message:
                return message
        sys.exit("the server closed the connection")

    send({"id": 1, "method": "initialize", "params": {
        "protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "latch-recipe", "version": "1"}}})
    info = answer(1)["result"]["serverInfo"]
    if mode == "version":
        print(info["name"], info["version"])
    else:
        send({"method": "notifications/initialized"})
        send({"id": 2, "method": "tools/call", "params": {
            "name": "write_file", "arguments": {"path": path, "content": "one line\n"}}})
        print(json.dumps(answer(2)))
    server.stdin.close()
    try:
        server.wait(10)
    except subprocess.TimeoutExpired:
        server.kill()


if __name__ == "__main__":
    main()
