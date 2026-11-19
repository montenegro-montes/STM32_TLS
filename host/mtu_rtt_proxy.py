"""Byte-transparent one-connection-at-a-time TCP relay for the network lab."""
import argparse
import select
import socket


def address(value):
    host, port = value.rsplit(':', 1)
    return host, int(port)


def relay(client, upstream):
    sockets = (client, upstream)
    for sock in sockets:
        sock.setblocking(False)
    pending = {client: bytearray(), upstream: bytearray()}
    reading = set(sockets)
    while reading or any(pending.values()):
        readable, writable, _ = select.select(list(reading),
            [sock for sock in sockets if pending[sock]], [], 1)
        for sock in readable:
            data = sock.recv(65536)
            other = upstream if sock is client else client
            if data:
                pending[other].extend(data)
            else:
                reading.remove(sock)
                if not pending[other]:
                    other.shutdown(socket.SHUT_WR)
        for sock in writable:
            sent = sock.send(pending[sock])
            del pending[sock][:sent]
            other = upstream if sock is client else client
            if other not in reading and not pending[sock]:
                sock.shutdown(socket.SHUT_WR)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--listen', required=True)
    parser.add_argument('--upstream', required=True)
    args = parser.parse_args()
    with socket.socket() as listener:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind(address(args.listen))
        listener.listen(8)
        while True:
            client, _ = listener.accept()
            with client:
                with socket.create_connection(address(args.upstream), timeout=10) as upstream:
                    relay(client, upstream)


if __name__ == '__main__':
    main()
