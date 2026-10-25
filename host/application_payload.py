"""Versioned, deterministic TLS application exchange (LF is included in 1000)."""
APPLICATION_BYTES = 1000
REQUEST = (b'0123456789' * 100)[:APPLICATION_BYTES - 1] + b'\n'
RESPONSE = REQUEST[:-1][::-1] + b'\n'


def receive_request(conn):
    message = bytearray()
    while len(message) < APPLICATION_BYTES:
        block = conn.recv(APPLICATION_BYTES - len(message))
        if not block:
            raise RuntimeError('EOF before complete 1000-byte application request')
        message.extend(block)
    if message != REQUEST:
        raise RuntimeError('Unexpected 1000-byte application request')
