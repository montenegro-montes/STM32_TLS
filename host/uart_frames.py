"""v3 UART framing shared by the bridge. CRC is error detection, not auth."""
import binascii

HELLO, TIME, ACK, DATA = 1, 2, 3, 4
MAX_PAYLOAD = 520
MAX_FRAME = MAX_PAYLOAD + 6


def encode(kind, payload):
    if len(payload) > MAX_PAYLOAD:
        raise ValueError('UART payload too large')
    body = bytes((3, kind)) + len(payload).to_bytes(2, 'big') + payload
    body += binascii.crc_hqx(body, 0xffff).to_bytes(2, 'big')
    out = bytearray(b'\x7e')
    for value in body:
        if value in (0x7e, 0x7d):
            out.extend((0x7d, value ^ 0x20))
        else:
            out.append(value)
    out.append(0x7e)
    return bytes(out)


class Decoder:
    def __init__(self):
        self.buffer = bytearray()
        self.started = self.escape = self.drop = False
        self.errors = 0

    def feed(self, data):
        frames = []
        for value in data:
            if value == 0x7e:
                if self.started and self.buffer:
                    body = bytes(self.buffer)
                    length = int.from_bytes(body[2:4], 'big') if len(body) >= 4 else -1
                    valid = (not self.drop and not self.escape and len(body) >= 6
                             and body[0] == 3 and 0 <= length <= MAX_PAYLOAD
                             and len(body) == length + 6
                             and binascii.crc_hqx(body[:-2], 0xffff)
                             == int.from_bytes(body[-2:], 'big'))
                    if valid:
                        frames.append((body[1], body[4:-2]))
                    else:
                        self.errors += 1
                self.buffer.clear()
                self.started = True
                self.escape = self.drop = False
                continue
            if not self.started or self.drop:
                continue
            if self.escape:
                value ^= 0x20
                self.escape = False
            elif value == 0x7d:
                self.escape = True
                continue
            if len(self.buffer) >= MAX_FRAME:
                self.drop = True
                continue
            self.buffer.append(value)
        return frames
