def u16(data, offset):
    return int.from_bytes(data[offset : offset + 2], "big")


class TLSContextHandler:
    @classmethod
    def server_hello_group(cls, body) -> int | None:
        if len(body) < 35:
            return None

        # Skip legacy_version, random, session ID, cipher suite, and compression.
        pos = 35 + body[34] + 3
        if pos + 2 > len(body):
            return None

        end = pos + 2 + u16(body, pos)
        if end != len(body):
            return None

        pos += 2
        while pos + 4 <= end:
            kind, size = u16(body, pos), u16(body, pos + 2)
            pos += 4
            if pos + size > end:
                return None

            if kind == 51:  # key_share
                # A HelloRetryRequest carries only a 2-byte group ID.
                # A final ServerHello also carries the length and key share.
                if size >= 4 and u16(body, pos + 2) == size - 4:
                    return u16(body, pos)
                return None

            pos += size

        return None

    @classmethod
    def observe_tls(cls, sock, direction, version, content_type, msg_type, data):
        if content_type != 22 or len(data) < 4:  # Handshake
            return

        body = data[4:]

        if msg_type == 2 and direction == "read":  # ServerHello
            group = cls.server_hello_group(body)
            if group is not None:
                sock._observed_tls_group = group

        elif msg_type == 15 and len(body) >= 4:  # CertificateVerify
            if direction == "read":
                sock._observed_tls_server_sig = u16(body, 0)
            elif direction == "write":
                sock._observed_tls_client_sig = u16(body, 0)
