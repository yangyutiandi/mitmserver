"""协议解析模块"""

class ProtocolParser:
    def __init__(self, hex_string=None, byte_string=None):
        if hex_string:
            self.hex_string = hex_string.replace('\n', '').replace(' ', '').replace('\t', '')
            self.data = bytes.fromhex(self.hex_string)
        else:
            self.data = byte_string
        self.pos = 0
        self.parsed_data = {}

    def read_bytes(self, n):
        if self.pos + n > len(self.data):
            raise ValueError(f"试图读取{n}字节，但只有{len(self.data) - self.pos}字节可用")
        result = self.data[self.pos:self.pos + n]
        self.pos += n
        return result

    def read_int(self, n):
        return int.from_bytes(self.read_bytes(n), 'big')

    def parse(self):
        record_total_len = self.read_int(4)
        self.parsed_data['record_total_len'] = record_total_len
        self.parsed_data['record_len'] = record_total_len - 4

        direction = self.read_int(1)
        self.parsed_data['direction'] = direction
        self.parsed_data['message_type'] = 'ClientHello' if direction == 0 else 'ServerHello'

        hello_len = self.read_int(4)
        self.parsed_data['hello_len'] = hello_len

        keypair_len = self.read_int(2)
        self.parsed_data['keypair_len'] = keypair_len

        curve_id = self.read_int(2)
        self.parsed_data['curve_id'] = curve_id

        pubkey_len = self.read_int(2)
        self.parsed_data['pubkey_len'] = pubkey_len

        public_key_bytes = self.read_bytes(pubkey_len)
        self.parsed_data['public_key'] = public_key_bytes

        privkey_len = self.read_int(2)
        self.parsed_data['privkey_len'] = privkey_len
        private_key_bytes = self.read_bytes(privkey_len)
        self.parsed_data['private_key'] = private_key_bytes

        if direction == 0:
            return self._parse_clienthello()
        else:
            return self._parse_serverhello()

    def _parse_clienthello(self):
        encrypted_ticket_len = self.read_int(2)
        self.parsed_data['encrypted_ticket_len'] = encrypted_ticket_len
        encrypted_ticket = self.read_bytes(encrypted_ticket_len)
        self.parsed_data['encrypted_ticket'] = encrypted_ticket

        key_random_len = self.read_int(2)
        self.parsed_data['key_random_len'] = key_random_len
        key_random = self.read_bytes(key_random_len)
        self.parsed_data['key_random'] = key_random

        nonce_len = self.read_int(2)
        self.parsed_data['nonce_len'] = nonce_len
        nonce = self.read_bytes(nonce_len)
        self.parsed_data['nonce'] = nonce

        cipher_len = self.read_int(4)
        self.parsed_data['cipher_len'] = cipher_len
        ciphertext = self.read_bytes(cipher_len)
        self.parsed_data['ciphertext'] = ciphertext

        return self.parsed_data

    def _parse_serverhello(self):
        nonce_len = self.read_int(2)
        self.parsed_data['nonce_len'] = nonce_len
        nonce = self.read_bytes(nonce_len)
        self.parsed_data['nonce'] = nonce

        cipher_len = self.read_int(4)
        self.parsed_data['cipher_len'] = cipher_len
        ciphertext = self.read_bytes(cipher_len)
        self.parsed_data['ciphertext'] = ciphertext

        return self.parsed_data

    def parse_ticket(self):
        nonce_len = self.read_int(2)
        self.parsed_data['nonce_len'] = nonce_len
        nonce = self.read_bytes(nonce_len)
        self.parsed_data['nonce'] = nonce

        aad_len = self.read_int(2)
        self.parsed_data['aad_len'] = aad_len
        aad = self.read_bytes(aad_len)
        self.parsed_data['aad'] = aad

        key_len = self.read_int(2)
        self.parsed_data['key_len'] = key_len
        key = self.read_bytes(key_len)
        self.parsed_data['key'] = key

        return self.parsed_data

    def parse_psk(self):
        info = self.read_int(4)
        self.parsed_data['info'] = info

        key_len = self.read_int(2)
        self.parsed_data['key_len'] = key_len
        key = self.read_bytes(key_len)
        self.parsed_data['key'] = key

        return self.parsed_data