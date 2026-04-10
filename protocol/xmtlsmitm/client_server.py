"""客户端和服务器模块"""
from cryptography.hazmat.primitives import serialization
from .crypto_processor import generate_ec_keypair
import hashlib


class Client:
    def __init__(self, client_data):
        self.curve_id = client_data["curve_id"]
        self.privkey, self.pubkey = generate_ec_keypair(self.curve_id)
        self.encrypted_ticket = client_data["encrypted_ticket"]
        self.key_random = client_data["key_random"]
        self.nonce = client_data["nonce"]
        self.ciphertext = client_data['ciphertext']
        self.raw_public = client_data['public_key']
        self.psk = client_data.get("psk")
        self.out_digest = None

    def get_public_key_bytes(self):
        return self.pubkey.public_bytes(
            encoding=serialization.Encoding.X962,
            format=serialization.PublicFormat.UncompressedPoint
        )

    def encode_clienthello(self):
        curve_id_bytes = self.curve_id.to_bytes(2, 'big')
        public_key_bytes = self.get_public_key_bytes()
        pubkey_len = len(public_key_bytes)
        encrypted_ticket_bytes = self.encrypted_ticket
        key_random_bytes = self.key_random
        nonce_bytes = self.nonce
        ciphertext_bytes = self.ciphertext

        encrypted_ticket_len = len(encrypted_ticket_bytes)
        key_random_len = len(key_random_bytes)
        nonce_len = len(nonce_bytes)
        cipher_len = len(ciphertext_bytes)

        keypair_content_len = 2 + 2 + pubkey_len + 2
        clienthello_content_len = 2 + keypair_content_len + 2 + encrypted_ticket_len + 2 + key_random_len + 2 + nonce_len + 4 + cipher_len
        record_total_len = 4 + 1 + 4 + clienthello_content_len

        encoded_bytes = bytearray()
        encoded_bytes.extend(record_total_len.to_bytes(4, 'big'))
        encoded_bytes.append(0x00)
        encoded_bytes.extend(clienthello_content_len.to_bytes(4, 'big'))
        encoded_bytes.extend(keypair_content_len.to_bytes(2, 'big'))
        encoded_bytes.extend(curve_id_bytes)
        encoded_bytes.extend(pubkey_len.to_bytes(2, 'big'))
        encoded_bytes.extend(public_key_bytes)
        encoded_bytes.extend(b'\x00\x00')
        encoded_bytes.extend(encrypted_ticket_len.to_bytes(2, 'big'))
        encoded_bytes.extend(encrypted_ticket_bytes)
        encoded_bytes.extend(key_random_len.to_bytes(2, 'big'))
        encoded_bytes.extend(key_random_bytes)
        encoded_bytes.extend(nonce_len.to_bytes(2, 'big'))
        encoded_bytes.extend(nonce_bytes)
        encoded_bytes.extend(cipher_len.to_bytes(4, 'big'))
        encoded_bytes.extend(ciphertext_bytes)

        self.out_digest = hashlib.sha256(encoded_bytes).digest()
        return bytes(encoded_bytes)


class Server:
    def __init__(self, server_data, inner_cipher, key_random, psk):
        self.curve_id = server_data["curve_id"]
        self.privkey, self.pubkey = generate_ec_keypair(self.curve_id)
        self.nonce = server_data["nonce"]
        self.outer_cipher = None
        self.inner_cipher = inner_cipher
        self.key_random = key_random
        self.psk = psk

    def get_public_key_bytes(self):
        return self.pubkey.public_bytes(
            encoding=serialization.Encoding.X962,
            format=serialization.PublicFormat.UncompressedPoint
        )

    def encode_serverhello(self):
        curve_id_bytes = self.curve_id.to_bytes(2, 'big')
        public_key_bytes = self.get_public_key_bytes()
        pubkey_len = len(public_key_bytes)
        nonce_bytes = self.nonce
        ciphertext_bytes = self.outer_cipher

        nonce_len = len(nonce_bytes)
        cipher_len = len(ciphertext_bytes)

        keypair_content_len = 2 + 2 + pubkey_len + 2
        serverhello_content_len = 2 + keypair_content_len + 2 + nonce_len + 4 + cipher_len
        record_total_len = 4 + 1 + 4 + serverhello_content_len

        encoded_bytes = bytearray()
        encoded_bytes.extend(record_total_len.to_bytes(4, 'big'))
        encoded_bytes.append(0x01)
        encoded_bytes.extend(serverhello_content_len.to_bytes(4, 'big'))
        encoded_bytes.extend(keypair_content_len.to_bytes(2, 'big'))
        encoded_bytes.extend(curve_id_bytes)
        encoded_bytes.extend(pubkey_len.to_bytes(2, 'big'))
        encoded_bytes.extend(public_key_bytes)
        encoded_bytes.extend(b'\x00\x00')
        encoded_bytes.extend(nonce_len.to_bytes(2, 'big'))
        encoded_bytes.extend(nonce_bytes)
        encoded_bytes.extend(cipher_len.to_bytes(4, 'big'))
        encoded_bytes.extend(ciphertext_bytes)

        return bytes(encoded_bytes)