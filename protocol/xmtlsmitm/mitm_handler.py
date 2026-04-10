"""中间人处理模块"""
from cryptography.hazmat.primitives.asymmetric import ec
import hashlib
from .protocol_parser import ProtocolParser
from .crypto_processor import CryptoProcessor
from .client_server import Client, Server

def clienthello_decrypt(client_data, ticket_data):
    crypto = CryptoProcessor()

    try:
        psk_byte = crypto.aes_gcm_decrypt(
            ticket_data["key"],
            client_data["encrypted_ticket"],
            ticket_data["nonce"],
            ticket_data["aad"]
        )

        if not psk_byte:
            return None

        psk_parser = ProtocolParser(byte_string=psk_byte)
        psk_data = psk_parser.parse_psk()
        aes_gcm_psk = psk_data["key"]
        client_data["psk"] = aes_gcm_psk

        aes_key = crypto.hkdf_derive_key(
            aes_gcm_psk,
            info=client_data["key_random"],
            key_length=16
        )

        plaintext = crypto.aes_gcm_decrypt(
            aes_key,
            client_data['ciphertext'],
            client_data['nonce'],
            b""
        )

        if plaintext:
            return plaintext
        else:
            print("解密失败")
            return None

    except Exception as e:
        print(f"ClientHello解密错误: {e}")
        return None

def clienthello_encrypt(client_data, plain):
    crypto = CryptoProcessor()

    aes_gcm_psk = client_data["psk"]
    aes_key = crypto.hkdf_derive_key(
        aes_gcm_psk,
        info=client_data["key_random"],
        key_length=16
    )
    ciphertext = crypto.aes_gcm_encrypt(aes_key, plain, client_data["nonce"], b"")
    client_data['ciphertext'] = ciphertext

def serverhello_decrypt_1(server_data, client):
    crypto = CryptoProcessor()

    try:
        curve = ec.SECP256R1()
        shared_secret = client.privkey.exchange(
            ec.ECDH(),
            ec.EllipticCurvePublicKey.from_encoded_point(curve, server_data["public_key"])
        )
        aes_gcm_psk = hashlib.sha256(shared_secret).digest()

        aes_key = crypto.hkdf_derive_key(
            aes_gcm_psk,
            info=client.out_digest,
            key_length=16
        )

        inner_cipher = crypto.aes_gcm_decrypt(
            aes_key,
            server_data['ciphertext'],
            server_data['nonce'],
            b""
        )

        if inner_cipher:
            return Server(server_data, inner_cipher, client.out_digest, client.psk)
        else:
            print("解密失败")
            return None

    except Exception as e:
        print(f"ServerHello解密错误: {e}")
        return None


def serverhello_decrypt_2(server):
    crypto = CryptoProcessor()

    try:
        aes_key = crypto.hkdf_derive_key(
            server.psk,
            info=server.key_random,
            key_length=16
        )

        plaintext = crypto.aes_gcm_decrypt(
            aes_key,
            server.inner_cipher,
            server.nonce,
            b""
        )

        if plaintext:
            return plaintext
        else:
            print("解密失败")
            return None

    except Exception as e:
        print(f"内层解密错误: {e}")
        return None


def serverhello_encrypt(server, client):
    crypto = CryptoProcessor()

    try:
        curve = ec.SECP256R1()
        shared_secret = server.privkey.exchange(
            ec.ECDH(),
            ec.EllipticCurvePublicKey.from_encoded_point(curve, client.raw_public)
        )
        aes_gcm_psk = hashlib.sha256(shared_secret).digest()

        aes_key = crypto.hkdf_derive_key(
            aes_gcm_psk,
            info=client.out_digest,
            key_length=16
        )

        server.outer_cipher = crypto.aes_gcm_encrypt(
            aes_key,
            server.inner_cipher,
            server.nonce,
            b""
        )

    except Exception as e:
        print(f"ServerHello加密错误: {e}")
