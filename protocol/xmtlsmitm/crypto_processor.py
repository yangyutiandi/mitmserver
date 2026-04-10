"""加密解密模块"""
from cryptography.exceptions import InvalidTag, InvalidKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.kdf.hkdf import HKDFExpand


def generate_ec_keypair(curve_nid=0x019f):
    if curve_nid == 0x019f:
        curve = ec.SECP256R1()
    else:
        curve = ec.SECP256R1()

    private_key = ec.generate_private_key(curve)
    public_key = private_key.public_key()
    return private_key, public_key


class CryptoProcessor:
    def __init__(self):
        pass

    def hkdf_derive_key(self, shared_secret, info=b"", key_length=32):
        # 使用HKDF派生密钥
        hkdf = HKDFExpand(
            algorithm=hashes.SHA256(),
            length=key_length,
            info=info,
        )

        derived_key = hkdf.derive(shared_secret)
        return derived_key

    def aes_gcm_decrypt(self, derived_key, ciphertext, nonce, associated_data=b""):
        try:
            aesgcm = AESGCM(derived_key)
            plaintext = aesgcm.decrypt(nonce, ciphertext, associated_data)
            return plaintext
        except InvalidTag:
            print(f"解密失败: Tag无效")
            return None
        except InvalidKey:
            print(f"解密失败: Key无效")
            return None
        except Exception as e:
            print(f"解密失败: {e}")
            return None

    def aes_gcm_encrypt(self, derived_key, plaintext, nonce, associated_data=b""):
        try:
            aesgcm = AESGCM(derived_key)
            ciphertext = aesgcm.encrypt(nonce, plaintext, associated_data)
            return ciphertext
        except InvalidTag:
            print(f"解密失败: Tag无效")
            return None
        except InvalidKey:
            print(f"解密失败: Key无效")
            return None
        except Exception as e:
            print(f"解密失败: {e}")
            return None