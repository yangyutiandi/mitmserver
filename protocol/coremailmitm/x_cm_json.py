import sqlite3
import os

class CipherPlainMappingDB:
    def __init__(self, db_path=None):
        """
        初始化数据库连接。
        :param db_path: 数据库文件路径，默认为内存数据库
        """
        if db_path is None:
            current_dir = os.path.dirname(os.path.abspath(__file__))
            db_path = os.path.join(current_dir, "cipher_mapping.db")
        self.db_path = db_path
        self.conn = sqlite3.connect(db_path)
        self.cursor = self.conn.cursor()
        self._create_table()

    def _create_table(self):
        """创建映射表"""
        self.cursor.execute("""
            CREATE TABLE IF NOT EXISTS mapping (
                cipher_hex TEXT PRIMARY KEY,
                plain_bytes BLOB NOT NULL
            )
        """)
        self.conn.commit()

    def insert_mapping(self, cipher_hex, plain_bytes):
        """
        插入一条映射。
        :param cipher_hex: 密文分组的十六进制字符串
        :param plain_bytes: 对应的明文分组（bytes）
        """
        self.cursor.execute(
            "INSERT OR REPLACE INTO mapping (cipher_hex, plain_bytes) VALUES (?, ?)",
            (cipher_hex, plain_bytes)
        )
        self.conn.commit()

    def query_plain(self, cipher_hex):
        """
        根据密文十六进制串查询明文。
        :param cipher_hex: 密文十六进制串
        :return: 明文分组（bytes），若不存在返回 None
        """
        self.cursor.execute("SELECT plain_bytes FROM mapping WHERE cipher_hex = ?", (cipher_hex,))
        row = self.cursor.fetchone()
        return row[0] if row else None

    def close(self):
        """关闭数据库连接"""
        self.conn.close()

def build_mapping_from_bytes(plain_bytes, cipher_bytes, cipher_bytes_1, db):
    """
    将明文和密文按 64 位分组，建立映射并存入数据库。
    :param plain_bytes: 明文串（bytes）
    :param cipher_bytes: 密文串（bytes）
    :param db: CipherPlainMappingDB 实例
    """
    block_size = 8  # 64 bit = 8 bytes
    if len(cipher_bytes) % block_size != 0:
        raise ValueError(f"密文长度必须是 {block_size} 的倍数")

    if len(plain_bytes) < len(cipher_bytes)-block_size:
        raise ValueError("明文长度过少")

    num_blocks = len(cipher_bytes) // block_size
    for i in range(num_blocks):
        start = i * block_size
        plain_block = plain_bytes[start:start+block_size]
        cipher_block = cipher_bytes[start:start+block_size]
        cipher_block_1 = cipher_bytes_1[start:start+block_size]
        if cipher_block_1 == cipher_block:
            cipher_hex = cipher_block.hex()  # 十六进制字符串
            try_fetch = db.query_plain(cipher_hex)
            if try_fetch:
                if try_fetch != plain_block:
                    ValueError(f"{cipher_hex} -> {plain_block}/ {try_fetch}冲突")
            else:
                db.insert_mapping(cipher_hex, plain_block)

def try_to_decrypt(cipher_bytes, db):
    block_size = 8  # 64 bit = 8 bytes
    if len(cipher_bytes) % block_size != 0:
        raise ValueError(f"密文长度必须是 {block_size} 的倍数")
    relist = []
    flag = True
    re = b''
    num_blocks = len(cipher_bytes) // block_size
    for i in range(num_blocks):
        start = i * block_size
        cipher_block = cipher_bytes[start:start + block_size]
        cipher_hex = cipher_block.hex()  # 十六进制字符串
        try_fetch = db.query_plain(cipher_hex)
        if try_fetch:
            nflag = True
        else:
            nflag = False
            try_fetch = cipher_block

        if nflag == flag:
            re += try_fetch
        else:
            relist.append(re)
            re = try_fetch
            flag = not flag

    relist.append(re)
    return relist