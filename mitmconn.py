import hashlib
import os
from datetime import datetime

from ssl_util import save_certificate_chain


def indent_text(text, indent=4, indent_char=' '):
    """
    为多行文本的每一行添加缩进

    Args:
        text: 原始文本
        indent: 缩进空格数
        indent_char: 缩进字符（默认为空格）

    Returns:
        添加缩进后的文本
    """
    indent_str = indent_char * indent
    lines = text.splitlines(True)  # True 参数保留换行符
    indented_lines = [indent_str + line for line in lines]
    return ''.join(indented_lines)


def split_bytes_at_printable_boundary(data):
    """
    自动检测ASCII和二进制数据的分界点
    """
    if not data:
        return "", ""

    # 找到第一个非可打印字符的位置
    for i, byte in enumerate(data):
        # ASCII可打印字符范围：32-126，加上换行(10)、回车(13)、制表符(9)
        if not (32 <= byte <= 126 or byte in [9, 10, 13]):
            split_index = i
            break
    else:
        # 所有字节都是可打印的
        split_index = len(data)

    return data[:split_index].decode('utf-8', errors='backslashreplace'), data[split_index:].hex()

def show_flat_data(info, conn_id, response):
    # 打印接收到的数据
    # print(f"[{datetime.now()}, {conn_id}] 来自 {client_ip}:{client_port} 的数据:")
    print(f" {conn_id} {info}数据非HTTP ({len(response)} 字节): {response.hex()}")
    # # 尝试解码为文本
    # text_data = bytes_to_mixed_repr(data)
    # print(f" {conn_id} 数据:")
    # print(indent_text(text_data))
    text_data, hex_data = split_bytes_at_printable_boundary(response)
    print(f" {conn_id} 数据:")
    print(indent_text(text_data))
    print(" " * 4 + hex_data)

def show_body(body_raw):
    # text_data, hex_data = split_bytes_at_printable_boundary(body_raw)
    # if text_data:
    #     print(indent_text(text_data))
    # if hex_data:
    #     print(" " * 4 + hex_data)
    print(" " * 4 + body_raw.hex())


class ConnLog:
    def __init__(self, filename):
        self.file = open(filename, 'w')

    def log(self, msg):
        self.file.write(msg+'\n')
        self.file.flush()
        # print(msg)

    def close(self):
        self.file.close()

class StringBuff:
    def __init__(self):
        self.buffer = []
    def log(self, msg):
        self.buffer.append(msg)
    def get(self):
        return "\n".join(self.buffer)

class MitmConn:
    def __init__(self, conn_id, sip, sport, dip, dport, sni=None, is_ssl=False, app_name = None, test_method = "app"):
        self.connlog = None
        self.filename = None
        self.conn_id = conn_id
        self.sip = sip
        self.sport = sport
        self.dip = dip
        self.dport = dport
        self.hostname = dip
        self.is_ssl = is_ssl
        self.protocol = None
        self.fullchain = None
        self.altcert = None
        self.altkey = None

        if app_name:
            self.base = f"./{test_method}log/{app_name}"
        else:
            self.base = "./log"

        if sni:
            self.hostname = sni
        self.path = f"{self.base}/{self.hostname}"

    def get_raw_cert_chain_path(self):  # 考虑不同port的证书
        return self.path+f"/raw_cert_chain_{self.dport}.pem"

    def get_alt_cert_chain_path(self):
        return self.path+f"/alt_cert_chain_{self.dport}.pem"

    def get_alt_key_path(self):
        return self.path+f"/alt_key_{self.dport}.pem"

    def start(self):
        os.makedirs(self.path, exist_ok=True)
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        self.filename = f"{self.path}/{self.dport}_{timestamp}_{self.get_connection_hash()}.txt"

        self.connlog = ConnLog(self.filename)
        self.connlog.log(f"[{datetime.now()}] 建立连接 {self.sip}:{self.sport} -> {self.dip}:{self.dport}")
        if self.fullchain:
            save_certificate_chain(self.fullchain, self.get_raw_cert_chain_path())
        if self.altcert:
            save_certificate_chain([self.altcert], self.get_alt_cert_chain_path(), self.altkey, self.get_alt_key_path())

    def p_start(self):
        self.connlog = StringBuff()
        self.connlog.log(f"[{datetime.now()}] 建立连接 {self.sip}:{self.sport} -> {self.dip}:{self.dport}")
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        self.filename = f"{self.path}/{self.dport}_{timestamp}_{self.get_connection_hash()}.txt"

    def p_close(self):
        log_str = self.connlog.get()
        os.makedirs(self.path, exist_ok=True)
        self.connlog = ConnLog(self.filename)
        self.connlog.log(log_str)
        self.connlog.close()

    def s_start(self):
        log_str = self.connlog.get()
        os.makedirs(self.path, exist_ok=True)
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        self.filename = f"{self.path}/{self.dport}_s_{timestamp}_{self.get_connection_hash()}.txt"

        self.is_ssl = True
        self.connlog = ConnLog(self.filename)
        self.connlog.log(log_str)
        self.connlog.log(f"[{datetime.now()}] 升级STARTTLS连接 {self.sip}:{self.sport} -> {self.dip}:{self.dport}")
        if self.fullchain:
            save_certificate_chain(self.fullchain, self.get_raw_cert_chain_path())
        if self.altcert:
            save_certificate_chain([self.altcert], self.get_alt_cert_chain_path(), self.altkey, self.get_alt_key_path())

    def get_connection_hash(self, hash_length=8):
        connection_str = f"{self.sip}:{self.sport}:{self.dip}:{self.dport}"
        # 计算MD5哈希
        md5_hash = hashlib.md5(connection_str.encode('utf-8')).hexdigest()
        # 截取指定长度
        return md5_hash[:hash_length]

    def log_record(self, data, intent = True):
        if intent:
            self.connlog.log(indent_text(data))
        else:
            self.connlog.log(data)

    def conn_update(self, hostname):
        self.hostname = hostname
        self.path = f"{self.base}/{self.hostname}"

    def close(self):
        self.connlog.close()
