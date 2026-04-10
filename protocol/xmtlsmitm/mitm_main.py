"""主入口文件"""
from .mitm_handler import *
import json

def format_json(plaintext):
    try:
        json_obj = json.loads(plaintext.decode('utf-8', errors='ignore').strip())
        return json.dumps(json_obj, indent=2, ensure_ascii=False)
    except Exception as e:
        print(f"JSON解析失败: {e}\n {plaintext}")
        return plaintext


class MitmQQxmtls:
    name = "QQxmtls"
    def __init__(self, ticket_hex):
        self.ticket_data = ProtocolParser(ticket_hex).parse_ticket()
        self.client = None

    def process_client(self, clienthello_raw, conn = None):
        """
        尝试将clienthello_raw解析为xmtls报文，并且尝试进行篡改
        Args:
            clienthello_raw: xmtls的请求原文
            conn: 本次协议包所属的连接, 帮助需要连接的应用协议改包
        Returns:
            元祖，(string类型，需要在日志中被记录的数据，bytes类型，经过Mitm修改后需要向服务器发送的数据)
        """
        # 解析ClientHello
        client_parser = ProtocolParser(byte_string=clienthello_raw)
        client_data = client_parser.parse()

        # 解密ClientHello
        client_plaintext = clienthello_decrypt(client_data, self.ticket_data)
        if client_plaintext:
            # 创建Client对象并重新编码
            self.client = Client(client_data)
            encoded_client = self.client.encode_clienthello()
            client_plaintext = format_json(client_plaintext)
        else:
            encoded_client = clienthello_raw

        # 修改请求
        return client_plaintext, encoded_client

    def process_server(self, serverhello_raw, conn = None):
        server_parser = ProtocolParser(byte_string=serverhello_raw)
        server_data = server_parser.parse()
        if not self.client:
            raise ValueError("客户端解密失败，跳过服务器响应")

        server_plaintext = None
        encoded_server = serverhello_raw

        server = serverhello_decrypt_1(server_data, self.client)
        if server:
            server_plaintext = serverhello_decrypt_2(server)
            if server_plaintext:
                serverhello_encrypt(server, self.client)
                encoded_server = server.encode_serverhello()
                server_plaintext = format_json(server_plaintext)

        return server_plaintext, encoded_server