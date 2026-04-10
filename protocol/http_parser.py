"""HTTP解析模块"""
import base64
import binascii
import gzip
from typing import Dict, Optional, Any

from util import bytes_to_str
from .coremailmitm.mitm_main import MitmCoremail
from .xmtlsmitm.mitm_main import MitmQQxmtls


def _encode_chunked_body(data: bytes) -> bytes:
    """将数据编码为chunked格式"""
    if not data:
        return b"0\r\n\r\n"  # 空消息体

    chunks = []
    chunk_size = 4096  # 每个块的大小

    for i in range(0, len(data), chunk_size):
        chunk = data[i:i + chunk_size]
        # 块大小（十六进制）
        size_hex = hex(len(chunk))[2:].encode('ascii')
        chunks.append(size_hex + b"\r\n" + chunk + b"\r\n")

    # 最后一个块（大小为0）
    chunks.append(b"0\r\n\r\n")

    return b"".join(chunks)

def get_header(headers, name: str, default: str = None) -> Optional[str]:
    """获取头部值（不区分大小写）"""
    name_lower = name.lower()
    for key, value in headers.items():
        if key.lower() == name_lower:
            return value
    return default

def set_header(headers, name: str, value: str):
    name_lower = name.lower()
    for key in headers:
        if key.lower() == name_lower:
            headers[key] = value
            return
    headers[name] = value

def del_header(headers, name: str):
    name_lower = name.lower()
    for key in headers.keys():
        if key.lower() == name_lower:
            del headers[key]
            return

def decode_if_base64(data: bytes) -> bytes:
    """
    如果输入的字节串是标准的Base64编码，则解码并返回原始数据；
    否则直接返回输入数据不变。

    参数:
        data: 待判断的字节串

    返回:
        解码后的数据或原数据
    """
    try:
        # 尝试解码（允许自动补全缺失的填充字符）
        decoded = base64.b64decode(data, validate=False)
    except (binascii.Error, TypeError):
        # 解码失败，说明不是有效的Base64
        return data

    # 验证：将解码后的数据重新编码，并与原始数据比较
    # 1. 尝试带填充的标准编码（总是添加填充）
    reencoded = base64.b64encode(decoded)
    if reencoded == data:
        return decoded

    # 2. 尝试不带填充的形式（原始数据可能省略了末尾的 '='）
    if reencoded.rstrip(b'=') == data:
        return decoded

    # 均不匹配，判定为不是Base64（或属于其他变体，如URL-safe Base64）
    return data

class HTTPMessage:
    """HTTP报文对象"""
    def __init__(self, headers, meth, path, proto, request, chunked, header_raw, body_raw, raw_data):
        self.headers: Dict[str, str] = headers.copy()
        self.method: Optional[str] = meth
        self.path: Optional[str] = path
        self.protocol: Optional[str] = proto
        self.is_request: bool = request  # True=请求, False=响应
        self.is_chunked: bool = chunked
        self.header_raw: Optional[bytes] = header_raw
        self.body_raw: bytes = body_raw
        self.raw_data: bytes = raw_data

    def is_body_gzipped(self) -> bool:
        """
        判断body是否为gzip压缩

        判断依据：
        1. Content-Encoding头部包含gzip
        2. body_raw的前两个字节是gzip魔数(0x1f8b)
        """
        # 检查Content-Encoding头部
        content_encoding = get_header(self.headers, 'Content-Encoding', '').lower()
        if 'gzip' in content_encoding:
            return True
        return False

    def get_http_message(self, new_body_raw: bytes) -> bytes:
        """
        根据修改后的body_raw重新构成HTTP报文

        参数:
            new_body_raw: 修改后的消息体数据

        返回:
            重新构成的完整HTTP报文(bytes)
        """
        try:
            if self.is_body_gzipped():
                new_body_raw = gzip.compress(new_body_raw)
        except:
            pass

        # 如果是chunked编码，需要重新编码为chunked格式
        if self.is_chunked:
            return self._build_chunked_message(new_body_raw)
        else:
            return self._build_fixed_length_message(new_body_raw)

    def _build_header(self, new_headers):
        # 构建首行
        if self.is_request:
            first_line = f"{self.method} {self.path} {self.protocol}"
        else:
            # 对于响应，我们需要解析状态码和状态文本
            # 这里简化处理，假设从原始头部中提取
            if self.header_raw:
                try:
                    first_line_bytes = self.header_raw.split(b'\r\n')[0]
                    first_line = first_line_bytes.decode('ascii', errors='ignore')
                except:
                    # 如果解析失败，使用默认值
                    first_line = f"{self.protocol} 200 OK"
            else:
                first_line = f"{self.protocol} 200 OK"

        # 构建头部
        header_lines = [first_line]
        for key, value in new_headers.items():
            header_lines.append(f"{key}: {value}")

        # # 添加Connection头部（如果需要）
        # if 'Connection' not in new_headers:
        #     header_lines.append("Connection: keep-alive")

        # 构建完整头部
        headers_str = "\r\n".join(header_lines) + "\r\n\r\n"
        headers_bytes = headers_str.encode('ascii', errors='ignore')
        # print("syxdbg", "mod_header", headers_bytes)
        return headers_bytes

    def _build_fixed_length_message(self, new_body_raw: bytes) -> bytes:
        """构建固定长度的HTTP报文"""
        # 更新Content-Length头部
        new_headers = self.headers.copy()

        # 如果有消息体，更新Content-Length
        if new_body_raw:
            # 查找Content-Length键（不区分大小写）
            set_header(new_headers, 'Content-Length', str(len(new_body_raw)))

            # content_length = str(len(new_body_raw))
            # content_length_key = None
            # for key in new_headers:
            #     if key.lower() == 'content-length':
            #         content_length_key = key
            #         break
            #
            # if content_length_key:
            #     new_headers[content_length_key] = content_length
            # else:
            #     # 如果没有Content-Length，添加一个
            #     new_headers['Content-Length'] = content_length

        else:
            # 没有消息体，移除Content-Length
            del_header(new_headers, 'Content-Length')

            # content_length_key = None
            # for key in list(new_headers.keys()):
            #     if key.lower() == 'content-length':
            #         content_length_key = key
            #         break
            #
            # if content_length_key:
            #     del new_headers[content_length_key]

        headers_bytes = self._build_header(new_headers)

        # 构建完整报文
        if new_body_raw:
            return headers_bytes + new_body_raw
        else:
            return headers_bytes

    def _build_chunked_message(self, new_body_raw: bytes) -> bytes:
        """构建chunked编码的HTTP报文"""
        new_headers = self.headers.copy()
        # 移除Content-Length头部（如果存在）
        del_header(new_headers, 'Content-Length')

        # content_length_key = None
        # for key in list(new_headers.keys()):
        #     if key.lower() == 'content-length':
        #         content_length_key = key
        #         break
        #
        # if content_length_key:
        #     del new_headers[content_length_key]

        # 确保有Transfer-Encoding头部
        set_header(new_headers, 'Transfer-Encoding', 'chunked')

        # transfer_encoding_key = None
        # for key in new_headers:
        #     if key.lower() == 'transfer-encoding':
        #         transfer_encoding_key = key
        #         break
        #
        # if not transfer_encoding_key:
        #     new_headers['Transfer-Encoding'] = 'chunked'

        headers_bytes = self._build_header(new_headers)
        # 构建chunked编码的消息体
        chunked_body = _encode_chunked_body(new_body_raw)

        # 构建完整报文
        return headers_bytes + chunked_body


class HTTPParser:
    def __init__(self):
        # 解析状态
        self.buffer: bytearray = bytearray()
        self.headers_complete: bool = False
        self.content_length: int = 0
        self.chunked_encoding: bool = False
        self.total_expected: int = 0
        self.header_end_pos: int = 0
        self.chunk_body = []

        # 解析结果
        self.headers: Dict[str, str] = {}
        self.method: Optional[str] = None
        self.path: Optional[str] = None
        self.protocol: Optional[str] = None
        self.is_request = True
        self.header_raw: Optional[bytes] = None
        self.body_raw: Optional[bytes] = None
        self.raw_data: Optional[bytes] = None

        # chunked编码状态
        self._chunk_state = {
            'parsing_chunk_size': True,
            'current_chunk_size': 0,
            'trailer_received': False,
            'chunk_end': 0,
        }

    @staticmethod
    def is_http1_format(data: bytes) -> bool:
        """检查数据是否是HTTP格式"""
        if len(data) < 8:
            return False

        try:
            text_start = data[:100].decode('ascii', errors='ignore')
            http_methods = ['GET ', 'POST ', 'PUT ', 'DELETE ', 'HEAD ',
                            'OPTIONS ', 'PATCH ', 'CONNECT ', 'TRACE ']

            for method in http_methods:
                if text_start.startswith(method):
                    return True

            return text_start.startswith('HTTP/')
        except:
            return False

    def is_body_gzipped(self) -> bool:
        """
        判断body是否为gzip压缩

        判断依据：
        1. Content-Encoding头部包含gzip
        2. body_raw的前两个字节是gzip魔数(0x1f8b)
        """
        # 检查Content-Encoding头部
        content_encoding = get_header(self.headers, 'Content-Encoding', '').lower()
        if 'gzip' in content_encoding:
            return True

        # 检查body_raw的前两个字节是否是gzip魔数
        if self.body_raw and len(self.body_raw) >= 2:
            if self.body_raw[:2] == b'\x1f\x8b':
                return True

        return False

    def decompress_gzip_body(self) -> Optional[bytes]:
        """
        解压gzip压缩的body

        返回:
            解压后的数据，如果解压失败返回None
        """
        if not self.body_raw:
            return None

        # 首先检查是否为gzip
        if not self.is_body_gzipped():
            # 不是gzip，直接返回原数据
            return None

        # 使用gzip模块解压
        try:
            decompressed = gzip.decompress(self.body_raw)
            return decompressed
        except:
            return  None


    def save_header(self):
        """重置解析器状态，准备解析新的报文"""
        self.headers_complete = False
        self.content_length = 0
        self.total_expected = 0
        self.header_end_pos = 0
        self._chunk_state = {
            'parsing_chunk_size': True,
            'current_chunk_size': 0,
            'trailer_received': False,
            'chunk_end': 0,
        }
        self.chunk_body = []

        decomp = None
        if self.body_raw and self.is_body_gzipped():
            decomp = self.decompress_gzip_body()

        if decomp:
            self.body_raw = decomp
        http_message = HTTPMessage(self.headers, self.method, self.path, self.protocol,
                    self.is_request, self.chunked_encoding, self.header_raw, self.body_raw, self.raw_data)

        # http_message.decomp = decomp

        self.headers.clear()
        self.method = None
        self.path = None
        self.protocol = None
        self.is_request = True
        self.chunked_encoding = False
        self.header_raw = None
        self.body_raw = None
        self.raw_data = None

        return http_message

    def _parse_headers(self) -> bool:
        """解析HTTP头部，返回是否解析完成"""
        # 查找头部结束标记
        header_end = self.buffer.find(b'\r\n\r\n')
        if header_end == -1:
            # 也尝试查找 \n\n（有些非标准实现）
            header_end = self.buffer.find(b'\n\n')
            if header_end == -1:
                return False
            header_end += 1  # 包含一个换行

        self.header_end_pos = header_end
        self.header_raw = bytes(self.buffer[:header_end])

        try:
            header_str = self.header_raw.decode('ascii', errors='ignore')
            lines = header_str.split('\n')

            # 解析首行
            if lines:
                first_line = lines[0].strip()
                if '\r' in first_line:
                    first_line = first_line.replace('\r', '')

                parts = first_line.split(' ', 2)
                if len(parts) >= 3:
                    self.method = parts[0]
                    self.path = parts[1]
                    self.protocol = parts[2]
                    self.is_request = True

                # 检查是否是响应
                if first_line.startswith('HTTP/'):
                    # 是响应，清空请求相关字段
                    self.method = None
                    self.path = None
                    self.is_request = False
                    # 设置协议版本
                    self.protocol = parts[0]

            # 解析头部字段
            for line in lines[1:]:
                line = line.strip()
                if line and ':' in line:
                    parts = line.split(':', 1)
                    if len(parts) == 2:
                        key = parts[0].strip()
                        value = parts[1].strip()
                        self.headers[key] = value


            # 解析Content-Length
            content_length = get_header(self.headers, 'Content-Length')
            # content_length = None
            # for key, value in self.headers.items():
            #     if key.lower() == 'content-length':
            #         content_length = value
            #         break

            if content_length and content_length.isdigit():
                self.content_length = int(content_length)
                # 计算期望总长度
                self.total_expected = header_end + 4 + self.content_length

            # 检查是否为chunked编码
            transfer_encoding = get_header(self.headers, 'Transfer-Encoding')
            # transfer_encoding = None
            # for key, value in self.headers.items():
            #     if key.lower() == 'transfer-encoding':
            #         transfer_encoding = value.lower()
            #         break

            if transfer_encoding and 'chunked' in transfer_encoding:
                self.chunked_encoding = True

            self.headers_complete = True
            return True

        except Exception as e:
            # 解析失败，假设头部已完整但无消息体
            self.headers_complete = True
            self.total_expected = header_end + 4
            return True

    def _check_chunked_complete(self) -> bool:
        """检查chunked编码的报文是否完整"""
        buffer = self.buffer
        header_end = self.header_end_pos

        if self._chunk_state["chunk_end"] == 0:
            self._chunk_state["chunk_end"] = header_end + 4
        # 跳过头部
        i = self._chunk_state["chunk_end"]

        while i < len(buffer):
            if self._chunk_state['parsing_chunk_size']:
                # 查找块大小行结束
                chunk_size_end = buffer.find(b'\r\n', i)
                if chunk_size_end == -1:
                    break  # 块大小行还不完整

                # 解析块大小
                chunk_size_line = buffer[i:chunk_size_end]
                try:
                    # 处理可能的分块扩展
                    if b';' in chunk_size_line:
                        chunk_size_str = chunk_size_line.split(b';')[0].strip()
                    else:
                        chunk_size_str = chunk_size_line.strip()

                    current_chunk_size = int(chunk_size_str, 16)
                    self._chunk_state['current_chunk_size'] = current_chunk_size
                    self._chunk_state['parsing_chunk_size'] = False

                    if current_chunk_size == 0:
                        # 最后一个块
                        self._chunk_state['trailer_received'] = True

                    i = chunk_size_end + 2  # 跳过 \r\n
                except ValueError as e:
                    print("syxdbg", "value error", e)
                    print("syxdbg", self.headers)
                    return False

            else:
                # 接收块数据
                chunk_size = self._chunk_state['current_chunk_size']

                if self._chunk_state['trailer_received']:
                    chunk_buff_end = buffer.find(b'\r\n', i)
                    if chunk_buff_end == -1:
                        break # 块大小行还不完整
                    self._chunk_state["chunk_end"] = chunk_buff_end + 2
                    return True

                if len(buffer) < chunk_size + i + 2:
                    break

                chunk_data = buffer[i:i + chunk_size]
                i += chunk_size
                if buffer[i: i+2] != b'\r\n':
                    print("syxdbg chunck content error", chunk_size, buffer[i:i + 2])
                    print("syxdbg", self.headers)

                i +=  2  # 进入下一个块
                self.chunk_body.append(chunk_data)
                self._chunk_state['parsing_chunk_size'] = True
                self._chunk_state['current_chunk_size'] = 0

        self._chunk_state["chunk_end"] = i
        return False

    def _extract_chunked_body(self):
        return b''.join(self.chunk_body)

    def parse(self, data: bytes, conn: Any):
        """
        流式解析HTTP报文

        参数:
            data: 新接收到的数据
            conn: 连接对象，需要有protocol属性标记协议类型

        返回:
            - HTTPMessage对象: 如果报文完整
            - None: 如果报文不完整，需要继续接收数据

        异常:
            - ValueError: 如果第一个数据包不是HTTP协议
        """
        # 检查conn是否有protocol属性
        if not hasattr(conn, 'protocol'):
            conn.protocol = None

        # 如果是第一个数据包，检查协议类型
        if conn.protocol is None:
            if self.is_http1_format(data):
                conn.protocol = 'http1'
            else:
                raise ValueError("第一个数据包不是HTTP协议")

        # 如果不是HTTP协议，直接返回None（需要外部处理）
        if conn.protocol != 'http1':
            return None

        # 将新数据添加到缓冲区
        self.buffer.extend(data)

        # 如果头部还未解析完成，尝试解析
        if not self.headers_complete:
            if not self._parse_headers():
                return None  # 头部还不完整

        # 检查报文是否完整
        is_complete = True

        if self.chunked_encoding:
            is_complete = self._check_chunked_complete()
        elif self.total_expected > 0:
            # 固定长度
            is_complete = len(self.buffer) >= self.total_expected


        # 如果报文完整，创建HTTPMessage对象并返回
        if is_complete:
            # 确定完整数据的结束位置
            if self.chunked_encoding:
                # 对于chunked编码，查找尾部结束位置
                end_pos = self._chunk_state["chunk_end"]
                # trailer_end = self.buffer.find(b'\r\n\r\n', self.header_end_pos + 4)
                # if trailer_end != -1:
                #     end_pos = trailer_end + 4
                # else:
                #     # 如果没有找到，使用整个缓冲区
                #     end_pos = len(self.buffer)
            elif self.total_expected > 0:
                end_pos = self.total_expected
            else:
                end_pos = self.header_end_pos + 4

            # 提取完整数据和消息体
            self.raw_data = bytes(self.buffer[:end_pos])

            if self.chunked_encoding:
                self.body_raw = bytes(self._extract_chunked_body())
            elif self.total_expected > 0 and self.total_expected > self.header_end_pos + 4:
                # 有消息体
                self.body_raw = bytes(self.buffer[self.header_end_pos + 4:end_pos])
            else:
                # 没有消息体
                self.body_raw = b""

            # 从缓冲区移除已处理的数据
            self.buffer = self.buffer[end_pos:]

            # 重置解析器状态，准备解析下一个报文, 创建HTTPMessage对象
            http_message = self.save_header()

            return http_message

        return None  # 报文不完整



class MitmHttp:
    name = "HTTP1"
    def __init__(self):
        self.app_protos = [
            MitmQQxmtls("000cc2bb22f96ce4e7ca91febb41000800000001000000260010fffe2210bbee4d48f69f853c20cd95d2"),
            MitmCoremail()
        ]   # 由HTTP承载的几个应用专有的协议
        self.parsers = [HTTPParser(), HTTPParser()]
        self.host= None
        self.method = None
        self.path = None

    def _get_parser(self, is_client:int) -> HTTPParser:
        """获取或创建连接对应的HTTPParser"""
        return self.parsers[is_client]

    def process(self, data, conn, is_client):
        # 获取连接对应的解析器
        parser = self._get_parser(int(is_client))
        # 尝试解析HTTP报文
        http_message = parser.parse(data, conn)
        if http_message is None:
            # 报文不完整，等待后续数据
            return "", b""

        if self.host is None:
            self.host = get_header(http_message.headers, "Host", None)

        self.method = http_message.method
        self.path = http_message.path

        header = (http_message.header_raw + b'\r\n\r\n').decode('utf-8', errors='backslashreplace')
        http_message.body_raw = decode_if_base64(http_message.body_raw)

        show = header + bytes_to_str(http_message.body_raw)
        data = http_message.raw_data

        if http_message.body_raw:
            for app_proto in self.app_protos: #TODO: app_proto = json的下层
                try:
                    if is_client:
                        plaintext, body_raw = app_proto.process_client(http_message.body_raw, self)
                    else:
                        plaintext, body_raw = app_proto.process_server(http_message.body_raw, self)
                    # print("syxdbg","ori_data", data.hex())
                    # print("syxdbg", "ori_header", http_message.header_raw + b'\r\n\r\n')
                    data = http_message.get_http_message(body_raw)
                    # print("syxdbg", "mod_data", data.hex())
                    if plaintext:
                        show = header + plaintext
                    else:
                        show = header + "\n解密失败: \n" + body_raw.hex()
                    break
                except Exception as e:
                    continue
        return show, data

    def process_client(self, data, conn):
        """
        尝试将data解析为HTTP报文，并且尝试进行篡改
        Args:
            data: bytes类型，Mitm从客户端接收到的数据
            conn: 本次协议包所属的连接, 帮助需要连接的应用协议改包
        Returns:
            元祖，(string类型，需要在日志中被记录的数据，bytes类型，经过Mitm修改后需要向服务器发送的数据)
        """
        return self.process(data, conn, True)

    def process_server(self, data, conn):
        # 获取连接对应的解析器
        return self.process(data, conn, False)