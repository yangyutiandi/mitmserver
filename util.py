import ssl
import struct
import socket
import chardet


SOCK_TIMEOUT = 10
TRY_TIMEOUT = 0.5

def get_plain_sock(host, port=443):
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(SOCK_TIMEOUT)
    sock.connect((host, port))
    return sock

def get_dest_info(sock):
    dst = sock.getsockopt(socket.SOL_IP, 80, 16)
    # ori_ip = socket.inet_ntoa(dst[4:8])
    ori_port, ori_ip = struct.unpack_from("!2xH4s", dst)
    ori_ip = socket.inet_ntoa(ori_ip)
    return ori_ip, ori_port

def peek_some_data(sock):
    original = sock.gettimeout()  # 假设报文为http类型，尝试获取hostname
    try:
        sock.settimeout(TRY_TIMEOUT)
        data = sock.recv(4096, socket.MSG_PEEK)
    except:
        data = None
    finally:
        sock.settimeout(original)
    return data

def is_ssl_close_notify(ssl_sock):
    # 可能是close_notify或TCP FIN
    try:
        # 再试一次，如果是close_notify会抛SSLZeroReturnError
        ssl_sock.recv(4096)
        # 没有异常，可能是TCP FIN
        return False
    except ssl.SSLZeroReturnError:
        return True
    except ssl.SSLEOFError:
        return False

def _detect_encoding(data: bytes):
    """
    使用chardet检测编码

    Returns:
        (encoding, confidence)
    """
    result = chardet.detect(data)
    encoding = result.get('encoding', 'utf-8')
    confidence = result.get('confidence', 0.0)
    # 处理chardet返回None的情况
    if encoding is None:
        encoding = 'utf-8'
        confidence = 0.0
    return encoding, confidence

def _is_valid_text(text: str) -> bool:
    """
    检查解码后的文本是否合理

    Args:
        text: 要检查的文本
        strict: 是否严格检查（默认True）

    Returns:
        是否有效文本
    """
    if not text:
        return True

    # 1. 检查文本字符占比
    replacement_count = text.count('\ufffd')
    replacement_ratio = replacement_count / len(text)
    if replacement_ratio > 0.3:
        return False

    # 2. 检查是否包含过多控制字符（排除常见的如\n, \t, \r）
    control_chars = sum(1 for c in text if ord(c) < 32 and c not in '\n\t\r')
    control_ratio = control_chars / len(text)
    if control_ratio > 0.1:  # 控制字符不超过10%
        return False

    # 3. 检查字符分布（避免全是同一种字符）
    unique_chars = len(set(text.replace('\ufffd', '')))
    if len(text) > 10 and unique_chars < 3:
        return False

    return True

def bytes_to_str(data: bytes) -> str:
    """
    主方法：尝试解码，失败时回退到16进制

    Args:
        data: 要解码的字节数据

    Returns:
        解码后的字符串或16进制表示
    """
    # 1. 先尝试用chardet检测
    encoding, confidence = _detect_encoding(data)

    # 2. 如果置信度足够高，尝试解码
    if confidence >= 0.7:
        try:
            decoded = data.decode(encoding, errors='replace')
            # 3. 检查解码后的文本是否"合理"
            if _is_valid_text(decoded):
                return data.decode('utf-8', errors='backslashreplace')
        except:
            pass

    try:
        # 使用UTF-8替换错误字符
        decoded = data.decode('utf-8', errors='replace')
        if _is_valid_text(decoded):
            return data.decode('utf-8', errors='backslashreplace')
    except:
        pass
    return data.hex()
