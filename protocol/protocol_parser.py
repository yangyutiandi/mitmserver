from .http_parser import MitmHttp
from .mail_parser import Mitmmail

proto_list = [MitmHttp, Mitmmail]

proto_dict = {item.name: item for item in proto_list}

def resolve_protocols(proto_names):
    """将协议名称列表解析为类对象列表"""
    proto_names = list(set(proto_names))
    return list({proto_dict[key] for key in proto_names if key in proto_dict})
