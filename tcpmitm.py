import argparse
import os
import signal
import socket
import threading
from datetime import datetime

from protocol.http_parser import MitmHttp
from mitmconn import MitmConn
from protocol.protocol_parser import resolve_protocols
from util import get_plain_sock, get_dest_info, peek_some_data, SOCK_TIMEOUT
from handle_mitm import handle_plain_mitm

def extract_host_from_http(data):
    """
    从HTTP请求中提取Host头
    """
    try:
        text = data.decode('utf-8', errors='ignore')
        lines = text.split('\r\n')
        for line in lines:
            if line.lower().startswith('host:'):
                host_port = line[5:].strip()
                # 处理可能包含端口的情况
                if ':' in host_port:
                    host, port = host_port.split(':', 1)
                    try:
                        port = int(port)
                    except:
                        port = 80
                else:
                    host = host_port
                    port = 80
                return host, port
    except:
        pass
    return None, None

def get_server_info(sock):
    ori_ip, ori_port = get_dest_info(sock)
    hostname = None
    # TODO: 一些实现客户端会等待server的banner消息，这里仅尝试http的形式
    data = peek_some_data(sock)
    if data:
        hostname, _ = extract_host_from_http(data)
    return ori_ip, ori_port, hostname

class BreakOuterLoop(Exception):
    """自定义异常用于跳出外层循环"""
    pass


class TCPServer:
    def __init__(self, host='0.0.0.0', lport=8880, app_protos = None, backend=None, app_name=None, test_method = "app"):
        self.app_name = app_name
        self.test_method = test_method

        self.host = host
        self.port = lport
        self.backend = backend
        self.running = False
        self.server_socket = None
        if app_protos is None:
            app_protos = [MitmHttp]
        self.app_protos = app_protos
        self.meet = set()
        self.conn_id = 0

    # def parse_default_backend(self):
    #     """解析默认后端配置"""
    #     if not self.backend:
    #         return None, None
    #
    #     if isinstance(self.backend, tuple) and len(self.backend) == 2:
    #         host, port = self.backend
    #         try:
    #             port = int(port)
    #             return host, port
    #         except:
    #             return None, None
    #     elif isinstance(self.backend, str):
    #         if ':' in self.backend:
    #             host, port = self.backend.split(':', 1)
    #             try:
    #                 port = int(port)
    #                 return host, port
    #             except:
    #                 return self.backend, 80
    #         else:
    #             return self.backend, 80
    #
    #     return None, None

    def handle_client(self, down_socket, client_address, conn_id):
        """处理客户端连接"""
        client_ip, client_port = client_address
        ori_ip, ori_port, hostname = get_server_info(down_socket)
        if not hostname:
            hostname = ori_ip
        mitmconn = MitmConn(conn_id, client_ip, client_port, ori_ip, ori_port, hostname, app_name = self.app_name, test_method=self.test_method)

        self.meet.add(hostname)

        print(f"[{datetime.now()}, {conn_id}] 新的客户端连接: {client_ip}:{client_port}, 目标为{ori_ip}:{ori_port}, 域名{hostname}")

        sockets = [down_socket]
        try:
            up_socket = get_plain_sock(ori_ip, ori_port)
            print(f"[{datetime.now()}, {conn_id}] 建立上游连接: {up_socket.getsockname()} -> {up_socket.getpeername()}")
            sockets.append(up_socket)
        except Exception as e:
            if self.backend:
                try:
                    up_socket = get_plain_sock(self.backend, ori_port)
                    print(f"[{datetime.now()}, {conn_id}] 建立备用上游连接: {up_socket.getsockname()} -> {up_socket.getpeername()}")
                    sockets.append(up_socket)
                except Exception as e:
                    up_socket = None
                    print(f"[{datetime.now()}, {conn_id}] 服务器备用连接建立错误: {e}")
            else:
                up_socket = None
                print(f"[{datetime.now()}, {conn_id}] 服务器连接建立错误: {e}")

        mitmconn.start()
        app_protos = []
        for item in self.app_protos:
            app_protos.append(item())  # 实例化

        handle_plain_mitm(sockets, down_socket, up_socket, app_protos, mitmconn)

        mitmconn.log_record("-------------------------------------------------------", False)
        mitmconn.log_record(f"[{datetime.now()}] 客户端中间人结束: {client_ip}:{client_port}", False)

        mitmconn.close()
        if up_socket:
            up_socket.close()
        if down_socket:
            down_socket.close()

        print(f"[{datetime.now()}, {conn_id}] 客户端断开: {client_ip}:{client_port}")
        

    def start(self):
        """启动HTTP代理服务器"""
        # # 解析默认后端配置
        # default_host, default_port = self.parse_default_backend()
        # if default_host:
        #     print(f"[{datetime.now()}] 配置默认后端服务: {default_host}:{default_port}")
        # else:
        #     print(f"[{datetime.now()}] 未配置默认后端服务")
        
        # 创建socket
        self.server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)

        try:
            # 绑定端口
            self.server_socket.bind((self.host, self.port))
            self.server_socket.listen(5)
            self.running = True

            print(f"[{datetime.now()}] TCP中间人启动在 {self.host}:{self.port}")
            print("等待客户端连接...")
            self.conn_id = 1
            while self.running:
                try:
                    # 接受客户端连接
                    conn, client_address = self.server_socket.accept()
                    conn.settimeout(SOCK_TIMEOUT)
                    # 为每个客户端创建新线程
                    client_thread = threading.Thread(
                        target=self.handle_client,
                        args=(conn, client_address, self.conn_id)
                    )
                    self.conn_id += 1
                    client_thread.daemon = True
                    client_thread.start()

                except Exception as e:
                    if self.running:
                        print(f"[{datetime.now()}] 接受连接错误: {e}")

        except Exception as e:
            print(f"[{datetime.now()}] 服务器启动失败: {e}")
        # finally:
        #     self.stop()

    def save_meet(self):
        # print(f"starttls {self.port} in save meet {self.meet}")
        if not self.meet:
            return
        if self.app_name:
            base = f"./{self.test_method}log/{self.app_name}"
        else:
            base = "./log"
        os.makedirs(base, exist_ok=True)
        meet_path = f"{base}/meet_{self.port}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt"
        # print(f"log to {meet_path}, {self.meet}")
        with open(meet_path, "w") as f:
            f.write(f"We meet {self.conn_id} different connections\n")
            f.write(f"Ip or hostname are like follows\n")
            for item in self.meet:
                f.write(f"\t{item}\n")

    def stop(self):
        """停止服务器"""
        self.running = False

    def clear(self):
        self.save_meet()
        if self.server_socket:
            self.server_socket.close()
        print(f"[{datetime.now()}] 服务器已停止")

    def handle_sigterm(self, signum, frame):
        # 设置标志，让主循环优雅退出
        if self.running:
            self.running = False
            print(f"tcp {self.port} 接收到 {signum} SIGTERM，转换为 KeyboardInterrupt")
            raise KeyboardInterrupt

if __name__ == '__main__':
    # 启动TCP服务器
    # watcher = threading.Thread(target=wait_for_sigterm, daemon=True)
    # watcher.start()

    print(f"进程已启动，PID: {os.getpid()}")

    parser = argparse.ArgumentParser()
    parser.add_argument('--lport', type=int, default=8880)
    parser.add_argument('--app_protos', action='append', help='Tested app_protos')
    parser.add_argument('--backend', default=None, help='Specify a backend')
    parser.add_argument('--app_name', default=None, help='Application name (optional)')
    parser.add_argument('--test_method', default='app', help='A test method, result will be saved in method log')
    args = parser.parse_args()

    if args.app_protos and "mail" in args.app_protos and not args.backend:
        args.backend = "mail.ustc.edu.cn"
    if args.app_protos:
        app_protos = resolve_protocols(args.app_protos)
    else:
        app_protos = None

    server = TCPServer(
        lport=args.lport,
        app_protos=app_protos,
        backend=args.backend,
        app_name=args.app_name,
        test_method=args.test_method,
    )

    signal.signal(signal.SIGTERM, server.handle_sigterm)

    try:
        server.start()
    except KeyboardInterrupt:
        server.stop()
        print("\n接收到中断信号，正在关闭服务器...")
    # print(f"tcp {server.port} stop")
    server.clear()
    # print(f"tcp {server.port} stop fin")