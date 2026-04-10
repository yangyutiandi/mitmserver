import argparse
import os
import signal
import socket
import threading
from datetime import datetime

from cert_test import test_case
from mitmconn import MitmConn
from util import get_plain_sock, get_dest_info, SOCK_TIMEOUT
from ssl_util import get_tls_record_with_select, sni_from_hello, wrap_server, wrap_client, gen_cert_from_base, \
    get_server_cert_chain, load_cert_and_key
from handle_mitm import handle_tls_mitm, ignore_conn

from protocol.protocol_parser import MitmHttp, resolve_protocols

def get_client_ssl(host, ip, port=443):
    sock = get_plain_sock(ip, port)
    return wrap_client(sock, host)

def get_server_info(sock):
    ori_ip, ori_port = get_dest_info(sock)
    sni = None
    data = get_tls_record_with_select(sock)
    if data:
        sni = sni_from_hello(data)
    return ori_ip, ori_port, sni

class BreakOuterLoop(Exception):
    """自定义异常用于跳出外层循环"""
    pass


class TLSServer:
    def __init__(self, host='0.0.0.0', lport = 4443, root_cert_file='./root_cert/root_cert.pem', root_key_file='./root_cert/root_key.pem', app_protos = None, backend= None, app_name = None, test_method = "app"):
        self.app_name = app_name
        self.test_method = test_method

        self.host = host
        self.port = lport
        self.backend = backend  # 一些协议需要server先发应用层消息，因此设置了默认后端
        self.running = False
        self.server_socket = None
        if app_protos is None:
            app_protos = [MitmHttp]
        self.app_protos = app_protos

        self.root_cert_file = root_cert_file
        self.root_key_file = root_key_file
        self.root_cert = None
        self.root_key = None
        self.ignore = {}
        self.meet = set()
        self.conn_id = 0


    def get_self_signed_cert(self):
        """生成自签名证书（如果不存在）"""
        import os
        if not os.path.exists(self.root_cert_file) or not os.path.exists(self.root_key_file):
            print("生成自签名证书...")
            self.root_cert, self.root_key = gen_cert_from_base("./root_cert/base.pem", self.root_cert_file, self.root_key_file)
        else :
            self.root_cert, self.root_key = load_cert_and_key(self.root_cert_file, self.root_key_file)
        return

    def handle_client(self, down_socket, client_address, conn_id):
        """处理客户端连接"""
        client_ip, client_port = client_address
        ori_ip, ori_port, sni = get_server_info(down_socket)
        # hostname = "emaildcv.xyz"
        hostname = ori_ip
        if sni:
            hostname = sni
        mitmconn = MitmConn(conn_id, client_ip, client_port, ori_ip, ori_port, hostname, True, app_name = self.app_name, test_method = self.test_method)

        print(
            f"[{datetime.now()}, {conn_id}] 新的客户端连接: {client_ip}:{client_port}, 目标为{ori_ip}:{ori_port}, sni为{sni}")

        self.meet.add(hostname)

        conn_key = f"{client_ip}:{hostname}"
        test_id = self.ignore.get(conn_key, 0)
        # if hostname == "imap.mail.me.com":
        #     test_id = 0
        # if hostname == "lunkr-web.icoremail.net":
        #     test_id = 0
        # if hostname == "passport.yandex.ru":
        #     print(f"[{datetime.now()}, {conn_id}] 忽略此连接")
        #     ignore_conn(down_socket, ori_ip, ori_port, conn_id)
        #     print(f"[{datetime.now()}, {conn_id}] 客户端断开: {client_ip}:{client_port}")
        #     return

        if test_id >= len(test_case):
            if not os.path.exists(mitmconn.get_alt_cert_chain_path()):
                print(f"[{datetime.now()}, {conn_id}] 忽略此连接")
                ignore_conn(down_socket, ori_ip, ori_port, conn_id)
                print(f"[{datetime.now()}, {conn_id}] 客户端断开: {client_ip}:{client_port}")
                return

        if not os.path.exists(mitmconn.get_alt_cert_chain_path()):
            fullchain = get_server_cert_chain(ori_ip, ori_port, sni)
            # print("syxdbg", ori_ip, test_id)
            mitmconn.fullchain = fullchain
            tmp, servercert, serverkey = test_case[test_id][1](hostname, self.root_cert, self.root_key, mitmconn)
        else:
            servercert, serverkey = mitmconn.get_alt_cert_chain_path(), mitmconn.get_alt_key_path()
            tmp = False
        # print(servercert, serverkey)
        try:
            # down_socket.settimeout(5.0)  # 5秒内必须开始SSL握手
            down_ssl = wrap_server(down_socket, servercert, serverkey, self.root_cert_file)
        except Exception as e:
            # TODO: id与 ignore 改写为线程安全
            if test_id < len(test_case):
                test_id += 1
                self.ignore[conn_key] = test_id
            print(f"[{datetime.now()}, {conn_id}] 客户端连接建立错误: {e}")
            if down_socket:
                # print("hh")
                down_socket.close()
            return
        finally:
            if tmp:
                os.unlink(servercert)
                os.unlink(serverkey)

        print(f"[{datetime.now()}, {conn_id}] TLS握手完成: {client_ip}")

        sockets = [down_ssl]
        try:
            up_ssl = get_client_ssl(hostname, ori_ip, ori_port)
            print(f"[{datetime.now()}, {conn_id}] 建立上游连接: {up_ssl.getsockname()} -> {up_ssl.getpeername()}")
            sockets.append(up_ssl)
        except Exception as e:
            if self.backend:
                try:
                    up_ssl = get_client_ssl(self.backend, self.backend, ori_port)
                    print(f"[{datetime.now()}, {conn_id}] 建立备用上游连接: {up_ssl.getsockname()} -> {up_ssl.getpeername()}")
                    sockets.append(up_ssl)
                except Exception as e:
                    up_ssl = None
                    print(f"[{datetime.now()}, {conn_id}] 服务器备用连接建立错误: {e}")
            else:
                up_ssl = None
                print(f"[{datetime.now()}, {conn_id}] 服务器连接建立错误: {e}")

        mitmconn.start()
        app_protos = []
        for item in self.app_protos:
            app_protos.append(item())   #实例化

        handle_tls_mitm(sockets, down_ssl, up_ssl, app_protos, mitmconn)

        mitmconn.log_record("-------------------------------------------------------", False)
        mitmconn.log_record(f"[{datetime.now()}] 客户端中间人结束: {client_ip}:{client_port}", False)

        mitmconn.close()
        if up_ssl:
            up_ssl.close()
        if down_ssl:
            down_ssl.close()

        print(f"[{datetime.now()}, {conn_id}] 客户端中间人结束: {client_ip}:{client_port}")
        

    def start(self):
        """启动TLS服务器"""
        # 生成证书（如果不存在）
        self.get_self_signed_cert()

        self.server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)

        try:
            # 绑定端口
            self.server_socket.bind((self.host, self.port))
            self.server_socket.listen(5)
            self.running = True

            print(f"[{datetime.now()}] TLS服务器启动在 {self.host}:{self.port}")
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
            print(f"tls {self.port} {self.running}, out")
        except Exception as e:
            print(f"[{datetime.now()}] 服务器启动失败: {e}")

        # finally:
        #     self.stop()

    def save_meet(self):
        # print(f"tls {self.port} in save meet {self.meet}")
        if not self.meet:
            return
        if self.app_name:
            base = f"./{self.test_method}log/{self.app_name}"
        else:
            base = "./log"
        os.makedirs(base, exist_ok=True)
        meet_path = f"{base}/meet_{self.port}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt"
        # print(f"log to {meet_path}")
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
        print(f"[{datetime.now()}] {self.port} 服务器已停止")

    def handle_sigterm(self, signum, frame):
        # 设置标志，让主循环优雅退出
        if self.running:
            self.running = False
            print(f"tls {self.port} 接收到 {signum} SIGTERM，转换为 KeyboardInterrupt")
            raise KeyboardInterrupt


if __name__ == '__main__':
    # 启动TLS服务器
    # watcher = threading.Thread(target=wait_for_sigterm, daemon=True)
    # watcher.start()

    print(f"进程已启动，PID: {os.getpid()}")

    parser = argparse.ArgumentParser()
    parser.add_argument('--lport', type=int, default=4443)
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

    server = TLSServer(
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
        print(f"\n tls {server.port} 接收到中断信号，正在关闭服务器...")
    # print(f"tls {server.port} stop")
    server.clear()
    # print(f"tls {server.port} stop fin")