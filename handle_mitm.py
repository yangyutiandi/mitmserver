
import select
import socket
import ssl
from datetime import datetime
from ssl_util import get_tls_record_with_select, is_chello
from util import get_plain_sock, is_ssl_close_notify


class BreakOuterLoop(Exception):
    """自定义异常用于跳出外层循环"""
    pass

def ignore_conn(down_socket, ori_ip, ori_port, conn_id):
    try:
        up_socket = get_plain_sock(ori_ip, ori_port)
        print(f"[{datetime.now()}, {conn_id}] TCP中间人建立上游连接: {up_socket.getsockname()} -> {up_socket.getpeername()}")
        sockets = [down_socket, up_socket]
    except Exception as e:
        print(f"[{datetime.now()}, {conn_id}] 服务器连接建立错误错误: {e}")
        up_socket = None
        sockets = [down_socket]

    while sockets:
        try:
            readable, _, exceptional = select.select(sockets, [], sockets, 1.0)

            if exceptional:
                print(f"[{conn_id}] 连接异常: {exceptional}")
                break

            for sock in readable:
                if sock is down_socket:
                    # 从客户端接收数据
                    data = down_socket.recv(4096)
                    if not data:
                        print(f"[{conn_id}] 客户端发送FIN")
                        # raise BreakOuterLoop()
                        if up_socket:
                            up_socket.shutdown(socket.SHUT_WR)
                        sockets.remove(down_socket)
                        continue

                    # 转发到目标服务器
                    try:
                        if up_socket:
                            up_socket.sendall(data)
                    except Exception as e:
                        print(f"[{conn_id}] 转发到目标服务器失败: {e}")
                        raise BreakOuterLoop()

                elif sock is up_socket:
                    # 从目标服务器接收响应
                    response = up_socket.recv(4096)
                    if not response:
                        print(f"[{conn_id}] 服务器发送FIN")
                        # raise BreakOuterLoop()
                        down_socket.shutdown(socket.SHUT_WR)
                        sockets.remove(up_socket)
                        continue

                    # 转发回客户端
                    try:
                        down_socket.sendall(response)
                    except Exception as e:
                        print(f"[{conn_id}] 转发回客户端失败: {e}")
                        raise BreakOuterLoop()

        except BreakOuterLoop:
            # 正常退出循环
            break
        except Exception as e:
            print(f"[{datetime.now()}, {conn_id}] 中间人错误: {e}")
            break

    if up_socket:
        up_socket.close()
    if down_socket:
        down_socket.close()


def handle_tls_mitm(sockets, down_ssl, up_ssl, app_protos, mitmconn):
    down_state = 0
    up_state = 0
    count  = 0
    while sockets:
        try:
            readable, _, exceptional = select.select(sockets, [], sockets, 1.0)
            #TODO: 有一些连接证书验证有误时，不立即发送错误，而是通过验证后什么也不发送直接断开连接，导致处理结果有误
            if exceptional:
                print(f"[{datetime.now()}, {mitmconn.conn_id}] 连接异常: {exceptional}")
                break
            for sock in readable:
                if sock is down_ssl:
                    # 从客户端接收数据
                    data = down_ssl.recv(4096)
                    if not data:
                        # raise BreakOuterLoop()
                        if up_ssl:
                            #TODO:这里有时会由于对方不发送close notify，直接发FIN，导致EOF错误
                            # 错误类型:  [SSL: UNEXPECTED_EOF_WHILE_READING] EOF occurred in violation of protocol
                            #TODO:有时也会由于在发送FIN之后发送close notify导致错误
                            # 首先是若对方的FIN先来，我这里发送close notify，导致
                            # 错误类型1: [SSL: APPLICATION_DATA_AFTER_CLOSE_NOTIFY] application data after close notif
                            # 错误类型2: [SSL: SHUTDOWN_WHILE_IN_INIT] shutdown while in init
                            if is_ssl_close_notify(down_ssl):
                                print(f"[{datetime.now()}, {mitmconn.conn_id}] 客户端发送close notify")
                                down_state = 1
                                up_ssl.unwrap()
                            else:
                                print(f"[{datetime.now()}, {mitmconn.conn_id}] 客户端发送FIN")
                                down_state = 2
                                up_ssl.shutdown(socket.SHUT_WR)
                        sockets.remove(down_ssl)
                        continue

                    for app_proto in app_protos:
                        try:
                            # if hostname == "android.bugly.qq.com":
                            #     print(f"[{conn_id}]", data)
                            loginfo, data = app_proto.process_client(data, mitmconn)   # 获取本次要记录或者发送的数据，为空表示本次不做操作
                            # if hostname == "android.bugly.qq.com":
                            #     print(f"[{conn_id}]", data)
                            #     print(f"[{conn_id}]", loginfo)
                        except Exception as e:
                            continue
                        else:
                            if loginfo:
                                print(f"[{datetime.now()}, {mitmconn.conn_id}] 请求数据为{app_proto.name}，记录在{mitmconn.filename}")
                                mitmconn.log_record("-------------------------------------------------------", False)
                                mitmconn.log_record(loginfo)
                                mitmconn.log_record("", False)
                                # print(indent_text(to_send_data.decode('utf-8', errors='backslashreplace')))
                            break
                    else:   # 没有匹配到协议
                        mitmconn.log_record("-------------------------------------------------------", False)
                        mitmconn.log_record(data.hex())
                        mitmconn.log_record("", False)

                    try:
                        if up_ssl :
                            up_ssl.sendall(data)
                    except Exception as e:
                        print(f"[{datetime.now()}, {mitmconn.conn_id}] 转发到目标服务器失败: {e}")
                        raise BreakOuterLoop()

                elif sock is up_ssl:
                    # 从目标服务器接收响应
                    response = up_ssl.recv(4096)
                    if not response:
                        # raise BreakOuterLoop()
                        if is_ssl_close_notify(up_ssl):
                            print(f"[{datetime.now()}, {mitmconn.conn_id}] 服务器发送close notify")
                            up_state = 1
                            down_ssl.unwrap()
                        else:
                            print(f"[{datetime.now()}, {mitmconn.conn_id}] 服务器发送FIN")
                            up_state = 2
                            down_ssl.shutdown(socket.SHUT_WR)
                        sockets.remove(up_ssl)
                        continue

                    for app_proto in app_protos:
                        try:
                            loginfo, response = app_proto.process_server(response, mitmconn)
                        except Exception as e:
                            continue
                        else:
                            if loginfo:
                                print(f"[{datetime.now()}, {mitmconn.conn_id}] 应答数据为{app_proto.name}，记录在{mitmconn.filename}")
                                mitmconn.log_record(loginfo)
                            break
                    else:   # 没有匹配到协议
                        # mitmconn.log_record("-------------------------------------------------------", False)
                        mitmconn.log_record(response.hex())
                        mitmconn.log_record("", False)

                    try:
                        down_ssl.sendall(response)
                    except Exception as e:
                        print(f"[{datetime.now()}, {mitmconn.conn_id}] 转发回客户端失败: {e}")
                        raise BreakOuterLoop()

        except socket.timeout:
            # 超时，继续等待
            count += 1
            # if count >= 5:
            #     if down_state == 1:     #我们把关闭挪到本轮结束，保证数据正确接收，同时可以使对方正确退出
            #         up_ssl.unwrap()
            #     elif down_state == 2:
            #         up_ssl.shutdown(socket.SHUT_WR)
            #     if up_state == 1:
            #         down_ssl.unwrap()
            #     elif up_state == 2:
            #         down_ssl.shutdown(socket.SHUT_WR)

            continue
        except ssl.SSLError as e:
            print(f"[{datetime.now()}, {mitmconn.conn_id}] SSL错误: {e}")
            print(f"syxdbg: {mitmconn.conn_id}, {mitmconn.sip}:{mitmconn.sport} -> {mitmconn.dip}:{mitmconn.dport}, hostname:{mitmconn.hostname}")
            break
        except BreakOuterLoop:
            # 正常退出循环
            break
        except socket.error as e:
            if e.errno == 11:  # EAGAIN/EWOULDBLOCK
                continue
            else:
                print(f"[{datetime.now()}, {mitmconn.conn_id}] 套接字错误: {e}")
                break
        except Exception as e:
            print(f"[{datetime.now()}, {mitmconn.conn_id}] 中间人错误: {e}")
            break


def handle_plain_mitm(sockets, down_socket, up_socket, app_protos, mitmconn, check_stls = False):
    while sockets:
        try:
            readable, _, exceptional = select.select(sockets, [], sockets, 1.0)

            if exceptional:
                print(f"[{datetime.now()}, {mitmconn.conn_id}] 连接异常: {exceptional}")
                break

            for sock in readable:
                if sock is down_socket:
                    # 从客户端接收数据
                    data = down_socket.recv(4096, socket.MSG_PEEK)
                    if not data:
                        # raise BreakOuterLoop()
                        if up_socket:
                            print(f"[{datetime.now()}, {mitmconn.conn_id}] 客户端发送FIN")
                            up_socket.shutdown(socket.SHUT_WR)
                        sockets.remove(down_socket)
                        continue
                    if check_stls:
                        data = get_tls_record_with_select(down_socket)
                        if data and is_chello(data):
                            return True

                    data = down_socket.recv(4096)
                    for app_proto in app_protos:
                        try:
                            loginfo, data = app_proto.process_client(data, mitmconn)   # 获取本次要记录或者发送的数据，为空表示本次不做操作
                        except Exception as e:
                            continue
                        else:
                            if loginfo:
                                print(f"[{datetime.now()}, {mitmconn.conn_id}] 请求数据为{app_proto.name}，记录在{mitmconn.filename}")
                                mitmconn.log_record("-------------------------------------------------------", False)
                                mitmconn.log_record(loginfo)
                                mitmconn.log_record("", False)
                                # print(indent_text(to_send_data.decode('utf-8', errors='backslashreplace')))
                            break
                    else:   # 没有匹配到协议
                        mitmconn.log_record("-------------------------------------------------------", False)
                        mitmconn.log_record(data.hex())
                        mitmconn.log_record("", False)

                    try:
                        if up_socket :
                            up_socket.sendall(data)
                    except Exception as e:
                        print(f"[{datetime.now()}, {mitmconn.conn_id}] 转发到目标服务器失败: {e}")
                        raise BreakOuterLoop()

                elif sock is up_socket:
                    # 从目标服务器接收响应
                    response = up_socket.recv(4096)
                    if not response:
                        # raise BreakOuterLoop()
                        print(f"[{datetime.now()}, {mitmconn.conn_id}] 服务器发送FIN")
                        down_socket.shutdown(socket.SHUT_WR)
                        sockets.remove(up_socket)
                        continue

                    for app_proto in app_protos:
                        try:
                            loginfo, response = app_proto.process_server(response, mitmconn)
                        except Exception as e:
                            continue
                        else:
                            if loginfo:
                                print(f"[{datetime.now()}, {mitmconn.conn_id}] 应答数据为{app_proto.name}，记录在{mitmconn.filename}")
                                mitmconn.log_record(loginfo)
                            break
                    else:   # 没有匹配到协议
                        # mitmconn.log_record("-------------------------------------------------------", False)
                        mitmconn.log_record(response.hex())
                        mitmconn.log_record("", False)

                    try:
                        down_socket.sendall(response)
                    except Exception as e:
                        print(f"[{datetime.now()}, {mitmconn.conn_id}] 转发回客户端失败: {e}")
                        raise BreakOuterLoop()

        except socket.timeout:
            # 超时，继续等待
            continue
        except BreakOuterLoop:
            # 正常退出循环
            break
        except socket.error as e:
            if e.errno == 11:  # EAGAIN/EWOULDBLOCK
                continue
            else:
                print(f"[{datetime.now()}, {mitmconn.conn_id}] 套接字错误: {e}")
                break
        except Exception as e:
            print(f"[{datetime.now()}, {mitmconn.conn_id}] 中间人错误: {e}")
            break

    return False