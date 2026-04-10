import argparse
import signal
import subprocess
import sys
import os
import threading


# 服务器基础配置（不含 app_name）
SERVER_COMMANDS = [
    {
        'script': 'tcpmitm.py',
        'args': ['--lport', '8880', '--backend', 'mail.ustc.edu.cn']    #http
    },
    {
        'script': 'tlsmitm.py',
        'args': ['--lport', '4443', '--backend', 'mail.ustc.edu.cn']         #https
    },
    {
        'script': 'starttlsmitm.py',
        'args': ['--lport', '1143', '--backend', 'imap.163.com']  # imap_stls
    },
    {
        'script': 'tlsmitm.py',
        'args': ['--lport', '9993', '--backend', 'mail.ustc.edu.cn', '--app_protos', 'mail']         #imap_tls
    },
    {
        'script': 'starttlsmitm.py',
        'args': ['--lport', '1110', '--backend', 'pop3.163.com']  # pop3_stls
    },
    {
        'script': 'tlsmitm.py',
        'args': ['--lport', '9995', '--backend', 'mail.ustc.edu.cn', '--app_protos', 'mail']         #pop3_tls
    },
    {
        'script': 'starttlsmitm.py',
        'args': ['--lport', '5587', '--backend', 'smtp.office365.com']  # smtp_stls
    },
    {
        'script': 'starttlsmitm.py',
        'args': ['--lport', '2225', '--backend', 'smtp.office365.com']  # smtp_stls
    },
    {
        'script': 'tlsmitm.py',
        'args': ['--lport', '4465', '--backend', 'mail.ustc.edu.cn', '--app_protos', 'mail']         #smtp_tls
    },
]
processes = []

def cleanup(signum, frame):
    """信号处理函数：终止所有子进程并退出"""
    print(f"\nserver 接收到信号 {signum}，正在关闭所有服务器...")
    for i, p in enumerate(processes):
        # if p.poll() is None:  # 进程仍在运行
        print(f"进程 {i}: PID={p.pid}, poll()={p.poll()}, args={p.args}")
        p.terminate()
    # for p in processes:
    #     p.wait()
    # sys.exit(0)


def open_new_terminal(command_with_args, verbose=False):
    if verbose:
        terminals = ["xterm", "konsole"]
        # for term in terminals:
        #     try:
        #         if term == "gnome-terminal":
        #             # pass
        #             command_str = " ".join(command_with_args)
        #             return subprocess.Popen([term, "--wait", "--", "bash", "-c", "python3 " + command_str])
        #         else:
        #             return subprocess.Popen([term, "-e", "python3"] + command_with_args)
        #     except FileNotFoundError:
        #         continue
        # # print("未找到支持的终端模拟器，将在当前窗口运行（输出会混合）")
        return subprocess.Popen(["python3"] + command_with_args)
    return subprocess.Popen(["python3"] + command_with_args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def main():
    # app_name = "com.tencent.androidqqmail"
    # app_name = "com.corp21cn.mail189"
    # test_method = "app"
    # noout = True


    print(f"进程已启动，PID: {os.getpid()}")

    current_dir = os.getcwd()
    print("当前目录:", current_dir)

    parser = argparse.ArgumentParser()
    parser.add_argument('--app_name', default=None, help='Application name (optional)')
    parser.add_argument('--test_method', default='app', help='A test method, result will be saved in method log')
    parser.add_argument('--verbose', action='store_true', help='增加输出详细程度')
    args = parser.parse_args()

    app_name = args.app_name
    test_method = args.test_method
    verbose = args.verbose

    signal.signal(signal.SIGINT, cleanup)  # Ctrl+C, KeyboardInterrupt
    signal.signal(signal.SIGTERM, cleanup)  # kill/terminate

    try:
        for cmd_info in SERVER_COMMANDS:
            script = cmd_info['script']
            args = cmd_info['args']
            if not os.path.exists(script):
                print(f"警告：脚本 {script} 不存在，跳过")
                continue
            if app_name:
                args += ['--app_name', app_name]
            args += ["--test_method", test_method]
            # print(f"启动 {script} 参数: {args} ...")
            full_command = [script] + args
            p = open_new_terminal(full_command, verbose)
            processes.append(p)
            # print(f"PID={p.pid}, poll()={p.poll()}, args={p.args}")

        for p in processes:
            p.wait()
    except Exception as e:
        print(f"发生异常: {e}")
        cleanup(None, None)
        sys.exit(0)

if __name__ == "__main__":
    main()