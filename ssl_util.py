import os
import random
import ssl
import subprocess
import portalocker

import OpenSSL
import dpkt
import time
import socket
import  select

from util import TRY_TIMEOUT, SOCK_TIMEOUT

TLS_HANDSHAKE = 22
CHELLO_TYPE = 1
SNI_EXTENSION = 0

def load_cert_and_key(certfile, keyfile):
    with open(certfile, 'rb') as f: cert = OpenSSL.crypto.load_certificate(OpenSSL.crypto.FILETYPE_PEM, f.read())
    with open(keyfile, 'rb') as f: key = OpenSSL.crypto.load_privatekey(OpenSSL.crypto.FILETYPE_PEM, f.read())
    return cert, key

def dump_to_pem(cert, key):
    filetype = OpenSSL.crypto.FILETYPE_PEM
    return OpenSSL.crypto.dump_certificate(filetype, cert), OpenSSL.crypto.dump_privatekey(filetype, key)

# Saves a certificate/key pair and returns the filenames for them
def save_certificate_chain(certs, certname, key=None, keyname=None, overwrite = False):
    #TODO: 需要考虑同步问题
    if not overwrite and os.path.exists(certname):
        return

    lock_filename = certname + ".lock"

    with open(lock_filename, "w") as lockfile:
        # 获取独占锁（阻塞直到获得锁）
        portalocker.lock(lockfile, portalocker.LOCK_EX)
        try:
            if not overwrite and os.path.exists(certname):
                return
            filetype = OpenSSL.crypto.FILETYPE_PEM
            if certname:
                with open(certname, "wb") as f:
                    for cert in certs:
                        f.write(OpenSSL.crypto.dump_certificate(filetype, cert))
            if keyname:
                with open(keyname, "wb") as f:
                    f.write(OpenSSL.crypto.dump_privatekey(filetype, key))
        finally:
            portalocker.unlock(lockfile)



def gen_cert_by_issue(version=2, cert_id=None, c=None, st=None, l=None, o=None, cn="certmitm", ca=False, before=-(365 * 24 * 60 * 60), after=(365 * 24 * 60 * 60), keytype="RSA", keysize=2048, issuer_cert=None, issuer_key=None):
    if not cert_id:
        cert_id = random.randint(10000000000000000000, 99999999999999999999)

    # Create X509 certificate object
    cert = OpenSSL.crypto.X509()
    # Set version and serial number
    cert.set_version(version)
    cert.set_serial_number(cert_id)

    # set certificate subject fields
    subj = cert.get_subject()
    if c:
        subj.countryName = c
    if st:
        subj.stateOrProvinceName = st
    if l:
        subj.localityName = l
    if o:
        subj.organizationName = o
    if cn:
        subj.commonName = cn[:60]

    # add certificate extensions
    if ca:
        cert.add_extensions([
            OpenSSL.crypto.X509Extension(b"basicConstraints",True, bytes("CA:TRUE","utf-8")),
    #        OpenSSL.crypto.X509Extension(b"keyUsage",False,b"keyCertSign, cRLSign")
        ])
    else:
        cert.add_extensions([
            OpenSSL.crypto.X509Extension(b"basicConstraints",True, bytes("CA:FALSE","utf-8")),
    #        OpenSSL.crypto.X509Extension(b"keyUsage","critical",b"digitalSignature, keyEncipherment")
        ])
        if cn:
            cert.add_extensions([
                OpenSSL.crypto.X509Extension(b"subjectAltName", False, b"DNS:" + bytes(cn, 'utf-8'))
            ])

    cert.add_extensions([
       OpenSSL.crypto.X509Extension(b"subjectKeyIdentifier", False, b"hash", subject=cert)
    ])

    cert.add_extensions([
       OpenSSL.crypto.X509Extension(b"authorityKeyIdentifier", False, b"keyid:always", issuer=cert)
    ])

    # set validity time
    cert.gmtime_adj_notBefore(before)
    cert.gmtime_adj_notAfter(after)

    cert, key = sign_cert_by_issue(cert, key=None, keytype=keytype, keysize=keysize, issuer_cert=issuer_cert, issuer_key=issuer_key)

    # Return certificate and key
    return cert, key


def gen_key_pair(keytype, keysize):
    key = OpenSSL.crypto.PKey()
    if keytype == "RSA":
        key.generate_key(OpenSSL.crypto.TYPE_RSA, keysize)
    elif keytype == "DSA":
        key.generate_key(OpenSSL.crypto.TYPE_DSA, keysize)
    else:
        # logging.critical("Invalid key type! Key type must be RSA/DSA.")
        # default to RSA
        key.generate_key(OpenSSL.crypto.TYPE_RSA, 2048)
    return key

# Signs a certificate and returns it and its key
def sign_cert_by_issue(cert, key=None, keytype=None, keysize=None, issuer_cert=None, issuer_key=None):
    if not key:
        # try:
        #     cert_pubkey = cert.get_pubkey()
        #     keytype, keysize = cert_pubkey.type(), cert_pubkey.bits()
        # except Exception as e:
        #     print(f"提取公钥失败: {e}")
        key = gen_key_pair(keytype, keysize)

    # Set certificate issuer and public key
    if issuer_cert is not None:
        cert.set_issuer(issuer_cert.get_subject())
    else:
        cert.set_issuer(cert.get_subject())
    cert.set_pubkey(key)

    # Sign certificate
    if issuer_key is None:
        cert.sign(key,'sha256')
    else:
        cert.sign(issuer_key,'sha256')
    return cert, key

# Generates a matching keypair for the certificate and replaces the original key
def alt_self_sign(cert, key=None, keytype=None, keysize=None):
    """
    TODO: 先不要用这个函数，证书证书通常还有很多其他字段例如subkeyid，authkeyid，sct等，直接替换会有问题。
    """
    if not key:
        key = gen_key_pair(keytype, keysize)
    cert.set_pubkey(key)
    # Sign certificate
    cert.sign(key,'sha256')
    return cert, key

def gen_cert_from_base(basefile, certfile, keyfile):
    with open(basefile, "rb") as f:
        cert = OpenSSL.crypto.load_certificate(OpenSSL.crypto.FILETYPE_PEM, f.read())
        cert, key = alt_self_sign(cert)
        save_certificate_chain([cert], certfile, key, keyfile)
    return cert, key

def is_chello(data):
    try:
        records, bytes_used = dpkt.ssl.tls_multi_factory(data)
    except dpkt.ssl.SSL3Exception:
        # dpkt does not support SSL3 for some reason
        return False
    for record in records:
        # TLS handshake only
        if record.type != TLS_HANDSHAKE:
            continue
        if len(record.data) == 0:
            continue
        # Client Hello only
        if record.data[0] != CHELLO_TYPE:
            continue
        return True
    return False

def sni_from_hello(data):
    try:
        records, bytes_used = dpkt.ssl.tls_multi_factory(data)
    except dpkt.ssl.SSL3Exception:
        # dpkt does not support SSL3 for some reason
        return None
    for record in records:
        # TLS handshake only
        if record.type != TLS_HANDSHAKE:
            continue
        if len(record.data) == 0:
            continue
        # Client Hello only
        if record.data[0] != CHELLO_TYPE:
            continue

        handshake = dpkt.ssl.TLSHandshake(record.data)

        if not isinstance(handshake.data, dpkt.ssl.TLSClientHello):
            continue

        ch = handshake.data
        for ext in ch.extensions:
            if ext[0] == SNI_EXTENSION:
                sni_ext = ext[1]
                sni_ext_len = int.from_bytes(sni_ext[:2], 'big')
                sni_len = int.from_bytes(sni_ext[3:5], 'big')
                if sni_len + 3 != sni_ext_len:
                    # There are multiple SNIs in one client hello
                    raise NotImplementedError
                sni = str(sni_ext[5:5 + sni_len], 'utf-8')
                return sni
    return None

def get_tls_record_with_select(sock, timeout=TRY_TIMEOUT):
    """
    timeout时间段内尽可能获取tls_handshake类型的整个record
    """
    end_time = time.time() + timeout
    rec_len = 0

    while time.time() < end_time:
        # 计算剩余超时时间
        remaining = end_time - time.time()
        if remaining <= 0:
            break
        if rec_len == 0:
            # 使用select监控socket是否可读
            readable, _, _ = select.select([sock], [], [], remaining)
            if not readable:
                continue  # 超时，没有数据可读
            try:
                # 窥探头部
                header = sock.recv(5, socket.MSG_PEEK)
            except (BlockingIOError, socket.timeout):
                continue
            except:
                break
            if len(header) < 5:
                continue
            if header[0] != TLS_HANDSHAKE:
                return None
            rec_len = int.from_bytes(header[3:5], byteorder='big') + 5

        # 检查缓冲区是否有足够数据
        data = sock.recv(rec_len, socket.MSG_PEEK)
        if len(data) >= rec_len:
            return data

    return None


# Try to get server certificate with OpenSSL
def get_cert_chain(dest_ip, dest_port, req_hostname):
    context = OpenSSL.SSL.Context(OpenSSL.SSL.SSLv23_METHOD)
    client = socket.socket()
    client.settimeout(SOCK_TIMEOUT/2)
    client.connect((dest_ip, dest_port))
    client_ssl = OpenSSL.SSL.Connection(context, client)
    if req_hostname:
        client_ssl.set_tlsext_host_name(bytes(req_hostname, 'utf-8'))
    client_ssl.set_verify(OpenSSL.SSL.VERIFY_NONE)
    client_ssl.set_connect_state()
    client_ssl.do_handshake()
    chain = client_ssl.get_peer_cert_chain()
    client_ssl.shutdown()
    client.close()
    return chain

# Try to get server certificate with openssl s_client
# Needed as get_peer_cert_chain fails if the server wants a client certificate
def get_cert_chain_s_client(dest_ip, dest_port, req_hostname):
    s_client = subprocess.run(["openssl", "s_client","-host",str(dest_ip),"-port",str(dest_port),"-servername",str(req_hostname),"-showcerts"], input="", stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)

    cert_fullchain = []
    for i in s_client.stdout.split(b"-----BEGIN CERTIFICATE-----")[1:]:
        cert_string = i.split(b"-----END CERTIFICATE-----")[0]
        cert_string = b"-----BEGIN CERTIFICATE-----" + cert_string + b"-----END CERTIFICATE-----"
        cert = OpenSSL.crypto.load_certificate(OpenSSL.crypto.FILETYPE_PEM, cert_string)
        cert_fullchain.append(cert)
    return cert_fullchain

def get_server_cert_chain(dest_ip, dest_port, req_hostname):
    # fullchain = []
    try:
        certificate_chain = get_cert_chain(dest_ip, dest_port, req_hostname)
    except OpenSSL.SSL.Error:
        try:
            certificate_chain = get_cert_chain_s_client(dest_ip, dest_port, req_hostname)
        except :
            certificate_chain = None
    except :
        certificate_chain = None
    return certificate_chain
    # if certificate_chain:
    #     for cert in certificate_chain:
    #         pem_file = cert.to_cryptography().public_bytes(serialization.Encoding.PEM)
    #         fullchain.append(pem_file)
    #     return fullchain
    # return None



def wrap_server(sock, certfile=None, keyfile=None, cafile=None):
    # 包装为TLS连接
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(certfile=certfile, keyfile=keyfile)
    if cafile:
        context.load_verify_locations(cafile=cafile)
    # hostname=[]
    # # 启用 SNI 回调函数
    # def sni_callback(sock, server_name, context):
    #     hostname.append(server_name)
    #     print(f"[{datetime.now()}, {conn_id}] 客户端请求的主机名: {server_name}")
    # context.set_servername_callback(sni_callback)
    return context.wrap_socket(sock, server_side=True, )

def wrap_client(sock, host):
    # 包装为TLS连接
    context = ssl.create_default_context()
    # 跳过证书验证（仅用于测试）
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    try:
        ssl_sock = context.wrap_socket(sock, server_hostname=host)
    except Exception as e:
        print(f"wrap_client error {e}")
        return None
    return ssl_sock