import tempfile

from ssl_util import gen_cert_by_issue, dump_to_pem, load_cert_and_key


def get_root_miss(hostname, root_cert, root_key, mitmconn):
    mitmconn.altcert, mitmconn.altkey = gen_cert_by_issue(cn=hostname, issuer_cert=root_cert, issuer_key=root_key)
    servercert, serverkey = dump_to_pem(mitmconn.altcert, mitmconn.altkey)
    # servercert, serverkey = io.BytesIO(servercert), io.BytesIO(serverkey)
    # print(servercert, serverkey)
    tmp = True
    with tempfile.NamedTemporaryFile(mode='wb', delete=False) as cert_file:
        cert_file.write(servercert)
        cert_file.flush()
        servercert = cert_file.name
    with tempfile.NamedTemporaryFile(mode='wb', delete=False) as key_file:
        key_file.write(serverkey)
        key_file.flush()
        serverkey = key_file.name
    return tmp, servercert, serverkey

def get_self_signed(hostname, root_cert, root_key, mitmconn):
    mitmconn.altcert, mitmconn.altkey = gen_cert_by_issue(cn=hostname, ca=True)
    servercert, serverkey = dump_to_pem(mitmconn.altcert, mitmconn.altkey)
    # servercert, serverkey = io.BytesIO(servercert), io.BytesIO(serverkey)
    # print(servercert, serverkey)
    # if hostname == "accounts.google.com":
    # print(hostname, servercert.decode())
    tmp = True
    with tempfile.NamedTemporaryFile(mode='wb', delete=False) as cert_file:
        cert_file.write(servercert)
        cert_file.flush()
        servercert = cert_file.name
    with tempfile.NamedTemporaryFile(mode='wb', delete=False) as key_file:
        key_file.write(serverkey)
        key_file.flush()
        serverkey = key_file.name
    return tmp, servercert, serverkey

def get_irrelevant(hostname, root_cert, root_key, mitmconn):
    #TODO: 这是一个无关证书
    mitmconn.altcert, mitmconn.altkey = load_cert_and_key("./certname/emaildcv.crt", "./certname/emaildcv.key")
    return False, "./certname/emaildcv.crt", "./certname/emaildcv.key"

test_case = [
    ("root_miss", get_root_miss),
    ("self_signed", get_self_signed),
    ("irrelevant", get_irrelevant),       #一些会用pinning
]