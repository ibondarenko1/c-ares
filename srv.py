# srv.py port ca minver(12|13) : TLS server that requires a client certificate and prints it
import ssl, socket, sys, hashlib
port, ca, ver = int(sys.argv[1]), sys.argv[2], sys.argv[3]
c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
c.load_cert_chain('server.pem', 'server.key')
c.load_verify_locations(ca)
c.verify_mode = ssl.CERT_OPTIONAL
v = ssl.TLSVersion.TLSv1_2 if ver == '12' else ssl.TLSVersion.TLSv1_3
c.minimum_version = c.maximum_version = v
if ver == 'any': c.minimum_version = ssl.TLSVersion.TLSv1_2
if len(sys.argv) > 4: c.set_ciphers('DEFAULT:@SECLEVEL=0')
s = socket.create_server(('127.0.0.1', port))
print(ssl.OPENSSL_VERSION, 'port', port, ver, flush=True)
while True:
    k, _ = s.accept()
    k.settimeout(5)
    try:
        t = c.wrap_socket(k, server_side=True)
        p = t.getpeercert()
        cn = p['subject'][0][0][1] if p else None
        chain = getattr(t, 'get_unverified_chain', None) or t._sslobj.get_unverified_chain
        ch = len(chain() or []) if p else 0
        print('OK', t.version(), 'client', cn, 'certs sent', ch, flush=True)
        t.sendall(('hello %s %d' % (cn, ch)).encode())
        try: t.recv(10)
        except Exception as e: pass
        t.close()
    except Exception as e:
        print('ERR', repr(e), flush=True)
        k.close()
