import json
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pasarguard_client import PasarGuardClient, BackendError
class Handler(BaseHTTPRequestHandler):
    def log_message(self,*a): pass
    def send_json(self, code, obj):
        body=json.dumps(obj).encode(); self.send_response(code); self.send_header('Content-Type','application/json'); self.send_header('Content-Length',str(len(body))); self.end_headers(); self.wfile.write(body)
    def do_POST(self):
        data=self.rfile.read(int(self.headers.get('Content-Length','0')))
        if self.path=='/api/admin/token' and data==b'username=owner&password=secret': return self.send_json(200,{'access_token':'mocktoken'})
        return self.send_json(401,{'detail':'no'})
    def do_GET(self):
        if self.path == '/api/user/1/subscription/links' and self.headers.get('Authorization') == 'Bearer mocktoken':
            body=b'vless://test@example.com:443?security=tls#test\ntrojan://test@example.com:443?security=tls#test2\n'
            self.send_response(200); self.send_header('Content-Type','text/plain'); self.send_header('Content-Length',str(len(body))); self.end_headers(); self.wfile.write(body); return
        if self.path == '/api/user/by-id/1' and self.headers.get('Authorization') == 'Bearer mocktoken':
            return self.send_json(200, {'id':1,'username':'demo','subscription_url':'/sub/dummy'})
        if self.path.startswith('/api/users?') and self.headers.get('Authorization')=='Bearer mocktoken': return self.send_json(200,{'users':[{'id':1,'username':'demo'}]})
        return self.send_json(403,{'detail':'no'})
class Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server=ThreadingHTTPServer(('127.0.0.1',0),Handler);cls.thread=threading.Thread(target=cls.server.serve_forever,daemon=True);cls.thread.start()
        cls.c=PasarGuardClient('http://127.0.0.1:%s'%cls.server.server_port)
    @classmethod
    def tearDownClass(cls): cls.server.shutdown();cls.server.server_close();cls.thread.join()
    def test_login_and_read_users(self):
        t=self.c.authenticate('owner','secret');self.assertEqual(t,'mocktoken');self.assertEqual(self.c.list_users(t),[{'id':1,'username':'demo'}])
    def test_plain_text_links(self):
        links=self.c.user_links(1,'mocktoken')
        self.assertEqual(len(links),2)
        self.assertTrue(links[0].startswith('vless://'))
        with self.assertRaises(BackendError):self.c.user_links(1,'badtoken')
    def test_json_and_empty_links(self):
        from unittest.mock import patch
        import io
        with patch('urllib.request.urlopen',return_value=io.BytesIO(b'["vless://json@example.com:443"]')):
            self.assertEqual(self.c.user_links(1,'mocktoken'),['vless://json@example.com:443'])
        with patch('urllib.request.urlopen',return_value=io.BytesIO(b'')):
            self.assertEqual(self.c.user_links(1,'mocktoken'),[])
    def test_reject_bad_credentials_and_bad_pagination(self):
        with self.assertRaises(BackendError):self.c.authenticate('wrong','secret')
        with self.assertRaises(ValueError):self.c.list_users('mocktoken',limit=1000)
    def test_no_remote_backend(self):
        with self.assertRaises(ValueError):PasarGuardClient('https://example.com')
if __name__=='__main__':unittest.main()
