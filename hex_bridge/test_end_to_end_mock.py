import os,re,threading,unittest
from http.server import ThreadingHTTPServer
from test_client import Handler
from pasarguard_client import PasarGuardClient
from preview_app import create_app
class MockIntegration(unittest.TestCase):
    def test_browser_to_http_api(self):
        server=ThreadingHTTPServer(('127.0.0.1',0),Handler);t=threading.Thread(target=server.serve_forever,daemon=True);t.start()
        try:
            os.environ['HEX_SECRET_KEY']='s'*40
            backend=PasarGuardClient('http://127.0.0.1:%s'%server.server_port)
            app=create_app(backend,testing=True); c=app.test_client()
            login=c.get('/dash/login');self.assertEqual(login.status_code,200);self.assertIn(b'/hex-static/',login.data)
            csrf=re.search(r'name="csrf" value="([^"]+)"',login.data.decode()).group(1)
            self.assertEqual(c.post('/dash/login',data={'username':'owner','password':'secret','csrf':csrf}).status_code,302)
            r=c.get('/dash/dashboard');self.assertEqual(r.status_code,200);self.assertIn(b'demo',r.data)
            r=c.get('/dash/users');self.assertEqual(r.status_code,200);self.assertIn(b'demo',r.data)
            r=c.get('/dash/api/user_config/1');self.assertEqual(r.status_code,200);data=r.get_json();self.assertEqual(len(data['configs']),2);self.assertEqual(data['sub'],'https://localhost/sub/dummy')
        finally:server.shutdown();server.server_close();t.join()
if __name__=='__main__':unittest.main()
