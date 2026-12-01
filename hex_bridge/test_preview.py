import os,re,unittest
from pasarguard_client import BackendError
from preview_app import create_app
class Fake:
    def authenticate(self, username, password):
        if (username,password)!=('owner','secret'):raise BackendError('bad')
        return 'fake-private-token'
    def list_users(self,token,limit,offset):
        assert token=='fake-private-token'
        return [{'id':1,'username':'test_user','status':'active','used_traffic':1024**3,'data_limit':10*1024**3}]
    def request(self,method,path,token,data=None):
        if path=='/api/groups':return {'groups':[{'id':1,'name':'JinX Prime'},{'id':2,'name':'JinX Royal'}]}
        if path=='/api/user' and method=='POST':
            if data.get('username')!='new_user' or data.get('group_ids')!=[1,2]:raise BackendError('bad request')
            return {'id':2}
        if path=='/api/user/by-id/1' and method=='GET':return {'id':1,'username':'test_user','status':'active','subscription_url':'https://example.com/sub/test'}
        if path=='/api/user/1/subscription/links':return ['vless://abc@example.com:443?security=tls#sample']
        if path.startswith('/api/user/by-id/1'):return {}
        raise BackendError('unknown request')
    def user_links(self, user_id, token):
        return ['vless://abc@example.com:443?security=tls#sample']
class FakeOwner:
    def _request(self,method,path,token=None,json_body=None):
        if method=='POST' and path=='/jinx/password' and token=='fake-private-token' and json_body=={'new_password':'SecurePass123!'}:
            return {'ok':True}
        raise BackendError('failed')
class PreviewTests(unittest.TestCase):
    def setUp(self):
        os.environ['HEX_SECRET_KEY']='s'*40;self.app=create_app(Fake(),testing=True,owner_client=FakeOwner());self.c=self.app.test_client()
    def login(self):
        html=self.c.get('/dash/login').data.decode();csrf=re.search(r'name="csrf" value="([^"]+)"',html).group(1)
        return self.c.post('/dash/login',data={'username':'owner','password':'secret','csrf':csrf})
    def test_login_dashboard_and_users(self):
        self.assertEqual(self.c.get('/dash/dashboard').status_code,302)
        r=self.login();self.assertEqual(r.status_code,302);self.assertNotIn(b'fake-private-token',r.headers.get('Set-Cookie','').encode())
        r=self.c.get('/dash/dashboard');self.assertEqual(r.status_code,200);self.assertIn(b'test_user',r.data)
        r=self.c.get('/dash/users');self.assertEqual(r.status_code,200);self.assertIn(b'test_user',r.data)
        self.assertEqual(self.c.post('/dash/api/delete_user/1').status_code,403)
        self.c.get('/dash/logout');self.assertEqual(self.c.get('/dash/dashboard').status_code,302)
    def test_user_actions_forward_to_backend(self):
        self.login()
        with self.c.session_transaction() as sess: csrf=sess['csrf_api']
        headers={'X-Hex-CSRF':csrf}
        r=self.c.post('/dash/api/add_user',json={'name':'new_user','quota':10,'days':30},headers=headers);self.assertEqual(r.status_code,200)
        for path in ['/dash/api/edit_user/1','/dash/api/toggle_user/1','/dash/api/reset_user/1','/dash/api/delete_user/1']:
            r=self.c.post(path,json={'quota_gb':10,'expire_days':30},headers=headers);self.assertEqual(r.status_code,200,path)
        r=self.c.get('/dash/api/user_config/1');self.assertEqual(r.status_code,200);self.assertEqual(len(r.get_json()['configs']),1)
    def test_settings_and_logs_render(self):
        self.login()
        self.assertEqual(self.c.get('/dash/settings').status_code,200)
        self.assertEqual(self.c.get('/dash/logs').status_code,200)
    def test_secret_is_created_without_manual_variable(self):
        import tempfile
        previous=os.environ.pop('HEX_SECRET_KEY',None); olddata=os.environ.get('JINX_DATA')
        try:
            with tempfile.TemporaryDirectory() as d:
                os.environ['JINX_DATA']=d
                a=create_app(Fake(),testing=True); b=create_app(Fake(),testing=True)
                self.assertGreaterEqual(len(a.secret_key),32);self.assertEqual(a.secret_key,b.secret_key)
                self.assertEqual(os.stat(os.path.join(d,'hex-session-key')).st_mode & 0o777,0o600)
        finally:
            if previous is not None:os.environ['HEX_SECRET_KEY']=previous
            if olddata is None:os.environ.pop('JINX_DATA',None)
            else:os.environ['JINX_DATA']=olddata
    def test_password_change_in_hex(self):
        self.login()
        with self.c.session_transaction() as sess: csrf=sess['csrf_api']
        payload={'action':'security','username':'owner','current_password':'secret','password':'SecurePass123!'}
        self.assertEqual(self.c.post('/dash/api/settings',json=payload).status_code,403)
        r=self.c.post('/dash/api/settings',json=payload,headers={'X-Hex-CSRF':csrf})
        self.assertEqual(r.status_code,200);self.assertEqual(r.get_json()['status'],'success')
        self.assertEqual(self.c.get('/dash/dashboard').status_code,302)
    def test_reject_bad_current_password(self):
        self.login()
        with self.c.session_transaction() as sess: csrf=sess['csrf_api']
        payload={'action':'security','username':'owner','current_password':'wrong','password':'SecurePass123!'}
        self.assertEqual(self.c.post('/dash/api/settings',json=payload,headers={'X-Hex-CSRF':csrf}).status_code,502)
    def test_csrf_required(self):self.assertEqual(self.c.post('/dash/login',data={'username':'owner','password':'secret'}).status_code,403)
if __name__=='__main__':unittest.main()
