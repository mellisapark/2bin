"""Experimental PasarGuard adapter: authentication and read-only users endpoint.

This module is NOT connected to Hex's Flask templates. It is a foundation for a
future UI bridge and must not be treated as a complete application.
"""
import json
import urllib.error
import urllib.parse
import urllib.request

class BackendError(RuntimeError):
    pass

class PasarGuardClient:
    def __init__(self, base_url='http://127.0.0.1:8000', timeout=10):
        parsed = urllib.parse.urlsplit(base_url)
        if parsed.scheme != 'http' or parsed.hostname not in ('127.0.0.1', 'localhost', '::1') or parsed.path not in ('', '/') or parsed.query or parsed.fragment or parsed.username:
            raise ValueError('PasarGuard must use a local HTTP endpoint')
        self.base_url = base_url.rstrip('/')
        self.timeout = timeout

    def _request(self, method, path, token=None, form=None, json_body=None, response_mode="json"):
        headers = {'Accept': 'application/json'}
        payload = None
        if token:
            if '\r' in token or '\n' in token:
                raise ValueError('Invalid token')
            headers['Authorization'] = 'Bearer ' + token
        if form is not None:
            payload = urllib.parse.urlencode(form).encode('utf-8')
            headers['Content-Type'] = 'application/x-www-form-urlencoded'
        if json_body is not None:
            payload = json.dumps(json_body).encode('utf-8')
            headers['Content-Type'] = 'application/json'
        req = urllib.request.Request(self.base_url + path, data=payload, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as response:
                raw = response.read(2_000_001)
                if len(raw) > 2_000_000:
                    raise BackendError('PasarGuard response too large')
                if response_mode == 'links':
                    text = raw.decode('utf-8').strip()
                    if not text:
                        return []
                    # PasarGuard returns text/plain; some implementations use JSON lists.
                    if text[:1] in ('[', '{'):
                        result = json.loads(text)
                        if isinstance(result, dict): result = result.get('links', [])
                        if not isinstance(result, list): raise BackendError('Unexpected links response')
                        return [x for x in result if isinstance(x, str)]
                    return [line.strip() for line in text.splitlines() if line.strip() and not line.startswith('#')]
                return json.loads(raw) if raw else {}
        except urllib.error.HTTPError as e:
            raise BackendError('PasarGuard HTTP error %d' % e.code) from None
        except (urllib.error.URLError, TimeoutError, OSError, ValueError) as e:
            raise BackendError('PasarGuard unavailable or returned invalid JSON') from None

    def request(self, method, path, token, data=None):
        if not token or not path.startswith('/api/') or path.startswith('//'):
            raise ValueError('Invalid API request')
        return self._request(method, path, token=token, json_body=data)

    def user_links(self, user_id, token):
        if not token or not isinstance(user_id, int) or user_id <= 0:
            raise ValueError('Invalid user or token')
        return self._request('GET', '/api/user/%d/subscription/links' % user_id, token=token, response_mode='links')

    def authenticate(self, username, password):
        data = self._request('POST', '/api/admin/token', form={'username': username, 'password': password})
        token = data.get('access_token') if isinstance(data, dict) else None
        if not isinstance(token, str) or not token:
            raise BackendError('PasarGuard did not return a token')
        return token

    def list_users(self, token, limit=100, offset=0):
        if not token:
            raise ValueError('Token is required')
        if not (isinstance(limit, int) and 1 <= limit <= 200 and isinstance(offset, int) and offset >= 0):
            raise ValueError('Invalid pagination')
        query = urllib.parse.urlencode({'limit': limit, 'offset': offset})
        data = self._request('GET', '/api/users?' + query, token=token)
        if isinstance(data, list):
            return data
        if isinstance(data, dict) and isinstance(data.get('users'), list):
            return data['users']
        raise BackendError('Unexpected users response')
