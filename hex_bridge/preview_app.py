"""Offline-testable preview only; NOT a production or deployable panel."""
import os, secrets, threading, time, math, re
from datetime import datetime, timezone
from pathlib import Path
from flask import Flask, abort, redirect, render_template, request, session, url_for, jsonify
from pasarguard_client import PasarGuardClient, BackendError

ROOT=Path(__file__).resolve().parent.parent
GB=1024**3

def create_app(client=None, testing=False, owner_client=None):
    secret=os.getenv('HEX_SECRET_KEY','')
    if not secret:
        directory=Path(os.getenv('JINX_DATA','/var/lib/pasarguard')); directory.mkdir(parents=True,exist_ok=True)
        keyfile=directory/'hex-session-key'
        try:
            fd=os.open(str(keyfile),os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
            with os.fdopen(fd,'w') as f:f.write(secrets.token_hex(32))
        except FileExistsError:pass
        secret=keyfile.read_text().strip()
    if len(secret)<32: raise RuntimeError('HEX_SECRET_KEY must contain at least 32 characters')
    app=Flask(__name__,template_folder=str(ROOT/'hex_ui/templates'), static_folder=str(ROOT/'hex_ui/static'), static_url_path='/hex-static')
    app.secret_key=secret
    app.config.update(TESTING=testing,SESSION_COOKIE_HTTPONLY=True,SESSION_COOKIE_SAMESITE='Lax',SESSION_COOKIE_SECURE=not testing,MAX_CONTENT_LENGTH=16384)
    backend=client or PasarGuardClient(); owner_backend=owner_client or PasarGuardClient("http://127.0.0.1:8100"); tokens={}; lock=threading.Lock()
    def current():
        sid=session.get('sid')
        with lock:
            item=tokens.get(sid)
            if not item:return None
            if item[1]<time.monotonic():tokens.pop(sid,None);return None
            return item[0]
    def fetch_users():
        token=current()
        if not token:return None
        return backend.list_users(token,limit=100,offset=0)
    @app.after_request
    def headers(resp):
        resp.headers['Cache-Control']='no-store';resp.headers['X-Content-Type-Options']='nosniff';resp.headers['X-Frame-Options']='DENY';return resp
    @app.route('/')
    def home(): return redirect('/dash/login')
    @app.route('/dash/login',methods=['GET','POST'])
    def login():
        error=None
        if request.method=='POST':
            if not secrets.compare_digest(session.get('csrf',''),request.form.get('csrf','')) or not session.get('csrf'):abort(403)
            try:
                token=backend.authenticate(request.form.get('username',''),request.form.get('password',''))
                sid=secrets.token_urlsafe(32);session.clear()
                with lock:
                    now=time.monotonic()
                    for k, v in list(tokens.items()):
                        if v[1]<now:tokens.pop(k,None)
                    tokens[sid]=(token,now+1800)
                session['sid']=sid
                session['username']=request.form.get('username','').strip()
                session['csrf_api']=secrets.token_urlsafe(32)
                return redirect('/dash/dashboard')
            except BackendError:error='ورود ناموفق بود یا اتصال به هسته برقرار نشد.'
        session['csrf']=secrets.token_urlsafe(32)
        # The shared login template includes a preview-only anti-CSRF hidden field.
        return render_template('login.html',skin_css='glass-soft.css',error=error,endpoint_host=request.host.split(':')[0],endpoint_port=443,endpoint_tls=True,csrf=session['csrf'])
    @app.route('/dash/logout')
    def logout():
        with lock:tokens.pop(session.get('sid'),None)
        session.clear();return redirect('/dash/login')
    @app.route('/dash/dashboard')
    def dashboard():
        if not current():return redirect('/dash/login')
        try:users=fetch_users()
        except BackendError:return 'خطا در دریافت کاربران از هسته',502
        usage=[]
        for u in users:
            try: used=max(0,int(u.get('used_traffic') or 0))/GB; quota=max(0,int(u.get('data_limit') or 0))/GB
            except (TypeError,ValueError):used=quota=0
            usage.append({'name':str(u.get('username') or '—'), 'used_gb':round(used,2),'quota_gb':round(quota,2),'pct':min(100,round(used/quota*100)) if quota else 0,'status':str(u.get('status') or '')})
        total=round(sum(x['quota_gb'] for x in usage),2); used=round(sum(x['used_gb'] for x in usage),2); n=len(usage)
        bands={k:{'n':sum(1 for x in usage if lo<=x['pct']<=hi),'pct':round(100*sum(1 for x in usage if lo<=x['pct']<=hi)/n) if n else 0} for k,lo,hi in [('high',90,100),('mid',70,89),('low',0,69)]}
        return render_template('dashboard.html',P='/dash',skin_css='glass-soft.css',total_users=n,active_users=sum(x['status']=='active' for x in usage),total_gb=total,total_used=used,remaining_gb=round(max(0,total-used),2),used_pct=min(100,round(used/total*100)) if total else 0,bands=bands,top_users=sorted(usage,key=lambda x:x['used_gb'],reverse=True)[:5],avg_used=round(used/n,2) if n else 0,more_users=max(0,n-5))
    def map_user(u):
        used=max(0,int(u.get('used_traffic') or 0))/GB; quota=max(0,int(u.get('data_limit') or 0))/GB
        expire=u.get('expire'); days=0
        try:
            if isinstance(expire,(int,float)): ex=datetime.fromtimestamp(expire,timezone.utc)
            elif expire: ex=datetime.fromisoformat(str(expire).replace('Z','+00:00')); ex=ex.replace(tzinfo=ex.tzinfo or timezone.utc)
            else: ex=None
            if ex: days=max(0,math.ceil((ex-datetime.now(timezone.utc)).total_seconds()/86400))
        except (ValueError,TypeError,OverflowError): pass
        st=str(u.get('status') or '')
        return {'id':int(u['id']),'name':str(u.get('username') or ''),'created_date':str(u.get('created_at') or '')[:10],
                'used_gb':round(used,2),'quota_gb':round(quota,2),'percent':min(100,round(used/quota*100)) if quota else 0,
                'days_left':days,'expire_days':days,'is_expired':st=='expired','enabled':0 if st=='disabled' else 1,
                'is_online':False,'raw_status':st}
    @app.route('/dash/users')
    def users():
        if not current():return redirect('/dash/login')
        try:items=[map_user(x) for x in fetch_users()]
        except (BackendError,ValueError,TypeError,KeyError):return 'خطا در دریافت کاربران',502
        return render_template('users.html',P='/dash',skin_css='glass-soft.css',sub_prefix='/dash/qr',users=items,
          total_users=len(items),active_users=sum(x['raw_status']=='active' for x in items),disabled_users=sum(x['raw_status']=='disabled' for x in items),
          total_used=round(sum(x['used_gb'] for x in items),2),online_users=0,csrf_api=session.get('csrf_api',''))
    def valid_csrf():
        return bool(current() and session.get('csrf_api') and secrets.compare_digest(session['csrf_api'],request.headers.get('X-Hex-CSRF','')))
    def reply_error(msg,code=400): return jsonify(status='error',message=msg),code
    def groups(token):
        result=backend.request('GET','/api/groups',token)
        arr=result.get('groups',[]) if isinstance(result,dict) else result
        ids=[int(x['id']) for x in arr if any(k in str(x.get('name','')).lower() for k in ('jinx royal','jinx prime'))]
        if not ids:raise BackendError('Jinx groups not ready')
        return ids
    def amounts(data, edit=False):
        q=float(data.get('quota_gb' if edit else 'quota',0));days=int(data.get('expire_days' if edit else 'days',0))
        if not math.isfinite(q) or q<=0 or q>1_000_000 or days<=0 or days>36500:raise ValueError('invalid limits')
        return {'data_limit':int(q*GB),'expire':int(time.time()+days*86400)}
    @app.route('/dash/api/add_user',methods=['POST'])
    def add_user():
        if not valid_csrf():return reply_error('unauthorized',403)
        data=request.get_json(silent=True) or {}; name=str(data.get('name','')).strip()
        if not re.fullmatch('[A-Za-z0-9_]{3,32}',name):return reply_error('نام باید ۳ تا ۳۲ حرف انگلیسی، عدد یا _ باشد')
        try:
            payload=amounts(data);payload.update(username=name,status='active',group_ids=groups(current()))
            backend.request('POST','/api/user',current(),payload);return jsonify(status='success')
        except (BackendError,ValueError,TypeError,KeyError):return reply_error('ساخت کاربر ناموفق بود؛ وضعیت هسته و گروه‌ها را بررسی کن.',502)
    @app.route('/dash/api/edit_user/<int:uid>',methods=['POST'])
    def edit_user(uid):
        if not valid_csrf():return reply_error('unauthorized',403)
        try:backend.request('PUT',f'/api/user/by-id/{uid}',current(),amounts(request.get_json(silent=True) or {},True));return jsonify(status='success')
        except (BackendError,ValueError,TypeError):return reply_error('ویرایش ناموفق بود.',502)
    @app.route('/dash/api/delete_user/<int:uid>',methods=['POST'])
    def delete_user(uid):
        if not valid_csrf():return reply_error('unauthorized',403)
        try:backend.request('DELETE',f'/api/user/by-id/{uid}',current());return jsonify(status='success')
        except BackendError:return reply_error('حذف ناموفق بود.',502)
    @app.route('/dash/api/reset_user/<int:uid>',methods=['POST'])
    def reset_user(uid):
        if not valid_csrf():return reply_error('unauthorized',403)
        try:backend.request('POST',f'/api/user/by-id/{uid}/reset',current());return jsonify(status='success')
        except BackendError:return reply_error('بازنشانی ناموفق بود.',502)
    @app.route('/dash/api/toggle_user/<int:uid>',methods=['POST'])
    def toggle_user(uid):
        if not valid_csrf():return reply_error('unauthorized',403)
        try:
            u=backend.request('GET',f'/api/user/by-id/{uid}',current())
            backend.request('PUT',f'/api/user/by-id/{uid}/disabled',current(),{'disabled':str(u.get('status'))!='disabled'})
            return jsonify(status='success')
        except BackendError:return reply_error('تغییر وضعیت ناموفق بود.',502)
    @app.route('/dash/api/user_config/<int:uid>')
    def user_config(uid):
        if not current():return reply_error('unauthorized',401)
        try:
            u=backend.request('GET',f'/api/user/by-id/{uid}',current())
            links=backend.user_links(uid,current())
            conf=[{'title':'Hex '+str(i+1),'desc':str(link).split(':',1)[0].upper(),'config':str(link)} for i,link in enumerate(links) if isinstance(link,str) and link.startswith(('vless://','vmess://','trojan://'))]
            if not conf:
                return reply_error('کانفیگی برای این کاربر یافت نشد؛ وضعیت کاربر و گروه‌های Jinx را بررسی کن.',409)
            sub=u.get('subscription_url','') or ''
            if sub.startswith('/') and not sub.startswith('//'):
                sub='https://'+request.host+sub
            elif not sub.startswith(('https://','http://')):
                sub=''
            return jsonify(status='success',configs=conf,sub=sub,user={'name':u.get('username',''),'uuid':str(uid)})
        except BackendError as exc:
            # Only display a safe HTTP status, never tokens, URLs, or config contents.
            match=re.fullmatch(r'PasarGuard HTTP error (\d{3})',str(exc))
            if match:
                app.logger.warning('config API request failed: HTTP %s', match.group(1))
                return reply_error('دریافت کانفیگ از هسته ناموفق بود (HTTP %s).' % match.group(1),502)
            app.logger.warning('config API unavailable or returned unexpected response')
            return reply_error('ارتباط با هسته یا دریافت کانفیگ ناموفق بود.',502)
    @app.route('/dash/api/online_users')
    def online():
        if not current():return reply_error('unauthorized',401)
        return jsonify(status='error',message='وضعیت آنلاین هنوز متصل نشده است.'),501
    @app.route('/dash/settings')
    def settings():
        if not current():return redirect('/dash/login')
        return render_template('settings.html',P='/dash',skin_css='glass-soft.css',current_username=session.get('username',''),det_host=request.host.split(':')[0],det_port=443,det_tls=True,sub_port=443,sub_tls=True,telegram_token='',telegram_admin_id='',csrf_api=session.get('csrf_api',''))
    @app.route('/dash/api/settings',methods=['POST'])
    def change_settings():
        if not valid_csrf():return reply_error('دسترسی غیرمجاز',403)
        data=request.get_json(silent=True) or {}
        if data.get('action')!='security':return reply_error('این بخش تنظیمات هنوز متصل نشده است.',501)
        username=session.get('username','')
        if not username or data.get('username','').strip()!=username:
            return reply_error('تغییر نام کاربری پشتیبانی نمی‌شود؛ فقط رمز را تغییر بده.',400)
        password=data.get('password','');previous=data.get('current_password','')
        if not isinstance(password,str) or len(password)<8 or len(password)>128:
            return reply_error('رمز جدید باید بین ۸ و ۱۲۸ نویسه باشد.',400)
        try:
            fresh=backend.authenticate(username,previous)
            response=owner_backend._request('POST','/jinx/password',token=fresh,json_body={'new_password':password})
            if not isinstance(response,dict) or not response.get('ok'):return reply_error('تغییر رمز تأیید نشد.',502)
            with lock:tokens.pop(session.get('sid'),None)
            session.clear()
            return jsonify(status='success',message='رمز تغییر کرد. دوباره وارد شو.')
        except BackendError:return reply_error('رمز فعلی یا ارتباط با هسته نامعتبر است؛ رمز جدید را بررسی کن.',502)
    @app.route('/dash/logs')
    def logs():
        if not current():return redirect('/dash/login')
        return render_template('logs.html',P='/dash',skin_css='glass-soft.css',error_events=0,warn_events=0,total_events=0,runtime={'access':{'available':False},'error':{'available':False}})
    @app.route('/dash/<path:rest>',methods=['GET','POST','PUT','DELETE'])
    def disabled(rest): return 'این قابلیت در نسخه آزمایشی هنوز پیاده‌سازی نشده است.',501
    return app

if __name__=='__main__':
    raise SystemExit('Use gunicorn with one worker and HTTPS reverse proxy as documented.')
