"""AIOps+ 自助绑定。原账号来自当前 JMS 会话，中心账号来自一次性 OAuth 授权。"""
import os
import secrets
from urllib.parse import urlencode, urljoin

import requests
from dateutil.relativedelta import relativedelta
from django.conf import settings
from django.core.cache import cache
from django.http import HttpResponseRedirect
from django.urls import reverse
from django.utils import timezone
from rest_framework.response import Response
from rest_framework.views import APIView

from authentication.backends.drf import SessionAuthentication
from authentication.const import ConfirmType
from authentication.permissions import UserConfirmation
from authentication.utils import build_absolute_uri_for_oidc
from common.permissions import IsValidUser
from .views import OIDCAuthRequestView

CLIENT = 'aiops-jms-bind'
STATE_KEY = 'aiops_binding'
SECURITY = '/ui/#/profile/security?tab=AIOps'
BindingConfirmation = UserConfirmation.require(ConfirmType.MFA)


def client_secret():
    return os.getenv('JMS_BIND_CLIENT_SECRET', '')


def reserved(username):
    return not username or username.casefold() in ('admin', 'holger') or username != username.strip()


def enabled(user):
    return settings.AUTH_OPENID and client_secret() and not reserved(user.username)


def callback_uri(request):
    return build_absolute_uri_for_oidc(request, reverse('authentication:openid:bind-callback'))


def post(url, **fields):
    # 与普通登录分开的机密客户端。令牌仅在服务之间传递，不写入浏览器会话。
    response = requests.post(
        url, data=fields, auth=(CLIENT, client_secret()), timeout=12,
        allow_redirects=False, verify=not settings.AUTH_OPENID_IGNORE_SSL_VERIFICATION,
    )
    if response.status_code not in (200, 409):
        raise ValueError('Binding request failed')
    return response.json()


def link(user, action='status', **kwargs):
    endpoint = urljoin(settings.AUTH_OPENID_PROVIDER_TOKEN_ENDPOINT, '../jumpserver-bind/link/')
    return post(endpoint, username=user.username, action=action, **kwargs)['status']


def confirmation(request):
    permission = BindingConfirmation()
    # 绑定始终需要当前用户通过原有验证器或 Passkey 完成身份确认。
    permission.check_confirmation(request)
    if request.session.get('CONFIRM_MFA_METHOD') not in ('otp', 'passkey'):
        raise permission.confirmation_required('missing_confirmation', '请使用身份验证器或 Passkey 确认身份')


class BindingAPI(APIView):
    authentication_classes = (SessionAuthentication,)
    permission_classes = (IsValidUser,)

    def get(self, request):
        if not enabled(request.user):
            return Response({'status': 'disabled'})
        try:
            status = link(request.user)
        except (requests.RequestException, ValueError, KeyError):
            return Response({'status': 'unavailable'}, status=503)
        if status == 'available' and not (
            request.user.mfa_enabled and any(
                backend.name in ('otp', 'passkey') for backend in request.user.active_mfa_backends
            )
        ):
            status = 'need_mfa'
        return Response({'status': status})

    def post(self, request):
        result = self.get(request)
        if result.data['status'] != 'available':
            return result
        confirmation(request)
        verifier = OIDCAuthRequestView.gen_code_verifier()
        state, nonce = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
        request.session[STATE_KEY] = {
            'user': str(request.user.pk), 'username': request.user.username, 'state': state,
            'nonce': nonce, 'verifier': verifier,
        }
        query = urlencode({
            'client_id': CLIENT, 'response_type': 'code', 'scope': 'openid email',
            'redirect_uri': callback_uri(request), 'state': state, 'nonce': nonce,
            'code_challenge_method': 'S256',
            'code_challenge': OIDCAuthRequestView.gen_code_challenge(verifier, 'S256'),
            'prompt': 'consent',
        })
        return Response({'url': settings.AUTH_OPENID_PROVIDER_AUTHORIZATION_ENDPOINT + '?' + query})


class BindingReminder(APIView):
    authentication_classes = (SessionAuthentication,)
    permission_classes = (IsValidUser,)

    def post(self, request):
        user = request.user
        if not enabled(user) or user.is_superuser:
            return Response({'show': False})
        key = f'aiops-binding-reminder:{user.pk}'
        if request.query_params.get('snooze') == '1':
            now = timezone.localtime()
            seconds = int((now + relativedelta(months=6) - now).total_seconds())
            return Response({'show': False, 'saved': bool(cache.touch(key, timeout=seconds))})
        try:
            # Only a confirmed unlinked account can claim the next seven days.
            # add is atomic across tabs, devices and Core workers.
            if cache.get(key) or link(user) != 'available':
                return Response({'show': False})
            show = cache.add(key, True, timeout=7 * 24 * 60 * 60)
        except (requests.RequestException, ValueError, KeyError):
            show = False
        return Response({'show': bool(show)})


class BindingCallback(APIView):
    authentication_classes = (SessionAuthentication,)
    permission_classes = (IsValidUser,)

    def get(self, request):
        def finish(status):
            return HttpResponseRedirect(SECURITY + '&binding=' + status)

        intent = request.session.pop(STATE_KEY, None)
        if not (enabled(request.user) and intent and intent['user'] == str(request.user.pk)
                and intent['username'] == request.user.username
                and secrets.compare_digest(intent['state'].encode(), request.GET.get('state', '').encode())):
            return finish('expired')
        if request.GET.get('error') or not request.GET.get('code'):
            return finish('cancelled')
        from common.exceptions import UserConfirmRequired
        try:
            confirmation(request)
            grant = post(
                settings.AUTH_OPENID_PROVIDER_TOKEN_ENDPOINT, grant_type='authorization_code',
                code=request.GET['code'], redirect_uri=callback_uri(request), code_verifier=intent['verifier'],
            )
            status = link(request.user, 'bind', access_token=grant['access_token'], nonce=intent['nonce'])
        except UserConfirmRequired:
            return finish('expired')
        except (requests.RequestException, ValueError, KeyError):
            return finish('failed')
        return finish(status if status in ('bound', 'conflict') else 'failed')
