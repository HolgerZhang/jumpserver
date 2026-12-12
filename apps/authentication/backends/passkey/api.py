import time

from django.conf import settings
from django.contrib.auth import SESSION_KEY
from django.http import JsonResponse
from django.shortcuts import redirect, render
from django.utils.translation import gettext as _
from rest_framework.decorators import action
from rest_framework.permissions import IsAuthenticated, AllowAny
from rest_framework.response import Response

from authentication.errors import MFAFailedError
from authentication.mixins import AuthMixin
from common.api import JMSModelViewSet
from .fido import register_begin, register_complete, auth_begin, auth_complete
from .models import Passkey
from .serializer import PasskeySerializer
from ...const import ConfirmType, MFAType, OTP_BIND_AFTER_MFA_SESSION_KEY
from ...permissions import UserConfirmation
from ...views import FlashMessageMixin


class PasskeyViewSet(AuthMixin, FlashMessageMixin, JMSModelViewSet):
    serializer_class = PasskeySerializer
    permission_classes = (IsAuthenticated,)

    def get_permissions(self):
        if self.is_swagger_request():
            return super().get_permissions()
        if self.action == 'register':
            self.permission_classes = [
                IsAuthenticated, UserConfirmation.require(ConfirmType.PASSWORD)
            ]
        return super().get_permissions()

    def get_queryset(self):
        return Passkey.objects.filter(user=self.request.user)

    @action(methods=['get', 'post'], detail=False, url_path='register')
    def register(self, request):
        if request.user.source != 'local':
            return JsonResponse({'error': _('Only register passkey for local user')}, status=400)
        if request.method == 'GET':
            register_data, state = register_begin(request)
            return JsonResponse(dict(register_data))
        else:
            passkey = register_complete(request)
            return JsonResponse({'id': passkey.id.__str__(), 'name': passkey.name})

    @action(methods=['get'], detail=False, url_path='login', permission_classes=[AllowAny])
    def login(self, request):
        confirm_mfa = request.GET.get('mfa')
        if confirm_mfa and not self.is_oidc_login_mfa(request.session):
            request.session['passkey_confirm_mfa'] = '1'
        return render(request, 'authentication/passkey.html', {})

    def redirect_to_error(self, error):
        self.send_auth_signal(success=False, username='unknown', reason='passkey')
        return render(self.request, 'authentication/passkey.html', {'error': error})

    @action(methods=['get', 'post'], detail=False, url_path='auth', permission_classes=[AllowAny])
    def auth(self, request):
        mfa_user = None
        if self.is_oidc_login_mfa(request.session):
            # 只验证本次 OIDC 登录的账号，保留原登录来源和后续审批流程。
            request.session.pop('passkey_confirm_mfa', None)
            mfa_user = request.user
            if (not mfa_user.is_authenticated or str(mfa_user.pk) != request.session.get(SESSION_KEY)
                    or not mfa_user.is_valid
                    or not mfa_user.get_active_mfa_backend_by_type(MFAType.Passkey.value)
                    or self.check_mfa_is_block(mfa_user.username, self.get_request_ip(), raise_exception=False)):
                return redirect('authentication:login-mfa')

        if request.method == 'GET':
            auth_data = auth_begin(request, mfa_user=mfa_user)
            return JsonResponse(dict(auth_data))

        try:
            user = auth_complete(request, mfa_user=mfa_user)
        except ValueError as e:
            if mfa_user is not None:
                failure = MFAFailedError(
                    username=mfa_user.username, request=request, ip=self.get_request_ip(),
                    mfa_type=MFAType.Passkey.value, error=str(e),
                )
                return render(request, 'authentication/passkey.html', {'error': failure.msg})
            return self.redirect_to_error(str(e))

        if not user:
            return self.redirect_to_error(_('Auth failed'))

        if mfa_user is not None:
            self.mark_mfa_ok(MFAType.Passkey.value, mfa_user)
            if request.session.pop(OTP_BIND_AFTER_MFA_SESSION_KEY, None):
                return redirect('authentication:user-otp-enable-start')
            return self.redirect_to_guard_view()

        confirm_mfa = request.session.get('passkey_confirm_mfa')
        # 如果开启了安全模式，Passkey 不能作为 MFA
        if confirm_mfa and not settings.SAFE_MODE:
            request.session['CONFIRM_LEVEL'] = ConfirmType.values.index('mfa') + 1
            request.session['CONFIRM_TIME'] = int(time.time())
            request.session['CONFIRM_TYPE'] = ConfirmType.MFA
            request.session['passkey_confirm_mfa'] = ''
            return Response('ok')

        try:
            self.check_oauth2_auth(user, settings.AUTH_BACKEND_PASSKEY)
            # 如果开启了安全模式，passkey 不能作为 MFA
            if not settings.SAFE_MODE:
                self.mark_mfa_ok('passkey', user)
            return self.redirect_to_guard_view()
        except Exception as e:
            msg = getattr(e, 'msg', '') or str(e)
            return self.redirect_to_error(msg)
