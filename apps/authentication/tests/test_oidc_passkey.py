from unittest.mock import Mock, patch

from django.conf import settings
from django.contrib.auth import BACKEND_SESSION_KEY, SESSION_KEY
from django.http import HttpResponse
from django.test import RequestFactory, SimpleTestCase
from django.urls import resolve, reverse

from authentication.backends.passkey import fido
from authentication.backends.passkey.api import PasskeyViewSet
from authentication.const import OTP_BIND_AFTER_MFA_SESSION_KEY
from authentication.middleware import MFAMiddleware, ThirdPartyLoginMiddleware


class OIDCPasskeyTest(SimpleTestCase):
    def setUp(self):
        self.user = Mock(pk='member', username='member', is_valid=True,
                         is_authenticated=True, is_anonymous=False)
        self.request = RequestFactory().post(reverse('api-auth:passkey-auth'))
        self.request.user = self.user
        self.request.session = {
            BACKEND_SESSION_KEY: settings.AUTH_BACKEND_OIDC_CODE,
            SESSION_KEY: self.user.pk, 'auth_mfa_required': 1,
        }
        self.view = PasskeyViewSet()
        self.view.request = self.request
        self.view.check_mfa_is_block = Mock(return_value=None)

    def test_only_passkey_login_and_auth_are_available_during_oidc_mfa(self):
        middleware = MFAMiddleware(lambda request: HttpResponse())

        def status(method, action):
            self.request.method = method
            self.request.path = reverse('api-auth:passkey-' + action)
            self.request.resolver_match = resolve(self.request.path)
            return middleware(self.request).status_code

        self.assertEqual(status('GET', 'login'), 200)
        self.assertEqual(status('GET', 'auth'), 200)
        self.assertEqual(status('POST', 'auth'), 200)
        self.assertEqual(status('POST', 'login'), 302)
        self.assertEqual(status('GET', 'register'), 302)
        self.assertEqual(status('GET', 'list'), 302)
        self.request.session[BACKEND_SESSION_KEY] = 'other'
        self.assertEqual(status('GET', 'login'), 302)
        self.assertEqual(status('POST', 'auth'), 302)

    def test_pending_login_review_keeps_mfa_then_goes_to_guard(self):
        request = self.request
        request.resolver_match = resolve(request.path)
        request.session.update(auth_third_party_required=1, auth_confirm_required=1)
        middleware = ThirdPartyLoginMiddleware(lambda r: HttpResponse())
        middleware.check_is_block = Mock()
        middleware._check_login_acl = Mock()
        self.assertEqual(middleware(request).status_code, 200)
        middleware._check_login_acl.assert_called_once()
        self.assertTrue(request.session['auth_confirm_required'])
        request.session['auth_mfa_required'] = 0
        self.assertEqual(middleware(request).url, reverse('authentication:login-guard'))
        self.assertTrue(request.session['auth_confirm_required'])

    @patch('authentication.backends.passkey.api.auth_complete')
    def test_disabled_blocked_or_different_user_cannot_complete_mfa(self, complete):
        for condition in ('disabled', 'blocked', 'invalid', 'different'):
            with self.subTest(condition=condition):
                self.user.get_active_mfa_backend_by_type.return_value = condition != 'disabled'
                self.user.is_valid = condition != 'invalid'
                self.view.check_mfa_is_block.return_value = condition == 'blocked'
                self.request.session[SESSION_KEY] = 'other' if condition == 'different' else self.user.pk
                result = self.view.auth(self.request)
                self.assertEqual(result.url, reverse('authentication:login-mfa'))
                self.assertTrue(self.request.session['auth_mfa_required'])
                complete.assert_not_called()

    @patch('authentication.mixins.MFABlockUtils')
    @patch('authentication.backends.passkey.api.auth_complete')
    def test_mfa_keeps_oidc_and_does_not_confirm_sensitive_operations(self, complete, block):
        complete.return_value = self.user
        self.view.check_oauth2_auth = Mock()
        session = self.request.session
        session['passkey_confirm_mfa'] = '1'
        self.assertEqual(self.view.auth(self.request).url, reverse('authentication:login-guard'))
        self.view.check_oauth2_auth.assert_not_called()
        self.assertEqual(session[BACKEND_SESSION_KEY], settings.AUTH_BACKEND_OIDC_CODE)
        self.assertFalse(session['auth_mfa_required'])
        self.assertEqual(session['auth_mfa_type'], 'passkey')
        self.assertEqual(session['auth_mfa_username'], self.user.username)
        self.assertNotIn('CONFIRM_TYPE', session)
        self.assertNotIn('passkey_confirm_mfa', session)

    @patch('authentication.mixins.MFABlockUtils')
    @patch('authentication.backends.passkey.api.auth_complete')
    def test_pending_otp_binding_is_resumed(self, complete, block):
        complete.return_value = self.user
        self.request.session[OTP_BIND_AFTER_MFA_SESSION_KEY] = 1
        result = self.view.auth(self.request)
        self.assertEqual(result.url, reverse('authentication:user-otp-enable-start'))
        self.assertNotIn(OTP_BIND_AFTER_MFA_SESSION_KEY, self.request.session)

    @patch('authentication.errors.failed.post_auth_failed')
    @patch('authentication.errors.failed.MFABlockUtils')
    @patch('authentication.backends.passkey.api.render')
    @patch('authentication.backends.passkey.api.auth_complete', side_effect=ValueError('invalid'))
    def test_failed_verification_counts_once_for_current_user(self, complete, render, block, failed):
        self.view.auth(self.request)
        block.return_value.incr_failed_count.assert_called_once()
        failed.send.assert_called_once()
        self.assertEqual(failed.send.call_args.kwargs['username'], self.user.username)
        self.assertTrue(self.request.session['auth_mfa_required'])
        self.assertNotIn('auth_mfa', self.request.session)

    @patch.object(fido, 'get_server')
    def test_challenge_requires_its_owner_and_is_consumed_on_failure(self, server):
        session = self.request.session
        session['fido2_state'] = {'challenge': 'unrelated'}
        self.request.data = {'passkeys': '{"id":"missing"}'}
        for owner in (None, 'other', self.user.pk):
            with self.subTest(owner=owner), patch.object(fido.Passkey.objects, 'filter') as keys:
                if owner:
                    session['oidc_passkey_mfa'] = (owner, {'challenge': 'login'})
                active = keys.return_value
                active.filter.return_value.filter.return_value.first.return_value = None
                with self.assertRaises(ValueError):
                    fido.auth_complete(self.request, mfa_user=self.user)
                if owner == self.user.pk:
                    keys.assert_called_once_with(is_active=True)
                    active.filter.assert_called_once_with(user=self.user)
                self.assertNotIn('oidc_passkey_mfa', session)
                self.assertTrue(session['auth_mfa_required'])
                self.assertEqual(session['fido2_state'], {'challenge': 'unrelated'})
                server.return_value.authenticate_complete.assert_not_called()
