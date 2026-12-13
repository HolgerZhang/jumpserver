from unittest.mock import Mock, patch

from django.test import SimpleTestCase, override_settings

from authentication.backends.oidc import binding


@override_settings(AUTH_OPENID=True)
class BindingReminderTest(SimpleTestCase):
    def setUp(self):
        self.user = Mock(pk='member', username='member', is_superuser=False)
        self.request = Mock(user=self.user)
        self.view = binding.BindingReminder()
        self.cache = self.enterContext(patch.object(binding, 'cache'))
        self.cache.get.return_value = None
        self.link = self.enterContext(patch.object(binding, 'link', return_value='available'))
        self.enterContext(patch.object(binding, 'client_secret', return_value='local-test'))

    def test_skip_privileged_and_reserved_names(self):
        self.user.is_superuser = True
        self.assertFalse(self.view.post(self.request).data['show'])
        self.user.is_superuser = False
        for name in ('admin', 'HOLGER'):
            self.user.username = name
            self.assertFalse(self.view.post(self.request).data['show'])
        self.link.assert_not_called()

    def test_no_claim_for_existing_links_or_unavailable_service(self):
        for state in ('bound', 'revoked', 'conflict', 'unavailable'):
            self.link.return_value = state
            self.assertFalse(self.view.post(self.request).data['show'])
        self.link.side_effect = binding.requests.Timeout()
        self.assertFalse(self.view.post(self.request).data['show'])
        self.cache.add.assert_not_called()

    def test_only_one_claim_per_user_per_week(self):
        self.cache.add.side_effect = (True, False)
        self.assertTrue(self.view.post(self.request).data['show'])
        self.cache.add.assert_called_once_with('aiops-binding-reminder:member', True, timeout=604800)
        self.assertFalse(self.view.post(self.request).data['show'])
        self.cache.get.return_value = True
        self.assertFalse(self.view.post(self.request).data['show'])
        self.assertEqual(self.link.call_count, 2)

    def test_snooze_only_extends_current_users_reminder(self):
        self.request.query_params = {'snooze': '1'}
        self.cache.touch.return_value = True
        result = self.view.post(self.request).data
        self.assertEqual(result, {'show': False, 'saved': True})
        key, = self.cache.touch.call_args.args
        self.assertEqual(key, 'aiops-binding-reminder:member')
        seconds = self.cache.touch.call_args.kwargs['timeout']
        self.assertTrue(181 * 86400 <= seconds <= 184 * 86400)
        self.link.assert_not_called()
