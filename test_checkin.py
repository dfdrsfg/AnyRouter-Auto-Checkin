import unittest
from unittest.mock import Mock, patch

import requests
import app


def response(status=200, payload=None, json_error=None):
    result = Mock()
    result.status_code = status
    if json_error:
        result.json.side_effect = json_error
    else:
        result.json.return_value = payload
    return result


class UserInfoTests(unittest.TestCase):
    def test_success(self):
        session = Mock()
        session.get.return_value = response(payload={'success': True, 'data': {'quota': 500000, 'id': 12}})
        self.assertEqual(app.get_user_info(session, {})['id'], 12)

    def test_auth_failure_is_distinct(self):
        session = Mock()
        session.get.return_value = response(status=401)
        with self.assertRaisesRegex(app.CheckinError, 'HTTP 401'):
            app.get_user_info(session, {})

    def test_waf_and_network_not_mislabeled_as_expired_cookie(self):
        session = Mock()
        session.get.return_value = response(json_error=ValueError('HTML challenge'))
        with self.assertRaisesRegex(app.CheckinError, '未返回 JSON'):
            app.get_user_info(session, {})
        session.get.side_effect = requests.Timeout('sensitive token should never be shown')
        with self.assertRaisesRegex(app.CheckinError, 'Timeout') as error:
            app.get_user_info(session, {})
        self.assertNotIn('sensitive token', str(error.exception))


class CheckinTests(unittest.TestCase):
    def setUp(self):
        self.session = Mock()

    def test_explicit_success(self):
        self.session.post.return_value = response(payload={'success': True})
        self.assertTrue(app.do_check_in(self.session, {}))

    def test_already_checked_is_success(self):
        self.session.post.return_value = response(payload={'success': False, 'message': '今日已签到'})
        self.assertTrue(app.do_check_in(self.session, {}))

    def test_explicit_failure_overrides_code_zero(self):
        self.session.post.return_value = response(payload={'success': False, 'code': 0})
        with self.assertRaises(app.CheckinError):
            app.do_check_in(self.session, {})

    def test_html_never_counts_as_success(self):
        self.session.post.return_value = response(json_error=ValueError('success in html'))
        with self.assertRaisesRegex(app.CheckinError, '未返回 JSON'):
            app.do_check_in(self.session, {})

    def test_http_failure_is_failure(self):
        self.session.post.return_value = response(status=500)
        with self.assertRaisesRegex(app.CheckinError, 'HTTP 500'):
            app.do_check_in(self.session, {})

    def test_timeout_is_not_retried(self):
        self.session.post.side_effect = requests.Timeout('secret')
        with self.assertRaisesRegex(app.CheckinError, '结果未知'):
            app.do_check_in(self.session, {})
        self.session.post.assert_called_once()

    @patch.object(app, 'get_waf_cookies', return_value={})
    @patch.object(app, 'get_user_info', return_value={'quota': 500000})
    @patch.object(app, 'do_check_in', side_effect=app.CheckinError('签到失败'))
    @patch.object(app, 'send_telegram')
    @patch.object(app, 'USER_ID', '123')
    @patch.object(app, 'SESSION', 'cookie')
    def test_failure_exits_nonzero_and_notifies(self, notify, checkin, user_info, waf):
        with self.assertRaises(SystemExit) as result:
            app.main()
        self.assertEqual(result.exception.code, 1)
        self.assertIn('签到失败', notify.call_args.args[0])
        self.assertNotIn('签到成功或今日已签到', notify.call_args.args[0])

    @patch.object(app, 'get_waf_cookies')
    @patch.object(app, 'USER_ID', '')
    @patch.object(app, 'SESSION', 'cookie')
    def test_missing_user_id_is_rejected_before_network(self, waf):
        with self.assertRaisesRegex(app.CheckinError, 'USER_ID'):
            app.run_checkin()
        waf.assert_not_called()


if __name__ == '__main__':
    unittest.main()
