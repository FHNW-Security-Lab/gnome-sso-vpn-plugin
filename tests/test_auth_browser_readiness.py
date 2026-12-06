"""Real Chromium regression fixtures; all HTTP requests are served locally."""
import sys
import time
import unittest
from contextlib import nullcontext
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'src/python'))
from core.auth import (
    _password_form_hydrated, _combined_action_pattern,
    MICROSOFT_PASSWORD_METHOD_LABELS, MICROSOFT_TOTP_DIRECT_SELECTORS,
    do_saml_auth,
)
from playwright.sync_api import sync_playwright


class BrowserReadinessTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.playwright = sync_playwright().start()
        try:
            cls.browser = cls.playwright.chromium.launch(headless=True, args=['--no-sandbox'])
        except Exception:
            cls.playwright.stop()
            raise

    @classmethod
    def tearDownClass(cls):
        cls.browser.close()
        cls.playwright.stop()

    def setUp(self):
        self.page = self.browser.new_page()
        self.page.route('**/*', lambda route: route.fulfill(body='<html><body></body></html>', content_type='text/html'))
        self.page.goto('https://login.microsoftonline.com/local-fixture')

    def tearDown(self):
        self.page.close()

    def test_visible_password_waits_for_binding_then_submits_once(self):
        self.page.set_content('''<form data-bind="submit: login">
          <input type="password" autocomplete="current-password">
          <button type="submit">Anmelden</button></form>
          <script>window.ko = {contextFor: () => window.bound ? {} : undefined};
          window.submissions = 0;</script>''')
        password = self.page.locator('input[type=password]')
        self.assertTrue(password.is_visible())
        self.assertTrue(password.is_enabled())
        self.assertFalse(_password_form_hydrated(password, 'anyconnect'))
        self.page.evaluate('''() => {
          document.querySelector('form').onsubmit = e => {
            e.preventDefault(); window.submissions++;
          };
          window.bound = true;
        }''')
        self.assertTrue(_password_form_hydrated(password, 'anyconnect'))
        password.fill('fixture-only')
        self.page.get_by_role('button', name='Anmelden').click()
        self.assertEqual(self.page.evaluate('window.submissions'), 1)

    def test_changed_ids_and_ready_non_knockout_form_take_fast_path(self):
        self.page.set_content('<form><input id="new-password-id" type="password"></form>')
        self.assertTrue(_password_form_hydrated(self.page.locator('input'), 'anyconnect'))

    def test_detached_field_is_reacquired_instead_of_entered(self):
        self.page.set_content('<form><input type="password"></form>')
        old = self.page.query_selector('input')
        self.page.evaluate("document.querySelector('input').remove()")
        self.assertFalse(_password_form_hydrated(old, 'anyconnect'))

    def test_other_provider_and_gp_do_not_wait_for_microsoft_binding(self):
        self.page.set_content('''<input type="password" data-bind="value: pass">
            <script>window.ko = {contextFor: () => undefined};</script>''')
        self.assertTrue(_password_form_hydrated(self.page.locator('input'), 'gp'))
        self.page.goto('https://vpn.example.test/local-fixture')
        self.page.set_content('<input type="password">')
        self.assertTrue(_password_form_hydrated(self.page.locator('input'), 'anyconnect'))

    def test_translated_password_choices_use_real_role_controls(self):
        for label in ('Use my password', 'Mein Kennwort verwenden',
                      'Utiliser mon mot de passe', 'Usa la password'):
            with self.subTest(label=label):
                self.page.set_content('<button></button>')
                self.page.locator('button').evaluate('(el, label) => el.textContent = label', label)
                self.assertEqual(self.page.get_by_role('button', name=_combined_action_pattern(
                    MICROSOFT_PASSWORD_METHOD_LABELS)).count(), 1)

    def test_totp_metadata_survives_unknown_language_and_changed_id(self):
        self.page.set_content('<button id="new-totp-choice" data-value="PhoneAppOTP">確認コード</button>')
        self.assertEqual(self.page.locator(','.join(MICROSOFT_TOTP_DIRECT_SELECTORS)).count(), 1)

    def test_check_authenticator_prompt_leaves_pending_password_for_totp(self):
        """Run the real auth loop against a local, fully routed Microsoft flow."""
        context = self.browser.new_context()
        posts = []
        progress = []

        def route_request(route):
            request = route.request
            if request.method == 'POST':
                posts.append(request.url)
            if '/+CSCOE+/' in request.url:
                route.fulfill(content_type='text/html', body='''<script>
                    location.replace('https://login.microsoftonline.com/local-fixture');
                </script>''')
            elif request.url.endswith('/local-fixture'):
                route.fulfill(content_type='text/html', body='''
                    <form method="post" action="/password">
                      <input id="i0118" name="passwd" type="password"
                        autocomplete="current-password">
                      <button type="submit">Sign in</button>
                    </form>''')
            elif request.url.endswith('/password'):
                route.fulfill(content_type='text/html', body='''
                    <h1>Check your Authenticator app</h1>
                    <div id="idRichContext_DisplaySign">42</div>
                    <button id="idA_SAASTO_Proofs">Sign in another way</button>
                    <script>
                      document.querySelector('button').onclick = () => {
                        document.body.innerHTML =
                          '<button data-value="PhoneAppOTP">Use a verification code</button>';
                        document.querySelector('button').onclick = () => {
                          document.body.innerHTML =
                            '<form method="post" action="https://vpn.fixture.test/success">' +
                            '<input id="idTxtBx_SAOTCC_OTC" name="otc" autocomplete="one-time-code">' +
                            '<button type="submit">Verify</button></form>';
                        };
                      };
                    </script>''')
            elif request.url == 'https://vpn.fixture.test/success':
                context.add_cookies([
                    {'name': name, 'value': 'fixture-only',
                     'url': 'https://vpn.fixture.test'}
                    for name in ('webvpn', 'webvpnc')
                ])
                route.fulfill(content_type='text/html', body='<p>Connected</p>')
            else:
                route.abort()

        context.route('**/*', route_request)
        chromium = SimpleNamespace(
            executable_path=self.playwright.chromium.executable_path,
            launch_persistent_context=lambda *args, **kwargs: context,
        )
        deadline = time.monotonic() + 20
        try:
            with patch('core.auth.sync_playwright', return_value=nullcontext(
                SimpleNamespace(chromium=chromium)
            )), patch('core.auth.generate_totp', return_value='123456'), patch(
                'core.auth.seconds_until_totp_rotation', return_value=20
            ):
                cookies = do_saml_auth(
                    'vpn.fixture.test', 'fixture@example.test', 'fixture-password',
                    totp_secret='fixture-only', mfa_preference='totp',
                    disable_browser_session_cache=True,
                    cancel_callback=lambda: time.monotonic() > deadline,
                    progress_callback=progress.append,
                )
        except Exception as exc:
            self.fail(f'Fixture failed: {exc}; progress={progress}; posts={posts}')
        finally:
            context.close()

        self.assertEqual(set(cookies), {'webvpn', 'webvpnc'})
        self.assertEqual(posts, [
            'https://login.microsoftonline.com/password',
            'https://vpn.fixture.test/success',
        ])
        self.assertIn('mfa-number-match-detected', progress)
        self.assertIn('mfa-alternate-methods-opened', progress)
        self.assertIn('mfa-totp-submitted', progress)
        self.assertEqual(progress.count('password-action-submitted'), 1)
        self.assertEqual(progress.count('mfa-totp-submitted'), 1)

    def test_fhnw_moveoffscreen_decoy_and_remotengc_switch_to_password_and_totp(self):
        """Ignore Microsoft's hidden moveOffScreen password decoy and leave RemoteNGC for password+TOTP."""
        context = self.browser.new_context()
        posts = []
        progress = []
        state = {'decoy_values': [], 'device_code_polls': 0}

        def route_request(route):
            request = route.request
            if request.method == 'POST':
                posts.append(request.url)
            if '/+CSCOE+/' in request.url:
                route.fulfill(content_type='text/html', body='''<script>
                    location.replace('https://login.microsoftonline.com/fhnw-tenant/saml2');
                </script>''')
            elif request.url.endswith('/fhnw-tenant/saml2'):
                route.fulfill(content_type='text/html', body='''
                    <style>
                      .moveOffScreen {
                        position: fixed; right: 0; bottom: 0;
                        width: 10px; height: 13px; opacity: 0; overflow: clip;
                      }
                    </style>
                    <form id="i0281" method="post" action="/fhnw-tenant/login">
                      <input id="i0116" name="loginfmt" type="email" value="">
                      <input id="i0118" name="passwd" type="password"
                        class="moveOffScreen" tabindex="-1" aria-hidden="true">
                      <input id="idSIButton9" type="submit" value="Next">
                    </form>
                    <script>
                      let pollTimer = null;
                      function renderRemoteNgc() {
                        history.pushState({}, '', '/fhnw-tenant/saml2#remotengc');
                        document.body.innerHTML =
                          '<h1>Approve sign in</h1>' +
                          '<div id="idDiv_RemoteNGC_PollingDescription">' +
                          'Open your Authenticator app and approve the request. Enter the number if prompted.</div>' +
                          '<div id="idRemoteNGC_DisplaySign" class="displaySign">42</div>' +
                          '<a id="idA_PWD_SwitchToPassword" href="#">Use your password instead</a>';
                        pollTimer = setInterval(() => {
                          fetch('https://login.microsoftonline.com/common/DeviceCodeStatus', {
                            method: 'POST',
                            headers: {'Content-Type': 'application/json'},
                            body: JSON.stringify({sessionId: 'rngc-1'}),
                          }).catch(() => {});
                        }, 120);
                        document.getElementById('idA_PWD_SwitchToPassword').onclick = (e) => {
                          e.preventDefault();
                          if (pollTimer) { clearInterval(pollTimer); pollTimer = null; }
                          history.pushState({}, '', '/fhnw-tenant/saml2#password');
                          document.body.innerHTML =
                            '<form method="post" action="/fhnw-tenant/login">' +
                            '<input id="i0118" name="passwd" type="password" autocomplete="current-password">' +
                            '<button type="submit">Sign in</button></form>';
                        };
                      }
                      document.getElementById('i0281').onsubmit = (e) => {
                        e.preventDefault();
                        const decoy = document.getElementById('i0118').value;
                        fetch('https://login.microsoftonline.com/common/GetCredentialType?mkt=en-US', {
                          method: 'POST',
                          headers: {'Content-Type': 'application/json'},
                          body: JSON.stringify({
                            username: document.getElementById('i0116').value,
                            decoyValue: decoy,
                          }),
                        }).then(() => renderRemoteNgc());
                      };
                    </script>''')
            elif '/common/GetCredentialType' in request.url:
                import json as _json
                payload = _json.loads(request.post_data or '{}')
                state['decoy_values'].append(payload.get('decoyValue', ''))
                route.fulfill(
                    content_type='application/json',
                    body='{"Credentials":{"PrefCredential":2,"HasPassword":true}}',
                )
            elif '/common/DeviceCodeStatus' in request.url:
                state['device_code_polls'] += 1
                route.fulfill(
                    content_type='application/json',
                    body='{"state":"pending"}',
                )
            elif request.url.endswith('/fhnw-tenant/login'):
                route.fulfill(content_type='text/html', body='''
                    <h1>Approve sign in request</h1>
                    <p>Enter the number shown to sign in</p>
                    <div id="idRichContext_DisplaySign">73</div>
                    <a id="idA_SAASTO_Proofs" href="#">I can't use my Microsoft Authenticator app right now</a>
                    <script>
                      document.getElementById('idA_SAASTO_Proofs').onclick = (e) => {
                        e.preventDefault();
                        document.body.innerHTML =
                          '<h1>Verify your identity</h1>' +
                          '<button data-value="PhoneAppOTP">Use a verification code</button>';
                        document.querySelector('button').onclick = () => {
                          document.body.innerHTML =
                            '<form method="post" action="/fhnw-tenant/verify">' +
                            '<input id="idTxtBx_SAOTCC_OTC" name="otc" autocomplete="one-time-code">' +
                            '<button type="submit">Verify</button></form>';
                        };
                      };
                    </script>''')
            elif request.url.endswith('/fhnw-tenant/verify'):
                route.fulfill(content_type='text/html', body='''
                    <h1>Stay signed in?</h1>
                    <form method="post" action="https://vpn.fixture.test/success">
                      <button id="idSIButton9" type="submit">Yes</button>
                    </form>''')
            elif request.url == 'https://vpn.fixture.test/success':
                context.add_cookies([
                    {'name': name, 'value': 'fixture-only',
                     'url': 'https://vpn.fixture.test'}
                    for name in ('webvpn', 'webvpnc')
                ])
                route.fulfill(content_type='text/html', body='<p>Connected</p>')
            else:
                route.abort()

        context.route('**/*', route_request)
        chromium = SimpleNamespace(
            executable_path=self.playwright.chromium.executable_path,
            launch_persistent_context=lambda *args, **kwargs: context,
        )
        deadline = time.monotonic() + 20
        try:
            with patch('core.auth.sync_playwright', return_value=nullcontext(
                SimpleNamespace(chromium=chromium)
            )), patch('core.auth.generate_totp', return_value='123456'), patch(
                'core.auth.seconds_until_totp_rotation', return_value=20
            ):
                cookies = do_saml_auth(
                    'vpn.fixture.test', 'fixture@fhnw.ch', 'fixture-password',
                    totp_secret='fixture-only', mfa_preference='totp',
                    disable_browser_session_cache=True,
                    cancel_callback=lambda: time.monotonic() > deadline,
                    progress_callback=progress.append,
                )
        except Exception as exc:
            self.fail(f'Fixture failed: {exc}; progress={progress}; posts={posts}')
        finally:
            context.close()

        self.assertEqual(set(cookies), {'webvpn', 'webvpnc'})
        # The hidden moveOffScreen decoy must never receive the user's password.
        self.assertEqual(state['decoy_values'], [''])
        self.assertIn('username-submitted', progress)
        self.assertIn('primary-authenticator-password-selected', progress)
        self.assertIn('mfa-totp-submitted', progress)
        self.assertIn('microsoft-kmsi-accepted', progress)
        self.assertEqual(progress.count('password-action-submitted'), 1)
        self.assertEqual(progress.count('mfa-totp-submitted'), 1)
        self.assertIn('https://login.microsoftonline.com/fhnw-tenant/login', posts)

    def test_fhnw_remotengc_three_creds_switches_through_primary_picker_under_totp(self):
        """RemoteNGC with Sign-in-another-way opens the primary picker and enters password under mfa-preference=totp."""
        context = self.browser.new_context()
        progress = []

        def route_request(route):
            request = route.request
            if '/+CSCOE+/' in request.url:
                route.fulfill(content_type='text/html', body='''<script>
                    location.replace('https://login.microsoftonline.com/fhnw-tenant/saml2');
                </script>''')
            elif request.url.endswith('/fhnw-tenant/saml2'):
                route.fulfill(content_type='text/html', body='''
                    <form id="uform" method="post" action="/fhnw-tenant/login">
                      <input id="i0116" name="loginfmt" type="email">
                      <input id="i0118" name="passwd" type="password"
                        class="moveOffScreen" tabindex="-1" aria-hidden="true"
                        style="opacity:0;width:10px;height:13px;position:fixed;">
                      <button id="idSIButton9" type="submit">Next</button>
                    </form>
                    <script>
                      document.getElementById('uform').onsubmit = (e) => {
                        e.preventDefault();
                        document.body.innerHTML =
                          '<h1>Approve sign in</h1>' +
                          '<div id="idRemoteNGC_DisplaySign" class="displaySign">19</div>' +
                          '<a id="idA_PWD_SwitchToCredPicker" href="#">Sign in another way</a>';
                        document.getElementById('idA_PWD_SwitchToCredPicker').onclick = (ev) => {
                          ev.preventDefault();
                          document.body.innerHTML =
                            '<h1>Choose a way to sign in</h1>' +
                            '<button data-value="Password">Use my password</button>';
                          document.querySelector('button').onclick = () => {
                            document.body.innerHTML =
                              '<form method="post" action="/fhnw-tenant/login">' +
                              '<input id="i0118" name="passwd" type="password" autocomplete="current-password">' +
                              '<button type="submit">Sign in</button></form>';
                          };
                        };
                      };
                    </script>''')
            elif request.url.endswith('/fhnw-tenant/login'):
                route.fulfill(content_type='text/html', body='''
                    <form method="post" action="https://vpn.fixture.test/success">
                      <input id="idTxtBx_SAOTCC_OTC" name="otc" autocomplete="one-time-code">
                      <button type="submit">Verify</button>
                    </form>''')
            elif request.url == 'https://vpn.fixture.test/success':
                context.add_cookies([
                    {'name': name, 'value': 'fixture-only',
                     'url': 'https://vpn.fixture.test'}
                    for name in ('webvpn', 'webvpnc')
                ])
                route.fulfill(content_type='text/html', body='<p>Connected</p>')
            else:
                route.abort()

        context.route('**/*', route_request)
        chromium = SimpleNamespace(
            executable_path=self.playwright.chromium.executable_path,
            launch_persistent_context=lambda *args, **kwargs: context,
        )
        deadline = time.monotonic() + 20
        try:
            with patch('core.auth.sync_playwright', return_value=nullcontext(
                SimpleNamespace(chromium=chromium)
            )), patch('core.auth.generate_totp', return_value='123456'), patch(
                'core.auth.seconds_until_totp_rotation', return_value=20
            ):
                cookies = do_saml_auth(
                    'vpn.fixture.test', 'fixture@fhnw.ch', 'fixture-password',
                    totp_secret='fixture-only', mfa_preference='totp',
                    disable_browser_session_cache=True,
                    cancel_callback=lambda: time.monotonic() > deadline,
                    progress_callback=progress.append,
                )
        except Exception as exc:
            self.fail(f'Fixture failed: {exc}; progress={progress}')
        finally:
            context.close()

        self.assertEqual(set(cookies), {'webvpn', 'webvpnc'})
        self.assertIn('username-submitted', progress)
        self.assertIn('primary-picker-password-selected', progress)
        self.assertEqual(progress.count('password-action-submitted'), 1)
        self.assertEqual(progress.count('mfa-totp-submitted'), 1)

    def test_fhnw_remotengc_push_mode_notifies_number_match_and_completes(self):
        """In explicit push mode, RemoteNGC shows the two-digit desktop notification."""
        context = self.browser.new_context()
        progress = []
        notified = []

        def route_request(route):
            request = route.request
            if '/+CSCOE+/' in request.url:
                route.fulfill(content_type='text/html', body='''<script>
                    location.replace('https://login.microsoftonline.com/fhnw-tenant/saml2');
                </script>''')
            elif request.url.endswith('/fhnw-tenant/saml2'):
                route.fulfill(content_type='text/html', body='''
                    <form id="uform" method="post" action="/fhnw-tenant/login">
                      <input id="i0116" name="loginfmt" type="email">
                      <button id="idSIButton9" type="submit">Next</button>
                    </form>
                    <script>
                      document.getElementById('uform').onsubmit = (e) => {
                        e.preventDefault();
                        document.body.innerHTML =
                          '<h1>Approve sign in</h1>' +
                          '<div id="idDiv_RemoteNGC_PollingDescription">' +
                          'Approve the request we sent to your phone to sign in.</div>' +
                          '<div id="idRemoteNGC_DisplaySign" class="displaySign">84</div>' +
                          '<a id="idA_PWD_SwitchToPassword" href="#">Use your password instead</a>';
                        setTimeout(() => {
                          location.replace('https://vpn.fixture.test/success');
                        }, 900);
                      };
                    </script>''')
            elif request.url == 'https://vpn.fixture.test/success':
                context.add_cookies([
                    {'name': name, 'value': 'fixture-only',
                     'url': 'https://vpn.fixture.test'}
                    for name in ('webvpn', 'webvpnc')
                ])
                route.fulfill(content_type='text/html', body='<p>Connected</p>')
            else:
                route.abort()

        context.route('**/*', route_request)
        chromium = SimpleNamespace(
            executable_path=self.playwright.chromium.executable_path,
            launch_persistent_context=lambda *args, **kwargs: context,
        )
        deadline = time.monotonic() + 20
        import json as _json
        import os as _os
        real_exists = _os.path.exists

        def fake_run(command, **kwargs):
            payload = _json.loads(kwargs.get('input') or '{}')
            if payload.get('action') == 'show':
                notified.append(payload.get('code'))
            return SimpleNamespace(returncode=0, stdout='123\n', stderr='')

        try:
            with patch('core.auth.sync_playwright', return_value=nullcontext(
                SimpleNamespace(chromium=chromium)
            )), patch('core.auth.subprocess.run', side_effect=fake_run), patch(
                'core.auth.os.path.exists',
                side_effect=lambda p: True if str(p).endswith('/bus') else real_exists(p),
            ):
                cookies = do_saml_auth(
                    'vpn.fixture.test', 'fixture@fhnw.ch', 'fixture-password',
                    totp_secret='', mfa_preference='push',
                    disable_browser_session_cache=True,
                    notification_helper_path=__file__,
                    cancel_callback=lambda: time.monotonic() > deadline,
                    progress_callback=progress.append,
                )
        except Exception as exc:
            self.fail(f'Fixture failed: {exc}; progress={progress}; notified={notified}')
        finally:
            context.close()

        self.assertEqual(set(cookies), {'webvpn', 'webvpnc'})
        self.assertEqual(notified, ['84'])
        self.assertIn('mfa-number-match-notified', progress)


if __name__ == '__main__':
    unittest.main()
