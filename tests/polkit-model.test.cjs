const {test} = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const model = require('../plugins/yubikey.polkit/PolkitModel.js');

test('PAM discovery ignores comments and non-auth stacks', () => {
  const raw = '# auth sufficient pam_u2f.so\naccount required pam_u2f.so\n';
  assert.equal(model.fido2ConfiguredFromPamConfig(raw), false);
  assert.equal(model.fingerprintConfiguredFromPamConfig('# auth sufficient pam_fprintd.so'), false);
});

test('key and fingerprint can appear behind a preceding auth gate or -auth prefix', () => {
  const raw = 'auth optional pam_exec.so\n-auth sufficient /usr/lib/security/pam_u2f.so cue\nauth [success=done default=ignore] pam_fprintd.so\n';
  assert.equal(model.fido2ConfiguredFromPamConfig(raw), true);
  assert.equal(model.fingerprintConfiguredFromPamConfig(raw), true);
});

test('PAM discovery matches module basename tokens, not arguments or substrings', () => {
  assert.equal(model.fido2ConfiguredFromPamConfig('auth optional pam_exec.so /bin/echo pam_u2f.so'), false);
  assert.equal(model.fido2ConfiguredFromPamConfig('auth sufficient fake_pam_u2f.so'), false);
  assert.equal(model.fido2ConfiguredFromPamConfig('auth include pam_u2f.so'), false);
  assert.equal(model.fido2ConfiguredFromPamConfig('auth [default=ignore] pam_u2f.so'), false);
  assert.equal(model.fingerprintConfiguredFromPamConfig('auth optional pam_exec.so pam_fprintd.so'), false);
});

test('selectPamConfig prefers /etc/pam.d/polkit-1 and falls back to /usr/lib/pam.d/polkit-1', () => {
  assert.equal(model.selectPamConfig('auth sufficient pam_u2f.so', 'auth include system-auth'), 'auth sufficient pam_u2f.so');
  assert.equal(model.selectPamConfig('', 'auth sufficient pam_u2f.so'), 'auth sufficient pam_u2f.so');
  assert.equal(model.selectPamConfig(null, 'auth include system-auth'), 'auth include system-auth');
});

test('ordinary password stack has neither device prompt', () => {
  assert.equal(model.fido2ConfiguredFromPamConfig('auth include system-auth'), false);
  assert.equal(model.fingerprintConfiguredFromPamConfig('auth include system-auth'), false);
  assert.equal(model.fido2ConfiguredFromPamConfig(null), false);
});

test('authorization message shortens a command while preserving unfamiliar text', () => {
  assert.equal(model.authorizationLabel("Authentication is required to run 'example-command' as the super user"), "Authorize running 'example-command'");
  assert.equal(model.authorizationLabel('Custom authorization request'), 'Custom authorization request');
  assert.equal(model.promptLooksFingerprint('Swipe your finger'), true);
  assert.equal(model.promptLooksFingerprint('Password:'), false);
});

test('explicit fallback is recognized independently of PIN/password responses', () => {
  assert.equal(model.isFallbackPrompt('Use password fallback? Type password to continue: '), true);
  assert.equal(model.isFallbackPrompt('Password:'), false);
  assert.equal(model.isFallbackPrompt('Enter PIN for key:'), false);
  assert.equal(model.responseLabel('Enter PIN for key: '), 'Enter PIN for key:');
  assert.equal(model.responseLabel('Account password:'), 'Account password:');
});

test('PolkitAgent.qml watches /usr/lib/pam.d/polkit-1 fallback and invokes lid check directly with timeout', () => {
  const source = fs.readFileSync(require.resolve('../plugins/yubikey.polkit/PolkitAgent.qml'), 'utf8');
  assert.ok(!source.includes('"bash", "-c"'), 'must not spawn bash -c for lid check');
  assert.ok(source.includes('command: ["omarchy-hw-laptop-closed"]'), 'must invoke omarchy-hw-laptop-closed directly');
  assert.ok(source.includes('id: laptopClosedTimeout'), 'must bound lid check with a timeout');
  assert.ok(source.includes('path: "/etc/pam.d/polkit-1"'), 'must watch /etc/pam.d/polkit-1');
  assert.ok(source.includes('path: "/usr/lib/pam.d/polkit-1"'), 'must watch /usr/lib/pam.d/polkit-1 fallback');
});
