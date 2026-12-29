const {test} = require('node:test');
const assert = require('node:assert/strict');
const {execFileSync} = require('node:child_process');
const fs = require('node:fs');
const vm = require('node:vm');
const LockHelpers = require('../plugins/yubikey.lock/LockHelpers.js');

// Exercise the actual QML service functions without creating a session lock.
function service(overrides = {}) {
  const source = fs.readFileSync(require.resolve('../plugins/yubikey.lock/Service.qml'), 'utf8');
  const events = [];
  const context = {
    LockHelpers,
    FileViewError: {FileNotFound: 2, PermissionDenied: 3},
    lockRequested: true, authMethod: 'key', authenticatingPassword: false,
    fido2Configured: true, fingerprintConfigured: true, fido2Authenticating: true,
    fido2StatusKnown: true,
    passwordPamConfigured: true, passwordPamEverLoaded: true,
    passwordPamPendingMissing: false, passwordPamMissingConfirmed: false,
    passwordPamLoadRetries: 0, passwordPamReason: 'loaded',
    strandedLock: false, strandedLockResolved: false,
    enteredPassword: '', failureMessage: '', failedAttempts: 0, pendingPassword: '',
    keyResponseRequired: true, sessionLock: {secure: true},
    PamResult: {Success: 0, Failed: 1},
    Qt: {callLater: fn => fn()},
    logEvent: e => events.push(['log', e]),
    runWake: () => {},
    pauseMediaForLock: () => {},
    armBlankTimer: () => {},
    queueSessionLock: () => events.push('queue-lock'),
    checkStrandedLock: () => events.push('check-stranded-lock'),
    strandedLockRetryTimer: {rearm: () => events.push('stranded-lock-rearm')},
    refreshBackground: () => {},
    refreshFingerprintStatus: () => {},
    refreshFido2Status: () => {},
    finishUnlock: () => events.push('unlock'),
    notifyLockDenied: () => events.push('notify-lock-denied'),
    passwordPamFile: {reload: () => events.push('pam-file-reload')},
    passwordPamReloadTimer: {
      restart: () => events.push('pam-reload-restart'),
      stop: () => events.push('pam-reload-stop'),
    },
    fingerprintRetryTimer: {stop: () => {}, restart: () => events.push('fingerprint-retry')},
    fido2Pam: {active: true, respond: s => events.push(['key-response', s]), abort: () => events.push('key-abort')},
    passwordPam: {active: false, responseRequired: true, start: () => { events.push('password-start'); context.passwordPam.active = true; return true; }, respond: s => events.push(['password-response', s]), abort: () => {}},
    fingerprintPam: {active: false, abort: () => {}, start: () => true},
    ...overrides,
  };
  context.root = context;
  vm.createContext(context);
  for (const name of ['resetAuthenticationState', 'submitPassword', 'respondToPasswordPrompt',
    'chooseMethod', 'startFido2', 'startFingerprint', 'handleFido2Finished', 'handleFingerprintFinished',
    'handlePasswordFailure', 'passwordPamState', 'passwordPamReady',
    'recoverStrandedLockAfterPamReady', 'applyPasswordPamState',
    'handlePasswordPamLoaded', 'handlePasswordPamLoadFailed', 'beginLock']) {
    const code = source.match(new RegExp(`  function ${name}\\([^]*?\\n  }`));
    assert.ok(code, `missing service function ${name}`);
    vm.runInContext(code[0].trim(), context);
  }
  return {context, events, source};
}

test('PIN responses only reach the key conversation and are cleared', () => {
  const {context, events} = service();
  context.enteredPassword = 'synthetic-pin';
  context.submitPassword(context.enteredPassword);
  assert.deepEqual(events, [['key-response', 'synthetic-pin']]);
  assert.equal(context.enteredPassword, '');
  assert.equal(context.pendingPassword, '');
});

test('key failure stays on key method without starting password or retrying PIN', () => {
  const {context, events} = service();
  context.handleFido2Finished(context.PamResult.Failed);
  assert.equal(context.authMethod, 'key');
  assert.match(context.failureMessage, /failed/);
  assert.deepEqual(events, []);
});

test('explicit method change aborts key; a late key success cannot unlock', () => {
  const {context, events} = service();
  context.chooseMethod('password');
  context.handleFido2Finished(context.PamResult.Success);
  assert.equal(context.authMethod, 'password');
  assert.deepEqual(events, ['key-abort']);
  context.submitPassword('synthetic-password');
  assert.deepEqual(events.slice(-2), ['password-start', ['password-response', 'synthetic-password']]);
  assert.equal(context.pendingPassword, '');
});

test('background fingerprint success cannot unlock the selected key method', () => {
  const {context, events} = service();
  context.handleFingerprintFinished(context.PamResult.Success);
  assert.deepEqual(events, []);
});

test('first-load PAM read error refuses locking until password PAM is explicitly verified', () => {
  const {context, events} = service({
    lockRequested: false,
    fido2Configured: false,
    fingerprintConfigured: false,
    passwordPamConfigured: false,
    passwordPamEverLoaded: false,
    passwordPamReason: 'unverified',
  });

  // Fresh startup non-ENOENT error (e.g. PermissionDenied) must NOT mark password PAM configured.
  context.handlePasswordPamLoadFailed(context.FileViewError.PermissionDenied);
  assert.equal(context.passwordPamConfigured, false);
  assert.equal(context.passwordPamEverLoaded, false);
  assert.equal(context.passwordPamReady(), false);
  assert.equal(context.passwordPamReason, 'first-load-error');
  assert.ok(events.includes('pam-reload-restart'));

  // Session lock must be denied when password PAM has never been verified.
  assert.equal(context.beginLock(), false);
  assert.ok(!events.includes('queue-lock'));
  assert.ok(events.includes('notify-lock-denied'));
  assert.ok(events.includes('pam-file-reload'));

  // Retries are bounded so a permanent permission error does not spin forever.
  for (let i = 0; i < LockHelpers.MAX_PAM_LOAD_RETRIES + 2; i += 1) {
    context.handlePasswordPamLoadFailed(context.FileViewError.PermissionDenied);
  }
  assert.equal(context.passwordPamConfigured, false);
  assert.equal(events[events.length - 2], 'pam-reload-stop');

  // Comment-only or empty PAM file does not count as a verified recovery path.
  context.handlePasswordPamLoaded('#%PAM-1.0\n# comment only\n');
  assert.equal(context.passwordPamConfigured, false);
  assert.equal(context.passwordPamMissingConfirmed, true);
  assert.equal(context.passwordPamReason, 'invalid-pam');
  assert.equal(context.beginLock(), false);
});

test('transient PAM read errors and atomic reloads after a verified load preserve locking safely', () => {
  const {context, events} = service({
    lockRequested: false,
    passwordPamConfigured: false,
    passwordPamEverLoaded: false,
    passwordPamReason: 'unverified',
  });

  // Valid PAM load establishes a verified password recovery path.
  context.handlePasswordPamLoaded('#%PAM-1.0\n-auth [success=1 default=bad] pam_unix.so\n');
  assert.equal(context.passwordPamConfigured, true);
  assert.equal(context.passwordPamEverLoaded, true);
  assert.equal(context.passwordPamReady(), true);

  // Transient read error AFTER a verified load preserves last-known-good state and retries.
  context.handlePasswordPamLoadFailed(context.FileViewError.PermissionDenied);
  assert.equal(context.passwordPamConfigured, true);
  assert.equal(context.passwordPamEverLoaded, true);
  assert.equal(context.passwordPamReason, 'transient-error-after-load');
  assert.ok(events.includes('pam-reload-restart'));

  // A single ENOENT during atomic file replacement preserves last-known-good state and retries.
  context.handlePasswordPamLoadFailed(context.FileViewError.FileNotFound);
  assert.equal(context.passwordPamConfigured, true);
  assert.equal(context.passwordPamPendingMissing, true);
  assert.equal(context.passwordPamReason, 'atomic-reload-grace');

  // Locking succeeds while verified state is intact.
  assert.equal(context.beginLock(), true);
  assert.ok(events.includes('queue-lock'));
  context.lockRequested = false;

  // A second consecutive ENOENT confirms missing PAM, denies locking, and fires an urgent notification.
  context.handlePasswordPamLoadFailed(context.FileViewError.FileNotFound);
  assert.equal(context.passwordPamConfigured, false);
  assert.equal(context.passwordPamEverLoaded, false);
  assert.equal(context.passwordPamMissingConfirmed, true);
  assert.equal(context.passwordPamReady(), false);
  assert.equal(context.beginLock(), false);
  assert.ok(events.includes('notify-lock-denied'));

  // Subsequent read errors after confirmed missing MUST NEVER re-enable locking.
  context.handlePasswordPamLoadFailed(context.FileViewError.PermissionDenied);
  assert.equal(context.passwordPamConfigured, false);
  assert.equal(context.passwordPamMissingConfirmed, true);
  assert.equal(context.passwordPamReason, 'read-error-while-unavailable');
  assert.equal(context.beginLock(), false);

  context.handlePasswordPamLoadFailed(context.FileViewError.FileNotFound);
  assert.equal(context.passwordPamConfigured, false);
  assert.equal(context.passwordPamMissingConfirmed, true);
  assert.equal(context.beginLock(), false);

  // Only a fresh valid PAM reload restores lock acquisition.
  context.handlePasswordPamLoaded('auth required pam_unix.so\n');
  assert.equal(context.passwordPamConfigured, true);
  assert.equal(context.passwordPamMissingConfirmed, false);
  assert.equal(context.beginLock(), true);
});

test('confirmed invalid/empty PAM and persistent post-load read errors stay unavailable across later read errors', () => {
  const {context} = service({
    lockRequested: false,
    passwordPamConfigured: false,
    passwordPamEverLoaded: false,
    passwordPamReason: 'unverified',
  });

  // Load valid PAM, then replace with invalid content -> must stay unavailable across later errors.
  context.handlePasswordPamLoaded('auth required pam_unix.so\n');
  assert.equal(context.passwordPamReady(), true);

  context.handlePasswordPamLoaded('#%PAM-1.0\naccount include system-local-login\n');
  assert.equal(context.passwordPamConfigured, false);
  assert.equal(context.passwordPamEverLoaded, false);
  assert.equal(context.passwordPamMissingConfirmed, true);
  assert.equal(context.passwordPamReason, 'invalid-pam');

  context.handlePasswordPamLoadFailed(context.FileViewError.PermissionDenied);
  assert.equal(context.passwordPamConfigured, false);
  assert.equal(context.passwordPamMissingConfirmed, true);
  assert.equal(context.beginLock(), false);

  context.handlePasswordPamLoadFailed(context.FileViewError.FileNotFound);
  assert.equal(context.passwordPamConfigured, false);
  assert.equal(context.passwordPamMissingConfirmed, true);
  assert.equal(context.beginLock(), false);

  // Restore valid PAM, then exhaust transient read retries -> must fail closed as persistent-read-error.
  context.handlePasswordPamLoaded('@include common-auth\n');
  assert.equal(context.passwordPamReady(), true);
  for (let i = 0; i < LockHelpers.MAX_PAM_LOAD_RETRIES; i += 1) {
    context.handlePasswordPamLoadFailed(context.FileViewError.PermissionDenied);
    assert.equal(context.passwordPamReady(), true);
  }
  context.handlePasswordPamLoadFailed(context.FileViewError.PermissionDenied);
  assert.equal(context.passwordPamConfigured, false);
  assert.equal(context.passwordPamEverLoaded, false);
  assert.equal(context.passwordPamMissingConfirmed, true);
  assert.equal(context.passwordPamReason, 'persistent-read-error');
  assert.equal(context.beginLock(), false);

  // Further read errors after persistent-read-error must remain unavailable.
  context.handlePasswordPamLoadFailed(context.FileViewError.PermissionDenied);
  assert.equal(context.passwordPamConfigured, false);
  assert.equal(context.passwordPamMissingConfirmed, true);
});

test('exhaustive PAM state-machine invariant: no error or invalid load can ever restore lock eligibility', () => {
  assert.equal(LockHelpers.hasValidPasswordPamAuth('auth required pam_unix.so\n'), true);
  assert.equal(LockHelpers.hasValidPasswordPamAuth('-auth [success=2 default=ignore] pam_systemd_home.so\n'), true);
  assert.equal(LockHelpers.hasValidPasswordPamAuth('auth include system-auth\n'), true);
  assert.equal(LockHelpers.hasValidPasswordPamAuth('@include common-auth\n'), true);
  assert.equal(LockHelpers.hasValidPasswordPamAuth(''), false);
  assert.equal(LockHelpers.hasValidPasswordPamAuth('#%PAM-1.0\n# auth required pam_unix.so\n'), false);
  assert.equal(LockHelpers.hasValidPasswordPamAuth('account include system-local-login\n'), false);
  assert.equal(LockHelpers.hasValidPasswordPamAuth('auth required\n'), false);

  const nonValidEvents = [
    ['loadFailed', 2],
    ['loadFailed', 3],
    ['loadFailed', 'EIO'],
    ['loaded', ''],
    ['loaded', '#%PAM-1.0\n# comment\n'],
    ['loaded', 'account required pam_unix.so\n'],
    ['unknown', ''],
  ];

  for (const configured of [false, true]) {
    for (const everLoaded of [false, true]) {
      for (const pendingMissing of [false, true]) {
        for (const missingConfirmed of [false, true]) {
          for (const loadRetries of [0, 1, LockHelpers.MAX_PAM_LOAD_RETRIES]) {
            const state = {configured, everLoaded, pendingMissing, missingConfirmed, loadRetries};
            const wasEligible = LockHelpers.canAcquireLock(state);
            for (const [event, detail] of nonValidEvents) {
              const next = LockHelpers.nextPasswordPamState(state, event, detail, 2);
              if (!wasEligible) {
                assert.equal(
                  LockHelpers.canAcquireLock(next),
                  false,
                  `ineligible state ${JSON.stringify(state)} became eligible on ${event}:${detail} -> ${JSON.stringify(next)}`,
                );
                assert.equal(next.configured, false);
              }
              if (missingConfirmed) {
                assert.equal(
                  next.missingConfirmed,
                  true,
                  `missingConfirmed cleared on ${event}:${detail} from ${JSON.stringify(state)}`,
                );
              }
            }
          }
        }
      }
    }
  }
});

test('stranded-lock check triggers after complete PAM state on first valid load and recovery reload', () => {
  const {context, events, source} = service({
    lockRequested: false,
    passwordPamConfigured: false,
    passwordPamEverLoaded: false,
    passwordPamMissingConfirmed: false,
    passwordPamReason: 'unverified',
    strandedLock: true,
    strandedLockResolved: true,
  });

  // Service.qml must not rely on onPasswordPamConfiguredChanged firing mid-update.
  assert.ok(!source.includes('onPasswordPamConfiguredChanged'), 'must trigger stranded-lock recovery after complete PAM state, not on partial passwordPamConfigured change');

  // Verify ordering: when checkStrandedLock runs, every PAM readiness field is already applied.
  const observedReadyDuringCheck = [];
  context.checkStrandedLock = () => {
    observedReadyDuringCheck.push({
      ready: context.passwordPamReady(),
      configured: context.passwordPamConfigured,
      everLoaded: context.passwordPamEverLoaded,
      missingConfirmed: context.passwordPamMissingConfirmed,
      strandedLock: context.strandedLock,
      strandedLockResolved: context.strandedLockResolved,
    });
    events.push('check-stranded-lock');
  };

  // First-load error must not trigger stranded-lock recovery.
  context.handlePasswordPamLoadFailed(context.FileViewError.PermissionDenied);
  assert.equal(observedReadyDuringCheck.length, 0);

  // First valid PAM load must trigger stranded-lock recovery once complete readiness is true.
  context.handlePasswordPamLoaded('auth required pam_unix.so\n');
  assert.equal(observedReadyDuringCheck.length, 1);
  assert.deepEqual(observedReadyDuringCheck[0], {
    ready: true,
    configured: true,
    everLoaded: true,
    missingConfirmed: false,
    strandedLock: false,
    strandedLockResolved: false,
  });
  assert.ok(events.includes('stranded-lock-rearm'));

  // Transient error + reload while already ready must not re-trigger stranded-lock recovery.
  context.handlePasswordPamLoadFailed(context.FileViewError.PermissionDenied);
  context.handlePasswordPamLoaded('auth required pam_unix.so\n');
  assert.equal(observedReadyDuringCheck.length, 1);

  // Confirmed invalid PAM followed by recovery reload must trigger stranded-lock recovery again
  // with missingConfirmed already cleared and everLoaded already restored.
  context.strandedLock = true;
  context.strandedLockResolved = true;
  context.handlePasswordPamLoaded('#%PAM-1.0\n# comment only\n');
  assert.equal(context.passwordPamReady(), false);
  assert.equal(context.passwordPamMissingConfirmed, true);
  assert.equal(observedReadyDuringCheck.length, 1);

  context.handlePasswordPamLoaded('auth required pam_unix.so\n');
  assert.equal(observedReadyDuringCheck.length, 2);
  assert.deepEqual(observedReadyDuringCheck[1], {
    ready: true,
    configured: true,
    everLoaded: true,
    missingConfirmed: false,
    strandedLock: false,
    strandedLockResolved: false,
  });
});

test('Service.qml uses safe $USER matching, -- for fprintd-list, and valid bash syntax', () => {
  const source = fs.readFileSync(require.resolve('../plugins/yubikey.lock/Service.qml'), 'utf8');
  assert.ok(!source.includes('grep -q "^$USER:"'), 'must not interpolate $USER into grep regex');
  assert.ok(source.includes('ENVIRON[\\"TARGET_USER\\"]'), 'must match exact username field via awk ENVIRON');
  assert.ok(source.includes('fprintd-list -- \\"$user\\"'), 'must pass -- before username to fprintd-list');
  assert.ok(source.includes('command: ["id", "-un"]'), 'must resolve canonical username via id -un');

  const bashCmds = [...source.matchAll(/command:\s*\["bash",\s*"-c",\s*"((?:[^"\\]|\\.)*)"/g)];
  assert.ok(bashCmds.length >= 2, 'expected embedded bash -c commands');
  for (const match of bashCmds) {
    const script = JSON.parse(`"${match[1]}"`);
    execFileSync('bash', ['-n', '-c', script], {stdio: 'pipe'});
  }
});
