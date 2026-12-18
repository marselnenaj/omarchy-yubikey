var MAX_PAM_LOAD_RETRIES = 4

function countRealScreens(screens) {
  var list = screens || []
  var count = 0
  for (var i = 0; i < list.length; i++) {
    var screen = list[i]
    if (screen && screen.name && screen.width > 0 && screen.height > 0) count += 1
  }
  return count
}

function mediaPlayerKey(player) {
  return String(player && (player.dbusName || player.desktopEntry || player.identity) || "")
}

function isFileNotFoundError(error, fileNotFoundCode) {
  var expected = typeof fileNotFoundCode === "number" ? fileNotFoundCode : 2
  if (error === expected) return true
  var text = String(error || "").toLowerCase()
  return text === "filenotfound" || text === "enoent"
}

// Verify that /etc/pam.d/omarchy-lock-password contains at least one active
// (non-comment) auth rule with control+module or a PAM @include directive
// before treating password unlock as a verified recovery path.
function hasValidPasswordPamAuth(raw) {
  var lines = String(raw || "").split(/\r?\n/)
  for (var i = 0; i < lines.length; i++) {
    var trimmed = lines[i].trim()
    if (!trimmed || trimmed.charAt(0) === "#") continue
    if (/^-?auth\s+(?:\[[^\]]+\]|\S+)\s+\S+/i.test(trimmed)) return true
    if (/^@include\s+\S+/i.test(trimmed)) return true
  }
  return false
}

// Before acquiring a lock, password PAM must be actively verified
// (configured && everLoaded && !missingConfirmed) so a working recovery path
// is proven regardless of FIDO2 or fingerprint enrollment state.
function canAcquireLock(state) {
  if (!state) return false
  return !!(state.configured && state.everLoaded && !state.missingConfirmed)
}

// Monotonic PAM reload state machine:
// - Only event === "loaded" with hasValidPasswordPamAuth(detail) === true can
//   ever set configured=true / everLoaded=true or clear missingConfirmed=true.
// - Once PAM is confirmed missing, empty, invalid, or persistently unreadable,
//   everLoaded is cleared and missingConfirmed stays true across all subsequent
//   loadFailed events until a fresh valid load succeeds.
// - Only while currently verified (configured && everLoaded && !missingConfirmed)
//   may a brief transient read error (<= MAX_PAM_LOAD_RETRIES) or a single
//   atomic-replacement ENOENT preserve last-known-good state while retrying.
function nextPasswordPamState(state, event, detail, fileNotFoundCode) {
  var current = state || {
    configured: false,
    everLoaded: false,
    pendingMissing: false,
    missingConfirmed: false,
    loadRetries: 0
  }
  var retries = typeof current.loadRetries === "number" && current.loadRetries > 0 ? current.loadRetries : 0
  var activeVerified = canAcquireLock(current)

  if (event === "loaded") {
    if (hasValidPasswordPamAuth(detail)) {
      return {
        configured: true,
        everLoaded: true,
        pendingMissing: false,
        missingConfirmed: false,
        loadRetries: 0,
        retry: false,
        reason: "loaded"
      }
    }
    var empty = String(detail || "").trim().length === 0
    return {
      configured: false,
      everLoaded: false,
      pendingMissing: false,
      missingConfirmed: true,
      loadRetries: 0,
      retry: false,
      reason: empty ? "empty-pam" : "invalid-pam"
    }
  }
  if (event === "loadFailed") {
    if (!isFileNotFoundError(detail, fileNotFoundCode)) {
      var nextRetries = retries + 1
      var shouldRetry = nextRetries <= MAX_PAM_LOAD_RETRIES
      if (activeVerified) {
        if (shouldRetry) {
          return {
            configured: true,
            everLoaded: true,
            pendingMissing: !!current.pendingMissing,
            missingConfirmed: false,
            loadRetries: nextRetries,
            retry: true,
            reason: "transient-error-after-load"
          }
        }
        return {
          configured: false,
          everLoaded: false,
          pendingMissing: false,
          missingConfirmed: true,
          loadRetries: nextRetries,
          retry: false,
          reason: "persistent-read-error"
        }
      }
      var confirmedUnavailable = !!current.missingConfirmed
      return {
        configured: false,
        everLoaded: false,
        pendingMissing: false,
        missingConfirmed: confirmedUnavailable,
        loadRetries: nextRetries,
        retry: !confirmedUnavailable && shouldRetry,
        reason: confirmedUnavailable ? "read-error-while-unavailable" : "first-load-error"
      }
    }
    if (activeVerified && !current.pendingMissing) {
      return {
        configured: true,
        everLoaded: true,
        pendingMissing: true,
        missingConfirmed: false,
        loadRetries: 0,
        retry: true,
        reason: "atomic-reload-grace"
      }
    }
    return {
      configured: false,
      everLoaded: false,
      pendingMissing: false,
      missingConfirmed: true,
      loadRetries: 0,
      retry: false,
      reason: "missing-pam"
    }
  }
  return {
    configured: activeVerified,
    everLoaded: activeVerified,
    pendingMissing: activeVerified && !!current.pendingMissing,
    missingConfirmed: !!current.missingConfirmed,
    loadRetries: retries,
    retry: false,
    reason: "unchanged"
  }
}

if (typeof module !== "undefined") {
  module.exports = {
    MAX_PAM_LOAD_RETRIES: MAX_PAM_LOAD_RETRIES,
    countRealScreens: countRealScreens,
    mediaPlayerKey: mediaPlayerKey,
    isFileNotFoundError: isFileNotFoundError,
    hasValidPasswordPamAuth: hasValidPasswordPamAuth,
    canAcquireLock: canAcquireLock,
    nextPasswordPamState: nextPasswordPamState
  }
}
