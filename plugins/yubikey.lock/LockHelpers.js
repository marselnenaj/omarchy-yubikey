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
// (non-comment) auth rule or PAM include directive before treating password
// unlock as a verified recovery path.
function hasValidPasswordPamAuth(raw) {
  var lines = String(raw || "").split(/\r?\n/)
  for (var i = 0; i < lines.length; i++) {
    var trimmed = lines[i].trim()
    if (!trimmed || trimmed.charAt(0) === "#") continue
    if (/^(?:-?auth|@include)\s+\S+/i.test(trimmed)) return true
  }
  return false
}

// Before acquiring the first lock, password PAM must have been explicitly read
// and verified at least once (everLoaded && configured && !missingConfirmed) so
// a working recovery path is proven regardless of FIDO2 or fingerprint status.
function canAcquireLock(state) {
  if (!state) return false
  return !!(state.configured && state.everLoaded && !state.missingConfirmed)
}

// Distinguish transient read errors after a known-good load from first-load
// failures:
// - First-load read errors (never verified) stay unconfigured (configured=false)
//   so the lock refuses to acquire the session without a verified recovery path.
// - After a verified load (everLoaded=true), transient read errors and a single
//   atomic-replacement ENOENT preserve last-known-good state and retry briefly.
// - Empty/invalid PAM content or confirmed missing PAM disables locking.
function nextPasswordPamState(state, event, detail, fileNotFoundCode) {
  var current = state || {
    configured: false,
    everLoaded: false,
    pendingMissing: false,
    missingConfirmed: false,
    loadRetries: 0
  }
  var retries = typeof current.loadRetries === "number" && current.loadRetries > 0 ? current.loadRetries : 0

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
      everLoaded: !!current.everLoaded,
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
      if (current.everLoaded) {
        return {
          configured: true,
          everLoaded: true,
          pendingMissing: false,
          missingConfirmed: false,
          loadRetries: nextRetries,
          retry: shouldRetry,
          reason: "transient-error-after-load"
        }
      }
      return {
        configured: false,
        everLoaded: false,
        pendingMissing: false,
        missingConfirmed: false,
        loadRetries: nextRetries,
        retry: shouldRetry,
        reason: "first-load-error"
      }
    }
    if (current.everLoaded && !current.pendingMissing) {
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
      everLoaded: !!current.everLoaded,
      pendingMissing: false,
      missingConfirmed: true,
      loadRetries: 0,
      retry: false,
      reason: "missing-pam"
    }
  }
  return {
    configured: !!current.configured,
    everLoaded: !!current.everLoaded,
    pendingMissing: !!current.pendingMissing,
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
