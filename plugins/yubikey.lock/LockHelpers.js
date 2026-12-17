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

// Keep lock enforcement fail-closed on transient or permission read errors and
// across atomic PAM file replacements. Only a confirmed missing PAM service
// disables locking (and triggers an urgent desktop notification).
function nextPasswordPamState(state, event, detail, fileNotFoundCode) {
  var current = state || {
    configured: false,
    everLoaded: false,
    pendingMissing: false,
    missingConfirmed: false
  }
  if (event === "loaded") {
    var nonEmpty = String(detail || "").trim().length > 0
    if (nonEmpty) {
      return {
        configured: true,
        everLoaded: true,
        pendingMissing: false,
        missingConfirmed: false,
        retry: false,
        reason: "loaded"
      }
    }
    return {
      configured: false,
      everLoaded: current.everLoaded,
      pendingMissing: false,
      missingConfirmed: true,
      retry: false,
      reason: "empty-pam"
    }
  }
  if (event === "loadFailed") {
    if (!isFileNotFoundError(detail, fileNotFoundCode)) {
      return {
        configured: true,
        everLoaded: current.everLoaded,
        pendingMissing: false,
        missingConfirmed: false,
        retry: true,
        reason: "transient-or-permission-error"
      }
    }
    if (current.everLoaded && !current.pendingMissing) {
      return {
        configured: true,
        everLoaded: true,
        pendingMissing: true,
        missingConfirmed: false,
        retry: true,
        reason: "atomic-reload-grace"
      }
    }
    return {
      configured: false,
      everLoaded: current.everLoaded,
      pendingMissing: false,
      missingConfirmed: true,
      retry: false,
      reason: "missing-pam"
    }
  }
  return {
    configured: !!current.configured,
    everLoaded: !!current.everLoaded,
    pendingMissing: !!current.pendingMissing,
    missingConfirmed: !!current.missingConfirmed,
    retry: false,
    reason: "unchanged"
  }
}

if (typeof module !== "undefined") {
  module.exports = {
    countRealScreens: countRealScreens,
    mediaPlayerKey: mediaPlayerKey,
    isFileNotFoundError: isFileNotFoundError,
    nextPasswordPamState: nextPasswordPamState
  }
}
