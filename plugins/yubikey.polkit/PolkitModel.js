function promptLooksFingerprint(text) {
  var s = String(text || "").toLowerCase()
  return s.indexOf("finger") !== -1 || s.indexOf("fprint") !== -1 || s.indexOf("swipe") !== -1
}

function selectPamConfig(etcRaw, usrRaw) {
  var primary = String(etcRaw || "")
  if (primary.trim().length > 0) return primary
  var fallback = String(usrRaw || "")
  return fallback.trim().length > 0 ? fallback : ""
}

function parsePamAuthRules(raw) {
  var joined = String(raw || "").replace(/\\\r?\n/g, " ")
  var lines = joined.split(/\r?\n/)
  var rules = []
  var activeControls = {
    required: true,
    requisite: true,
    sufficient: true,
    optional: true,
    binding: true
  }
  for (var i = 0; i < lines.length; i++) {
    var line = lines[i].replace(/^\s+|\s+$/g, "")
    if (!line || line.charAt(0) === "#") continue
    var typeMatch = line.match(/^(-?)auth\s+([\s\S]+)$/)
    if (!typeMatch) continue
    var optionalType = typeMatch[1] === "-"
    var rest = typeMatch[2].replace(/^\s+/, "")
    var control = ""
    if (rest.charAt(0) === "[") {
      var closeIdx = rest.indexOf("]")
      if (closeIdx === -1) continue
      control = rest.slice(0, closeIdx + 1)
      rest = rest.slice(closeIdx + 1).replace(/^\s+/, "")
      var lowered = control.toLowerCase()
      if (lowered.indexOf("success=done") === -1 && lowered.indexOf("success=ok") === -1 &&
          lowered.indexOf("default=ok") === -1 && lowered.indexOf("default=done") === -1) {
        continue
      }
    } else {
      var ctrlMatch = rest.match(/^(\S+)\s+([\s\S]+)$/)
      if (!ctrlMatch) continue
      control = ctrlMatch[1].toLowerCase()
      if (!activeControls[control]) continue
      rest = ctrlMatch[2].replace(/^\s+/, "")
    }
    var tokens = rest.split(/\s+/).filter(Boolean)
    if (tokens.length === 0) continue
    var modulePath = tokens[0]
    var moduleName = modulePath.split("/").pop()
    rules.push({
      optionalType: optionalType,
      control: control,
      modulePath: modulePath,
      module: moduleName,
      args: tokens.slice(1)
    })
  }
  return rules
}

function hasActivePamModule(raw, moduleName) {
  var rules = parsePamAuthRules(raw)
  for (var i = 0; i < rules.length; i++) {
    if (rules[i].module === moduleName) return true
  }
  return false
}

function fingerprintConfiguredFromPamConfig(raw) {
  // Fingerprint is available whenever pam_fprintd.so is an active auth module
  // (including behind a preceding pam_exec clamshell gate).
  return hasActivePamModule(raw, "pam_fprintd.so")
}

function fido2ConfiguredFromPamConfig(raw) {
  // Detect a configured pam_u2f.so auth module before the PAM conversation starts.
  // Subsequent prompts determine whether a PIN, touch or fallback is required.
  return hasActivePamModule(raw, "pam_u2f.so")
}

function authorizationLabel(message, tr) {
  var text = String(message || "")
  var match = text.match(/^Authentication is (?:needed|required) to run [`']([^`']+)[`'] as /i)
  return match ? (tr ? tr("Authorize running '%1'", [match[1]]) : "Authorize running '" + match[1] + "'") : text
}

function isFallbackPrompt(prompt, translatedPrompts) {
  var text = String(prompt || "").trim()
  var allowed = ["Use password fallback? Type password to continue:"].concat(translatedPrompts || [])
  return allowed.some(function(value) { return text === String(value).trim() })
}

function responseLabel(prompt, tr) {
  var text = String(prompt || "").trim()
  return text || (tr ? tr("Enter response") : "Enter response")
}

if (typeof module !== "undefined") {
  module.exports = {
    promptLooksFingerprint: promptLooksFingerprint,
    selectPamConfig: selectPamConfig,
    parsePamAuthRules: parsePamAuthRules,
    hasActivePamModule: hasActivePamModule,
    fingerprintConfiguredFromPamConfig: fingerprintConfiguredFromPamConfig,
    fido2ConfiguredFromPamConfig: fido2ConfiguredFromPamConfig,
    authorizationLabel: authorizationLabel,
    isFallbackPrompt: isFallbackPrompt,
    responseLabel: responseLabel
  }
}
