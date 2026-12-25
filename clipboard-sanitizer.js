
// ============================================================
// CLIPBOARD SANITIZER V5.3.5 - PRIVACY HOTFIX
// Single on-demand CopyQ command. This command does not use Automatic=true
// or monitor clipboard changes; CopyQ history storage remains controlled by
// the user's separate CopyQ preferences.
//
// Features:
// - Selectable Developer, Web/API, Privacy, or All filters
// - Sanitize & Paste, Sanitize & Copy, Preview Only, Report Only
// - Terminal ANSI cleanup
// - Credential assignments, HTTP headers/cookies, CLI arguments
// - Cloud/provider tokens, database URLs, signed URLs, private keys
// - Structured JSON, Docker auths, Kubernetes Secret YAML/JSON
// - Optional email/phone/card/private-IP/internal-host masking
// - High-entropy unknown values are REVIEW-ONLY, never auto-redacted
// - User-defined regex rules
// - Embedded JSON detection and schema guard for JSON inside larger text
// - Expanded IPv6/CGNAT network privacy detection
// - MySQL bare --password prompt false-positive protection
// - Always-on labelled Aadhaar/Aadhar/PAN/SSN/tax-ID protection with aliases
// ============================================================

// ------------------------- USER SETTINGS ----------------------
// Change these values only if you want to customize built-in behaviour.
var SETTINGS = {
    enableHeuristicReview: true,
    heuristicMinLength: 32,
    heuristicMinEntropy: 4.0,
    showLineNumbersInReport: true,
    preserveEmailDomain: true,
    maskCardLastFour: true,
    maskPhoneLastFour: true,
    includeCarrierGradeNat: true,
    includePrivateIPv6: true,
    maxEmbeddedJsonBlockLength: 1000000
};

// ------------------------- HELPERS ----------------------------
var original = str(clipboard());
popup('CopyQ Clipboard Sanitizer V5.3.5', 'V5.3.5 active. Shortcut: Ctrl+Shift+Alt+V. Check the version in the next profile dialog before proceeding.');
if (original.length === 0) {
    popup('Clipboard Sanitizer V5.3.5', 'No text found in the regular clipboard. On Linux terminals, copy selected output with Ctrl+Shift+C first.');
    abort();
}

var profileLabels = [
    'All filters (recommended; masks PII + private network data)',
    'Developer & DevOps (core secrets; keeps optional PII/network data)',
    'Web / API (also masks internal IPs and hostnames)',
    'Privacy (also masks email, phone and payment cards)'
];
var profileIndex = dialog(
    '.title', 'Clipboard Sanitizer V5.3.5 - Choose Profile',
    '.label', 'All filters is listed first for the safer default. Choose a narrower profile only when you intentionally want that profile’s optional data categories to remain visible. Secret detection and labelled national-ID masking are enabled in every profile.',
    '.list:Profile', profileLabels
);
// CopyQ dialog() returns the selected list index. Normalize it explicitly:
// some QtScript/QVariant bridges may expose an index as a numeric string.
// Without this conversion, strict checks like profileIndex === 0 could fail,
// silently disabling optional PII/network filters even though item 0 was chosen.
if (profileIndex === undefined || profileIndex === null) {
    popup('Clipboard Sanitizer V5.3.5', 'No profile selection was returned. Clipboard unchanged.');
    abort();
}
profileIndex = Number(profileIndex);
if (!isFinite(profileIndex) || Math.floor(profileIndex) !== profileIndex ||
        profileIndex < 0 || profileIndex >= profileLabels.length) {
    popup('Clipboard Sanitizer V5.3.5', 'Invalid profile selection. Clipboard unchanged. Please reopen the sanitizer and select a profile.');
    abort();
}

var actionLabels = [
    'Sanitize & Paste',
    'Sanitize & Copy',
    'Redact Matching Lines & Paste (plain logs only)',
    'Preview Only (no clipboard changes)',
    'Report Only (no clipboard changes)'
];
var actionIndex = dialog(
    '.title', 'Clipboard Sanitizer V5.3.5 - Choose Action',
    '.label', 'Choose what to do after detection. Sanitized content is never applied until you approve the preview.',
    '.list:Action', actionLabels
);
// Normalize the action index for the same QtScript/QVariant compatibility.
if (actionIndex === undefined || actionIndex === null) {
    popup('Clipboard Sanitizer V5.3.5', 'No action selection was returned. Clipboard unchanged.');
    abort();
}
actionIndex = Number(actionIndex);
if (!isFinite(actionIndex) || Math.floor(actionIndex) !== actionIndex ||
        actionIndex < 0 || actionIndex >= actionLabels.length) {
    popup('Clipboard Sanitizer V5.3.5', 'Invalid action selection. Clipboard unchanged. Please reopen the sanitizer and select an action.');
    abort();
}

// Profile index 0 is deliberately All filters so the safest option appears
// first in CopyQ's list dialog. Narrow profiles remain available by selection.
var piiEnabled = (profileIndex === 0 || profileIndex === 3);
// Web/API profile masks private network locators; Privacy masks personal data.
// All filters enables both groups.
var internalNetworkEnabled = (profileIndex === 0 || profileIndex === 2);
var emailEnabled = piiEnabled;
var phoneEnabled = piiEnabled;
var cardEnabled = piiEnabled;
var privateIpEnabled = internalNetworkEnabled;
var internalHostEnabled = internalNetworkEnabled;
// Labelled national identifiers (Aadhaar/Aadhar, PAN, SSN, tax IDs) are
// safety-critical and are redacted in EVERY profile. Broader PII masking
// (email, phone, payment cards) remains opt-in in Privacy/All profiles.
var nationalIdEnabled = true;

var cleaned = original;
var findings = [];
var reviewCandidates = [];

function addFinding(label, line) {
    var entry = null;
    for (var i = 0; i < findings.length; i++) {
        if (findings[i].label === label) {
            entry = findings[i];
            break;
        }
    }
    if (!entry) {
        entry = {label: label, count: 0, lines: []};
        findings.push(entry);
    }
    entry.count++;
    if (line !== undefined && line !== null) {
        var lineText = String(line);
        if (entry.lines.indexOf(lineText) < 0 && entry.lines.length < 12)
            entry.lines.push(lineText);
    }
}

function getLineNumber(source, offset) {
    if (typeof offset !== 'number' || offset < 0)
        return undefined;
    var prefix = source.substring(0, offset);
    return prefix.split('\n').length;
}

function redact(regex, label, replacer) {
    try {
        cleaned = cleaned.replace(regex, function() {
            var args = arguments;
            var offset = args[args.length - 2];
            var source = args[args.length - 1];
            var replacement = replacer.apply(null, args);
            if (replacement !== args[0])
                addFinding(label, getLineNumber(source, offset));
            return replacement;
        });
    } catch (e) {
        addFinding('Rule error: ' + label, undefined);
    }
}

function htmlEscape(value) {
    return String(value)
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;')
        .replace(/'/g, '&#39;');
}

function isSensitiveFieldName(name, includeNationalIds) {
    var key = String(name).toLowerCase().replace(/[^a-z0-9]+/g, '_').replace(/^_+|_+$/g, '');
    if (!key)
        return false;

    // Deliberate false-positive exclusions.
    if (/^(?:password_policy|otp_delivery_window|api_key_documentation|tokenization_process|token_policy|secret_rotation_policy)$/.test(key))
        return false;
    if (key === 'docker_auth_config')
        return false; // handled by the Docker-specific parser below
    if (key === 'authorization' || key === 'proxy_authorization' || key === 'cookie' || key === 'set_cookie')
        return false; // handled by dedicated HTTP-header rules

    var parts = key.split('_');
    function has(part) { return parts.indexOf(part) >= 0; }

    if (has('password') || has('passwd') || has('passphrase') || has('pwd') || has('pass')) return true;
    if (has('secret') || has('token') || has('otp') || has('totp') || has('pin') || has('pat')) return true;
    if (has('private') && has('key')) return true;
    if (has('encryption') && has('key')) return true;
    if (has('signing') && has('key')) return true;
    if (has('api') && (has('key') || has('token'))) return true;
    if (has('access') && (has('key') || has('token'))) return true;
    if (has('refresh') && has('token')) return true;
    if (has('id') && has('token')) return true;
    if (has('session') && (has('token') || has('id') || has('key'))) return true;
    if (has('auth') && (has('token') || has('key'))) return true;
    if (has('client') && (has('secret') || has('key'))) return true;
    if (has('account') && has('key')) return true;
    if (has('storage') && has('key')) return true;
    if (key === 'accountkey' || key === 'sharedaccesssignature' || key === 'sas_token') return true;
    if (has('cookie') && (has('session') || has('auth'))) return true;
    if (has('csrf') && has('token')) return true;
    if (has('xsrf') && has('token')) return true;
    if (has('registry') && has('token')) return true;
    if (has('verification') && has('code')) return true;
    if (has('security') && has('code')) return true;
    if (has('mfa') && (has('code') || has('token'))) return true;
    if (has('2fa') && (has('code') || has('token'))) return true;
    if (has('one') && has('time') && (has('password') || has('code'))) return true;
    if (key === 'rediscli_auth' || key === 'pgpassword' || key === 'composer_auth') return true;

    if (includeNationalIds) {
        // Accept snake_case, kebab-case, spaced and common camelCase forms.
        // Examples: aadhaar_number, aadharNumber, pan_card, PAN Number,
        // permanent_account_number, national_id_number, tax_identifier.
        var compactNationalKey = key.replace(/_/g, '');
        if (/^(?:ssn|socialsecuritynumber|aadhaar|aadhar|aadhaarnumber|aadharnumber|aadhaarno|aadharno|uidai|uidainumber|uidaino|pan|pannumber|panno|pancard|paninformation|paninfo|pandetails|permanentaccountnumber|nationalid|nationalidnumber|nationalidentity|nationalidentitynumber|nationalidentification|nationalidentificationnumber|taxid|taxidentifier|taxidentification|taxidentificationnumber|taxpayerid|tin)$/.test(compactNationalKey))
            return true;
    }
    return false;
}

function isNationalIdFieldName(name) {
    var compact = String(name).toLowerCase().replace(/[^a-z0-9]/g, '');
    return /^(?:ssn|socialsecurity|socialsecuritynumber|aadhaar|aadhar|aadhaarnumber|aadharnumber|aadhaarno|aadharno|uidai|uidainumber|uidaino|pan|pannumber|panno|pancard|paninformation|paninfo|pandetails|permanentaccountnumber|nationalid|nationalidnumber|nationalidentity|nationalidentitynumber|nationalidentification|nationalidentificationnumber|taxid|taxidentifier|taxidentification|taxidentificationnumber|taxpayerid|tin)$/.test(compact);
}

function isSensitiveJsonKey(name) {
    var lower = String(name).toLowerCase();
    if (lower === 'authorization' || lower === 'proxy-authorization' || lower === 'cookie' || lower === 'set-cookie' || lower === 'x-csrf-token' || lower === 'x-xsrf-token' || lower === 'x-session-token')
        return true;
    if (/^(?:x-api-key|api-key|x-api-token|x-auth-token|x-access-token|x-goog-api-key|x-amz-security-token|x-client-secret|x-sentry-auth|x-subscription-key|ocp-apim-subscription-key|x-rapidapi-key|x-session-token|x-csrf-token|x-xsrf-token)$/i.test(name))
        return true;
    return isSensitiveFieldName(name, nationalIdEnabled);
}

function sanitizeJsonTree(node, path, inDockerAuths, inConfigMapData) {
    var changes = 0;
    if (node === null || node === undefined)
        return {value: node, changes: 0};

    if (Array.isArray(node)) {
        for (var a = 0; a < node.length; a++) {
            var arrayResult = sanitizeJsonTree(node[a], path + '[' + a + ']', inDockerAuths, inConfigMapData);
            node[a] = arrayResult.value;
            changes += arrayResult.changes;
        }
        return {value: node, changes: changes};
    }

    if (typeof node !== 'object')
        return {value: node, changes: 0};

    var isKubernetesSecret = (typeof node.kind === 'string' && node.kind.toLowerCase() === 'secret');
    var isKubernetesConfigMap = (typeof node.kind === 'string' && node.kind.toLowerCase() === 'configmap');
    for (var key in node) {
        if (!Object.prototype.hasOwnProperty.call(node, key))
            continue;

        var value = node[key];
        var lowerKey = String(key).toLowerCase();

        if (isKubernetesSecret && (lowerKey === 'data' || lowerKey === 'stringdata') && value && typeof value === 'object') {
            if (Array.isArray(value)) {
                for (var da = 0; da < value.length; da++) {
                    value[da] = '[REDACTED_KUBERNETES_SECRET]';
                    changes++;
                }
            } else {
                for (var dataKey in value) {
                    if (Object.prototype.hasOwnProperty.call(value, dataKey)) {
                        value[dataKey] = '[REDACTED_KUBERNETES_SECRET]';
                        changes++;
                    }
                }
            }
            continue;
        }

        // A ConfigMap is explicitly non-secret configuration. Preserve a
        // plain key named exactly 'token' in its data map; provider-specific
        // token signatures are still scanned later across the text.
        if (isKubernetesConfigMap && lowerKey === 'data' && value && typeof value === 'object') {
            var configMapResult = sanitizeJsonTree(value, path + '.data', inDockerAuths, true);
            node[key] = configMapResult.value;
            changes += configMapResult.changes;
            continue;
        }
        if (inConfigMapData && lowerKey === 'token')
            continue;

        if (inDockerAuths && /^(?:auth|identitytoken|registrytoken)$/i.test(key)) {
            node[key] = '[REDACTED_DOCKER_AUTH]';
            changes++;
            continue;
        }

        if (isNationalIdFieldName(key)) {
            node[key] = '[REDACTED_ID]';
            changes++;
            continue;
        }

        if (isSensitiveJsonKey(key)) {
            node[key] = '[REDACTED]';
            changes++;
            continue;
        }

        // A Docker auth config stored as a JSON string is parsed and
        // sanitized recursively. Opaque/non-JSON values are redacted.
        if (lowerKey === 'docker_auth_config' && typeof value === 'string') {
            try {
                var nestedDocker = JSON.parse(value);
                var nestedResult = sanitizeJsonTree(nestedDocker, path + '.' + key, false);
                node[key] = JSON.stringify(nestedResult.value);
                changes += 1 + nestedResult.changes;
            } catch (nestedError) {
                node[key] = '[REDACTED_DOCKER_AUTH_CONFIG]';
                changes++;
            }
            continue;
        }

        var childResult = sanitizeJsonTree(value, path + '.' + key, inDockerAuths || lowerKey === 'auths', inConfigMapData);
        node[key] = childResult.value;
        changes += childResult.changes;
    }
    return {value: node, changes: changes};
}

// --------------------- TERMINAL ANSI CLEANUP ------------------
var beforeControlCleanup = cleaned;
cleaned = cleaned.replace(/\x1B\[[0-?]*[ -\/]*[@-~]/g, '');                 // CSI
cleaned = cleaned.replace(/\x1B\][^\x07]*(?:\x07|\x1B\\)/g, '');          // OSC
cleaned = cleaned.replace(/\x1B[P^_][\s\S]*?\x1B\\/g, '');                // DCS/PM/APC
cleaned = cleaned.replace(/\x9B[0-?]*[ -\/]*[@-~]/g, '');                   // 8-bit CSI
cleaned = cleaned.replace(/\x9D[^\x07]*(?:\x07|\x1B\\)/g, '');            // 8-bit OSC
cleaned = cleaned.replace(/\r\n/g, '\n').replace(/\r/g, '\n');
cleaned = cleaned.replace(/\x00/g, '');
if (cleaned !== beforeControlCleanup)
    addFinding('Terminal control sequences / carriage returns removed', undefined);

// --------------------- STRUCTURED JSON ------------------------
// Only parse if the complete clipboard is one JSON value. Formatting may
// be normalized to 2-space indentation only when at least one value changes.
var structuredJsonChanged = false;
var structuredJsonParsed = false;
try {
    var parsedJson = JSON.parse(cleaned);
    structuredJsonParsed = true;
    var jsonResult = sanitizeJsonTree(parsedJson, '$', false);
    if (jsonResult.changes > 0) {
        cleaned = JSON.stringify(jsonResult.value, null, 2);
        structuredJsonChanged = true;
        addFinding('Structured JSON credentials (structure preserved)', 'JSON document');
    }
} catch (jsonParseError) {
    // Not a standalone JSON document; safe line-oriented rules below apply.
}

// --------------------- DOCKER_AUTH_CONFIG ENV VALUE ------------
// Supports DOCKER_AUTH_CONFIG='{"auths":{...}}', double-quoted JSON,
// unquoted one-line JSON, or an opaque scalar. JSON structure is preserved.
function sanitizeDockerAuthEnv(text) {
    var pattern = /(^|[\s])((?:export[ \t]+)?DOCKER_AUTH_CONFIG[ \t]*=[ \t]*)("(?:\\.|[^"\\])*"|'[^'\r\n]*'|\{[^\r\n]*\}|[^\s;]+)/gim;
    return text.replace(pattern, function(match, lead, prefix, rawValue) {
        var wrapper = '';
        var inner = rawValue;
        try {
            if (rawValue.charAt(0) === '"') {
                wrapper = '"';
                inner = JSON.parse(rawValue);
            } else if (rawValue.charAt(0) === "'") {
                wrapper = "'";
                inner = rawValue.substring(1, rawValue.length - 1);
            }
            var parsed = JSON.parse(inner);
            var result = sanitizeJsonTree(parsed, '$.DOCKER_AUTH_CONFIG', false);
            if (result.changes === 0) {
                // Even if no recognized nested auth field was present, a
                // Docker auth config is treated as sensitive by default.
                addFinding('Docker auth configuration', getLineNumber(text, arguments[arguments.length - 2]));
                return lead + prefix + (wrapper ? wrapper + '[REDACTED_DOCKER_AUTH_CONFIG]' + wrapper : '"[REDACTED_DOCKER_AUTH_CONFIG]"');
            }
            addFinding('Docker auth configuration JSON', getLineNumber(text, arguments[arguments.length - 2]));
            var serialized = JSON.stringify(result.value);
            if (wrapper === '"')
                return lead + prefix + JSON.stringify(serialized);
            if (wrapper === "'")
                return lead + prefix + "'" + serialized + "'";
            return lead + prefix + serialized;
        } catch (e) {
            addFinding('Opaque Docker auth configuration', getLineNumber(text, arguments[arguments.length - 2]));
            return lead + prefix + '"[REDACTED_DOCKER_AUTH_CONFIG]"';
        }
    });
}
cleaned = sanitizeDockerAuthEnv(cleaned);


// --------------------- EMBEDDED JSON BLOCKS --------------------
// V5.3.5 embedded JSON improvement: find and sanitize valid JSON objects/arrays embedded in
// larger text, such as Docker auth output, timestamped logs, terminal output,
// and mixed benchmark text. The previous version only parsed the clipboard if
// the entire clipboard was one JSON value, so embedded Docker auth blocks could
// be missed when headings or other text surrounded them.
function findBalancedJsonEnd(text, start) {
    var first = text.charAt(start);
    if (first !== '{' && first !== '[')
        return -1;
    var stack = [first === '{' ? '}' : ']'];
    var inString = false;
    var escaped = false;
    for (var p = start + 1; p < text.length; p++) {
        var ch = text.charAt(p);
        if (inString) {
            if (escaped) {
                escaped = false;
            } else if (ch === '\\') {
                escaped = true;
            } else if (ch === '"') {
                inString = false;
            }
            continue;
        }
        if (ch === '"') {
            inString = true;
            continue;
        }
        if (ch === '{') {
            stack.push('}');
            continue;
        }
        if (ch === '[') {
            stack.push(']');
            continue;
        }
        if (ch === '}' || ch === ']') {
            if (stack.length === 0 || stack[stack.length - 1] !== ch)
                return -1;
            stack.pop();
            if (stack.length === 0)
                return p;
        }
    }
    return -1;
}

function jsonRootSignature(value) {
    if (Array.isArray(value)) {
        if (value.length > 0 && value[0] && typeof value[0] === 'object' && !Array.isArray(value[0])) {
            var arrayKeys = Object.keys(value[0]).sort();
            return 'array-object:' + arrayKeys.join('|');
        }
        return 'array';
    }
    if (value && typeof value === 'object')
        return 'object:' + Object.keys(value).sort().join('|');
    return typeof value;
}

function scanValidJsonRegions(text) {
    var regions = [];
    var i = 0;
    var maxBlock = SETTINGS.maxEmbeddedJsonBlockLength || 1000000;
    while (i < text.length) {
        var ch = text.charAt(i);
        if (ch !== '{' && ch !== '[') {
            i++;
            continue;
        }
        var end = findBalancedJsonEnd(text, i);
        if (end < 0 || end - i + 1 > maxBlock) {
            i++;
            continue;
        }
        var candidate = text.substring(i, end + 1);
        try {
            var parsed = JSON.parse(candidate);
            regions.push({start: i, end: end + 1, value: parsed, signature: jsonRootSignature(parsed)});
            i = end + 1;
        } catch (parseError) {
            // If the outer candidate is not JSON, keep scanning so a valid
            // nested JSON object (for example in a log payload) can still be found.
            i++;
        }
    }
    return regions;
}

var embeddedJsonSchemas = [];
var embeddedJsonRanges = [];
var embeddedJsonChangeCount = 0;
if (!structuredJsonParsed) {
    var jsonRegions = scanValidJsonRegions(cleaned);
    var jsonOutput = '';
    var jsonCursor = 0;
    for (var jr = 0; jr < jsonRegions.length; jr++) {
        var region = jsonRegions[jr];
        embeddedJsonSchemas.push(region.signature);
        var regionResult = sanitizeJsonTree(region.value, '$embedded', false, false);
        jsonOutput += cleaned.substring(jsonCursor, region.start);
        var embeddedOutputStart = jsonOutput.length;
        if (regionResult.changes > 0) {
            var originalRegionText = cleaned.substring(region.start, region.end);
            var lineStartForRegion = cleaned.lastIndexOf('\n', region.start - 1) + 1;
            var leadingText = cleaned.substring(lineStartForRegion, region.start);
            var isStandaloneIndented = /^[ \t]*$/.test(leadingText);
            var prettyRegion = originalRegionText.indexOf('\n') >= 0 && isStandaloneIndented;
            var serializedRegion = JSON.stringify(regionResult.value, null, prettyRegion ? 2 : 0);
            if (prettyRegion && leadingText.length > 0)
                serializedRegion = serializedRegion.replace(/\n/g, '\n' + leadingText);
            jsonOutput += serializedRegion;
            embeddedJsonChangeCount += regionResult.changes;
            addFinding('Embedded JSON credentials (structure preserved)', getLineNumber(cleaned, region.start));
        } else {
            jsonOutput += cleaned.substring(region.start, region.end);
        }
        embeddedJsonRanges.push({start: embeddedOutputStart, end: jsonOutput.length});
        jsonCursor = region.end;
    }
    if (jsonRegions.length > 0) {
        jsonOutput += cleaned.substring(jsonCursor);
        cleaned = jsonOutput;
    }
}

function isOffsetInsideEmbeddedJson(offset) {
    for (var er = 0; er < embeddedJsonRanges.length; er++) {
        if (offset >= embeddedJsonRanges[er].start && offset < embeddedJsonRanges[er].end)
            return true;
    }
    return false;
}

// --------------------- GENERIC YAML MULTILINE SECRET BLOCKS ----
// For key: | / key: > values, redact the entire indented block and leave a
// valid scalar placeholder. This applies only to clearly sensitive field names.
function redactSensitiveYamlBlocks(text) {
    var lines = text.split('\n');
    var count = 0;
    for (var i = 0; i < lines.length; i++) {
        var header = /^([ \t]*)([A-Za-z0-9_.-]{1,80})([ \t]*:[ \t]*)[|>][+-]?(?:[ \t]+#.*)?$/.exec(lines[i]);
        if (!header || !isSensitiveFieldName(header[2], nationalIdEnabled))
            continue;
        var indent = header[1].length;
        lines[i] = header[1] + header[2] + header[3] + '"[REDACTED]"';
        count++;
        for (var j = i + 1; j < lines.length; j++) {
            if (/^[ \t]*(?:#.*)?$/.test(lines[j])) {
                lines[j] = '';
                continue;
            }
            var childIndent = (lines[j].match(/^[ \t]*/) || [''])[0].length;
            if (childIndent <= indent)
                break;
            lines[j] = '';
        }
    }
    return {text: lines.join('\n'), count: count};
}
var multilineYamlResult = redactSensitiveYamlBlocks(cleaned);
if (multilineYamlResult.count > 0) {
    cleaned = multilineYamlResult.text;
    addFinding('Multiline YAML credential blocks', undefined);
}


// --------------------- LABELLED NATIONAL IDs (PRE-PASS) ---------
// National identifiers are always-on across all profiles. This protects
// Aadhaar/Aadhar and PAN even when the user chooses Developer & DevOps.
// Common label variants are accepted (e.g. Aadhaar Number, Aadhar No,
// PAN Card, PAN Information, panNumber, Permanent Account Number, Tax ID).
function normalizeNationalIdLabel(label) {
    return String(label).toLowerCase().replace(/[^a-z0-9]/g, '');
}

function isValidLabelledNationalId(label, value) {
    var compact = normalizeNationalIdLabel(label);
    var raw = String(value).replace(/^\s+|\s+$/g, '');
    var digits = raw.replace(/[ -]/g, '');
    if (/^(?:aadhaar|aadhar|aadhaarnumber|aadharnumber|uidai|uidainumber)$/.test(compact))
        return /^[0-9]{12}$/.test(digits) && /^[0-9][0-9 -]*[0-9]$/.test(raw);
    if (/^(?:pan|pannumber|pancard|paninformation|paninfo|pandetails|permanentaccountnumber)$/.test(compact))
        return /^[A-Z]{5}[0-9]{4}[A-Z]$/i.test(digits);
    if (/^(?:ssn|socialsecuritynumber)$/.test(compact))
        return /^[0-9]{9}$/.test(digits) && /^[0-9 -]+$/.test(raw);
    if (/^(?:taxid|taxidentifier|taxidentification|taxidentificationnumber|taxpayerid|tin)$/.test(compact))
        return /^[A-Z0-9][A-Z0-9 -]{3,31}$/i.test(raw);
    return /^[A-Z0-9][A-Z0-9 -]{3,31}$/i.test(raw);
}

if (nationalIdEnabled) {
    // Optional quotes around JSON/YAML keys and values are preserved. The
    // value is bounded to one logical line / JSON scalar so adjacent fields
    // cannot be swallowed into the redaction.
    var nationalIdLabelPattern = /(["']?)(ssn|social[ _-]*security(?:[ _-]*(?:number|no))?|aadhaar|aadhar|uidai|pan|permanent[ _-]*account[ _-]*number|national[ _-]*(?:id|identity|identification)|tax[ _-]*(?:id|identifier|identification)|taxpayer[ _-]*id|tin)([ _-]*(?:number|no|card|info|information|details|identifier|id))?(["']?)([ \t]*[:=][ \t]*)(["']?)([^"'\r\n,;}\]]+?)\6(?=[ \t]*(?:[,;}\]]|$))/gim;
    cleaned = cleaned.replace(nationalIdLabelPattern, function(match, openKeyQuote, label, labelSuffix, closeKeyQuote, separator, valueQuote, value) {
        var completeLabel = label + (labelSuffix || '');
        if (!isValidLabelledNationalId(completeLabel, value))
            return match;
        addFinding('Labelled national/tax identifiers', getLineNumber(cleaned, arguments[arguments.length - 2]));
        return openKeyQuote + label + (labelSuffix || '') + closeKeyQuote + separator + valueQuote + '[REDACTED_ID]' + valueQuote;
    });
}

// --------------------- FIELD ASSIGNMENTS -----------------------
// A field name is tested semantically so PASSWORD_POLICY, TOKENIZATION_PROCESS,
// API_KEY_DOCUMENTATION and OTP_DELIVERY_WINDOW remain untouched.
// A plain 'token:' field in ConfigMap data is treated as ordinary config;
// provider-specific token signatures are still detected by their own rules.
function collectConfigMapTokenLines(text) {
    var map = {};
    var lines = text.split('\n');
    var kind = '';
    var inData = false;
    var dataIndent = -1;
    for (var i = 0; i < lines.length; i++) {
        var line = lines[i];
        if (/^\s*---\s*(?:#.*)?$/.test(line)) {
            kind = '';
            inData = false;
            dataIndent = -1;
            continue;
        }
        var kindMatch = /^[ \t]*kind[ \t]*:[ \t]*["']?([A-Za-z]+)["']?[ \t]*(?:#.*)?$/i.exec(line);
        if (kindMatch) {
            kind = kindMatch[1].toLowerCase();
            inData = false;
            dataIndent = -1;
            continue;
        }
        var dataMatch = /^([ \t]*)data[ \t]*:[ \t]*(?:#.*)?$/i.exec(line);
        if (dataMatch && kind === 'configmap') {
            inData = true;
            dataIndent = dataMatch[1].length;
            continue;
        }
        if (!inData)
            continue;
        if (/^[ \t]*(?:#.*)?$/.test(line))
            continue;
        var indent = (line.match(/^[ \t]*/) || [''])[0].length;
        if (indent <= dataIndent) {
            inData = false;
            dataIndent = -1;
            continue;
        }
        if (/^[ \t]*token[ \t]*:/i.test(line))
            map[String(i + 1)] = true;
    }
    return map;
}
var configMapTokenLines = collectConfigMapTokenLines(cleaned);
var assignmentPattern = /(^|[ \t,{;?&])(["\']?)([A-Za-z][A-Za-z0-9_.-]{0,79})\2([ \t]*[:=][ \t]*)((?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|[^\s,;}&\]]+))/gim;
// Terminal logs often embed a JSON object after a timestamp or log prefix,
// so the entire clipboard is not valid JSON. Scan quoted JSON key/value pairs
// independently in that case, avoiding the parent-object boundary problem.
if (!structuredJsonParsed) {
    var embeddedJsonSecretPattern = /(["'])([A-Za-z][A-Za-z0-9_.-]{0,79})\1([ \t]*:[ \t]*)("(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*')/g;
    redact(embeddedJsonSecretPattern, 'Embedded JSON credential fields', function(match, quote, key, separator, value) {
        var embeddedOffset = arguments[arguments.length - 2];
        if (isOffsetInsideEmbeddedJson(embeddedOffset))
            return match; // valid JSON blocks were already traversed structurally
        if (!isSensitiveJsonKey(key))
            return match;
        if (/\[REDACTED(?:_|\])/i.test(value))
            return match;
        var replacement = isNationalIdFieldName(key) ? '[REDACTED_ID]' : '[REDACTED]';
        return quote + key + quote + separator + '"' + replacement + '"';
    });
}
// A complete JSON document has already been traversed structurally. Do not
// run the line-oriented assignment regex over pretty-printed JSON: doing so
// can misread nested object boundaries and can redact a normal ConfigMap
// data.token value. JSON secret fields are handled by sanitizeJsonTree.
if (!structuredJsonParsed) {
    redact(assignmentPattern, 'Sensitive key/value assignments', function(match, lead, quote, key, separator, value) {
        var assignmentOffset = arguments[arguments.length - 2];
        if (isOffsetInsideEmbeddedJson(assignmentOffset))
            return match; // avoid reprocessing structured JSON and ConfigMap data
        if (!isSensitiveFieldName(key, nationalIdEnabled))
            return match;
        if (/\[REDACTED(?:_|\])/i.test(value))
            return match;
        var callbackArgs = arguments;
        var offset = callbackArgs[callbackArgs.length - 2];
        var source = callbackArgs[callbackArgs.length - 1];
        var lineNumber = getLineNumber(source, offset);
        if (String(key).toLowerCase() === 'token' && configMapTokenLines[String(lineNumber)])
            return match;
        var replacement = isNationalIdFieldName(key) ? '[REDACTED_ID]' : '[REDACTED]';
        return lead + quote + key + quote + separator + '"' + replacement + '"';
    });
}

// Docker inspect / Compose environment arrays, e.g. "APP_PASSWORD=value".
var quotedEnvPattern = /(["'])([A-Za-z][A-Za-z0-9_.-]{0,79})=((?:\\.|[^\\'"\r\n])*)\1/g;
redact(quotedEnvPattern, 'Quoted environment entries', function(match, quote, key, value) {
    if (String(key).toLowerCase() === 'docker_auth_config') {
        try {
            var decodedValue = value;
            if (quote === '"')
                decodedValue = JSON.parse('"' + value + '"');
            var dockerObject = JSON.parse(decodedValue);
            var dockerResult = sanitizeJsonTree(dockerObject, '$.DOCKER_AUTH_CONFIG', false);
            if (dockerResult.changes > 0) {
                var dockerSerialized = JSON.stringify(dockerResult.value);
                if (quote === '"')
                    dockerSerialized = JSON.stringify(dockerSerialized).substring(1, JSON.stringify(dockerSerialized).length - 1);
                addFinding('Quoted Docker auth configuration JSON', undefined);
                return quote + key + '=' + dockerSerialized + quote;
            }
        } catch (dockerEnvError) {
            // Opaque or malformed Docker auth configuration is masked below.
        }
        addFinding('Quoted Docker auth configuration', undefined);
        return quote + key + '=[REDACTED_DOCKER_AUTH_CONFIG]' + quote;
    }
    if (!isSensitiveFieldName(key, nationalIdEnabled))
        return match;
    if (/\[REDACTED(?:_|\])/i.test(value))
        return match;
    return quote + key + '=' + (isNationalIdFieldName(key) ? '[REDACTED_ID]' : '[REDACTED]') + quote;
});

// Docker/Compose -e and --env KEY=value arguments.
redact(/(\s(?:-e|--env)(?:=|\s+))([A-Za-z0-9_.-]{1,80}=)(?:"[^"\r\n]*"|'[^'\r\n]*'|[^\s]+)/gi,
    'Container environment flags', function(match, prefix, keyPart) {
        var key = keyPart.substring(0, keyPart.length - 1);
        if (!isSensitiveFieldName(key, nationalIdEnabled)) return match;
        return prefix + keyPart + (isNationalIdFieldName(key) ? '[REDACTED_ID]' : '[REDACTED]');
    }
);

// --------------------- HTTP HEADERS / COOKIES ------------------
redact(/\b(authorization|proxy-authorization)\s*:\s*(?:(Bearer|Basic)(\s+))?(?:"[^"]*"|'[^']*'|[^\s,;"']+)/gi,
    'Authorization headers', function(match, header, scheme, spacing) {
        return header + ': ' + (scheme ? scheme + spacing : '') + '[REDACTED]';
    }
);

redact(/\b(x-api-key|api-key|x-api-token|x-auth-token|x-access-token|x-goog-api-key|x-amz-security-token|x-client-secret|x-sentry-auth|x-subscription-key|ocp-apim-subscription-key|x-rapidapi-key|x-session-token|x-csrf-token|x-xsrf-token)\s*:\s*(?:"[^"]*"|'[^']*'|[^\s,;"']+)/gi,
    'HTTP API/authentication headers', function(match, header) {
        return header + ': [REDACTED]';
    }
);

// Cookie headers consume the entire value up to the matching shell quote or
// newline, because cookie strings often contain multiple semicolon fields.
redact(/\b(cookie|set-cookie)\s*:\s*(?:"[^"\r\n]*"|'[^'\r\n]*'|[^'"\r\n]*)/gi,
    'Cookie/session headers', function(match, header) {
        return header + ': [REDACTED]';
    }
);

// Additional structured/header aliases and proxy credentials.
redact(/\b(x-forwarded-client-cert|x-goog-authenticated-user|x-amz-security-token)\s*:\s*(?:"[^"]*"|'[^']*'|[^\s,;"']+)/gi,
    'Additional sensitive HTTP headers', function(match, header) {
        return header + ': [REDACTED]';
    }
);

// --------------------- COMMAND-LINE SECRET ARGUMENTS -----------
// General long options: --password=value, --token value, etc.
redact(/(--(?:password|passwd|token|api[-_]key|access[-_]token|client[-_]secret|secret[-_]key|secret[-_]access[-_]key|access[-_]key|session[-_]token|refresh[-_]token)(?:=|\s+))(?:"[^"\r\n]*"|'[^'\r\n]*'|[^\s]+)/gi,
    'Command-line secret options', function(match, prefix) {
        // MySQL/MariaDB use optional-value --password. A bare --password
        // prompts interactively, so the following database name is NOT a secret.
        var offset = arguments[arguments.length - 2];
        var sourceText = arguments[arguments.length - 1];
        var lineStart = sourceText.lastIndexOf('\n', offset - 1) + 1;
        var lineEnd = sourceText.indexOf('\n', offset);
        if (lineEnd < 0) lineEnd = sourceText.length;
        var wholeLine = sourceText.substring(lineStart, lineEnd);
        if (/^\s*(?:mysql|mariadb)\b/i.test(wholeLine) && /^--password\s+/i.test(match))
            return match;
        return prefix + '[REDACTED]';
    }
);

// sshpass accepts -p PASSWORD (separate) and -pPASSWORD (attached).
redact(/(\bsshpass\b[^\r\n]*?\s-p\s+)(?:"[^"\r\n]*"|'[^'\r\n]*'|[^\s]+)/gi,
    'sshpass password arguments', function(match, prefix) { return prefix + '[REDACTED]'; }
);
redact(/(\bsshpass\b[^\r\n]*?\s-p)(?=[^\s])(?:"[^"\r\n]*"|'[^'\r\n]*'|[^\s]+)/gi,
    'sshpass attached password arguments', function(match, prefix) { return prefix + ' [REDACTED]'; }
);

// MySQL/MariaDB: only redact attached -pPASSWORD. A bare -p is an
// interactive prompt; the next token may be a database name and is preserved.
redact(/(\b(?:mysql|mariadb)\b[^\r\n]*?\s-p)(?=\S)(?:"[^"\r\n]*"|'[^'\r\n]*'|[^\s]+)/gi,
    'MySQL/MariaDB attached password arguments', function(match, prefix) { return prefix + '[REDACTED]'; }
);

// Explicit MySQL/MariaDB long-form assignment only. Do not consume a token
// after a bare --password because some clients prompt interactively.
redact(/(\b(?:mysql|mariadb)\b[^\r\n]*?\s--password=)(?:"[^"\r\n]*"|'[^'\r\n]*'|[^\s]+)/gi,
    'MySQL/MariaDB password option', function(match, prefix) { return prefix + '[REDACTED]'; }
);

// redis-cli credentials: -a PASSWORD / --pass PASSWORD and attached forms.
redact(/(\bredis-cli\b[^\r\n]*?\s(?:-a|--pass)(?:=|\s+))(?:"[^"\r\n]*"|'[^'\r\n]*'|[^\s]+)/gi,
    'redis-cli password arguments', function(match, prefix) { return prefix + '[REDACTED]'; }
);
redact(/(\bredis-cli\b[^\r\n]*?\s-a)(?=\S)(?:"[^"\r\n]*"|'[^'\r\n]*'|[^\s]+)/gi,
    'redis-cli attached password arguments', function(match, prefix) { return prefix + '[REDACTED]'; }
);

// curl user:password credentials.
redact(/(\bcurl\b[^\r\n]*?\s(?:--user|-u)(?:=|\s+))(?:"[^"\r\n]*"|'[^'\r\n]*'|[^\s]+)/gi,
    'curl user/password arguments', function(match, prefix) { return prefix + '[REDACTED]'; }
);

// Docker login --password / -p. --password-stdin is deliberately not matched.
redact(/(\bdocker\s+login\b[^\r\n]*?\s(?:--password|-p)(?:=|\s+))(?:"[^"\r\n]*"|'[^'\r\n]*'|[^\s]+)/gi,
    'Docker login password arguments', function(match, prefix) { return prefix + '[REDACTED]'; }
);

// kubectl create secret --from-literal=KEY=value.
redact(/(--from-literal=)([A-Za-z0-9_.-]{1,80}=)(?:"[^"\r\n]*"|'[^'\r\n]*'|[^\s]+)/gi,
    'Kubernetes from-literal values', function(match, prefix, keyPart) {
        var key = keyPart.substring(0, keyPart.length - 1);
        if (!isSensitiveFieldName(key, nationalIdEnabled)) return match;
        return prefix + keyPart + (isNationalIdFieldName(key) ? '[REDACTED_ID]' : '[REDACTED]');
    }
);

// --------------------- DATABASE / CLOUD CONNECTION STRINGS -----
redact(/\b([a-z][a-z0-9+.-]*:\/\/[^:/@\s]*:)[^@\s\/?#]+(@)/gi,
    'Embedded URL/database passwords', function(match, prefix, suffix) {
        return prefix + '[REDACTED]' + suffix;
    }
);

// Azure Storage connection strings: preserve account name/endpoints;
// redact only the account key and shared-access signature.
redact(/\b(AccountKey|SharedAccessSignature)\s*=\s*([^;\r\n]+)/gi,
    'Azure storage keys/signatures', function(match, key) { return key + '=[REDACTED]'; }
);

// Signed URL query parameters, including AWS/Azure/GCP signatures.
redact(/([?&](?:X-Amz-Signature|X-Amz-Security-Token|X-Amz-Credential|X-Goog-Signature|X-Goog-Credential|sig|signature|access_token|refresh_token|api_key|client_secret|password|passwd|secret|token)=)[^&#\s"']+/gi,
    'Signed URL / sensitive query parameters', function(match, prefix) { return prefix + '[REDACTED]'; }
);

// --------------------- PRIVATE KEYS / CERTIFICATE MATERIAL -----
redact(/-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g,
    'Private key blocks', function() { return '[REDACTED_PRIVATE_KEY]'; }
);
redact(/-----BEGIN OPENSSH PRIVATE KEY-----[\s\S]*?-----END OPENSSH PRIVATE KEY-----/g,
    'OpenSSH private key blocks', function() { return '[REDACTED_PRIVATE_KEY]'; }

);

// --------------------- PROVIDER / CLOUD / CI TOKENS -------------
redact(/\b(?:AKIA|ASIA)[A-Z0-9]{16}\b/g, 'AWS access key IDs', function() { return '[REDACTED_AWS_KEY]'; });
redact(/\bAIza[A-Za-z0-9_-]{20,}\b/g, 'Google API keys', function() { return '[REDACTED_GOOGLE_KEY]'; });
redact(/\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b/g, 'GitHub tokens', function() { return '[REDACTED_GITHUB_TOKEN]'; });
redact(/\b(?:glpat|glrt|glcbt|glc)-[A-Za-z0-9_-]{20,}\b/g, 'GitLab personal/runner/agent tokens', function() { return '[REDACTED_GITLAB_TOKEN]'; });
redact(/\bsk-(?!ant-)(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,}\b/g, 'OpenAI-style API keys', function() { return '[REDACTED_OPENAI_KEY]'; });
redact(/\bsk-ant-[A-Za-z0-9_-]{20,}\b/g, 'Anthropic API keys', function() { return '[REDACTED_ANTHROPIC_KEY]'; });
redact(/\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b/g, 'Stripe keys', function() { return '[REDACTED_STRIPE_KEY]'; });
redact(/\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g, 'Slack tokens', function() { return '[REDACTED_SLACK_TOKEN]'; });
redact(/\b(?:xapp-|xoxc-)[A-Za-z0-9-]{20,}\b/g, 'Additional Slack tokens', function() { return '[REDACTED_SLACK_TOKEN]'; });
redact(/https:\/\/hooks\.slack\.com\/services\/[A-Za-z0-9/_-]+/gi, 'Slack webhook URLs', function() { return '[REDACTED_SLACK_WEBHOOK]'; });
redact(/\bnpm_[A-Za-z0-9]{20,}\b/g, 'NPM tokens', function() { return '[REDACTED_NPM_TOKEN]'; });
redact(/\bpypi-[A-Za-z0-9_-]{30,}\b/g, 'PyPI tokens', function() { return '[REDACTED_PYPI_TOKEN]'; });
redact(/\bdapi[a-f0-9]{32}\b/gi, 'Databricks tokens', function() { return '[REDACTED_DATABRICKS_TOKEN]'; });
redact(/\bshpat_[A-Za-z0-9]{20,}\b/g, 'Shopify tokens', function() { return '[REDACTED_SHOPIFY_TOKEN]'; });
redact(/\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}\b/g, 'SendGrid tokens', function() { return '[REDACTED_SENDGRID_TOKEN]'; });
redact(/\bkey-[a-f0-9]{32}\b/gi, 'Mailgun keys', function() { return '[REDACTED_MAILGUN_KEY]'; });
redact(/\bSK[0-9a-fA-F]{32}\b/g, 'Twilio API keys', function() { return '[REDACTED_TWILIO_KEY]'; });
redact(/\b[0-9]{8,10}:[A-Za-z0-9_-]{30,}\b/g, 'Telegram bot tokens', function() { return '[REDACTED_TELEGRAM_TOKEN]'; });
redact(/https:\/\/(?:discord\.com|discordapp\.com)\/api\/webhooks\/[0-9]+\/[A-Za-z0-9._-]+/gi, 'Discord webhook URLs', function() { return '[REDACTED_DISCORD_WEBHOOK]'; });
redact(/\b(?:dop_v1_[A-Za-z0-9]{20,}|doctl_[A-Za-z0-9_-]{20,})\b/g, 'DigitalOcean tokens', function() { return '[REDACTED_DIGITALOCEAN_TOKEN]'; });
redact(/\bya29\.[A-Za-z0-9._-]{20,}\b/g, 'Google OAuth access tokens', function() { return '[REDACTED_GOOGLE_OAUTH_TOKEN]'; });
redact(/\bhf_[A-Za-z0-9]{20,}\b/g, 'Hugging Face tokens', function() { return '[REDACTED_HUGGINGFACE_TOKEN]'; });
redact(/\b(?:hvs|hvb)\.[A-Za-z0-9_-]{20,}\b/g, 'HashiCorp Vault tokens', function() { return '[REDACTED_VAULT_TOKEN]'; });
redact(/\bvercel_[A-Za-z0-9_-]{20,}\b/g, 'Vercel tokens', function() { return '[REDACTED_VERCEL_TOKEN]'; });
redact(/\blin_api_[A-Za-z0-9_-]{20,}\b/g, 'Linear API keys', function() { return '[REDACTED_LINEAR_TOKEN]'; });
redact(/\bsntrys_[A-Za-z0-9_-]{20,}\b/g, 'Sentry tokens', function() { return '[REDACTED_SENTRY_TOKEN]'; });
redact(/\bCCIPAT_[A-Za-z0-9_-]{20,}\b/g, 'CircleCI tokens', function() { return '[REDACTED_CIRCLECI_TOKEN]'; });
redact(/\bbkua_[A-Za-z0-9_-]{20,}\b/g, 'Buildkite tokens', function() { return '[REDACTED_BUILDKITE_TOKEN]'; });
redact(/\bdp\.st\.[A-Za-z0-9_-]{20,}\b/g, 'Doppler tokens', function() { return '[REDACTED_DOPPLER_TOKEN]'; });
redact(/\bsb_secret_[A-Za-z0-9_-]{20,}\b/g, 'Supabase secret keys', function() { return '[REDACTED_SUPABASE_SECRET]'; });

// --------------------- JWTs ------------------------------------
redact(/\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g,
    'JWT tokens', function() { return '[REDACTED_JWT]'; }
);

// --------------------- KUBERNETES SECRET YAML ------------------
// Only redact data/stringData values when the current YAML document says
// kind: Secret. ConfigMaps and ordinary Base64-looking text are preserved.
function redactKubernetesYaml(text) {
    var lines = text.split('\n');
    var inSecret = false;
    var sectionName = '';
    var sectionIndent = -1;
    var blockIndent = -1;
    var count = 0;
    var lineNumbers = [];

    for (var i = 0; i < lines.length; i++) {
        var line = lines[i];
        if (/^\s*---\s*(?:#.*)?$/.test(line)) {
            inSecret = false;
            sectionName = '';
            sectionIndent = -1;
            blockIndent = -1;
            continue;
        }

        var kindMatch = /^[ \t]*kind[ \t]*:[ \t]*["']?([A-Za-z]+)["']?[ \t]*(?:#.*)?$/i.exec(line);
        if (kindMatch) {
            inSecret = kindMatch[1].toLowerCase() === 'secret';
            sectionName = '';
            sectionIndent = -1;
            blockIndent = -1;
            continue;
        }
        if (!inSecret)
            continue;

        // Support flow-style one-line YAML mappings for data/stringData.
        var flowMatch = /(^[ \t]*(?:data|stringData)[ \t]*:[ \t]*\{)([^{}]*)(\})/i.exec(line);
        if (flowMatch) {
            var flowBody = flowMatch[2];
            var flowCount = 0;
            flowBody = flowBody.replace(/((?:"[^"\r\n]*"|'[^'\r\n]*'|[A-Za-z0-9_.-]+)[ \t]*:[ \t]*)(?:"[^"\r\n]*"|'[^'\r\n]*'|[^,}]+)/g,
                function(match, prefix) { flowCount++; return prefix + '"[REDACTED_KUBERNETES_SECRET]"'; });
            if (flowCount > 0) {
                lines[i] = flowMatch[1] + flowBody + flowMatch[3];
                count += flowCount;
                lineNumbers.push(i + 1);
            }
        }

        line = lines[i];
        var sectionMatch = /^([ \t]*)(data|stringData)[ \t]*:[ \t]*(?:#.*)?$/i.exec(line);
        if (sectionMatch) {
            sectionName = sectionMatch[2];
            sectionIndent = sectionMatch[1].length;
            blockIndent = -1;
            continue;
        }
        if (!sectionName)
            continue;
        if (/^[ \t]*(?:#.*)?$/.test(line))
            continue;

        var currentIndent = (line.match(/^[ \t]*/) || [''])[0].length;
        if (currentIndent <= sectionIndent) {
            sectionName = '';
            sectionIndent = -1;
            blockIndent = -1;
            continue;
        }

        if (blockIndent >= 0) {
            if (currentIndent > blockIndent) {
                lines[i] = '';
                continue;
            }
            blockIndent = -1;
        }

        var entryMatch = /^([ \t]*[^:#][^:]*:[ \t]*)(.*)$/.exec(line);
        if (!entryMatch)
            continue;
        var value = entryMatch[2];
        if (value === '' || /^#/.test(value))
            continue;

        if (/^[|>][+-]?(?:[ \t]+#.*)?$/.test(value))
            blockIndent = currentIndent;

        lines[i] = entryMatch[1] + '"[REDACTED_KUBERNETES_SECRET]"';
        count++;
        lineNumbers.push(i + 1);
    }
    return {text: lines.join('\n'), count: count, lines: lineNumbers};
}

var yamlResult = redactKubernetesYaml(cleaned);
if (yamlResult.count > 0) {
    cleaned = yamlResult.text;
    for (var yl = 0; yl < yamlResult.count; yl++)
        addFinding('Kubernetes Secret YAML data/stringData', yamlResult.lines[yl]);
}

// --------------------- OPTIONAL PERSONAL / NETWORK PRIVACY -----
if (emailEnabled) {
    redact(/\b([A-Z0-9._%+-]+)@([A-Z0-9.-]+\.[A-Z]{2,})\b/gi,
        'Email addresses (partially masked)', function(match, local, domain) {
            var first = local.length > 0 ? local.charAt(0) : '*';
            return first + '***@' + (SETTINGS.preserveEmailDomain ? domain : '[REDACTED]');
        }
    );
}

function maskPhone(value) {
    var digits = value.replace(/\D/g, '');
    if (digits.length < 7 || digits.length > 15)
        return value;
    var lastFour = digits.substring(digits.length - 4);
    return '***-***-' + lastFour;
}

if (phoneEnabled) {
    redact(/\b(phone|mobile|mobile_number|telephone|tel|msisdn|contact_number)\b([ \t]*[:=][ \t]*)(["']?)(\+?[0-9][0-9(). +\-]{5,}[0-9])\3/gi,
        'Labeled phone numbers', function(match, label, separator, quote, value) {
            return label + separator + quote + (SETTINGS.maskPhoneLastFour ? maskPhone(value) : '[REDACTED_PHONE]') + quote;
        }
    );
    // Unlabelled scanning is restricted to explicit international numbers
    // beginning with + to avoid masking ordinary invoice/order/reference IDs.
    redact(/\+(?:[0-9][ ().-]*){9,14}[0-9]/g,
        'International phone numbers (review profile)', function(match) {
            var digits = match.replace(/\D/g, '');
            if (digits.length < 10 || digits.length > 15) return match;
            return SETTINGS.maskPhoneLastFour ? maskPhone(match) : '[REDACTED_PHONE]';
        }
    );
}

function luhnValid(value) {
    var digits = value.replace(/\D/g, '');
    if (digits.length < 13 || digits.length > 19)
        return false;
    var sum = 0;
    var doubleDigit = false;
    for (var i = digits.length - 1; i >= 0; i--) {
        var n = parseInt(digits.charAt(i), 10);
        if (doubleDigit) {
            n *= 2;
            if (n > 9) n -= 9;
        }
        sum += n;
        doubleDigit = !doubleDigit;
    }
    return sum % 10 === 0;
}

if (cardEnabled) {
    redact(/(^|[^0-9])((?:[0-9][ -]?){12,18}[0-9])(?=$|[^0-9])/g,
        'Payment card numbers (Luhn validated)', function(match, boundary, candidate) {
            if (!luhnValid(candidate)) return match;
            var digits = candidate.replace(/\D/g, '');
            if (!SETTINGS.maskCardLastFour) return boundary + '[REDACTED_CARD]';
            return boundary + '**** **** **** ' + digits.substring(digits.length - 4);
        }
    );
}

if (privateIpEnabled) {
    function isPrivateIPv4(value) {
        var octets = value.split('.');
        if (octets.length !== 4) return false;
        var n = [];
        for (var q = 0; q < 4; q++) {
            if (!/^\d{1,3}$/.test(octets[q])) return false;
            n[q] = parseInt(octets[q], 10);
            if (n[q] < 0 || n[q] > 255) return false;
        }
        return n[0] === 10 || n[0] === 127 || n[0] === 0 ||
            (n[0] === 192 && n[1] === 168) ||
            (n[0] === 172 && n[1] >= 16 && n[1] <= 31) ||
            (n[0] === 169 && n[1] === 254) ||
            (SETTINGS.includeCarrierGradeNat && n[0] === 100 && n[1] >= 64 && n[1] <= 127);
    }

    redact(/(^|[^0-9])((?:10|127|0)(?:\.\d{1,3}){3}|192\.168(?:\.\d{1,3}){2}|172\.(?:1[6-9]|2\d|3[01])(?:\.\d{1,3}){2}|169\.254(?:\.\d{1,3}){2}|100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])(?:\.\d{1,3}){2})(?=$|[^0-9])/g,
        'Private/loopback/link-local/CGNAT IPv4 addresses', function(match, boundary, address) {
            return boundary + (isPrivateIPv4(address) ? '[REDACTED_INTERNAL_IP]' : address);
        }
    );

    function isPrivateIPv6(address) {
        var raw = String(address).replace(/^\[|\]$/g, '').replace(/%.+$/, '').toLowerCase();
        if (raw === '::' || raw === '::1') return true;
        var ipv4Tail = null;
        if (raw.indexOf('.') >= 0) {
            var lastColon = raw.lastIndexOf(':');
            if (lastColon < 0) return false;
            ipv4Tail = raw.substring(lastColon + 1);
            if (!isPrivateIPv4(ipv4Tail)) {
                // Still classify private IPv4-mapped IPv6 only when the tail is private.
                var octets = ipv4Tail.split('.');
                if (octets.length !== 4) return false;
                for (var v = 0; v < 4; v++) if (!/^\d{1,3}$/.test(octets[v]) || +octets[v] > 255) return false;
            }
            var parts4 = ipv4Tail.split('.');
            var hi = ((+parts4[0] << 8) | +parts4[1]).toString(16);
            var lo = ((+parts4[2] << 8) | +parts4[3]).toString(16);
            raw = raw.substring(0, lastColon + 1) + hi + ':' + lo;
        }
        if ((raw.match(/::/g) || []).length > 1) return false;
        var halves = raw.split('::');
        var left = halves[0] ? halves[0].split(':') : [];
        var right = halves.length > 1 && halves[1] ? halves[1].split(':') : [];
        var missing = 8 - left.length - right.length;
        if (halves.length === 1 && missing !== 0) return false;
        if (halves.length === 2 && missing < 1) return false;
        var all = left.slice();
        for (var z = 0; z < missing; z++) all.push('0');
        all = all.concat(right);
        if (all.length !== 8) return false;
        for (var h = 0; h < all.length; h++) {
            if (!/^[0-9a-f]{1,4}$/.test(all[h])) return false;
        }
        var first = parseInt(all[0], 16);
        var allZero = true;
        for (var az = 0; az < all.length; az++) if (parseInt(all[az], 16) !== 0) allZero = false;
        if (allZero) return true;
        if ((first & 0xfe00) === 0xfc00) return true; // ULA fc00::/7
        if ((first & 0xffc0) === 0xfe80) return true; // link-local fe80::/10
        var mapped = all.slice(0, 5).every(function(part) { return parseInt(part, 16) === 0; }) && parseInt(all[5], 16) === 0xffff;
        if (mapped && ipv4Tail && isPrivateIPv4(ipv4Tail)) return true;
        return false;
    }

    if (SETTINGS.includePrivateIPv6) {
        redact(/(^|[^A-Za-z0-9])((?:\[[0-9A-Fa-f:.]+(?:%[A-Za-z0-9_.-]+)?\])|(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?:%[A-Za-z0-9_.-]+)?)(?=$|[^A-Za-z0-9])/g,
            'Private/loopback/link-local IPv6 addresses', function(match, boundary, address) {
                return boundary + (isPrivateIPv6(address) ? '[REDACTED_INTERNAL_IP]' : address);
            }
        );
    }
}

if (internalHostEnabled) {
    redact(/\b(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+(?:local|internal|lan|corp|home|intranet|svc)\b/gi,
        'Internal hostnames', function() { return '[REDACTED_INTERNAL_HOST]'; }
    );
}


// --------------------- CUSTOM REGEX RULES ----------------------
// Match only the value, or use $1/$2 to preserve the matched label.
// Add/remove rules here. Invalid rules are reported, not executed.
var customRules = [
    {
        name: 'Internal project IDs',
        pattern: '(\\bProject ID:\\s*)ACME-[A-Z0-9]{12}\\b',
        replacement: '$1[REDACTED_PROJECT_ID]',
        flags: 'gi'
    },
    {
        name: 'Customer identifiers',
        pattern: '(\\bCustomer ID:\\s*)CUST-[0-9]{10}\\b',
        replacement: '$1[REDACTED_CUSTOMER_ID]',
        flags: 'gi'
    },
    {
        name: 'Confidential keyword',
        pattern: '\\bCONFIDENTIAL\\b',
        replacement: '[REDACTED]',
        flags: 'gi'
    }
];

for (var ruleIndex = 0; ruleIndex < customRules.length; ruleIndex++) {
    var rule = customRules[ruleIndex];
    try {
        var ruleFlags = rule.flags || 'gi';
        if (ruleFlags.indexOf('g') < 0)
            ruleFlags += 'g';
        var ruleRegex = new RegExp(rule.pattern, ruleFlags);
        var ruleCount = 0;
        cleaned = cleaned.replace(ruleRegex, function() {
            var args = arguments;
            var offset = args[args.length - 2];
            var source = args[args.length - 1];
            ruleCount++;
            addFinding('Custom - ' + rule.name, getLineNumber(source, offset));
            var replacement = rule.replacement || '[REDACTED]';
            for (var groupIndex = args.length - 3; groupIndex >= 1; groupIndex--) {
                var captured = args[groupIndex];
                replacement = replacement.split('$' + groupIndex).join(captured === undefined ? '' : String(captured));
            }
            return replacement;
        });
    } catch (ruleError) {
        addFinding('Invalid custom rule - ' + rule.name, undefined);
    }
}

// --------------------- UNKNOWN HIGH-ENTROPY CANDIDATES ----------
// Review-only. The values are NEVER automatically redacted by this rule.
// Report line numbers only; never show the candidate value in the report.
function shannonEntropy(value) {
    var frequencies = {};
    for (var i = 0; i < value.length; i++) {
        var ch = value.charAt(i);
        frequencies[ch] = (frequencies[ch] || 0) + 1;
    }
    var entropy = 0;
    for (var key in frequencies) {
        if (Object.prototype.hasOwnProperty.call(frequencies, key)) {
            var p = frequencies[key] / value.length;
            entropy -= p * (Math.log(p) / Math.LN2);
        }
    }
    return entropy;
}

if (SETTINGS.enableHeuristicReview) {
    var candidateRegex = /\b[A-Za-z0-9_+\/=-]{32,}\b/g;
    var candidateSeen = {};
    var candidateMatch;
    while ((candidateMatch = candidateRegex.exec(cleaned)) !== null) {
        var candidate = candidateMatch[0];
        if (candidate.indexOf('REDACTED') >= 0)
            continue;
        if (candidate.length < SETTINGS.heuristicMinLength)
            continue;
        var classes = 0;
        if (/[a-z]/.test(candidate)) classes++;
        if (/[A-Z]/.test(candidate)) classes++;
        if (/[0-9]/.test(candidate)) classes++;
        if (/[^A-Za-z0-9]/.test(candidate)) classes++;
        if (classes < 3 || shannonEntropy(candidate) < SETTINGS.heuristicMinEntropy)
            continue;
        var candidateLine = getLineNumber(cleaned, candidateMatch.index);
        candidateSeen[String(candidateLine)] = true;
    }
    for (var candidateLineKey in candidateSeen) {
        if (Object.prototype.hasOwnProperty.call(candidateSeen, candidateLineKey))
            reviewCandidates.push(candidateLineKey);
    }
}

// --------------------- OPTIONAL WHOLE-LINE REDACTION -----------
// Intended for copied terminal logs/plain text. Never apply this to JSON/YAML,
// because removing structural lines would damage the document.
if (actionIndex === 2) {
    var structuredInput = structuredJsonChanged || embeddedJsonSchemas.length > 0 || /^\s*[\[{]/.test(original) ||
        /(^|\n)\s*(?:apiVersion|kind|metadata|data|stringData|spec)\s*:/im.test(original);
    if (structuredInput) {
        addFinding('Whole-line mode skipped for structured JSON/YAML; value-level redaction retained', undefined);
    } else {
        var lineSet = {};
        for (var fi = 0; fi < findings.length; fi++) {
            for (var fl = 0; fl < findings[fi].lines.length; fl++) {
                var lineValue = parseInt(findings[fi].lines[fl], 10);
                if (!isNaN(lineValue) && lineValue > 0)
                    lineSet[String(lineValue)] = true;
            }
        }
        var outputLines = cleaned.split('\n');
        var redactedLineCount = 0;
        for (var li = 0; li < outputLines.length; li++) {
            if (lineSet[String(li + 1)]) {
                outputLines[li] = '[REDACTED_LINE]';
                redactedLineCount++;
            }
        }
        cleaned = outputLines.join('\n');
        if (redactedLineCount > 0)
            addFinding('Entire matching log lines redacted', undefined);
    }
}

// --------------------- REPORT BUILDING --------------------------
function buildReport() {
    var rows = [];
    if (findings.length === 0)
        rows.push('No configured signatures matched. This does NOT prove the text is secret-free.');
    for (var i = 0; i < findings.length; i++) {
        var entry = findings[i];
        var row = htmlEscape(entry.label) + ': ' + entry.count;
        if (SETTINGS.showLineNumbersInReport && entry.lines.length > 0)
            row += ' (line(s) ' + htmlEscape(entry.lines.join(', ')) + ')';
        rows.push(row);
    }
    if (reviewCandidates.length > 0) {
        rows.push('<b>Review-only high-entropy candidates:</b> ' + reviewCandidates.length +
            (SETTINGS.showLineNumbersInReport ? ' (line(s) ' + htmlEscape(reviewCandidates.join(', ')) + ')' : '') +
            '. Values were NOT redacted automatically.');
    }
    return rows.join('<br>');
}

var reportHtml = '<b>Profile:</b> ' + htmlEscape(profileLabels[profileIndex]) +
    '<br><b>Mode:</b> ' + htmlEscape(actionLabels[actionIndex]) +
    '<br><br><b>Detection report:</b><br>' + buildReport() +
    '<br><br><b>Important:</b> Unknown secrets may remain. Review the complete preview before approving.';

// --------------------- ACTIONS ---------------------------------
if (actionIndex === 4) {
    // Report only: display findings, never show raw candidate values and
    // never modify or paste the clipboard.
    dialog('.title', 'Clipboard Sanitizer V5.3.5 - Detection Report',
        '.width', 760, '.height', 500,
        '.label', reportHtml);
    abort();
}

if (actionIndex === 3) {
    // Preview only: show the sanitized preview; do not change the clipboard.
    dialog('.title', 'Clipboard Sanitizer V5.3.5 - Preview Only',
        '.width', 900, '.height', 700,
        '.label', reportHtml + '<br><br><b>Preview only:</b> closing this dialog will not modify the clipboard.',
        'Sanitized preview (edits are not applied)', cleaned);
    popup('Clipboard Sanitizer V5.3.5', 'Preview closed. Clipboard unchanged.');
    abort();
}

// Sanitize & Paste or Sanitize & Copy: explicit editable preview/approval.
var approved = dialog(
    '.title', (actionIndex === 0 || actionIndex === 2) ? 'Clipboard Sanitizer V5.3.5 - Review Before Pasting' : 'Clipboard Sanitizer V5.3.5 - Review Before Copying',
    '.width', 900,
    '.height', 700,
    '.label', reportHtml + '<br><br><b>Review or edit the sanitized text.</b>' +
        '<br>OK = approve. Cancel = leave the original clipboard unchanged.',
    'Sanitized text', cleaned
);

if (approved === undefined) {
    popup('Clipboard Sanitizer V5.3.5', 'Cancelled. Original clipboard unchanged.');
    abort();
}

// If the source was a valid standalone JSON document, refuse to copy/paste
// an edited preview that is no longer valid JSON. This guards against custom
// replacements or manual edits accidentally damaging braces/quotes.
if (structuredJsonParsed) {
    try {
        JSON.parse(String(approved));
    } catch (approvedJsonError) {
        popup('Clipboard Sanitizer V5.3.5 - JSON Validation Failed',
            'The approved preview is not valid JSON. Clipboard unchanged. Review quotes, commas and braces, then run the sanitizer again.');
        abort();
    }
}


// Embedded JSON structure guard: if the input contained valid JSON objects or
// arrays inside surrounding text, require the approved preview to retain each
// original root schema. This catches common accidental brace/quote damage when
// the user edits a sanitized preview. It does not claim to be a YAML validator.
if (embeddedJsonSchemas.length > 0) {
    var approvedRegions = scanValidJsonRegions(String(approved));
    var remainingSchemas = {};
    for (var ar = 0; ar < approvedRegions.length; ar++) {
        var sig = approvedRegions[ar].signature;
        remainingSchemas[sig] = (remainingSchemas[sig] || 0) + 1;
    }
    var missingSchemas = [];
    var requiredSchemas = {};
    for (var es = 0; es < embeddedJsonSchemas.length; es++) {
        var requiredSig = embeddedJsonSchemas[es];
        requiredSchemas[requiredSig] = (requiredSchemas[requiredSig] || 0) + 1;
    }
    for (var schemaKey in requiredSchemas) {
        if (Object.prototype.hasOwnProperty.call(requiredSchemas, schemaKey) &&
            (remainingSchemas[schemaKey] || 0) < requiredSchemas[schemaKey])
            missingSchemas.push(schemaKey);
    }
    if (missingSchemas.length > 0) {
        popup('Clipboard Sanitizer V5.3.5 - Embedded JSON Validation Failed',
            'One or more embedded JSON structures were changed or damaged in the preview. Clipboard unchanged. Restore the original object keys and valid braces/quotes, then run the sanitizer again.');
        abort();
    }
}

try {
    copy(approved);
} catch (copyError) {
    popup('Clipboard Sanitizer V5.3.5 - Clipboard Update Failed', String(copyError));
    abort();
}

if (actionIndex === 1) {
    popup('Clipboard Sanitizer V5.3.5', 'Approved sanitized text copied. Nothing was pasted.');
    abort();
}

// env() is the documented CopyQ environment-variable accessor. Wayland
// does not support CopyQ synthetic paste; leave sanitized text on clipboard.
var sessionType = '';
try {
    sessionType = str(env('XDG_SESSION_TYPE')).toLowerCase();
    if (!sessionType) {
        var diagnosticInfo = str(info());
        if (/XDG_SESSION_TYPE\s*:\s*wayland/i.test(diagnosticInfo) || /WAYLAND_DISPLAY\s*:\s*[^\r\n]+/i.test(diagnosticInfo))
            sessionType = 'wayland';
    }
} catch (sessionError) {
    sessionType = '';
}

if (sessionType === 'wayland') {
    popup('Clipboard Sanitizer V5.3.5 - Sanitized Text Ready',
        'Wayland session detected. Approved sanitized text is on the clipboard. Paste manually in the target application.');
} else {
    // Dialogs can take focus away from the destination application.
    // Restore the window that was active before CopyQ, then send Paste.
    // If focus restoration or paste fails, sanitized text remains on clipboard.
    try {
        hide();
        focusPrevious();
        paste();
        popup('Clipboard Sanitizer V5.3.5',
            'Sanitized text copied. Paste shortcut sent; verify it appeared in the destination.');
    } catch (pasteError) {
        popup('Clipboard Sanitizer V5.3.5 - Sanitized Text Ready',
            'Sanitized text is already on the clipboard, but automatic paste could not be completed. Focus the target app and press Ctrl+V. Details: ' + String(pasteError).split('\n')[0]);
    }
}