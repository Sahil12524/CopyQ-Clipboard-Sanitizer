# CopyQ Clipboard Sanitizer

**Platform:** CopyQ command. Windows setup is documented; other desktop environments require validation.  
**Operation:** Manual, on-demand text sanitization

CopyQ Clipboard Sanitizer is a small [CopyQ](https://hluk.github.io/CopyQ/) command that checks copied text for configured secrets and sensitive information before that text is copied again or pasted into another application. It is intended for people who regularly copy terminal output, application logs, configuration files, API examples, support messages, JSON responses, or other technical text that may contain credentials or private information.

The sanitizer is deliberately interactive. You choose what categories to check, choose what action to take, and review the proposed result before the clipboard is changed. It does not run as a continuous clipboard-change monitor.

> **Important:** This is a best-effort, pattern-based redaction helper. It is not a complete secret detector, an enterprise data loss prevention system, or a security boundary. It can miss values it does not recognize. Always inspect the full preview before approving it.

## Contents

- [What it does](#what-it-does)
- [Main capabilities](#main-capabilities)
- [Profiles](#profiles)
- [Actions](#actions)
- [What it can detect](#what-it-can-detect)
- [Structured data handling](#structured-data-handling)
- [Platform compatibility](#platform-compatibility)
- [Installation on Windows](#installation-on-windows)
- [How to use it](#how-to-use-it)
- [Customizing detection rules](#customizing-detection-rules)
- [Testing and validation](#testing-and-validation)
- [Privacy and security considerations](#privacy-and-security-considerations)
- [Known limitations](#known-limitations)
- [Package files](#package-files)
- [License](#license)

## What it does

The command reads text from CopyQ's regular clipboard access, applies the selected detection rules, and prepares a sanitized version. Before copying or pasting the result, it displays a report and an editable preview. You can approve the result or cancel.

The normal workflow is:

1. Copy text as usual.
2. Invoke the sanitizer with `Ctrl+Shift+Alt+V`.
3. Choose a profile.
4. Choose an action.
5. Review the detected categories and the complete proposed text.
6. Approve the result or cancel.

The command is configured with `Automatic=false`. It runs only when you invoke it. This setting does not turn off CopyQ's separate clipboard history feature. CopyQ may still capture clipboard items according to your own preferences.

## Main capabilities

- Detects common labelled credentials, API keys, tokens, passwords, authentication headers, cookies, connection-string passwords, and private-key blocks. Public-key blocks and OpenSSH public-key lines are not automatically redacted by built-in rules.
- Recognizes a collection of provider-specific token formats, including cloud, source-control, CI, package-registry, messaging, and payment-service token patterns.
- Detects sensitive values in common environment-variable assignments, command-line arguments, Docker configuration, and Kubernetes Secret data.
- Handles standalone JSON documents and valid JSON objects embedded inside logs or larger text documents.
- Includes targeted handling for Kubernetes Secret YAML and multiline YAML fields whose names clearly indicate sensitive content.
- Offers separate profiles for developer work, web and API diagnostics, personal information, or combined filtering.
- Can mask email addresses, phone numbers, Luhn-valid payment-card numbers, private and local network addresses, and internal hostnames when the selected profile enables those categories.
- Always checks labelled Aadhaar/Aadhar, PAN, SSN, and tax-identifier fields in every profile.
- Removes recognized terminal escape/control sequences and normalizes line endings.
- Provides user-editable regular-expression rules.
- Reports unknown high-entropy strings as review-only candidates. These candidates are not automatically redacted by the heuristic.
- Includes preview, report-only, copy-only, paste, and whole-line log-redaction actions.

## Profiles

The profile is selected each time the command runs. The first option is **All filters**, which is the recommended default when you want the broadest configured coverage.

| Profile | Core credential rules | Email, phone, cards | Private/internal network data | Labelled national IDs |
|---|---|---|---|---|
| **All filters** | On | On | On | Always on |
| **Developer & DevOps** | On | Off | Off | Always on |
| **Web / API** | On | Off | On | Always on |
| **Privacy** | On | On | Off | Always on |

### All filters

Enables the core credential rules, personal information masking, and private/internal network masking. This is the broadest profile and appears first in the selection list.

### Developer & DevOps

Enables the core secret and credential rules. It leaves optional email, phone, payment-card, private-IP, and internal-host masking disabled. Use this profile only when you intentionally want those optional categories to remain visible.

### Web / API

Enables the core credential rules and private/internal network masking. Email addresses, phone numbers, and payment-card numbers are not masked by this profile.

### Privacy

Enables the core credential rules and personal information masking. Private/internal IP addresses and internal hostnames are not masked by this profile.

### National identifier handling in every profile

Labelled Aadhaar/Aadhar, PAN, SSN, and tax-ID values are redacted regardless of the selected profile. Common aliases are supported, including examples such as `Aadhaar Number`, `Aadhar No`, `PAN Number`, `PAN Card`, `PAN Information`, `panNumber`, `aadhaar_number`, `Social Security Number`, and `Tax Identification Number`.

These identifiers use the placeholder `[REDACTED_ID]`. Labels and JSON keys are retained where the sanitizer can preserve them.

## Actions

The action is selected separately from the profile.

| Action | What happens | Does it change the clipboard? |
|---|---|---|
| **Sanitize & Paste** | Shows an editable approval preview. After approval, copies the approved result and attempts to paste it into the previously active application. | Yes, after approval |
| **Sanitize & Copy** | Shows an editable approval preview. After approval, copies the approved result without pasting it. | Yes, after approval |
| **Redact Matching Lines & Paste** | For plain-text logs, replaces each line containing a detected finding with `[REDACTED_LINE]`, then attempts to paste after approval. | Yes, after approval |
| **Preview Only** | Shows the report and proposed sanitized text for inspection. | No |
| **Report Only** | Shows detection counts and line references without displaying candidate values. | No |

### Review and cancellation

For Sanitize & Paste, Sanitize & Copy, and whole-line mode, the sanitizer displays the proposed output before applying it. You can edit the preview and approve your edited text. Cancel leaves the original clipboard unchanged.

The sanitizer does not run secret detection again over manual edits made in the approval preview. Structural checks can reject certain damaged JSON previews, but they do not prove that a manually inserted secret has been removed. Do not add sensitive values back into the preview.

`Preview Only` displays a preview but does not apply edits made inside that preview. `Report Only` does not copy or paste anything.

## What it can detect

The following describes the detection patterns present in the included source. These are pattern-based recognizers, not exhaustive support for every possible format or release of each service.

### 1. Labelled credential fields

The sanitizer looks for sensitive field names and values in common assignment formats, including `KEY=value`, `key: value`, and quoted JSON-style fields. Examples of field names include:

- Password fields such as `password`, `passwd`, `pwd`, `passphrase`, and database or SMTP password variants.
- Secret fields such as `secret`, `client_secret`, `secret_key`, `signing_key`, and `encryption_key`.
- API and access credentials such as `api_key`, `api_token`, `access_token`, `refresh_token`, `id_token`, `session_token`, and `auth_token`.
- One-time and verification values such as `otp`, `totp`, `pin`, verification codes, security codes, MFA codes, and 2FA codes.
- Private keys and other key fields, including private, account, storage, signing, and encryption key names.
- Selected provider and tool fields such as `REDISCLI_AUTH`, `PGPASSWORD`, and `COMPOSER_AUTH`.

Some ordinary policy or documentation fields are explicitly excluded to reduce false positives. Examples include `PASSWORD_POLICY`, `OTP_DELIVERY_WINDOW`, `API_KEY_DOCUMENTATION`, `TOKENIZATION_PROCESS`, and `SECRET_ROTATION_POLICY`.

### 2. HTTP headers and cookies

Recognized HTTP credentials include:

- `Authorization` and `Proxy-Authorization` values, including Bearer and Basic forms.
- API/authentication header aliases such as `X-API-Key`, `X-API-Token`, `X-Auth-Token`, `X-Access-Token`, `X-Goog-API-Key`, `X-Amz-Security-Token`, `X-Client-Secret`, `X-Sentry-Auth`, `X-Subscription-Key`, `Ocp-Apim-Subscription-Key`, and `X-RapidAPI-Key`.
- Session and request protection headers such as `X-Session-Token`, `X-CSRF-Token`, and `X-XSRF-Token`.
- `Cookie` and `Set-Cookie` header values.

### 3. Provider-specific token signatures

The source includes pattern recognizers for token/key formats associated with the following providers and services:

- AWS access key IDs
- Google API keys and Google OAuth access tokens
- GitHub classic and fine-grained personal access tokens
- GitLab personal, runner, and agent tokens
- OpenAI-style API keys
- Anthropic API keys
- Stripe secret and restricted keys
- Slack tokens and Slack webhook URLs
- npm and PyPI tokens
- Databricks tokens
- Shopify tokens
- SendGrid and Mailgun keys
- Twilio API keys
- Telegram bot tokens
- Discord webhook URLs
- DigitalOcean tokens
- Hugging Face tokens
- HashiCorp Vault tokens
- Vercel tokens
- Linear API keys
- Sentry tokens
- CircleCI tokens
- Buildkite tokens
- Doppler tokens
- Supabase secret keys
- JSON Web Tokens (JWTs)

A provider may change its token format, or introduce a new format, without matching the patterns in this release. Do not assume that every credential issued by a listed provider will be detected.

### 4. Command-line credentials

The sanitizer contains targeted rules for common command-line credential patterns, including:

- General long options such as `--password=value`, `--token value`, `--api-key value`, and related token/secret options.
- `sshpass` password arguments using `-p PASSWORD` or an attached `-pPASSWORD` form.
- MySQL and MariaDB attached `-pPASSWORD` and `--password=PASSWORD` forms.
- `redis-cli` password arguments such as `-a PASSWORD` and `--pass PASSWORD`.
- `curl --user` and `curl -u` credentials.
- `docker login --password` and `docker login -p` credentials. `--password-stdin` is deliberately not matched as a password value.
- Sensitive `KEY=value` entries passed to Docker or Compose environment flags such as `-e` and `--env`.
- Sensitive values passed to `kubectl create secret --from-literal=KEY=value`.

MySQL and MariaDB have a specific false-positive safeguard: a bare `-p` or bare `--password` can request an interactive password prompt. In those cases, the next token is not consumed as a password. Attached `-pPASSWORD` and explicit `--password=...` values are redacted.

### 5. URLs, connection strings, and key material

The sanitizer includes rules for:

- Passwords embedded in URL-style connection strings, where a username and password appear before the host.
- Azure Storage `AccountKey` and `SharedAccessSignature` values.
- Sensitive query parameters in signed URLs, including selected AWS, Google, and common `sig`, `signature`, `access_token`, `refresh_token`, `api_key`, `client_secret`, `password`, `secret`, and `token` parameters.
- PEM-style private-key blocks and OpenSSH private-key blocks. Public-key blocks and OpenSSH public-key lines are not automatically redacted by the built-in rules.

### 6. Optional personal information masking

These rules are enabled by the All filters and Privacy profiles.

**Email addresses** are partially masked. By default, the first character of the local part and the domain are retained. For example:

```text
alice.smith@example.invalid
```

becomes:

```text
a***@example.invalid
```

**Phone numbers** are detected when labelled with supported terms such as `phone`, `mobile`, `mobile_number`, `telephone`, `tel`, `msisdn`, or `contact_number`. Explicit international numbers beginning with `+` are also scanned. The default output retains the last four digits:

```text
+1 415 555 2671
```

becomes:

```text
***-***-2671
```

**Payment-card numbers** are checked using the Luhn checksum and a 13 to 19 digit length range. A value that fails the Luhn check is left unchanged. By default, the last four digits are retained:

```text
4111 1111 1111 1111
```

becomes:

```text
**** **** **** 1111
```

These are format checks. They do not establish that an email, phone number, or card belongs to a real person or account.

### 7. Optional private and internal network masking

These rules are enabled by the All filters and Web / API profiles.

The IPv4 checks include the following ranges:

- `10.0.0.0/8`
- `127.0.0.0/8`
- `0.0.0.0/8`
- `192.168.0.0/16`
- `172.16.0.0/12`
- `169.254.0.0/16`
- `100.64.0.0/10` carrier-grade NAT space

The IPv6 checks include loopback and unspecified addresses, unique-local addresses (`fc00::/7`), link-local addresses (`fe80::/10`), and IPv4-mapped IPv6 addresses when their embedded IPv4 address is private. Scoped IPv6 identifiers such as `%eth0` are removed as part of the matching address.

Internal hostname suffixes checked by the source include `.local`, `.internal`, `.lan`, `.corp`, `.home`, `.intranet`, and `.svc`.

Public IP addresses and ordinary public hostnames are intended to remain unchanged. These rules do not perform DNS lookups and do not classify every organization-specific internal naming convention.

## Structured data handling

### JSON documents

If the entire clipboard is one valid JSON value, the sanitizer traverses the object and array structure and redacts recognized sensitive keys. If a value changes, the JSON is serialized again with two-space indentation. The key names and surrounding object structure are retained where possible.

### JSON embedded in logs or larger text

The sanitizer also scans for valid JSON objects and arrays embedded within other text, such as timestamped application logs or command output. It parses the detected JSON region, sanitizes recognized fields, and inserts the sanitized JSON back into the surrounding text.

Before an approved preview is copied, the command checks that a standalone JSON document remains valid JSON. For embedded JSON, it checks that the required root object/array key signatures remain present. These are structural safeguards, not a full JSON schema validator.

### Docker authentication configuration

Docker authentication configuration is handled in JSON structures and in `DOCKER_AUTH_CONFIG` environment values. Within an `auths` object, fields such as `auth`, `identitytoken`, and `registrytoken` are redacted. Opaque or unparseable Docker auth configuration values are masked as a whole. Registry hostnames and unrelated metadata are intended to remain visible.

### Kubernetes Secret and ConfigMap data

For Kubernetes Secret JSON objects and supported YAML structures, values under `data` and `stringData` are redacted. Kubernetes Secret YAML handling is targeted to common structures and is not a complete YAML parser.

ConfigMaps are treated differently from Secrets. In JSON ConfigMap `data`, a plain key named exactly `token` is deliberately preserved as configuration data. A similar exact `token` key in a YAML ConfigMap data block is also preserved by the dedicated check. Provider-specific token signatures can still be detected by their own rules.

### YAML multiline fields

For clearly sensitive field names whose YAML values use literal or folded block markers (`|` or `>`), the sanitizer replaces the multiline value with a quoted redaction placeholder. This is targeted handling, not general YAML parsing or validation.

### Terminal control sequences

The sanitizer removes recognized ANSI/terminal control sequences, including common ESC/CSI, OSC, DCS, PM, APC, and 8-bit CSI/OSC forms. It also normalizes Windows and Unix line endings and removes null bytes. This only applies when the copied clipboard text actually contains those control bytes. Some terminals copy rendered text without the original escape sequences.

### Whole-line log redaction

`Redact Matching Lines & Paste` is intended for ordinary plain-text logs. A line containing a recorded finding is replaced with `[REDACTED_LINE]`. Other lines remain.

The command detects likely structured JSON or YAML input and skips whole-line replacement for that input, retaining value-level redaction instead. This avoids deleting entire structural lines from JSON or Kubernetes-style YAML. The action is not a general log parser.

## Platform compatibility

The sanitizer is a CopyQ command rather than a standalone Windows executable. The detection and text-redaction logic is largely platform-neutral, but installation paths, global shortcuts, focus handling, and paste delivery depend on the operating system and desktop session.

The repository includes Windows-oriented installation steps. Linux users may need to change the script path in the launcher. On Wayland, the command intentionally leaves the approved sanitized text on the clipboard for manual pasting because synthetic paste delivery is not supported by this implementation. macOS and individual Linux distributions should be validated with their specific CopyQ and desktop environments. Do not treat an untested platform as confirmed compatible.

## Installation on Windows

### Requirements

- [CopyQ](https://github.com/hluk/CopyQ/releases/latest) installed and running.
- The files in this repository or package.
- Node.js installed only if you want to run the optional local simulation harness. Node.js is not required for normal CopyQ use.

The included launcher uses a Windows file path. It loads the main script from disk so the full sanitizer code does not need to be pasted into the CopyQ command editor. On another operating system, update the path in the launcher and validate command loading and paste behavior in that environment.

### Install the script

1. Extract the package.
2. Create this folder if it does not already exist:

   ```text
   C:\CopyQ\
   ```

3. Copy `clipboard-sanitizer.js` into that folder. The expected full path is:

   ```text
   C:\CopyQ\clipboard-sanitizer.js
   ```

4. Open `copyq-command.ini` in a text editor and copy its entire contents.
5. Open CopyQ and press `F6` to open the Commands dialog.
6. Click **Paste Commands**, paste the launcher contents, and confirm the import.
7. Select the imported command and verify the following settings:

   - Name: `Clipboard Sanitizer`
   - Global shortcut: `Ctrl+Shift+Alt+V`
   - In Menu: enabled
   - Automatic: disabled

8. Confirm that the command is enabled.

The launcher uses CopyQ's `source()` command to load the JavaScript file from disk. If you store the JavaScript file somewhere else, edit the path inside the `source('...')` line in the launcher before importing it.

### Avoid shortcut conflicts with older versions

Another sanitizer command may already use `Ctrl+Shift+Alt+V`. Open the CopyQ Commands dialog with `F6` and clear the older command's **Global Shortcut** field. You can keep older commands installed as backups, but only one sanitizer command should own this shortcut.

When the sanitizer runs, its popup and profile dialog should identify the script you installed. If a different or older command appears, cancel and fix the shortcut assignment before continuing.

## How to use it

1. Copy a small text sample from a source such as Notepad, a log viewer, a terminal, or an editor.
2. Activate the application where you want the sanitized text to go, or leave the destination window ready for the paste action.
3. Press `Ctrl+Shift+Alt+V`.
4. Confirm that the launch popup and profile dialog identify the intended script build.
5. Select the profile. Choose All filters unless you have a specific reason to leave some optional categories visible.
6. Select the action.
7. Review the report and the entire proposed output. Do not approve it just because the report lists a match.
8. Approve to copy or paste, or cancel to leave the clipboard unchanged.

For a first test, use a fresh Notepad document, select **All filters**, choose **Sanitize & Copy**, and use the supplied Section 30 or Section 31 smoke-test input from `tests/regression-benchmark.txt`. Paste the result into a second, new Notepad document and inspect it.

### Paste behavior and Wayland

On typical desktop sessions, Sanitize & Paste attempts to hide the CopyQ dialog, restore the previously active window, and send a paste action. If focus restoration or paste delivery fails, the sanitized text should already be on the clipboard. Focus the intended destination and use `Ctrl+V` manually.

On Wayland, the command detects the session and leaves the approved sanitized result on the clipboard for manual pasting. The Windows instructions above remain the primary installation path for this package.

## Customizing detection rules

The main JavaScript file contains two customization areas near its beginning and near the custom-rule section.

### Built-in settings

The `SETTINGS` object controls several behaviors, including:

| Setting | Default | Purpose |
|---|---:|---|
| `enableHeuristicReview` | `true` | Enables review-only reporting for unknown high-entropy candidates. |
| `heuristicMinLength` | `32` | Minimum candidate length for heuristic review. |
| `heuristicMinEntropy` | `4.0` | Minimum Shannon entropy score for heuristic review. |
| `showLineNumbersInReport` | `true` | Includes line numbers in the detection report. |
| `preserveEmailDomain` | `true` | Retains the email domain when masking the local part. |
| `maskCardLastFour` | `true` | Retains the last four digits of Luhn-valid card candidates. |
| `maskPhoneLastFour` | `true` | Retains the last four digits of detected phone numbers. |
| `includeCarrierGradeNat` | `true` | Includes the `100.64.0.0/10` range in IPv4 privacy checks. |
| `includePrivateIPv6` | `true` | Enables the private/loopback/link-local IPv6 checks when the selected profile enables network masking. |
| `maxEmbeddedJsonBlockLength` | `1000000` | Maximum size of an embedded JSON block considered by the scanner. |

Changing these settings changes sanitizer behavior. Keep a backup of the original file and run the regression tests after any modification.

### Custom regular expressions

The `customRules` array contains user-editable regular-expression rules. The package includes example rules for:

- An internal project ID matching `ACME-` followed by 12 uppercase letters or digits.
- A customer ID matching `CUST-` followed by 10 digits.
- The exact word `CONFIDENTIAL`.

Each rule has a `name`, a regular-expression `pattern`, a `replacement`, and optional regex `flags`. Capture groups such as `$1` and `$2` can be used in the replacement to preserve part of the original text.

Edit the rules in `clipboard-sanitizer.js`, not in the launcher. Test every new rule with both matching and non-matching examples. Overly broad expressions can remove ordinary content, while overly narrow expressions can miss sensitive values.

## Testing and validation

The package includes a synthetic regression benchmark and a Node.js simulation harness.

### Run the optional Node.js harness

From the package folder, run:

```bash
node tests/node-audit-harness.js
```

The harness was run with Node.js and reported **35/35 assertions passing** in the supplied environment. It tests detection and command flow using mocked CopyQ functions. It is useful for regression checks after source changes.

A passing Node.js harness is not proof that the native CopyQ runtime works on every machine. The harness does not run CopyQ itself, QtScript dialogs, real global shortcut registration, Windows focus restoration, actual paste delivery, or the user's clipboard manager and password-manager integrations.

### Run the manual benchmark

Use `tests/regression-benchmark.txt`:

- Use one numbered test block at a time. Do not copy the whole benchmark document as one clipboard input.
- Follow the profile and action specified in the test block.
- Use Notepad as the destination when checking paste behavior.
- Inspect results in a new Notepad document.
- Test Preview Only, Report Only, cancellation, and each copy/paste action separately.
- Run the raw ANSI test separately in PowerShell as described in the benchmark.

All benchmark values are synthetic fixtures. Do not replace them with real credentials or paste test command strings into a live shell.

The audit report distinguishes automated simulation checks from operations that require testing in an installed CopyQ environment. Repeat the live checks after changing the source, launcher, CopyQ installation, or Windows setup.

## Privacy and security considerations

- The sanitizer runs only when invoked. The launcher explicitly sets `Automatic=false`.
- This does not disable CopyQ's own clipboard history. CopyQ may retain the original copied text independently of this command.
- Windows Clipboard History, cloud clipboard synchronization, terminals, editors, browsers, password managers, and other applications may also retain copied content.
- The sanitizer does not erase earlier clipboard history entries or remove data from other applications.
- Review CopyQ's history and encryption preferences separately. Do not assume the sanitizer encrypts clipboard history.
- The heuristic for unknown high-entropy strings is report-only. It shows line references, not the candidate values, and does not automatically redact those candidates.
- A report that says no configured pattern matched does not mean the text is safe or secret-free.
- Manual edits made in the approval preview are not scanned again for secrets.
- Use synthetic examples while evaluating the tool. Do not test with live production credentials.

## Known limitations

1. **Pattern matching is not exhaustive.** Unknown, new, obfuscated, encoded, split, truncated, or unusual credentials may not match a rule.
2. **Unlabelled secrets are difficult to identify.** The entropy heuristic only reports some candidates for review. It does not remove them.
3. **YAML support is targeted.** Kubernetes Secret YAML and selected multiline sensitive fields are handled with focused rules. This is not a complete YAML parser or validator.
4. **JSON checks are structural.** The preview guard checks JSON validity or embedded root-key signatures in supported cases. It is not a full schema validator and does not prove semantic correctness.
5. **Text is the supported content path.** Images, files, binary data, and arbitrary rich-text clipboard formats are not comprehensively sanitized.
6. **Some clipboard content may be unavailable.** CopyQ may not expose all OS-specific clipboard formats. For example, password managers can mark clipboard content as sensitive or use formats the script does not read.
7. **Paste delivery depends on the desktop environment.** Focus restoration and simulated paste can fail or behave differently depending on the OS, window manager, permissions, or target application.
8. **The sanitizer does not clean up other copies.** It cannot remove original text from CopyQ history, Windows clipboard history, sync services, logs, terminals, or other applications.
9. **Provider formats change.** The provider-specific patterns cover only the signatures implemented in the included source.

## Package files

| File | Purpose |
|---|---|
| `clipboard-sanitizer.js` | Main sanitizer implementation loaded by CopyQ. |
| `copyq-command.ini` | CopyQ command import definition. Loads the main script from disk and assigns the shortcut. |
| `tests/regression-benchmark.txt` | Synthetic manual regression and hardening tests. |
| `tests/node-audit-harness.js` | Node.js simulation harness with mocked CopyQ functions. |
| `reports/simulated-test-report.txt` | Summary of the automated simulation result and its scope. |
| `reports/audit-report.txt` | Audit scope, compatibility hardening, automated checks, and live-test limitations. |
| `reports/node-audit-output.txt` | Captured output from the Node.js simulation harness. |
| `README.md` | Project overview, installation guide, configuration notes, and limitations. |

## License

- CopyQ-Clipboard-Sanitizer: MIT licence, see [LICENSE](LICENSE).

---

## Credits

This project is built as an extension to the [CopyQ](https://github.com/hluk/CopyQ) clipboard manager.
Special thanks to the CopyQ project and its contributors for developing and maintaining the clipboard management application and command interface that make this sanitizer possible.
CopyQ is a separate project with its own license. This project is not affiliated with, officially maintained by, or endorsed by the CopyQ developers.
