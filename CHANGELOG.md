# Changelog

## 0.3.0

- Upgrade the pinned Silmaril SDK to 1.0.0, which calls `/v2/classify`,
  returns the Firewall decision instead of a score, and falls back to
  `/classify` on deployments without the new route. Configuration is
  unchanged.
- Decide on the SDK result's `action`: anything other than `allow` is a policy
  candidate. The runtime previously read `prediction` from an untyped result,
  which SDK 1.0.0 no longer returns. It now uses the SDK's `BlockResult` type.
  A block whose `source` is `governance` keeps its governance-policy message
  and its benign recorded prediction.
- Record the decision's `confidence` and `severity` in local evidence when the
  Firewall reports a value the receipt schema knows, and stop writing
  `modelScore` and `modelThreshold`. The event schema version and every other
  field are unchanged.
- Record `provenance.modelVersion` from the decision's model identifier and
  `provenance.policyVersion` from the governance decision's policy version,
  keeping `pi-plugin-policy-v1` for decisions without governance. Both are
  stripped of control and format characters and cut to 128 UTF-8 bytes.
- Map the SDK's harmful outcomes (`control_abuse`, `prompt_injection`,
  `information_disclosure`, `system_compromise`, `service_disruption`) to
  their local evidence consequence categories instead of `other`.
- Report `action` and `source` in debug diagnostics in place of `prediction`.
- Serve `/v2/classify` with a version 2 body and `/classify` with a version 1
  body from the native acceptance classifier, and relay each route to the
  matching customer route.

## 0.2.12

- Ship a bundled README whose npm and Git installation commands install this
  package version. The README bundled in 0.2.11 pins 0.2.10.
- Pin the README npm and Git installation commands to the package version and
  fail tests when they differ. The GitHub Releases page reports availability.

## 0.2.11

- Ship [`v0.2.11`](https://github.com/Silmaril-Security/PiFirewallPlugin/releases/tag/v0.2.11)
  on GitHub and npm.
- Bound each logical Pi classification with one aggregate, clearable deadline.
  Its signal cancels the pinned SDK 0.8.2 request and
  retry wait while the configured SDK timeout remains the per-attempt limit.
- Preserve fail-open cancellation and failure handling and all existing
  Pi-native typed block and content-replacement results.

## 0.2.10

- Ship [`v0.2.10`](https://github.com/Silmaril-Security/PiFirewallPlugin/releases/tag/v0.2.10)
  on GitHub and npm.
- Retain the exact Pi 1.5.0 development fixture on Node.js 22.19.0 or newer and
  the wildcard Pi peer contract for legacy native hosts.
- Upgrade the pinned Silmaril SDK to 0.8.2 and send canonical agent and tool
  governance resources without inventing MCP server identity.
- Classify structured-only tool results and rely on Pi's native result
  replacement to clear blocked structured content while preserving usage.
- Finalized `message_end` replacement cannot retract tokens that
  Pi already streamed.

## 0.2.9

- This patch carries the corrected present-tense public installation wording
  in the npm-packaged README, with no runtime or enforcement behavior changes.

## 0.2.8

- Add a tokenless npm trusted-publishing workflow that validates the immutable
  GitHub run/tag identity and publishes the exact tested package artifact.

## 0.2.7

- Upgrade the pinned TypeScript SDK to 0.7.6 and apply exact governance
  `action: block` decisions at the same Pi-native boundaries as malicious model
  predictions.
- Preserve the model prediction in local evidence and use policy-denial wording
  for governance-only blocks.

## 0.2.6

- Clarify that current classify responses omit mode and local settings must
  explicitly select Warn or Block when intended; omission falls back to Shadow.

## 0.2.5

- Give each distinct input callback a fresh request identity while keeping retries of the same tool event on a stable identity.

## 0.2.4

- Include the macOS Computer Name in captured endpoint provenance when available.

## 0.2.3

- Publish the package from Silmaril's owned `@silmaril-security` npm scope.

## 0.2.2

- Restore Pi-native tool-result and assistant-output replacement in Block mode.

## 0.2.1

- Preserve the backend-selected effective mode by using TypeScript SDK 0.6.0.

## 0.2.0

- Add backend-controlled Shadow, Warn, and Block modes with explicit-mode precedence.
- Deliver bounded Warn context and use only Pi-native handled or block responses without content replacement.

## 0.1.2

- Add app-managed endpoint and harness provenance to every Firewall request.

## 0.1.1

- Add authoritative private host-local JSON configuration with environment fallback when the file is missing.
- Reject insecure, linked, oversized, or foreign-owned configuration files.

## 0.1.0

- Initial public Pi package.
- Raw input, tool call, tool result, and assistant output classification.
- Optional exact-malicious native enforcement with fail-open defaults.
- Privacy-safe local evidence and hosted demo skill.
- GitHub-installable and npm-ready packaging.
