# RFC-0001: The AgentLaw Policy Manifest

**Status:** Draft — feedback wanted
**Version:** `agentlaw/v1alpha1`

## 1. Motivation

AI agents act through tools: they read files, push commits, move money. The prevailing way to constrain them — instructions in the prompt — fails exactly when it matters, because prompt injection *is* the defeat of prompt instructions. A malicious document can persuade a model; nothing it says can persuade a deterministic evaluator.

The Policy Manifest is a **security contract enforced outside the model**: a signed, versioned, machine-evaluable document stating what an agent session may do. The signer is a human (or an organization's release process), never the agent. Enforcement points — a local MCP gateway, an enterprise HTTP proxy, or a platform backend embedding the engine — evaluate every tool call against it and return one of three decisions: `allow`, `approve` (human-in-the-loop) or `deny`.

Design invariants:

1. **Deterministic.** Evaluation is a closed grammar over globs and typed conditions. No expressions, no eval, no LLM in the loop.
2. **Fail-closed.** Anything unmatched is denied. A missing argument fails its condition. An unreadable, unsigned or badly-signed manifest exposes zero tools.
3. **Explainable.** Every decision names the rule that produced it. The audit trail is the explanation.
4. **Signed.** The manifest carries an Ed25519 signature over its canonical form. Loosening a rule requires the private key, which lives away from the agent's reach.

## 2. Document structure

A manifest is a YAML or JSON document (YAML being a superset, both parse identically):

```yaml
apiVersion: agentlaw/v1alpha1
kind: PolicyManifest
metadata:
  name: my-agent-policy
  version: 1.2.0            # semver of the policy itself
defaults:
  effect: deny              # applied when no rule matches
validity: {...}             # optional time window the whole manifest is valid in
rules: [...]                # ordered, first-match-wins
limits: [...]               # optional rate limits
credentials: {...}          # optional env scoping per downstream server
approvals: {...}            # optional approval-flow tuning
audit: {...}                # optional audit configuration
signature: {...}            # Ed25519 signature block
```

Unknown fields are a schema error (typo protection). Duplicate rule ids are a schema error.

### 2.0.5 Validity window

```yaml
validity:
  notBefore: 2026-08-01T00:00:00Z    # optional ISO-8601 instant
  notAfter:  2026-09-01T00:00:00Z    # optional ISO-8601 instant
```

An optional time box for the **entire manifest**. When the evaluation clock is
before `notBefore` or after `notAfter`, every call is denied with ruleId
`validity` — evaluated *before any rule*, so an expired policy authorizes
nothing at all, not even its `allow` rules. At least one bound is required;
`notBefore` must be strictly before `notAfter`.

Because the manifest is signed, the window is signed with it: this yields a
**self-expiring signed policy** — e.g. a contractor grant that stops
authorizing on its own on a fixed date, with no separate revocation step. The
bounds are absolute instants compiled once; the clock (`now`) is supplied by
the enforcement point at evaluation time, keeping evaluation a pure function of
its inputs (§3, determinism).

### 2.1 Rules

```yaml
rules:
  - id: fs-write-sandbox              # [a-zA-Z0-9_-]+, unique
    match:
      server: filesystem              # optional; glob; string or list
      tool: [write_file, edit_file]   # required; glob; string or list
    when:                             # optional; AND of conditions
      - { arg: path, op: matches, value: "^/home/dev/sandbox/" }
    effect: approve                   # allow | approve | deny | forbid
    else: deny                        # effect when match hits but when fails
    reason: writes only inside the sandbox
```

**Effects.** `allow` forwards the call. `approve` freezes it until a human decides; timeout resolves to deny. `deny` rejects with a structured error the agent can relay. `forbid` is deny that additionally marks the tool as hideable from tool listings (`hideForbidden`).

**Matching.** The only glob metacharacter is `*` (any run of characters). A rule that names a `server` never matches a call that carries no server identity (fail-closed).

**Evaluation order.** Rules evaluate top to bottom; the first rule whose `match` hits decides (its `when` selecting between `effect` and `else`). First-match-wins is the same semantics as firewall rulesets: trivial to reason about, trivial to audit — the deciding rule id *is* the explanation.

**Default.** If no rule matches, `defaults.effect` applies (deny unless explicitly configured otherwise; a non-deny default is legal only to support observe-mode rollouts and MUST produce a loud warning in tooling).

### 2.2 Conditions

`arg` is a dot-path into the tool-call arguments (`payload.items[0].amount`). Operators form a closed set:

| Operator | Meaning |
|---|---|
| `eq` / `ne` | scalar equality / inequality |
| `lt` `lte` `gt` `gte` | numeric comparison |
| `in` / `notIn` | membership in a literal list |
| `matches` | ECMAScript regex test (pattern ≤ 512 chars) |
| `startsWith` / `endsWith` / `contains` | string tests (`contains` also matches array membership) |
| `exists` | presence check (`value: false` inverts) |

**Fail-closed semantics:** a missing argument, a type-mismatched argument, or an internal evaluation error makes the condition FALSE — the rule falls to `else`, never silently to allow. A rule with no `else` whose `when` fails declines (evaluation continues to the next rule) — except a `deny`/`forbid` whose conditions each either hold or refer to a *present* argument of a type the operator cannot compare: that rule applies, so a mistyped argument cannot step past a deny into a later allow. An absent argument still declines. Note that `notIn` is *not* satisfied by an absent argument: absence is not evidence of non-membership.

#### 2.2a Synthetic (time) condition args

Argument names beginning with `$` are **reserved synthetic values injected by
the enforcement point**, not read from the tool call. They let rules reason
about time using the ordinary operators — no new grammar:

| Synthetic | Meaning |
|---|---|
| `$now` | epoch milliseconds at evaluation time |
| `$sessionAgeMs` | milliseconds since the agent session started |

```yaml
rules:
  - id: shell-ttl
    match: { tool: shell }
    when: [{ arg: $sessionAgeMs, op: gt, value: 1800000 }]   # 30 minutes
    effect: deny
    reason: shell is disabled after 30 minutes of session
```

**Non-spoofable (normative):** synthetic values MUST come from the trusted host
and MUST shadow any tool argument of the same name, so a model cannot pass
`{"$sessionAgeMs": 0}` to appear early in the session. `$sessionAgeMs` is
**absent** unless the enforcement point supplied a session start; a condition
that references it then fails closed (§2.2), which is the safe default. Real
tool arguments whose names begin with `$` are therefore unaddressable by policy
— a deliberate, documented trade for a forgery-proof time channel.

`$now` also expresses per-rule absolute cutoffs (`{ arg: $now, op: gt, value: <epoch-ms> }`);
for a whole-manifest expiry prefer the signed §2.0.5 `validity` window.

### 2.3 Limits

```yaml
limits:
  - id: pay-hourly                # optional; ruleId becomes `limit:<id>` instead of `limit:<index>`
    match: { tool: "*" }
    max: 120
    per: 1m
    onExceeded: deny             # deny (default) | approve — escalate to a human instead of hard-denying
```

Token buckets (continuous refill) applied to calls that a rule already allowed or escalated (an already-`approve` verdict can still be relabeled by an exhausted limit — the limit's ruleId wins). An exhausted bucket turns the decision into `onExceeded` (deny by default) with ruleId `limit:<id-or-index>`. Windows: `ms`, `s`, `m`, `h`. `onExceeded: approve` is how "more than N calls in a window" becomes a human-in-the-loop gate instead of a hard cutoff — see §2.4a below.

### 2.4a Approvals

```yaml
approvals:
  mode: terminal        # auto (fail-closed stub) | elicitation | external | token | terminal
  timeoutMs: 300000      # onTimeout is always deny
```

`mode: terminal` and `mode: external` are the two reference implementations as of this revision. `terminal`: the enforcement point opens the controlling terminal directly (never the process's own stdin/stdout, which may already be a client transport) and blocks the call on a human answer there. `external`: a cross-host channel injected by the runtime — `@agentlaw/gateway`'s CLI wires `@agentlaw/sink-supabase`'s `SupabaseApprovalChannel` when Supabase is configured, writing a pending row a console resolves from another device; no channel injected keeps `approve` fail-closed, same as an unwired mode. Every other/unset mode keeps `approve` fail-closed — a documented, intentional stub, not a bug. `elicitation` (MCP-native, protocol-level UI request to the connected client) and `token` remain reserved for future channels; the `ApprovalsConfig` shape is stable so adding one is additive.

### 2.4 Credentials

```yaml
credentials:
  github: { env: allowlist, allow: [GITHUB_TOKEN] }
  filesystem: { env: none }
```

Enforcement points that spawn downstream servers MUST scope the child environment accordingly: `none` (minimal env), `allowlist` (only the named variables), `inherit` (explicit opt-in to the status quo).

## 3. Canonicalization, hashing and signature

- **Canonical form:** JCS (RFC 8785). Identical data yields identical bytes whether authored as YAML or JSON, whatever the key order.
- **Policy hash:** `sha256:` + SHA-256 of the canonical form of the *complete* manifest (signature included). This is the identifier audit entries and attestations reference.
- **Signing payload:** canonical form of the manifest with `signature` reduced to what the signer *declares* — `{algorithm, keyId, publicKey}` plus the optional `signedAt` / `expiresAt` — and nothing the act of signing produces. Binding key identity and algorithm into the payload prevents signature transplantation between keys and between algorithms.

Two signature algorithms are defined. They differ in **who holds the key**, not in what is signed: a machine (a daemon, CI) signs with a key file; a person signs with a passkey that cannot be exported. Both are verified by the same `verifyManifest`, and a manifest carries exactly one signature.

### 3.1 `ed25519` — machines

```yaml
signature:
  algorithm: ed25519
  keyId: release-2026
  publicKey: <base64 SPKI DER>
  value: <base64 Ed25519 signature over the signing payload>
```

### 3.2 `webauthn-es256` — people

A passkey signature answers a question ed25519 cannot: *which person authorized this*. A `.pem` copies, leaks into a backup and gets pasted into a chat, and once copied every signature it makes looks identical. A passkey lives in the signer's authenticator, cannot be exported, and only signs while its human authenticates.

The cost is that WebAuthn does not sign arbitrary bytes: it signs `authenticatorData || SHA-256(clientDataJSON)`, and the only field a relying party controls is the 32-byte `challenge` inside `clientDataJSON`. The signing payload is already JCS-canonical and hashed, so that hash fits exactly:

- **sign:** `challenge := base64url(SHA-256(signing payload))`;
- **verify:** validate the WebAuthn assertion **and** check the challenge is the hash of the payload in hand.

```yaml
signature:
  algorithm: webauthn-es256
  keyId: alice@passkey            # the signer's identity in the registry
  publicKey: <base64 SPKI DER, EC P-256>
  signedAt: 2026-08-28T12:00:00.000Z
  expiresAt: 2026-09-27T12:00:00.000Z
  authenticatorData: <base64url>
  clientDataJSON: <base64url>
  value: <base64url ECDSA (DER) signature>
```

`authenticatorData` and `clientDataJSON` are produced *by* the authenticator, so they are outside the signing payload — the challenge inside `clientDataJSON` is what binds the assertion to the manifest. Only COSE ES256 (ECDSA P-256, SHA-256) is accepted.

**Verification (normative).** A verifier MUST check all five of the following, and MUST fail closed if any is absent:

1. the signed `challenge` equals `base64url(SHA-256(signing payload))` — otherwise the signature belongs to a different document (transplantation);
2. the `origin` in `clientDataJSON` is one the verifier accepts;
3. the `rpIdHash` in `authenticatorData` is SHA-256 of the relying-party id the verifier expects;
4. the **UP** (user-present) flag is set; and the **UV** (user-verified) flag too unless the verifier explicitly waives it — device presence is not authorization;
5. the signature verifies against the registered public key over `authenticatorData || SHA-256(clientDataJSON)`.

The expected `rpId` and origins MUST be **configured by the verifier**, never read from the manifest: a signature made on an attacker's site carries the attacker's origin and rpId and would be perfectly consistent with itself. A verifier with no such configuration MUST refuse `webauthn-es256` signatures outright rather than accept any origin.

### 3.3 Trust set and authority

**Verification (normative):** an enforcement point MUST be configured with a set of trusted public keys and MUST refuse to serve any tool if the manifest is unsigned, signed by a key outside the trust set, or fails verification. A development-only unsigned mode is permitted if it is explicit (a flag), loud (warnings on load) and traceable (every audit entry flagged `unsigned: true`).

Verification reports the `keyId` and the `algorithm` that closed, so a consumer can distinguish a machine signature from a person's and require the latter for changes of consequence. Per-domain authority — *which* keys may sign *which* manifest — is layered on top of the trust set and is out of scope for this revision.

**Anchoring:** committing the policy plus its hash in signed git history is the recommended baseline. External anchoring (transparency logs, blockchains) is deliberately out of scope for v1; the hash is designed so any anchor can attest it.

## 4. Threat model — honest edition

**Defends against:** prompt-injected tool calls; a confused or over-eager agent; over-scoped credentials (via `credentials`); silent action drift (via audit, RFC-0002); unauthorized policy loosening (signature + trust set); **stale authority** — a signed grant that outlives its intended window (via the §2.0.5 `validity` box and `$sessionAgeMs` conditions, both evaluated against a host-supplied clock the agent cannot influence).

**Does not defend against:** hostile *content* returned by permitted tools (a legal `read_file` can still return injected text — the policy is what stops that text from acting); an attacker who holds the signing private key (which is exactly what §3.2 passkeys narrow: a key that cannot be exported cannot be held by anyone else); an attacker with root on the enforcement host; side channels inside a single permitted tool. Response-content filtering is future work, not a promise of this document.

**Recovery (normative, for §3.2 `webauthn-es256`).** A key that cannot be
exported also cannot be restored from a backup. A deployment where one
authenticator is the only key in a trust set has traded a leak risk for a
lockout risk — and a system where losing a phone locks you out of your own
infrastructure is not more secure, it is more fragile. Deployments SHOULD enrol
**at least two authenticators per person** (typically a platform authenticator
and a roaming security key), and MUST have a recovery path written down and
rehearsed **before** anything depends on passkey signatures: an `ed25519`
break-glass key held offline, or a quorum of other enrolled signers. §3.2
narrows the threat model only if this exists; without it, it moves the outage
from "a leaked key" to "a lost phone", which is likelier.

## 5. Compatibility

AgentLaw complements the MCP authorization specification: MCP authorization governs *who may connect to a server*; the Policy Manifest governs *what a connected session may do, argument by argument*. It maps directly onto OWASP LLM Top 10 concerns LLM01 (prompt injection — blast-radius control) and LLM06 (excessive agency).
