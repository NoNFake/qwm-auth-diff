Auth Diff
------------------------

[!] Read first

A FuckCode plugin for IDOR and broken access control checks.
One request, two saved sessions, one verdict.


What it does
------------------------

auth_diff sends the same HTTP request as two saved pentest
sessions and compares what comes back:

* status code, body length and latency for each session
* body similarity and JSON key / text line differences
* a verdict: LIKELY_BYPASS, BLOCKED, DIFF or ERROR

On LIKELY_BYPASS it writes a tentative finding to evidence.db
(severity medium, confidence tentative, CWE-639), so the result
shows up in /findings and report_gen right away.

Requests go through `pentest.proxy` when one is configured, so
Burp sees both requests in HTTP history. Targets outside
`pentest.scope` are refused before anything is sent.


Install
------------------------

Clone the repo somewhere permanent:

git clone https://github.com/NoNFake/auth-diff-plugin.git
cd auth-diff-plugin

Add the directory to `~/.config/fuckcode/fuckcode.jsonc`
(or the project's own fuckcode.jsonc):

"plugins": [
  "/absolute/path/to/auth-diff-plugin"
]

Restart FuckCode. The plugin has no npm dependencies: it uses
the host's `effect` and `@opencode/plugin` modules.

`fuckcode plugin add` accepts only npm or git package
specifiers, not local paths. Use the config entry above for a
clone, or `fuckcode plugin add github:NoNFake/auth-diff-plugin`
after the repo is published.


Sessions
------------------------

auth_diff does not create sessions. Save each role once with
the built-in session tool:

session action=save name=admin base_url=https://target.test cookies="session=ADMIN"
session action=save name=user  base_url=https://target.test cookies="session=USER"
session action=use  name=admin

Use `sessionB: "anon"` to send the second request without
cookies or headers. A relative `url` is resolved against each
session's `baseUrl`; for anon, pass an absolute URL.


Usage
------------------------

Ask an agent:

Use auth_diff on GET https://target.test/api/invoices/1042
with sessionA admin and sessionB user.

Or call the tool directly:

auth_diff url="https://target.test/api/invoices/1042" sessionA="admin" sessionB="user"

Parameters:

  url         absolute URL, or a path resolved against session.baseUrl
  method      GET by default
  body        request body sent to both sessions
  headers     extra request headers applied to both requests
  sessionA    reference identity (saved session name)
  sessionB    identity to test; "anon" sends without authentication
  proxy       override pentest.proxy for this call


Example
------------------------

auth_diff LIKELY_BYPASS
GET https://target.test/api/invoices/1042

A admin   200  1420B  184ms
B user    200  1418B  201ms
similarity: 99.8%
via: http://127.0.0.1:8089

Differences:
  - only in A: owner_email = "alice@example.test"
  - total: A "99" -> B "99"

Verdict: LIKELY_BYPASS — session B received a successful
response with a body similar to session A.
[EVIDENCE: 0b42...a0eb] tentative observation recorded.


Verdicts
------------------------

LIKELY_BYPASS   both sessions got 2xx and bodies are at least
                85% similar (JSON leaves or text lines)
BLOCKED         A got 2xx, B got 401 or 403
DIFF            anything else; read the field differences
ERROR           a request failed (network, TLS, proxy)

LIKELY_BYPASS is a lead, not a confirmed bug. Check manually
whether B legitimately owns the resource, and try a write if
the endpoint allows one.


Scope and safety
------------------------

* Refuses to send requests unless `pentest.enabled` is true and
  the target matches `pentest.scope` (domains, cidrs, ports).
  An empty scope blocks everything.
* Redirects are followed only while the next URL stays inside the
  scope; a redirect to another host is refused and reported as ERROR.
  Session cookies and auth headers are not forwarded to a different
  host, matching browser behavior.
* Uses `pentest.proxy` when set. For Burp:
  "proxy": "http://127.0.0.1:8089"
* TLS verification is skipped only when a proxy is configured,
  for Burp's self-signed certificate.
* Cookie, Authorization, Proxy-Authorization, Set-Cookie and
  X-Api-Key values are redacted from the evidence log.
  Response bodies are stored truncated as evidence.
* Bodies and the similarity heuristic are capped; large or
  highly dynamic pages can lower the score. Verify the diff.


Config
------------------------

Read order (later files override earlier keys):

  $OPENCODE_CONFIG_DIR/fuckcode.jsonc
  ~/.config/fuckcode/fuckcode.jsonc
  fuckcode.jsonc or opencode.jsonc in the working directory
  and every parent directory

Minimal pentest block:

"pentest": {
  "enabled": true,
  "scope": { "domains": ["target.test"], "cidrs": [] },
  "proxy": "http://127.0.0.1:8089"
}

Default evidence database:

  ~/.fuckcode/pentest-evidence/evidence.db


Development
------------------------

bun test

Files:

  src/index.ts        plugin definition, tool schema, context hook
  src/logic.ts        config, sessions, requests, diff, evidence
  test/logic.test.ts  unit + end-to-end tests against a local server


Uninstall
------------------------

Remove the plugin directory from the `plugins` array in
fuckcode.jsonc and restart FuckCode. Saved sessions and
evidence stay in ~/.fuckcode/pentest-evidence.


License
------------------------

MIT
