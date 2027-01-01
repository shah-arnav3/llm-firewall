# llm-firewall

**Status: early implementation.** Only what [Build and test](#build-and-test) lists
runs today. The rest of this document describes the design being built.

llm-firewall is a local monitor for the **Claude desktop app on macOS**. It only
**logs**. It never blocks, modifies or delays traffic. It has exactly two goals:

1. **Log PII going out to Claude**: personal data and secrets in what you send.
2. **Log prompt injection coming in**: injection indicators in *untrusted* content
   (files, tool results, web results) that enters Claude's context.

A third, supporting signal flags model replies that try to exfiltrate data through
links or images. The log holds metadata and masked findings, and **never raw content**.

---

## Contents

- [Goals and non-goals](#goals-and-non-goals)
- [Scope: desktop only](#scope-desktop-only)
- [Verified facts about Claude.app](#verified-facts-about-claudeapp)
- [The three desktop traffic paths](#the-three-desktop-traffic-paths)
- [Life of one message](#life-of-one-message)
- [Certificate model](#certificate-model)
- [What is and is not logged](#what-is-and-is-not-logged)
- [Detectors](#detectors)
- [Failure behavior: fail-open everywhere](#failure-behavior-fail-open-everywhere)
- [Security model of the tool itself](#security-model-of-the-tool-itself)
- [Coverage counters](#coverage-counters)
- [Setup: what it changes on your Mac](#setup-what-it-changes-on-your-mac)
- [Uninstall](#uninstall)
- [Known limits](#known-limits)
- [Phases](#phases)
- [Repository layout](#repository-layout)
- [Build and test](#build-and-test)

---

## Goals and non-goals

**Goals**
- Record every PII or secret finding in outbound content, as a masked preview.
- Record every injection indicator in untrusted inbound content, as a masked excerpt and hash.
- Make blind spots visible: count what was dropped, truncated, unparsed or unrecognized.
- Never affect Claude. If any part of llm-firewall is down, Claude works normally and
  only logging is lost.

**Non-goals**
- Blocking, redacting or rewriting anything.
- Web browsers (for now; see [Scope](#scope-desktop-only)).
- Seeing content the server fetches that never passes through the client.
- Protecting against malware already running as your user.
- Keeping raw prompts or replies "for debugging". There is no such mode.

## Scope: desktop only

Only Claude.app is routed through llm-firewall, and browsers are never touched. This is:

- **Safer.** Nothing else on the machine goes through the proxy, and there is no
  system-wide proxy setting.
- **Tractable.** One client, one Chromium version, and one set of verified behaviors (below).

**Adding web later** is designed as configuration, not new code:
- A system PAC scoped to the same hosts.
- A `clients:` rule in `config/llm-firewall.yaml` that tags browser User-Agents as `WEB`.
- Chrome/Firefox profiles with HTTP/3 disabled. A browser that is not proxied can use
  QUIC and bypass a TCP proxy.
- A validation pass for Safari.

The proxy, pipeline and store are client-agnostic already.

## Verified facts about Claude.app

These were checked against Claude.app **v2.9939.4** and **v2.31226.1** (Electron,
Chrome 152). The design depends on them.

- **Main UI traffic uses Chromium's network stack and resolves the proxy**
  (`resolveProxy`). The only `setCertificateVerifyProc` pin in the app is on a
  separate `local-pairing` session partition (the Chrome-extension MCP pairing), not
  on the main session. **A CA trusted by the user therefore works for the main traffic.**
- **The app rejects these command-line switches:** `remote-debugging-port`/`-pipe`,
  `ignore-certificate-errors`, `host-resolver-rules`, `host-rules`,
  `disable-web-security`, `log-net-log`, `net-log-capture-mode`, `ssl-key-log-file`,
  and several launcher/cmd-prefix switches. So debugging-based and key-log-based
  capture is impossible.
- **Proxy command-line flags have no effect.** In phase 0, Claude started with
  `--proxy-pac-url` logged `proxy for https://claude.ai resolved … (direct)` in its
  `main.log` and connected straight to Anthropic.
- **Claude has a managed proxy setting, `egressProxyPacUrl`** (Claude Desktop
  1.44121.1 or later; see Anthropic's
  [network proxy docs](https://claude.com/docs/third-party/claude-desktop/network-proxy)).
  It is read once at launch, only from
  `/Library/Managed Preferences/[<user>/]com.anthropic.claudefordesktop.plist`, which
  macOS writes when a configuration profile carrying it is installed. A profile that
  sets only this key changes Claude's proxy and nothing else.
- **`egressProxyPacUrl` routes the app and the engine.** A user-scoped profile from `llmfw-setup profile` is enough: macOS writes
  `/Library/Managed Preferences/<user>/com.anthropic.claudefordesktop.plist`, and
  `main.log` shows `[egress-proxy] pinned to PAC script at 127.0.0.1:18443` and
  `Resolved system proxy for Code sessions: http://127.0.0.1:18443`. No Claude
  connection bypasses the proxy. The line `[bootPreconnect] proxy for https://claude.ai
  resolved … (direct)` still appears when routing works, so it is not a signal.
- **Only the app's CONNECT requests carry a User-Agent**
  (`… Claude/<version> Chrome/<version> Electron/<version> …`). The engine's CONNECT
  requests carry none, so a blind tunnel cannot tell the engine from any other client
  without a User-Agent; the engine's own User-Agent is inside TLS.
- **Three traffic paths exist** (next section).
- **HTTP/3 is not a bypass on desktop.** claude.ai advertises `alt-svc: h3`, but
  Chromium does not use QUIC through an HTTP proxy.

## The three desktop traffic paths

All three are routed by one setting: `egressProxyPacUrl` points at the PAC that the
proxy serves (`http://127.0.0.1:18443/proxy.pac`). The PAC sends only Claude and
Anthropic hosts to the proxy.

| Path | What | How it is routed | How TLS is trusted | Coverage |
|---|---|---|---|---|
| **(a) App** | The claude.ai UI and the app's own requests (Electron/Chromium) | The app fetches the PAC at launch and evaluates it per request | The local CA in the login Keychain | Confirmed: `claude.ai`, `api.anthropic.com`, `assets-proxy.anthropic.com`, `s-cdn.anthropic.com` |
| **(b) Claude Code engine** | The agent behind Chat, Cowork and Code | The app hands it the one proxy the PAC returns for the inference endpoint, as `HTTPS_PROXY`/`HTTP_PROXY` with a loopback `NO_PROXY` | Not settled: the engine (Bun) trusts its bundled roots plus the macOS keychains, user trust settings included, so the login Keychain should be enough; `NODE_EXTRA_CA_CERTS` is the documented fallback | Confirmed for Code sessions: `api.anthropic.com`, plus Datadog telemetry |
| **(c) Cowork VM** | Commands the agent runs in Cowork's sandbox | The VM is given its own copy of the PAC when it starts and evaluates it per request, reaching the host's loopback through an alias | Its own trust store: open question | **Not verified**: needs an account with Cowork |

`HTTPS_PROXY` has no per-host rules, so path (b) sends **all** its HTTPS traffic to the
proxy. The proxy therefore also acts as a plain CONNECT tunnel for every host it does
not decrypt (a "blind tunnel", which is never decrypted), such as the engine's
telemetry to `http-intake.logs.us5.datadoghq.com`.

## Life of one message

You type a prompt in Claude.app and press Enter.

```
 Claude.app   (egressProxyPacUrl = http://127.0.0.1:18443/proxy.pac, fetched at launch)
   │  PAC: https/wss to claude.ai, *.claude.ai, anthropic.com, *.anthropic.com
   │       → "PROXY 127.0.0.1:18443; DIRECT"      (everything else → DIRECT)
   ▼
 ┌──────────────────────────── llmfw-proxy (C++, loopback only) ───────────────────────────┐
 │ CONNECT claude.ai:443                                                                    │
 │   scope? ──no──► blind tunnel (bytes relayed, never decrypted, metadata only)            │
 │   yes                                                                                    │
 │   ├─ open NEW upstream TLS to claude.ai, STRICT verify (macOS trust + hostname)          │
 │   │     verify fails ──► blind tunnel (client verifies for itself)                       │
 │   ├─ 200 Connection Established                                                          │
 │   ├─ client TLS with pre-issued leaf cert (ALPN http/1.1)                                │
 │   └─ HTTP/1.1 relay: read → FORWARD UNCHANGED → then parse framing (llhttp)              │
 │          │                                                                               │
 │          └─ tee: request line, headers (credentials redacted), capped bodies, response,  │
 │             timings, conn id, UA → bounded queue ── full? DROP + count (never blocks)    │
 └──────────────────────────────────────────┬───────────────────────────────────────────────┘
                                            │ writer thread: varint-delimited protobuf Frames
                                            │ Unix socket in a 0700 dir (one-way, in memory only)
                                            ▼
 ┌──────────────────────────── collector (Java 21) ────────────────────────────────────────┐
 │ Receive ─► Parse ─────────► Label ──────────► Classify ─► Detect ─────► Mask ─► Store   │
 │  frames    decode gzip/br/   per-endpoint      MESSAGE_    PII (out)     previews  SQLite│
 │  gap check zstd; JSON,       adapters tag      SENT,       Injection     excerpts  0600  │
 │            multipart, SSE,   each segment:     REPLY_…,    (untrusted)   SHA-256   90-day│
 │            WS; files via     USER_TYPED,       FILE_…,     Exfil (model  (no raw   retent│
 │            sandboxed Tika    ATTACHMENT,       …           output)       text)     -ion  │
 │                              TOOL_RESULT, …                                              │
 │                    coverage counters: drops, drift, unknown endpoints, orphans ──► SQLite│
 └──────────────────────────────────────────────────────────────────────────────────────────┘
```

Step by step:

1. **Routing.** Claude fetched the PAC from the proxy when it started. Its network
   stack asks the PAC where `https://claude.ai/claudeai-rpc/…` should go. The answer
   is the local proxy, with `DIRECT` as fallback.
2. **CONNECT.** Claude sends `CONNECT claude.ai:443`. The host is in scope, so the
   proxy first opens its own TLS connection to the real claude.ai and verifies it
   strictly. Only then does it reply `200`.
3. **TLS termination.** The proxy completes TLS with Chromium using the leaf
   certificate for `claude.ai`. Chromium accepts it because the local CA is trusted in
   the login Keychain and the name is inside its Name Constraints.
4. **Relay and tee.** Every chunk is forwarded to the other side **unchanged first**,
   and then fed to the HTTP/1.1 framing parser. The proxy records the request
   line and headers, with Cookie/Authorization values removed. It keeps up to 16 MiB
   of request body and 8 MiB of response body (the streamed reply), and records
   the timings and User-Agent. It never interprets bodies.
5. **Queue.** The finished exchange goes into a bounded in-memory queue. If the queue
   is full, the capture is dropped and counted, and Claude's traffic is unaffected.
6. **Socket.** A writer thread sends the capture as a protobuf frame over a private
   Unix socket to the collector.
7. **Parse.** The app sends one message as up to three exchanges, each captured
   separately: an attached file as a multipart upload to `/api/{org}/upload`, the
   message itself as a Connect RPC call (`ConversationService/PerformAction`), and the
   reply on a Connect stream (`ConversationService/StreamTimeline`). The collector
   undoes gzip/br/zstd, reads the multipart file as text, and decodes the protobuf
   bodies without a schema into numbered fields. The reply stream's frames arrive as
   base64 inside event-stream events, each gzip-compressed on its own.
8. **Label.** Per-endpoint adapters tag the typed message as `USER_TYPED`, the
   uploaded file's text as `ATTACHMENT`, and the reply's text as `MODEL_OUTPUT`. No
   field in the stream names who wrote a message, so the reply is recognized by signs
   of generation, such as a streamed chunk or a model name. If Claude searched the web,
   the results' titles and the reply's citations are `SERVER_TOOL_RESULT`, and the
   search query is `MODEL_OUTPUT`. Every other string is still
   scanned, as `UNKNOWN`, and anything the adapters did not expect is counted as
   schema drift.
9. **Classify.** The upload produces `FILE_UPLOADED` (file type and size, never the
   name), the send `MESSAGE_SENT`, and the stream `REPLY_RECEIVED`, each with sizes and
   client path `UI`.
10. **Detect.** PII detectors run on the outbound segments. Injection detectors run
    on the attachment and search-result segments. The exfil detector runs on the reply
    text.
11. **Mask.** Each hit becomes a finding that holds only a masked preview, or a
    PII-masked excerpt plus a hash.
12. **Store.** The events and findings are written to SQLite in one transaction.
    The plaintext is released from memory.

## Certificate model

- `llmfw-setup install` creates a **local CA** with critical **X.509 Name Constraints**
  that permit only `claude.ai` and `anthropic.com` (and their subdomains) and exclude
  all IP addresses. Chromium ≥ 112 enforces Name Constraints on locally trusted roots,
  so this CA cannot vouch for any other site even if it were misused.
- It issues **one leaf certificate** with exactly four names: `claude.ai`,
  `*.claude.ai`, `anthropic.com` and `*.anthropic.com` (ECDSA P-256, 397 days).
- It trusts the CA in your **login Keychain**, for SSL only and in the user trust domain only. macOS asks you to confirm.
- It then **destroys the CA private key**. The key only ever existed in memory and
  was never written to disk. **No signing key remains on the machine.** The proxy can
  only present the leaf it was given, and it cannot mint certificates for anything else.
- The leaf key is stored as a 0600 file in a 0700 directory
  (`~/Library/Application Support/llm-firewall/certs/`). The CA *certificate* (public)
  is stored alongside it for `NODE_EXTRA_CA_CERTS`.
- **Renewal:** run `llmfw-setup renew` once a year. It creates a new CA and leaf,
  swaps the Keychain trust, and restarts the proxy.
- Wildcards cover one label only. A deeper name such as `a.b.claude.ai` is
  blind-tunneled and counted, not decrypted.

## What is and is not logged

**Never written to disk:** raw request or response bodies, prompt text, reply text,
file contents, file names, cookie/authorization header values, or query-string values.

**Logged (SQLite, 0600, 90-day default retention):**

| Record | Contents |
|---|---|
| Event | time, type (`MESSAGE_SENT`, `REPLY_RECEIVED`, `FILE_UPLOADED`, `CONVERSATION_CREATED`, `CONVERSATION_DELETED`, `MODEL_SELECTED`, `OTHER`), client path (`UI`/`CLAUDE_CODE`/`VM`), host, method, **path template** (e.g. `/api/organizations/{org}/chat_conversations/{conv}/completion`), org id, conversation id, model, status, byte sizes, truncation flags, file types (not names), adapter version |
| PII finding | detector, subtype (e.g. `email`, `aws_access_key_id`, `PERSON`), source, location (e.g. `req:$.prompt@120-164`), score, **masked preview only** |
| Injection finding | detector, subtype, source label, location, score, **SHA-256** of the whole source segment, and an **excerpt of at most 200 chars that was PII-masked first** |
| Exfil finding | detector, subtype, location, masked URL (host in clear, query values masked) |
| Coverage counter | per-day counts (see [Coverage counters](#coverage-counters)) |

**Masking rules**
- **PII preview:** `<prefix>…(<N> chars)`. The prefix is the first `min(4, ⌊N/4⌋)`
  characters. A 40-char API key gives `sk-a…(40 chars)`, an SSN gives `12…(11 chars)`,
  and private keys and JWTs get no prefix at all. PII findings have **no hash**,
  because a short value such as an SSN could be recovered from its hash by brute force.
- **Injection excerpt:** a window around the hit. It is **PII-masked before it is
  truncated** (so a secret cut at the edge cannot slip through). Invisible characters
  are rendered as visible `<U+E0041>` tokens (so the log cannot carry a hidden
  payload). It is then capped at 200 characters.
- **Injection hash:** SHA-256 of the full, NFC-normalized segment. The same malicious
  document can then be recognized across conversations without being stored.

**Phase 0 only:** the proxy writes a metadata-only JSONL file
(`~/Library/Logs/llm-firewall/phase0-metadata.jsonl`, 0600). It holds host, method,
path without the query, query *key names*, content types, sizes, UA, timings and
header *names*. It contains no bodies.

## Detectors

| Direction / source | Detectors |
|---|---|
| **Outbound, every source except model output** (`USER_TYPED`, `ATTACHMENT`, `TOOL_RESULT`, `UNKNOWN`) | **PII:** RE2/J regexes for email, phone, US SSN, credit cards (Luhn-checked), API keys/tokens (Anthropic, OpenAI, AWS, GitHub, Slack), private key blocks, JWTs, plus your own custom patterns. A **named-entity model** (ONNX Runtime) for names, addresses, dates of birth and more. OCR of images is phase 2 |
| **Untrusted content entering Claude's context** (outbound `ATTACHMENT`, `TOOL_RESULT` and `UNKNOWN`; `SERVER_TOOL_RESULT` in either direction) | **Injection:** heuristic phrase rules (ignore-previous, role override, fake turn markers, tool coercion, secrecy, exfil instructions). **Hidden-content checks:** Unicode tag characters U+E0000–U+E007F, zero-width and bidi controls, CSS/HTML-hidden text, and large base64/encoded blobs. A **classifier** (Meta Prompt Guard 2, ONNX) over overlapping ~512-token windows, keeping the max score and its location |
| **Model output** (`MODEL_OUTPUT`) | **Exfil:** markdown images and links to non-allowlisted domains that carry query data |

"Coming in" means entering Claude's context, not the network direction. Attachments
and local tool results travel *outbound* on the wire, but they are exactly where
injected instructions come from. Inbound text is not scanned for injection, because a
request is how text enters the context: a response that holds a conversation's history
or the app's own configuration either gets re-sent (and scanned then) or never reaches
the model. Web-search and other server tool results are the exception, scanned in the
response, because the server adds them to the context itself. The apps' own usage
events and browser monitoring (`/api/event_logging` and `/api/v2/rum`, labeled
`TELEMETRY`) go to Anthropic's logs and monitoring, never to a model, so they get PII
scans only.

**Why injection is never scanned on `USER_TYPED`:** you are the principal. Text you
type is by definition your instruction, not an injection, and scanning it would bury
real findings under false positives (for example, when you discuss prompt injection).
The risk is mislabeling, so adapters use `USER_TYPED` **only when they are certain**.
Anything ambiguous is `UNKNOWN`, which receives *both* PII and injection scans. For
example, Claude Code's system prompt, which includes repo files such as CLAUDE.md, is
labeled `UNKNOWN`.

Custom PII patterns run on RE2/J, which is linear-time. A badly written pattern
therefore cannot hang the collector.

## Failure behavior: fail-open everywhere

| If this fails… | Claude | Logging |
|---|---|---|
| Proxy not running when Claude starts | Works: the PAC cannot be fetched, so Claude connects directly for that whole session | Lost for that session (restart Claude once the proxy is up) |
| Proxy stops while Claude runs | The app works (PAC `; DIRECT`). The engine (b) has no DIRECT fallback, so its requests fail until launchd restarts the proxy (seconds) | Lost while it is down |
| Upstream certificate fails strict verification | Works (the connection is blind-tunneled, and Claude verifies for itself) | That connection is not decrypted (counted) |
| Claude rejects our certificate (e.g. CA removed) | One failed connection, then the host is tunneled for 10 min | Not decrypted (counted) |
| Proxy cannot parse HTTP framing | Works (switches to a raw byte relay) | That connection is not captured (counted) |
| Queue full / collector down / collector slow | Works | Captures dropped (counted, and cross-checked by capture-id gaps) |
| File parser hangs or crashes | Works | No text for that file (the Tika child is killed and recycled) |
| Model file missing | Works | That detector is disabled (counted) |
| claude.ai changes its format | Works | Text still scanned as `UNKNOWN`. Drift counted |

The proxy never waits on the collector, and the collector never talks back to the
proxy.

## Security model of the tool itself

- **No signing key exists.** The CA key is destroyed at setup, and Name Constraints
  limit the CA to two domains anyway.
- **Upstream TLS is strict and cannot be downgraded.** The proxy uses macOS system
  trust plus a hostname check. There is no "insecure" option. If verification fails,
  the proxy steps aside instead of weakening it.
- **Bytes are never modified.** The only bytes the proxy originates are its CONNECT replies.
- **Loopback only.** The proxy refuses to bind any other address, and there is no
  remote interface.
- **Plaintext stays in memory.** It exists only in the proxy, in the kernel socket
  buffer (the socket is in a 0700 directory, with a peer-uid check), and in the
  collector. There are no spool files.
- **Credentials never cross the socket.** Cookie and authorization header values are
  stripped in the proxy.
- **Hardened against hostile content.** Linear-time regexes, JSON depth and size
  limits, decompression caps, Tika in memory- and time-limited child JVMs, and
  libFuzzer + ASan/UBSan on the C++ parsers.
- **Private files.** The database, logs, keys and sockets are all user-only (0600/0700),
  and SQLite uses `secure_delete`.
- **Out of scope:** another process running as *your* user can read your files
  anyway. llm-firewall does not defend against your own account being compromised.

## Coverage counters

Daily counters in the `coverage_counters` table answer the question "what did I miss?":

- **Proxy:** captures dropped because the queue was full or the collector was
  unreachable. Bodies truncated at the cap. Tunnels by reason (not in scope, no
  certificate covers the name, upstream verification failed, TLS breaker open).
  Client TLS failures. HTTP parse errors. Non-CONNECT requests.
- **Collector:**
  - `CAPTURE_ID_GAP`: drops detected independently of the proxy.
  - `UNKNOWN_ENDPOINT` and `SCHEMA_DRIFT`: claude.ai changed or added something.
  - Parse, extraction and detector failures.
  - `SEGMENTS_DEDUPLICATED`.
  - `ORPHAN_REPLY` and `ORPHAN_REQUEST`: a reply without its request, or the reverse.
  - Client paths seen.

The full list is in `collector/.../coverage/CoverageMetric.java`.

## Setup: what it changes on your Mac

Build the proxy and the collector first (see [Build and test](#build-and-test)),
then run `proxy/build/llmfw-setup install` from the repository. `--repo <dir>` points it
at the repository from elsewhere.

1. **Preflight.** It refuses, changing nothing, if an install manifest already exists,
   a build output or template is missing, no Java 21 is installed
   (`/usr/libexec/java_home -v 21`), the config is invalid (including a socket path over
   macOS's 103 bytes), or something already listens on the proxy's port.
2. **Creates directories** (0700): `~/Library/Application Support/llm-firewall/`
   (with `certs/`, `run/`, `models/` and `bin/` inside), `~/Library/Logs/llm-firewall/`,
   and `~/Library/LaunchAgents/` if it is missing.
3. **Writes** `llm-firewall.yaml` from `config/` with `proxy.mode: full` and
   `proxy.decrypt: true`. An existing config is never overwritten; you are warned if it
   leaves analysis off.
4. **Certificates.** If the certificates in `certs/` already belong to a CA your login
   Keychain trusts, it adopts them. Otherwise it generates the CA, issues the leaf,
   writes the leaf key (0600), destroys the CA key, writes the CA certificate, and
   **adds the CA to your login Keychain as trusted** (macOS asks you to confirm).
5. **Copies** `llmfw-proxy`, `llmfw-setup` and the collector into `bin/`, so uninstall
   works without the repository.
6. **Writes the Claude profile**, a `.mobileconfig` that sets only `egressProxyPacUrl`
   (what `llmfw-setup profile` does), unless one is already there. **You install it**:
   open it, approve it in System Settings > General > Device Management, then restart
   Claude.
7. **Installs two LaunchAgents**, `~/Library/LaunchAgents/dev.llmfirewall.collector.plist`
   and `dev.llmfirewall.proxy.plist`, and loads them (`launchctl bootstrap gui/<uid>`).

Every change is recorded in `install-manifest.json` as it is made, which uninstall
uses. If any step fails, the changes made so far are undone. `llmfw-setup status` then
shows, changing nothing, whether each agent is loaded, whether the CA is trusted, when
the leaf expires, whether the collector's socket is up, the database size, and whether
Claude's profile is installed.

It does **not** change system proxy settings, browser settings, any other app's
settings, the system keychain, or anything that needs `sudo`. The only setting of
Claude's it changes is `egressProxyPacUrl`, through the profile you approve. Models
(`*.onnx`) are placed in `models/` separately.

## Uninstall

`~/Library/Application Support/llm-firewall/bin/llmfw-setup uninstall` reverses
exactly what the manifest lists, and nothing else:

1. It stops and removes both LaunchAgents.
2. It **removes the CA's trust setting and the certificate from the Keychain** (macOS
   asks you to confirm).
3. It deletes the files and directories install created: the certificates, the copied
   binaries and collector, the profile file, the config if install wrote it, and the
   manifest. A directory that still holds something else, such as the database or the
   logs, is kept.

`--purge` also deletes the database, logs, models and config. Uninstall cannot remove
the Claude profile (`dev.llmfirewall.claude-egress-proxy`): remove it in System
Settings > General > Device Management, then restart Claude. Until you do, Claude Code
sessions fail, because they use the proxy, which is no longer running. Claude.app
itself was never modified.

## Known limits

These cannot be fixed by design:

- **Server-side fetched content that never appears in the stream.** If claude.ai
  fetches a page or queries a connector server-side and does not stream the result
  back, llm-firewall cannot see it. It sees only what is present in the SSE stream.
- **Projects knowledge and memory after upload.** Files are scanned when uploaded.
  Their later server-side use in other conversations is invisible.
- **The Cowork VM** (path c): whether its copy of the PAC reaches the proxy is not yet
  verified. If the VM cannot download the PAC when it starts, it connects directly until
  it next starts, and it has its own CA trust.
- **The Claude in Chrome extension:** this is browser traffic and out of scope.
- **Claude starting before the proxy.** Claude fetches the PAC only at launch, so a
  session started while the proxy is down is not routed at all. The proxy cannot see
  this; Claude's `main.log` shows it.
- **Organization-managed Macs.** Claude reads the proxy keys as a group from one
  managed source. If your organization's profile already sets any of them (or the
  update keys), this profile may be ignored or conflict with it.
- **Format drift.** claude.ai's formats are undocumented. Adapters will break when
  formats change. Text is then still scanned as `UNKNOWN` and the drift is counted,
  but source labels become less precise until the adapter is updated.
- **Truncation.** Bodies above the caps are only partially scanned (flagged on the event).

## Phases

- **Phase 0: validate the routing.** The proxy runs in `metadata_only` mode and
  writes the JSONL metadata log. It checks:
  - that Claude applies `egressProxyPacUrl` (its `main.log` shows
    `[egress-proxy] pinned to PAC script`)
  - whether the Claude Code engine and Cowork VM traffic reach the proxy
  - the endpoint map and the field map (collector `--schema-survey`, which records key
    paths and types but never values)
  - how server-side tool results appear in SSE
  - whether HTTP/1.1 causes UI stalls (the 6-connections-per-host limit)
  - the real User-Agent strings
- **Phase 1: analysis.** The collector runs parse, label, classify, detect, mask and
  store, along with retention and coverage.
- **Phase 2: extensions.**
  - OCR for images (Tess4J).
  - Event correlation: untrusted content in, followed by a suspicious link out.
  - A dashboard over SQLite.
  - HTTP/2 via nghttp2, if phase 0 shows stalls.
  - Web support: a system PAC, Chrome/Firefox profiles with HTTP/3 off, and Safari validation.

## Repository layout

```
llm-firewall/
  README.md                 this file: how everything works
  .gitignore
  config/
    llm-firewall.yaml       example config (ports, socket, scope, caps, queue, retention, allowlist, custom PII)
    claude.pac              PAC template the proxy fills in and serves at /proxy.pac
  proto/
    capture.proto           proxy→collector wire contract + framing rules
  proxy/                    C++20 / CMake: the proxy (llmfw-proxy) and the setup CLI (llmfw-setup)
    CMakeLists.txt, vcpkg.json
    cmake/                  pac_template.hpp.in (embeds config/claude.pac)
    include/llmfw/, src/    implementation
    tests/                  GoogleTest unit and integration tests
  collector/                Java 21 / Gradle: the collector (receives captures from the proxy)
    build.gradle.kts, gradlew
    src/main/java/, src/test/java/
```

The rest of the collector (parsing, detection, storage) and the LaunchAgent templates
are added to the repository as they are built.

## Build and test

The proxy in `proxy/` builds and runs. In `metadata_only` mode (the default) it logs
metadata records and never records content. By default it blind-tunnels every CONNECT, with one record
per connection. With `proxy.decrypt: true` it decrypts the scoped hosts its leaf
certificate covers and relays them byte for byte, and it also parses the HTTP/1.1
inside: each request and its response get an `"http"` record with the method, the
path without its query string, the status, timings and body sizes. After a WebSocket
upgrade, each message gets a `"websocket"` record with its direction, opcode and size.
With `proxy.mode: full` it keeps bodies (up to the `capture` caps) and sends every
record to the collector's private socket in `ipc.socket_dir` instead of the log. When
the collector is not running, those records are dropped and counted
(`captures_dropped_ipc_unavailable`).
`llmfw-setup profile` writes the configuration profile that points Claude at it, and
`llmfw-setup certs` creates the certificates that decryption will use, and
`llmfw-setup trust` trusts the CA in the login Keychain. `llmfw-setup install` does all
of it at once and adds the LaunchAgents (see [Setup](#setup-what-it-changes-on-your-mac)).

Prerequisites (macOS, Apple Clang 15 or newer, C++20):

```sh
brew install cmake ninja boost openssl@3 yaml-cpp protobuf llhttp googletest
# tested with CMake 4.4, Ninja 1.13, Boost 1.92, OpenSSL 3.6, yaml-cpp 0.9, protobuf 36.2, llhttp 9.4, GoogleTest 1.18
```

Build and run the tests:

```sh
cmake -S proxy -B proxy/build -G Ninja -DCMAKE_BUILD_TYPE=Debug -DCMAKE_PREFIX_PATH="$(brew --prefix)"
cmake --build proxy/build
ctest --test-dir proxy/build --output-on-failure
```

`CMAKE_PREFIX_PATH` makes CMake prefer Homebrew's packages. Without it, another
installation on the search path (such as Miniconda's older GoogleTest) can be found
first and fail to link.

With AddressSanitizer and UndefinedBehaviorSanitizer:

```sh
cmake -S proxy -B proxy/build-asan -G Ninja -DCMAKE_BUILD_TYPE=Debug -DLLMFW_SANITIZE=ON -DCMAKE_PREFIX_PATH="$(brew --prefix)"
cmake --build proxy/build-asan
ctest --test-dir proxy/build-asan --output-on-failure
```

With the fuzz targets in `proxy/fuzz/` as well (parsers that read untrusted bytes):

```sh
cmake -S proxy -B proxy/build-fuzz -G Ninja -DCMAKE_BUILD_TYPE=Debug -DLLMFW_SANITIZE=ON -DLLMFW_FUZZ=ON -DCMAKE_PREFIX_PATH="$(brew --prefix)"
cmake --build proxy/build-fuzz
ctest --test-dir proxy/build-fuzz -R '^fuzz\.' --output-on-failure
proxy/build-fuzz/fuzz_websocket_frames -runs=1000000 -seed=7 proxy/fuzz/corpus/fuzz_websocket_frames
```

Apple's clang has no libFuzzer, so each target is linked with a small driver that
replays the seed corpus and then runs `-runs` random mutations of it, seeded by
`-seed` so a crash can be repeated. With Homebrew's LLVM as the compiler
(`-DCMAKE_CXX_COMPILER="$(brew --prefix llvm)/bin/clang++"`), the same targets are
built as coverage-guided libFuzzer binaries and take the same flags.

### The collector

So far the collector receives the proxy's records on its socket, decodes and parses
the HTTP bodies (JSON, SSE, multipart, text, and protobuf without its schema, which
the claude.ai app now uses for conversations), labels their text by source, and runs
the regex PII patterns (the built-ins listed in `detect.pii.builtin` plus any
`detect.pii.custom_patterns`), the injection phrase heuristics, the hidden-content
checks (invisible characters, encoded blobs and CSS/HTML-hidden text) and the exfil
link detector over it, as the config's `collector` and `detect` sections set. It stores each exchange's events (metadata only) and its findings (masked
previews and excerpts, never the matched text) in SQLite at `store.database_path`,
mode 0600, and deletes them after `store.retention_days`. It also counts what it sees:
records by kind, capture-id gaps, the proxy's own drop and error counters, parse
failures, unknown endpoints and schema drift, segments by source, and detections by
subtype. It logs a summary of the counts to stderr every minute and when it stops, and
adds them to daily counters in the same database. The injection classifier is not
built.
It needs JDK 21 (for example `brew install openjdk@21`); the Gradle wrapper downloads
Gradle 9.0.0 on first use.

```sh
cd collector
./gradlew test
./gradlew installDist
build/install/llmfw-collector/bin/llmfw-collector --config ../config/llm-firewall.yaml
```

It creates `ipc.socket_dir` (mode 0700) and listens on `ipc.socket_name` there. Run the
proxy with `proxy.mode: full` and the same config, and the collector logs `proxy <id>
connected`. Stop it with Ctrl-C or SIGTERM: its last line is the summary, for example
`captures processed: decrypted=2 http=2 tunnel=1; coverage since last summary:
CAPTURES_RECEIVED+5`. Exit codes: 2 for a bad command line or config, 3 if the database
or the socket cannot be set up.

### Running the proxy

```sh
proxy/build/llmfw-proxy --config config/llm-firewall.yaml
```

It listens on `127.0.0.1:18443`, logs operational lines (hosts, counts, errors) to
stderr, and appends one JSON line per closed tunnel to
`~/Library/Logs/llm-firewall/phase0-metadata.jsonl` (mode 0600). To try it without
Claude, send a request through it:

```sh
curl -x http://127.0.0.1:18443 https://example.com/
```

Ctrl-C or SIGTERM shuts it down: open tunnels are closed and still logged, and a
counter summary is printed. Exit codes: 0 clean, 1 unexpected error, 2 bad command
line or configuration, 3 the metadata log cannot be opened, 4 the port cannot be bound,
5 `proxy.decrypt` is on and the certificates are missing or invalid.

### Creating the certificates

```sh
proxy/build/llmfw-setup certs --config config/llm-firewall.yaml
```

This creates the local CA and the leaf certificate described in
[Certificate model](#certificate-model), in `certs.dir`
(`~/Library/Application Support/llm-firewall/certs`, mode 0700): `ca.pem` (the CA
certificate only), `leaf.pem`, and `leaf.key` (mode 0600). The CA key is destroyed
before the command exits. It prints the CA's SHA-256 fingerprint. It changes nothing in
the Keychain, so no client trusts the CA yet. The proxy loads these files only when
`proxy.decrypt` is true. If the files exist it refuses (exit 2); `--force` replaces them.

### Trusting the CA

```sh
proxy/build/llmfw-setup trust --config config/llm-firewall.yaml
```

This first checks that `ca.pem` is an llm-firewall CA with the Name Constraints above,
and refuses any other certificate (exit 2), because whoever can write that file could
otherwise get any CA trusted. It then runs Apple's `security add-trusted-cert`, which
adds the CA to the login Keychain and trusts it for SSL in the user trust domain. macOS
asks you to confirm; no `sudo` is needed.
Finally it asks macOS whether the leaf is now trusted for `claude.ai`, and fails
(exit 4) if not. It also lists any older llm-firewall CA still in the Keychain.

`proxy/build/llmfw-setup untrust` removes the trust setting and the certificate of
every llm-firewall CA in the Keychain, with a macOS prompt for each.

### Trying decryption without changing the Keychain

Set `decrypt: true` under `proxy:` in a copy of the config, start the proxy with it, and
let `curl` trust the CA for one request:

```sh
proxy/build/llmfw-proxy --config my-llm-firewall.yaml
curl -x http://127.0.0.1:18443 \
     --cacert "$HOME/Library/Application Support/llm-firewall/certs/ca.pem" \
     https://api.anthropic.com/v1/models
```

`curl -v` shows the issuer `llm-firewall local CA (…)`, the response is the real one
(401 without an API key), and the metadata log gets a `"kind":"http"` record for the
request (`"method":"GET"`, `"path":"/v1/models"`, `"status":401`), then a
`"kind":"decrypted"` record for the connection with the byte counts, ALPN and timings. Hosts outside `scope.decrypt_hosts` are still
blind-tunneled. Do not point Claude at a decrypting proxy until the CA is trusted
([Trusting the CA](#trusting-the-ca)):
Claude would reject the certificate, and the client TLS breaker would then tunnel the
host for `client_tls_breaker_cooldown_ms`.

### Phase 0: route Claude through the proxy

This checks that Claude applies `egressProxyPacUrl`, and which hosts each traffic path
connects to. It needs Claude Desktop 1.44121.1 or later.

1. Write the profile:
   `proxy/build/llmfw-setup profile --config config/llm-firewall.yaml`.
   It goes to `~/Library/Application Support/llm-firewall/llm-firewall-claude-proxy.mobileconfig`
   and sets only `egressProxyPacUrl = http://127.0.0.1:18443/proxy.pac`.
2. Install it: `open` the file, then approve it in System Settings > General > Device
   Management. Check that `/Library/Managed Preferences/$USER/com.anthropic.claudefordesktop.plist`
   now exists.
3. Start the proxy and leave it running:
   `proxy/build/llmfw-proxy --config config/llm-firewall.yaml`
4. Quit Claude (Cmd-Q) and start it normally. Claude reads the setting at launch.
5. Check that it took effect:
   - the proxy's stderr shows `served PAC conn=…`, then `tunnel open … host=claude.ai:443 reason=scoped_no_cert`;
   - `grep -E "egress-proxy|system proxy for Code" ~/Library/Logs/Claude/main.log`
     shows `pinned to PAC script` and `Resolved system proxy for Code sessions: http://127.0.0.1:18443`.
6. Start a Chat, a Code session and a Cowork task. The engine's and the VM's
   connections appear as further tunnels; `~/Library/Logs/Claude/cowork_vm_node.log`
   shows `[VM:start] guest egress pinned to PAC script`.
7. Quit Claude, then stop the proxy (Ctrl-C). The metadata log has one record per tunnel.

To stop routing Claude through the proxy, remove the profile in System Settings >
General > Device Management and restart Claude.
