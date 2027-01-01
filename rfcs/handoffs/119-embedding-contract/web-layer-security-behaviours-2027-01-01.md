# RFC 119, D7: the security behaviours of the web layer

**Listed.** 2027-01-01, on `6a8314bb`. A survey read the files of `crates/sui-id/src/http/`; the architect checked by program that all 218 references exist, and read a sample. **A proposal for the review that RFC 119 requires, and not a decision.**
**Used by.** The [store's interface](../009-sql-backends/store-interface-design-2027-01-01.md), and later the module's RFC.

## What it shows

- **90 behaviours. 86 of them would fail silently:** without them a request still succeeds and looks normal. RFC 119's D4 sends such behaviours into the module.
- **65 are decided in the web layer alone,** and 23 partly there. So a host that used only today's core and store would get almost none of them.
- **The three largest blocks to move:**
  - sign-in through another provider: checking its signed answer, finding the person, creating the session;
  - sign-in through a directory: the lockout, the refusal of an empty password, the session;
  - consent, signing in again on request, and choosing an account. **A host that called only the core's two authorization functions could issue a code without consent.**
- **Two block embedding until a contract answers them:** a consent page that the host draws itself, and who may claim a new installation.

For `0.105.0`, this means that the web layer's direct reads and writes stay necessary until the module exists. They become named queries and protocol functions, and move a second time only from the web layer into the module.

**Not covered:** the test files, the page templates, the scripts in the browser, and the inside of core and store. What a core function does was mostly taken from its name and its callers.

## The list

`h/` stands for `handlers/`. *Becomes* is the proposed outcome by D4: part of the **module**, a duty of the **host**, or **blocks** embedding.
### Routing and middleware
| # | Behaviour | Where in `http/` | Protects | Decided in | Silent if missing | Becomes |
|---|---|---|---|---|---|---|
| 1 | Layer order (cross-site refusal innermost, then error_locale, cookie_prefix, headers, trace, request-id, metrics) | `router.rs:605` | Cookie names are translated before anything reads them | web | yes | module (ship as one layer stack) |
| 2 | Method allowlists: state changes are POST only. Exception: GET `/oauth2/logout` (:94) | `router.rs:31` | GET cannot change state | web | yes | module for mounted routes; host if the host routes |
| 3 | `/metrics` on its own listener unless placed on the main one | `router.rs:15, :593` | Operational data off the public port | web | yes | host |
| 4 | Size of a request body. Registration has its own limit of 64 KiB | `h/dynamic_register.rs:266; dynamic_registration_validation.rs:217` | Memory use | web | yes | module |
| 5 | Trace span logs the path, not the query | `router.rs:659` | Codes and tokens in logs | web | yes | host (the host's own access log is outside the module) |
| 6 | Inbound request id sanitised | `request_id.rs:59` | Log injection | web | yes | module |
| 7 | 405/415/422 as a localised page, or OAuth JSON on 3 endpoints | `error_locale.rs:40; oauth_wire_fallback.rs:20` | Uniform errors, no framework detail | web | no | module |

### Cross-site request defence
| # | Behaviour | Where in `http/` | Protects | Decided in | Silent if missing | Becomes |
|---|---|---|---|---|---|---|
| 8 | Double-submit CSRF token, constant-time, 68 call sites | `handlers.rs:543; csrf.rs:108` | Forged form posts | web | yes | module (typed proof, as `CsrfProof`) |
| 9 | A form post that the browser marks as cross-site is refused, on every POST except 5 OAuth paths | `cross_site_post.rs:40, :32` | Same, independent of tokens | web | yes | module when mounted; host for host forms |
| 10 | Federated MFA adds its own CSRF cookie plus a browser-binding cookie | `h/admin/auth.rs:1012` | Pending sign-in used from another browser | both | yes | module |
| 11 | `_confirmed=1` needed on destructive posts, 19 sites | `handlers.rs:1263` | Skipping the confirm page | web | yes | host (UI rule); the step-up rows carry the security |

### Cookies
| # | Behaviour | Where in `http/` | Protects | Decided in | Silent if missing | Becomes |
|---|---|---|---|---|---|---|
| 12 | Session cookie: HttpOnly, Lax, Path=/, Secure by config, no Max-Age | `handlers.rs:112` | Session theft | web | yes | module emits the full cookie value |
| 13 | Short-lived cookies: pending MFA, its `next`, WebAuthn, step-up, nickname | `handlers.rs:67, :133, :154; h/me_security/passkey.rs:193` | Ceremony state | web | yes | module |
| 14 | Federated MFA cookies (3) and the browser-binding cookie | `h/federation.rs:128, :140, :152` | Sign-in bound to one browser | web | yes | module |
| 15 | `__Host-` prefixing when secure; plain `sui_id_*` names are dropped on input | `cookie_prefix.rs:56, :72, :108` | Cookie tossing from a sibling domain | web | yes | module |
| 16 | Every callback exit clears attempt cookies, forced by the `Terminal` return type | `h/federation.rs:232, :255` | Reuse of leftover state | web | yes | module |

### Who the caller is
| # | Behaviour | Where in `http/` | Protects | Decided in | Silent if missing | Becomes |
|---|---|---|---|---|---|---|
| 17 | Session resolution in `CurrentUser` / `SessionContext`; also the idle clock | `handlers.rs:185, :225` | Ended sessions, idle limit | core or store | yes | module |
| 18 | Admin gate: role, disabled, deleted | `handlers.rs:261, :271` | Console access | web | yes | module |
| 19 | Admin must hold a second factor | `handlers.rs:275-283` | One-factor admins | both | yes | module |
| 20 | Auditor is read-only, 24 sites (example) | `handlers.rs:313; h/admin/users.rs:595` | Read role reaching write pages | web | yes | module (typed actor already exists) |
| 21 | Old session id is passed to every sign-in (5 callers) | `handlers.rs:106` | Session fixation (H1) | both | yes | module (`RequestContext.session`) |
| 22 | Ownership check before revoking a session; unknown and not-owned answer the same | `h/me_security/sessions.rs:45` | Ending others' sessions, id probing | web | yes | module |
| 23 | Email-link ownership: token must belong to the signed-in user (2 handlers) | `h/verify_email.rs:113; h/confirm_email_change.rs:114` | A stolen link used by another account | web | yes | module |

### Client address and rate limits
| # | Behaviour | Where in `http/` | Protects | Decided in | Silent if missing | Becomes |
|---|---|---|---|---|---|---|
| 24 | `X-Forwarded-For` only from trusted peers, rightmost-untrusted walk | `handlers.rs:405, :436` | Spoofed address | web | yes | module owns the algorithm, host supplies the peer |
| 25 | What is used when the connection has no peer address | `handlers.rs:418` | (fallback) | web | yes | module: a host must state its address policy |
| 26 | Per-address limits, 17 call sites: login 10/min, MFA and WebAuthn, token 60, setup 20, forgot 5, mail 5, step-up 10, introspect/revoke 300, register 10 | `handlers.rs:562` | Guessing, mail flooding, Argon2 load | web | yes | module |
| 27 | Second bucket per claimed client id | `handlers.rs:599; h/oauth_token.rs:204` | Cost per client, before hashing | web | yes | module |
| 28 | 429 with Retry-After; OAuth error form on OAuth routes | `handlers.rs:618` | Correct client back-off | web | no | module returns data, host maps |

### Sign-in, lockout, enumeration, timing
| # | Behaviour | Where in `http/` | Protects | Decided in | Silent if missing | Becomes |
|---|---|---|---|---|---|---|
| 29 | One answer for every sign-in failure; real cause only logged | `h/admin/auth.rs:711` | Account enumeration | web | yes | module (single `Refused`) |
| 30 | Console destination decided before the sign-in writes | `h/admin/auth.rs:605, :656` | Session for someone refused the console | both | yes | module |
| 31 | Source order: a local user never falls through to LDAP | `h/admin/auth.rs:270, :310` | Directory entry taking a local name | web | yes | module |
| 32 | Empty password refused before the LDAP bind | `h/admin/auth.rs:316; `directory_sign_in`:403` | Unauthenticated bind accepted as sign-in | web | yes | module |
| 33 | Directory user pinned to its stable id | `h/admin/auth.rs:420, :439` | Reused directory name taking an account | web | yes | module |
| 34 | Directory gate (disabled, deleted, locked, federated) and failure counting | `h/admin/auth.rs:361` | Lockout on the directory path | web | yes | module |
| 35 | Directory session row is built here, with or without MFA pending | `h/admin/auth.rs:480, :519, :535` | Skipping the local second factor | web | yes | module |
| 36 | MFA code and passkey completion: uniform refusal, failures count to lockout | `h/admin/auth.rs:834, :1119, :1204; h/admin/webauthn.rs:74, :97, :163` | Second-factor guessing | both | yes | module |
| 37 | Forgot password only enqueues; same page always | `h/forgot_password.rs:87, :117, :129` | Enumeration by content and time | web | yes | module (host must not add timing: H7) |
| 38 | Email verification: state, expiry and address-changed checks; GET never consumes | `h/verify_email.rs:79, :107, :123` | Mail scanners, stale links | both | yes | module |
| 39 | Address-change confirmation, plus notice to the old address | `h/confirm_email_change.rs:76, :108, :127` | Recovery-address takeover | both | yes | module |
| 40 | Reset page: unknown, used and expired look alike; token only in the fragment, query form refused | `h/forgot_password.rs:155, :287` | Token state, token in logs | web | yes | module, plus host for link format |
| 41 | Error mapping hides internals; unauthenticated redirects to login; 401 carries WWW-Authenticate | `errors.rs:192, :260, :354` | Leaks through messages | web | yes | module exposes only safe variants |
| 42 | Length floor and breach check on setup, change, reset | `handlers.rs:1283; h/setup.rs:250; h/me_security/password.rs:109; h/forgot_password.rs:214` | Weak passwords | both | yes | module |
| 43 | Password change: keeps this session, optionally ends others, sends a notice | `h/me_security/password.rs:52, :96, :195` | Unnoticed takeover | both | yes | module |

### Step-up
| # | Behaviour | Where in `http/` | Protects | Decided in | Silent if missing | Becomes |
|---|---|---|---|---|---|---|
| 44 | Freshness gate, 53 sites | `handlers.rs:1058` | Stolen or unattended session | both | yes | module |
| 45 | Lapse found inside the transaction becomes a redirect, 20 sites | `handlers.rs:1117` | Race between gate and write | both | no | module |
| 46 | First-factor proof with failure count; session ends at the limit | `handlers.rs:1153, :1198` | Password guessing from a live session | both | yes | module |
| 47 | Directory rebind as proof | `handlers.rs:1229` | Same, LDAP users | web | yes | module |
| 48 | Code and passkey step-up | `h/step_up.rs:287, :530, :586` | Second-factor proof | both | yes | module |
| 49 | Return target is a closed enum | `handlers.rs:894` | Open redirect | web | yes | module |
| 50 | Federated step-up: same session, user and upstream identity, and fresh | `h/federation.rs:940, :445, :471, :487, :520` | Another person's upstream login accepted | web | yes | module |
| 51 | Settings changes split into strengthen (direct) and weaken (confirm + step-up), 5 settings | `h/settings.rs:231, :389, :634, :796, :1125` | Quiet weakening of policy | both | yes | module |
| 52 | Range checks on those settings | `h/settings.rs:221, :379` | Lock-out or unlimited values | web | yes | module |

### OIDC provider endpoints
| # | Behaviour | Where in `http/` | Protects | Decided in | Silent if missing | Becomes |
|---|---|---|---|---|---|---|
| 53 | Client and redirect URI checked first; failure is a page, never a redirect | `h/oidc.rs:139-155` | Open redirect, code theft | both | yes | module |
| 54 | `request`, `request_uri` and `claims` refused | `h/oidc.rs:158, :168, :178` | Ignored parameters | web | yes | module |
| 55 | `prompt`, `max_age` and re-authentication, with a sealed marker | `h/oidc.rs:188, :215, :269, :307; reauth_state.rs:105` | Stale sign-in reported as fresh | web | yes | module |
| 56 | `id_token_hint` checked and compared to the session user | `h/oidc.rs:231, :374` | Silent sign-in as another person | web | yes | module |
| 57 | Account choice, sealed and session-bound | `h/oidc.rs:417, :1739; select_account_state.rs:148` | Unintended account | web | yes | module |
| 58 | Consent decision | `h/oidc.rs:492-518` | Code issued without consent | web | yes | module |
| 59 | Consent post: HMAC state bound to session, 300 s; client rechecked | `h/oidc.rs:1551, :1590; consent_state.rs:132` | Forged or swapped grant | both | yes | module |
| 60 | Two client secrets in one token request refused; channel recorded | `h/oidc.rs:848, :856` | Ambiguous client authentication | both | yes | module |
| 61 | Userinfo: revoked token and disabled user refused | `h/oidc.rs:1067, :1077` | Use after revocation | web | yes | module |
| 62 | Userinfo claims gated by scope | `h/oidc.rs:1088,:1103` | Over-disclosure | web | yes | module |
| 63 | RP logout: hint audience and subject must match, else ask | `h/oidc.rs:1199, :1237, :1292, :1447` | Forced logout through a GET | both | yes | module |
| 64 | Introspect/revoke client authentication, equalised with a dummy hash | `h/oauth_token.rs:95, :158` | Client-id enumeration | core or store | yes | module (already in core) |
| 65 | CORS: public read on metadata and userinfo; token and register only for registered origins | `cors.rs:35, :55, :99` | Script access to tokens | web | yes | module computes, host may carry |
| 66 | Registration token precheck before hashing; request envelope and metadata rules | `h/dynamic_register.rs:310, :330, :359; dynamic_registration_validation.rs:217, :551, :907` | Hash load; bad redirect URIs and scopes | web | yes | module |
| 67 | New client starts disabled, with first-time consent | `h/dynamic_register.rs:601, :613, :640` | Self-service clients live at once | web | yes | module |
| 68 | Error text does not echo submitted values | `h/dynamic_register.rs:188` | Reflection | web | yes | module |
| 69 | Cross-origin hop after a form uses a "continue" page | `continue_or_redirect.rs:40` | Keeps CSP form-action strict | web | no | host |
| 70 | Same-site check on every `next` | `same_site_return_path.rs:34; error_locale.rs:69` | Open redirect | web | yes | module |

### Federation as relying party
| # | Behaviour | Where in `http/` | Protects | Decided in | Silent if missing | Becomes |
|---|---|---|---|---|---|---|
| 71 | Start: enabled check; fresh state, nonce, PKCE and browser binding; hashes stored | `h/federation.rs:644, :762, :771, :829` | Login CSRF, code injection | web | yes | module |
| 72 | Callback claims the attempt once, bound to browser and config version | `h/federation.rs:1170, :1254` | Replay, config swap | both | yes | module |
| 73 | Discovery validation: exact issuer, https, allowed origins, S256, `iss` support | `discovery.rs:343, :473` | Redirection to a hostile endpoint | web | yes | module |
| 74 | Bounded upstream reads, depth, repeated members | `response_bounds.rs:214, :237; json_shape.rs:46` | Memory, parser confusion | web | yes | module |
| 75 | ID token: strict header, algorithm allowlist, key selection, signature, exp/nbf | `id_token.rs:175, :504; jwks.rs:276` | Forged identity | web | yes | module |
| 76 | Claims: iss, sub, aud, azp, nonce, iat, optional claims | `identity_claims.rs:203; nonce_claim.rs:130; time_claims.rs:93; optional_claims.rs:420` | Token from another client or attempt | web | yes | module |
| 77 | Token-endpoint method, config drift and stored policy rechecked | `h/federation.rs:1488, :1659, :1701` | Provider changed mid-flow | web | yes | module |
| 78 | Identity resolution: no linking by email; collision or unverified address refused | `identity_resolution.rs:66` | Account takeover by email | web | yes | module |
| 79 | First-time provisioning; how a username is derived; collisions | `h/federation.rs:2010, :2169, :2191; federation_identity.rs:23, :57` | Shadow account taking a name | both | yes | module |
| 80 | Existing user: disabled check, MFA state fails closed, MFA pending or session | `h/federation.rs:2266, :2294, :2335, :2382, :2499` | Federation bypassing local MFA | web | yes | module |
| 81 | Upstream freshness proved before use | `h/federation.rs:282, :1914` | Old upstream session counted as new | web | yes | module |
| 82 | Provider enable needs a live preflight (version, digest, 10-minute evidence) | `federation_preflight.rs:320, :661` | Enabling a broken or swapped provider | both | yes | module |
| 83 | Coarse error shown, exact cause only in audit and log | `h/federation.rs:2726; federation_attempt_terminalize.rs:316` | Probing the flow | web | yes | module |

### Headers and caching
| # | Behaviour | Where in `http/` | Protects | Decided in | Silent if missing | Becomes |
|---|---|---|---|---|---|---|
| 84 | CSP (no framing, form-action self), XFO, nosniff, Referrer, Permissions; HSTS when secure | `security_headers.rs:112, :66, :96` | Clickjacking of consent and step-up, injection | web | yes | module when mounted; **blocks** for host-drawn consent unless the contract states it |
| 85 | `no-store`: 9 route layers (router.rs:60-527) plus token, userinfo, logout, OAuth errors, recovery link, continue page; JWKS public max-age | `h/oidc.rs:991, :1120; errors.rs:231; h/admin/users.rs:899` | Secrets left in caches | web | yes | module when mounted, else host per returned secret |

### Audit, setup, administration
| # | Behaviour | Where in `http/` | Protects | Decided in | Silent if missing | Becomes |
|---|---|---|---|---|---|---|
| 86 | Audit events written only by handlers: introspection, revocation, upstream failure, second factor required, 31 federation refusals | `h/oauth_token.rs:134, :185; h/federation.rs:705, :2474; federation_attempt_terminalize.rs:316` | Evidence | web | yes | module |
| 87 | Setup: token checked before the form; closed after initialisation; breach check; sign-in afterwards | `h/setup.rs:167, :187, :209, :330` | Claiming a new server | both | yes | **blocks** until the setup decision is made (README gap); then module |
| 88 | Administration rules in the handler: last-admin check, directory users not renamable, own-email change diverted, no secret rotation for public clients, configured provider not deletable | `h/admin/users.rs:911, :1137, :1351; h/admin/clients.rs:172; federation_provider_admin.rs:99` | Lock-out, inconsistent accounts | both | yes | module |
| 89 | Who may read `/metrics`: a reading role, or a bearer token compared in constant time | `h/metrics.rs:35, :121, :146` | Operational data | web | yes | host (host has its own metrics) |
| 90 | Audit CSV neutralises formulas; SMTP password never shown back | `h/admin/audit.rs:181; h/settings.rs:1501` | Spreadsheet injection, secret exposure | web | yes | module for export; host if the host renders rows |
