# redaction-protocol

Takes secrets out of what is logged, stored or shown. One small library for [cl-stack](https://github.com/egao1980/cl-stack), with no dependencies.

When a rule cannot tell, it redacts.

```lisp
(asdf:load-system "redaction-protocol")   ; package redaction-protocol, nickname stack-redaction

(stack-redaction:secret-key-p "accessToken")        ; => T
(stack-redaction:secret-key-p :max-tokens)          ; => NIL

(stack-redaction:redact-text "login: user=bob password=p1")
;; => "login: user=bob password=[REDACTED]"

(stack-redaction:redact-url "redis://bob:p1@db:6379/0?password=p2")
;; => "redis://[REDACTED]@db:6379/0?password=[REDACTED]"

(stack-redaction:redact-known-secrets "bad key sk-live-12***" "sk-live-1234567890")
;; => "bad key [REDACTED]***"
```

| Name | What it does |
|---|---|
| `secret-key-p key &key patterns value` | does the key name a secret? |
| `redact-text text &key patterns` | finds secrets in a string by what stands next to them |
| `redact-url url &key shown-parameters` | masks one URL |
| `redact-known-secrets text secrets` | masks secrets you know, whole, cut or escaped |
| `*secret-key-patterns*` | the default patterns |
| `+redacted+` | `"[REDACTED]"`, what stands in place of a secret |

## Keys

- Patterns: `password`, `passwd`, `passphrase`, `secret`, `authorization`, `api-key`, `private-key`, `token`, `cookie`, `set-cookie`, `credential`.
- Any case, with `-`, `_`, `.` or camelCase: `X-Api-Key`, `DB_PASSWORD`, `clientSecret`, `apikey`.
- `tokens` can be a count (`input_tokens`) or hold tokens (`refresh_tokens`). Pass `:value` and only numbers are taken for a count.

## Texts

`redact-text` finds the value of a secret key in:

- JSON, also inside a JSON string; `key=value`; `Key: value` lines; YAML over several lines
- command lines: `--password p1`, `["--password", "p1"]`, `-u bob:p1`
- printed Lisp: `(:password "p1")`, `((:password . "p1"))`
- XML and HTML: `<password>p1</password>`, `<add key="password" value="p1"/>`
- encoded pairs: `next=password%3Dp1`

It also finds the password in `scheme://user:password@host`, and what follows `Bearer` and `Basic`.

When the end of a value is not clear, more goes: `password=a,b` to the end of the line, an XML element that is never closed to the end of the text.

Not found: a secret with nothing next to it that says so (`login failed for p1`), `-pSECRET` as one word, XML that is itself escaped (`&lt;password&gt;`), Base64.

## URLs

- Gone: user and password, the values of query parameters, the fragment. `:shown-parameters '("db")` keeps some.
- Kept: scheme, host, port, path. A secret in the path (webhook URLs) stays, so do not log those.
- A malformed URL is masked further, never less.

## Known secrets

- 8 or more characters of the secret in a row are masked, so a cut key goes too. A shorter part stays.
- Also when escaped: JSON, `%XX`, form encoding, XML entities, one inside the other.
- A secret under 8 characters is masked where it stands alone as a word.

This is alpha software. It lowers the risk; it is no proof that a text holds no secret.
