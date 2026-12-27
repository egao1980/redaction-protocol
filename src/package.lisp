(defpackage #:redaction-protocol
  (:nicknames #:stack-redaction)
  (:use #:cl)
  (:documentation "Takes secrets out of what is logged, stored or shown.

SECRET-KEY-P says whether a key names a secret. REDACT-TEXT searches a string
for the values of such keys. REDACT-URL masks a URL. REDACT-KNOWN-SECRETS masks
secrets the caller knows. When a rule is in doubt, more is redacted.")
  (:export
   #:+redacted+
   #:*secret-key-patterns*
   #:secret-key-p
   #:redact-text
   #:redact-url
   #:redact-known-secrets))
