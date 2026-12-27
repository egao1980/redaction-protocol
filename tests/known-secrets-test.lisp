(in-package #:redaction-protocol/tests)

(defparameter +key+ "sk-ant-\"a/b+c%41\\d&9é"
  "A secret with every character that some encoding escapes.")

(deftest-parametrize known-secrets
    ((text secrets expected)
     ("key sk-ant-api03-SECRET bad" "sk-ant-api03-SECRET" "key [REDACTED] bad")
     ("sk-ant-api03-SECRET" '("sk-ant-api03-SECRET") "[REDACTED]")
     ("a hunter2hunter2 b topsecret1" '("hunter2hunter2" "topsecret1")
      "a [REDACTED] b [REDACTED]")
     ;; cut at the end, at the beginning, on both sides
     ("Incorrect API key provided: sk-ant-a***" "sk-ant-api03-SECRET"
      "Incorrect API key provided: [REDACTED]***")
     ("...i03-SECRET" "sk-ant-api03-SECRET" "...[REDACTED]")
     ("..ant-api03.." "sk-ant-api03-SECRET" "..[REDACTED]..")
     ("sk-ant-" "sk-ant-api03-SECRET" "sk-ant-")
     ;; short ones stand alone
     ("key abc, abcd xabc abc" "abc" "key [REDACTED], abcd xabc [REDACTED]")
     ("nothing" '() "nothing")
     ("nothing" '(nil "") "nothing")
     ("" "sk-ant-api03-SECRET" "")
     (nil "sk-ant-api03-SECRET" nil))
  (ok (equal expected (redact-known-secrets text secrets))))

(deftest-parametrize known-secrets-escaped
    ((text)
     ("sk-ant-\"a/b+c%41\\d&9é")
     ;; JSON, also with \/ and \u, and JSON in JSON
     ("sk-ant-\\\"a/b+c%41\\\\d&9é")
     ("sk-ant-\\u0022a\\/b\\u002Bc%41\\u005cd\\u00269\\u00e9")
     ("sk-ant-\\\\\\\"a/b+c%41\\\\\\\\d&9\\\\u00e9")
     ;; percent-encoding once and twice
     ("sk-ant-%22a%2Fb%2Bc%2541%5Cd%269%C3%A9")
     ("sk%2Dant%2D%22a%2fb%2bc%2541%5cd%269%c3%a9")
     ("sk-ant-%2522a%252Fb%252Bc%252541%255Cd%25269%25C3%25A9")
     ;; XML
     ("sk-ant-&quot;a/b+c%41\\d&amp;9é")
     ("sk-ant-&#34;a/b+c%41\\d&#x26;9&#233;"))
  (ok (equal "<[REDACTED]>" (redact-known-secrets (format nil "<~a>" text) (list +key+)))))

(deftest known-secret-over-lines
  (let ((pem (format nil "-----BEGIN KEY-----~%MIIB~%-----END KEY-----")))
    (ok (equal "{\"key\": \"[REDACTED]\"}"
               (redact-known-secrets
                "{\"key\": \"-----BEGIN KEY-----\\nMIIB\\n-----END KEY-----\"}" pem)))))

(deftest known-secret-above-the-bmp
  (let ((secret (concatenate 'string "pass" (string (code-char #x263A)) "word")))
    (ok (equal "[REDACTED]" (redact-known-secrets "pass%E2%98%BAword" secret)))
    (ok (equal "[REDACTED]" (redact-known-secrets "pass\\u263aword" secret))))
  #-abcl
  (let ((secret (concatenate 'string "pass" (string (code-char #x1F600)) "word")))
    (ok (equal "[REDACTED]" (redact-known-secrets "pass%F0%9F%98%80word" secret)))
    (ok (equal "[REDACTED]" (redact-known-secrets "pass\\ud83d\\ude00word" secret)))))

(deftest known-secrets-malformed-escapes
  (dolist (text '("%" "%4" "%zz" "%C3" "%C3%" "\\" "\\u12" "&" "&;" "&#;" "&#x;" "&#xzz;"
                  "&#99999999;" "&nbsp;" "%F0%9F"))
    (testing text
      (ok (equal text (redact-known-secrets text '("sk-ant-api03-SECRET")))))))

(deftest known-secrets-is-linear
  (dolist (unit '("a" "\\" "%" "%25" "&" "sk-ant-"))
    (let ((text (with-output-to-string (out)
                  (loop repeat (floor 100000 (length unit)) do (write-string unit out))))
          (start (get-internal-real-time)))
      (redact-known-secrets text '("sk-ant-api03-SECRET" "abc"))
      (ok (< (- (get-internal-real-time) start) (* 10 internal-time-units-per-second)) unit))))
