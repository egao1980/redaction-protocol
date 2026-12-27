(defsystem "redaction-protocol"
  :version "0.1.0"
  :description "Take secrets out of keys and values, texts and URLs before they are logged"
  :author "Nikolai Matiushev"
  :license "MIT"
  :serial t
  :pathname "src"
  :components ((:file "package")
               (:file "keys")
               (:file "text")
               (:file "spaced")
               (:file "xml")
               (:file "redact-text")
               (:file "url")
               (:file "known-secrets"))
  :in-order-to ((test-op (test-op "redaction-protocol/tests"))))

(defsystem "redaction-protocol/tests"
  :depends-on ("redaction-protocol" (:version "rove" "0.15.1") (:version "rove-fixtures" "0.1.2"))
  :pathname "tests"
  :serial t
  :components ((:file "package")
               (:file "keys-test")
               (:file "text-test")
               (:file "url-test")
               (:file "known-secrets-test"))
  :perform (test-op (o c)
             (unless (symbol-call :rove :run c)
               (error "tests failed for ~A" (component-name c)))))
