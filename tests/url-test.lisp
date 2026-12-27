(in-package #:redaction-protocol/tests)

(deftest-parametrize redact-urls
    ((url expected)
     ("redis://localhost:6379/0" "redis://localhost:6379/0")
     ("redis://bob:p1@localhost:6379/0" "redis://[REDACTED]@localhost:6379/0")
     ("redis://:p1@localhost" "redis://[REDACTED]@localhost")
     ("https://ghp_1@github.com/x" "https://[REDACTED]@github.com/x")
     ("https://user:p1@proxy.corp:8443" "https://[REDACTED]@proxy.corp:8443")
     ("amqp://u:p/1@h/vhost" "amqp://[REDACTED]@h/vhost")
     ("amqp://u:p@1#x@h/" "amqp://[REDACTED]")
     ("https://h/?user=bob@x.org" "https://[REDACTED]")
     ("redis://u:p1@[::1]:6379/0" "redis://[REDACTED]@[::1]:6379/0")
     ("redis://[::1]:6379" "redis://[::1]:6379")
     ;; no @: the port is the password
     ("redis://:p1" "redis://:[REDACTED]")
     ("redis://:123" "redis://:[REDACTED]")
     ("postgres://bob:p/1?x=2" "postgres://bob:[REDACTED]")
     ("redis:/:p1" "redis:[REDACTED]")
     ("proxy.corp:3128" "proxy.corp:[REDACTED]")
     ;; the query and the fragment
     ("redis://h?password=p1&db=2" "redis://h?password=[REDACTED]&db=[REDACTED]")
     ("https://h/a?p1" "https://h/a?[REDACTED]")
     ("https://h/a?x=&y=p1#p2" "https://h/a?x=&y=[REDACTED]#[REDACTED]")
     ("https://h/#access_token=p1" "https://h/#[REDACTED]")
     ;; no URL
     ("p1" "[REDACTED]")
     ("bob p1://h" "[REDACTED]")
     ("https://h p1/x" "https://[REDACTED]")
     ("" ""))
  (ok (equal expected (redact-url url)))
  (ok (equal expected (redact-url (redact-url url))) "twice is once"))

(deftest redact-url-shown-parameters
  (ok (equal "redis://h?db=2&password=[REDACTED]"
             (redact-url "redis://h?db=2&password=p1" :shown-parameters '("db")))))

;; a password with any character in it, escaped or not, never stays
(deftest redact-url-leaves-no-password
  (let ((leaks '()))
    (dolist (character (coerce "/?#@:&=%+[]\\\" ;,.'<>" 'list))
      (dolist (form '("s://u:~a@h" "s://:~a@h:1/p" "s://~a@h" "s://:~a" "s://u:~a"
                      "s://h?k=~a" "s://h/p?~a" "s://h#~a" "s:~a" "s://u:~a@[::1]:1"))
        (let* ((url (format nil form (format nil "S1~aS2" character)))
               (redacted (redact-url url)))
          (when (or (search "S1" redacted) (search "S2" redacted))
            (push url leaks)))))
    ;; these are well-formed: S2 is the host, S1 the name of a parameter
    (ok (equal '("s://:S1@S2" "s://u:S1@S2" "s://h/p?S1=S2") (nreverse leaks)))))
