(in-package #:redaction-protocol)

(defun %pair-value (text key key-end separator patterns)
  "The value after a secret key and the : or = at SEPARATOR."
  (multiple-value-bind (start style) (%text-value-start text key-end separator)
    (when (< start (length text))
      (let ((secret (%text-secret-key-p text key key-end separator patterns)))
        (when (or secret
                  (and (%text-tokens-key-p text key key-end style patterns)
                       (not (%one-count-p text start))))
          (multiple-value-bind (end replacement) (%text-value-end text start style key)
            (when (and (< start end)
                       (or secret (not (%count-text-p text start end))))
              (values start end replacement))))))))

(defmacro %first-secret (&rest calls)
  "The values of the first of CALLS that finds a secret."
  (if (rest calls)
      `(multiple-value-bind (start end replacement) ,(first calls)
         (if start
             (values start end replacement)
             (%first-secret ,@(rest calls))))
      (first calls)))

(defun %text-secret (text key key-end patterns)
  "The secret that the word KEY to KEY-END announces: START, END and what to
write in its place, or NIL."
  (let ((separator (%text-separator text key-end)))
    (%first-secret (%encoded-value text key key-end patterns)
                   (%user-flag-value text key key-end)
                   (and separator (%pair-value text key key-end separator patterns))
                   (%spaced-value text key key-end patterns)
                   (%credentials-value text key key-end))))

(defun %redact-values (text patterns)
  (with-output-to-string (out)
    (loop with pos = 0
          for key = (position-if #'%text-key-char-p text :start pos)
          while key
          do (let ((key-end (or (position-if-not #'%text-key-char-p text :start key)
                                (length text))))
               (multiple-value-bind (start end replacement)
                   (%text-secret text key key-end patterns)
                 (write-string text out :start pos :end (or start key-end))
                 (when start (write-string replacement out))
                 (setf pos (or end key-end))))
          finally (write-string text out :start pos))))

(defun redact-text (text &key (patterns *secret-key-patterns*))
  "TEXT with the secrets in it replaced by +REDACTED+. Found are

 - the value of a key that SECRET-KEY-P accepts under PATTERNS: JSON members,
   key=value, \"Key: value\" lines and YAML over several lines, --key value,
   printed plists and alists, XML elements and attributes, and pairs that are
   percent-encoded inside another value;
 - the password in a URL, scheme://user:password@host;
 - the password in -u user:password;
 - what follows Bearer and Basic.

When the end of a value is in doubt, more is replaced. A secret with nothing
next to it that says so is not found: see REDACT-KNOWN-SECRETS. With NIL for
PATTERNS, TEXT is returned as it is."
  (check-type text string)
  (if patterns
      (%redact-values (%redact-xml (%redact-url-passwords text) patterns) patterns)
      text))
