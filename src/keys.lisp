(in-package #:redaction-protocol)

;;;; Does a key name a secret?

(defparameter +redacted+ "[REDACTED]"
  "What stands in place of a secret.")

(defparameter *secret-key-patterns*
  '("password" "passwd" "passphrase" "secret" "authorization" "api-key" "private-key"
    "token" "cookie" "set-cookie" "credential")
  "The default patterns of SECRET-KEY-P and REDACT-TEXT.")

(defun %key-string (key)
  (cond
    ((stringp key) key)
    ((null key) "")
    ((symbolp key) (string-downcase (symbol-name key)))
    (t (princ-to-string key))))

(defun %split-camel (string)
  "STRING with a - before each upper-case letter that follows a lower-case
letter or digit: apiKey → api-Key."
  (with-output-to-string (o)
    (loop for prev = nil then c
          for c across string
          do (when (and prev (upper-case-p c)
                        (or (lower-case-p prev) (digit-char-p prev)))
               (write-char #\- o))
             (write-char c o))))

(defun %normal-key (key)
  "KEY as a lower-case string, camelCase split by -."
  (string-downcase (%split-camel (%key-string key))))

(defun %key-segments (normal-key)
  (loop for start = 0 then (1+ pos)
        for pos = (position-if (lambda (c) (find c ".-_ ")) normal-key :start start)
        collect (subseq normal-key start pos)
        while pos))

(defun %digits-p (string)
  (and (plusp (length string))
       (every #'digit-char-p string)))

(defun %count-value-p (value)
  "True when VALUE can be a count, or counts by name: no text in it."
  (typecase value
    ((or number symbol) t)
    (string (%digits-p value))
    (cons (loop for rest = value then (cdr rest)
                while (consp rest)
                always (%count-value-p (car rest))
                finally (return (%count-value-p rest))))
    (vector (every #'%count-value-p value))
    (hash-table (loop for v being the hash-values of value always (%count-value-p v)))))

(defun %tokens-key-p (key patterns)
  "True for refresh_tokens and max_tokens: tokens, or a count of them."
  (and (member "token" patterns :test #'string-equal)
       (let ((segment (first (last (%key-segments (%normal-key key))))))
         (and (>= (length segment) 6)
              (string= "tokens" segment :start2 (- (length segment) 6))))))

(defun secret-key-p (key &key (patterns *secret-key-patterns*) (value nil value-p))
  "True when KEY, a string or a symbol, names a secret: password, X-Api-Key,
:db-password, accessToken.

PATTERNS are lower-case words. One matches anywhere in a key, in any case, with
camelCase split at word starts; a pattern of two words also matches them written
as one: apikey, APIKEY. token matches at the end of a word only. NIL: no key is
secret.

A key that ends in tokens is a count (input_tokens) or holds tokens
(refresh_tokens). Without VALUE it is not secret. With VALUE it is, unless VALUE
is made of numbers."
  (let* ((raw (%normal-key key))
         (dashed (substitute-if #\- (lambda (c) (find c "_ ")) raw))
         (joined (remove-if (lambda (c) (find c ".-_ ")) raw))
         (segments (%key-segments raw)))
    (flet ((token-p (segment)
             ;; accesstoken too
             (let ((start (- (length segment) (length "token"))))
               (and (>= start 0) (string= "token" segment :start2 start)))))
      (and (or (some (lambda (pattern)
                       (let ((p (string-downcase (substitute #\- #\_ pattern))))
                         (cond
                           ((string= p "token")
                            (some #'token-p segments))
                           ((string= p "api-key")
                            (or (search "apikey" joined)
                                (and (member "api" segments :test #'string=)
                                     (member "key" segments :test #'string=))))
                           (t
                            (or (search p dashed)
                                (and (find #\- p) (search (remove #\- p) joined)))))))
                     patterns)
               (and value-p
                    (%tokens-key-p key patterns)
                    (not (%count-value-p value))))
           t))))
