(in-package #:redaction-protocol)

;;;; One URL, masked for a report or a log.

(defun %scheme-p (string)
  (and (plusp (length string))
       (alpha-char-p (char string 0))
       (every (lambda (c) (or (alphanumericp c) (find c "+-."))) string)))

(defun %host-char-p (char)
  (or (alphanumericp char) (find char "-._~%[]:")))

(defun %redact-query (query shown-parameters out)
  (loop for start = 0 then (1+ end)
        for end = (position #\& query :start start)
        for item = (subseq query start end)
        for equal = (position #\= item)
        do (cond
             ((zerop (length item)))
             ((null equal) (write-string +redacted+ out))
             ((or (= (1+ equal) (length item))
                  (member (subseq item 0 equal) shown-parameters :test #'string=))
              (write-string item out))
             (t (write-string item out :end (1+ equal))
                (write-string +redacted+ out)))
        while end
        do (write-char #\& out)))

(defun %redact-after-host (url start shown-parameters out)
  "Write URL from START, the path: values of the query and the fragment replaced."
  (let* ((fragment (position #\# url :start start))
         (query (position #\? url :start start :end fragment)))
    (write-string url out :start start :end (or query fragment))
    (when query
      (write-char #\? out)
      (%redact-query (subseq url (1+ query) fragment) shown-parameters out))
    (when fragment
      (write-char #\# out)
      (when (< (1+ fragment) (length url))
        (write-string +redacted+ out)))))

(defun %redact-authority (url start shown-parameters out)
  "Write URL from START, the authority, on."
  (let* ((at (position #\@ url :start start :from-end t))
         (host (if at (1+ at) start))
         (host-end (or (position-if (%one-of "/?#") url :start host) (length url)))
         (bracket (and (< host host-end)
                       (char= #\[ (char url host))
                       (position #\] url :start host :end host-end)))
         (port (position #\: url :start (or bracket host) :end host-end)))
    (cond
      ;; the @ ends a password that holds a ? or #, or is part of a query
      ((and at (find-if (%one-of "?#") url :start start :end at))
       (write-string +redacted+ out)
       (return-from %redact-authority))
      (at
       (write-string +redacted+ out)
       (write-char #\@ out)))
    (cond
      ((notevery #'%host-char-p (subseq url host (or port host-end)))
       (write-string +redacted+ out))
      ;; a password, no port: mask it through to the end
      ((and port
            (or (and (null at) (= port host))
                (notevery #'digit-char-p (subseq url (1+ port) host-end))))
       (write-string url out :start host :end (1+ port))
       (write-string +redacted+ out))
      (t
       (write-string url out :start host :end host-end)
       (%redact-after-host url host-end shown-parameters out)))))

(defun redact-url (url &key shown-parameters)
  "URL, a string, with all that may be a secret replaced by +REDACTED+: the user
and password, the value of every query parameter not in SHOWN-PARAMETERS (a list
of names), and the fragment. Scheme, host, port and path stay, so a secret in
the path stays too.

A malformed URL is masked further, never less. The user and password end at the
last @, so a password with an unescaped / is masked whole. A ? or # before the
last @ masks all after the scheme. With no @, a port that is no number is taken
for a password, and the rest goes with it. With no :// only the part before the
first colon stays."
  (check-type url string)
  (let ((slashes (search "://" url))
        (colon (position #\: url)))
    (cond
      ((string= url "") url)
      ((not (and colon (%scheme-p (subseq url 0 colon)))) +redacted+)
      ((not (eql slashes colon))
       (concatenate 'string (subseq url 0 (1+ colon)) +redacted+))
      (t (with-output-to-string (out)
           (write-string url out :end (+ slashes 3))
           (%redact-authority url (+ slashes 3) shown-parameters out))))))
