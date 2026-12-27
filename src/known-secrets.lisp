(in-package #:redaction-protocol)

;;;; Secrets the caller knows, whole or in part, also escaped. A text is compared
;;;; as it is and once more with its escapes undone, as UTF-16 codes: a LAYER has
;;;; the codes and, for each, where it begins and ends in the text.

(defparameter *shortest-part* 8
  "This many characters of a known secret in a row are taken for a part of it.")

(defun %codes ()
  (make-array 64 :adjustable t :fill-pointer 0))

(defstruct (layer (:constructor %make-layer ()))
  (codes (%codes))
  (starts (%codes))
  (ends (%codes)))

(defun %push-code (layer code start end)
  "Add CODE, as two surrogates when it is above #xFFFF."
  (flet ((add (code)
           (vector-push-extend code (layer-codes layer))
           (vector-push-extend start (layer-starts layer))
           (vector-push-extend end (layer-ends layer))))
    (cond ((> code #xFFFF)
           (add (+ #xD800 (ash (- code #x10000) -10)))
           (add (+ #xDC00 (logand (- code #x10000) #x3FF))))
          (t (add code)))))

(defun %raw-layer (text)
  (let ((layer (%make-layer)))
    (dotimes (i (length text) layer)
      (%push-code layer (char-code (char text i)) i (1+ i)))))

;;; Escapes. Each function returns the CODE and the END of what is escaped at POS,
;;; or NIL.

(defun %code-at (codes pos)
  (and (< pos (length codes)) (aref codes pos)))

(defun %code-char-p (code char)
  (eql code (char-code char)))

(defun %hex-at (codes start count)
  "The number that COUNT hex digits at START write, or NIL."
  (and (<= (+ start count) (length codes))
       (loop with number = 0
             for i from start below (+ start count)
             for code = (aref codes i)
             for digit = (and (< code 128) (digit-char-p (code-char code) 16))
             do (if digit
                    (setf number (+ (* 16 number) digit))
                    (return nil))
             finally (return number))))

(defun %percent-at (codes pos)
  "%2F, and the 2 to 4 of them that write one UTF-8 character."
  (flet ((octet (pos)
           (and (%code-char-p (%code-at codes pos) #\%) (%hex-at codes (1+ pos) 2))))
    (let ((first (octet pos)))
      (when first
        (let* ((more (cond ((<= #xC2 first #xDF) 1)
                           ((<= #xE0 first #xEF) 2)
                           ((<= #xF0 first #xF4) 3)
                           (t 0)))
               (rest (loop for i from 1 to more collect (octet (+ pos (* 3 i))))))
          (if (every (lambda (octet) (and octet (<= #x80 octet #xBF))) rest)
              (values (reduce (lambda (code octet) (+ (ash code 6) (logand octet #x3F))) rest
                              :initial-value (if rest (logand first (ash #x3F (- more))) first))
                      (+ pos (* 3 (1+ more))))
              (values first (+ pos 3))))))))

(defun %entity-code (name)
  "The character that &NAME; stands for, or NIL."
  (let ((hex (and (> (length name) 2) (string-equal "#x" name :end2 2))))
    (if (char= (char name 0) #\#)
        (parse-integer name :start (min (length name) (if hex 2 1)) :radix (if hex 16 10)
                            :junk-allowed t)
        (cdr (assoc name '(("amp" . 38) ("lt" . 60) ("gt" . 62) ("quot" . 34) ("apos" . 39))
                    :test #'string=)))))

(defun %entity-at (codes pos)
  "&quot; or &#34;."
  (let ((end (position (char-code #\;) codes
                       :start pos :end (min (length codes) (+ pos 12)))))
    (when (and end
               (> end (1+ pos))
               (every (lambda (code) (< 32 code 127)) (subseq codes pos end)))
      (let ((code (%entity-code (map 'string #'code-char (subseq codes (1+ pos) end)))))
        (when (and code (<= 0 code #x10FFFF))
          (values code (1+ end)))))))

(defun %backslash-at (codes pos)
  "\\\" or \\u0022 with any number of backslashes. At the end no CODE."
  (let* ((next (position (char-code #\\) codes :start pos :test #'/=))
         (code (and next (aref codes next)))
         (unicode (and (%code-char-p code #\u) (%hex-at codes (1+ next) 4))))
    (cond ((null next) (values nil (length codes)))
          (unicode (values unicode (+ next 5)))
          (t (values (cond ((%code-char-p code #\n) 10)
                           ((%code-char-p code #\r) 13)
                           ((%code-char-p code #\t) 9)
                           (t code))
                     (1+ next))))))

(defun %escape-at (codes pos)
  (case (code-char (min 127 (aref codes pos)))
    (#\\ (%backslash-at codes pos))
    (#\% (%percent-at codes pos))
    (#\& (%entity-at codes pos))
    ;; a space in a form
    (#\+ (values 32 (1+ pos)))))

(defun %unescaped-once (layer)
  "→ LAYER with one level of escapes undone, and whether there was any."
  (loop with codes = (layer-codes layer)
        with new = (%make-layer)
        with changed = nil
        with pos = 0
        while (< pos (length codes))
        do (multiple-value-bind (code end) (%escape-at codes pos)
             (if end
                 (setf changed t)
                 (setf code (aref codes pos)
                       end (1+ pos)))
             (when code
               (%push-code new code
                           (aref (layer-starts layer) pos)
                           (aref (layer-ends layer) (1- end))))
             (setf pos end))
        finally (return (values new changed))))

(defun %unescaped (layer)
  (loop repeat 5
        do (multiple-value-bind (new changed) (%unescaped-once layer)
             (unless changed (return layer))
             (setf layer new))
        finally (return layer)))

;;; Matches

(defun %part-hash (codes start)
  (loop with hash = 0
        for i from start below (+ start *shortest-part*)
        do (setf hash (mod (+ (* hash 65599) (aref codes i)) 1073741789))
        finally (return hash)))

(defun %codes-at-p (part codes start)
  (and (<= (+ start (length part)) (length codes))
       (loop for code across part
             for i from start
             always (= code (aref codes i)))))

(defun %word-code-p (code)
  (let ((char (and code (< code char-code-limit) (code-char code))))
    (and char (alphanumericp char))))

(defun %mark (marks layer start end)
  (fill marks 1 :start (aref (layer-starts layer) start) :end (aref (layer-ends layer) (1- end))))

(defun %mark-word (marks layer word)
  "Mark WORD, a short secret, where it stands alone."
  (loop with codes = (layer-codes layer)
        with size = (length word)
        for i to (- (length codes) size)
        when (and (%codes-at-p word codes i)
                  (not (and (plusp i)
                            (%word-code-p (aref codes (1- i)))
                            (%word-code-p (aref word 0))))
                  (not (and (%word-code-p (%code-at codes (+ i size)))
                            (%word-code-p (aref word (1- size))))))
          do (%mark marks layer i (+ i size))))

(defun %mark-parts (marks layer secrets)
  "Mark each part of SECRETS, *SHORTEST-PART* codes or more."
  (let ((codes (layer-codes layer))
        (parts (make-hash-table)))
    (dolist (secret secrets)
      (loop for i to (- (length secret) *shortest-part*)
            do (pushnew (subseq secret i (+ i *shortest-part*))
                        (gethash (%part-hash secret i) parts)
                        :test #'equalp)))
    (loop for i to (- (length codes) *shortest-part*)
          when (some (lambda (part) (%codes-at-p part codes i))
                     (gethash (%part-hash codes i) parts))
            do (%mark marks layer i (+ i *shortest-part*)))))

(defun %mark-secrets (marks layer secrets)
  (flet ((shortp (codes) (< (length codes) *shortest-part*)))
    (let ((codes (remove 0 (mapcar #'layer-codes secrets) :key #'length)))
      (dolist (word (remove-if-not #'shortp codes))
        (%mark-word marks layer word))
      (when (notevery #'shortp codes)
        (%mark-parts marks layer (remove-if #'shortp codes))))))

(defun %replace-marked (text marks)
  (with-output-to-string (out)
    (loop with start = 0
          while (< start (length text))
          do (let* ((marked (bit marks start))
                    (end (or (position (- 1 marked) marks :start start) (length text))))
               (if (= 1 marked)
                   (write-string +redacted+ out)
                   (write-string text out :start start :end end))
               (setf start end)))))

(defun redact-known-secrets (text secrets)
  "TEXT with SECRETS, a string or a list of strings, replaced by +REDACTED+.

A secret is also found when it is cut (8 or more of its characters in a row) and
when it is escaped: JSON and other backslash escapes, percent-encoding, form
encoding and XML entities, also one inside the other. A secret shorter than 8
characters is found where it stands alone as a word. Not found: a secret in
another encoding, such as Base64. NIL and \"\" in SECRETS are skipped; a NIL TEXT
stays NIL."
  (check-type text (or null string))
  (let ((secrets (remove 0 (if (listp secrets) secrets (list secrets)) :key #'length)))
    (if (or (null secrets) (null text))
        text
        (let ((layer (%raw-layer text))
              (secrets (mapcar #'%raw-layer secrets))
              (marks (make-array (length text) :element-type 'bit :initial-element 0)))
          (%mark-secrets marks layer secrets)
          (when (find-if (%one-of "\\%&+") text)
            (%mark-secrets marks (%unescaped layer) (mapcar #'%unescaped secrets)))
          (%replace-marked text marks)))))
