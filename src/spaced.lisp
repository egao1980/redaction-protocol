(in-package #:redaction-protocol)

;;;; Secrets with no : or = before them: command lines, printed Lisp, HTTP
;;;; credentials, and pairs that are percent-encoded inside another value. Each
;;;; function returns START, END and what to write there, or NIL.

(defun %space-char-p (char)
  (or (%blank-char-p char) (%newline-char-p char)))

(defun %after-spaces (text start &optional also)
  "Position of the first character from START on that is no space and not in ALSO."
  (position-if-not (lambda (c) (or (%space-char-p c) (find c also))) text :start start))

(defun %inside-quote-p (text pos mark)
  "True when a string opened by MARK earlier on the line is still open at POS."
  (loop with odd = nil
        for i downfrom (1- pos) to (max 0 (- pos 1000))
        for char = (char text i)
        until (%newline-char-p char)
        do (when (char= char mark) (setf odd (not odd)))
        finally (return odd)))

(defun %shell-word-end (text start key)
  "End of the command line word at START: quotes and backslashes keep spaces in
it. A quote that closes a string around the whole command ends it."
  (loop with pos = start
        while (< pos (length text))
        do (let ((char (char text pos)))
             (cond
               ((%space-char-p char) (return pos))
               ((find char "\"'")
                (when (%inside-quote-p text key char) (return pos))
                (setf pos (%text-quote-end text pos)))
               ((char= char #\\)
                (let ((next (position #\\ text :start pos :test #'char/=)))
                  (when (and next (find (char text next) "\"'")
                             (%inside-quote-p text key (char text next)))
                    (return pos))
                  (setf pos (min (length text) (if next (1+ next) (length text))))))
               (t (incf pos))))
        finally (return (length text))))

(defun %lisp-bar-end (text start)
  "End of the |...| at START."
  (let ((close (position #\| text :start (1+ start))))
    (if close (1+ close) (length text))))

(defun %lisp-group-end (text start)
  "End of the list or vector that opens at START."
  (loop with depth = 0
        with pos = start
        while (< pos (length text))
        do (case (char text pos)
             ((#\( #\[ #\{) (incf depth) (incf pos))
             ((#\) #\] #\})
              (decf depth)
              (incf pos)
              (when (<= depth 0) (return pos)))
             (#\" (setf pos (%text-quote-end text pos)))
             (#\| (setf pos (%lisp-bar-end text pos)))
             (#\\ (setf pos (min (length text) (+ pos 2))))
             (t (incf pos)))
        finally (return (length text))))

(defun %single-quoted-end (text start)
  "End of the '...' at START when it closes on its line, else the next position."
  (let ((line (or (position-if #'%newline-char-p text :start start) (length text))))
    (if (find #\' text :start (1+ start) :end line)
        (%text-quote-end text start)
        (1+ start))))

(defun %lisp-form-end (text start)
  "End of the printed object at START."
  (loop with pos = start
        while (< pos (length text))
        do (let ((char (char text pos)))
             (cond
               ((or (%space-char-p char) (find char ")]},;")) (return pos))
               ((find char "([{") (setf pos (%lisp-group-end text pos)))
               ((char= char #\") (setf pos (%text-quote-end text pos)))
               ((and (char= char #\') (= pos start)) (setf pos (%single-quoted-end text pos)))
               ((char= char #\|) (setf pos (%lisp-bar-end text pos)))
               ((char= char #\\) (setf pos (min (length text) (+ pos 2))))
               ((and (char= char #\#) (eql (search "#<" text :start2 pos) pos))
                (setf pos (let ((close (position #\> text :start pos)))
                            (if close (1+ close) (length text)))))
               (t (incf pos))))
        finally (return (length text))))

(defun %spaced-replacement (text start end)
  "+REDACTED+, in the quotes of the value when it is one quoted string."
  (let ((quote-pos (position #\\ text :start start :test #'char/=)))
    (if (and quote-pos (< quote-pos end)
             (find (char text quote-pos) "\"'")
             (= end (%text-quote-end text quote-pos)))
        (let ((mark (subseq text start (1+ quote-pos))))
          (concatenate 'string mark +redacted+ mark))
        +redacted+)))

(defun %quoted-key-end (text key key-end)
  "Position after the quote that closes the quoted key that ends in KEY to
KEY-END, or NIL."
  (let ((close (position #\\ text :start key-end :test #'char/=)))
    (and close
         (find (char text close) "\"'")
         (find (char text close) text :start (max 0 (- key 100)) :end key)
         (1+ close))))

(defun %dotted-value (text pos)
  "Position after the dot of a printed pair at POS, or NIL."
  (and (char= (char text pos) #\.)
       (< (1+ pos) (length text))
       (%space-char-p (char text (1+ pos)))
       (%after-spaces text (1+ pos))))

(defun %inside-list-p (text pos)
  "True when a ( not far before POS is still open there."
  (loop with depth = 0
        for i downfrom (1- pos) to (max 0 (- pos 1000))
        do (case (char text i)
             (#\) (incf depth))
             (#\( (when (zerop depth) (return t))
              (decf depth)))))

(defun %spaced-value (text key key-end patterns)
  "The value after a secret key and spaces: --password p1, :password \"p1\",
(\"password\" . \"p1\"), [\"--password\", \"p1\"]."
  (let* ((quoted (%quoted-key-end text key key-end))
         (after (or quoted key-end))
         (before (and (plusp key) (char text (1- key))))
         (flag (and (char= (char text key) #\-) (> key-end (1+ key)))))
    (when (and (< after (length text))
               (or quoted
                   (%space-char-p (char text after))
                   (and flag (char= (char text after) #\\)))
               (or flag quoted (eql before #\:) (eql before #\())
               (%text-secret-key-p text key key-end after patterns))
      (let* ((next (%after-spaces text after (cond (quoted ",") (flag "\\"))))
             (dotted (and next (not flag) (%dotted-value text next)))
             (start (or dotted next))
             (value (and start (position #\\ text :start start :test #'char/=))))
        (when (and value
                   (> start after)
                   (not (find (char text value) ")]}>,;:="))
                   ;; not in a sentence: the "password" field, (password reset)
                   (or flag
                       dotted
                       (eql before #\:)
                       (find (char text value) "\"'")
                       (and quoted
                            (or (find-if (%one-of "([{,") text :start (max 0 (- key 3)) :end key)
                                (find #\, text :start after :end start)
                                (%inside-list-p text key)))))
          (let ((end (cond ((and flag (not quoted)) (%shell-word-end text start key))
                           ((find (char text value) "\"'")
                            (max (%lisp-form-end text value) (%text-quote-end text value)))
                           (t (%lisp-form-end text value)))))
            (when (< start end)
              (values start end (%spaced-replacement text start end)))))))))

(defun %user-flag-value (text key key-end)
  "The password in -u user:password and --proxy-user=user:password."
  (when (member (subseq text key key-end) '("-u" "-U" "--user" "--proxy-user")
                :test #'string=)
    (let* ((start (%after-spaces text key-end "=\"',\\"))
           (open (and start (> start key-end)
                      (find (char text (1- start)) "\"'")))
           (end (cond ((or (null start) (= start key-end)) nil)
                      (open (max start (1- (%text-quote-end text (1- start)))))
                      (t (%shell-word-end text start key))))
           (colon (and end (position #\: text :start start :end end))))
      (when (and colon (< (1+ colon) end))
        (values (1+ colon) end +redacted+)))))

(defun %prose-after-bearer-p (word)
  (member (string-right-trim "." word)
          '("token" "tokens" "auth" "authentication" "authorization" "scheme" "realm")
          :test #'string-equal))

(defun %credentials-value (text key key-end)
  "What follows Bearer or Basic, when it is no word of a sentence."
  (let* ((word (subseq text key key-end))
         (bearer (string-equal word "bearer"))
         (start (and (or bearer (string-equal word "basic"))
                     (position-if-not #'%blank-char-p text :start key-end)))
         (end (and start
                   (> start key-end)
                   (or (position-if-not (lambda (c)
                                          (or (alphanumericp c) (find c "-._~+/=%")))
                                        text :start start)
                       (length text)))))
    (when (and end
               (< start end)
               (if bearer
                   (not (%prose-after-bearer-p (subseq text start end)))
                   (find-if (lambda (c) (or (digit-char-p c) (upper-case-p c) (char= c #\=)))
                            text :start (1+ start) :end end)))
      (values start end +redacted+))))

;;; Percent-encoded pairs

(defun %percent-code-end (text pos end code)
  "End of the percent-encoded character at POS when it is CODE, two hex digits:
%3D, and %253D for one that is encoded twice."
  (loop with digits = (1+ pos)
        while (and (<= (+ digits 2) end) (string= "25" text :start2 digits :end2 (+ digits 2)))
        do (incf digits 2)
        finally (return (and (<= (+ digits 2) end)
                             (string-equal code text :start2 digits :end2 (+ digits 2))
                             (+ digits 2)))))

(defun %find-percent-code (text start end code)
  (loop for pos = (position #\% text :start start :end end)
          then (position #\% text :start (1+ pos) :end end)
        while pos
        when (%percent-code-end text pos end code)
          return pos))

(defun %encoded-value (text key key-end patterns)
  "The value in password%3Dp1, a pair that is encoded inside another value."
  (loop for percent = (position #\% text :start key :end key-end)
          then (position #\% text :start (1+ percent) :end key-end)
        while percent
        do (let ((start (or (%percent-code-end text percent key-end "3d")
                            (%percent-code-end text percent key-end "3a"))))
             (when (and start
                        (secret-key-p (%decode-key (subseq text (max key (- percent 100)) percent))
                                      :patterns patterns))
               (let* ((end (or (position-if (lambda (c)
                                              (or (%space-char-p c) (find c "\"'&<>")))
                                            text :start start)
                               (length text)))
                      ;; an encoded & ends the value when another pair follows
                      (next (%find-percent-code text start end "26")))
                 (when (and next (%find-percent-code text next end "3d"))
                   (setf end next))
                 (return (and (< start end) (values start end +redacted+))))))))

;;; Keys that end in tokens

(defun %count-word-p (word)
  (or (every (lambda (c) (or (digit-char-p c) (find c "_.+-"))) word)
      (member word '("null" "nil" "none" "true" "false" "inf") :test #'string-equal)))

(defun %word-end (text start end)
  (or (position-if (lambda (c) (or (%space-char-p c) (find c ",;:&\"'()[]{}<>\\"))) text
                   :start start :end end)
      end))

(defun %count-group-p (text start end)
  "True when the words and strings from START to END are counts, or keys."
  (flet ((acceptable (word-start word-end after)
           (or (%count-word-p (subseq text word-start word-end))
               (let ((next (%after-spaces text after "\\")))
                 (and next (< next end) (char= (char text next) #\:))))))
    (loop with pos = start
          while (< pos end)
          do (let ((char (char text pos)))
               (cond
                 ((or (%space-char-p char) (find char ",;:&()[]{}<>\\")) (incf pos))
                 ((find char "\"'")
                  (let ((close (min end (%text-quote-end text pos))))
                    (unless (acceptable (1+ pos) (max (1+ pos) (1- close)) close)
                      (return nil))
                    (setf pos close)))
                 (t
                  (let ((close (%word-end text pos end)))
                    (unless (acceptable pos close close) (return nil))
                    (setf pos close)))))
          finally (return t))))

(defun %one-count-p (text start)
  "True when the value at START begins with a count, in quotes or not."
  (let ((word (position-if-not (%one-of "\"'\\") text :start start)))
    (and word
         (digit-char-p (char text word))
         (%count-word-p (subseq text word (%word-end text word (length text)))))))

(defun %count-text-p (text start end)
  "True when the value from START to END, a group or lines or one word, holds
counts only. A long one does not count as one."
  (and (< (- end start) 1000)
       (%count-group-p text start end)))

(defun %text-tokens-key-p (text key key-end style patterns)
  "True for a key such as refresh_tokens. The word tokens alone in a sentence
(too many tokens: ...) is none."
  (and (%tokens-key-p (%decode-key (subseq text key key-end)) patterns)
       (or (not (eq style :header))
           (find-if (%one-of "-_") text :start key :end key-end)
           (let ((before (position-if-not (lambda (c) (or (%blank-char-p c) (char= c #\-)))
                                          text :end key :from-end t)))
             (or (null before) (%newline-char-p (char text before)))))))
