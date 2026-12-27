(in-package #:redaction-protocol)

;;;; XML and HTML: <password>p1</password>, <entry key="password">p1</entry>,
;;;; <input value="p1" name="password">.

(defparameter *naming-attributes* '("name" "key" "id" "type" "property")
  "Attributes whose value names what the element holds.")

(defparameter *void-elements* '("input" "meta" "param" "link" "img" "br" "hr")
  "HTML elements without content and without a closing tag.")

(defun %xml-name-char-p (char)
  (or (alphanumericp char) (find char "-_.:")))

(defun %xml-name-end (text start)
  (or (position-if-not #'%xml-name-char-p text :start start) (length text)))

(defun %xml-local-name (name)
  (subseq name (1+ (or (position #\: name :from-end t) -1))))

(defun %xml-attribute-value (text start last-quotes)
  "→ START, END and NEXT of the attribute value at START, without its quotes."
  (let ((mark (find (char text start) "\"'")))
    (if mark
        (let ((end (if (> (if (char= mark #\") (car last-quotes) (cdr last-quotes)) start)
                       (position mark text :start (1+ start))
                       (length text))))
          (values (1+ start) end (min (length text) (1+ end))))
        (let ((end (or (position-if (lambda (c) (or (%space-char-p c) (find c "<>")))
                                    text :start start)
                       (length text))))
          (values start end end)))))

(defun %xml-tag (text start last-quotes)
  "The tag whose name begins at START. → END, the position of its > or where it
is cut, and its attributes as (NAME START END), the value without quotes.
LAST-QUOTES is where the last \" and the last ' of TEXT are."
  (loop with attributes = '()
        with pos = (%xml-name-end text start)
        for next = (position-if-not #'%space-char-p text :start pos)
        do (cond
             ((null next) (return (values (length text) (nreverse attributes))))
             ((find (char text next) "<>") (return (values next (nreverse attributes))))
             ((not (%xml-name-char-p (char text next))) (setf pos (1+ next)))
             (t
              (let* ((name-end (%xml-name-end text next))
                     (equal (position-if-not #'%space-char-p text :start name-end))
                     (value (and equal
                                 (char= (char text equal) #\=)
                                 (position-if-not #'%space-char-p text :start (1+ equal)))))
                (if value
                    (multiple-value-bind (from to after)
                        (%xml-attribute-value text value last-quotes)
                      (push (list (subseq text next name-end) from to) attributes)
                      (setf pos after))
                    (setf pos name-end)))))))

(defun %xml-content-end (text start name)
  "Position of the closing tag of the element NAME whose content begins at
START, elements of that name inside it skipped. The end of TEXT when it is cut."
  (loop with depth = 1
        with pos = start
        for open = (position #\< text :start pos)
        while open
        do (let* ((closing (and (< (1+ open) (length text)) (char= (char text (1+ open)) #\/)))
                  (from (min (length text) (if closing (+ open 2) (1+ open))))
                  (end (%xml-name-end text from)))
             (when (string-equal name text :start2 from :end2 end)
               (if closing (decf depth) (incf depth))
               (when (zerop depth) (return open)))
             (setf pos (max end (1+ open))))
        finally (return (length text))))

(defun %naming-attribute (text attributes patterns)
  "The attribute that says the element holds a secret: key=\"password\"."
  (find-if (lambda (attribute)
             (destructuring-bind (name start end) attribute
               (and (member (%xml-local-name name) *naming-attributes* :test #'string-equal)
                    (secret-key-p (subseq text start end) :patterns patterns))))
           attributes))

(defun %redact-attributes (text start attributes except out)
  "Write TEXT from START, the values of ATTRIBUTES but EXCEPT replaced. → the
position reached."
  (loop with pos = start
        for attribute in attributes
        for (nil from to) = attribute
        unless (or (= from to) (eq attribute except))
          do (write-string text out :start pos :end from)
             (write-string +redacted+ out)
             (setf pos to)
        finally (return pos)))

(defun %redact-element (text start last-quotes patterns out)
  "Write the element whose tag name begins at START when it holds a secret, up to
its closing tag. → the position reached."
  (multiple-value-bind (end attributes) (%xml-tag text start last-quotes)
    (let* ((name (subseq text start (%xml-name-end text start)))
           (local (%xml-local-name name))
           (naming (%naming-attribute text attributes patterns))
           (secret (or naming (secret-key-p local :patterns patterns)))
           (tokens (and (not secret) (%tokens-key-p local patterns)))
           (closed (and (< end (length text)) (char= (char text end) #\>)))
           (content (if closed (1+ end) end)))
      (cond
        ((not (or secret tokens)) start)
        (t
         (let ((pos (if secret (%redact-attributes text start attributes naming out) start)))
           (write-string text out :start pos :end content))
         (if (or (not closed)
                 (char= (char text (1- end)) #\/)
                 (member local *void-elements* :test #'string-equal))
             content
             (let ((close (%xml-content-end text content name)))
               (if (let ((value (string-trim '(#\Space #\Tab #\Newline #\Return) (subseq text content close))))
                     (or (string= value "")
                         (and tokens (%count-word-p value))))
                   (write-string text out :start content :end close)
                   (write-string +redacted+ out))
               close)))))))

(defun %redact-xml (text patterns)
  "TEXT with the content and the attributes of elements that hold a secret
replaced."
  (with-output-to-string (out)
    (loop with last-quotes = (cons (or (position #\" text :from-end t) -1)
                                   (or (position #\' text :from-end t) -1))
          with pos = 0
          for open = (position #\< text :start pos)
          while open
          do (let ((start (1+ open)))
               (write-string text out :start pos :end start)
               (setf pos (if (and (< start (length text))
                                  (alpha-char-p (char text start))
                                  ;; #<SECRET {1001}>
                                  (not (and (plusp open) (char= (char text (1- open)) #\#))))
                             (%redact-element text start last-quotes patterns out)
                             start)))
          finally (write-string text out :start pos))))
