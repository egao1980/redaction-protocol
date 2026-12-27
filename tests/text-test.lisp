(in-package #:redaction-protocol/tests)

;;; From telemetry-protocol (#19, #28, #30).

(deftest-parametrize redact-text-values
    ((text expected)
     ("{\"api_key\": \"sk-1\", \"city\": \"Oslo\"}"
      "{\"api_key\": \"[REDACTED]\", \"city\": \"Oslo\"}")
     ("{\"accessToken\":\"a\\\"b\",\"n\":1}"
      "{\"accessToken\":\"[REDACTED]\",\"n\":1}")
     ("{\"password\": 1234, \"n\": 1}" "{\"password\": [REDACTED], \"n\": 1}")
     ("{\"secrets\": [\"a\", \"b]\"], \"n\": 1}"
      "{\"secrets\": [REDACTED], \"n\": 1}")
     ("{\\\"token\\\": \\\"abc\\\", \\\"n\\\": 1}"
      "{\\\"token\\\": \\\"[REDACTED]\\\", \\\"n\\\": 1}")
     ("password=hunter2&user=bob" "password=[REDACTED]&user=bob")
     ("Authorization: Digest username=\"bob\", response=\"f00\""
      "Authorization: [REDACTED]")
     ("{\"password\": \"never closed" "{\"password\": \"[REDACTED]\"")
     ("input_tokens: 12, max_tokens=5" "input_tokens: 12, max_tokens=5")
     ("no secrets here" "no secrets here")
     ("password" "password")
     ("" ""))
  (ok (equal expected (redact-text text))))

(deftest redact-text-keeps-the-next-line
  (let ((text (format nil "Cookie: a=1; b=2~%Accept: json")))
    (ok (equal (format nil "Cookie: [REDACTED]~%Accept: json")
               (redact-text text)))
    (ok (equal text (redact-text text :patterns '())))))

(defun %lines (&rest lines)
  (format nil "~{~a~^~%~}" lines))

(defun %redacted (&rest lines)
  (redact-text (apply #'%lines lines)))

(deftest redact-text-joined-keys
  (dolist (key '("apikey" "APIKEY" "APIKey" "x-apikey" "OPENAI_APIKEY" "accesstoken"
                 "AUTHTOKEN" "privatekey" "private_key" "passphrase" "api key"))
    (ok (equal (format nil "~a=[REDACTED]" key) (redact-text (format nil "~a=v1" key)))))
  (ok (equal "iban=[REDACTED], password=p1"
             (redact-text "iban=b1, password=p1" :patterns '("iban")))))

(deftest-parametrize redact-text-keys
    ((text expected)
     ("API key: sk-1" "API key: [REDACTED]")
     ("{\"api key\": \"k\", \"n\": 1}" "{\"api key\": \"[REDACTED]\", \"n\": 1}")
     ("{\"password (old)\": \"k\"}" "{\"password (old)\": \"[REDACTED]\"}")
     ("{\"p\\u0061ssword\": \"k\"}" "{\"p\\u0061ssword\": \"[REDACTED]\"}")
     ("{\"gr\\u00f6sse\": \"k\"}" "{\"gr\\u00f6sse\": \"k\"}")
     ("?api%5Fkey=k1&n=2" "?api%5Fkey=[REDACTED]&n=2")
     ("user[password]=k1&user[name]=bob" "user[password]=[REDACTED]&user[name]=bob")
     ("env['password'] = 'k'" "env['password'] = '[REDACTED]'")
     (":password => \"k\", :n => 1" ":password => \"[REDACTED]\", :n => 1")
     ("**Password**: k" "**Password**: [REDACTED]")
     ("the key: value" "the key: value"))
  (ok (equal expected (redact-text text))))

(deftest-parametrize redact-text-value-ends
    ((text expected)
     ;; an even number of backslashes does not escape the quote
     ("{\"password\":\"a\\\\\",\"n\":1}" "{\"password\":\"[REDACTED]\",\"n\":1}")
     ("{\"password\":\"a\\\\\\\"b\",\"n\":1}" "{\"password\":\"[REDACTED]\",\"n\":1}")
     ;; the same inside a string: \\\\\" ends it, \\\" does not
     ("{\\\"token\\\":\\\"a\\\\\\\\\\\",\\\"n\\\":1}"
      "{\\\"token\\\":\\\"[REDACTED]\\\",\\\"n\\\":1}")
     ("{\\\"token\\\":\\\"a\\\\\\\"b\\\",\\\"n\\\":1}"
      "{\\\"token\\\":\\\"[REDACTED]\\\",\\\"n\\\":1}")
     ;; doubled quotes
     ("password: 'it''s k'" "password: '[REDACTED]'")
     ;; more after the closing quote or bracket
     ("password='it'\\''s k'" "password=[REDACTED]")
     ("password=\"a\"bc" "password=[REDACTED]")
     ("password=[a]bc" "password=[REDACTED]")
     ("Cookie: \"a\"; b=k" "Cookie: [REDACTED]")
     ;; a delimiter ends the value only before another key or the end
     ("password=a,b&c;d" "password=[REDACTED]")
     ("password=a,b, user=bob" "password=[REDACTED], user=bob")
     ("password=a&b&user=bob" "password=[REDACTED]&user=bob")
     ("(password=k)" "(password=[REDACTED])")
     ("\"password\": a,b c" "\"password\": [REDACTED]")
     ("{\"password\": null}" "{\"password\": [REDACTED]}")
     ("{'secrets': ['a]', 'b'], 'n': 1}" "{'secrets': [REDACTED], 'n': 1}")
     ("password=&user=bob" "password=&user=bob"))
  (progn
    (ok (equal expected (redact-text text)))
    (ok (equal expected (redact-text (redact-text text))) "twice is once")))

(deftest redact-text-values-over-lines
  (testing "the value on the next line"
    (ok (equal (%lines "password:" "  [REDACTED]" "user: bob")
               (%redacted "password:" "  p1" "user: bob")))
    (ok (equal (%lines "password" "  = [REDACTED]" "user: bob")
               (%redacted "password" "  = p1" "user: bob"))))
  (testing "deeper lines belong to the value"
    (ok (equal (%lines "a:" "  password: [REDACTED]" "  user: bob")
               (%redacted "a:" "  password: |" "    p1" "" "    p2" "  user: bob")))
    (ok (equal (%lines "- password: [REDACTED]" "  user: bob")
               (%redacted "- password: p1" "    p2" "  user: bob")))
    (ok (equal (%lines "\"password\": [REDACTED]" "\"user\": bob")
               (%redacted "\"password\": >-" "  p1" "  p2" "\"user\": bob")))
    (ok (equal (%lines "Authorization: [REDACTED]" "Accept: json")
               (%redacted "Authorization: Digest username=\"bob\"," " response=\"f00\""
                          "Accept: json"))))
  (testing "a list at the column of its key"
    (ok (equal (%lines "secrets:" "[REDACTED]" "user: bob")
               (%redacted "secrets:" "- a" "- b" "user: bob"))))
  (testing "a line that ends in a backslash"
    (ok (equal (%lines "password=[REDACTED]" "user=bob")
               (%redacted "password=p1\\" "p2" "user=bob"))))
  (testing "a PEM block"
    (ok (equal (%lines "PRIVATE_KEY=[REDACTED]" "user=bob")
               (%redacted "PRIVATE_KEY=-----BEGIN PRIVATE KEY-----" "MIIB"
                          "-----END PRIVATE KEY-----" "user=bob")))
    (ok (equal "private_key: [REDACTED]"
               (%redacted "private_key: -----BEGIN PRIVATE KEY-----" "MIIB" "cut"))))
  (testing "a quoted value over lines"
    (ok (equal (%lines "password=\"[REDACTED]\"" "user=bob")
               (%redacted "password=\"p1" "p2\"" "user=bob")))))

(deftest-parametrize redact-text-urls
    ((text expected)
     ("see postgres://bob:hunter2@db:5432/x?y=1" "see postgres://bob:[REDACTED]@db:5432/x?y=1")
     ("https://ghp_1@github.com/x" "https://[REDACTED]@github.com/x")
     ("redis://:k@h, redis://u:k@h" "redis://:[REDACTED]@h, redis://u:[REDACTED]@h")
     ("amqp://u:a@b@h/" "amqp://u:[REDACTED]@h/")
     ("amqp://u:a/b#c@h/ amqp://u:a@b/c@h/" "amqp://u:[REDACTED]@h/ amqp://u:[REDACTED]@h/")
     ("{\"u\":\"http:\\/\\/u:k@h\\/x\"}" "{\"u\":\"http:\\/\\/u:[REDACTED]@h\\/x\"}")
     ("http://localhost:8080/@vite/client" "http://localhost:8080/@vite/client")
     ("https://x.org/a?m=bob@x.org" "https://x.org/a?m=bob@x.org")
     ("http://[::1]:80/@a" "http://[::1]:80/@a")
     ("https://x.org/?token=k&n=1" "https://x.org/?token=[REDACTED]&n=1"))
  (ok (equal expected (redact-text text))))

;; every key spelling, separator, value and rest of the text: the parts S1, S2
;; and S3 of the value never stay
(defun %leaks (texts)
  "Those of TEXTS that keep S1, S2 or S3 when redacted."
  (loop for text in texts
        for redacted = (redact-text text)
        when (some (lambda (part) (search part redacted)) '("S1" "S2" "S3"))
          collect (list text redacted)))

(deftest redact-text-leaves-no-part-of-a-value
  (ok (null (%leaks
             (loop for key in '("password" "\"password\"" "'api_key'" "apikey" "\\\"token\\\""
                                "x[secret]" "API key" "  password" "- password")
                   nconc (loop for separator in '("=" ":" ": " " = " " : " ":~%  " "~% : " "=>" " := ")
                               nconc (loop for value in '("S1" "\"S1\"" "\\\"S1\\\"" "S1,S2" "S1&S2"
                                                          "S1;S2;S3" "\"S1\"S2" "'S1'\"S2\"" "'S1''S2'"
                                                          "\"S1\\\"S2\"" "\"S1\\\\\"" "[S1, S2]"
                                                          "{S1}S2" "S1 S2" "S1}S2" "S1 \"S2\""
                                                          "'S1 S2" "\"S1\" \"S2\"" "[\"S1\",\"S2\"]"
                                                          "|~%      S1~%      S2" "S1~%      S2"
                                                          "Digest a=\"S1\", b=\"S2\""
                                                          "\"\"\"S1\"S2\"\"\"" "https://u:S1@h"
                                                          "'S1'\\''S2'")
                                           nconc (loop for rest in '("" ", \"n\": 1}" "&n=1" "~%user: bob" " end")
                                                       collect (concatenate 'string key
                                                                            (format nil separator)
                                                                            (format nil value)
                                                                            (format nil rest)))))))))
  (testing "command lines"
    (ok (null (%leaks
               (loop for key in '("--password" "-api-key" "--db-password" "--clientSecret")
                     nconc (loop for separator in '(" " "  " "=" " \\~%  ")
                                 nconc (loop for value in '("S1" "'S1 S2'" "\"S1 S2\"" "S1\\ S2" "'S1'S2"
                                                            "S1'S2 S3'" "\"S1\\\"S2\"" "-S1" "--S1" "$'S1'"
                                                            "S1,S2;S3)" "[S1" "S1:S2" "S1=S2" "'S1'\\''S2'")
                                             nconc (loop for frame in '("~a" "x ~a -v" "$ x ~a && y" "x ~a~%y"
                                                                        "(x ~a )")
                                                         collect (format nil frame
                                                                         (concatenate 'string key
                                                                                      (format nil separator)
                                                                                      value)))))))))
    (ok (null (%leaks (list "{\"cmd\":\"x --password S1\",\"n\":1}"
                            "[\"x\", \"--password\", \"S1 S2\"]"
                            "(\"x\" \"--password\" \"S1 S2\")"
                            "['x', '--password', 'S1 S2']"
                            "curl -u bob:S1 x" "curl -u 'bob:S1 S2' x" "curl --user bob:S1"
                            "curl --user=bob:S1" "curl --proxy-user \"bob:S1\" x"
                            "[\"-u\", \"bob:S1\"]")))))
  (testing "printed Lisp"
    (flet ((texts (keys frames)
             (loop for key in keys
                   nconc (loop for value in '("\"S1\"" "\"S1 \\\"S2\"" "S1" "(\"S1\" \"S2\")" "#(S1 S2)"
                                              "|S1 S2|" "S1\\ S2" "#<X S1>" "#\\S1" "'S1" "'S1 S2'"
                                              "(1 (S1) \")\" S2)")
                               nconc (loop for frame in frames
                                           collect (format nil frame (format nil key) value))))))
      (ok (null (%leaks (texts '(":password " ":password~%   " ":api-key  " "\"password\" "
                                 ":password . " "\"password\" . ")
                               '("(~a~a)" "(:user 1 ~a~a :n 1)" "((~a~a) (:n . 1))")))))
      (ok (null (%leaks (texts '("password . " "cl-user::password . " "api-key .~%  ")
                               '("(~a~a)" "((:n . 1) (~a~a))")))))
      (ok (null (%leaks '("(password \"S1\")" "(let ((password \"S1\")) x)"))))))
  (testing "XML"
    (ok (null (%leaks
               (loop for open in '("<password>" "<a:password>" "<DbPassword type=\"x\">" "<password~% x='>'>"
                                   "<entry key=\"password\">" "<e n='1' name='api-key'>")
                     for name in '("password" "a:password" "DbPassword" "password" "entry" "e")
                     nconc (loop for value in '("S1" "S1 S2" "S1~%S2" "<![CDATA[S1<S2]]>" "<b>S1</b>S2"
                                                "S1&amp;S2")
                                 collect (format nil "<x>~a~a</~a><n>1</n></x>"
                                                 (format nil open) (format nil value) name)
                                 collect (concatenate 'string (format nil open) (format nil value)))))))
    (ok (null (%leaks (list "<secret><secret>S1</secret>S2</secret>"
                            "<add key=\"password\" value=\"S1 S2\"/>"
                            "<add value='S1' key='password' />"
                            "<input value=S1 type=password><p>x</p>"
                            "<password value=\"S1"
                            "<password value='S1'/>")))))
  (testing "credentials and encoded pairs"
    (ok (null (%leaks (list "sent Bearer S1" "bearer  S1.x-y_z~+/==" "Basic S1Zm9v" "Basic dS1="
                            "q=password%3DS1" "q=password%3dS1%26S2" "q=a%3D1%26password%3DS1%26b%3D2&n=1"
                            "q=password%253DS1%2526b%253D2" "%7B%22password%22%3A%22S1%22%7D"
                            "q=a%26api_key%3DS1")))))
  (testing "tokens"
    (ok (null (%leaks (list "{\"refresh_tokens\": [\"S1\", \"S2\"], \"n\": 1}"
                            "{\"tokens\": \"S1\"}" "tokens=S1" "refresh_tokens: S1"
                            "{\"tokens\": {\"a\": \"S1\"}}" "{\"tokens\": [1, \"S1\"]}"
                            (format nil "tokens:~%  - S1~%  - S2")
                            "<tokens><t>S1</t></tokens>"))))))

(deftest-parametrize redact-text-shapes
    ((text expected)
     ("x --password p1 --user bob" "x --password [REDACTED] --user bob")
     ("x --password 'p 1' -v" "x --password '[REDACTED]' -v")
     ("{\"cmd\":\"x --password p1\",\"n\":1}" "{\"cmd\":\"x --password [REDACTED]\",\"n\":1}")
     ("[\"x\", \"--token\", \"p1\", \"-v\"]" "[\"x\", \"--token\", \"[REDACTED]\", \"-v\"]")
     ("curl -u bob:p1 https://h" "curl -u bob:[REDACTED] https://h")
     ("curl -u 'bob:p 1' x" "curl -u 'bob:[REDACTED]' x")
     ("sort -u names" "sort -u names")
     ("(:user \"bob\" :password \"p1\" :n 1)" "(:user \"bob\" :password \"[REDACTED]\" :n 1)")
     ("((:password . \"p1\") (:n . 1))" "((:password . \"[REDACTED]\") (:n . 1))")
     ("(:api-key (1 2) :n 1)" "(:api-key [REDACTED] :n 1)")
     ("(\"password\" . \"p1\")" "(\"password\" . \"[REDACTED]\")")
     ("<a><password>p1</password><n>1</n></a>" "<a><password>[REDACTED]</password><n>1</n></a>")
     ("<add key=\"password\" value=\"p1\"/><n/>" "<add key=\"password\" value=\"[REDACTED]\"/><n/>")
     ("<password></password><n>1</n>" "<password></password><n>1</n>")
     ("sent Bearer p1 to h" "sent Bearer [REDACTED] to h")
     ("?q=a%3D1%26password%3Dp1%26b%3D2&n=1" "?q=a%3D1%26password%3D[REDACTED]%26b%3D2&n=1")
     ("{\"refresh_tokens\": [\"p1\"], \"n\": 1}" "{\"refresh_tokens\": [REDACTED], \"n\": 1}"))
  (ok (equal expected (redact-text text)))
  (ok (equal expected (redact-text (redact-text text))) "twice is once"))

(deftest-parametrize redact-text-keeps
    ((text)
     ("the \"password\" field is required")
     ("password reset (password reset)")
     ("missing bearer token")
     ("basic usage")
     ("{\"usage\":{\"prompt_tokens\":12,\"total_tokens\":\"20\",\"prompt_tokens_details\":{\"cached_tokens\":0}}}")
     ("{\"tokens\": {\"input\": 5, \"output\": null}}")
     ("Too many tokens: reduce the length of the messages")
     ("max_tokens: 5 is too low")
     ("<tokens>12</tokens>")
     ("a < b and c > d")
     ("<p class=\"x\">text</p>")
     ("#<HASH-TABLE {1001}> x=1")
     ("100%3 of x"))
  (ok (equal text (redact-text text))))

(deftest redact-text-is-linear
  ;; each of these made a scan start over at every character. Growth, not
  ;; seconds: a slow machine passes, 4 times the text in 16 times the time fails
  (flet ((seconds (unit length)
           (let ((text (with-output-to-string (out)
                         (write-string "password=" out)
                         (loop repeat (floor length (length unit)) do (write-string unit out))
                         (write-string "x" out)))
                 (start (get-internal-real-time)))
             (redact-text text)
             (redact-text (subseq text 9))
             (/ (- (get-internal-real-time) start) internal-time-units-per-second))))
    (dolist (unit '("," "\\" "\\\"" "password=," "a://b:c/" "password " "\"password\" " "["
                    "--password " ":password " "(" "|" "<a " "<a b='" "<a>" "<!-- " "<token/>" "a%3D"
                    "token%3D%26" "-u a " "bearer " "'" ":password '" "tokens=1 " "tokens: [" "(\"password\" x " "tokens: [1 "))
      (let ((short (seconds unit 25000))
            (long (seconds unit 100000)))
        (ok (< long (* 9 (max short 1/10)))
            (format nil "~a: ~,2f s, then ~,2f s" unit short long))))))

