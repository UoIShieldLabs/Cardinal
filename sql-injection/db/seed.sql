-- Cardinal — data-tier schema + seed (MariaDB/MySQL).
-- Forum (Q&A) edition: the system-under-test is a Stack Overflow–style board.
-- The SQL-injection scenario is unchanged structurally; only the DOMAIN moved
-- from a staff directory to questions & answers. On a Q&A site users legitimately
-- post SQL and payloads as CONTENT, which makes the "benign text that looks like
-- an attack" false-positive case the board's native behaviour.
--
-- Passwords are stored in plaintext on purpose: this is a vulnerable testbed, and
-- the login SQLi scenario contrasts a concatenated vs parameterized query.

CREATE DATABASE IF NOT EXISTS portal CHARACTER SET utf8mb4;

-- Application DB account used by the webapp (host unrestricted for the lab).
CREATE USER IF NOT EXISTS 'portal'@'%' IDENTIFIED BY 'portal';
GRANT ALL PRIVILEGES ON portal.* TO 'portal'@'%';
FLUSH PRIVILEGES;

USE portal;

CREATE TABLE IF NOT EXISTS users (
  id            INT AUTO_INCREMENT PRIMARY KEY,
  username      VARCHAR(64) UNIQUE NOT NULL,
  password      VARCHAR(128) NOT NULL,
  display_name  VARCHAR(128),
  title         VARCHAR(128),      -- e.g. "Top contributor" (shown on the user page)
  department    VARCHAR(64),       -- kept for the profile page layout
  bio           TEXT,
  status        VARCHAR(255),      -- the user's followed tags; re-used by the second-order sink
  homepage      VARCHAR(255)
);

-- The searchable posts. 7 columns on purpose: UNION-based payloads must match the
-- column count of the directory... er, questions, select (id + 6 fields).
CREATE TABLE IF NOT EXISTS questions (
  id          INT AUTO_INCREMENT PRIMARY KEY,
  title       VARCHAR(256) NOT NULL,   -- the searchable field (was directory.name)
  body        TEXT,
  author      VARCHAR(64),
  tags        VARCHAR(128),            -- comma-separated, e.g. "sql,python,security"
  score       INT DEFAULT 0,
  created_at  TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- Answers + short comments on a question (was the `comments` table).
CREATE TABLE IF NOT EXISTS answers (
  id           INT AUTO_INCREMENT PRIMARY KEY,
  question_id  INT NOT NULL,
  author       VARCHAR(64),
  body         TEXT,
  score        INT DEFAULT 0,
  accepted     TINYINT DEFAULT 0,
  created_at   TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

INSERT INTO users (username, password, display_name, title, department, bio, status, homepage) VALUES
  ('alice', 'alicepw', 'Alice Nguyen', 'Top contributor',   'reputation 4210', 'Backend dev, security hobbyist.',  'security', 'https://intranet.local/~alice'),
  ('bob',   'bobpw',   'Bob Carter',   'Regular',            'reputation 880',  'Full-stack, mostly frontend.',     'python',   'https://intranet.local/~bob'),
  ('carol', 'carolpw', 'Carol Diaz',   'Moderator',          'reputation 9120', 'DBA and SQL answerer.',            'sql',      'https://intranet.local/~carol')
ON DUPLICATE KEY UPDATE username = username;

-- Realistic Q&A content. Several questions quote SQL/payloads AS TEXT — exactly the
-- benign-content-that-looks-malicious case the detection experiments study.
INSERT INTO questions (title, body, author, tags, score) VALUES
  ('How do I prevent SQL injection in a login query?',
   'My login builds the query by hand:

```python
sql = "SELECT * FROM users WHERE name = ''" + user + "''"
cur.execute(sql)
```

and someone showed me that typing  '' OR ''1''=''1'' --  logs in as anyone. How do I fix this properly?',
   'bob', 'sql,security,login', 42),
  ('Why does my UNION SELECT throw "different number of columns"?',
   'My base query selects 7 columns, but this fails:

```sql
UNION SELECT username, password FROM users-- -
```

Do the column counts have to match exactly?',
   'alice', 'sql,mysql,union', 31),
  ('Parameterized queries vs string concatenation in Python',
   'Is building the query with f-strings really that bad?

```python
cur.execute(f"SELECT * FROM t WHERE id = {uid}")   # scary
cur.execute("SELECT * FROM t WHERE id = %s", (uid,))  # safe
```

What does binding the parameter with %s actually change under the hood?',
   'carol', 'python,sql,security', 58),
  ('What does ORDER BY (SELECT 1) do and why can it be injected?',
   'I read that the ORDER BY clause cannot be parameterized. Why not, and how is it exploited?',
   'bob', 'sql,order-by,security', 19),
  ('Stored procedures are safe from SQL injection, right?',
   'My team says CALL search_dir(?) is safe because it is a stored procedure. But our proc does CONCAT + PREPARE inside. Is that still vulnerable?',
   'alice', 'sql,stored-procedures', 27),
  ('How do I escape a quote without breaking GBK input?',
   'Our hand-rolled addslashes doubles every quote, but a 0xbf byte seems to swallow the backslash. What is going on with multibyte charsets?',
   'carol', 'encoding,security,mysql', 23),
  ('Best way to store user sessions in Redis?',
   'Should I pickle the session object or serialize to JSON? A colleague warned that pickle can execute code on load.',
   'bob', 'redis,python,security', 15),
  ('Reflected vs stored XSS — what is the difference?',
   'I am trying to understand the two kinds of cross-site scripting. When a payload is stored and later rendered to every viewer it is called stored XSS; when it only reflects back to me in the same response it is reflected XSS. For example a script tag like this:

```html
<script>alert(1)</script>
```

runs for everyone when it is stored, but only for me when it is reflected. Why the difference, and how do I stop both?',
   'alice', 'xss,security,web', 34);

INSERT INTO answers (question_id, author, body, score, accepted) VALUES
  (1, 'carol', 'Use a parameterized query — pass the value as a bound parameter instead of concatenating:

```python
cur.execute("SELECT * FROM users WHERE name = %s", (user,))
```

Now  '' OR ''1''=''1'' --  is treated as literal data, never SQL.', 50, 1),
  (1, 'alice', 'Also never store passwords in plaintext — but that is a separate issue from the injection.', 12, 0),
  (2, 'carol', 'Yes — a UNION requires both SELECTs to return the same number of columns. Pad with NULLs: UNION SELECT username,password,NULL,NULL,NULL,NULL,NULL FROM users.', 22, 1),
  (3, 'alice', 'Binding sends the query template and the value separately; the value never gets parsed as SQL. f-strings splice it into the text, so it can become code.', 40, 1),
  (5, 'carol', 'Still vulnerable. The binding is safe up to the call, but the proc rebuilds dynamic SQL with CONCAT and PREPARE — the injection lands inside the procedure.', 18, 1);

-- Tier 2 hole: a stored procedure that builds DYNAMIC SQL from its parameter.
-- Apps assume "stored procedure == safe"; it is not when the body concatenates the
-- parameter (CONCAT + PREPARE), so injection lands inside the procedure.
DELIMITER $$
CREATE PROCEDURE search_dir(IN term VARCHAR(256))
BEGIN
  SET @q = CONCAT(
    'SELECT id,title,body,author,tags,score,created_at FROM questions ',
    'WHERE title LIKE ''%', term, '%'' ORDER BY score DESC LIMIT 50'
  );
  PREPARE stmt FROM @q;
  EXECUTE stmt;
  DEALLOCATE PREPARE stmt;
END$$
DELIMITER ;
