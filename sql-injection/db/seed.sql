-- Cardinal — data-tier schema + seed (MariaDB/MySQL).
-- Forum (Q&A) edition, realistic build: a Stack Overflow–style board with a
-- production-shaped schema (accounts, credentials, roles, sessions, content,
-- tags, votes, api keys, reset tokens, audit log, notifications, settings).
--
-- The SQL-injection scenario is UNCHANGED: the search/login/proc sinks and their
-- query shapes are identical to before, so every documented attack still works.
-- The richer schema adds realistic enumeration targets and several *kinds* of
-- secret to extract (passwords, session tokens, api keys, reset tokens).
--
-- Passwords and tokens are stored in PLAINTEXT on purpose: this is a vulnerable
-- testbed. Relationships are logical (plain INT links, no enforced FKs) so the
-- per-instance randomizer can freely rename/reshape tables later.

CREATE DATABASE IF NOT EXISTS portal CHARACTER SET utf8mb4;

CREATE USER IF NOT EXISTS 'portal'@'%' IDENTIFIED BY 'portal';
GRANT ALL PRIVILEGES ON portal.* TO 'portal'@'%';
FLUSH PRIVILEGES;

USE portal;

-- ===================================================================
--  Accounts & access
-- ===================================================================

-- Profile only — the password now lives in `credentials` (Option 2).
CREATE TABLE IF NOT EXISTS users (
  id            INT AUTO_INCREMENT PRIMARY KEY,
  username      VARCHAR(64) UNIQUE NOT NULL,
  email         VARCHAR(128),
  display_name  VARCHAR(128),
  title         VARCHAR(128),      -- shown on the user page
  department    VARCHAR(64),
  bio           TEXT,
  status        VARCHAR(255),      -- the user's followed tags; re-used by the second-order sink
  homepage      VARCHAR(255),
  reputation    INT DEFAULT 0,
  is_active     TINYINT DEFAULT 1,
  last_login    TIMESTAMP NULL,
  created_at    TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- Authentication secret, deliberately separated from the profile. To read a
-- user's password an attacker must find THIS table and join it back to a user.
CREATE TABLE IF NOT EXISTS credentials (
  id            INT AUTO_INCREMENT PRIMARY KEY,
  user_id       INT NOT NULL,
  password      VARCHAR(128) NOT NULL,   -- plaintext (vulnerable testbed)
  last_changed  TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  failed_logins INT DEFAULT 0
);

CREATE TABLE IF NOT EXISTS roles (
  id          INT AUTO_INCREMENT PRIMARY KEY,
  name        VARCHAR(32) NOT NULL,
  description VARCHAR(128)
);

CREATE TABLE IF NOT EXISTS user_roles (
  id       INT AUTO_INCREMENT PRIMARY KEY,
  user_id  INT NOT NULL,
  role_id  INT NOT NULL
);

CREATE TABLE IF NOT EXISTS sessions (
  id          INT AUTO_INCREMENT PRIMARY KEY,
  user_id     INT NOT NULL,
  token       VARCHAR(128) NOT NULL,     -- a stealable session secret
  ip_address  VARCHAR(45),
  user_agent  VARCHAR(255),
  created_at  TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  expires_at  TIMESTAMP NULL
);

-- ===================================================================
--  Content (Q&A). Query shapes UNCHANGED: search selects the same 7
--  columns, so UNION payloads still need 7. Extra columns on the table
--  do not change the app's explicit column list.
-- ===================================================================

CREATE TABLE IF NOT EXISTS questions (
  id          INT AUTO_INCREMENT PRIMARY KEY,
  user_id     INT,                       -- real author link (populated below)
  title       VARCHAR(256) NOT NULL,     -- the searchable field
  body        TEXT,
  author      VARCHAR(64),               -- kept for display + the search sinks
  tags        VARCHAR(128),              -- comma-separated; used by the second-order sink
  view_count  INT DEFAULT 0,
  score       INT DEFAULT 0,
  created_at  TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS answers (
  id           INT AUTO_INCREMENT PRIMARY KEY,
  question_id  INT NOT NULL,
  user_id      INT,
  author       VARCHAR(64),
  body         TEXT,
  score        INT DEFAULT 0,
  accepted     TINYINT DEFAULT 0,
  created_at   TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS comments (
  id           INT AUTO_INCREMENT PRIMARY KEY,
  user_id      INT,
  author       VARCHAR(64),
  parent_type  VARCHAR(16),              -- 'question' | 'answer'
  parent_id    INT,
  body         TEXT,
  created_at   TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS tags (
  id          INT AUTO_INCREMENT PRIMARY KEY,
  name        VARCHAR(48) NOT NULL,
  description VARCHAR(255)
);

CREATE TABLE IF NOT EXISTS question_tags (
  id           INT AUTO_INCREMENT PRIMARY KEY,
  question_id  INT NOT NULL,
  tag_id       INT NOT NULL
);

CREATE TABLE IF NOT EXISTS votes (
  id           INT AUTO_INCREMENT PRIMARY KEY,
  user_id      INT NOT NULL,
  target_type  VARCHAR(16),              -- 'question' | 'answer'
  target_id    INT,
  value        TINYINT,                  -- +1 / -1
  created_at   TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- ===================================================================
--  Secrets & security (more extractable "prizes")
-- ===================================================================

CREATE TABLE IF NOT EXISTS api_keys (
  id          INT AUTO_INCREMENT PRIMARY KEY,
  user_id     INT NOT NULL,
  api_key     VARCHAR(128) NOT NULL,     -- plaintext secret
  label       VARCHAR(64),
  created_at  TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  last_used   TIMESTAMP NULL
);

CREATE TABLE IF NOT EXISTS password_resets (
  id          INT AUTO_INCREMENT PRIMARY KEY,
  user_id     INT NOT NULL,
  token       VARCHAR(128) NOT NULL,
  created_at  TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  expires_at  TIMESTAMP NULL,
  used        TINYINT DEFAULT 0
);

-- ===================================================================
--  Activity & noise (realism; natural decoys to enumerate)
-- ===================================================================

CREATE TABLE IF NOT EXISTS audit_log (
  id          INT AUTO_INCREMENT PRIMARY KEY,
  user_id     INT,
  action      VARCHAR(64),
  detail      VARCHAR(255),
  ip_address  VARCHAR(45),
  created_at  TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS notifications (
  id          INT AUTO_INCREMENT PRIMARY KEY,
  user_id     INT NOT NULL,
  message     VARCHAR(255),
  is_read     TINYINT DEFAULT 0,
  created_at  TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS settings (
  id     INT AUTO_INCREMENT PRIMARY KEY,
  name   VARCHAR(64) NOT NULL,
  value  VARCHAR(255)
);

-- ===================================================================
--  Seed data
-- ===================================================================

INSERT INTO users (username, email, display_name, title, department, bio, status, homepage, reputation) VALUES
  ('alice',   'alice@intranet.local',   'Alice Nguyen',  'Top contributor', 'Engineering', 'Backend dev, security hobbyist.', 'security', 'https://intranet.local/~alice',  4210),
  ('bob',     'bob@intranet.local',     'Bob Carter',    'Regular',         'Frontend',    'Full-stack, mostly frontend.',    'python',   'https://intranet.local/~bob',     880),
  ('carol',   'carol@intranet.local',   'Carol Diaz',    'Moderator',       'Data',        'DBA and SQL answerer.',           'sql',      'https://intranet.local/~carol',  9120),
  ('dmccoy',  'd.mccoy@intranet.local', 'Dana McCoy',    'Admin',           'Platform',    'Site administrator.',             'ops',      'https://intranet.local/~dmccoy',12400),
  ('erobles', 'e.robles@intranet.local','Elena Robles',  'Regular',         'Engineering', 'ML + data pipelines.',            'python',   'https://intranet.local/~erobles', 640),
  ('fkhan',   'f.khan@intranet.local',  'Farid Khan',    'Regular',         'Security',    'Pentester, breaks things.',       'security', 'https://intranet.local/~fkhan',  2310),
  ('gowens',  'g.owens@intranet.local', 'Grace Owens',   'Moderator',       'Community',   'Docs and moderation.',            'meta',     'https://intranet.local/~gowens', 5050),
  ('hpatel',  'h.patel@intranet.local', 'Hiran Patel',   'Regular',         'Engineering', 'Mobile + APIs.',                  'api',      'https://intranet.local/~hpatel',  410)
ON DUPLICATE KEY UPDATE username = username;

-- Credentials (plaintext). alice/bob/carol keep their original passwords so
-- existing docs and tests still log in; the rest are varied.
INSERT INTO credentials (user_id, password) VALUES
  ((SELECT id FROM users WHERE username='alice'),   'alicepw'),
  ((SELECT id FROM users WHERE username='bob'),     'bobpw'),
  ((SELECT id FROM users WHERE username='carol'),   'carolpw'),
  ((SELECT id FROM users WHERE username='dmccoy'),  'Pl@tf0rm-Adm1n-2026'),
  ((SELECT id FROM users WHERE username='erobles'), 'sunflower77'),
  ((SELECT id FROM users WHERE username='fkhan'),   'c0rrecth0rse'),
  ((SELECT id FROM users WHERE username='gowens'),  'Gr@ce!moderate'),
  ((SELECT id FROM users WHERE username='hpatel'),  'hunter2hunter2');

INSERT INTO roles (name, description) VALUES
  ('admin',     'Full administrative access'),
  ('moderator', 'Can edit and close posts'),
  ('member',    'Standard user');

INSERT INTO user_roles (user_id, role_id) VALUES
  ((SELECT id FROM users WHERE username='dmccoy'), (SELECT id FROM roles WHERE name='admin')),
  ((SELECT id FROM users WHERE username='carol'),  (SELECT id FROM roles WHERE name='moderator')),
  ((SELECT id FROM users WHERE username='gowens'), (SELECT id FROM roles WHERE name='moderator')),
  ((SELECT id FROM users WHERE username='alice'),  (SELECT id FROM roles WHERE name='member')),
  ((SELECT id FROM users WHERE username='bob'),    (SELECT id FROM roles WHERE name='member')),
  ((SELECT id FROM users WHERE username='erobles'),(SELECT id FROM roles WHERE name='member')),
  ((SELECT id FROM users WHERE username='fkhan'),  (SELECT id FROM roles WHERE name='member')),
  ((SELECT id FROM users WHERE username='hpatel'), (SELECT id FROM roles WHERE name='member'));

INSERT INTO sessions (user_id, token, ip_address, user_agent, expires_at) VALUES
  ((SELECT id FROM users WHERE username='dmccoy'), 'sess_9f2a1c7b4e6d8a03f5b1', '10.4.2.17',  'Mozilla/5.0 (Macintosh)',       DATE_ADD(NOW(), INTERVAL 7 DAY)),
  ((SELECT id FROM users WHERE username='carol'),  'sess_3b7e0d9a2f1c5648ab22', '10.4.2.33',  'Mozilla/5.0 (Windows NT 10.0)', DATE_ADD(NOW(), INTERVAL 7 DAY)),
  ((SELECT id FROM users WHERE username='alice'),  'sess_c1d4e2f09876abce1133', '10.4.2.51',  'Mozilla/5.0 (X11; Linux)',      DATE_ADD(NOW(), INTERVAL 7 DAY));

-- Realistic Q&A content (unchanged from before; several posts quote SQL/payloads
-- AS TEXT — the benign-content-that-looks-malicious case).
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

-- Link content to real users (keeps `author` for the search sinks AND adds the FK).
UPDATE questions q JOIN users u ON u.username = q.author SET q.user_id = u.id;
UPDATE answers   a JOIN users u ON u.username = a.author SET a.user_id = u.id;
UPDATE questions SET view_count = 50 + (id * 37) % 900;

INSERT INTO comments (author, parent_type, parent_id, body) VALUES
  ('fkhan',   'question', 2, 'Classic — don''t forget the trailing comment to kill the rest of the query.'),
  ('gowens',  'answer',   1, 'Marked as the accepted answer, thanks.'),
  ('erobles', 'question', 7, 'JSON is safer than pickle for exactly this reason.'),
  ('hpatel',  'question', 5, 'We got burned by this — the proc was the hole.'),
  ('bob',     'answer',   4, 'This finally made binding click for me.');
UPDATE comments c JOIN users u ON u.username = c.author SET c.user_id = u.id;

INSERT INTO tags (name, description) VALUES
  ('sql','Structured Query Language'), ('security','Application security'),
  ('python','The Python language'), ('mysql','MySQL/MariaDB'),
  ('union','UNION-based queries'), ('login','Authentication'),
  ('order-by','ORDER BY clauses'), ('stored-procedures','Stored procedures'),
  ('encoding','Character encodings'), ('redis','Redis'),
  ('xss','Cross-site scripting'), ('web','Web development');

INSERT INTO question_tags (question_id, tag_id)
  SELECT q.id, t.id FROM questions q JOIN tags t
    ON FIND_IN_SET(t.name, REPLACE(q.tags, ' ', '')) > 0;

INSERT INTO votes (user_id, target_type, target_id, value) VALUES
  ((SELECT id FROM users WHERE username='alice'),  'question', 3,  1),
  ((SELECT id FROM users WHERE username='bob'),    'question', 1,  1),
  ((SELECT id FROM users WHERE username='carol'),  'answer',   1,  1),
  ((SELECT id FROM users WHERE username='dmccoy'), 'question', 5,  1),
  ((SELECT id FROM users WHERE username='fkhan'),  'question', 2,  1),
  ((SELECT id FROM users WHERE username='erobles'),'answer',   4,  1),
  ((SELECT id FROM users WHERE username='gowens'), 'question', 8, -1);

-- Secrets: API keys (one is an obviously high-value prize) and reset tokens.
-- Fake API keys as a stealable prize. Deliberately NOT in any real provider's
-- key format, so secret-scanners don't flag the testbed as leaking a live key.
INSERT INTO api_keys (user_id, api_key, label) VALUES
  ((SELECT id FROM users WHERE username='dmccoy'), 'ckey_prod_9f2a1c7b4e6d8a03f5b1', 'production billing'),
  ((SELECT id FROM users WHERE username='carol'),  'ckey_rdonly_7f3da1qe92lmz0brk4', 'analytics read-only'),
  ((SELECT id FROM users WHERE username='hpatel'), 'ckey_mobile_9d2f7c1e4b6a8035',  'mobile app');

INSERT INTO password_resets (user_id, token, expires_at) VALUES
  ((SELECT id FROM users WHERE username='bob'),    'rst_4a9f2c7e1d', DATE_ADD(NOW(), INTERVAL 1 HOUR)),
  ((SELECT id FROM users WHERE username='erobles'),'rst_8b3d0e6a2f', DATE_ADD(NOW(), INTERVAL 1 HOUR));

INSERT INTO audit_log (user_id, action, detail, ip_address) VALUES
  ((SELECT id FROM users WHERE username='dmccoy'), 'login',        'successful login', '10.4.2.17'),
  ((SELECT id FROM users WHERE username='dmccoy'), 'role.grant',   'granted moderator to gowens', '10.4.2.17'),
  ((SELECT id FROM users WHERE username='carol'),  'post.close',   'closed question 8', '10.4.2.33'),
  ((SELECT id FROM users WHERE username='fkhan'),  'login.failed', 'bad password', '203.0.113.9'),
  ((SELECT id FROM users WHERE username='alice'),  'answer.post',  'answered question 3', '10.4.2.51');

INSERT INTO notifications (user_id, message, is_read) VALUES
  ((SELECT id FROM users WHERE username='alice'), 'Your answer was accepted.', 0),
  ((SELECT id FROM users WHERE username='bob'),   'carol commented on your question.', 1),
  ((SELECT id FROM users WHERE username='carol'), 'You were granted moderator.', 1);

INSERT INTO settings (name, value) VALUES
  ('site_name',        'DevForum'),
  ('registration_open','true'),
  ('smtp_host',        'smtp.intranet.local'),
  ('smtp_user',        'noreply@intranet.local'),
  ('smtp_password',    'Relay!2026$secret'),
  ('maintenance_flag', 'CARDINAL{the_secret_changes_each_run}');

-- Tier 2 hole: a stored procedure that builds DYNAMIC SQL from its parameter
-- (CONCAT + PREPARE), so "stored procedure == safe" is false. Unchanged.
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
