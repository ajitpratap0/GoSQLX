-- One statement on each line; see loadCases in cases.go for the format.
SELECT id FROM users ORDER BY salary DESC, id
SELECT id FROM users ORDER BY dept, id
SELECT id, amount FROM orders ORDER BY amount DESC, id LIMIT 1, 3
SELECT CONCAT(name, '-', dept) FROM users ORDER BY id
SELECT CONCAT(name, 1), CONCAT_WS(',', name, dept) FROM users ORDER BY id
SELECT IFNULL(dept, 'none'), IF(salary > 90000, 'hi', 'lo') FROM users ORDER BY id
SELECT a / b, a DIV b, a % b, a MOD b FROM nums ORDER BY k
SELECT 7 / 2, 7 DIV 2, -7 / 2, -7 DIV 2, 1 / 0
SELECT name || email FROM users ORDER BY id
SELECT id FROM users WHERE name = 'ada' ORDER BY id
SELECT id FROM users WHERE name LIKE 'a%' ORDER BY id
SELECT id FROM users WHERE name REGEXP '^a' ORDER BY id
SELECT id FROM users WHERE name <=> NULL OR dept <=> 'eng' ORDER BY id
SELECT id FROM users WHERE active ORDER BY id
SELECT id FROM users WHERE active = 1 ORDER BY id
SELECT id FROM users WHERE NOT active ORDER BY id
SELECT id FROM users WHERE id IN (1, 2) AND dept <> 'ops' ORDER BY id
SELECT id FROM users WHERE (id > 2) XOR (dept = 'eng') ORDER BY id
SELECT GROUP_CONCAT(name) FROM users
SELECT GROUP_CONCAT(name ORDER BY id SEPARATOR '; ') FROM users
SELECT dept, GROUP_CONCAT(DISTINCT dept ORDER BY dept DESC) FROM users GROUP BY dept ORDER BY dept
SELECT DATE_FORMAT(created_at, '%Y-%m-%d') FROM users ORDER BY id
SELECT DATE_FORMAT(created_at, '%d/%m/%Y %H:%i') FROM users ORDER BY id
SELECT DATE_ADD(created_at, INTERVAL 1 MONTH) FROM users ORDER BY id
SELECT DATE_SUB(ordered_on, INTERVAL 7 DAY) FROM orders ORDER BY id
SELECT ordered_on + INTERVAL 1 DAY FROM orders ORDER BY id
SELECT DATEDIFF(ordered_on, '2026-01-01') FROM orders ORDER BY id
SELECT TIMESTAMPDIFF(DAY, created_at, '2026-04-01') FROM users ORDER BY id
SELECT TIMESTAMPDIFF(MONTH, created_at, '2026-04-01') FROM users ORDER BY id
SELECT YEAR(created_at), MONTH(created_at), DAY(created_at) FROM users ORDER BY id
SELECT HOUR(created_at), MINUTE(created_at), SECOND(created_at) FROM users ORDER BY id
SELECT DAYOFWEEK(created_at), WEEKDAY(created_at), DAYOFYEAR(created_at) FROM users ORDER BY id
SELECT QUARTER(created_at), WEEK(created_at), DAYNAME(created_at) FROM users ORDER BY id
SELECT LAST_DAY(ordered_on) FROM orders ORDER BY id
SELECT DATE(created_at) FROM users ORDER BY id
SELECT UNIX_TIMESTAMP('2026-01-01 00:00:00')
SELECT STR_TO_DATE('2026-02-03', '%Y-%m-%d')
SELECT CHAR_LENGTH(name), LENGTH(name), UPPER(name), LCASE(name) FROM users ORDER BY id
SELECT SUBSTRING(name, 2, 2), SUBSTR(name, -2), MID(name, 1, 2) FROM users ORDER BY id
SELECT LOCATE('a', name), INSTR(name, 'a') FROM users ORDER BY id
SELECT SUBSTRING_INDEX(email, '@', 1), SUBSTRING_INDEX(email, '@', -1) FROM users ORDER BY id
SELECT LEFT(name, 2), RIGHT(name, 2), REVERSE(name), REPEAT(name, 2) FROM users ORDER BY id
SELECT LPAD(name, 6, '*'), TRIM(s), REPLACE(name, 'a', 'o') FROM users JOIN nums ON k = id ORDER BY k
SELECT ROUND(amount, 1), ROUND(amount), TRUNCATE(amount, 1), CEILING(amount), FLOOR(amount) FROM orders ORDER BY id
SELECT ROUND(f), ROUND(f, 1) FROM nums ORDER BY k
SELECT CAST(salary AS SIGNED), CAST(id AS CHAR) FROM users ORDER BY id
SELECT CAST('12abc' AS SIGNED), '3' + 4
SELECT POW(b, 2), SQRT(b * b), LN(b * b), LOG(b * b), LOG10(b * b) FROM nums ORDER BY k
SELECT GREATEST(a, b), LEAST(a, b) FROM nums ORDER BY k
SELECT NULLIF(a, 7), COALESCE(a, b) FROM nums ORDER BY k
SELECT STDDEV(salary), VARIANCE(salary), STD(salary) FROM users
SELECT COUNT(DISTINCT dept, active) FROM users
SELECT COUNT(DISTINCT s) FROM nums
SELECT SUM(active), AVG(active) FROM users
SELECT SUM(dept = 'eng') FROM users
SELECT dept, COUNT(*) AS c FROM users GROUP BY dept HAVING c > 1 ORDER BY c, dept
SELECT dept, COUNT(*) FROM users GROUP BY dept WITH ROLLUP
SELECT u.name, o.amount FROM users u LEFT JOIN orders o USING (id) ORDER BY u.id
SELECT u.id, o.id FROM users u LEFT JOIN orders o ON o.user_id = u.id ORDER BY u.id, o.id
SELECT u.id, o.id FROM users u STRAIGHT_JOIN orders o ON o.user_id = u.id ORDER BY o.id
SELECT id, ROW_NUMBER() OVER (PARTITION BY dept ORDER BY salary DESC, id) FROM users ORDER BY id
SELECT id, RANK() OVER (ORDER BY salary DESC) FROM users ORDER BY id
SELECT id, SUM(amount) OVER (ORDER BY id) FROM orders ORDER BY id
SELECT id, LAG(amount) OVER (ORDER BY id) FROM orders ORDER BY id
WITH RECURSIVE r AS (SELECT 1 AS n UNION ALL SELECT n + 1 FROM r WHERE n < 5) SELECT n FROM r ORDER BY n
SELECT id FROM users UNION SELECT user_id FROM orders ORDER BY id
SELECT id FROM users UNION ALL SELECT user_id FROM orders ORDER BY id LIMIT 4
SELECT CASE WHEN active THEN 'y' ELSE 'n' END FROM users ORDER BY id
SELECT FIELD(dept, 'ops', 'eng') FROM users ORDER BY id
SELECT ELT(2, 'a', 'b', 'c'), FIND_IN_SET('b', 'a,b,c')
SELECT 5 & 3, 5 | 3, 5 ^ 3, 1 << 3, ~0 & 7
SELECT !active FROM users ORDER BY id
SELECT "double quoted", 'it''s', 'a\\b'
SELECT MD5(name), SHA1(name) FROM users ORDER BY id
SELECT HEX(255), HEX('a'), CONV('ff', 16, 10), BIN(5)
SELECT id FROM orders WHERE status != 'paid' ORDER BY id
SELECT id FROM orders WHERE ordered_on BETWEEN '2026-01-01' AND '2026-02-28' ORDER BY id
SELECT id FROM users WHERE id NOT IN (SELECT user_id FROM orders) ORDER BY id
SELECT id FROM orders o WHERE amount > (SELECT AVG(amount) FROM orders) ORDER BY id
SELECT ISNULL(dept), ISNULL(salary) FROM users ORDER BY id
SELECT DISTINCT dept FROM users ORDER BY dept DESC
SELECT DATE_FORMAT(created_at, '%W %M') FROM users ORDER BY id
SELECT EXTRACT(YEAR FROM created_at), EXTRACT(YEAR_MONTH FROM created_at) FROM users ORDER BY id
SELECT SPACE(3) = '   ', STRCMP('a', 'b'), ASCII('a'), CHAR(65)
SELECT name FROM users ORDER BY name
SELECT MAX(s), MIN(s) FROM nums
SELECT s, COUNT(*) FROM nums GROUP BY s ORDER BY s
SELECT TRUE, FALSE, TRUE + 1
SELECT REGEXP_REPLACE(name, '[aeiou]', '_') FROM users ORDER BY id
SELECT ANY_VALUE(dept) FROM users WHERE dept = 'eng'
SELECT JSON_EXTRACT('{"a": 1}', '$.a')
SELECT CAST('2026-01-05' AS DATE), CAST('2026-01-05 10:00:00' AS DATETIME)
SELECT MAKEDATE(2026, 32), PERIOD_DIFF(202603, 202601), TO_DAYS('2026-01-02') - TO_DAYS('2026-01-01')
SELECT FROM_UNIXTIME(0) IS NULL
SELECT CONCAT(name, NULL, dept) FROM users ORDER BY id
SELECT CONCAT(CONCAT(name, dept), email) FROM users ORDER BY id
SELECT id FROM users WHERE CONCAT(name, email) = 'Cleo' ORDER BY id
SELECT CONCAT(name) FROM users ORDER BY id
SELECT CONCAT('a', 'b')
SELECT CONCAT(id, '-', dept) FROM users ORDER BY id
SELECT dept, MAX(CONCAT(dept, email)) FROM users GROUP BY dept ORDER BY dept
SELECT CONCAT_WS(NULL, name, dept) FROM users ORDER BY id
SELECT CONCAT_WS(dept, name, email) FROM users ORDER BY id
SELECT CONCAT_WS('-', 'a', 'b')
SELECT LOG(2, 8), LOG(10, 100), LOG(100)
SELECT LOG(f * f + 1) FROM nums ORDER BY k
SELECT STDDEV(salary) OVER (PARTITION BY dept ORDER BY id) FROM users ORDER BY id
SELECT dept, STDDEV(salary) FROM users GROUP BY dept ORDER BY dept
SELECT SUBSTR(name, a) FROM users JOIN nums ON k = id ORDER BY id
SELECT SUBSTR(name, a, 2) FROM users JOIN nums ON k = id ORDER BY id
SELECT SUBSTR(name, 0) FROM users ORDER BY id
SELECT SUBSTR(name, 0, 2) FROM users ORDER BY id
SELECT SUBSTR(name, 1 - 2, 3) FROM users ORDER BY id
SELECT id FROM users WHERE name LIKE '%\_1' ORDER BY id
SELECT id FROM users WHERE name LIKE '%!_1' ESCAPE '!' ORDER BY id
SELECT id FROM users WHERE name NOT LIKE '%\_1' ORDER BY id

-- Statements that write. The query after them reads the result.
UPDATE users SET salary = salary + 1, name = UPPER(name) WHERE id > 2
? SELECT id, name, dept, salary FROM users ORDER BY id
DELETE FROM users WHERE id = 3
? SELECT id, name, dept, salary FROM users ORDER BY id
INSERT INTO users (id, name, dept) VALUES (6, 'O''Hara', 'eng'), (7, 'é', NULL)
? SELECT id, name, dept, salary FROM users ORDER BY id
INSERT INTO users (id, name, salary) SELECT id + 10, name, salary * 2 FROM users WHERE salary IS NOT NULL
? SELECT id, name, dept, salary FROM users ORDER BY id
UPDATE users SET dept = 'x' WHERE id IN (SELECT user_id FROM orders WHERE status = 'paid')
? SELECT id, name, dept, salary FROM users ORDER BY id
DELETE FROM users WHERE NOT EXISTS (SELECT 1 FROM orders WHERE orders.user_id = users.id)
? SELECT id, name, dept, salary FROM users ORDER BY id
INSERT INTO users (id, name) VALUES (1, 'dup'), (6, 'new') ON DUPLICATE KEY UPDATE name = VALUES(name)
? SELECT id, name, dept, salary FROM users ORDER BY id
INSERT IGNORE INTO users (id, name) VALUES (1, 'dup'), (6, 'new')
? SELECT id, name, dept, salary FROM users ORDER BY id
REPLACE INTO users (id, name) VALUES (1, 'dup'), (6, 'new')
? SELECT id, name, dept, salary FROM users ORDER BY id
CREATE TABLE items (id INT AUTO_INCREMENT PRIMARY KEY, name VARCHAR(20) NOT NULL DEFAULT 'x', price DECIMAL(10,2), qty INT DEFAULT 1, ok TINYINT(1) DEFAULT TRUE); INSERT INTO items (price) VALUES (10.5); INSERT INTO items (name, qty) VALUES ('b', 3)
? SELECT id, name, price, qty FROM items ORDER BY id
CREATE VIEW totals AS SELECT user_id AS id, SUM(amount) AS total FROM orders WHERE user_id IS NOT NULL GROUP BY user_id
? SELECT id, total FROM totals ORDER BY id
