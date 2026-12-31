-- One statement on each line; see loadCases in cases.go for the format.
SELECT id FROM users ORDER BY salary DESC, id
SELECT id FROM users ORDER BY dept, id
SELECT name || '-' || dept FROM users ORDER BY id
SELECT IFNULL(dept, 'none'), IIF(salary > 90000, 'hi', 'lo') FROM users ORDER BY id
SELECT a / b, a % b, a * 1.0 / b FROM nums ORDER BY k
SELECT 7 / 2, -7 / 2, 7 / 2.0
SELECT id FROM users WHERE name LIKE 'a%' ORDER BY id
SELECT id FROM users WHERE name GLOB 'A*' ORDER BY id
SELECT id FROM users WHERE name = 'ada'
SELECT id FROM users WHERE dept IS 'eng' ORDER BY id
SELECT id FROM users WHERE dept IS NOT 'eng' ORDER BY id
SELECT GROUP_CONCAT(name, '; ') FROM (SELECT name FROM users ORDER BY id)
SELECT GROUP_CONCAT(name) FROM users WHERE id = 1
SELECT date(created_at), time(created_at) FROM users ORDER BY id
SELECT date(created_at, '+1 month') FROM users ORDER BY id
SELECT datetime(created_at, '-1 day') FROM users ORDER BY id
SELECT strftime('%Y-%m', created_at) FROM users ORDER BY id
SELECT strftime('%s', '2026-01-01')
SELECT julianday('2026-01-03') - julianday('2026-01-01')
SELECT LENGTH(name), UPPER(name), SUBSTR(name, 2, 2), SUBSTR(name, -2) FROM users ORDER BY id
SELECT INSTR(name, 'a'), REPLACE(name, 'a', 'o'), TRIM(name) FROM users ORDER BY id
SELECT ROUND(amount, 1), ROUND(amount), ABS(amount) FROM orders ORDER BY id
SELECT CAST(salary AS INTEGER), CAST(id AS TEXT) FROM users ORDER BY id
SELECT TOTAL(amount), SUM(amount), AVG(amount) FROM orders
SELECT MAX(a, b), MIN(a, b) FROM nums ORDER BY k
SELECT MAX(a), MIN(b) FROM nums
SELECT COUNT(DISTINCT dept), COUNT(*) FILTER (WHERE active) FROM users
SELECT id FROM orders ORDER BY id LIMIT 2 OFFSET 1
SELECT id, ROW_NUMBER() OVER (ORDER BY salary DESC, id) FROM users ORDER BY id
SELECT id, SUM(amount) OVER (ORDER BY id ROWS BETWEEN 2 PRECEDING AND CURRENT ROW) FROM orders ORDER BY id
WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM c WHERE x < 5) SELECT x FROM c ORDER BY x
SELECT id FROM users EXCEPT SELECT user_id FROM orders ORDER BY id
SELECT typeof(1), typeof('a')
SELECT hex('a'), quote('it''s'), char(65), unicode('A')
SELECT printf('%05d', 42), format('%.2f', 3.14159)
SELECT COALESCE(a, b, 0), NULLIF(a, 7) FROM nums ORDER BY k
SELECT 5 & 3, 5 | 3, ~5, 1 << 3
SELECT id FROM users WHERE id IN (SELECT user_id FROM orders) ORDER BY id
SELECT "name" FROM users WHERE [id] = 1
SELECT name FROM users WHERE `id` = 1
SELECT CASE WHEN active THEN 'y' ELSE 'n' END FROM users ORDER BY id
SELECT TRUE, FALSE, TRUE = 1
SELECT log(100), ln(10), pow(2, 3), sqrt(16)
SELECT dept, SUM(salary) FROM users GROUP BY 1 ORDER BY 1
SELECT x'41' = 'A', 'a' = 'A'
SELECT json_extract('{"a": 5}', '$.a')
SELECT u.id, o.id FROM users u LEFT JOIN orders o ON o.user_id = u.id ORDER BY u.id, o.id
SELECT concat(name, dept), concat_ws('-', name, dept) FROM users ORDER BY id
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
INSERT INTO users (id, name) VALUES (1, 'dup'), (6, 'new') ON CONFLICT (id) DO UPDATE SET name = EXCLUDED.name
? SELECT id, name, dept, salary FROM users ORDER BY id
INSERT INTO users (id, name) VALUES (1, 'dup'), (6, 'new') ON CONFLICT (id) DO NOTHING
? SELECT id, name, dept, salary FROM users ORDER BY id
CREATE TABLE items (id INT PRIMARY KEY, name VARCHAR(20) NOT NULL DEFAULT 'x', price NUMERIC(10,2), qty INT DEFAULT 1, ok BOOLEAN DEFAULT TRUE, CHECK (qty >= 0)); INSERT INTO items (id, price) VALUES (1, 10.5); INSERT INTO items (id, name, qty) VALUES (2, 'b', 3)
? SELECT id, name, price, qty FROM items ORDER BY id
CREATE VIEW totals AS SELECT user_id AS id, SUM(amount) AS total FROM orders WHERE user_id IS NOT NULL GROUP BY user_id
? SELECT id, total FROM totals ORDER BY id
