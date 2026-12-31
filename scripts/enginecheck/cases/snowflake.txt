-- One statement on each line; see loadCases in cases.go for the format.
SELECT IFF(salary > 90000, 'hi', 'lo') FROM users ORDER BY id
= SELECT case when salary>90000 then 'hi' else 'lo' end FROM users ORDER BY id
SELECT NVL(dept, 'none'), ZEROIFNULL(a) FROM users JOIN nums ON k = id ORDER BY id
= SELECT coalesce(dept,'none'), coalesce(a,0) FROM users JOIN nums ON k = id ORDER BY id
SELECT CONCAT(name, dept) FROM users ORDER BY id
= SELECT name||dept FROM users ORDER BY id
SELECT a / b FROM nums ORDER BY k
= SELECT a::numeric/b FROM nums ORDER BY k
SELECT id, name FROM users QUALIFY ROW_NUMBER() OVER (PARTITION BY dept ORDER BY id) = 1 ORDER BY id
= SELECT id,name FROM users WHERE id in (1,3,5) ORDER BY id
SELECT DATEADD(day, 7, ordered_on) FROM orders ORDER BY id
= SELECT ordered_on+7 FROM orders ORDER BY id
SELECT DATEDIFF('day', '2026-01-01', ordered_on) FROM orders ORDER BY id
= SELECT ordered_on-date '2026-01-01' FROM orders ORDER BY id
SELECT DATE_TRUNC('month', created_at) FROM users ORDER BY id
= SELECT date_trunc('month', created_at) FROM users ORDER BY id
SELECT LISTAGG(name, ',') WITHIN GROUP (ORDER BY id) FROM users
= SELECT string_agg(name, ',' order by id) FROM users
SELECT id::VARCHAR, salary::INT FROM users ORDER BY id
= SELECT id::varchar, salary::int FROM users ORDER BY id
SELECT SUBSTR(name, -2) FROM users ORDER BY id
= SELECT right(name,2) FROM users ORDER BY id
SELECT id FROM users ORDER BY salary DESC, id
= SELECT id FROM users ORDER BY salary DESC, id
SELECT GREATEST(a, b) FROM nums ORDER BY k
= SELECT case when a is null then null else greatest(a,b) end FROM nums ORDER BY k
SELECT STDDEV(salary), VARIANCE(salary) FROM users
= SELECT stddev_samp(salary), var_samp(salary) FROM users
SELECT SPLIT_PART(email, '@', 1), CHARINDEX('@', email) FROM users ORDER BY id
= SELECT split_part(email,'@',1), position('@' in email) FROM users ORDER BY id
SELECT id FROM users WHERE name ILIKE 'a%' ORDER BY id
= SELECT id FROM users WHERE name ILIKE 'a%' ORDER BY id
SELECT DIV0(a, 0) FROM nums WHERE k = 1
= SELECT 0
SELECT COUNT_IF(active) FROM users
= SELECT count(*) filter (where active) from users
SELECT REGEXP_REPLACE(name, '[a-z]', '') FROM users ORDER BY id
= SELECT regexp_replace(name,'[a-z]','','g') FROM users ORDER BY id
