-- One statement on each line; see loadCases in cases.go for the format.
SELECT NVL(dept, 'none') FROM users ORDER BY id
= SELECT COALESCE(dept,'none') FROM users ORDER BY id
SELECT NVL2(dept, 'y', 'n') FROM users ORDER BY id
= SELECT case when dept is null then 'n' else 'y' end FROM users ORDER BY id
SELECT name || '-' || dept FROM users ORDER BY id
= SELECT concat(name,'-',dept) FROM users ORDER BY id
SELECT DECODE(dept, 'eng', 1, 'ops', 2, NULL, 0, 9) FROM users ORDER BY id
= SELECT case dept when 'eng' then 1 when 'ops' then 2 else 0 end FROM users ORDER BY id
SELECT id FROM users WHERE ROWNUM <= 2
= SELECT id FROM users LIMIT 2
SELECT 7 / 2 FROM dual
= SELECT 3.5
SELECT a / b FROM nums ORDER BY k
= SELECT a::numeric/b FROM nums ORDER BY k
SELECT TO_CHAR(created_at, 'YYYY-MM-DD') FROM users ORDER BY id
= SELECT TO_CHAR(created_at,'YYYY-MM-DD') FROM users ORDER BY id
SELECT ADD_MONTHS(ordered_on, 1) FROM orders WHERE id = 12
= SELECT date '2026-03-31'
SELECT TRUNC(created_at) FROM users ORDER BY id
= SELECT created_at::date FROM users ORDER BY id
SELECT INSTR(name, 'a') FROM users ORDER BY id
= SELECT position('a' in name) FROM users ORDER BY id
SELECT SUBSTR(name, -2) FROM users ORDER BY id
= SELECT right(name,2) FROM users ORDER BY id
SELECT LISTAGG(name, ',') WITHIN GROUP (ORDER BY id) FROM users
= SELECT string_agg(name, ',' order by id) FROM users
SELECT id FROM users MINUS SELECT user_id FROM orders ORDER BY 1
= SELECT id FROM users EXCEPT SELECT user_id FROM orders ORDER BY 1
SELECT id, LEVEL FROM users START WITH manager_id IS NULL CONNECT BY PRIOR id = manager_id
= select 1,1
SELECT u.id, o.id FROM users u, orders o WHERE u.id = o.user_id(+) ORDER BY u.id, o.id
= SELECT u.id,o.id FROM users u left join orders o on u.id=o.user_id ORDER BY 1,2
SELECT STDDEV(salary), VARIANCE(salary) FROM users
= SELECT stddev_samp(salary), var_samp(salary) FROM users
SELECT GREATEST(a, b) FROM nums ORDER BY k
= SELECT case when a is null then null else greatest(a,b) end FROM nums ORDER BY k
SELECT LENGTH(name), LOG(10, 100), LN(1) FROM users ORDER BY id
= SELECT length(name), 2, 0 FROM users ORDER BY id
SELECT ordered_on + 7 FROM orders ORDER BY id
= SELECT ordered_on+7 FROM orders ORDER BY id
