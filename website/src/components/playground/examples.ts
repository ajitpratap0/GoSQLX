import type { TabId } from "./tabs";

export interface Example {
  label: string;
  dialect: string;
  /** Transpile target, for examples about translation. */
  target?: string;
  /** The tab that shows what the example is about. */
  tab: TabId;
  sql: string;
}

// The comment shows that Format keeps comments.
export const DEFAULT_SQL = `-- Active users with more than five orders
SELECT u.id, u.name, COUNT(o.id) AS order_count
FROM users u
LEFT JOIN orders o ON u.id = o.user_id
WHERE u.active = true
GROUP BY u.id, u.name
HAVING COUNT(o.id) > 5
ORDER BY order_count DESC
LIMIT 10;`;

export const EXAMPLES: Example[] = [
  { label: "Join", dialect: "generic", tab: "ast", sql: DEFAULT_SQL },
  {
    label: "MySQL to SQL Server",
    dialect: "mysql",
    target: "sqlserver",
    tab: "transpile",
    sql: `SELECT \`id\`, IFNULL(name, 'n/a') AS name
FROM \`users\`
WHERE email LIKE '%@example.com'
ORDER BY \`created_at\` DESC
LIMIT 10 OFFSET 20;`,
  },
  {
    label: "Messy query",
    dialect: "postgresql",
    tab: "format",
    sql: `select o.id,c.name,sum(i.qty*i.price) total from orders o
join customers c on c.id=o.customer_id join items i on i.order_id=o.id
where o.status in ('paid','shipped') and o.created_at>='2026-01-01'
group by o.id,c.name having sum(i.qty*i.price)>100 order by total desc limit 20`,
  },
  {
    label: "Injection",
    dialect: "generic",
    tab: "analyze",
    sql: `SELECT id, email
FROM users
WHERE name = 'admin' OR 1 = 1;`,
  },
  {
    label: "Typo",
    dialect: "generic",
    tab: "lint",
    sql: `SELECT id, name
FORM users
WHERE id = 1;`,
  },
];
