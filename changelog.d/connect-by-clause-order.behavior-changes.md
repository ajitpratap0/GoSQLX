- `START WITH` / `CONNECT BY` is now read and written between `WHERE` and
  `GROUP BY`, the order Oracle requires. Before, the correct order with
  `GROUP BY` failed to parse. The old order is still read for Oracle and MariaDB.
