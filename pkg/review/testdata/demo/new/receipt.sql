SELECT o.id, r.code FROM orders o LEFT JOIN receipts r ON r.order_id = o.id;
