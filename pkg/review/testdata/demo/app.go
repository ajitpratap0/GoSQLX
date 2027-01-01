// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package demo

import "database/sql"

func receipt(db *sql.DB) error {
	var id int
	var code string
	return db.QueryRow("SELECT o.id, r.code FROM orders o LEFT JOIN receipts r ON r.order_id = o.id").
		Scan(&id, &code)
}
