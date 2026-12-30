// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package metric

import (
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/schema"
)

func TestSumMultiplicity(t *testing.T) {
	for _, tc := range []struct{ key, grain, query, want string }{
		{"", "o.id", "SUM(o.total)", "risk"},
		{", UNIQUE(order_id)", "o.id", "SUM(o.total)", "unique"},
		{", UNIQUE(order_id, id)", "o.id", "SUM(o.total)", "risk"},
		{"", "o.id", "SUM(DISTINCT o.total)", "distinct_values"},
		{"", "o.total", "SUM(o.total)", "incomplete"},
		{"", "o.id", "SUM(i.id)", "incomplete"},
	} {
		cat, e := schema.LoadCatalogFromDDL("CREATE TABLE orders(id INT PRIMARY KEY, total INT);CREATE TABLE items(id INT PRIMARY KEY, order_id INT" + tc.key + ")")
		if e != nil {
			t.Fatal(e)
		}
		got, e := Check("SELECT "+tc.query+" FROM orders o JOIN items i ON i.order_id=o.id", tc.grain, cat)
		if e != nil || got.State != tc.want {
			t.Errorf("%+v got %+v %v", tc, got, e)
		}
		if got.State == "risk" && (got.Example == nil || got.Example.Joined != 300 || got.Example.Once != 200 || got.Example.Distinct != 100) {
			t.Fatalf("%+v", got)
		}
	}
}

func TestComposite(t *testing.T) {
	cat, err := schema.LoadCatalogFromDDL("CREATE TABLE orders(tenant INT,id INT,total INT, PRIMARY KEY(tenant,id));CREATE TABLE lines(tenant INT,oid INT, UNIQUE(tenant,oid))")
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct{ on, grain, want string }{
		{"o.id=i.oid AND i.tenant=o.tenant", "o.tenant,o.id", "unique"},
		{"o.id=i.oid AND i.tenant=o.tenant", "o.id", "incomplete"},
		{"o.id=i.oid", "o.tenant,o.id", "incomplete"},
		{"o.id=i.oid OR i.tenant=o.tenant", "o.tenant,o.id", "incomplete"},
		{"o.id=i.oid AND i.tenant=o.tenant WHERE i.oid>1", "o.tenant,o.id", "incomplete"},
	} {
		r, err := Check("SELECT SUM(o.total) AS amount FROM orders o LEFT JOIN lines i ON "+tt.on, tt.grain, cat)
		if err != nil || r.State != tt.want {
			t.Errorf("%+v: %+v %v", tt, r, err)
		}
	}
}

func TestNoUniqueClaimWithCoercion(t *testing.T) {
	cat, err := schema.LoadCatalogFromDDL("CREATE TABLE orders(id INT PRIMARY KEY,total INT);CREATE TABLE lines(oid TEXT UNIQUE)")
	if err != nil {
		t.Fatal(err)
	}
	r, err := Check("SELECT SUM(o.total) FROM orders o JOIN lines i ON o.id=i.oid", "o.id", cat)
	if err != nil || r.State != "incomplete" {
		t.Errorf("mixed key domains: %+v %v", r, err)
	}
}

func TestDistinctUniqueMeasure(t *testing.T) {
	cat, err := schema.LoadCatalogFromDDL("CREATE TABLE orders(id INT PRIMARY KEY, total INT);CREATE TABLE lines(oid INT)")
	if err != nil {
		t.Fatal(err)
	}
	r, err := Check("SELECT SUM(DISTINCT o.id) FROM orders o JOIN lines i ON o.id=i.oid", "o.id", cat)
	if err != nil || r.State != "distinct_key" || r.Example != nil {
		t.Errorf("distinct parent key: %+v %v", r, err)
	}
}
