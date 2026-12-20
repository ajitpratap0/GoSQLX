// Copyright 2026 GoSQLX Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package mysql_test

import (
	"context"
	"database/sql"
	"fmt"
	"net"
	"os"
	"os/exec"
	"reflect"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/go-sql-driver/mysql"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"

	dbschema "github.com/ajitpratap0/GoSQLX/pkg/schema/db"
	myschema "github.com/ajitpratap0/GoSQLX/pkg/schema/mysql"
)

// isDockerAvailable checks whether the Docker daemon is reachable.
// Returns false on macOS CI runners that have no Docker installed.
func isDockerAvailable() bool {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "docker", "info")
	return cmd.Run() == nil
}

// startMySQL starts a MySQL 8.0 container loaded with the shared fixture.
func startMySQL(t *testing.T) *sql.DB {
	t.Helper()
	return startMySQLImage(t, "mysql:8.0", map[string]string{
		"MYSQL_ROOT_PASSWORD": "root",
		"MYSQL_DATABASE":      "testdb",
	}, wait.ForLog("port: 3306  MySQL Community Server"))
}

// startMariaDB starts a MariaDB container loaded with the same fixture. The
// loader targets the MySQL information_schema layout, which MariaDB shares.
func startMariaDB(t *testing.T) *sql.DB {
	t.Helper()
	// The init-phase temporary server logs "port: 0", so this matches only the
	// real server.
	return startMySQLImage(t, "mariadb:11.4", map[string]string{
		"MARIADB_ROOT_PASSWORD": "root",
		"MARIADB_DATABASE":      "testdb",
	}, wait.ForLog("port: 3306  mariadb.org binary distribution"))
}

// sharedServer is one started container, shared by every test of the
// package that asks for its image. The tests only read the fixture schema,
// so one server serves them all; each test still opens its own *sql.DB, so
// pool settings such as SetMaxOpenConns stay per test. A server per test
// cost CI one MySQL start (~10s, far more on a loaded runner) per test.
type sharedServer struct {
	once      sync.Once
	dsn       string
	skip      string // non-empty: every test of the image skips with it
	err       error  // non-nil: every test of the image fails with it
	container testcontainers.Container
}

var (
	serversMu sync.Mutex
	servers   = map[string]*sharedServer{}
)

// TestMain terminates the shared containers once every test has run.
func TestMain(m *testing.M) {
	code := m.Run()
	serversMu.Lock()
	for _, srv := range servers {
		if srv.container != nil {
			_ = srv.container.Terminate(context.Background())
		}
	}
	serversMu.Unlock()
	os.Exit(code)
}

// startMySQLImage returns a connection to a MySQL-protocol server from image
// holding the shared fixture in its testdb database. The first caller per
// image starts the container and loads the fixture; later callers reuse it,
// and a start that skipped or failed skips or fails them the same way.
func startMySQLImage(t *testing.T, image string, env map[string]string, waitFor wait.Strategy) *sql.DB {
	t.Helper()
	if testing.Short() {
		t.Skip("skipping testcontainers test in -short mode")
	}
	if runtime.GOOS == "windows" {
		t.Skip("Testcontainers not supported on Windows CI")
	}
	serversMu.Lock()
	srv, ok := servers[image]
	if !ok {
		srv = &sharedServer{}
		servers[image] = srv
	}
	serversMu.Unlock()
	srv.once.Do(func() { srv.start(t, image, env, waitFor) })
	if srv.skip != "" {
		t.Skip(srv.skip)
	}
	if srv.err != nil {
		t.Fatalf("%s: %v", image, srv.err)
	}
	db, err := sql.Open("mysql", srv.dsn)
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

// start starts the container and loads the fixture. It records a skip reason
// or an error rather than ending the calling test, so every test sharing the
// server reports the same outcome.
func (srv *sharedServer) start(t *testing.T, image string, env map[string]string, waitFor wait.Strategy) {
	t.Helper()
	if !isDockerAvailable() {
		srv.skip = "Docker not available, skipping integration test"
		return
	}
	ctx := context.Background()
	// Bound the container start by the test binary's deadline. A slow image
	// pull or server init on CI otherwise runs into the -timeout panic, which
	// fails the whole package instead of skipping this integration test.
	startCtx, cancel := containerStartContext(ctx, t)
	defer cancel()
	req := testcontainers.ContainerRequest{
		Image:        image,
		ExposedPorts: []string{"3306/tcp"},
		Env:          env,
		WaitingFor:   waitFor,
	}

	// Recover from testcontainers panics (e.g. rootless Docker on Windows).
	var c testcontainers.Container
	var err error
	func() {
		defer func() {
			if r := recover(); r != nil {
				srv.skip = fmt.Sprintf("testcontainers panicked: %v", r)
			}
		}()
		c, err = testcontainers.GenericContainer(startCtx, testcontainers.GenericContainerRequest{
			ContainerRequest: req,
			Started:          true,
		})
	}()
	if srv.skip != "" {
		return
	}
	if err != nil {
		if startCtx.Err() != nil {
			srv.skip = fmt.Sprintf("container start exceeded its time budget (%v): %v", startCtx.Err(), err)
		} else {
			srv.skip = fmt.Sprintf("testcontainers unavailable: %v", err)
		}
		return
	}
	srv.container = c

	host, _ := c.Host(ctx)
	port, _ := c.MappedPort(ctx, "3306")
	cfg := mysql.NewConfig()
	cfg.User, cfg.Passwd, cfg.DBName = "root", "root", "testdb"
	cfg.Net, cfg.Addr = "tcp", net.JoinHostPort(host, port.Port())
	srv.dsn = cfg.FormatDSN()
	db, err := sql.Open("mysql", srv.dsn)
	if err != nil {
		srv.err = fmt.Errorf("open db: %w", err)
		return
	}
	defer func() { _ = db.Close() }()

	// Wait for MySQL to be fully ready to accept queries.
	for range 30 {
		if err := db.PingContext(ctx); err == nil {
			break
		}
		time.Sleep(500 * time.Millisecond)
	}
	if err := db.PingContext(ctx); err != nil {
		srv.err = fmt.Errorf("ping db after retries: %w", err)
		return
	}
	srv.err = createFixture(db)
}

// createFixture creates the tables the tests read. Every statement is a
// fixed string literal: the fixture takes no input.
func createFixture(db *sql.DB) error {
	if _, err := db.Exec("CREATE TABLE products (id INT AUTO_INCREMENT PRIMARY KEY, sku VARCHAR(100) NOT NULL UNIQUE, price DECIMAL(10,2))"); err != nil {
		return fmt.Errorf("create products table: %w", err)
	}
	if _, err := db.Exec("CREATE TABLE line_items (id INT AUTO_INCREMENT PRIMARY KEY, product_id INT NOT NULL, qty INT DEFAULT 1, FOREIGN KEY (product_id) REFERENCES products(id) ON DELETE RESTRICT)"); err != nil {
		return fmt.Errorf("create line_items table: %w", err)
	}
	// Composite FK: the referenced columns must lead an index in the same
	// order (InnoDB), hence the extra UNIQUE KEY (code, region).
	if _, err := db.Exec("CREATE TABLE warehouses (region VARCHAR(10) NOT NULL, code INT NOT NULL, PRIMARY KEY (region, code), UNIQUE KEY uq_wh_code_region (code, region))"); err != nil {
		return fmt.Errorf("create warehouses table: %w", err)
	}
	if _, err := db.Exec("CREATE TABLE bins (id INT AUTO_INCREMENT PRIMARY KEY, wh_code INT NOT NULL, wh_region VARCHAR(10) NOT NULL, CONSTRAINT fk_bins_wh FOREIGN KEY (wh_code, wh_region) REFERENCES warehouses (code, region) ON DELETE CASCADE ON UPDATE CASCADE)"); err != nil {
		return fmt.Errorf("create bins table: %w", err)
	}
	return nil
}

func TestMySQLLoader_Load(t *testing.T) {
	db := startMySQL(t)
	loader := myschema.NewLoader()
	s, err := loader.Load(db, "testdb")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if s.Name != "testdb" {
		t.Errorf("schema name: got %q want testdb", s.Name)
	}
	names := make(map[string]bool)
	for _, tbl := range s.Tables {
		names[tbl.Name] = true
	}
	if !names["products"] || !names["line_items"] {
		t.Errorf("missing tables in schema: %v", names)
	}
	assertMySQLDetail(t, s)
}

func findTable(s *dbschema.DatabaseSchema, name string) *dbschema.Table {
	for i := range s.Tables {
		if s.Tables[i].Name == name {
			return &s.Tables[i]
		}
	}
	return nil
}

// assertMySQLDetail checks per-table columns, key flags, indexes and foreign
// keys of the fixture loaded via Load.
func assertMySQLDetail(t *testing.T, s *dbschema.DatabaseSchema) {
	t.Helper()
	products := findTable(s, "products")
	lineItems := findTable(s, "line_items")
	if products == nil || lineItems == nil {
		t.Fatalf("missing products/line_items tables: %+v", s.Tables)
	}
	if len(products.Columns) != 3 {
		t.Fatalf("products columns: got %d want 3", len(products.Columns))
	}
	for _, c := range products.Columns {
		switch c.Name {
		case "id":
			if !c.IsPrimary {
				t.Error("products.id: expected primary key")
			}
		case "sku":
			if !c.IsUnique {
				t.Error("products.sku: expected unique")
			}
		}
	}
	if len(lineItems.Columns) != 3 {
		t.Errorf("line_items columns: got %d want 3", len(lineItems.Columns))
	}
	if len(lineItems.ForeignKeys) != 1 {
		t.Fatalf("line_items foreign keys: got %d want 1", len(lineItems.ForeignKeys))
	}
	fk := lineItems.ForeignKeys[0]
	if fk.RefTable != "products" || fk.OnDelete != "RESTRICT" ||
		!reflect.DeepEqual(fk.Columns, []string{"product_id"}) ||
		!reflect.DeepEqual(fk.RefColumns, []string{"id"}) {
		t.Errorf("line_items fk: got %+v", fk)
	}
	if len(products.Indexes) == 0 {
		t.Error("products: expected indexes")
	}
	for _, idx := range products.Indexes {
		if len(idx.Columns) == 0 || idx.TableName != "products" {
			t.Errorf("products index: got %+v", idx)
		}
	}
}

func TestMySQLLoader_Load_MaxOpenConns1(t *testing.T) {
	db := startMySQL(t)
	db.SetMaxOpenConns(1)
	type result struct {
		s   *dbschema.DatabaseSchema
		err error
	}
	done := make(chan result, 1)
	go func() {
		s, err := myschema.NewLoader().Load(db, "testdb")
		done <- result{s, err}
	}()
	select {
	case r := <-done:
		if r.err != nil {
			t.Fatalf("Load: %v", r.err)
		}
		assertMySQLDetail(t, r.s)
	case <-time.After(30 * time.Second):
		t.Fatal("Load deadlocked with MaxOpenConns=1")
	}
}

func TestMySQLLoader_LoadMatchesLoadTable(t *testing.T) {
	assertLoadMatchesLoadTable(t, startMySQL(t))
}

// assertLoadMatchesLoadTable checks that LoadTable returns, for every table,
// exactly what Load reports for it.
func assertLoadMatchesLoadTable(t *testing.T, db *sql.DB) {
	t.Helper()
	loader := myschema.NewLoader()
	s, err := loader.Load(db, "testdb")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if len(s.Tables) == 0 {
		t.Fatal("Load returned no tables")
	}
	for i := range s.Tables {
		want := s.Tables[i]
		got, err := loader.LoadTable(db, "testdb", want.Name)
		if err != nil {
			t.Fatalf("LoadTable(%q): %v", want.Name, err)
		}
		if !reflect.DeepEqual(*got, want) {
			t.Errorf("LoadTable(%q) differs from Load:\n got: %+v\nwant: %+v", want.Name, *got, want)
		}
	}
}

func TestMySQLLoader_LoadTable_Columns(t *testing.T) {
	db := startMySQL(t)
	loader := myschema.NewLoader()
	tbl, err := loader.LoadTable(db, "testdb", "products")
	if err != nil {
		t.Fatalf("LoadTable: %v", err)
	}
	if len(tbl.Columns) != 3 {
		t.Errorf("columns: got %d want 3", len(tbl.Columns))
	}
	var found bool
	for i := range tbl.Columns {
		if tbl.Columns[i].Name == "id" {
			if !tbl.Columns[i].IsPrimary {
				t.Error("expected id to be primary key")
			}
			found = true
		}
	}
	if !found {
		t.Error("id column not found")
	}
}

func TestMySQLLoader_LoadTable_ForeignKeys(t *testing.T) {
	db := startMySQL(t)
	loader := myschema.NewLoader()
	tbl, err := loader.LoadTable(db, "testdb", "line_items")
	if err != nil {
		t.Fatalf("LoadTable: %v", err)
	}
	if len(tbl.ForeignKeys) != 1 {
		t.Fatalf("foreign keys: got %d want 1", len(tbl.ForeignKeys))
	}
	if tbl.ForeignKeys[0].RefTable != "products" {
		t.Errorf("fk ref table: got %q want products", tbl.ForeignKeys[0].RefTable)
	}
}

// TestMySQLLoader_CompositeForeignKey is a regression test for #579: a
// composite foreign key pairs local and referenced columns by position and
// carries its own ON DELETE/ON UPDATE rules.
func TestMySQLLoader_CompositeForeignKey(t *testing.T) {
	assertCompositeForeignKey(t, startMySQL(t))
}

// assertCompositeForeignKey checks the composite foreign key of the fixture.
func assertCompositeForeignKey(t *testing.T, db *sql.DB) {
	t.Helper()
	loader := myschema.NewLoader()
	want := []dbschema.ForeignKey{{
		Name: "fk_bins_wh", TableName: "bins",
		Columns: []string{"wh_code", "wh_region"}, RefTable: "warehouses",
		RefColumns: []string{"code", "region"},
		OnDelete:   "CASCADE", OnUpdate: "CASCADE",
	}}

	s, err := loader.Load(db, "testdb")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	var bins *dbschema.Table
	for i := range s.Tables {
		if s.Tables[i].Name == "bins" {
			bins = &s.Tables[i]
		}
	}
	if bins == nil {
		t.Fatal("Load: table bins missing")
	}
	if !reflect.DeepEqual(bins.ForeignKeys, want) {
		t.Errorf("Load bins foreign keys:\n got: %+v\nwant: %+v", bins.ForeignKeys, want)
	}

	one, err := loader.LoadTable(db, "testdb", "bins")
	if err != nil {
		t.Fatalf("LoadTable: %v", err)
	}
	if !reflect.DeepEqual(one.ForeignKeys, want) {
		t.Errorf("LoadTable bins foreign keys:\n got: %+v\nwant: %+v", one.ForeignKeys, want)
	}
}

// TestMariaDBLoader runs the MySQL loader checks against MariaDB, which reports
// the same information_schema layout, in a single container.
func TestMariaDBLoader(t *testing.T) {
	db := startMariaDB(t)
	t.Run("load", func(t *testing.T) {
		s, err := myschema.NewLoader().Load(db, "testdb")
		if err != nil {
			t.Fatalf("Load: %v", err)
		}
		assertMySQLDetail(t, s)
	})
	t.Run("load_matches_load_table", func(t *testing.T) { assertLoadMatchesLoadTable(t, db) })
	t.Run("composite_foreign_key", func(t *testing.T) { assertCompositeForeignKey(t, db) })
}

// The name is validated before any query, so no database is needed.
func TestMySQLLoader_LoadTable_EmptyName(t *testing.T) {
	if _, err := myschema.NewLoader().LoadTable(nil, "db", ""); err == nil {
		t.Fatal("expected error for empty table name")
	}
}

// containerStartContext bounds one container start. Each start gets at most
// 75s and always ends 30s before the test binary's deadline, which all tests
// in the package share. A slow start therefore cannot consume the whole
// package budget, and a skip caused by it is reported as such.
func containerStartContext(ctx context.Context, t *testing.T) (context.Context, context.CancelFunc) {
	t.Helper()
	end := time.Now().Add(75 * time.Second)
	if deadline, ok := t.Deadline(); ok && deadline.Add(-30*time.Second).Before(end) {
		end = deadline.Add(-30 * time.Second)
	}
	return context.WithDeadline(ctx, end)
}
