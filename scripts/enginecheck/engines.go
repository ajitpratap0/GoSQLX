// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	_ "modernc.org/sqlite"
)

// engine runs jobs and returns one result for each. A statement that the
// database rejects is a result with err set; the error return means that the
// engine itself did not work.
type engine interface {
	run(ctx context.Context, jobs []job) ([]rows, error)
}

// Every database holds the same four tables. The types in the %-verbs differ,
// and parts has partitions in PostgreSQL.
const tables = `create table users(id %[1]s primary key, name %[2]s(50), email %[2]s(80), dept %[2]s(20), salary decimal(10,2), manager_id int, created_at %[3]s, active %[4]s);
create table orders(id %[1]s primary key, user_id int, amount decimal(10,2), status %[2]s(20), ordered_on %[5]s, qty int);
create table nums(k %[1]s primary key, a int, b int, f %[6]s, s %[2]s(20));
create table parts(id int, grp int, v %[2]s(20))%[7]s;
`

const clickhouseTables = `create table users(id Int32, name Nullable(String), email Nullable(String), dept Nullable(String), salary Nullable(Decimal(10,2)), manager_id Nullable(Int32), created_at Nullable(DateTime), active Nullable(Bool)) engine=MergeTree order by id;
create table orders(id Int32, user_id Nullable(Int32), amount Nullable(Decimal(10,2)), status Nullable(String), ordered_on Nullable(Date), qty Nullable(Int32)) engine=MergeTree order by id;
create table nums(k Int32, a Nullable(Int32), b Nullable(Int32), f Nullable(Float64), s Nullable(String)) engine=MergeTree order by k;
create table parts(id Int32, grp Nullable(Int32), v Nullable(String)) engine=MergeTree order by id;
`

const tableData = `insert into users values (1,'Ada','ada@x.io','eng',120000.50,NULL,'2026-01-15 09:30:00',true),(2,'bob','BOB@x.io','eng',95000.00,1,'2026-02-28 23:59:59',true),(3,'Cleo',NULL,'ops',70000.25,1,'2026-03-01 00:00:00',false),(4,'dan','dan@y.org','ops',70000.25,3,'2025-12-31 12:00:00',true),(5,'Eve_1','eve@y.org',NULL,NULL,3,'2026-01-31 08:15:30',NULL);
insert into orders values (10,1,250.00,'paid','2026-01-31',3),(11,1,99.99,'open','2026-02-01',1),(12,2,10.50,'paid','2026-02-28',7),(13,3,0.00,'void','2025-12-31',0),(14,NULL,75.25,'paid','2026-03-15',2),(15,4,250.00,NULL,NULL,NULL);
insert into nums values (1,7,2,2.5,'abc'),(2,-7,2,-2.5,'ABC'),(3,7,-2,0.125,'a%b'),(4,NULL,3,NULL,NULL),(5,0,5,1e3,''),(6,10,4,3.14159,'  pad ');
insert into parts values (1,0,'a'),(2,1,'b'),(3,2,'c'),(4,0,'d'),(5,1,'e'),(6,2,'f');
`

// The first row of each partition has the same ctid.
const postgresParts = ` partition by list (grp);
create table parts0 partition of parts for values in (0);
create table parts1 partition of parts for values in (1);
create table parts2 partition of parts for values in (2)`

var (
	postgresSetup = `set client_min_messages = error; drop schema if exists enginecheck cascade; create schema enginecheck; set search_path = enginecheck;
` + fmt.Sprintf(tables, "int", "varchar", "timestamp", "boolean", "date", "double precision", postgresParts) + tableData
	mysqlSetup = `drop database if exists enginecheck; create database enginecheck; use enginecheck;
` + fmt.Sprintf(tables, "int", "varchar", "datetime", "boolean", "date", "double", "") + tableData
	// The date columns are text, as SQLite has no date type and its driver
	// would convert them.
	sqliteSetup = fmt.Sprintf(tables, "integer", "varchar", "text", "int", "text", "double", "") + tableData
)

// The images are pinned, so that a changed result comes from this repository.
var containers = []*container{
	{
		name:  "postgresql",
		image: "postgres:17@sha256:00bac32e99d4924150fa2a55aa5ae7ef0cea493b04f9484af55219ca20152a57",
		flags: []string{"-e", "POSTGRES_HOST_AUTH_METHOD=trust", "--tmpfs", "/var/lib/postgresql/data"},
		// The setup server of the image listens on the socket only.
		ready:  []string{"pg_isready", "-h", "127.0.0.1", "-U", "postgres"},
		client: []string{"psql", "-U", "postgres", "-qAt", "-F", "\t", "-P", "null=NULL"},
		setup:  postgresSetup,
		mark:   `\echo ` + markText,
		errors: regexp.MustCompile(`^(ERROR|FATAL|psql:|invalid command)`),
	},
	{
		name:   "mysql",
		image:  "mysql:8.4@sha256:40cbe63f35f4ebcf8261d4bf3eceabce8a7d0043fef38b36315206a0c91a60ea",
		flags:  []string{"-e", "MYSQL_ALLOW_EMPTY_PASSWORD=1", "--tmpfs", "/var/lib/mysql"},
		ready:  []string{"mysql", "-h127.0.0.1", "-uroot", "-e", "select 1"},
		client: []string{"mysql", "-uroot", "--default-character-set=utf8mb4", "-N", "-B", "-n", "-f"},
		setup:  mysqlSetup,
		mark:   "select '" + markText + "';",
		errors: regexp.MustCompile(`^ERROR`),
	},
	{
		name:   "mariadb",
		image:  "mariadb:11@sha256:2b25eed044d8a905fc485627cd479a424b44561ae5f5a39b63cc3e89edbb20d8",
		flags:  []string{"-e", "MARIADB_ALLOW_EMPTY_ROOT_PASSWORD=1", "--tmpfs", "/var/lib/mysql"},
		ready:  []string{"mariadb", "-h127.0.0.1", "-uroot", "-e", "select 1"},
		client: []string{"mariadb", "-uroot", "--default-character-set=utf8mb4", "-N", "-B", "-n", "-f"},
		setup:  mysqlSetup,
		mark:   "select '" + markText + "';",
		errors: regexp.MustCompile(`^ERROR`),
	},
	{
		name:   "clickhouse",
		image:  "clickhouse/clickhouse-server:26.12@sha256:476032292741c2f3344ae6b9989f032538b1a8427be53a081c0570e6a59fc2a2",
		ready:  []string{"clickhouse-client", "-q", "select 1"},
		client: []string{"clickhouse-client", "-n"},
	},
}

// container is a database in Docker, used through its own command line client.
type container struct {
	name, image   string
	flags         []string
	ready, client []string
	// setup drops and creates the tables with their data.
	setup string
	// mark prints markText with a number, so that one session can run many
	// statements. It is empty for ClickHouse, whose client writes errors
	// apart from the rows: each statement gets a client of its own.
	mark   string
	errors *regexp.Regexp
	id     string
}

const markText = "@@enginecheck %d"

var markLine = regexp.MustCompile(`^@@enginecheck (\d+)$`)

// startEngines starts all databases at the same time. The caller must call
// stop, also after an error.
func startEngines(ctx context.Context, log io.Writer) (engines map[string]engine, stop func(), err error) {
	engines = map[string]engine{"sqlite": sqlite{}}
	stop = func() {
		for _, c := range containers {
			if c.id != "" {
				// Not ctx: the containers must go away after a timeout too.
				if out, err := exec.Command("docker", "rm", "-f", "-v", c.id).CombinedOutput(); err != nil { // #nosec G204 -- the id that docker run printed
					fmt.Fprintf(log, "could not remove the %s container: %s\n", c.name, out)
				}
			}
		}
	}
	errs := make([]error, len(containers))
	var wg sync.WaitGroup
	for i, c := range containers {
		engines[c.name] = c
		wg.Go(func() {
			if err := c.start(ctx); err != nil {
				errs[i] = fmt.Errorf("%s: %w", c.name, err)
			}
		})
	}
	wg.Wait()
	return engines, stop, errors.Join(errs...)
}

func (c *container) start(ctx context.Context) error {
	args := append([]string{"run", "-d", "--network", "none"}, c.flags...)
	var stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, "docker", append(args, c.image)...) // #nosec G204 -- fixed images and flags
	cmd.Stderr = &stderr
	id, err := cmd.Output()
	c.id = strings.TrimSpace(string(id))
	if err != nil {
		return fmt.Errorf("docker run: %w: %s", err, stderr.String())
	}
	deadline := time.Now().Add(2 * time.Minute)
	for {
		out, err := exec.CommandContext(ctx, "docker", append([]string{"exec", c.id}, c.ready...)...).CombinedOutput() // #nosec G204 -- fixed command
		if err == nil {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("not ready after 2 minutes: %s", out)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Second):
		}
	}
}

func (c *container) run(ctx context.Context, jobs []job) ([]rows, error) {
	if c.mark == "" {
		return c.runApart(ctx, jobs)
	}
	out := make([]rows, 0, len(jobs))
	for len(out) < len(jobs) {
		got, err := c.session(ctx, jobs[len(out):])
		if err != nil {
			return nil, err
		}
		out = append(out, got...)
	}
	return out, nil
}

// session runs jobs in one client. A statement with, say, an open quote hides
// the ones after it from the client: session then returns the results up to
// that statement, and the caller starts again after it.
func (c *container) session(ctx context.Context, jobs []job) ([]rows, error) {
	var in strings.Builder
	in.WriteString(c.setup)
	dirty := false
	for i, j := range jobs {
		if dirty {
			in.WriteString(c.setup)
		}
		fmt.Fprintf(&in, c.mark+"\n%s\n;\n", i, trimEnd(j.sql))
		if j.check != "" {
			fmt.Fprintf(&in, "%s;\n", j.check)
		}
		// The mark also ends the rows of this job before the next setup.
		dirty = j.check != ""
	}
	fmt.Fprintf(&in, c.mark+"\n", len(jobs))

	// The shell joins the two outputs. Docker sends them apart, so an error
	// could otherwise arrive after the mark of the next statement.
	args := append([]string{"exec", "-i", c.id, "sh", "-c", `exec "$@" 2>&1`, "sh"}, c.client...)
	cmd := exec.CommandContext(ctx, "docker", args...) // #nosec G204 -- fixed command
	cmd.Stdin = strings.NewReader(in.String())
	var buf bytes.Buffer
	cmd.Stdout, cmd.Stderr = &buf, &buf
	// The exit code only repeats that a statement failed.
	if err := cmd.Run(); err != nil && (ctx.Err() != nil || !isExit(err)) {
		return nil, errors.Join(err, ctx.Err())
	}
	return c.split(buf.String(), len(jobs))
}

func isExit(err error) bool {
	_, ok := errors.AsType[*exec.ExitError](err)
	return ok
}

func trimEnd(sql string) string { return strings.TrimRight(sql, "; \t\r\n") }

// split assigns the output of a session to its n jobs.
func (c *container) split(out string, n int) ([]rows, error) {
	var got []rows
	for line := range strings.Lines(out) {
		line = strings.TrimSuffix(line, "\n")
		if m := markLine.FindStringSubmatch(line); m != nil {
			if at, _ := strconv.Atoi(m[1]); at != len(got) {
				break // the job before this one swallowed a mark
			}
			if len(got) == n {
				return got, nil
			}
			got = append(got, rows{})
			continue
		}
		if len(got) == 0 {
			return nil, fmt.Errorf("the tables could not be created: %s", line)
		}
		r := &got[len(got)-1]
		switch {
		case r.err != "":
			r.err += " " + strings.TrimSpace(line)
		case c.errors.MatchString(line):
			r.err = line
		default:
			r.cells = append(r.cells, strings.Split(line, "\t"))
		}
	}
	if len(got) == 0 {
		return nil, errors.New("the client printed nothing")
	}
	if last := &got[len(got)-1]; last.err == "" {
		last.err = "the client did not reach the end of this statement"
	}
	return got, nil
}

// runApart gives each job a client. Jobs that write get a database of their
// own, the others share one.
func (c *container) runApart(ctx context.Context, jobs []job) ([]rows, error) {
	setup := func(db string) string {
		return fmt.Sprintf("drop database if exists %[1]s; create database %[1]s; use %[1]s;\n", db) + clickhouseTables + tableData
	}
	if _, stderr, err := c.exec(ctx, setup("enginecheck")); err != nil {
		return nil, fmt.Errorf("the tables could not be created: %w: %s", err, stderr)
	}
	out := make([]rows, len(jobs))
	errs := make([]error, len(jobs))
	slots := make(chan struct{}, 8)
	var wg sync.WaitGroup
	for i, j := range jobs {
		wg.Go(func() {
			slots <- struct{}{}
			defer func() { <-slots }()
			script := "use enginecheck;\n" + j.sql
			if j.check != "" {
				db := fmt.Sprintf("enginecheck_%d", i)
				script = setup(db) + trimEnd(j.sql) + "\n;\n" + j.check + ";\ndrop database " + db
			}
			stdout, stderr, err := c.exec(ctx, script)
			switch {
			case err != nil && (ctx.Err() != nil || !isExit(err)):
				errs[i] = errors.Join(err, ctx.Err())
			case err != nil:
				out[i].err = strings.Join(strings.Fields(stderr), " ")
			default:
				for line := range strings.Lines(stdout) {
					out[i].cells = append(out[i].cells, strings.Split(strings.TrimSuffix(line, "\n"), "\t"))
				}
			}
		})
	}
	wg.Wait()
	return out, errors.Join(errs...)
}

func (c *container) exec(ctx context.Context, script string) (stdout, stderr string, err error) {
	cmd := exec.CommandContext(ctx, "docker", append([]string{"exec", "-i", c.id}, c.client...)...) // #nosec G204 -- fixed command
	cmd.Stdin = strings.NewReader(script)
	var o, e bytes.Buffer
	cmd.Stdout, cmd.Stderr = &o, &e
	err = cmd.Run()
	return o.String(), e.String(), err
}

// sqlite runs in this process. Each job gets a new database in memory.
type sqlite struct{}

func (sqlite) run(ctx context.Context, jobs []job) ([]rows, error) {
	out := make([]rows, len(jobs))
	for i, j := range jobs {
		if err := func() error {
			db, err := sql.Open("sqlite", ":memory:")
			if err != nil {
				return err
			}
			defer func() { _ = db.Close() }()
			db.SetMaxOpenConns(1) // each connection would open another database
			if _, err := db.ExecContext(ctx, sqliteSetup); err != nil {
				return fmt.Errorf("the tables could not be created: %w", err)
			}
			query := j.sql
			if j.check != "" {
				if _, err := db.ExecContext(ctx, j.sql); err != nil {
					out[i].err = err.Error()
					return ctx.Err()
				}
				query = j.check
			}
			if out[i].cells, err = queryText(ctx, db, query); err != nil {
				out[i] = rows{err: err.Error()}
			}
			return ctx.Err()
		}(); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func queryText(ctx context.Context, db *sql.DB, query string) ([][]string, error) {
	r, err := db.QueryContext(ctx, query)
	if err != nil {
		return nil, err
	}
	defer func() { _ = r.Close() }()
	cols, err := r.Columns()
	if err != nil {
		return nil, err
	}
	var out [][]string
	for r.Next() {
		values, ptrs := make([]any, len(cols)), make([]any, len(cols))
		for i := range values {
			ptrs[i] = &values[i]
		}
		if err := r.Scan(ptrs...); err != nil {
			return nil, err
		}
		row := make([]string, len(cols))
		for i, v := range values {
			row[i] = cellText(v)
		}
		out = append(out, row)
	}
	return out, r.Err()
}

func cellText(v any) string {
	switch v := v.(type) {
	case nil:
		return "NULL"
	case []byte:
		return string(v)
	case float64:
		return strconv.FormatFloat(v, 'g', -1, 64)
	case time.Time:
		return v.Format("2006-01-02 15:04:05.999999")
	}
	return fmt.Sprint(v)
}
