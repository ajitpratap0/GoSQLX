// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package main

// Tests of .github/workflows/perf-gate.yml as an enforcing, requirable check:
// the trigger, the changes/gate job split, the label override with its
// justification, profiling after a regression and the nightly issue; of
// perf-dispatch.yml, which must never report the required check's name and
// mirrors the gate's steps; and of perf-gate-label.yml, which re-runs the
// gate when perf-regression-accepted changes.

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"testing/fstest"

	"gopkg.in/yaml.v3"
)

type wfStep struct {
	Name            string            `yaml:"name"`
	ID              string            `yaml:"id"`
	If              string            `yaml:"if"`
	Uses            string            `yaml:"uses"`
	Run             string            `yaml:"run"`
	With            map[string]string `yaml:"with"`
	Env             map[string]string `yaml:"env"`
	ContinueOnError any               `yaml:"continue-on-error"`
	TimeoutMinutes  any               `yaml:"timeout-minutes"`
}

type wfJob struct {
	Name        string            `yaml:"name"`
	Needs       any               `yaml:"needs"`
	If          string            `yaml:"if"`
	Permissions map[string]string `yaml:"permissions"`
	Outputs     map[string]string `yaml:"outputs"`
	Steps       []wfStep          `yaml:"steps"`
}

type workflow struct {
	On   map[string]yaml.Node `yaml:"on"`
	Env  map[string]string    `yaml:"env"`
	Jobs map[string]wfJob     `yaml:"jobs"`
}

// requiredCheck is the job name branch protection requires.
const requiredCheck = "A/B perf gate"

func loadWorkflow(t *testing.T, rel string) (workflow, string) {
	t.Helper()
	src := readRepoFile(t, rel)
	var wf workflow
	if err := yaml.Unmarshal([]byte(src), &wf); err != nil {
		t.Fatalf("%s: %v", rel, err)
	}
	return wf, src
}

func perfGateWorkflow(t *testing.T) (workflow, string) {
	t.Helper()
	return loadWorkflow(t, ".github/workflows/perf-gate.yml")
}

func (j wfJob) step(t *testing.T, name string) wfStep {
	t.Helper()
	for _, s := range j.Steps {
		if s.Name == name {
			return s
		}
	}
	t.Fatalf("no step %q", name)
	return wfStep{}
}

func TestPerfGateWorkflowIsEnforcingAndRequirable(t *testing.T) {
	wf, src := perfGateWorkflow(t)
	if got := wf.Env["PERF_GATE_ENFORCE"]; got != "true" {
		t.Errorf("PERF_GATE_ENFORCE = %q, want true", got)
	}
	for _, bad := range []string{"shadow", "never fails"} {
		if strings.Contains(strings.ToLower(src), bad) {
			t.Errorf("perf-gate.yml still says %q", bad)
		}
	}
	pr, ok := wf.On["pull_request"]
	if !ok {
		t.Fatal("no pull_request trigger")
	}
	var trig struct {
		Paths []string `yaml:"paths"`
		Types []string `yaml:"types"`
	}
	if err := pr.Decode(&trig); err != nil {
		t.Fatal(err)
	}
	if len(trig.Paths) > 0 {
		t.Error("pull_request must not have a paths filter: a required check would never report on other PRs (use the changes job)")
	}
	if got := strings.Join(trig.Types, ","); got != "opened,synchronize,reopened" {
		t.Errorf("pull_request types = %s", got)
	}

	gate, changes := wf.Jobs["gate"], wf.Jobs["changes"]
	// The gate is skipped (a passing required check) only when the changes
	// job succeeded and reported gated=false. A failed changes job must not
	// skip it: without always() a failed dependency skips the job, and the
	// skipped required check passes without a measurement.
	if gate.Needs != "changes" ||
		!strings.HasPrefix(strings.TrimSpace(gate.If), "always() && !cancelled() &&") ||
		!strings.Contains(gate.If, "(needs.changes.result != 'success' || needs.changes.outputs.gated != 'false')") {
		t.Errorf("gate job: needs %v, if %q; want needs changes, always() && !cancelled(), and a skip only when changes succeeded with gated=false", gate.Needs, gate.If)
	}
	if strings.Contains(gate.If, "needs.changes.outputs.gated == 'true'") {
		t.Errorf("gate job if %q: gated == 'true' alone skips the gate when the changes job fails", gate.If)
	}
	if changes.Outputs["gated"] == "" {
		t.Error("changes job has no gated output")
	}
	// The required check's name must be a literal: GitHub does not evaluate
	// the name expression of a skipped job, so the skipped check reports under
	// the raw expression and the required "A/B perf gate" never arrives.
	if gate.Name != "A/B perf gate" {
		t.Errorf("gate job name = %q, want the literal 'A/B perf gate'", gate.Name)
	}
	// Only pull_request and the nightly schedule may report the required
	// check. A dispatch (any job of a run reports a check on its commit, a
	// skipped one included, and skipped passes) could put a passing
	// "A/B perf gate" on any commit, e.g. a PR head, with arbitrary base/head
	// inputs. Dispatch modes live in perf-dispatch.yml.
	for ev := range wf.On {
		if ev != "pull_request" && ev != "schedule" {
			t.Errorf("perf-gate.yml must trigger on pull_request and schedule only, has %s", ev)
		}
	}
	if !strings.Contains(gate.If, "(github.event_name == 'pull_request' || github.event_name == 'schedule')") {
		t.Errorf("gate job if %q must exclude every other event (workflow_dispatch above all)", gate.If)
	}
	if regexp.MustCompile(`\$\{\{[^}]*\binputs\.`).MatchString(src) {
		t.Error("perf-gate.yml has no inputs; dispatch inputs belong in perf-dispatch.yml")
	}
	if strings.Contains(src, "github.event.label") {
		t.Error("label events must not reach the workflow: a skipped run cannot report the required check's name")
	}
	if c := wf.Jobs["comment"]; !strings.Contains(c.If, "needs.gate.result != 'skipped'") {
		t.Errorf("comment job must not run when the gate was skipped: %q", c.If)
	}
	if gate.Permissions["pull-requests"] != "read" || gate.Permissions["contents"] != "read" || len(gate.Permissions) != 2 {
		t.Errorf("gate job permissions = %v, want contents and pull-requests read only", gate.Permissions)
	}

	run := gate.step(t, "Run perf gate")
	if run.Env["ACCEPTED"] != "${{ steps.accept.outputs.accepted == 'true' }}" {
		t.Errorf("ACCEPTED must come from the checked override step, got %q", run.Env["ACCEPTED"])
	}
	prof := gate.step(t, "Profile the regressed benchmarks (best effort)")
	if prof.ContinueOnError != true || prof.TimeoutMinutes == nil || !strings.Contains(prof.Run, "scripts/perf/profile-regressed.sh") {
		t.Errorf("profile step must be best effort and bounded: %+v", prof)
	}
	if !strings.Contains(gate.Outputs["verdict"], "steps.summary.outputs.verdict") {
		t.Errorf("gate job must expose the verdict: %v", gate.Outputs)
	}

	ni := wf.Jobs["nightly-issue"]
	if !strings.Contains(ni.If, "github.event_name == 'schedule'") || !strings.Contains(ni.If, "needs.gate.outputs.verdict == 'regression'") || !strings.Contains(ni.If, "always()") {
		t.Errorf("nightly-issue if = %q", ni.If)
	}
	if len(ni.Permissions) != 1 || ni.Permissions["issues"] != "write" {
		t.Errorf("nightly-issue permissions = %v, want issues: write only", ni.Permissions)
	}
	if !strings.Contains(src, "title='Nightly perf gate: regression on main'") {
		t.Error("nightly issue title changed")
	}
}

// TestPerfGateChangesJobMatchesTheGatedPaths runs the changes job's path
// test (grep -E, as the workflow does) over sample paths: the same list the
// former pull_request paths filter had.
func TestPerfGateChangesJobMatchesTheGatedPaths(t *testing.T) {
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash not installed")
	}
	wf, _ := perfGateWorkflow(t)
	re := wf.Jobs["changes"].step(t, "Diff the PR against its base").Env["GATED_PATHS_RE"]
	if re == "" {
		t.Fatal("no GATED_PATHS_RE")
	}
	for path, want := range map[string]bool{
		"pkg/sql/parser/parser.go": true, "internal/benchcorpus/x.go": true, "wasm/internal/bridge/b.go": true,
		"cmd/perfdriver/main.go": true, "go.mod": true, "go.sum": true, "benchmarks/compare/go.mod": true,
		"scripts/perf/ab.sh": true, ".github/workflows/perf-gate.yml": true,
		"docs/PERFORMANCE.md": false, "README.md": false, "wasm/main.go": false, "cmd/gosqlx/main.go": false,
		"scripts/changelog/main.go": false, ".github/workflows/test.yml": false, "go.mod.orig": false,
		"website/pkg/x.ts": false, "changelog.d/x.md": false,
	} {
		err := exec.Command("bash", "-c", `printf '%s\n' "$2" | grep -Eq "$1"`, "bash", re, path).Run()
		if got := err == nil; got != want {
			t.Errorf("%s: gated %v, want %v", path, got, want)
		}
	}
}

// isolatedGitEnv is the environment without any GIT_* variable, plus no
// system or global config. Under a git hook (the pre-commit test run) git
// exports GIT_DIR, GIT_INDEX_FILE and others, which would point every git
// command at the repository being committed instead of the scratch one.
func isolatedGitEnv() []string {
	var env []string
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(kv, "GIT_") {
			env = append(env, kv)
		}
	}
	return append(env, "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL="+os.DevNull)
}

// TestPerfGateChangesJobDiffsRenamesAndOddNames runs the changes job's diff
// step in a scratch repository shaped like the pull_request checkout (the PR
// merged into its base, HEAD^1 the base): a rename counts on both sides, and
// names with spaces, newlines or non-ASCII characters (which git quotes
// without -z) are matched verbatim.
func TestPerfGateChangesJobDiffsRenamesAndOddNames(t *testing.T) {
	for _, tool := range []string{"bash", "git"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skip(tool + " not installed")
		}
	}
	wf, _ := perfGateWorkflow(t)
	step := wf.Jobs["changes"].step(t, "Diff the PR against its base")
	for _, want := range []string{"--no-renames", "-z", "grep -zEq"} {
		if !strings.Contains(step.Run, want) {
			t.Errorf("diff step lacks %q", want)
		}
	}
	type change struct{ del, add string } // del "" adds, add "" deletes, both: rename
	for _, tc := range []struct {
		name    string
		changes []change
		want    string
	}{
		{"docs only", []change{{add: "docs/new.md"}}, "false"},
		{"gated file", []change{{add: "pkg/sql/parser/x.go"}}, "true"},
		{"rename out of a gated path", []change{{del: "pkg/moved.go", add: "docs/moved.go"}}, "true"},
		{"rename into a gated path", []change{{del: "docs/moved.go", add: "pkg/moved.go"}}, "true"},
		{"deleted gated file", []change{{del: "pkg/gone.go"}}, "true"},
		{"space in a gated name", []change{{add: "pkg/with space.go"}}, "true"},
		{"space in another name", []change{{add: "docs/with space.md"}}, "false"},
		{"non-ASCII gated name", []change{{add: "pkg/\u00fcn\u00efcode.go"}}, "true"},
		{"newline in a gated name", []change{{add: "pkg/new\nline.go"}}, "true"},
		{"newline in another name", []change{{add: "docs/new\nline.md"}}, "false"},
		{"go.mod", []change{{add: "go.mod"}}, "true"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			repo, err := os.MkdirTemp(dir, "repo")
			if err != nil {
				t.Fatal(err)
			}
			env := isolatedGitEnv()
			git := func(args ...string) {
				t.Helper()
				cmd := exec.Command("git", append([]string{"-C", repo, "-c", "user.name=t", "-c", "user.email=t@e",
					"-c", "commit.gpgsign=false", "-c", "core.hooksPath=" + os.DevNull, "-c", "rerere.enabled=false"}, args...)...)
				cmd.Env = env
				if out, err := cmd.CombinedOutput(); err != nil {
					t.Fatalf("git %v: %v\n%s", args, err, out)
				}
			}
			write := func(name, content string) {
				t.Helper()
				if root, err := os.OpenRoot(repo); err == nil {
					_ = root.Remove(name) // CopyFS refuses to overwrite
					root.Close()
				}
				if err := os.CopyFS(repo, fstest.MapFS{name: {Data: []byte(content)}}); err != nil {
					t.Skipf("filesystem refuses %q: %v", name, err)
				}
			}
			git("init", "-q", "-b", "main")
			write("README.md", "base\n")
			for _, c := range tc.changes {
				if c.del != "" {
					// Enough content for git to pair the rename.
					write(c.del, strings.Repeat("package moved // unchanged line\n", 20))
				}
			}
			git("add", "-A")
			git("commit", "-q", "-m", "base")
			git("checkout", "-q", "-b", "pr")
			for _, c := range tc.changes {
				switch {
				case c.del != "" && c.add != "":
					write(c.add, "")
					git("mv", "-f", c.del, c.add)
				case c.del != "":
					git("rm", "-q", c.del)
				default:
					write(c.add, "new\n")
				}
			}
			git("add", "-A")
			git("commit", "-q", "-m", "pr")
			git("checkout", "-q", "main")
			write("README.md", "base moved on\n")
			git("commit", "-q", "-am", "main moves on")
			git("merge", "-q", "--no-ff", "--no-edit", "pr")

			out := filepath.Join(dir, "output")
			cmd := exec.Command("bash", "-e", "-o", "pipefail", "-c", step.Run)
			cmd.Dir = repo
			cmd.Env = append(env, "EVENT=pull_request", "GATED_PATHS_RE="+step.Env["GATED_PATHS_RE"],
				"RUNNER_TEMP="+dir, "GITHUB_OUTPUT="+out)
			if b, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("diff step: %v\n%s", err, b)
			} else if bytes.Contains(b, []byte("::warning::")) {
				t.Errorf("diff step fell back to gating:\n%s", b)
			}
			got := readUnder(t, dir, "output")
			if want := "gated=" + tc.want + "\n"; string(got) != want {
				t.Errorf("GITHUB_OUTPUT = %q, want %q", got, want)
			}
		})
	}
}

// TestPerfGateOverrideNeedsAJustification runs the override step with a stub
// gh that returns a PR fixture.
func TestPerfGateOverrideNeedsAJustification(t *testing.T) {
	for _, tool := range []string{"bash", "jq"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skip(tool + " not installed")
		}
	}
	wf, _ := perfGateWorkflow(t)
	script := wf.Jobs["gate"].step(t, "Check the perf-regression-accepted override").Run
	label := `[{"name":"perf"},{"name":"perf-regression-accepted"}]`
	for _, tc := range []struct {
		name, pr     string
		ok, accepted bool
	}{
		{"no label", `{"labels":[{"name":"perf"}],"body":""}`, true, false},
		{"label and reason", `{"labels":` + label + `,"body":"Summary\r\n\r\nPerf-regression-accepted: table lookups, see #1104\r\n"}`, true, true},
		{"label without reason", `{"labels":` + label + `,"body":"Summary only"}`, false, false},
		{"label with an empty reason", `{"labels":` + label + `,"body":"Perf-regression-accepted:   \n"}`, false, false},
		{"label with a null body", `{"labels":` + label + `,"body":null}`, false, false},
		{"reason not at line start", `{"labels":` + label + `,"body":"see Perf-regression-accepted: x"}`, false, false},
		{"reason is not executed", `{"labels":` + label + `,"body":"Perf-regression-accepted: $(touch pwned) ` + "`touch pwned`" + `"}`, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, "pr.fixture"), []byte(tc.pr), 0o600); err != nil {
				t.Fatal(err)
			}
			// gh is a shell function in front of the step, so no stub
			// executable is written.
			stub := "gh() { [ \"$1 $2\" = \"api repos/o/r/pulls/7\" ] || exit 9; cat \"$FIXTURE\"; }\n"
			cmd := exec.Command("bash", "-e", "-c", stub+script)
			cmd.Dir = dir
			cmd.Env = append(os.Environ(), "FIXTURE="+filepath.Join(dir, "pr.fixture"), "GH_REPO=o/r", "PR_NUMBER=7", "RUNNER_TEMP="+dir,
				"GITHUB_OUTPUT="+filepath.Join(dir, "output"), "GITHUB_STEP_SUMMARY="+filepath.Join(dir, "summary"))
			out, err := cmd.CombinedOutput()
			if (err == nil) != tc.ok {
				t.Fatalf("exit %v, want ok=%v:\n%s", err, tc.ok, out)
			}
			if !tc.ok && !strings.Contains(string(out), "::error::The perf-regression-accepted label needs a justification") {
				t.Errorf("no clear error:\n%s", out)
			}
			got, _ := readUnderErr(dir, "output")
			if tc.ok {
				if want := map[bool]string{true: "accepted=true\n", false: "accepted=false\n"}[tc.accepted]; string(got) != want {
					t.Errorf("GITHUB_OUTPUT = %q, want %q", got, want)
				}
			}
			if _, err := os.Stat(filepath.Join(dir, "pwned")); err == nil {
				t.Error("the PR description was executed")
			}
			if tc.accepted {
				summary, _ := readUnderErr(dir, "summary")
				if !regexp.MustCompile(`(?m)^> \S`).Match(summary) {
					t.Errorf("summary does not quote the reason:\n%s", summary)
				}
			}
		})
	}
}

// workflowFiles lists every workflow of the repository.
func workflowFiles(t *testing.T) []string {
	t.Helper()
	var files []string
	for _, pat := range []string{"*.yml", "*.yaml"} {
		m, err := filepath.Glob(filepath.Join(repoRoot, ".github", "workflows", pat))
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range m {
			files = append(files, filepath.ToSlash(strings.TrimPrefix(f, repoRoot+string(filepath.Separator))))
		}
	}
	if len(files) < 3 {
		t.Fatalf("found only %v", files)
	}
	return files
}

// TestOnlyThePerfGateReportsTheRequiredCheck: a required check is matched by
// name, and every job of every run reports a check on the run's commit, a
// skipped job a passing one. So exactly one job in the repository, the gate
// job of perf-gate.yml, may carry the name, and its workflow must have no
// trigger other than pull_request and schedule (checked above).
func TestOnlyThePerfGateReportsTheRequiredCheck(t *testing.T) {
	var owners []string
	for _, f := range workflowFiles(t) {
		var wf struct {
			Jobs map[string]struct {
				Name string `yaml:"name"`
			} `yaml:"jobs"`
		}
		if err := yaml.Unmarshal([]byte(readRepoFile(t, f)), &wf); err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		for id, j := range wf.Jobs {
			// A job without a name reports under its id.
			name := j.Name
			if name == "" {
				name = id
			}
			if strings.Contains(strings.ToLower(name), strings.ToLower(requiredCheck)) {
				owners = append(owners, f+":"+id+" ("+name+")")
			}
		}
	}
	if want := ".github/workflows/perf-gate.yml:gate (" + requiredCheck + ")"; len(owners) != 1 || owners[0] != want {
		t.Errorf("jobs named like the required check: %v, want only %s", owners, want)
	}
}

// TestPerfWorkflowsKeepExpressionsOutOfScripts: untrusted text (PR body,
// refs, inputs, labels) reaches scripts through env only.
func TestPerfWorkflowsKeepExpressionsOutOfScripts(t *testing.T) {
	for _, f := range []string{".github/workflows/perf-gate.yml", ".github/workflows/perf-dispatch.yml", ".github/workflows/perf-gate-label.yml"} {
		wf, _ := loadWorkflow(t, f)
		for name, job := range wf.Jobs {
			if strings.Contains(job.Name, "${{") {
				t.Errorf("%s job %s: expression in the job name (a skipped job reports it raw)", f, name)
			}
			for _, s := range job.Steps {
				if strings.Contains(s.Run, "${{") {
					t.Errorf("%s job %s, step %q: ${{ }} in a run script (pass it through env)", f, name, s.Name)
				}
			}
		}
	}
}

// TestPerfDispatchMirrorsTheGate: perf-dispatch.yml holds the manual modes
// under another job name, dispatch only, and repeats the gate's measurement
// steps; those must not drift from perf-gate.yml.
func TestPerfDispatchMirrorsTheGate(t *testing.T) {
	gwf, _ := perfGateWorkflow(t)
	dwf, dsrc := loadWorkflow(t, ".github/workflows/perf-dispatch.yml")
	if len(dwf.On) != 1 {
		t.Errorf("perf-dispatch.yml triggers = %d, want workflow_dispatch only", len(dwf.On))
	}
	if _, ok := dwf.On["workflow_dispatch"]; !ok {
		t.Error("perf-dispatch.yml has no workflow_dispatch trigger")
	}
	var inputs struct {
		Inputs map[string]any `yaml:"inputs"`
	}
	if n := dwf.On["workflow_dispatch"]; n.Decode(&inputs) != nil || len(inputs.Inputs) == 0 {
		t.Error("perf-dispatch.yml lost its inputs")
	}
	for _, k := range []string{"mode", "base", "rounds", "layouts", "power_budget", "benchtime", "gomemlimit"} {
		if _, ok := inputs.Inputs[k]; !ok {
			t.Errorf("perf-dispatch.yml: no %s input", k)
		}
	}
	// Head is the dispatched ref. An input-named checkout in the default
	// branch context is CodeQL's actions/cache-poisoning pattern.
	if _, ok := inputs.Inputs["head"]; ok || strings.Contains(dsrc, "inputs.head") {
		t.Error("perf-dispatch.yml must not check out an input-named head revision; dispatch on the ref to measure instead")
	}
	if !strings.Contains(dsrc, "options: [gate, matrix, profile]") {
		t.Error("perf-dispatch.yml must offer the gate, matrix and profile modes")
	}
	ab, prof := dwf.Jobs["ab"], dwf.Jobs["profile"]
	if ab.Name == "" || strings.Contains(ab.Name, requiredCheck) || ab.If != "inputs.mode != 'profile'" || prof.If != "inputs.mode == 'profile'" {
		t.Errorf("dispatch jobs: ab %q if %q, profile if %q", ab.Name, ab.If, prof.If)
	}
	gate := gwf.Jobs["gate"]
	for _, name := range []string{"Set up Go", "Install instruction counters (best effort)", "Install benchstat", "Profile the regressed benchmarks (best effort)", "Upload results"} {
		g, d := gate.step(t, name), ab.step(t, name)
		if g.Uses != d.Uses || g.Run != d.Run || !reflect.DeepEqual(g.With, d.With) ||
			!reflect.DeepEqual(g.ContinueOnError, d.ContinueOnError) || !reflect.DeepEqual(g.TimeoutMinutes, d.TimeoutMinutes) {
			t.Errorf("step %q differs between perf-gate.yml and perf-dispatch.yml:\n%+v\n%+v", name, g, d)
		}
	}
	flagsLine := func(run string) string {
		for _, l := range strings.Split(run, "\n") {
			if strings.HasPrefix(strings.TrimSpace(l), "flags=(-G ") {
				return strings.TrimSpace(l)
			}
		}
		return ""
	}
	g, d := flagsLine(gate.step(t, "Run perf gate").Run), flagsLine(ab.step(t, "Run perf gate").Run)
	if g == "" || g != d {
		t.Errorf("gate flags differ:\nperf-gate.yml:     %s\nperf-dispatch.yml: %s", g, d)
	}
	if ab.step(t, "Run perf gate").Env["ACCEPTED"] != "" || strings.Contains(ab.step(t, "Run perf gate").Run, "-A") {
		t.Error("a dispatch has no PR, so no perf-regression-accepted override")
	}
}

// TestPerfGateLabelWorkflow: perf-regression-accepted changes re-run the
// gate (so removing the label invalidates an accepted pass) without the
// label events ever reaching perf-gate.yml.
func TestPerfGateLabelWorkflow(t *testing.T) {
	wf, src := loadWorkflow(t, ".github/workflows/perf-gate-label.yml")
	var trig struct {
		Types []string `yaml:"types"`
	}
	if n, ok := wf.On["pull_request"]; !ok || len(wf.On) != 1 || n.Decode(&trig) != nil || strings.Join(trig.Types, ",") != "labeled,unlabeled" {
		t.Errorf("perf-gate-label.yml must trigger on pull_request labeled/unlabeled only: %v %v", wf.On, trig.Types)
	}
	if !regexp.MustCompile(`(?m)^permissions: \{\}$`).MatchString(src) {
		t.Error("perf-gate-label.yml: workflow permissions must be empty (the job grants its own)")
	}
	if len(wf.Jobs) != 1 {
		t.Fatalf("perf-gate-label.yml jobs = %d, want 1", len(wf.Jobs))
	}
	for id, job := range wf.Jobs {
		if job.Name == "" || strings.Contains(job.Name, requiredCheck) {
			t.Errorf("job %s name %q: must be literal and not the required check", id, job.Name)
		}
		if job.If != "github.event.label.name == 'perf-regression-accepted'" {
			t.Errorf("job %s if %q: must act on perf-regression-accepted only", id, job.If)
		}
		if len(job.Permissions) != 1 || job.Permissions["actions"] != "write" {
			t.Errorf("job %s permissions %v, want actions: write only", id, job.Permissions)
		}
		if len(job.Steps) != 1 {
			t.Fatalf("job %s steps = %d, want 1", id, len(job.Steps))
		}
	}
}

// TestPerfGateLabelRerunScript runs the label workflow's script with a stub
// gh (a shell function) and checks what it asks GitHub to do.
func TestPerfGateLabelRerunScript(t *testing.T) {
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash not installed")
	}
	wf, _ := loadWorkflow(t, ".github/workflows/perf-gate-label.yml")
	var step wfStep
	for _, j := range wf.Jobs {
		step = j.Steps[0]
	}
	for _, tc := range []struct {
		name, fork, list string // list: what `gh run list` prints
		ok               bool
		calls, out       string
	}{
		{"completed run", "false", "42 completed", true, "list;rerun 42;", "re-running Perf Gate run 42"},
		{"no run yet", "false", "", true, "list;", "No Perf Gate run for abc123 yet"},
		{"running run", "false", "42 in_progress", true, "list;cancel 42;view 42;rerun 42;", "cancelling it"},
		{"fork", "true", "42 completed", true, "", "fork PR"},
		{"rerun refused", "false", "42 failure-to-rerun", false, "list;cancel 42;view 42;rerun 42;", "Re-run its 'A/B perf gate' job by hand"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			calls := filepath.Join(dir, "calls")
			stub := `gh() {
  case "$1 $2" in
    "run list") [ "$4" = perf-gate.yml ] && [ "$6" = pull_request ] && [ "$8" = abc123 ] || exit 9
      printf 'list;' >> "$CALLS"; [ -n "$LIST" ] && echo "$LIST"; return 0 ;;
    "run cancel") printf 'cancel %s;' "$3" >> "$CALLS" ;;
    "run view") printf 'view %s;' "$3" >> "$CALLS"; echo completed ;;
    "run rerun") printf 'rerun %s;' "$3" >> "$CALLS"; [ "$LIST" != "42 failure-to-rerun" ] ;;
    *) exit 8 ;;
  esac
}
sleep() { :; }
`
			cmd := exec.Command("bash", "-e", "-c", stub+step.Run)
			cmd.Dir = dir
			cmd.Env = append(os.Environ(), "CALLS="+calls, "LIST="+tc.list, "FORK="+tc.fork, "HEAD_SHA=abc123",
				"ACTION=unlabeled", "GH_REPO=o/r", "SERVER_URL=https://github.com")
			out, err := cmd.CombinedOutput()
			if (err == nil) != tc.ok {
				t.Fatalf("exit %v, want ok=%v:\n%s", err, tc.ok, out)
			}
			got, _ := readUnderErr(dir, "calls")
			if string(got) != tc.calls {
				t.Errorf("gh calls %q, want %q", got, tc.calls)
			}
			if !strings.Contains(string(out), tc.out) {
				t.Errorf("output lacks %q:\n%s", tc.out, out)
			}
		})
	}
}
