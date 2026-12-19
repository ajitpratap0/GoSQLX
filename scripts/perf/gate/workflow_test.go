// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package main

// Tests of .github/workflows/perf-gate.yml as an enforcing, requirable check:
// the trigger, the changes/gate job split, the label override with its
// justification, profiling after a regression and the nightly issue.

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

type wfStep struct {
	Name            string            `yaml:"name"`
	ID              string            `yaml:"id"`
	If              string            `yaml:"if"`
	Uses            string            `yaml:"uses"`
	Run             string            `yaml:"run"`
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

func perfGateWorkflow(t *testing.T) (workflow, string) {
	t.Helper()
	src := readRepoFile(t, ".github/workflows/perf-gate.yml")
	var wf workflow
	if err := yaml.Unmarshal([]byte(src), &wf); err != nil {
		t.Fatalf("perf-gate.yml: %v", err)
	}
	return wf, src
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
	if got := strings.Join(trig.Types, ","); got != "opened,synchronize,reopened,labeled,unlabeled" {
		t.Errorf("pull_request types = %s", got)
	}

	gate, changes := wf.Jobs["gate"], wf.Jobs["changes"]
	if gate.Needs != "changes" || !strings.Contains(gate.If, "needs.changes.outputs.gated == 'true'") {
		t.Errorf("gate job: needs %v, if %q; want needs changes and skip when nothing gated changed", gate.Needs, gate.If)
	}
	if changes.Outputs["gated"] == "" {
		t.Error("changes job has no gated output")
	}
	// The required check's name, and a different one whenever the job is
	// skipped for an unrelated label (a skipped "A/B perf gate" would pass).
	if !strings.HasSuffix(strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(gate.Name), "}}")), "'A/B perf gate'") {
		t.Errorf("gate job name must default to 'A/B perf gate': %q", gate.Name)
	}
	unrelated := "((github.event.action == 'labeled' || github.event.action == 'unlabeled') && github.event.label.name != 'perf-regression-accepted')"
	if !strings.Contains(gate.Name, unrelated+" && 'A/B perf gate (not run: unrelated label change)'") || !strings.Contains(gate.If, "!"+unrelated) {
		t.Errorf("gate job must skip unrelated label events under another name:\nname %q\nif %q", gate.Name, gate.If)
	}
	if !strings.Contains(src, "github.event.label.name != 'perf-regression-accepted' && format('-label-{0}', github.run_id)") {
		t.Error("unrelated label events must get their own concurrency group, or they cancel a running gate")
	}
	if c := wf.Jobs["comment"]; !strings.Contains(c.If, "needs.gate.result != 'skipped'") {
		t.Errorf("comment job must not run when the gate was skipped: %q", c.If)
	}
	if gate.Permissions["pull-requests"] != "read" || gate.Permissions["contents"] != "read" || len(gate.Permissions) != 2 {
		t.Errorf("gate job permissions = %v, want contents and pull-requests read only", gate.Permissions)
	}

	// No ${{ }} inside any script: untrusted text (PR body, refs, inputs)
	// reaches scripts through env only.
	for name, job := range wf.Jobs {
		for _, s := range job.Steps {
			if strings.Contains(s.Run, "${{") {
				t.Errorf("job %s, step %q: ${{ }} in a run script (pass it through env)", name, s.Name)
			}
		}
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
			bin := filepath.Join(dir, "bin")
			if err := os.Mkdir(bin, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, "pr.fixture"), []byte(tc.pr), 0o644); err != nil {
				t.Fatal(err)
			}
			stub := "#!/usr/bin/env bash\n[ \"$1 $2\" = \"api repos/o/r/pulls/7\" ] || exit 9\ncat \"$FIXTURE\"\n"
			if err := os.WriteFile(filepath.Join(bin, "gh"), []byte(stub), 0o755); err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command("bash", "-e", "-c", script)
			cmd.Dir = dir
			cmd.Env = append(os.Environ(), "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"),
				"FIXTURE="+filepath.Join(dir, "pr.fixture"), "GH_REPO=o/r", "PR_NUMBER=7", "RUNNER_TEMP="+dir,
				"GITHUB_OUTPUT="+filepath.Join(dir, "output"), "GITHUB_STEP_SUMMARY="+filepath.Join(dir, "summary"))
			out, err := cmd.CombinedOutput()
			if (err == nil) != tc.ok {
				t.Fatalf("exit %v, want ok=%v:\n%s", err, tc.ok, out)
			}
			if !tc.ok && !strings.Contains(string(out), "::error::The perf-regression-accepted label needs a justification") {
				t.Errorf("no clear error:\n%s", out)
			}
			got, _ := os.ReadFile(filepath.Join(dir, "output"))
			if tc.ok {
				if want := map[bool]string{true: "accepted=true\n", false: "accepted=false\n"}[tc.accepted]; string(got) != want {
					t.Errorf("GITHUB_OUTPUT = %q, want %q", got, want)
				}
			}
			if _, err := os.Stat(filepath.Join(dir, "pwned")); err == nil {
				t.Error("the PR description was executed")
			}
			if tc.accepted {
				summary, _ := os.ReadFile(filepath.Join(dir, "summary"))
				if !regexp.MustCompile(`(?m)^> \S`).Match(summary) {
					t.Errorf("summary does not quote the reason:\n%s", summary)
				}
			}
		})
	}
}
