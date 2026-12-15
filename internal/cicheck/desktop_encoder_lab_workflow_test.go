package cicheck

import "testing"

func TestDesktopEncoderLabWorkflow_AllActionsPinned(t *testing.T) {
	assertAllActionsPinned(t, loadWorkflow(t, "desktop-encoder-lab.yml"))
}

// TestDesktopEncoderLabWorkflow_Triggers pins when the lab runs. The result
// files come from one run on a pull request, so a pull request that changes
// the lab or the workflow must run it; without the workflow's own path an
// edit to a leg would go unmeasured until a later lab change. A push trigger
// would measure every merge again on six runners for up to an hour each.
func TestDesktopEncoderLabWorkflow_Triggers(t *testing.T) {
	wf := loadWorkflow(t, "desktop-encoder-lab.yml")

	if _, ok := wf.On["push"]; ok {
		t.Error("on.push is set; the lab runs on pull requests and on demand only")
	}
	if _, ok := wf.On["workflow_dispatch"]; !ok {
		t.Error("missing on.workflow_dispatch trigger")
	}

	pr, ok := wf.On["pull_request"]
	if !ok {
		t.Fatal("missing on.pull_request trigger")
	}
	prMap, ok := pr.(map[string]any)
	if !ok {
		t.Fatalf("on.pull_request is %T, want map", pr)
	}
	paths, ok := prMap["paths"]
	if !ok {
		t.Fatal("missing on.pull_request.paths")
	}
	pathList, ok := paths.([]any)
	if !ok {
		t.Fatalf("on.pull_request.paths is %T, want []any", paths)
	}

	for _, want := range []string{"tools/desktop-encoder-lab/**", ".github/workflows/desktop-encoder-lab.yml"} {
		found := false
		for _, p := range pathList {
			if s, _ := p.(string); s == want {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("on.pull_request.paths missing %q", want)
		}
	}
}
