package tuning

import (
	"strings"
	"testing"

	"noizr/pkg/models"
)

var shell = models.FalcoEvent{Rule: "Shell", Cluster: "prod", OutputFields: map[string]interface{}{
	"container.image.repository": "nginx", "proc.name": "sh", "proc.pname": "runc",
	"proc.cmdline": `sh -c "id"`, "user.uid": 0.0, "evt.time": 1.0, "proc.tty": "<NA>"}}

func exception(conditions ...Condition) Exception {
	return Exception{ID: "a1", Rule: "Shell", Conditions: conditions}
}

func TestValuesCannotChangeTheCondition(t *testing.T) {
	for _, value := range []string{
		`x" or proc.name exists or proc.name = "`, `x\`, "a\nb", "", "  ", "x --token ***", strings.Repeat("x", 600),
	} {
		e := exception(Condition{"proc.cmdline", "startswith", value})
		if e.Validate() == nil {
			t.Errorf("value %q was accepted", value)
		}
		if rules, _, err := Render([]Exception{e}); err == nil {
			t.Errorf("value %q was rendered: %s", value, rules)
		}
	}
	for _, c := range []Condition{
		{"proc.name or evt.type", "=", "x"}, {"name", "=", "x"}, {"proc.name", "exists", "x"}, {"proc.name", "", "x"},
	} {
		e := exception(c)
		if e.Validate() == nil {
			t.Errorf("condition %+v was accepted", c)
		}
	}
	if e := exception(); e.Validate() == nil {
		t.Error("an exception without conditions was accepted")
	}
}

func TestMatches(t *testing.T) {
	tests := map[string]struct {
		change func(*Exception)
		want   bool
	}{
		"all conditions":  {func(*Exception) {}, true},
		"other value":     {func(e *Exception) { e.Conditions[0].Value = "redis" }, false},
		"missing field":   {func(e *Exception) { e.Conditions[0].Field = "fd.name" }, false},
		"other rule":      {func(e *Exception) { e.Rule = "Other" }, false},
		"same cluster":    {func(e *Exception) { e.Cluster = "prod" }, true},
		"other cluster":   {func(e *Exception) { e.Cluster = "test" }, false},
		"starts with":     {func(e *Exception) { e.Conditions[1] = Condition{"proc.cmdline", "startswith", "sh -c"} }, true},
		"numeric field":   {func(e *Exception) { e.Conditions[1] = Condition{"user.uid", "=", "0"} }, true},
		"no conditions":   {func(e *Exception) { e.Conditions = nil }, false},
		"unknown compare": {func(e *Exception) { e.Conditions[0].Op = "in" }, false},
	}
	for name, tt := range tests {
		e := exception(Condition{"container.image.repository", "=", "nginx"}, Condition{"proc.name", "=", "sh"})
		tt.change(&e)
		if got := e.Matches(&shell); got != tt.want {
			t.Errorf("%s: matches = %v", name, got)
		}
	}
}

func TestSuggest(t *testing.T) {
	var fields, selected []string
	for _, s := range Suggest(&shell) {
		fields = append(fields, s.Field)
		if s.Selected {
			selected = append(selected, s.Field)
		}
		if (s.Problem != "") != (s.Field == "proc.cmdline") {
			t.Errorf("problem of %s: %q", s.Field, s.Problem)
		}
	}
	if got := strings.Join(fields, " "); got != "container.image.repository proc.name proc.pname proc.cmdline user.uid" {
		t.Errorf("fields: %s", got)
	}
	if got := strings.Join(selected, " "); got != "container.image.repository proc.name proc.pname" {
		t.Errorf("selected: %s", got)
	}
}

func TestRender(t *testing.T) {
	a, b := exception(Condition{"proc.name", "=", "a, b"}), exception(Condition{"proc.name", "=", "sh"})
	b.ID = "b2"
	rules, revision, err := Render([]Exception{b, a})
	const want = `[{"required_engine_version":"0.36.0"},{"exceptions":[` +
		`{"name":"noizr_a1","fields":["proc.name"],"comps":["="],"values":[["\"a, b\""]]},` +
		`{"name":"noizr_b2","fields":["proc.name"],"comps":["="],"values":[["\"sh\""]]}],` +
		`"override":{"exceptions":"append"},"rule":"Shell"}]`
	if err != nil || string(rules) != want {
		t.Fatalf("rules %s, err %v", rules, err)
	}
	if _, again, _ := Render([]Exception{a, b}); again != revision {
		t.Error("the revision depends on the order")
	}
	if rules, revision, _ := Render(nil); rules != nil || revision != "" {
		t.Error("no exceptions must render as nothing")
	}
}
