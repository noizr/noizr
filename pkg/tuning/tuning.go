// Package tuning describes exceptions to Falco rules: proposing them from an
// event, checking what they match and rendering them for Falco.
package tuning

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode"

	"noizr/pkg/models"
)

// States of an exception
const (
	StatusDraft    = "draft"
	StatusActive   = "active"
	StatusDisabled = "disabled"
)

// Condition compares one event field with a value
type Condition struct {
	Field string `json:"field"`
	Op    string `json:"op"`
	Value string `json:"value"`
}

// Exception stops a rule from alerting when all of its conditions match
type Exception struct {
	ID         string      `json:"id"`
	Rule       string      `json:"rule"`
	Conditions []Condition `json:"conditions"`
	// Cluster limits the exception to one cluster. Empty means all clusters.
	Cluster string `json:"cluster"`
	Reason  string `json:"reason"`
	Status  string `json:"status"`
	// AlertID is the alert the exception was drafted from
	AlertID    string     `json:"alertId,omitempty"`
	CreatedBy  string     `json:"createdBy"`
	CreatedAt  time.Time  `json:"createdAt"`
	ApprovedBy string     `json:"approvedBy,omitempty"`
	ApprovedAt *time.Time `json:"approvedAt,omitempty"`
	DisabledBy string     `json:"disabledBy,omitempty"`
	DisabledAt *time.Time `json:"disabledAt,omitempty"`
}

const (
	maxConditions  = 8
	maxValueLength = 512
	// engineVersion is the oldest rule engine that is asked for. The Falco
	// operator refuses rules that name no version.
	engineVersion = "0.36.0"
)

var fieldName = regexp.MustCompile(`^[a-z][a-z0-9_]*(\.[a-z0-9_]+)+(\[[A-Za-z0-9_./-]+\])?$`)

// Validate checks that an exception is safe to hand to Falco. Falco pastes
// values into the rule's condition without escaping them. The values come from
// events, so an attacker could use a quote to widen the exception.
func (e *Exception) Validate() error {
	if strings.TrimSpace(e.Rule) == "" {
		return errors.New("a rule is required")
	}
	if len(e.Conditions) == 0 {
		return errors.New("at least one condition is required")
	}
	if len(e.Conditions) > maxConditions {
		return fmt.Errorf("at most %d conditions are allowed", maxConditions)
	}
	for _, c := range e.Conditions {
		if !fieldName.MatchString(c.Field) {
			return fmt.Errorf("%q is not a Falco field", c.Field)
		}
		if _, ok := operators[c.Op]; !ok {
			return fmt.Errorf("%q is not a supported comparison", c.Op)
		}
		if err := checkValue(c.Value); err != nil {
			return fmt.Errorf("the value of %s %w", c.Field, err)
		}
	}
	return nil
}

func checkValue(value string) error {
	switch {
	case strings.TrimSpace(value) == "":
		return errors.New("is empty")
	case len(value) > maxValueLength:
		return fmt.Errorf("is longer than %d characters", maxValueLength)
	case strings.ContainsAny(value, `"\`):
		return errors.New(`contains a double quote or backslash, which Falco does not escape. Use "starts with" or another field`)
	case strings.Contains(value, "***"):
		return errors.New("contains a masked password, so it would never match. Use another field")
	case strings.ContainsFunc(value, unicode.IsControl):
		return errors.New("contains a control character")
	}
	return nil
}

var operators = map[string]func(have, want string) bool{
	"=":          func(have, want string) bool { return have == want },
	"startswith": strings.HasPrefix,
	"endswith":   strings.HasSuffix,
	"contains":   strings.Contains,
}

// Matches reports whether the exception would have silenced an event
func (e *Exception) Matches(event *models.FalcoEvent) bool {
	if event.Rule != e.Rule || (e.Cluster != "" && event.Cluster != e.Cluster) || len(e.Conditions) == 0 {
		return false
	}
	for _, c := range e.Conditions {
		compare, ok := operators[c.Op]
		if !ok || !compare(event.Field(c.Field), c.Value) {
			return false
		}
	}
	return true
}

// Suggestion is a field that can narrow an exception
type Suggestion struct {
	Condition
	// Selected marks the fields that make a sensible first draft
	Selected bool `json:"selected"`
	// Problem says why the value cannot be used, if it cannot
	Problem string `json:"problem,omitempty"`
}

// identifying lists fields that stay the same when a workload does the same
// thing again, the most useful first
var identifying = []string{
	"container.image.repository", "k8s.ns.name", "proc.name", "proc.pname", "fd.name",
	"proc.exepath", "proc.cmdline", "user.name", "container.name", "k8s.pod.name", "ka.user.name",
}

// Suggest returns the fields of an event that an exception can use
func Suggest(event *models.FalcoEvent) []Suggestion {
	rank := make(map[string]int, len(identifying))
	for i, field := range identifying {
		rank[field] = i + 1
	}

	var suggestions []Suggestion
	for name := range event.OutputFields {
		value := event.Field(name)
		if value == "" || !fieldName.MatchString(name) || strings.HasPrefix(name, "evt.time") {
			continue
		}
		s := Suggestion{Condition: Condition{Field: name, Op: "=", Value: value}}
		if err := checkValue(value); err != nil {
			s.Problem = "The value " + err.Error()
		}
		suggestions = append(suggestions, s)
	}
	sort.Slice(suggestions, func(i, j int) bool {
		a, b := rank[suggestions[i].Field], rank[suggestions[j].Field]
		if (a == 0) != (b == 0) {
			return a != 0
		}
		if a != b {
			return a < b
		}
		return suggestions[i].Field < suggestions[j].Field
	})

	// The image or namespace, the process, its parent and the file say what
	// happened. The rest changes too often to be a good default.
	for i := range suggestions {
		r := rank[suggestions[i].Field]
		suggestions[i].Selected = suggestions[i].Problem == "" && r >= 1 && r <= 5
	}
	return suggestions
}

// Render returns the rules file for a set of exceptions as JSON, which is also
// YAML, and a revision that changes with the content. Both are empty when there
// are no exceptions.
func Render(exceptions []Exception) (rules json.RawMessage, revision string, err error) {
	if len(exceptions) == 0 {
		return nil, "", nil
	}

	type entry struct {
		Name   string     `json:"name"`
		Fields []string   `json:"fields"`
		Comps  []string   `json:"comps"`
		Values [][]string `json:"values"`
	}
	byRule := map[string][]entry{}
	for _, e := range exceptions {
		if err := e.Validate(); err != nil {
			return nil, "", fmt.Errorf("exception %s: %w", e.ID, err)
		}
		item := entry{Name: "noizr_" + e.ID, Values: [][]string{{}}}
		for _, c := range e.Conditions {
			item.Fields = append(item.Fields, c.Field)
			item.Comps = append(item.Comps, c.Op)
			// Falco leaves a value alone that already is in quotes
			item.Values[0] = append(item.Values[0], `"`+c.Value+`"`)
		}
		byRule[e.Rule] = append(byRule[e.Rule], item)
	}

	names := make([]string, 0, len(byRule))
	for name := range byRule {
		names = append(names, name)
	}
	sort.Strings(names)

	file := []interface{}{map[string]string{"required_engine_version": engineVersion}}
	for _, name := range names {
		entries := byRule[name]
		sort.Slice(entries, func(i, j int) bool { return entries[i].Name < entries[j].Name })
		file = append(file, map[string]interface{}{
			"rule":       name,
			"exceptions": entries,
			"override":   map[string]string{"exceptions": "append"},
		})
	}
	rules, err = json.Marshal(file)
	if err != nil {
		return nil, "", err
	}
	sum := sha256.Sum256(rules)
	return rules, hex.EncodeToString(sum[:8]), nil
}
