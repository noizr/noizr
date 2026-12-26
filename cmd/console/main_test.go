package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/gorilla/mux"

	"noizr/pkg/config"
	"noizr/pkg/models"
	"noizr/pkg/store"
	"noizr/pkg/tuning"
)

type client struct {
	t       *testing.T
	console *Console
	router  *mux.Router
	cookie  *http.Cookie
	alerts  int
}

func (c *client) send(method, path, body string, header bool) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	if header {
		r.Header.Set(requestHeader, "1")
	}
	if c.cookie != nil {
		r.AddCookie(c.cookie)
	}
	w := httptest.NewRecorder()
	c.router.ServeHTTP(w, r)
	return w
}

// call expects a status and decodes the answer
func (c *client) call(method, path, body string, status int) map[string]interface{} {
	c.t.Helper()
	w := c.send(method, "/api"+path, body, true)
	if w.Code != status {
		c.t.Fatalf("%s %s: status %d, want %d: %s", method, path, w.Code, status, w.Body)
	}
	var answer map[string]interface{}
	if err := json.Unmarshal(w.Body.Bytes(), &answer); err != nil {
		c.t.Fatal(err)
	}
	return answer
}

func setup(t *testing.T) *client {
	t.Helper()
	redisStore, err := store.NewRedisStore(miniredis.RunT(t).Addr(), "", 0)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{}
	cfg.Console.Users = map[string]string{"admin": "pass", "empty": ""}
	cfg.Console.SessionHours = 1
	cfg.Receiver.LocalCluster = "local"
	c := &client{t: t, console: &Console{store: redisStore, cfg: cfg}, router: mux.NewRouter()}
	c.console.register(c.router)
	return c
}

func signedIn(t *testing.T) *client {
	t.Helper()
	c := setup(t)
	w := c.send("POST", "/api/login", `{"user":"Admin","password":"pass"}`, true)
	if w.Code != 200 {
		t.Fatalf("login: status %d", w.Code)
	}
	c.cookie = w.Result().Cookies()[0]
	if !c.cookie.HttpOnly || c.cookie.SameSite != http.SameSiteStrictMode {
		t.Fatalf("weak cookie %+v", c.cookie)
	}
	return c
}

// addAlert stores an alert with one event of the given process
func (c *client) addAlert(id, outcome, process string) {
	c.t.Helper()
	c.alerts++ // each a second after the one before
	created := time.Now().Add(time.Duration(c.alerts) * time.Second)
	event := models.FalcoEvent{Rule: "Shell", Cluster: "prod", Count: 10,
		OutputFields: map[string]interface{}{"proc.name": process, "container.image.repository": "nginx"}}
	err := c.console.store.SaveResult(context.Background(), store.Result{Alert: models.EnrichedEvent{
		ID: id, Outcome: outcome, Severity: "High", Summary: "about " + id, Cluster: "prod", Rules: []string{"Shell"},
		EventCount: 10, CreatedAt: created, OriginalEvents: []models.FalcoEvent{event}}})
	if err != nil {
		c.t.Fatal(err)
	}
}

func TestEverythingNeedsASession(t *testing.T) {
	c := setup(t)
	for _, path := range []string{"/me", "/alerts", "/alerts/x", "/rules", "/exceptions", "/clusters", "/targets", "/target",
		"/overview", "/risks", "/risks/x", "/map"} {
		c.call("GET", path, "", 401)
	}
	c.call("POST", "/exceptions", "{}", 401)
	c.call("DELETE", "/clusters/prod", "", 401)
	for _, login := range []string{
		`{"user":"admin","password":"wrong"}`, `{"user":"admin"}`, `{"user":"nobody"}`, `{"user":"empty","password":""}`,
	} {
		c.call("POST", "/login", login, 401)
	}
	if w := c.send("GET", "/", "", false); w.Code != 200 || !strings.Contains(w.Header().Get("Content-Security-Policy"), "script-src 'self'") {
		t.Errorf("start page: status %d, headers %v", w.Code, w.Header())
	}
}

func TestLoginsAreLimited(t *testing.T) {
	c := setup(t)
	for i := 0; i < loginsPerMin; i++ {
		c.call("POST", "/login", `{"user":"admin","password":"wrong"}`, 401)
	}
	c.call("POST", "/login", `{"user":"admin","password":"pass"}`, 429)
}

func TestSessionEnds(t *testing.T) {
	c := signedIn(t)
	if user := c.call("GET", "/me", "", 200)["user"]; user != "admin" {
		t.Fatalf("user %v", user)
	}
	c.call("POST", "/logout", "", 200)
	c.call("GET", "/me", "", 401)

	c = signedIn(t)
	delete(c.console.cfg.Console.Users, "admin")
	c.call("GET", "/me", "", 401)
}

func TestChangesNeedTheHeader(t *testing.T) {
	c := signedIn(t)
	if w := c.send("POST", "/api/clusters", `{"name":"prod"}`, false); w.Code != 403 {
		t.Fatalf("status %d", w.Code)
	}
}

func TestAlertReview(t *testing.T) {
	c := signedIn(t)
	c.addAlert("threat", models.OutcomeThreat, "sh")
	c.addAlert("benign", models.OutcomeBenign, "cron")

	list := func(query string) string {
		answer := c.call("GET", "/alerts?"+query, "", 200)
		var ids []string
		for _, alert := range answer["alerts"].([]interface{}) {
			ids = append(ids, alert.(map[string]interface{})["id"].(string))
		}
		return fmt.Sprint(ids, answer["total"])
	}
	c.call("POST", "/alerts/threat/status", `{"status":"nonsense"}`, 400)
	c.call("POST", "/alerts/missing/status", `{"status":"resolved"}`, 404)
	for query, want := range map[string]string{
		"view=review": "[threat] 1", "view=dismissed": "[benign] 1", "view=reviewed": "[] 0",
		"q=ABOUT+BENIGN": "[benign] 1", "cluster=other": "[] 0", "limit=1": "[benign] 2", "limit=1&offset=1": "[threat] 2",
		"offset=99": "[] 2", "offset=-1": "[benign threat] 2",
	} {
		if got := list(query); got != want {
			t.Errorf("%s: %s, want %s", query, got, want)
		}
	}
	c.call("POST", "/alerts/threat/status", `{"status":"false_positive"}`, 200)
	if got := list("view=reviewed"); got != "[threat] 1" {
		t.Errorf("reviewed: %s", got)
	}
	alert := c.call("GET", "/alerts/threat", "", 200)["alert"].(map[string]interface{})
	if alert["status"] != "false_positive" || alert["statusBy"] != "admin" {
		t.Errorf("unexpected alert %v", alert)
	}
}

func TestNoisyRules(t *testing.T) {
	c := signedIn(t)
	for i := 0; i < 4; i++ {
		c.addAlert(fmt.Sprint("benign", i), models.OutcomeBenign, "cron")
	}
	rule := func() map[string]interface{} {
		return c.call("GET", "/rules", "", 200)["rules"].([]interface{})[0].(map[string]interface{})
	}
	if r := rule(); r["noisy"] != true || r["events"] != 40.0 || r["dismissed"] != 4.0 || r["example"] != "benign3" {
		t.Fatalf("unexpected rule %v", r)
	}
	c.addAlert("threat1", models.OutcomeThreat, "sh")
	c.addAlert("threat2", models.OutcomeThreat, "sh")
	if r := rule(); r["noisy"] != false {
		t.Fatalf("unexpected rule %v", r)
	}
}

func TestExceptionLifecycle(t *testing.T) {
	c := signedIn(t)
	c.addAlert("threat", models.OutcomeThreat, "sh")
	c.addAlert("benign", models.OutcomeBenign, "cron")
	const narrow = `{"rule":"Shell","cluster":"prod","conditions":[{"field":"proc.name","op":"=","value":"cron"}]}`
	const wide = `{"rule":"Shell","conditions":[{"field":"container.image.repository","op":"=","value":"nginx"}]}`

	preview := c.call("POST", "/exceptions/preview", narrow, 200)
	if preview["events"] != 20.0 || preview["matched"] != 10.0 || len(preview["threats"].([]interface{})) != 0 {
		t.Fatalf("unexpected preview %v", preview)
	}
	if text := preview["yaml"].(string); !strings.Contains(text, "rule: Shell") {
		t.Fatalf("unexpected rules %s", text)
	}
	if threats := c.call("POST", "/exceptions/preview", wide, 200)["threats"].([]interface{}); len(threats) != 1 {
		t.Fatalf("threats %v", threats)
	}
	c.call("POST", "/exceptions", `{"rule":"Shell","conditions":[{"field":"proc.name","op":"=","value":"a\" or \"b"}]}`, 400)

	id := c.call("POST", "/exceptions", narrow, 200)["id"].(string)
	expect := func(want string) {
		t.Helper()
		list := c.call("GET", "/exceptions", "", 200)["exceptions"].([]interface{})
		if len(list) != 1 || list[0].(map[string]interface{})["status"] != want {
			t.Fatalf("exceptions %v, want %s", list, want)
		}
	}
	expect(tuning.StatusDraft)
	c.call("POST", "/exceptions/"+id+"/disable", "", 409)
	c.call("POST", "/exceptions/"+id+"/approve", "", 200)
	expect(tuning.StatusActive)
	c.call("POST", "/exceptions/"+id+"/approve", "", 409)
	c.call("DELETE", "/exceptions/"+id, "", 409)
	c.call("POST", "/exceptions/"+id+"/disable", "", 200)
	expect(tuning.StatusDisabled)
	c.call("DELETE", "/exceptions/"+id, "", 200)
	c.call("POST", "/exceptions/"+id+"/approve", "", 404)
}

func TestClusters(t *testing.T) {
	c := signedIn(t)
	c.call("POST", "/clusters", `{"name":"Bad Name"}`, 400)
	c.call("POST", "/clusters", `{"name":"local"}`, 409)
	token := c.call("POST", "/clusters", `{"name":"prod"}`, 200)["token"].(string)
	c.call("POST", "/clusters", `{"name":"prod"}`, 409)
	if valid, err := c.console.store.CheckClusterToken(context.Background(), "prod", token); !valid || err != nil {
		t.Fatalf("token not valid: %v", err)
	}
	if w := c.send("GET", "/api/clusters", "", true); strings.Contains(w.Body.String(), token) || !strings.Contains(w.Body.String(), `"prod"`) {
		t.Fatalf("unexpected clusters %s", w.Body)
	}
	c.call("DELETE", "/clusters/prod", "", 200)
	c.call("DELETE", "/clusters/prod", "", 404)
}
