package redact

import (
	"strings"
	"testing"

	"noizr/pkg/models"
)

func TestMasksCredentials(t *testing.T) {
	const secret = "sup3rS3cretValue"
	for _, text := range []string{
		"mysql -uroot -p" + secret + " db",
		"mysqldump --password=" + secret + " db",
		"tool --password " + secret,
		"tool --api-key '" + secret + " with spaces'",
		"sshpass -p " + secret + " ssh host",
		"DB_PASSWORD=" + secret + " ./run",
		`curl -d {"token": "` + secret + `"}`,
		"curl -u admin:" + secret + " https://example.com",
		"curl -H Authorization: Bearer " + secret,
		"psql postgres://app:" + secret + "@db:5432/x",
		"export AWS_SECRET_ACCESS_KEY=" + secret,
		"-----BEGIN RSA PRIVATE KEY-----\n" + secret + "\n-----END RSA PRIVATE KEY-----",
	} {
		got := String(text)
		if strings.Contains(got, secret) || !strings.Contains(got, mask) {
			t.Errorf("%q became %q", text, got)
		}
		if again := String(got); again != got {
			t.Errorf("masking twice changed %q to %q", got, again)
		}
	}
	for _, token := range []string{
		"AKIAIOSFODNN7EXAMPLE", "ghp_" + strings.Repeat("a", 36), "eyJhbGciOiJI.eyJzdWIiOiIx.c2ln",
	} {
		if got := String("echo " + token); got != "echo "+mask {
			t.Errorf("%q became %q", token, got)
		}
	}
}

func TestKeepsOrdinaryText(t *testing.T) {
	for _, text := range []string{
		"Sensitive file opened (file=/etc/passwd user=root cmdline=cat /etc/passwd)",
		"file=/var/run/secrets/kubernetes.io/serviceaccount/token)",
		"curl http://example.com:8080/path user@host",
		"nginx -p /srv -c conf",
		"ssh -p 2222 host",
		"PWD=/root HOME=/root",
	} {
		if got := String(text); got != text {
			t.Errorf("%q became %q", text, got)
		}
	}
}

func TestEvent(t *testing.T) {
	event := models.FalcoEvent{Output: "cmd=x --token abc", OutputFields: map[string]interface{}{
		"proc.cmdline": "x --token abc", "proc.pid": 12.0}}
	Event(&event)
	if event.Output != "cmd=x --token ***" || event.OutputFields["proc.cmdline"] != "x --token ***" || event.OutputFields["proc.pid"] != 12.0 {
		t.Fatalf("unexpected event %+v", event)
	}
}
