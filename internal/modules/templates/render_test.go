package templates

import (
	"strings"
	"testing"
)

func TestRender(t *testing.T) {
	src := Source{"Hello {{.Name}}", "<p>{{.Name}}</p>"}
	r, err := Render(src, map[string]string{"Name": "<script>"})
	if err != nil || !strings.Contains(r.HTML, "&lt;script&gt;") {
		t.Fatalf("%+v %v", r, err)
	}
	if _, err := Render(src, nil); err == nil {
		t.Fatal("missing variable accepted")
	}
	if _, err := Render(src, map[string]string{"Name": "a\r\nb"}); err == nil {
		t.Fatal("header injection accepted")
	}
}
