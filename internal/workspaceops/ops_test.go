package workspaceops

import "testing"

func TestResolve(t *testing.T) {
	id := "11111111-1111-1111-1111-111111111111"
	_, p, e := Resolve(Input{Operation: "automations.run", ID: id, ChildID: id}, false)
	if e != nil || p != "/automations/"+id+"/runs/"+id {
		t.Fatal(p, e)
	}
	for _, in := range []Input{
		{Operation: "webhooks.delete", ID: id},
		{Operation: "assets.url", ID: "../keys"},
		{Operation: "analytics.report", Query: map[string]string{"url": "http://localhost"}},
		{Operation: "assets.list", ID: id},
		{Operation: "unknown"},
	} {
		if _, _, e := Resolve(in, false); e == nil {
			t.Errorf("accepted %+v", in)
		}
	}
}
