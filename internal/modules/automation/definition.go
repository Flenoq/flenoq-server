package automation

import (
	"errors"
	"reflect"
	"regexp"
	"strings"

	"github.com/Flenoq/flenoq-server/internal/modules/segmentrules"
)

var ErrInvalid = errors.New("invalid automation")
var uuidPattern = regexp.MustCompile(`^[a-fA-F0-9]{8}-[a-fA-F0-9]{4}-[a-fA-F0-9]{4}-[a-fA-F0-9]{4}-[a-fA-F0-9]{12}$`)
var keyPattern = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9_.-]{0,63}$`)

type Trigger struct {
	Kind string `json:"kind"`
	Name string `json:"name"`
	Mode string `json:"mode"`
}
type Node struct {
	Type            string             `json:"type"`
	Next            string             `json:"next,omitempty"`
	Yes             string             `json:"yes,omitempty"`
	No              string             `json:"no,omitempty"`
	Seconds         int                `json:"seconds,omitempty"`
	Percent         int                `json:"percent,omitempty"`
	Rule            *segmentrules.Rule `json:"rule,omitempty"`
	TemplateVersion string             `json:"template_version,omitempty"`
	List            string             `json:"list,omitempty"`
	Action          string             `json:"action,omitempty"`
	Variables       map[string]string  `json:"variables,omitempty"`
	Webhook         string             `json:"webhook,omitempty"`
}
type Definition struct {
	ExitOnReply bool            `json:"exit_on_reply,omitempty"`
	Name        string          `json:"name"`
	Trigger     Trigger         `json:"trigger"`
	Start       string          `json:"start"`
	Nodes       map[string]Node `json:"nodes"`
}

func validate(d *Definition) ([]string, error) {
	d.Name = strings.TrimSpace(d.Name)
	if d.Name == "" || len(d.Name) > 200 || len(d.Nodes) == 0 || len(d.Nodes) > 50 || !keyPattern.MatchString(d.Start) {
		return nil, ErrInvalid
	}
	perms := map[string]bool{"contacts:read": true}
	if d.Trigger.Mode != "once" && d.Trigger.Mode != "every" {
		return nil, ErrInvalid
	}
	switch d.Trigger.Kind {
	case "contact":
		if d.Trigger.Name != "profile.updated" {
			return nil, ErrInvalid
		}
	case "list":
		parts := strings.Split(d.Trigger.Name, ":")
		if len(parts) != 2 || !uuidPattern.MatchString(parts[0]) || (parts[1] != "subscribed" && parts[1] != "unsubscribed" && parts[1] != "pending") {
			return nil, ErrInvalid
		}
		perms["lists:read"] = true
	case "event":
		if !keyPattern.MatchString(d.Trigger.Name) {
			return nil, ErrInvalid
		}
		perms["events:read"] = true
	case "segment":
		if !uuidPattern.MatchString(d.Trigger.Name) {
			return nil, ErrInvalid
		}
		perms["segments:read"] = true
	case "email":
		if d.Trigger.Name != "open" && d.Trigger.Name != "click" && d.Trigger.Name != "delivered" && d.Trigger.Name != "hard_bounce" && d.Trigger.Name != "complaint" && d.Trigger.Name != "rejected" && d.Trigger.Name != "delayed" && d.Trigger.Name != "transient_bounce" {
			return nil, ErrInvalid
		}
		perms["tracking:read"] = true
	default:
		return nil, ErrInvalid
	}
	for key, n := range d.Nodes {
		if !keyPattern.MatchString(key) {
			return nil, ErrInvalid
		}
		switch n.Type {
		case "stop":
			if n.Next != "" || n.Yes != "" || n.No != "" {
				return nil, ErrInvalid
			}
		case "wait":
			if n.Seconds < 1 || n.Seconds > 30*86400 || n.Next == "" {
				return nil, ErrInvalid
			}
		case "condition":
			if n.Rule == nil || n.Yes == "" || n.No == "" {
				return nil, ErrInvalid
			}
			if _, _, e := segmentrules.Compile(*n.Rule); e != nil {
				return nil, ErrInvalid
			}
			for _, p := range segmentrules.RequiredPermissions(*n.Rule) {
				perms[p] = true
			}
		case "split":
			if n.Percent < 1 || n.Percent > 99 || n.Yes == "" || n.No == "" {
				return nil, ErrInvalid
			}
		case "send":
			if !uuidPattern.MatchString(n.TemplateVersion) || !uuidPattern.MatchString(n.List) || n.Next == "" || len(n.Variables) > 100 {
				return nil, ErrInvalid
			}
			for k, v := range n.Variables {
				if !keyPattern.MatchString(k) || len(v) > 8192 {
					return nil, ErrInvalid
				}
			}
			perms["messages:send"] = true
			perms["templates:read"] = true
			perms["lists:read"] = true
		case "list":
			if !uuidPattern.MatchString(n.List) || n.Next == "" || (n.Action != "subscribed" && n.Action != "unsubscribed") {
				return nil, ErrInvalid
			}
			perms["lists:write"] = true
		case "webhook":
			if !uuidPattern.MatchString(n.Webhook) || n.Next == "" {
				return nil, ErrInvalid
			}
			perms["webhooks:manage"] = true
		default:
			return nil, ErrInvalid
		}
		// Reject fields belonging to a different node type.
		expected := Node{Type: n.Type}
		switch n.Type {
		case "wait":
			expected.Next = n.Next
			expected.Seconds = n.Seconds
		case "condition":
			expected.Yes = n.Yes
			expected.No = n.No
			expected.Rule = n.Rule
		case "split":
			expected.Yes = n.Yes
			expected.No = n.No
			expected.Percent = n.Percent
		case "send":
			expected.Next = n.Next
			expected.TemplateVersion = n.TemplateVersion
			expected.List = n.List
			expected.Variables = n.Variables
		case "list":
			expected.Next = n.Next
			expected.List = n.List
			expected.Action = n.Action
		case "webhook":
			expected.Next = n.Next
			expected.Webhook = n.Webhook
		}
		if !reflect.DeepEqual(n, expected) {
			return nil, ErrInvalid
		}
	}
	state := map[string]int{}
	var visit func(string) bool
	visit = func(k string) bool {
		if state[k] == 1 {
			return false
		}
		if state[k] == 2 {
			return true
		}
		n, ok := d.Nodes[k]
		if !ok {
			return false
		}
		state[k] = 1
		switch n.Type {
		case "stop":
		case "condition", "split":
			if !visit(n.Yes) || !visit(n.No) {
				return false
			}
		default:
			if !visit(n.Next) {
				return false
			}
		}
		state[k] = 2
		return true
	}
	if !visit(d.Start) || len(state) != len(d.Nodes) {
		return nil, ErrInvalid
	}
	out := []string{}
	for p := range perms {
		out = append(out, p)
	}
	return out, nil
}
