package templates

import (
	"regexp"
	"strings"
	"text/template"
	"text/template/parse"
)

var fieldName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,63}$`)

// ValidMJMLTemplate accepts only field interpolation, bounded conditionals and
// iteration over a bounded split. No arbitrary functions, calls or definitions.
func ValidMJMLTemplate(source string) bool {
	t, err := template.New("source").Funcs(templateFunctions()).Parse(source)
	if err != nil || len(t.Templates()) != 1 {
		return false
	}
	actions := 0
	value := func(n parse.Node, inRange bool) bool {
		switch x := n.(type) {
		case *parse.FieldNode:
			return len(x.Ident) == 1 && fieldName.MatchString(x.Ident[0])
		case *parse.DotNode:
			return inRange
		}
		return false
	}
	command := func(p *parse.PipeNode, inRange, allowSplit bool) bool {
		if p == nil || len(p.Decl) != 0 || len(p.Cmds) != 1 {
			return false
		}
		args := p.Cmds[0].Args
		if len(args) == 1 {
			return value(args[0], inRange)
		}
		fn, ok := args[0].(*parse.IdentifierNode)
		if !ok {
			return false
		}
		switch fn.Ident {
		case "upper", "lower", "trim":
			return len(args) == 2 && value(args[1], inRange)
		case "split":
			if !allowSplit || len(args) != 3 || !value(args[1], false) {
				return false
			}
			sep, ok := args[2].(*parse.StringNode)
			return ok && len(sep.Text) > 0 && len(sep.Text) <= 8
		}
		return false
	}
	var walk func(*parse.ListNode, int, bool) bool
	walk = func(list *parse.ListNode, depth int, inRange bool) bool {
		if list == nil {
			return true
		}
		if depth > 5 {
			return false
		}
		for _, node := range list.Nodes {
			actions++
			if actions > 1000 {
				return false
			}
			switch n := node.(type) {
			case *parse.TextNode, *parse.CommentNode:
			case *parse.ActionNode:
				if !command(n.Pipe, inRange, false) {
					return false
				}
			case *parse.IfNode:
				if !command(n.Pipe, inRange, false) || !walk(n.List, depth+1, inRange) || !walk(n.ElseList, depth+1, inRange) {
					return false
				}
			case *parse.RangeNode:
				if inRange || !command(n.Pipe, false, true) || len(n.Pipe.Cmds[0].Args) != 3 {
					return false
				}
				fn, ok := n.Pipe.Cmds[0].Args[0].(*parse.IdentifierNode)
				if !ok || fn.Ident != "split" || !walk(n.List, depth+1, true) || !walk(n.ElseList, depth+1, false) {
					return false
				}
			default:
				return false
			}
		}
		return true
	}
	return walk(t.Tree.Root, 0, false)
}

var templateAction = regexp.MustCompile(`{{[^{}]*}}`)

// ValidationSource removes validated control actions for the static MJML check.
// The actual rendered branch is compiled again before every send.
func ValidationSource(source string) string {
	return templateAction.ReplaceAllStringFunc(source, func(action string) string {
		inner := strings.TrimSpace(action[2 : len(action)-2])
		fields := strings.Fields(inner)
		if len(fields) > 0 {
			switch fields[0] {
			case "if", "range", "else", "end":
				return ""
			}
		}
		return action
	})
}
