package segmentation

import "regexp"

var uuidPattern = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
var namePattern = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9_.:-]{0,127}$`)
var currencyPattern = regexp.MustCompile(`^[A-Z]{3}$`)

func validGoal(s string) bool {
	switch s {
	case "purchase", "subscription", "lead", "signup", "booking", "trial", "other":
		return true
	}
	return false
}
