package messaging

import (
	"context"
	"testing"
)

func TestHistoryFilterValidation(t *testing.T) {
	ctx := context.Background()
	if _, code := ReadHistory(ctx, nil, "", "bogus", "", ""); code != 400 {
		t.Fatal("invalid status accepted", code)
	}
	if _, code := ReadHistory(ctx, nil, "", "", "UPPER", ""); code != 400 {
		t.Fatal("invalid notification accepted", code)
	}
	if _, code := ReadHistory(ctx, nil, "", "", "../x", ""); code != 400 {
		t.Fatal("path notification accepted", code)
	}
	if _, code := ReadHistory(ctx, nil, "", "", "", "campaign"); code != 400 {
		t.Fatal("invalid origin accepted", code)
	}
	if _, code := ReadHistory(ctx, nil, "%%%", "", "", ""); code != 400 {
		t.Fatal("invalid cursor accepted", code)
	}
}
