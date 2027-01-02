package entities

import (
	"testing"
	"time"
)

func TestUserIsUndoneSince(t *testing.T) {
	if (&User{}).IsUndoneSince(testNow) {
		t.Error("undone without an undo")
	}
	user := User{UndoneAt: &testNow}
	if !user.IsUndoneSince(testNow.Add(-time.Nanosecond)) || !user.IsUndoneSince(testNow) {
		t.Error("an undo after the given time, or at it, doesn't count")
	}
	if user.IsUndoneSince(testNow.Add(time.Nanosecond)) {
		t.Error("an undo before the given time counts")
	}
}
