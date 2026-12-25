package share

import "testing"

func TestTheToolsListIsRead(t *testing.T) {
	const row = "node\tproject\tnode\tnodejs\tuse\tself"
	rows, err := parseTools("#comment\tdelegate\n\n" + row) // no newline at the end
	if err != nil || len(rows) != 1 || rows[0] != (Tool{"node", "project", "node", "nodejs", "use", "self"}) {
		t.Error(rows, err)
	}
	for _, bad := range []string{
		"", "#only a comment\n", "node\tproject\n", row + "\t-\n", row + "\n" + row + "\n",
		"node\tother\tn\tn\tuse\tself\n", "node\tplain\tn\tn\tnever\tself\n", "node\tplain\t\tn\tuse\tself\n", "a/node\tplain\tn\tn\tuse\tself\n",
	} {
		if rows, err := parseTools(bad); err == nil {
			t.Errorf("%q: %v", bad, rows)
		}
	}
}
