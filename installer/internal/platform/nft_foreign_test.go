package platform

import (
	"reflect"
	"testing"
)

func TestParseForeignNftTables(t *testing.T) {
	out := "table inet filter\ntable inet atom\ntable ip atom_nat\ntable inet atom_wan\ntable ip nat\ntable bridge f\n\n"
	got := ParseForeignNftTables(out)
	want := []string{"inet filter", "ip nat", "bridge f"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	if got := ParseForeignNftTables("table inet atom\n"); got != nil {
		t.Fatalf("got %v, want none", got)
	}
}
