package models

import (
	"os"
	"path/filepath"
	"testing"
)

func TestDenyListIsDenied(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		list []string
		ip   string
		want bool
	}{
		{
			name: "empty list",
			list: nil,
			ip:   "10.0.0.1",
			want: false,
		},
		{
			name: "match",
			list: []string{"10.0.0.1", "10.0.0.2"},
			ip:   "10.0.0.2",
			want: true,
		},
		{
			name: "no match",
			list: []string{"10.0.0.1"},
			ip:   "10.0.0.3",
			want: false,
		},
	}

	for _, tt := range tests {
		tt := tt
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			d := &DenyList{list: tt.list}
			if got := d.IsDenied(tt.ip); got != tt.want {
				t.Fatalf("IsDenied(%q) = %v, want %v", tt.ip, got, tt.want)
			}
		})
	}
}

func TestDenyListNormalizesLoadedAddresses(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("ROUTY_DATA_DIR", dir)
	file := filepath.Join(dir, denyListFilename)
	if err := os.WriteFile(file, []byte(`["::ffff:192.0.2.1","2001:0db8:0:0::1"]`), 0600); err != nil {
		t.Fatal(err)
	}
	list, err := GetDenyList()
	if err != nil {
		t.Fatal(err)
	}
	for _, addr := range []string{"192.0.2.1", "::ffff:192.0.2.1", "2001:db8::1"} {
		if !list.IsDenied(addr) {
			t.Fatalf("not denied: %s", addr)
		}
	}
	if err := os.WriteFile(file, []byte(`["not-an-address"]`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := GetDenyList(); err == nil {
		t.Fatal("accepted invalid deny list")
	}
}
