package main

import (
	"slices"
	"testing"
)

func TestProductVulnerabilities(t *testing.T) {
	tests := []struct {
		name    string
		product string
		version string
		cve     string
		want    bool
	}{
		{
			name:    "FortiClientEMS 7.2.2 has CVE-2023-48788",
			product: "FortiClientEMS",
			version: "7.2.2",
			cve:     "CVE-2023-48788",
			want:    true,
		},
		{
			name:    "FortiClientEMS 7.2.3 lacks CVE-2023-48788",
			product: "FortiClientEMS",
			version: "7.2.3",
			cve:     "CVE-2023-48788",
			want:    false,
		},
		{
			name:    "FortiOS 6.4.10 has CVE-2022-42475",
			product: "FortiOS",
			version: "6.4.10",
			cve:     "CVE-2022-42475",
			want:    true,
		},
		{
			name:    "FortiOS 6.4.11 lacks CVE-2022-42475",
			product: "FortiOS",
			version: "6.4.11",
			cve:     "CVE-2022-42475",
			want:    false,
		},
		{
			name:    "FortiOS 7.0.14 has CVE-2026-121528",
			product: "FortiOS",
			version: "7.0.14",
			cve:     "CVE-2026-121528",
			want:    true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			advisories, err := getAffectedAdvisories(tt.product, tt.version)
			if err != nil {
				t.Fatalf("failed to load advisories: %v", err)
			}

			found := false
			for _, a := range advisories {
				for _, cve := range a.Vulnerability.CVE {
					if cve == tt.cve {
						found = true
						break
					}
				}
				if found {
					break
				}
			}

			if found != tt.want {
				t.Fatalf("CVE %s affected=%v, want %v", tt.cve, found, tt.want)
			}
		})
	}
}

// xmltodict emits a lone Revision as an object and repeated ones as an array.
func TestRevisionHistory(t *testing.T) {
	tests := []struct {
		name string
		id   string
		want []string
	}{
		{name: "single revision", id: "FG-IR-22-445", want: []string{"1"}},
		{name: "multiple revisions", id: "FG-IR-26-193", want: []string{"1", "2"}},
	}

	advisories, err := getAffectedAdvisories("FortiOS", "7.0.14")
	if err != nil {
		t.Fatalf("failed to load advisories: %v", err)
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			for _, a := range advisories {
				if a.DocumentTracking.Identification.ID != tt.id {
					continue
				}
				var got []string
				for _, r := range a.DocumentTracking.RevisionHistory.Revision {
					got = append(got, r.Number)
				}
				// a data refresh can append revisions, so only check the leading ones
				if len(got) < len(tt.want) || !slices.Equal(got[:len(tt.want)], tt.want) {
					t.Fatalf("%s revisions = %v, want prefix %v", tt.id, got, tt.want)
				}
				return
			}
			t.Fatalf("advisory %s not found", tt.id)
		})
	}
}
