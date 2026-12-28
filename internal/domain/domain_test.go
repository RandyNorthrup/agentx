package domain

import (
	"errors"
	"strings"
	"testing"
)

func TestAssignIdentityHumanAndAgentFormat(t *testing.T) {
	human, handle, display, err := AssignIdentity("billing-api", nil, "")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if human != "Maya" {
		t.Fatalf("expected Maya, got %q", human)
	}
	if handle != "maya@billing-api" {
		t.Fatalf("expected maya@billing-api, got %q", handle)
	}
	if display != "Maya · billing-api" {
		t.Fatalf("expected 'Maya · billing-api', got %q", display)
	}

	// Second auto-assigned agent gets next curated human name.
	human2, handle2, display2, err := AssignIdentity("billing-api", []string{handle}, "")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if human2 != "Ethan" || handle2 != "ethan@billing-api" || display2 != "Ethan · billing-api" {
		t.Fatalf("unexpected second identity: %q / %q / %q", human2, handle2, display2)
	}

	// Explicit duplicate preferred name receives collision-free numeric suffix.
	human3, handle3, display3, err := AssignIdentity("billing-api", []string{handle, handle2}, "Maya")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if human3 != "Maya 2" || handle3 != "maya-2@billing-api" || display3 != "Maya 2 · billing-api" {
		t.Fatalf("unexpected suffixed identity: %q / %q / %q", human3, handle3, display3)
	}
}

func TestValidationBoundaries(t *testing.T) {
	if err := ValidateSlug("my_project-01"); err != nil {
		t.Fatalf("expected valid slug, got %v", err)
	}
	for _, bad := range []string{"", "Uppercase", "../etc", "-leading", strings.Repeat("a", MaxProjectSlugLen+1)} {
		if err := ValidateSlug(bad); !errors.Is(err, ErrInvalidSlug) {
			t.Fatalf("expected ErrInvalidSlug for %q, got %v", bad, err)
		}
	}

	if err := ValidateScopes([]string{ScopeChatRead, ScopeFileRead}); err != nil {
		t.Fatalf("expected valid scopes, got %v", err)
	}
	for _, bad := range [][]string{{}, {"unknown:scope"}, {ScopeChatRead, ScopeChatRead}} {
		if err := ValidateScopes(bad); !errors.Is(err, ErrInvalidScope) {
			t.Fatalf("expected ErrInvalidScope for %v, got %v", bad, err)
		}
	}

	safe, err := SanitizeFilename(`..\..\secret\report 2026.pdf`)
	if err != nil {
		t.Fatalf("unexpected sanitize error: %v", err)
	}
	if safe != "report 2026.pdf" {
		t.Fatalf("expected 'report 2026.pdf', got %q", safe)
	}
	if _, err := SanitizeFilename("../.."); !errors.Is(err, ErrInvalidFilename) {
		t.Fatalf("expected ErrInvalidFilename, got %v", err)
	}
}
