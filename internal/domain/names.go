package domain

import (
	"fmt"
	"strings"
)

// curatedHumanNames provides recognizable, distinct human first names for agent attribution.
var curatedHumanNames = []string{
	"Maya", "Ethan", "Clara", "Lucas", "Nadia", "Owen", "Priya", "Soren",
	"Elena", "Marcus", "Amina", "Devon", "Hana", "Theo", "Zara", "Liam",
	"Iris", "Noah", "Tessa", "Caleb", "Freya", "Julian", "Leila", "Mateo",
	"Nora", "Rohan", "Simone", "Victor", "Chloe", "Gideon", "Keiko", "Milo",
	"Naomi", "Rafael", "Sasha", "Tariq", "Vera", "Wesley", "Yara", "Arthur",
	"Bianca", "Dante", "Esme", "Felix", "Grace", "Hugo", "Ines", "Jonas",
	"Kira", "Leo", "Maren", "Nico", "Olive", "Paige", "Quinn", "Ruby",
	"Samir", "Talia", "Uri", "Violet", "Wyatt", "Xena", "Yusuf", "Zoe",
}

// FormatDisplayName builds the canonical human-facing identity ("FirstName · project").
func FormatDisplayName(humanName, projectSlug string) string {
	return fmt.Sprintf("%s · %s", strings.TrimSpace(humanName), strings.TrimSpace(projectSlug))
}

// FormatHandle builds the structured machine-friendly handle ("slug@project").
func FormatHandle(slugBase, projectSlug string) string {
	return fmt.Sprintf("%s@%s", strings.ToLower(strings.TrimSpace(slugBase)), strings.ToLower(strings.TrimSpace(projectSlug)))
}

// slugifyName converts a human name to a lowercase handle prefix.
func slugifyName(name string) string {
	lower := strings.ToLower(strings.TrimSpace(name))
	var b strings.Builder
	b.Grow(len(lower))
	lastDash := false
	for _, r := range lower {
		switch {
		case (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9'):
			b.WriteRune(r)
			lastDash = false
		case !lastDash && b.Len() > 0:
			b.WriteByte('-')
			lastDash = true
		}
	}
	return strings.TrimRight(b.String(), "-")
}

// AssignIdentity picks a collision-free human name and machine handle within a project.
func AssignIdentity(projectSlug string, existingHandles []string, preferredHumanName string) (humanName, handle, displayName string, err error) {
	if err := ValidateSlug(projectSlug); err != nil {
		return "", "", "", err
	}

	used := make(map[string]struct{}, len(existingHandles))
	for _, h := range existingHandles {
		used[strings.ToLower(strings.TrimSpace(h))] = struct{}{}
	}

	chosen := strings.TrimSpace(preferredHumanName)
	if chosen != "" {
		if err := ValidateHumanName(chosen); err != nil {
			return "", "", "", err
		}
	} else {
		for _, candidate := range curatedHumanNames {
			candidateHandle := FormatHandle(slugifyName(candidate), projectSlug)
			if _, exists := used[candidateHandle]; !exists {
				chosen = candidate
				break
			}
		}
		if chosen == "" {
			// All 64 curated names already exist in this single project; cycle with numeric suffix.
			baseIdx := len(existingHandles) % len(curatedHumanNames)
			chosen = curatedHumanNames[baseIdx]
		}
	}

	baseSlug := slugifyName(chosen)
	candidateHandle := FormatHandle(baseSlug, projectSlug)
	if _, exists := used[candidateHandle]; !exists {
		return chosen, candidateHandle, FormatDisplayName(chosen, projectSlug), nil
	}

	const startSuffix = 2
	for suffix := startSuffix; ; suffix++ {
		suffixedSlug := fmt.Sprintf("%s-%d", baseSlug, suffix)
		candidateHandle = FormatHandle(suffixedSlug, projectSlug)
		if _, exists := used[candidateHandle]; !exists {
			suffixedHuman := fmt.Sprintf("%s %d", chosen, suffix)
			return suffixedHuman, candidateHandle, FormatDisplayName(suffixedHuman, projectSlug), nil
		}
	}
}
