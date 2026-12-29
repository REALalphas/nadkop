package core

import (
	"fmt"
	"strings"
)

// RuleValidationError identifies the editor rule and field without parsing text.
// RuleIndex is zero based for API clients; Error uses the visible rule number.
type RuleValidationError struct {
	RuleIndex int
	Field     string
	Message   string
}

func (e *RuleValidationError) Error() string {
	return fmt.Sprintf("Rule %d: %s", e.RuleIndex+1, e.Message)
}

func ruleError(index int, field, format string, args ...any) error {
	return &RuleValidationError{RuleIndex: index, Field: field, Message: fmt.Sprintf(format, args...)}
}

// ValidateRuleSets checks saved draft selectors and remote lists against actual installed data.
// It does not fetch subscriptions or restart the running service.
func ValidateRuleSets(c Config, path string) error {
	return ValidateRuleAssets(c, path, defaultListsPathForGeo(path))
}

func ValidateRuleAssets(c Config, geoPath, listsPath string) error {
	defaultAction := c.Default
	if defaultAction == "" {
		defaultAction = "direct"
	}
	var db *GeoDatabase
	// Retain only the compatibility result, never expanded strings or slices.
	type assetCheck struct {
		compatible bool
		hasIPs     bool
	}
	validated := map[string]assetCheck{}
	definedLists := map[string]RuleList{}
	for _, list := range c.Lists {
		definedLists[list.Name] = list
	}
	validatedLists := map[string]assetCheck{}
	for i, rule := range c.Rules {
		rule = rule.Active()
		ipCount := len(rule.IPs)
		if len(rule.Sets) > 0 {
			if db == nil {
				var err error
				db, err = OpenGeoDatabase(geoPath)
				if err != nil {
					return ruleError(i, "sets", "Dataset database is not loaded. Update databases in settings.")
				}
			}
			for _, set := range rule.Sets {
				check, known := validated[set]
				if !known {
					domains, ips, err := db.Expand(set)
					if err != nil {
						return ruleError(i, "sets", "Set \"%s\" is not available in the installed databases. Update databases or remove the set.", set)
					}
					check = assetCheck{compatible: true, hasIPs: len(ips) > 0}
					for _, domain := range domains {
						if !strings.HasPrefix(domain, "domain:") && !strings.HasPrefix(domain, "full:") {
							check.compatible = false
							break
						}
					}
					validated[set] = check
				}
				if check.hasIPs {
					ipCount++
				}
				if rule.Action == "zapret" && !check.compatible {
					return ruleError(i, "sets", "Set \"%s\" is incompatible with Zapret. Select another action or remove the set.", set)
				}
			}
		}
		for _, name := range rule.Lists {
			list, ok := definedLists[name]
			if !ok {
				return ruleError(i, "lists", "List \"%s\" is not defined. Add it in Settings -> Remote lists.", name)
			}
			check, known := validatedLists[name]
			if !known {
				entries, _, err := ReadRuleListFile(listsPath, list)
				if err != nil {
					return ruleError(i, "lists", "List \"%s\" is unavailable: %s", name, err.Error())
				}
				check = assetCheck{compatible: true, hasIPs: list.Kind == "ips" && len(entries) > 0}
				if list.Kind == "domains" {
					for _, domain := range entries {
						if !strings.HasPrefix(domain, "domain:") && !strings.HasPrefix(domain, "full:") {
							check.compatible = false
							break
						}
					}
				}
				validatedLists[name] = check
			}
			if check.hasIPs {
				ipCount++
			}
			if rule.Action == "zapret" && !check.compatible {
				return ruleError(i, "lists", "List \"%s\" is incompatible with Zapret. Select another action or remove the list.", name)
			}
		}
		if err := validateDomainlessZapretDefault(defaultAction, i, rule, ipCount); err != nil {
			return err
		}
	}
	return nil
}
