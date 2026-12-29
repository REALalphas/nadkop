package core

// Nil Conditions preserves compatibility: all existing matcher fields are active.
// Nil Transport inside Conditions also means active, matching TransparentSettings.KillSwitch.
type RuleConditions struct {
	Domains   bool  `json:"domains"`
	IPs       bool  `json:"ips"`
	Sets      bool  `json:"sets"`
	Lists     bool  `json:"lists,omitempty"`
	Transport *bool `json:"transport,omitempty"`
}

func (c RuleConditions) TransportEnabled() bool {
	return c.Transport == nil || *c.Transport
}

func (r Rule) Active() Rule {
	if r.Conditions != nil {
		if !r.Conditions.Domains {
			r.Domains = nil
		}
		if !r.Conditions.IPs {
			r.IPs = nil
		}
		if !r.Conditions.Sets {
			r.Sets = nil
		}
		if !r.Conditions.Lists {
			r.Lists = nil
		}
		if !r.Conditions.TransportEnabled() {
			r.Network = ""
			r.Ports = nil
			r.ZapretL7 = nil
		}
	}
	r.Conditions = nil
	if r.Action != "proxy" {
		r.Node = ""
		r.NodeRef = ""
		r.NodeRefs = nil
		r.Selection = nil
	} else if len(r.NodeRefs) < 2 {
		r.Selection = nil
	} else if r.Selection != nil {
		selection := *r.Selection
		if selection.Mode != "url" {
			selection.URL = ""
		}
		r.Selection = &selection
	}
	if r.Action != "zapret" {
		r.ZapretL7 = nil
	}
	return r
}

func (c Config) Active() Config {
	rules := make([]Rule, len(c.Rules))
	for i, r := range c.Rules {
		rules[i] = r.Active()
	}
	c.Rules = rules
	return c
}
