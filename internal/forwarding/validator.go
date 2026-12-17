package forwarding

import (
	"errors"
	"fmt"
	"net"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

type Protocol string

const (
	ProtoTCP  Protocol = "tcp"
	ProtoUDP  Protocol = "udp"
	ProtoBoth Protocol = "both"
)

type PortSpan struct {
	Start int `json:"start"`
	End   int `json:"end"`
}

type ExistingAllocation struct {
	Name      string
	Protocol  Protocol
	PortStart int
	PortEnd   int
}

var SystemReservedPorts = map[int]string{
	22:    "SSH Management",
	53:    "DNS Resolver",
	51820: "WireGuard Control Tunnel",
	5432:  "PostgreSQL Controller DB",
}

var ifacePattern = regexp.MustCompile(`^[a-zA-Z0-9._:-]{2,15}$`)

func ValidateInterfaceName(name string) error {
	if !ifacePattern.MatchString(strings.TrimSpace(name)) {
		return fmt.Errorf("invalid network interface name %q", name)
	}
	return nil
}

func ValidateIPv4(ip string) error {
	parsed := net.ParseIP(strings.TrimSpace(ip))
	if parsed == nil || parsed.To4() == nil {
		return fmt.Errorf("invalid IPv4 address %q", ip)
	}
	return nil
}

func ValidateCIDR(cidr string) error {
	trimmed := strings.TrimSpace(cidr)
	if _, ipNet, err := net.ParseCIDR(trimmed); err != nil || ipNet.IP.To4() == nil {
		return fmt.Errorf("invalid IPv4 CIDR %q", cidr)
	}
	return nil
}

func ParsePortSpec(spec string) ([]PortSpan, error) {
	trimmed := strings.TrimSpace(spec)
	if trimmed == "" {
		return nil, errors.New("port specification cannot be empty")
	}

	rawTokens := strings.Split(trimmed, ",")
	var spans []PortSpan

	for _, tok := range rawTokens {
		token := strings.TrimSpace(tok)
		if token == "" {
			continue
		}
		if strings.Contains(token, "-") {
			parts := strings.Split(token, "-")
			if len(parts) != 2 {
				return nil, fmt.Errorf("invalid port range %q", token)
			}
			start, err1 := strconv.Atoi(strings.TrimSpace(parts[0]))
			end, err2 := strconv.Atoi(strings.TrimSpace(parts[1]))
			if err1 != nil || err2 != nil || start < 1 || end > 65535 || start > end {
				return nil, fmt.Errorf("invalid port range %q: must satisfy 1 <= start <= end <= 65535", token)
			}
			if end-start > 5000 {
				return nil, fmt.Errorf("port range %q exceeds maximum single-rule span of 5000 ports", token)
			}
			spans = append(spans, PortSpan{Start: start, End: end})
		} else {
			port, err := strconv.Atoi(token)
			if err != nil || port < 1 || port > 65535 {
				return nil, fmt.Errorf("invalid port %q: must be between 1 and 65535", token)
			}
			spans = append(spans, PortSpan{Start: port, End: port})
		}
	}

	if len(spans) == 0 {
		return nil, errors.New("port specification contains no valid ports")
	}

	sort.Slice(spans, func(i, j int) bool {
		if spans[i].Start == spans[j].Start {
			return spans[i].End < spans[j].End
		}
		return spans[i].Start < spans[j].Start
	})

	for i := 1; i < len(spans); i++ {
		if spans[i].Start <= spans[i-1].End {
			return nil, fmt.Errorf(
				"overlapping ports in specification: %d-%d overlaps %d-%d",
				spans[i-1].Start, spans[i-1].End, spans[i].Start, spans[i].End,
			)
		}
	}

	return spans, nil
}

func ProtocolsConflict(a, b Protocol) bool {
	if a == ProtoBoth || b == ProtoBoth {
		return true
	}
	return a == b
}

func SpansOverlap(a, b PortSpan) bool {
	return a.Start <= b.End && b.Start <= a.End
}

func CheckConflicts(span PortSpan, proto Protocol, existing []ExistingAllocation, allowSystem bool) error {
	if !allowSystem {
		for port, service := range SystemReservedPorts {
			if port >= span.Start && port <= span.End {
				return fmt.Errorf("port %d conflicts with system service %q", port, service)
			}
		}
	}
	for _, ex := range existing {
		if ProtocolsConflict(ex.Protocol, proto) && SpansOverlap(span, PortSpan{Start: ex.PortStart, End: ex.PortEnd}) {
			return fmt.Errorf(
				"ports %d-%d (%s) overlap existing allocation %q (%d-%d %s)",
				span.Start, span.End, proto, ex.Name, ex.PortStart, ex.PortEnd, ex.Protocol,
			)
		}
	}
	return nil
}
