package amx

import (
	"errors"
	"strings"
)

// Address is a mailbox address, local@@domain (spec: Addresses).
type Address struct {
	Local  string
	Domain string
}

// Address limits, as in email (RFC 5321, section 4.5.3.1).
const (
	MaxLocalLength   = 64
	MaxAddressLength = 254
)

// ParseAddress reads and checks an address.
func ParseAddress(s string) (Address, error) {
	if len(s) > MaxAddressLength {
		return Address{}, errors.New("address longer than 254 characters")
	}
	local, domain, ok := strings.Cut(s, "@@")
	if !ok {
		return Address{}, errors.New("address has no @@")
	}
	if err := checkLocal(local); err != nil {
		return Address{}, err
	}
	if err := CheckDomain(domain); err != nil {
		return Address{}, err
	}
	return Address{Local: local, Domain: domain}, nil
}

func (a Address) String() string { return a.Local + "@@" + a.Domain }

// Canonical is the lowercase form of a, for comparing and as a map key.
// Addresses are case-insensitive.
func (a Address) Canonical() string { return strings.ToLower(a.String()) }

// Equal reports whether a and b name the same mailbox.
func (a Address) Equal(b Address) bool {
	return strings.EqualFold(a.Local, b.Local) && strings.EqualFold(a.Domain, b.Domain)
}

// SameAddress reports whether two address strings name the same mailbox.
func SameAddress(a, b string) bool { return strings.EqualFold(a, b) }

// DomainOf returns the lowercase domain of an address string, or "" if
// the string has no @@.
func DomainOf(addr string) string {
	_, d, ok := strings.Cut(addr, "@@")
	if !ok {
		return ""
	}
	return strings.ToLower(d)
}

// atext characters of RFC 5322, section 3.2.3.
func isAtext(c byte) bool {
	switch {
	case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		return true
	}
	return strings.IndexByte("!#$%&'*+/=?^_`{|}~-", c) >= 0
}

func checkLocal(s string) error {
	if s == "" {
		return errors.New("empty local part")
	}
	if len(s) > MaxLocalLength {
		return errors.New("local part longer than 64 characters")
	}
	for _, atom := range strings.Split(s, ".") {
		if atom == "" {
			return errors.New("dot at the start or end of the local part, or two dots in a row")
		}
		for i := 0; i < len(atom); i++ {
			if !isAtext(atom[i]) {
				return errors.New("character not allowed in the local part")
			}
		}
	}
	return nil
}

// CheckDomain checks a domain of an address: DNS labels of letters, digits
// and inner hyphens, at most 63 characters each, at least two labels.
func CheckDomain(s string) error {
	labels := strings.Split(s, ".")
	if len(labels) < 2 {
		return errors.New("domain has fewer than two labels")
	}
	for _, l := range labels {
		if l == "" || len(l) > 63 {
			return errors.New("empty or too long domain label")
		}
		if l[0] == '-' || l[len(l)-1] == '-' {
			return errors.New("domain label starts or ends with a hyphen")
		}
		for i := 0; i < len(l); i++ {
			c := l[i]
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-') {
				return errors.New("character not allowed in the domain")
			}
		}
	}
	return nil
}
