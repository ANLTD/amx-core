package jcs

import (
	"math"
	"testing"
)

// Examples from RFC 8785.
func TestRFC8785(t *testing.T) {
	tests := []struct{ name, in, want string }{
		{
			"section 3.2.2",
			`{"numbers":[333333333.33333329,1E30,4.50,2e-3,0.000000000000000000000000001],"string":"\u20ac$\u000F\u000aA'\u0042\u0022\u005c\\\"\/","literals":[null,true,false]}`,
			`{"literals":[null,true,false],"numbers":[333333333.3333333,1e+30,4.5,0.002,1e-27],"string":"€$\u000f\nA'B\"\\\\\"/"}`,
		},
		{
			"section 3.2.3 sorting",
			`{"\u20ac":"Euro Sign","\r":"Carriage Return","\ufb33":"Hebrew Letter Dalet With Dagesh","1":"One","\ud83d\ude00":"Emoji: Grinning Face","\u0080":"Control","\u00f6":"Latin Small Letter O With Diaeresis"}`,
			"{\"\\r\":\"Carriage Return\",\"1\":\"One\",\"\u0080\":\"Control\",\"\u00f6\":\"Latin Small Letter O With Diaeresis\",\"\u20ac\":\"Euro Sign\",\"\U0001F600\":\"Emoji: Grinning Face\",\"\ufb33\":\"Hebrew Letter Dalet With Dagesh\"}",
		},
		{"whitespace", " { \"b\" : [ 1 , 2 ] ,\n\"a\":{}} ", `{"a":{},"b":[1,2]}`},
		{"nested sort", `{"b":{"z":1,"y":2},"a":[{"d":0,"c":0}]}`, `{"a":[{"c":0,"d":0}],"b":{"y":2,"z":1}}`},
	}
	for _, tt := range tests {
		got, err := Transform([]byte(tt.in))
		if err != nil {
			t.Fatalf("%s: %v", tt.name, err)
		}
		if string(got) != tt.want {
			t.Errorf("%s:\n got %s\nwant %s", tt.name, got, tt.want)
		}
	}
}

// Number examples from RFC 8785, appendix B.
func TestFormatNumber(t *testing.T) {
	tests := []struct {
		bits uint64
		want string
	}{
		{0x0000000000000000, "0"},
		{0x8000000000000000, "0"},
		{0x0000000000000001, "5e-324"},
		{0x8000000000000001, "-5e-324"},
		{0x7fefffffffffffff, "1.7976931348623157e+308"},
		{0xffefffffffffffff, "-1.7976931348623157e+308"},
		{0x4340000000000000, "9007199254740992"},
		{0xc340000000000000, "-9007199254740992"},
		{0x4430000000000000, "295147905179352830000"},
		{0x44b52d02c7e14af5, "9.999999999999997e+22"},
		{0x44b52d02c7e14af6, "1e+23"},
		{0x44b52d02c7e14af7, "1.0000000000000001e+23"},
		{0x444b1ae4d6e2ef4e, "999999999999999700000"},
		{0x444b1ae4d6e2ef4f, "999999999999999900000"},
		{0x444b1ae4d6e2ef50, "1e+21"},
		{0x3eb0c6f7a0b5ed8c, "9.999999999999997e-7"},
		{0x3eb0c6f7a0b5ed8d, "0.000001"},
		{0x41b3de4355555553, "333333333.3333332"},
		{0x41b3de4355555554, "333333333.33333325"},
		{0x41b3de4355555555, "333333333.3333333"},
		{0x41b3de4355555556, "333333333.3333334"},
		{0x41b3de4355555557, "333333333.33333343"},
		{0xbecbf647612f3696, "-0.0000033333333333333333"},
		{0x43143ff3c1cb0959, "1424953923781206.2"},
	}
	for _, tt := range tests {
		got, err := FormatNumber(math.Float64frombits(tt.bits))
		if err != nil {
			t.Fatalf("%x: %v", tt.bits, err)
		}
		if got != tt.want {
			t.Errorf("%x: got %s, want %s", tt.bits, got, tt.want)
		}
	}
	if _, err := FormatNumber(math.NaN()); err == nil {
		t.Error("NaN: want error")
	}
	if _, err := FormatNumber(math.Inf(1)); err == nil {
		t.Error("Infinity: want error")
	}
}

func TestParseRejects(t *testing.T) {
	bad := map[string]string{
		"duplicate key":      `{"a":1,"a":2}`,
		"lone high":          `"\ud83d"`,
		"lone low":           `"\ude00"`,
		"invalid utf-8":      "\"\xff\"",
		"trailing data":      `{} {}`,
		"trailing comma":     `[1,]`,
		"leading zero":       `01`,
		"number too big":     `1e400`,
		"control in string":  "\"a\nb\"",
		"bad escape":         `"\x"`,
		"single quotes":      `{'a':1}`,
		"empty":              ``,
		"unterminated":       `{"a":`,
		"bare dot":           `1.`,
		"plus sign":          `+1`,
		"missing colon":      `{"a" 1}`,
		"nested too deep":    deep(200),
		"nan literal":        `NaN`,
		"key not a string":   `{1:2}`,
		"surrogate pair bad": `"\ud83d\u0041"`,
	}
	for name, in := range bad {
		if _, err := Parse([]byte(in)); err == nil {
			t.Errorf("%s: want error", name)
		}
	}
}

func deep(n int) string {
	s := ""
	for range n {
		s += "["
	}
	for range n {
		s += "]"
	}
	return s
}
