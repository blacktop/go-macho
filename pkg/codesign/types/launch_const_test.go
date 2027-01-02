package types

import (
	"encoding/asn1"
	"reflect"
	"strings"
	"testing"
)

func marshalDER(t *testing.T, v any) []byte {
	t.Helper()
	b, err := asn1.Marshal(v)
	if err != nil {
		t.Fatalf("asn1.Marshal(%T): %v", v, err)
	}
	return b
}

func rawDER(t *testing.T, v any) asn1.RawValue {
	t.Helper()
	var rv asn1.RawValue
	if _, err := asn1.Unmarshal(marshalDER(t, v), &rv); err != nil {
		t.Fatalf("asn1.Unmarshal(%T): %v", v, err)
	}
	return rv
}

func utf8Raw(s string) asn1.RawValue {
	return asn1.RawValue{
		Class: asn1.ClassUniversal,
		Tag:   asn1.TagUTF8String,
		Bytes: []byte(s),
	}
}

func buildLaunchConstraint(t *testing.T, reqProps ...contraint) []byte {
	t.Helper()
	var reqBytes []byte
	for _, prop := range reqProps {
		reqBytes = append(reqBytes, marshalDER(t, prop)...)
	}
	l := launchContraints{
		Count: 1,
		Fields: []contraint{
			{Key: "ccat", Val: rawDER(t, int64(0))},
			{Key: "comp", Val: rawDER(t, int64(1))},
			{
				Key: "reqs",
				Val: asn1.RawValue{
					Class:      asn1.ClassContextSpecific,
					Tag:        16,
					IsCompound: true,
					Bytes:      reqBytes,
				},
			},
			{Key: "vers", Val: rawDER(t, int64(1))},
		},
	}
	out, err := asn1.MarshalWithParams(l, typeAppl)
	if err != nil {
		t.Fatalf("asn1.MarshalWithParams: %v", err)
	}
	return out
}

func TestParseLaunchContraintsKeepsSiblingKeysAfterArrays(t *testing.T) {
	item := contraint{Key: "signing-identifier", Val: utf8Raw("com.apple.spindump")}
	trailing := contraint{Key: "validation-category", Val: rawDER(t, int64(1))}

	cases := []struct {
		name string
		key  string
		val  asn1.RawValue
		want any
	}{
		{
			name: "and-array",
			key:  "$and-array",
			val:  rawDER(t, []contraint{item}),
			want: []any{map[string]any{"signing-identifier": "com.apple.spindump"}},
		},
		{
			name: "or-array",
			key:  "$or-array",
			val:  rawDER(t, []contraint{item}),
			want: []any{map[string]any{"signing-identifier": "com.apple.spindump"}},
		},
		{
			name: "query",
			key:  "$query",
			val:  rawDER(t, []Entitlement{{Operation: 1, Value: rawDER(t, true)}}),
			want: [][]any{{int64(1), true}},
		},
		{
			name: "in",
			key:  "$in",
			val:  rawDER(t, []asn1.RawValue{utf8Raw("com.apple.a"), utf8Raw("com.apple.b")}),
			want: []any{"com.apple.a", "com.apple.b"},
		},
		{
			name: "octet string",
			key:  "cdhash",
			val:  rawDER(t, []byte{0xde, 0xad}),
			want: []byte{0xde, 0xad},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			der := buildLaunchConstraint(t, contraint{Key: tc.key, Val: tc.val}, trailing)
			got, err := ParseLaunchContraints(der)
			if err != nil {
				t.Fatalf("ParseLaunchContraints() error = %v", err)
			}
			wantReqs := map[string]any{
				tc.key:                tc.want,
				"validation-category": int64(1),
			}
			if !reflect.DeepEqual(got.Requirements, wantReqs) {
				t.Errorf("Requirements = %#v, want %#v", got.Requirements, wantReqs)
			}
		})
	}
}

func TestParseLaunchContraintsRejectsInvalidValues(t *testing.T) {
	nested := func(levels int) []byte {
		prop := contraint{Key: "leaf", Val: rawDER(t, true)}
		for i := 1; i < levels; i++ {
			prop = contraint{Key: "$and", Val: asn1.RawValue{
				Class:      asn1.ClassContextSpecific,
				Tag:        16,
				IsCompound: true,
				Bytes:      marshalDER(t, prop),
			}}
		}
		return buildLaunchConstraint(t, prop)
	}
	if _, err := ParseLaunchContraints(nested(maxReqsDepth)); err != nil {
		t.Fatalf("nesting at the limit: %v", err)
	}

	withField := func(key string, val asn1.RawValue) []byte {
		der, err := asn1.MarshalWithParams(launchContraints{
			Count:  1,
			Fields: []contraint{{Key: key, Val: val}},
		}, typeAppl)
		if err != nil {
			t.Fatalf("asn1.MarshalWithParams: %v", err)
		}
		return der
	}
	truncatedReqs := asn1.RawValue{
		Class: asn1.ClassContextSpecific, Tag: 16, IsCompound: true, Bytes: []byte{0x30, 0x05, 0x0c},
	}
	contextInt := asn1.RawValue{
		Class: asn1.ClassContextSpecific, Tag: asn1.TagInteger, Bytes: []byte{5},
	}

	cases := []struct {
		name    string
		der     []byte
		wantErr string
	}{
		{"nesting over the limit", nested(maxReqsDepth + 1), "limit is 1024"},
		{"string in integer field", withField("ccat", utf8Raw("A")), "field ccat"},
		{"string in reqs field", withField("reqs", utf8Raw("")), "field reqs"},
		{"truncated property", withField("reqs", truncatedReqs), "contraint property"},
		{
			"context-specific scalar",
			buildLaunchConstraint(t, contraint{Key: "x", Val: contextInt}),
			"value class 2",
		},
	}
	for _, tc := range cases {
		_, err := ParseLaunchContraints(tc.der)
		if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
			t.Errorf("%s: error = %v, want it to contain %q", tc.name, err, tc.wantErr)
		}
	}
}
