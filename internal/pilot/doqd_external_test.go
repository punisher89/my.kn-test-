package pilot

import (
	"reflect"
	"testing"
)

func TestDoqdCommandsValidateUpstream(t *testing.T) {
	args, _, err := doqdCommand(doqdRequest{Action: "add", Upstream: "quic://DNS.example.com:853", Fallback: true})
	if err != nil || !reflect.DeepEqual(args, []string{"add", "--fallback", "quic://dns.example.com:853"}) {
		t.Fatalf("unexpected args: %v, %v", args, err)
	}
	for _, input := range []doqdRequest{
		{Action: "--help"}, {Action: "remove", Upstream: "--all"},
		{Action: "add", Upstream: "https://dns.example.com"},
		{Action: "add", Upstream: "quic://dns.example.com/path"},
		{Action: "add", Upstream: "quic://dns.example.com:53"},
		{Action: "hosts-check", Upstream: "quic://dns.example.com"},
	} {
		if _, _, err := doqdCommand(input); err == nil {
			t.Fatalf("accepted %+v", input)
		}
	}
}
