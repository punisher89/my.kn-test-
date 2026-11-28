package pilot

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

const entwareDOQD = "/opt/sbin/doqd"

var doqdCommands = map[string]struct {
	timeout time.Duration
	args    []string
}{
	"status":       {30 * time.Second, []string{"status"}},
	"upstreams":    {15 * time.Second, []string{"list"}},
	"hosts-status": {10 * time.Second, []string{"hosts", "status"}},
	"hosts-check":  {15 * time.Second, []string{"hosts", "check"}},
	"hosts-reload": {15 * time.Second, []string{"hosts", "reload"}},
}

func outsideDoqdInstalled() bool {
	st, err := os.Stat(entwareDOQD)
	return err == nil && st.Mode().IsRegular() && st.Mode().Perm()&0111 != 0
}

type doqdOutput struct{ strings.Builder }

func (out *doqdOutput) Write(p []byte) (int, error) {
	n := len(p)
	if max := 64<<10 - out.Len(); max > 0 {
		if len(p) > max {
			p = p[:max]
		}
		_, _ = out.Builder.Write(p)
	}
	return n, nil
}

type doqdRequest struct {
	Action   string `json:"action"`
	Upstream string `json:"upstream,omitempty"`
	Fallback bool   `json:"fallback,omitempty"`
}

func doqdCommand(input doqdRequest) ([]string, time.Duration, error) {
	if spec, ok := doqdCommands[input.Action]; ok {
		if input.Upstream != "" || input.Fallback {
			return nil, 0, errors.New("лишние параметры операции")
		}
		return spec.args, spec.timeout, nil
	}
	if input.Action != "add" && input.Action != "remove" && input.Action != "test" {
		return nil, 0, errors.New("неизвестное действие doqd")
	}
	if input.Fallback && input.Action != "add" {
		return nil, 0, errors.New("резерв задаётся при добавлении")
	}
	raw := strings.TrimSpace(input.Upstream)
	if !strings.Contains(raw, "://") {
		raw = "quic://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "quic" || u.User != nil || u.Path != "" || u.RawQuery != "" ||
		u.ForceQuery || u.Fragment != "" || strings.Contains(raw, "#") || u.Opaque != "" || len(raw) > 280 {
		return nil, 0, errors.New("укажите quic://имя-сервера[:порт]")
	}
	host, port := strings.ToLower(u.Hostname()), u.Port()
	if ip, err := netip.ParseAddr(host); err == nil {
		if ip.IsUnspecified() || ip.IsMulticast() || ip.Zone() != "" {
			return nil, 0, errors.New("некорректный IP апстрима")
		}
	} else if _, err := normalizeDNSProbe(secureDNSRequest{Server: host, Protocol: "DoQ"}); err != nil {
		return nil, 0, errors.New("некорректное имя апстрима")
	}
	if port != "" {
		if number, err := strconv.Atoi(port); err != nil || number < 1 || number > 65535 || number == 53 {
			return nil, 0, errors.New("некорректный порт DoQ")
		}
		host = net.JoinHostPort(host, port)
	} else if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	args := []string{input.Action}
	if input.Fallback {
		args = append(args, "--fallback")
	}
	return append(args, "quic://"+host), 20 * time.Second, nil
}

func runEntwareDoqd(ctx context.Context, input doqdRequest) (string, error) {
	args, timeout, err := doqdCommand(input)
	if err != nil {
		return "", err
	}
	if !outsideDoqdInstalled() {
		return "", errors.New("внешний doqd не найден в Entware")
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, entwareDOQD, args...)
	cmd.WaitDelay = time.Second
	var output doqdOutput
	cmd.Stdout = &output
	cmd.Stderr = &output
	err = cmd.Run()
	if ctx.Err() != nil {
		return output.String(), errors.New("истекло время ожидания doqd")
	}
	if err != nil {
		return output.String(), errors.New("doqd завершился с ошибкой")
	}
	return output.String(), nil
}
