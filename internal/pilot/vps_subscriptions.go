package pilot

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

type vpsConnection struct {
	SSH         sshPasswordRequest `json:"ssh"`
	Fingerprint string             `json:"fingerprint"`
	Username    string             `json:"username"`
	Password    string             `json:"password"`
}

type vpsCommand struct {
	Action     string         `json:"action"`
	Connection *vpsConnection `json:"connection,omitempty"`
	ID         string         `json:"id,omitempty"`
	Label      string         `json:"label,omitempty"`
	Days       int            `json:"days,omitempty"`
	Quota      int            `json:"quota,omitempty"`
}

type vpsView struct {
	Configured  bool            `json:"configured"`
	Connected   bool            `json:"connected"`
	Host        string          `json:"host,omitempty"`
	Fingerprint string          `json:"fingerprint,omitempty"`
	Trusted     bool            `json:"trusted,omitempty"`
	Server      string          `json:"server,omitempty"`
	Entries     json.RawMessage `json:"entries,omitempty"`
	Issued      json.RawMessage `json:"issued,omitempty"`
}

type vpsSubscriptions struct {
	mu     sync.Mutex
	token  string
	server string
}

var vpsSubscriptionID = regexp.MustCompile(`^[0-9a-f]{32}$`)

func vpsEndpoint(in sshPasswordRequest) (string, error) {
	host, err := netip.ParseAddr(in.Host)
	if err != nil || !host.IsGlobalUnicast() || host.Zone() != "" {
		return "", errors.New("Укажите IPv4 или IPv6 VPS")
	}
	port, err := strconv.Atoi(in.Port)
	if err != nil || port < 1 || port > 65535 || len(in.Port) > 5 {
		return "", errors.New("Укажите корректный порт SSH")
	}
	return net.JoinHostPort(host.Unmap().String(), strconv.Itoa(port)), nil
}

func (c vpsConnection) validate() error {
	if _, err := vpsEndpoint(c.SSH); err != nil {
		return err
	}
	if err := validateSSHPassword(c.SSH); err != nil {
		return err
	}
	raw, err := base64.RawStdEncoding.DecodeString(strings.TrimPrefix(c.Fingerprint, "SHA256:"))
	if !strings.HasPrefix(c.Fingerprint, "SHA256:") || err != nil || len(raw) != 32 {
		return errors.New("Укажите отпечаток SSH-ключа VPS в формате SHA256:…")
	}
	if len(c.Username) == 0 || len(c.Username) > 48 || len(c.Password) == 0 || len(c.Password) > 512 {
		return errors.New("Укажите логин и пароль администратора подписок")
	}
	return nil
}

func (m *Manager) loadVPSConnection() (vpsConnection, error) {
	var c vpsConnection
	path := filepath.Join(filepath.Dir(m.path), "vps-subscriptions.json")
	info, err := os.Lstat(path)
	if err != nil {
		return c, err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm() != 0600 || info.Size() > 8192 {
		return c, errors.New("Неверные права или размер файла подключения VPS")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return c, err
	}
	if err := json.Unmarshal(data, &c); err != nil {
		return c, errors.New("Файл подключения VPS повреждён")
	}
	return c, c.validate()
}

var errVPSSSHHandshake = errors.New("SSH-вход не подтверждён. Проверьте параметры подключения к VPS")

func openVPSSSH(ctx context.Context, address string, config *ssh.ClientConfig) (*ssh.Client, error) {
	socket, err := (&net.Dialer{}).DialContext(ctx, "tcp", address)
	if err != nil {
		return nil, errors.New("VPS недоступен по указанному IP и порту SSH")
	}
	deadline, _ := ctx.Deadline()
	if err := socket.SetDeadline(deadline); err != nil {
		socket.Close()
		return nil, errors.New("Не удалось ограничить время подключения к VPS")
	}
	stop := context.AfterFunc(ctx, func() { socket.Close() })
	defer stop()
	conn, channels, requests, err := ssh.NewClientConn(socket, address, config)
	if err != nil {
		socket.Close()
		return nil, errVPSSSHHandshake
	}
	return ssh.NewClient(conn, channels, requests), nil
}

func discoverVPSFingerprint(ctx context.Context, address string) (string, error) {
	var fingerprint string
	client, err := openVPSSSH(ctx, address, &ssh.ClientConfig{
		HostKeyAlgorithms: []string{ssh.KeyAlgoED25519},
		HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
			fingerprint = ssh.FingerprintSHA256(key)
			return errors.New("host key discovered; stop before authentication")
		},
	})
	if client != nil {
		client.Close()
	}
	if fingerprint != "" {
		return fingerprint, nil
	}
	if errors.Is(err, errVPSSSHHandshake) {
		return "", errors.New("VPS не предоставил SSH-ключ Ed25519. Проверьте IP, порт и настройки SSH")
	}
	return "", err
}

func dialVPS(ctx context.Context, c vpsConnection) (*ssh.Client, error) {
	address, err := vpsEndpoint(c.SSH)
	if err != nil {
		return nil, err
	}
	var keyMismatch bool
	config := &ssh.ClientConfig{
		User:              c.SSH.User,
		Auth:              []ssh.AuthMethod{ssh.Password(c.SSH.Password)},
		HostKeyAlgorithms: []string{ssh.KeyAlgoED25519},
		HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
			if ssh.FingerprintSHA256(key) != c.Fingerprint {
				keyMismatch = true
				return errors.New("Неверный отпечаток SSH")
			}
			return nil
		},
	}
	client, err := openVPSSSH(ctx, address, config)
	if keyMismatch {
		return nil, errors.New("Отпечаток SSH-ключа VPS не совпадает")
	}
	return client, err
}

type vpsRemoteError int

func (e vpsRemoteError) Error() string {
	switch e {
	case 401, 403:
		return "VPS отклонил доступ. Подключитесь снова и проверьте логин и пароль портала"
	case 404:
		return "VPS не нашёл нужную операцию или подписку. Проверьте версию службы"
	case 429:
		return "Слишком много попыток входа. Попробуйте через минуту"
	case 400:
		return "VPS отклонил параметры подписки"
	default:
		return fmt.Sprintf("Служба подписок VPS вернула HTTP %d", e)
	}
}

func vpsRequest(ctx context.Context, client *http.Client, method, path, token string, payload any) (json.RawMessage, error) {
	var body []byte
	if payload != nil {
		body, _ = json.Marshal(payload)
	}
	req, err := http.NewRequestWithContext(ctx, method, "http://portal"+path, bytes.NewReader(body))
	if err != nil {
		return nil, errors.New("Некорректный запрос к VPS")
	}
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, errors.New("Служба подписок VPS не ответила. Проверьте, что она запущена на порту 8089 и SSH разрешает туннель")
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, vpsRemoteError(resp.StatusCode)
	}
	if resp.StatusCode == http.StatusNoContent {
		return nil, nil
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, (2<<20)+1))
	if err != nil || len(data) > 2<<20 || !json.Valid(data) {
		return nil, errors.New("Некорректный ответ службы подписок VPS")
	}
	return data, nil
}

func (m *Manager) runVPS(parent context.Context, req vpsCommand) (vpsView, error) {
	vps := &m.vps
	if !vps.mu.TryLock() {
		return vpsView{}, ErrBusy
	}
	defer vps.mu.Unlock()
	saved, readErr := m.loadVPSConnection()
	view := vpsView{Configured: readErr == nil, Connected: vps.token != "", Host: saved.SSH.Host, Server: vps.server}
	clearSession := func() {
		vps.token, vps.server = "", ""
		view.Connected, view.Server = false, ""
	}
	if readErr != nil {
		clearSession()
	}
	if req.Action == "status" {
		if readErr != nil && !os.IsNotExist(readErr) {
			return view, readErr
		}
		return view, nil
	}
	if req.Action == "disconnect" {
		vps.token, vps.server = "", ""
		view.Connected, view.Server = false, ""
		return view, nil
	}
	if req.Action == "discover" {
		if req.Connection == nil {
			return view, errors.New("Укажите IP и порт SSH вашего VPS")
		}
		address, err := vpsEndpoint(req.Connection.SSH)
		if err != nil {
			return view, err
		}
		ctx, cancel := context.WithTimeout(parent, 8*time.Second)
		defer cancel()
		fingerprint, err := discoverVPSFingerprint(ctx, address)
		if err != nil {
			return view, err
		}
		savedAddress, _ := vpsEndpoint(saved.SSH)
		if readErr == nil && address == savedAddress {
			if fingerprint != saved.Fingerprint {
				clearSession()
				return view, errors.New("Ключ сохранённого VPS изменился. Проверьте сервер у провайдера")
			}
			view.Trusted = true
		}
		view.Fingerprint = fingerprint
		return view, nil
	}
	switch req.Action {
	case "connect", "list", "issue":
	case "revoke", "renew", "quota", "block", "unblock":
		if !vpsSubscriptionID.MatchString(req.ID) {
			return view, errors.New("Некорректный идентификатор подписки VPS")
		}
	default:
		return view, errors.New("Неизвестная операция с подпиской VPS")
	}
	if req.Action == "connect" {
		// A failed reconnect must never leave the old portal session usable.
		clearSession()
	}
	if req.Action == "connect" && req.Connection != nil {
		if readErr == nil {
			previous, _ := vpsEndpoint(saved.SSH)
			next, _ := vpsEndpoint(req.Connection.SSH)
			if previous == next && saved.Fingerprint != req.Connection.Fingerprint {
				return view, errors.New("Отпечаток SSH-ключа сохранённого VPS не совпадает")
			}
		}
		saved, readErr = *req.Connection, req.Connection.validate()
	}
	if readErr != nil {
		if os.IsNotExist(readErr) {
			return view, errors.New("Сначала укажите данные подключения VPS")
		}
		return view, readErr
	}
	if req.Action != "connect" && vps.token == "" {
		return view, errors.New("Сначала нажмите «Подключить»")
	}

	ctx, cancel := context.WithTimeout(parent, 12*time.Second)
	defer cancel()
	peer, err := dialVPS(ctx, saved)
	if err != nil {
		clearSession()
		return view, err
	}
	defer peer.Close()
	stop := context.AfterFunc(ctx, func() { peer.Close() })
	defer stop()
	transport := &http.Transport{DialContext: func(_ context.Context, _, _ string) (net.Conn, error) {
		return peer.Dial("tcp", "127.0.0.1:8089")
	}}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	call := func(method, path, token string, payload any) (json.RawMessage, error) {
		result, err := vpsRequest(ctx, client, method, path, token, payload)
		var remote vpsRemoteError
		if err != nil && token == vps.token && (!errors.As(err, &remote) || remote == 401 || remote == 403 || remote >= 500) {
			clearSession()
	}
		return result, err
	}

	if req.Action == "connect" {
		raw, err := call("POST", "/api/admin/session", "", map[string]string{"username": saved.Username, "password": saved.Password})
		if err != nil {
			return view, err
		}
		var login struct{ Token string }
		if json.Unmarshal(raw, &login) != nil || !strings.HasPrefix(login.Token, "session.") || len(login.Token) != 51 {
			return view, errors.New("VPS не вернул сессию администратора")
		}
		raw, err = call("GET", "/api/admin/access", login.Token, nil)
		if err != nil {
			return view, err
		}
		var access struct{ Role, Server string }
		if json.Unmarshal(raw, &access) != nil || access.Role != "admin" {
			return view, errors.New("VPS не подтвердил права администратора")
		}
		view.Entries, err = call("GET", "/api/subscriptions", login.Token, nil)
		if err != nil {
			return view, err
		}
		if req.Connection != nil {
			if err := WriteJSON(filepath.Join(filepath.Dir(m.path), "vps-subscriptions.json"), saved); err != nil {
				return view, errors.New("Не удалось сохранить подключение VPS")
			}
		}
		vps.token, vps.server = login.Token, access.Server
		view.Host, view.Server, view.Configured, view.Connected = saved.SSH.Host, access.Server, true, true
		return view, nil
	}

	const subscriptions = "/api/subscriptions"
	if req.Action == "list" {
		view.Entries, err = call("GET", subscriptions, vps.token, nil)
		return view, err
	}
	if req.Action == "issue" {
		view.Issued, err = call("POST", subscriptions, vps.token, map[string]any{"label": req.Label, "days": req.Days, "quota": req.Quota})
		return view, err
	}
	path := subscriptions + "/" + req.ID
	switch req.Action {
	case "revoke":
		_, err = call("DELETE", path, vps.token, nil)
	case "renew", "quota", "block", "unblock":
		_, err = call("POST", path+"/"+req.Action, vps.token, map[string]int{"days": req.Days, "quota": req.Quota})
	}
	return view, err
}
