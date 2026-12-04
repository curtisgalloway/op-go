// SPDX-FileCopyrightText: 2026 Curtis Galloway
// SPDX-License-Identifier: Apache-2.0

// Package launch prepares a deterministic environment and replaces the launcher.
package launch

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"syscall"
	"time"
	"unicode"

	"github.com/curtisgalloway/op-go/internal/store"
)

const maxEnvSize = 1024 * 1024

var namePattern = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// Error contains only a safe, locally generated diagnostic.
type Error struct {
	Code    int
	Message string
}

func (e *Error) Error() string { return e.Message }

// Summary is safe to display: it contains names, never values or arguments.
type Summary struct {
	Executable    string   `json:"executable"`
	Keys          []string `json:"keys"`
	ReferenceKeys []string `json:"reference_keys"`
}

type entry struct {
	key, value string
	reference  bool
}

// Prepared holds an immutable launch plan. It must not be formatted or logged.
type Prepared struct {
	path      string
	command   []string
	entries   []entry
	inherited []string
}

func reserved(key string) bool {
	return key == "OP_SERVICE_ACCOUNT_TOKEN" || key == "OP_CONNECT_TOKEN" || strings.HasPrefix(key, "OP_SESSION_")
}

func parse(r io.Reader) ([]entry, error) {
	scanner := bufio.NewScanner(io.LimitReader(r, maxEnvSize+1))
	scanner.Buffer(make([]byte, 4096), maxEnvSize+1)
	result := []entry{}
	seen := map[string]bool{}
	total := 0
	for line := 1; scanner.Scan(); line++ {
		raw := scanner.Text()
		total += len(raw) + 1
		if total > maxEnvSize {
			return nil, &Error{2, "environment file exceeds size limit"}
		}
		bad := func() ([]entry, error) {
			return nil, &Error{2, fmt.Sprintf("invalid environment entry at line %d", line)}
		}
		if strings.ContainsRune(raw, 0) {
			return bad()
		}
		if strings.TrimSpace(raw) == "" || strings.HasPrefix(strings.TrimLeft(raw, " \t"), "#") {
			continue
		}
		key, value, ok := strings.Cut(raw, "=")
		if !ok || !namePattern.MatchString(key) || seen[key] || reserved(key) {
			return bad()
		}
		ref := strings.HasPrefix(value, "op://")
		if strings.Contains(value, "op://") && !ref {
			return bad()
		}
		if ref && !validReference(value) {
			return bad()
		}
		if ref {
			if component := unsupportedReferenceName(value); component != "" {
				return nil, &Error{2, fmt.Sprintf("unsupported character in secret reference %s at line %d; use that component's ID instead of its name (percent-encoding is not supported; vault and item names may not contain %% or ?)", component, line)}
			}
		}
		result = append(result, entry{key, value, ref})
		seen[key] = true
	}
	if scanner.Err() != nil {
		return nil, &Error{2, "cannot parse environment file"}
	}
	return result, nil
}

func validReference(value string) bool {
	parts := strings.Split(strings.TrimPrefix(value, "op://"), "/")
	if len(parts) != 3 && len(parts) != 4 {
		return false
	}
	for _, part := range parts {
		decoded, err := url.PathUnescape(part)
		if err != nil || decoded == "" || strings.ContainsAny(decoded, "\x00\r\n") {
			return false
		}
	}
	return true
}

// Reference names are not URL paths: percent-encoding is not supported by
// 1Password. Query parameters belong to the field selector, not the field name.
//
// The 1Password reference grammar accepts only ASCII letters, digits, spaces,
// `_`, `.`, and `-` in names. Vault and item names with other characters (for
// example "AT&T Router") are looked up by exact title and replaced with their
// IDs before resolution; see lookupReference. Section and field names have no
// such lookup, and `%` and `?` stay rejected everywhere because they would be
// read as percent-encoding or a query.
func unsupportedReferenceName(value string) string {
	parts := strings.Split(strings.TrimPrefix(value, "op://"), "/")
	labels := []string{"vault", "item", "field"}
	if len(parts) == 4 {
		labels = []string{"vault", "item", "section", "field"}
	}
	for i, part := range parts {
		if i == len(parts)-1 {
			part, _, _ = strings.Cut(part, "?")
		}
		if i >= len(labels) {
			return "path"
		}
		if i < 2 {
			if strings.ContainsAny(part, "%?") || strings.ContainsFunc(part, unicode.IsControl) {
				return labels[i]
			}
			continue
		}
		if !grammarName(part) {
			return labels[i]
		}
	}
	return ""
}

// grammarName reports whether name is accepted as-is by the 1Password grammar.
func grammarName(name string) bool {
	for _, ch := range name {
		if !(ch >= 'a' && ch <= 'z' || ch >= 'A' && ch <= 'Z' || ch >= '0' && ch <= '9' || ch == '_' || ch == '.' || ch == '-' || ch == ' ') {
			return false
		}
	}
	return true
}

// titleID is a vault or item's title and ID, as listed by 1Password.
type titleID struct{ title, id string }

// nameLookup lists vaults and items so names outside the reference grammar can
// be replaced with IDs. Listing returns titles and IDs only, never field values.
type nameLookup interface {
	Vaults(context.Context) ([]titleID, error)
	Items(ctx context.Context, vaultID string) ([]titleID, error)
}

// lookupReference returns ref unchanged when its vault and item names are in
// the 1Password grammar. Otherwise it replaces the vault and item components
// with IDs, matched by exact ID or exact, case-sensitive title. A missing or
// ambiguous match fails; it never guesses.
func lookupReference(ctx context.Context, r resolver, ref string) (string, error) {
	parts := strings.Split(strings.TrimPrefix(ref, "op://"), "/")
	if grammarName(parts[0]) && grammarName(parts[1]) {
		return ref, nil
	}
	lookup, ok := r.(nameLookup)
	if !ok {
		return "", &Error{3, "secret reference name needs a lookup this resolver does not support; use IDs"}
	}
	vaults, err := lookup.Vaults(ctx)
	if err != nil {
		return "", err
	}
	vaultID, err := matchTitle(vaults, parts[0], "vault")
	if err != nil {
		return "", err
	}
	items, err := lookup.Items(ctx, vaultID)
	if err != nil {
		return "", err
	}
	itemID, err := matchTitle(items, parts[1], "item")
	if err != nil {
		return "", err
	}
	parts[0], parts[1] = vaultID, itemID
	return "op://" + strings.Join(parts, "/"), nil
}

func matchTitle(candidates []titleID, name, label string) (string, error) {
	for _, c := range candidates {
		if c.id == name {
			return c.id, nil
		}
	}
	match := ""
	for _, c := range candidates {
		if c.title == name {
			if match != "" {
				return "", &Error{3, "secret reference " + label + " name is ambiguous; use its ID"}
			}
			match = c.id
		}
	}
	if match == "" || !grammarName(match) {
		return "", &Error{3, "secret reference " + label + " not found or unavailable"}
	}
	return match, nil
}

// Prepare parses without contacting a credential store or 1Password.
// The executable is selected using the original PATH, before file overrides.
func Prepare(envfile string, command []string) (*Prepared, error) {
	if len(command) == 0 || command[0] == "" {
		return nil, &Error{2, "a command is required after --"}
	}
	for _, arg := range command {
		if strings.ContainsRune(arg, 0) {
			return nil, &Error{2, "invalid command argument"}
		}
	}
	path, err := exec.LookPath(command[0])
	if err != nil {
		return nil, &Error{3, "command not found or not executable"}
	}
	path, err = filepath.Abs(path)
	if err != nil {
		return nil, &Error{3, "cannot locate command"}
	}
	var entries []entry
	if envfile != "" {
		f, err := os.OpenFile(envfile, os.O_RDONLY|syscall.O_NONBLOCK, 0)
		if err != nil {
			return nil, &Error{3, "cannot open environment file"}
		}
		defer f.Close()
		info, err := f.Stat()
		if err != nil || !info.Mode().IsRegular() {
			return nil, &Error{2, "environment file must be a regular file"}
		}
		entries, err = parse(f)
		if err != nil {
			return nil, err
		}
	}
	return &Prepared{path, append([]string(nil), command...), entries, os.Environ()}, nil
}

// Summary returns only the executable path and environment key names.
func (p *Prepared) Summary() Summary {
	s := Summary{Executable: p.path, Keys: []string{}, ReferenceKeys: []string{}}
	for _, e := range p.entries {
		s.Keys = append(s.Keys, e.key)
		if e.reference {
			s.ReferenceKeys = append(s.ReferenceKeys, e.key)
		}
	}
	sort.Strings(s.Keys)
	sort.Strings(s.ReferenceKeys)
	return s
}

type resolver interface {
	Resolve(context.Context, string) (string, error)
}
type factory func(context.Context, string) (resolver, error)
type executor func(string, []string, []string) error

// Run resolves all values before replacing this process. No supervisor remains.
func (p *Prepared) Run(ctx context.Context, credentials store.Store, timeout time.Duration) error {
	return p.run(ctx, credentials, timeout, newSDKResolver, replace)
}

func (p *Prepared) run(ctx context.Context, credentials store.Store, timeout time.Duration, create factory, execute executor) error {
	for _, kv := range p.inherited {
		key, _, _ := strings.Cut(kv, "=")
		if key == "OP_SERVICE_ACCOUNT_TOKEN" {
			return &Error{12, "inherited service-account token detected; start from a clean environment"}
		}
	}
	if timeout <= 0 {
		return &Error{2, "timeout must be positive"}
	}
	if ctx.Err() != nil {
		return &Error{20, "operation canceled; command was not launched"}
	}
	values := make(map[string]string)
	for _, kv := range p.inherited {
		key, value, ok := strings.Cut(kv, "=")
		if ok && !reserved(key) {
			values[key] = value
		}
	}
	refs := false
	for _, e := range p.entries {
		refs = refs || e.reference
	}
	token := ""
	var resolved map[string]string
	if refs {
		if _, enabled := os.LookupEnv("EXTISM_ENABLE_WASI_OUTPUT"); enabled {
			return &Error{12, "SDK output override is forbidden; unset EXTISM_ENABLE_WASI_OUTPUT"}
		}
		var err error
		token, err = credentials.Read(ctx)
		if err != nil {
			return err
		}
		if token == "" || strings.ContainsAny(token, "\x00\r\n") {
			return &Error{3, "credential store returned an invalid token"}
		}
		if ctx.Err() != nil {
			return &Error{20, "operation canceled; command was not launched"}
		}
		networkCtx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		// The SDK's initial WebAssembly compilation does not accept a context.
		// Bound the entire operation here; the CLI exits on timeout, even if SDK
		// initialization has not returned. This goroutine never launches commands.
		type result struct {
			values map[string]string
			err    error
		}
		done := make(chan result, 1)
		go func() {
			defer func() {
				if recover() != nil {
					done <- result{nil, &Error{20, "1Password SDK failed; command was not launched"}}
				}
			}()
			if networkCtx.Err() != nil {
				done <- result{nil, safeSDKError(networkCtx.Err(), 20, "operation canceled")}
				return
			}
			r, err := create(networkCtx, token)
			if err != nil {
				done <- result{nil, safeSDKError(err, 10, "1Password authentication failed")}
				return
			}
			out := make(map[string]string)
			cache := make(map[string]string)
			for _, e := range p.entries {
				if networkCtx.Err() != nil {
					done <- result{nil, safeSDKError(networkCtx.Err(), 20, "operation canceled")}
					return
				}
				if !e.reference {
					continue
				}
				v, ok := cache[e.value]
				if !ok {
					ref, err := lookupReference(networkCtx, r, e.value)
					if err != nil {
						var local *Error
						if !errors.As(err, &local) {
							err = safeSDKError(err, 20, "secret reference lookup failed")
						}
						done <- result{nil, err}
						return
					}
					v, err = r.Resolve(networkCtx, ref)
					if err != nil {
						done <- result{nil, safeSDKError(err, 20, "secret resolution failed; SDK did not provide a supported error category")}
						return
					}
					cache[e.value] = v
				}
				if strings.ContainsRune(v, 0) {
					done <- result{nil, &Error{3, "resolved value cannot be used in an environment"}}
					return
				}
				out[e.key] = v
			}
			done <- result{out, nil}
		}()
		select {
		case <-networkCtx.Done():
			return &Error{20, "1Password operation timed out or was canceled; command was not launched"}
		case result := <-done:
			// Both channels may be ready. An expired deadline wins over a late result.
			if networkCtx.Err() != nil {
				return safeSDKError(networkCtx.Err(), 20, "operation canceled")
			}
			if result.err != nil {
				return result.err
			}
			resolved = result.values
		}
	}
	if err := ctx.Err(); err != nil {
		return &Error{20, "operation canceled; command was not launched"}
	}
	for _, e := range p.entries {
		if e.reference {
			values[e.key] = resolved[e.key]
		} else {
			values[e.key] = e.value
		}
	}
	env := make([]string, 0, len(values))
	for key, value := range values {
		if token != "" && strings.Contains(value, token) {
			return &Error{12, "service-account token would be exposed to the command"}
		}
		env = append(env, key+"="+value)
	}
	for _, arg := range p.command {
		if token != "" && strings.Contains(arg, token) {
			return &Error{12, "service-account token would be exposed to the command"}
		}
	}
	sort.Strings(env)
	if err := execute(p.path, p.command, env); err != nil {
		return &Error{3, "cannot execute command"}
	}
	return nil // Only test executors return successfully.
}

func safeSDKError(err error, code int, message string) error {
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return &Error{20, "1Password operation timed out or was canceled"}
	}
	return classifySDKError(err, code, message)
}
