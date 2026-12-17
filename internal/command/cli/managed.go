package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/haasonsaas/room/internal/hosted"
)

func managed(ctx context.Context, args []string) error {
	if len(args) == 1 && args[0] == "login" {
		cmd := exec.CommandContext(ctx, "deixic-code", "login", "--device-auth")
		cmd.Stdout, cmd.Stderr, cmd.Stdin = os.Stdout, os.Stderr, os.Stdin
		return cmd.Run()
	}
	ctx, cancel := context.WithTimeout(ctx, 40*time.Second)
	defer cancel()
	hook := len(args) == 2 && args[0] == "hook"
	fail := func(err error) error {
		if hook {
			return hookFailure(args[1], err)
		}
		return err
	}
	if hook {
		// Hook input can contain prompts, tool payloads and secrets. Never forward it.
		if _, err := io.Copy(io.Discard, os.Stdin); err != nil {
			return fail(err)
		}
	}
	client, err := hosted.Open(ctx)
	if err != nil {
		return fail(err)
	}
	rules, err := client.Rules(ctx)
	if err != nil {
		return fail(err)
	}
	switch {
	case len(args) == 1 && (args[0] == "rules" || args[0] == "sync-rules"):
		return writeJSON(rules)
	case hook && (args[1] == "prompt" || args[1] == "pre-tool" || args[1] == "pre-mcp"):
		event := "PreToolUse"
		if args[1] == "prompt" {
			event = "UserPromptSubmit"
		}
		return writeAdditionalContext(event, fmt.Sprintf("Deixic Guardrails checks added lines in %s under policy v%d (%s). Active rules include %s.", rules.Repository, rules.Version, rules.Mode, strings.Join(rules.Rules, ", ")))
	case hook && args[1] == "post-tool", len(args) == 1 && args[0] == "check", len(args) == 2 && args[0] == "check" && args[1] == "--stdin":
	default:
		return errors.New("usage: code-guardrails login | rules | check [--stdin] | hook <prompt|pre-tool|pre-mcp|post-tool> (configure policies in Code Security or set CODE_GUARDRAILS_SERVER_URL for standalone)")
	}
	var data []byte
	var unchecked string
	if !hook && len(args) == 2 {
		data, err = io.ReadAll(io.LimitReader(os.Stdin, hosted.MaxDiff+1))
	} else {
		data, unchecked, err = workingTree(ctx)
	}
	if err != nil {
		return fail(fmt.Errorf("read diff: %w", err))
	}
	if !hook && unchecked != "" {
		fmt.Fprintln(os.Stderr, unchecked)
	}
	if len(data) == 0 && hook {
		if unchecked != "" {
			return writeAdditionalContext("PostToolUse", unchecked)
		}
		return nil
	}
	result, err := client.Check(ctx, string(data))
	if err != nil {
		return fail(err)
	}
	reason := fmt.Sprintf("Deixic Guardrails for %s v%d returned %s (%s). Decision %s.", result.Repository, result.Version, result.Decision, strings.Join(result.Rules, ", "), result.Event)
	blocked := result.Decision == "block" || result.Decision == "indeterminate"
	if hook {
		if unchecked != "" {
			reason += " " + unchecked
		}
		if blocked {
			return writeJSON(map[string]any{"decision": "block", "reason": reason})
		}
		if result.Decision == "warn" || unchecked != "" {
			return writeAdditionalContext("PostToolUse", reason)
		}
		return nil
	}
	if err := writeJSON(result); err != nil {
		return err
	}
	if blocked {
		return errors.New(reason)
	}
	return nil
}

// workingTree returns the tracked changes against HEAD and a notice naming new
// files that Git does not track yet, because those are not in the diff.
func workingTree(ctx context.Context) ([]byte, string, error) {
	// Fixed prefixes and no rename detection keep the patch in the form the
	// evaluator accepts, whatever the person's Git configuration says.
	diff, err := exec.CommandContext(ctx, "git", "diff", "--no-ext-diff", "--no-textconv", "--no-color", "--no-renames", "--src-prefix=a/", "--dst-prefix=b/", "HEAD", "--").Output()
	if err != nil {
		return nil, "", err
	}
	listed, err := exec.CommandContext(ctx, "git", "ls-files", "--others", "--exclude-standard", "--full-name", "-z", ":/").Output()
	if err != nil {
		return nil, "", err
	}
	if len(listed) == 0 {
		return diff, "", nil
	}
	files := strings.Split(strings.TrimSuffix(string(listed), "\x00"), "\x00")
	names := strings.Join(files[:min(len(files), 3)], ", ")
	if len(files) > 3 {
		names += ", …"
	}
	return diff, fmt.Sprintf("%d untracked file(s) were not checked: %s. Run git add -N on a file to include it.", len(files), names), nil
}
