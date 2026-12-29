package check

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	defaultTimeout = 2 * time.Minute
	maxLabelBytes  = 128
	maxPathBytes   = 4096
)

func Main(verify, local Verifier) {
	os.Exit(execute(os.Args[1:], os.Stdout, os.Stderr, verify, local))
}

func usage(w io.Writer, name string) int {
	_, err := fmt.Fprintf(w, `Check CIRCL against ACVP vectors or run deterministic local round trips.

Usage:
  %[1]s standalone [options]   Run without vector files (always strict)
  %[1]s acvp [DIR] [options]   Read suites under DIR (default: current directory)
  %[1]s [options]              Default to ACVP unless --standalone is set

Options:
  --acvp DIR       Path to gen-val/json-files instead of a positional DIR
  --standalone     Same as the standalone command
  --release LABEL  Set the report label only (up to 128 bytes, default: unknown)
  --timeout DURATION  Limit input and verification time (e.g. 30s, default: 2m)
  --strict         Exit 1 for vector mismatches, missing probes or non-PASS probes
  --json           Write one compact JSON object (default: indented JSON)
  --text           Show counts, probe results and the behavior digest
  -h, --help       Show this help

Examples:
  %[1]s standalone --text
  %[1]s acvp "$ACVP_ROOT" --release v1.6.5 --strict --json

Exit codes:
  0  Help, successful checks or a completed non-strict ACVP run
  1  Strict check failed, timeout, input error or output error
  2  Invalid arguments
`, name)
	if err != nil {
		return 1
	}
	return 0
}

func execute(args []string, out, stderr io.Writer, verify, local Verifier) int {
	name := filepath.Base(os.Args[0])
	if !safeArgument(name) {
		name = "verifier"
	}
	invalid := func(message string) int {
		fmt.Fprintf(stderr, "%s: %s\nTry '%s --help' for usage.\n", name, message, name)
		return 2
	}
	if len(args) > 32 {
		return invalid("too many arguments")
	}
	for _, arg := range args {
		if len(arg) > maxPathBytes+len("--acvp=") || !safeArgument(arg) {
			return invalid("argument too long or contains invalid UTF-8 or control characters")
		}
	}
	var command string
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		command, args = args[0], args[1:]
		switch command {
		case "help":
			if len(args) != 0 {
				return invalid("help takes no arguments")
			}
			return usage(stderr, name)
		case "acvp", "standalone":
		default:
			return invalid(fmt.Sprintf("unknown command %q (expected acvp or standalone)", command))
		}
	}

	flags := flag.NewFlagSet(name, flag.ContinueOnError)
	flags.SetOutput(io.Discard) // Report parse errors with the same hint as validation errors.
	release := flags.String("release", "unknown", "")
	timeout := flags.Duration("timeout", defaultTimeout, "")
	standalone := flags.Bool("standalone", command == "standalone", "")
	strict := flags.Bool("strict", false, "")
	compact := flags.Bool("json", false, "")
	text := flags.Bool("text", false, "")

	root, explicitRoot := ".", false
	setRoot := func(dir string) error {
		if explicitRoot {
			return errors.New("specify the ACVP directory once, as DIR or --acvp DIR")
		}
		root, explicitRoot = dir, true
		return nil
	}
	flags.Func("acvp", "", setRoot)

	// flag.Parse stops at the first positional argument. Allow DIR before or after options.
	if command == "acvp" && len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		root, explicitRoot = args[0], true
		args = args[1:]
	}
	// A missing string value would otherwise consume the next flag, even --strict.
	seen := make(map[string]bool)
	for i, arg := range args {
		if arg == "--" {
			break
		}
		if strings.HasPrefix(arg, "-") {
			key, _, _ := strings.Cut(strings.TrimLeft(arg, "-"), "=")
			if seen[key] {
				return invalid(fmt.Sprintf("specify --%s only once", key))
			}
			seen[key] = true
		}
		switch arg {
		case "--release", "-release", "--acvp", "-acvp", "--timeout", "-timeout":
			if i+1 < len(args) && strings.HasPrefix(args[i+1], "-") {
				return invalid(fmt.Sprintf("%s requires a value before %q (use %s=VALUE for a leading dash)", arg, args[i+1], arg))
			}
		}
	}
	if err := flags.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return usage(stderr, name)
		}
		return invalid(err.Error())
	}
	if command == "acvp" && flags.NArg() == 1 {
		if err := setRoot(flags.Arg(0)); err != nil {
			return invalid(err.Error())
		}
	} else if flags.NArg() > 0 {
		return invalid(fmt.Sprintf("unexpected argument %q", flags.Arg(0)))
	}
	if command == "standalone" && !*standalone {
		return invalid("remove --standalone=false or use the acvp command")
	}
	if *standalone && (command == "acvp" || explicitRoot) {
		return invalid("standalone and ACVP checks are mutually exclusive")
	}
	if strings.TrimSpace(root) == "" {
		return invalid("ACVP directory cannot be empty (use . for the current directory)")
	}
	if len(root) > maxPathBytes {
		return invalid(fmt.Sprintf("ACVP directory exceeds %d bytes", maxPathBytes))
	}
	if strings.TrimSpace(*release) == "" {
		return invalid("--release requires a non-empty label")
	}
	if len(*release) > maxLabelBytes {
		return invalid(fmt.Sprintf("--release exceeds %d bytes", maxLabelBytes))
	}
	if *timeout <= 0 {
		return invalid("--timeout requires a positive duration")
	}

	format := prettyJSON
	switch {
	case *compact && *text:
		return invalid("choose only one output format, --json or --text")
	case *compact:
		format = compactJSON
	case *text:
		format = plainText
	}
	if *standalone {
		verify = local
		*strict = true
	}
	if err := run(root, *release, out, withTimeout(verify, *timeout), *strict, format); err != nil {
		fmt.Fprintf(stderr, "%s: %v\n", name, err)
		if errors.Is(err, os.ErrNotExist) {
			fmt.Fprintln(stderr, "Point --acvp at gen-val/json-files containing the suite directories, or use standalone for local checks.")
		}
		return 1
	}
	return 0
}

func safeArgument(s string) bool {
	return utf8.ValidString(s) && !strings.ContainsFunc(s, func(r rune) bool {
		return unicode.IsControl(r) || unicode.In(r, unicode.Bidi_Control, unicode.Zl, unicode.Zp)
	})
}

// Local file operations can block even on a regular file. Only the CLI uses
// this wrapper. Main exits on timeout, and only the caller can publish a report.
func withTimeout(verify Verifier, timeout time.Duration) Verifier {
	return func(root string, transcript *bytes.Buffer) (Report, error) {
		type result struct {
			report Report
			err    error
		}
		done := make(chan result, 1)
		var work bytes.Buffer
		deadline := time.Now().Add(timeout)
		timer := time.NewTimer(timeout)
		defer timer.Stop()
		go func() {
			report, err := verify(root, &work)
			done <- result{report, err}
		}()
		select {
		case r := <-done:
			// Both channels can be ready after a scheduling delay.
			if !time.Now().Before(deadline) {
				break
			}
			if r.err == nil {
				transcript.Write(work.Bytes())
			}
			return r.report, r.err
		case <-timer.C:
		}
		return Report{}, fmt.Errorf("verification timed out after %s", timeout)
	}
}

type outputFormat int

const (
	prettyJSON outputFormat = iota
	compactJSON
	plainText
)

func (format outputFormat) write(out io.Writer, r Report) error {
	if format != plainText {
		enc := json.NewEncoder(out)
		if format == prettyJSON {
			enc.SetIndent("", "  ")
		}
		return enc.Encode(r)
	}

	var b strings.Builder
	mode := r.Mode
	if mode == "" {
		mode = "acvp"
	}
	fmt.Fprintf(&b, "Mode: %s   Release: %q\n", mode, r.Release)
	if mode == "acvp" {
		fmt.Fprintf(&b, "Key generation: %d passed, %d failed\n", r.ACVPKeyGenPass, r.ACVPKeyGenFail)
		if r.EncapDecap != nil {
			fmt.Fprintf(&b, "Encapsulation/decapsulation: %d passed, %d failed\n", r.ACVPEncDecPass, r.ACVPEncDecFail)
		}
	}
	passed := 0
	for _, p := range r.Probes {
		if p.Status == "PASS" {
			passed++
		}
	}
	fmt.Fprintf(&b, "Probes: %d/%d passed\n", passed, len(r.Probes))
	for _, p := range r.Probes {
		fmt.Fprintf(&b, "  %s  %s  %s\n", p.Status, p.Name, p.Detail)
	}
	fmt.Fprintf(&b, "Behavior SHA-256: %s\n", r.Digest)
	_, err := io.WriteString(out, b.String())
	return err
}
