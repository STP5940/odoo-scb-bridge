package scbhash

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

const (
	ModePayment     = "payment"
	ModePromptPay   = "promptpay"
	ModeSHA1Only    = "sha1only"
	ModePreRegister = "preregister"
	ModeDirectDebit = "directdebit"

	DefaultTimeout = 2 * time.Minute
)

// Options configures a single SCBBCMHash.jar validation & hashing run.
type Options struct {
	Mode       string        // payment (default), promptpay, sha1only, preregister, directdebit
	FullReport bool          // Payment mode only: pass "fullreport" for Invoice + WHT Summary PDF
	ReportDir  string        // Optional persistent directory where generated PDF/TXT report is copied
	JavaPath   string        // Optional explicit path to java.exe
	ToolDir    string        // Optional explicit path to SCBBCMHash folder (containing bin/SCBBCMHash.jar and config/)
	WorkRoot   string        // Optional space-free root directory for staging temporary files
	Timeout    time.Duration // Execution timeout (default 2m)
}

// Result holds the outputs of a successful SCBBCMHash.jar execution.
type Result struct {
	OutputPath string // Path to the validated & hashed file (caller must clean up if temporary)
	ReportPath string // Path to copied report file in Options.ReportDir (empty if none)
	HashValue  string // 40-char SHA-1 hex hash from line 1 of OutputPath (if present)
	Stdout     string
	Stderr     string
}

// EnvironmentStatus reports whether Java and SCBBCMHash.jar are available on this host.
type EnvironmentStatus struct {
	JavaReady   bool   `json:"java_ready"`
	JavaPath    string `json:"java_path"`
	JavaSource  string `json:"java_source"` // "configured", "bundled", "programdata", "system_path", "missing"
	JarReady    bool   `json:"jar_ready"`
	ToolDir     string `json:"tool_dir"`
	JarPath     string `json:"jar_path"`
	ConfigReady bool   `json:"config_ready"`
	WorkRoot    string `json:"work_root"`
	Ready       bool   `json:"ready"`
	Error       string `json:"error,omitempty"`
}

// ValidationError is returned when SCBBCMHash.jar rejects the input file format/content.
type ValidationError struct {
	Details   string
	ErrorFile string
	Stdout    string
}

func (e *ValidationError) Error() string {
	if strings.TrimSpace(e.Details) != "" {
		return fmt.Sprintf("SCB format validation failed: %s", strings.TrimSpace(e.Details))
	}
	return "SCB format validation failed"
}

var requiredPropertyFiles = []struct {
	prop string
	file string
}{
	{"pickup.properties", "pickup.properties"},
	{"productewht.properties", "productewht.properties"},
	{"productlimitcredit.properties", "productlimitcredit.properties"},
	{"chequereferencedocumentype.properties", "chequereferencedocumentype.properties"},
	{"incometypeewht.properties", "incometypeewht.properties"},
	{"paymentcode.properties", "paymentcode.properties"},
	{"servicetype.properties", "servicetype.properties"},
	{"servicetypebnt.properties", "servicetypebnt.properties"},
	{"ewhtincomecode.properties", "ewhtincomecode.properties"},
}

// CheckEnvironment inspects whether Java and SCBBCMHash.jar are ready for use.
func CheckEnvironment(javaPath, toolDir string) EnvironmentStatus {
	st := EnvironmentStatus{}
	jPath, jSource, jErr := ResolveJavaBinary(javaPath)
	if jErr == nil {
		st.JavaReady = true
		st.JavaPath = jPath
		st.JavaSource = jSource
	} else {
		st.JavaSource = "missing"
	}

	tDir, tErr := ResolveToolDir(toolDir)
	if tErr == nil {
		st.ToolDir = tDir
		st.JarPath = filepath.Join(tDir, "bin", "SCBBCMHash.jar")
		st.JarReady = true
		st.ConfigReady = hasAllConfigFiles(tDir)
	}

	workRoot, wErr := ResolveWorkRoot("")
	if wErr == nil {
		st.WorkRoot = workRoot
	}

	st.Ready = st.JavaReady && st.JarReady && st.ConfigReady && wErr == nil
	var errs []string
	if jErr != nil {
		errs = append(errs, jErr.Error())
	}
	if tErr != nil {
		errs = append(errs, tErr.Error())
	} else if !st.ConfigReady {
		errs = append(errs, "SCBBCMHash config/*.properties files are incomplete")
	}
	if wErr != nil {
		errs = append(errs, wErr.Error())
	}
	st.Error = strings.Join(errs, "; ")
	return st
}

// ResolveJavaBinary locates java.exe preferring explicit config, then bundled JRE, then system PATH.
func ResolveJavaBinary(explicit string) (string, string, error) {
	if p := strings.TrimSpace(explicit); p != "" {
		if isFile(p) {
			return p, "configured", nil
		}
		return "", "missing", fmt.Errorf("configured java binary not found: %s", p)
	}

	javaExe := "java"
	if runtime.GOOS == "windows" {
		javaExe = "java.exe"
	}

	// 1. Bundled portable JRE beside executable (<installDir>\jre\bin\java.exe)
	if exe, err := os.Executable(); err == nil {
		exeDir := filepath.Dir(exe)
		candidates := []string{
			filepath.Join(exeDir, "jre", "bin", javaExe),
			filepath.Join(filepath.Dir(exeDir), "third_party", "jre", "bin", javaExe),
		}
		for _, c := range candidates {
			if isFile(c) {
				return c, "bundled", nil
			}
		}
	}

	// 2. ProgramData portable JRE (C:\ProgramData\OdooSCBBridge\jre\bin\java.exe)
	if pd := programDataRoot(); pd != "" {
		c := filepath.Join(pd, "jre", "bin", javaExe)
		if isFile(c) {
			return c, "programdata", nil
		}
	}

	// 3. System PATH
	if p, err := exec.LookPath("java"); err == nil {
		return p, "system_path", nil
	}

	return "", "missing", errors.New("Java 8+ runtime not found (install bundled JRE in jre\\bin\\java.exe or add java to system PATH)")
}

// ResolveToolDir locates the SCBBCMHash directory containing bin/SCBBCMHash.jar.
func ResolveToolDir(explicit string) (string, error) {
	if p := strings.TrimSpace(explicit); p != "" {
		if isFile(filepath.Join(p, "bin", "SCBBCMHash.jar")) {
			return p, nil
		}
		return "", fmt.Errorf("SCBBCMHash.jar not found in configured tool directory: %s", p)
	}

	var candidates []string
	// 1. ProgramData (preferred on Windows Server 2022: no spaces in path)
	if pd := programDataRoot(); pd != "" {
		candidates = append(candidates, filepath.Join(pd, "scb_hash"))
	}
	// 2. Beside executable / dev workspace
	if exe, err := os.Executable(); err == nil {
		exeDir := filepath.Dir(exe)
		candidates = append(candidates,
			filepath.Join(exeDir, "scb_hash"),
			filepath.Join(exeDir, "data", "scb_hash"),
			filepath.Join(filepath.Dir(exeDir), "third_party", "scb_hash"),
		)
	}
	if cwd, err := os.Getwd(); err == nil {
		candidates = append(candidates,
			filepath.Join(cwd, "third_party", "scb_hash"),
			filepath.Join(cwd, "scb_hash"),
		)
	}

	for _, dir := range candidates {
		if isFile(filepath.Join(dir, "bin", "SCBBCMHash.jar")) {
			return dir, nil
		}
	}
	return "", errors.New("SCBBCMHash.jar not found (expected in C:\\ProgramData\\OdooSCBBridge\\scb_hash\\bin\\SCBBCMHash.jar)")
}

// ResolveWorkRoot returns a writable directory guaranteed to contain NO spaces in its path,
// as required by SCB_Manual_for_CustomerJarHashValidateV1.3.pdf (page 14).
func ResolveWorkRoot(explicit string) (string, error) {
	candidates := []string{}
	if p := strings.TrimSpace(explicit); p != "" {
		candidates = append(candidates, p)
	}
	if pd := programDataRoot(); pd != "" {
		candidates = append(candidates, filepath.Join(pd, "hash_work"))
	}
	if tmp := os.TempDir(); tmp != "" && !strings.Contains(tmp, " ") {
		candidates = append(candidates, filepath.Join(tmp, "odoo_scb_hash"))
	}
	if runtime.GOOS == "windows" {
		candidates = append(candidates, `C:\OdooSCBBridge_Temp\hash_work`)
	} else {
		candidates = append(candidates, "/tmp/odoo_scb_hash")
	}

	for _, dir := range candidates {
		abs, err := filepath.Abs(dir)
		if err != nil {
			continue
		}
		if strings.Contains(abs, " ") {
			continue
		}
		if err := os.MkdirAll(abs, 0755); err == nil {
			return abs, nil
		}
	}
	return "", errors.New("could not create a space-free working directory for SCBBCMHash")
}

// Run validates and hashes inputPath using SCBBCMHash.jar, writing the validated & hashed
// output file to destPath. On validation failure it returns *ValidationError.
func Run(ctx context.Context, inputPath, destPath string, opts Options) (*Result, error) {
	if !isFile(inputPath) {
		return nil, fmt.Errorf("input file does not exist: %s", inputPath)
	}

	javaBin, _, err := ResolveJavaBinary(opts.JavaPath)
	if err != nil {
		return nil, err
	}
	toolDir, err := ResolveToolDir(opts.ToolDir)
	if err != nil {
		return nil, err
	}
	workRoot, err := ResolveWorkRoot(opts.WorkRoot)
	if err != nil {
		return nil, err
	}

	mode := NormalizeMode(opts.Mode)
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}

	// Create isolated space-free run workspace
	runDir := filepath.Join(workRoot, fmt.Sprintf("run_%d_%s", time.Now().UnixNano(), randomHex(4)))
	inDir := filepath.Join(runDir, "input")
	outDir := filepath.Join(runDir, "output")
	repDir := filepath.Join(runDir, "report")
	for _, d := range []string{inDir, outDir, repDir} {
		if err := os.MkdirAll(d, 0755); err != nil {
			return nil, fmt.Errorf("create hash staging dir: %w", err)
		}
	}
	defer os.RemoveAll(runDir)

	// Sanitize filename to remove any spaces (SCB jar rejects paths with spaces)
	origBase := filepath.Base(inputPath)
	safeName := sanitizeNoSpaces(origBase)
	stagedInput := filepath.Join(inDir, safeName)
	stagedOutput := filepath.Join(outDir, safeName)
	stagedError := filepath.Join(repDir, "Error_"+safeName)

	if err := copyFile(inputPath, stagedInput); err != nil {
		return nil, fmt.Errorf("stage input file: %w", err)
	}

	// Build JVM args: headless for Windows Service Session 0, MS874 for SCB Thai ANSI encoding
	args := []string{
		"-Djava.awt.headless=true",
		"-Dfile.encoding=MS874",
	}
	for _, pf := range requiredPropertyFiles {
		args = append(args, fmt.Sprintf("-D%s=.%sconfig%s%s", pf.prop, string(filepath.Separator), string(filepath.Separator), pf.file))
	}
	args = append(args,
		fmt.Sprintf("-Djasper.reportpath=.%sconfig%sreport", string(filepath.Separator), string(filepath.Separator)),
		"-jar",
		fmt.Sprintf(".%sbin%sSCBBCMHash.jar", string(filepath.Separator), string(filepath.Separator)),
	)

	// Append mode-specific CLI arguments per SCB Manual v1.3
	switch mode {
	case ModePromptPay:
		args = append(args, "PromptPay", stagedInput, stagedOutput, repDir)
	case ModeSHA1Only:
		args = append(args, "SHA1Only", stagedInput, stagedOutput)
	case ModePreRegister:
		args = append(args, "PreRegister", stagedInput)
		// PreRegister writes output next to input as <stem>_hash<ext>
		ext := filepath.Ext(safeName)
		stem := strings.TrimSuffix(safeName, ext)
		stagedOutput = filepath.Join(inDir, stem+"_hash"+ext)
		stagedError = filepath.Join(inDir, "Error_"+safeName)
	case ModeDirectDebit:
		args = append(args, "DirectDebit", stagedInput, stagedOutput, stagedError)
	default: // ModePayment
		args = append(args, stagedInput, stagedOutput, repDir)
		if opts.FullReport {
			args = append(args, "fullreport")
		}
	}

	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := exec.CommandContext(runCtx, javaBin, args...)
	cmd.Dir = toolDir
	configureCmdPlatform(cmd)

	var stdoutBuf, stderrBuf bytes.Buffer
	cmd.Stdout = &stdoutBuf
	cmd.Stderr = &stderrBuf

	execErr := cmd.Run()
	stdoutStr := stdoutBuf.String()
	stderrStr := stderrBuf.String()

	if runCtx.Err() == context.DeadlineExceeded {
		return nil, fmt.Errorf("SCBBCMHash timed out after %v", timeout)
	}

	// Check error file first (SCBBCMHash.jar exits with code 0 even on RESULT: FAIL!)
	errFile, errContent := findErrorFile(stagedError, repDir, inDir, outDir)
	if errFile != "" {
		return nil, &ValidationError{
			Details:   errContent,
			ErrorFile: filepath.Base(errFile),
			Stdout:    stdoutStr,
		}
	}

	// Check stdout failure markers
	upperOut := strings.ToUpper(stdoutStr)
	if strings.Contains(upperOut, "RESULT: FAIL") || strings.Contains(upperOut, "RESULT PROMPTPAY: FAIL") {
		detail := strings.TrimSpace(stderrStr)
		if detail == "" {
			detail = strings.TrimSpace(stdoutStr)
		}
		return nil, &ValidationError{
			Details: detail,
			Stdout:  stdoutStr,
		}
	}

	if execErr != nil {
		return nil, fmt.Errorf("SCBBCMHash execution failed: %w (stderr: %s)", execErr, strings.TrimSpace(stderrStr))
	}

	// Verify output file exists and is non-empty
	outInfo, statErr := os.Stat(stagedOutput)
	if statErr != nil || outInfo.Size() == 0 {
		return nil, &ValidationError{
			Details: fmt.Sprintf("SCBBCMHash did not produce an output file (stdout: %s)", strings.TrimSpace(stdoutStr)),
			Stdout:  stdoutStr,
		}
	}

	// Copy validated & hashed file to destPath
	if err := os.MkdirAll(filepath.Dir(destPath), 0755); err != nil {
		return nil, fmt.Errorf("create destination dir: %w", err)
	}
	if err := copyFile(stagedOutput, destPath); err != nil {
		return nil, fmt.Errorf("copy hashed output: %w", err)
	}

	// Copy generated report file if requested
	savedReport := ""
	if strings.TrimSpace(opts.ReportDir) != "" {
		if repSrc := findReportFile(repDir, inDir); repSrc != "" {
			if mkErr := os.MkdirAll(opts.ReportDir, 0755); mkErr == nil {
				repDst := filepath.Join(opts.ReportDir, filepath.Base(repSrc))
				if cpErr := copyFile(repSrc, repDst); cpErr == nil {
					savedReport = repDst
				}
			}
		}
	}

	return &Result{
		OutputPath: destPath,
		ReportPath: savedReport,
		HashValue:  readFirstLineHash(destPath),
		Stdout:     stdoutStr,
		Stderr:     stderrStr,
	}, nil
}

// NormalizeMode maps arbitrary user input to one of the supported SCBBCMHash modes.
func NormalizeMode(mode string) string {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "promptpay", "transfer", "transfer_promptpay":
		return ModePromptPay
	case "sha1only", "outward_remittance", "remittance":
		return ModeSHA1Only
	case "preregister", "pre_register":
		return ModePreRegister
	case "directdebit", "direct_debit":
		return ModeDirectDebit
	default:
		return ModePayment
	}
}

func findErrorFile(explicit string, dirs ...string) (string, string) {
	if explicit != "" && isFile(explicit) {
		if data, err := os.ReadFile(explicit); err == nil && len(bytes.TrimSpace(data)) > 0 {
			return explicit, string(bytes.TrimSpace(data))
		}
	}
	for _, dir := range dirs {
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if e.IsDir() {
				continue
			}
			lower := strings.ToLower(e.Name())
			if strings.HasPrefix(lower, "error_") || strings.HasPrefix(lower, "errorfileformat") {
				p := filepath.Join(dir, e.Name())
				if data, err := os.ReadFile(p); err == nil && len(bytes.TrimSpace(data)) > 0 {
					return p, string(bytes.TrimSpace(data))
				}
			}
		}
	}
	return "", ""
}

func findReportFile(dirs ...string) string {
	for _, dir := range dirs {
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if e.IsDir() {
				continue
			}
			if strings.HasPrefix(strings.ToLower(e.Name()), "report_") {
				return filepath.Join(dir, e.Name())
			}
		}
	}
	return ""
}

func readFirstLineHash(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	buf := make([]byte, 128)
	n, _ := f.Read(buf)
	if n == 0 {
		return ""
	}
	line := string(buf[:n])
	if idx := strings.IndexAny(line, "\r\n"); idx >= 0 {
		line = line[:idx]
	}
	line = strings.TrimSpace(line)
	if len(line) == 40 {
		return line
	}
	return ""
}

func hasAllConfigFiles(toolDir string) bool {
	for _, pf := range requiredPropertyFiles {
		if !isFile(filepath.Join(toolDir, "config", pf.file)) {
			return false
		}
	}
	return true
}

func programDataRoot() string {
	if runtime.GOOS != "windows" {
		return ""
	}
	if pd := os.Getenv("ProgramData"); pd != "" && !strings.Contains(pd, " ") {
		return filepath.Join(pd, "OdooSCBBridge")
	}
	return `C:\ProgramData\OdooSCBBridge`
}

func sanitizeNoSpaces(name string) string {
	name = strings.ReplaceAll(name, " ", "_")
	if name == "" {
		return "input.txt"
	}
	return name
}

func randomHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "0000"
	}
	return hex.EncodeToString(b)
}

func isFile(path string) bool {
	info, err := os.Stat(path)
	return err == nil && !info.IsDir()
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.Create(dst)
	if err != nil {
		return err
	}
	defer out.Close()
	_, err = io.Copy(out, in)
	return err
}
