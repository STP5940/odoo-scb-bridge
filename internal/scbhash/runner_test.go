package scbhash

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestNormalizeMode(t *testing.T) {
	cases := map[string]string{
		"":                ModePayment,
		"payment":         ModePayment,
		"PromptPay":       ModePromptPay,
		"SHA1Only":        ModeSHA1Only,
		"PreRegister":     ModePreRegister,
		"direct_debit":    ModeDirectDebit,
		"unknown_default": ModePayment,
	}
	for in, want := range cases {
		if got := NormalizeMode(in); got != want {
			t.Errorf("NormalizeMode(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestResolveWorkRootHasNoSpaces(t *testing.T) {
	root, err := ResolveWorkRoot("")
	if err != nil {
		t.Fatalf("ResolveWorkRoot failed: %v", err)
	}
	if strings.Contains(root, " ") {
		t.Fatalf("work root %q must not contain spaces (SCB manual requirement)", root)
	}
}

func TestSCBBCMHashRealIntegration(t *testing.T) {
	// Locate third_party/scb_hash relative to repo root
	toolDir, err := filepath.Abs(filepath.Join("..", "..", "third_party", "scb_hash"))
	if err != nil {
		t.Skipf("cannot resolve tool dir: %v", err)
	}
	env := CheckEnvironment("", toolDir)
	if !env.Ready {
		t.Skipf("skipping live SCBBCMHash.jar test (runtime not ready): %s", env.Error)
	}

	// Build a valid SCB V2 MCL Payment file using today's date (Value Date >= today)
	today := time.Now().Format("20060102")
	validContent := strings.Join([]string{
		fmt.Sprintf("0011039        SCB00000120                     %s120000BCMSCB00000120                     ", today),
		fmt.Sprintf("002MCL%s1062000000               020106THB0000002425000000000001200000021062000000              2020106", today),
		fmt.Sprintf("0030000010000000120               0000002000000000THB00000120YYYM    532620000001    12000101000000007500000000000100000025000000003                                        %s002Bangkok Bank (QA)                  0001Test Branch                        BE26200000010001000001    04INV-26-101                                                            ", today),
		"00400000120000001000105559001201River Services Ltd.                                                                                 9 Test Road                                                                                                                                 Bangkok 10110                                                                                                                                         00000000000000000000qa1@example.invalid                                                                                                                                                                                                                                                                                                                                                                   ",
		"005000001200000010100000000750000005                                                                                 03.000000002500000000",
		fmt.Sprintf("006000001200000010000010000000261     0000002500000000%sINV-26-101                                                                           000000000000000000000000000000000000000075000000E", today),
		"0030000020000000120               0000000425000000THB00000120NNYS    00              00000000000000000000000000000000000000000000000                                                002Bangkok Bank (QA)                  0001Test Branch                         E26200000010001000001    04INV-26-101                                                            ",
		"00400000120000002000105559001201River Services Ltd.                                                                                 9 Test Road                                                                                                                                 Bangkok 10110                                                                                                                                         00000000000000000000qa1@example.invalid                                                                                                                                                                                                                                                                                                                                                                   ",
		"9990000010000020000002425000000",
	}, "\r\n") + "\r\n"

	tmpDir := t.TempDir()
	// Also test with a space in the source filename to verify sanitization works!
	inputFile := filepath.Join(tmpDir, "SCB TEST 120.txt")
	outputFile := filepath.Join(tmpDir, "SCB_TEST_120_hashed.txt")
	reportDir := filepath.Join(tmpDir, "reports")
	if err := os.WriteFile(inputFile, []byte(validContent), 0644); err != nil {
		t.Fatalf("write input: %v", err)
	}

	res, err := Run(context.Background(), inputFile, outputFile, Options{
		Mode:      ModePayment,
		ToolDir:   toolDir,
		ReportDir: reportDir,
	})
	if err != nil {
		t.Fatalf("Run valid payment file failed: %v", err)
	}
	if len(res.HashValue) != 40 {
		t.Errorf("expected 40-char SHA-1 hash on line 1, got %q", res.HashValue)
	}
	if res.ReportPath == "" {
		t.Errorf("expected PDF report to be copied into %s", reportDir)
	}
	outBytes, err := os.ReadFile(outputFile)
	if err != nil || !strings.HasPrefix(string(outBytes), res.HashValue) {
		t.Errorf("hashed output file missing expected SHA-1 prefix")
	}

	// Negative test: past Value Date (20200101) must return *ValidationError even though jar exits 0
	invalidContent := strings.Replace(validContent, "002MCL"+today, "002MCL20200101", 1)
	invalidInput := filepath.Join(tmpDir, "SCB_INVALID.txt")
	invalidOutput := filepath.Join(tmpDir, "SCB_INVALID_out.txt")
	if err := os.WriteFile(invalidInput, []byte(invalidContent), 0644); err != nil {
		t.Fatalf("write invalid input: %v", err)
	}

	_, err = Run(context.Background(), invalidInput, invalidOutput, Options{
		Mode:    ModePayment,
		ToolDir: toolDir,
	})
	var valErr *ValidationError
	if !errors.As(err, &valErr) {
		t.Fatalf("expected *ValidationError for past Value Date, got: %v", err)
	}
	if !strings.Contains(valErr.Details, "Value Date") {
		t.Errorf("expected Value Date error detail, got: %s", valErr.Details)
	}
}
