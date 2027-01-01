#!/bin/bash
# Live system test script for CAESAR OSM
# Tests core functionality without making actual network requests

set -e

echo "=== CAESAR OSM Live System Test ==="
echo ""

# Color codes for output
GREEN='\033[0;32m'
RED='\033[0;31m'
YELLOW='\033[1;33m'
NC='\033[0m' # No Color

FAILED_TESTS=0
PASSED_TESTS=0

test_result() {
    if [ $1 -eq 0 ]; then
        echo -e "${GREEN}✓ PASS${NC}: $2"
        ((PASSED_TESTS++))
    else
        echo -e "${RED}✗ FAIL${NC}: $2"
        ((FAILED_TESTS++))
    fi
}

# Test 1: Binary exists and runs
echo "Test 1: Binary execution"
if ./osm --version >/dev/null 2>&1 || ./osm --help >/dev/null 2>&1; then
    test_result 0 "Binary executes successfully"
else
    test_result 1 "Binary failed to execute"
fi

# Test 2: Help output contains expected flags
echo ""
echo "Test 2: CLI flags available"
HELP_OUTPUT=$(./osm --help 2>&1 || true)
if echo "$HELP_OUTPUT" | grep -q "\-scope" && \
   echo "$HELP_OUTPUT" | grep -q "\-prompt" && \
   echo "$HELP_OUTPUT" | grep -q "\-output"; then
    test_result 0 "All expected CLI flags present"
else
    test_result 1 "Missing expected CLI flags"
fi

# Test 3: Config initialization
echo ""
echo "Test 3: Config initialization"
TEST_DIR=$(mktemp -d)
if ./osm -config "$TEST_DIR/config.json" -init-config 2>&1; then
    if [ -f "$TEST_DIR/config.json" ]; then
        test_result 0 "Config file created successfully"
    else
        test_result 1 "Config file was not created"
    fi
else
    test_result 1 "Config initialization failed"
fi
rm -rf "$TEST_DIR"

# Test 4: Provider listing (should not crash)
echo ""
echo "Test 4: Provider listing"
if ./osm -providers 2>&1 | grep -q "Provider" || ./osm -providers 2>&1 | grep -q "active"; then
    test_result 0 "Provider listing works"
else
    test_result 1 "Provider listing failed"
fi

# Test 5: Sessions listing (should not crash on empty)
echo ""
echo "Test 5: Sessions listing"
TEST_DIR=$(mktemp -d)
if ./osm -config "$TEST_DIR/config.json" -sessions 2>&1; then
    test_result 0 "Sessions listing works"
else
    test_result 1 "Sessions listing failed"
fi
rm -rf "$TEST_DIR"

# Test 6: Scope validation (should fail without valid target)
echo ""
echo "Test 6: Scope validation (negative test)"
TEST_DIR=$(mktemp -d)
OUTPUT=$(./osm -config "$TEST_DIR/config.json" -prompt "scan for vulnerabilities" 2>&1 || true)
if echo "$OUTPUT" | grep -q "scope" || echo "$OUTPUT" | grep -q "target"; then
    test_result 0 "Scope validation enforced"
else
    test_result 1 "Scope validation not enforced"
fi
rm -rf "$TEST_DIR"

# Test 7: Go module verification
echo ""
echo "Test 7: Go module integrity"
if go mod verify >/dev/null 2>&1; then
    test_result 0 "Go modules verified"
else
    test_result 1 "Go module verification failed"
fi

# Test 8: Go build succeeds
echo ""
echo "Test 8: Go build"
if go build ./... >/dev/null 2>&1; then
    test_result 0 "All packages build successfully"
else
    test_result 1 "Build failed"
fi

# Test 9: Go vet passes
echo ""
echo "Test 9: Go vet (code quality)"
if go vet ./... 2>&1; then
    test_result 0 "Go vet passed"
else
    test_result 1 "Go vet found issues"
fi

# Test 10: Critical modules test
echo ""
echo "Test 10: Core module tests"
MODULES_TO_TEST=(
    "./modules/scope/..."
    "./modules/evidence/..."
    "./modules/toolmanager/..."
    "./modules/reverse/..."
    "./modules/ctf/..."
    "./modules/report/..."
    "./modules/plan/..."
    "./modules/events/..."
    "./modules/runtime/..."
    "./modules/intel/..."
    "./modules/webresearch/..."
)

MODULE_TEST_FAILED=0
for mod in "${MODULES_TO_TEST[@]}"; do
    if ! go test -count=1 "$mod" >/dev/null 2>&1; then
        echo -e "${YELLOW}  Warning: Tests failed for $mod${NC}"
        MODULE_TEST_FAILED=1
    fi
done

if [ $MODULE_TEST_FAILED -eq 0 ]; then
    test_result 0 "All core module tests passed"
else
    test_result 1 "Some module tests failed"
fi

# Test 11: Loop module tests (skip integration test)
echo ""
echo "Test 11: Loop module tests"
if go test -count=1 -skip TestIntegration_OSExecAndSupervisorLifecycle ./modules/loop/... >/dev/null 2>&1; then
    test_result 0 "Loop module tests passed"
else
    test_result 1 "Loop module tests failed"
fi

# Test 12: Engine module tests
echo ""
echo "Test 12: Engine module tests"
if go test -count=1 ./modules/engines/... >/dev/null 2>&1; then
    test_result 0 "Engine module tests passed"
else
    test_result 1 "Engine module tests failed"
fi

# Test 13: Architecture alignment check
echo ""
echo "Test 13: Architecture file check"
if [ -f "CAESAR-OSM-Architecture.md" ] && [ -f "WIRING-COMPLETION-REPORT.md" ]; then
    test_result 0 "Architecture documentation present"
else
    test_result 1 "Architecture documentation missing"
fi

# Test 14: Key directories exist
echo ""
echo "Test 14: Module structure"
REQUIRED_DIRS=(
    "modules/scope"
    "modules/evidence"
    "modules/toolmanager"
    "modules/reverse"
    "modules/ctf"
    "modules/engines/recon"
    "modules/engines/web"
    "cmd/osm"
)

DIR_CHECK_FAILED=0
for dir in "${REQUIRED_DIRS[@]}"; do
    if [ ! -d "$dir" ]; then
        echo -e "${YELLOW}  Warning: Missing directory $dir${NC}"
        DIR_CHECK_FAILED=1
    fi
done

if [ $DIR_CHECK_FAILED -eq 0 ]; then
    test_result 0 "All required directories exist"
else
    test_result 1 "Some required directories missing"
fi

# Test 15: Check for bug fixes from WIRING-COMPLETION-REPORT
echo ""
echo "Test 15: Bug fix verification"
BUG_FIX_OK=1

# Bug #1: strings.ContainsAny fix
if grep -q 'strings.ContainsAny(id, "/\\\\")' modules/intel/investigation.go 2>/dev/null; then
    : # Fix present
else
    echo -e "${YELLOW}  Warning: Bug fix #1 (investigation ID validation) may be missing${NC}"
    BUG_FIX_OK=0
fi

# Bug #2: string-extraction capability
if grep -q 'string-extraction' modules/toolmanager/capabilities.go 2>/dev/null; then
    : # Fix present
else
    echo -e "${YELLOW}  Warning: Bug fix #2 (string-extraction capability) may be missing${NC}"
    BUG_FIX_OK=0
fi

if [ $BUG_FIX_OK -eq 1 ]; then
    test_result 0 "Bug fixes verified"
else
    test_result 1 "Some bug fixes could not be verified"
fi

# Final summary
echo ""
echo "========================================"
echo "Test Summary:"
echo -e "${GREEN}Passed: $PASSED_TESTS${NC}"
echo -e "${RED}Failed: $FAILED_TESTS${NC}"
echo "========================================"

if [ $FAILED_TESTS -eq 0 ]; then
    echo -e "${GREEN}All tests passed! System appears functional.${NC}"
    exit 0
else
    echo -e "${RED}Some tests failed. Review issues above.${NC}"
    exit 1
fi
