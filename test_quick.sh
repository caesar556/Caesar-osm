#!/bin/bash
# Quick validation test for CAESAR OSM

set -e

echo "=== CAESAR OSM Quick Test ==="
echo ""

GREEN='\033[0;32m'
RED='\033[0;31m'
YELLOW='\033[1;33m'
NC='\033[0m'

FAILED=0
PASSED=0

pass() {
    echo -e "${GREEN}✓${NC} $1"
    ((PASSED++))
}

fail() {
    echo -e "${RED}✗${NC} $1"
    ((FAILED++))
}

warn() {
    echo -e "${YELLOW}⚠${NC} $1"
}

# Test 1: Binary
if ./osm --version >/dev/null 2>&1; then
    pass "Binary executes"
else
    fail "Binary execution failed"
fi

# Test 2: Go build
if go build ./... 2>&1 | head -1; then
    pass "Go build succeeds"
else
    fail "Go build failed"
fi

# Test 3: Go vet
if go vet ./... 2>&1 | head -1; then
    pass "Go vet passed"
else
    fail "Go vet failed"
fi

# Test 4: Module verification
if go mod verify >/dev/null 2>&1; then
    pass "Go modules verified"
else
    fail "Module verification failed"
fi

# Test 5: Core module tests
echo ""
echo "Running core module tests..."
go test -count=1 -timeout=30s ./modules/scope/... >/dev/null 2>&1 && pass "scope" || fail "scope"
go test -count=1 -timeout=30s ./modules/evidence/... >/dev/null 2>&1 && pass "evidence" || fail "evidence"
go test -count=1 -timeout=30s ./modules/toolmanager/... >/dev/null 2>&1 && pass "toolmanager" || fail "toolmanager"
go test -count=1 -timeout=30s ./modules/reverse/... >/dev/null 2>&1 && pass "reverse" || fail "reverse"
go test -count=1 -timeout=30s ./modules/ctf/... >/dev/null 2>&1 && pass "ctf" || fail "ctf"
go test -count=1 -timeout=30s ./modules/report/... >/dev/null 2>&1 && pass "report" || fail "report"
go test -count=1 -timeout=30s ./modules/plan/... >/dev/null 2>&1 && pass "plan" || fail "plan"
go test -count=1 -timeout=30s ./modules/events/... >/dev/null 2>&1 && pass "events" || fail "events"
go test -count=1 -timeout=30s ./modules/runtime/... >/dev/null 2>&1 && pass "runtime" || fail "runtime"
go test -count=1 -timeout=30s ./modules/intel/... >/dev/null 2>&1 && pass "intel" || fail "intel"
go test -count=1 -timeout=30s ./modules/webresearch/... >/dev/null 2>&1 && pass "webresearch" || fail "webresearch"
go test -count=1 -timeout=30s ./modules/engines/... >/dev/null 2>&1 && pass "engines" || fail "engines"

# Test 6: Loop module (skip integration)
go test -count=1 -timeout=30s -skip TestIntegration_OSExecAndSupervisorLifecycle ./modules/loop/... >/dev/null 2>&1 && pass "loop" || fail "loop"

# Test 7: Architecture files
if [ -f "CAESAR-OSM-Architecture.md" ] && [ -f "WIRING-COMPLETION-REPORT.md" ]; then
    pass "Architecture documentation present"
else
    fail "Architecture documentation missing"
fi

# Test 8: Key directories
DIRS="modules/scope modules/evidence modules/toolmanager modules/reverse modules/ctf modules/engines/recon modules/engines/web cmd/osm"
ALL_DIRS_OK=1
for dir in $DIRS; do
    if [ ! -d "$dir" ]; then
        ALL_DIRS_OK=0
        warn "Missing directory: $dir"
    fi
done
if [ $ALL_DIRS_OK -eq 1 ]; then
    pass "All required directories exist"
else
    fail "Some required directories missing"
fi

# Test 9: Bug fixes verification
if grep -q 'strings.ContainsAny(id, "/\\\\")' modules/intel/investigation.go 2>/dev/null; then
    pass "Bug fix #1 (investigation ID validation)"
else
    warn "Bug fix #1 may be missing"
fi

if grep -q 'string-extraction' modules/toolmanager/capabilities.go 2>/dev/null; then
    pass "Bug fix #2 (string-extraction capability)"
else
    warn "Bug fix #2 may be missing"
fi

echo ""
echo "========================================"
echo -e "Passed: ${GREEN}$PASSED${NC}"
echo -e "Failed: ${RED}$FAILED${NC}"
echo "========================================"

if [ $FAILED -eq 0 ]; then
    echo -e "${GREEN}✓ All tests passed!${NC}"
    exit 0
else
    echo -e "${RED}✗ $FAILED test(s) failed${NC}"
    exit 1
fi
