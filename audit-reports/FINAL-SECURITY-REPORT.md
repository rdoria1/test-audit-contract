# Security Audit Report — test-audit-contract

**Project**: rdoria1/test-audit-contract
**Repository**: https://github.com/rdoria1/test-audit-contract
**Commit**: `7e589de1517fd758dfaad92118b510d747dc00b8`
**Audit Date**: 2026-04-14
**Solidity Version**: `^0.8.19` (compiled with `solc 0.8.33`)
**Files In Scope**: 1 (`src/Counter.sol`)
**Source Lines of Code**: 30 nSLOC / 43 total

---

## Executive Summary

This report presents the findings of a comprehensive automated security review of the `test-audit-contract` project, which consists of a single Solidity smart contract — `Counter`. The contract implements a publicly accessible integer counter with a minimal owner-only administration function for transferring ownership.

The codebase was analyzed using seven automated tools (Slither, Aderyn, Mythril, Solhint, Surya, Halmos, and Forge's test/coverage/fuzz runner), supplemented by Trail of Bits skill assessments (Secure Workflow Guide, Entry Point Analyzer, Code Maturity Assessor, Audit Prep Assistant, and Guidelines Advisor), and direct manual review by Claude. No critical or high-severity vulnerabilities were identified; however, multiple medium and low-severity issues were found, and the contract contains intentional design weaknesses explicitly noted by the developer in code comments.

The most significant findings are: (1) the `reset()` function is completely unrestricted, allowing any external actor to zero out the counter; (2) `setOwner()` does not validate the `address(0)` case, enabling permanent and irrecoverable loss of the owner role; and (3) `decrement()` reverts with an opaque panic message when `count == 0` rather than a descriptive error. Branch test coverage is 0%, and no fuzz or invariant tests exist. The contract is explicitly described in its comments as a test vehicle with intentional findings for auditors to discover.

---

## Deployment Recommendation

> **DEPLOY WITH FIXES**

The contract does not handle funds or implement complex DeFi logic, and the identified issues are correctable with minimal effort. However, the `reset()` access control gap and `setOwner(address(0))` lockout risk must be resolved before any production deployment, even in a non-financial context.

---

## Scope

| Field | Value |
|-------|-------|
| Repository | https://github.com/rdoria1/test-audit-contract |
| Commit | `7e589de1517fd758dfaad92118b510d747dc00b8` |
| Solidity Version | `^0.8.19` |
| In-Scope Files | `src/Counter.sol` |
| Lines of Code (total) | 43 |
| nSLOC | 30 |
| Contracts | 1 (`Counter`) |
| Functions | 5 (1 constructor, 4 external) |

---

## Review Methodology

The following tools and methods were applied:

| Tool / Method | Status | Notes |
|--------------|--------|-------|
| **Slither** | Ran successfully | 101 detectors, 3 findings |
| **Aderyn** | Ran successfully | 88 detectors, 5 findings |
| **Mythril** | Ran successfully | Symbolic execution — no issues |
| **Solhint** | Ran — empty output | No linting issues or tool produced no output |
| **Surya** | Ran successfully | Function visibility and structure confirmed |
| **Halmos** | Ran — no symbolic tests | No `check_`/`invariant_` functions present |
| **Forge Tests** | Ran — 6/6 pass | All unit tests pass |
| **Forge Coverage** | Ran successfully | 100% lines/statements; 0% branches |
| **Forge Fuzzing** | Ran — no fuzz tests | No `testFuzz_` functions in test suite |
| **Trail of Bits: Secure Workflow Guide** | Applied | Full 5-step workflow executed |
| **Trail of Bits: Entry Point Analyzer** | Applied | All 4 state-changing entry points mapped |
| **Trail of Bits: Code Maturity Assessor** | Applied | 9-category assessment; score 1.9/4.0 |
| **Trail of Bits: Audit Prep Assistant** | Applied | Pre-audit readiness evaluated |
| **Trail of Bits: Guidelines Advisor** | Applied | 11-area implementation review |
| **Manual Claude Review** | Applied | Full source code analysis and attack modeling |

---

## Findings Summary

| ID | Severity | Title | Tool(s) |
|----|----------|-------|---------|
| F-01 | Medium | Unrestricted `reset()` allows anyone to zero the counter | Manual review, ToB Entry Point Analyzer |
| F-02 | Medium | `decrement()` reverts with opaque panic at `count == 0` | Manual review, ToB Workflow Guide |
| F-03 | Low | Missing zero-address check in `setOwner()` | Slither (`missing-zero-check`), Aderyn (L-4) |
| F-04 | Low | Floating pragma allows known-buggy compiler versions | Slither (`solc-version`), Aderyn (L-3, L-5) |
| F-05 | Low | `OwnerChanged` event has no indexed parameters | Slither (`unindexed-event-address`) |
| F-06 | Low | Centralization risk — single EOA owner, no timelock | Aderyn (L-1), ToB Maturity Assessor |
| F-07 | Low | `OwnerChanged` does not capture the previous owner | Manual review, ToB Guidelines Advisor |
| F-08 | Informational | Zero branch coverage in test suite | Forge coverage |
| F-09 | Informational | No fuzz or invariant tests | Halmos, Forge |
| F-10 | Informational | `onlyOwner` modifier used only once (inline candidate) | Aderyn (L-2) |

---

## Findings (Critical → Informational)

### F-01 — Medium: Unrestricted `reset()` Allows Anyone to Zero the Counter

**File**: `src/Counter.sol:L39`
**Found by**: Manual review, Trail of Bits Entry Point Analyzer, Trail of Bits Secure Workflow Guide

**Description**:
```solidity
/// @notice Unrestricted — anyone can reset
function reset() external {
    count = 0;
    emit CountChanged(0);
}
```
The `reset()` function has no access control modifier. Any EOA or contract can call it and set `count` to zero at any time. The developer explicitly comments this as an intentional design decision for auditors to discover. However, in a production deployment, this represents a denial-of-service vector for any service that relies on the counter being monotonically increasing or accumulating over time.

**Impact**: Any actor can destroy accumulated counter state. If downstream services, reward calculations, or integrations depend on `count`, this is a critical operational risk.

**Recommended Fix**:
```solidity
// Option A: Restrict to owner
function reset() external onlyOwner {
    count = 0;
    emit CountChanged(0);
}

// Option B: Document explicit open-access policy with a comment and test
```

---

### F-02 — Medium: `decrement()` Panics with Opaque Error at Zero

**File**: `src/Counter.sol:L27-29`
**Found by**: Manual review, Trail of Bits Secure Workflow Guide, Trail of Bits Guidelines Advisor

**Description**:
```solidity
/// @notice Intentional underflow risk for auditor to catch
function decrement() external {
    count--;
    emit CountChanged(count);
}
```
In Solidity 0.8.x, arithmetic underflow causes a revert with a `Panic(0x11)` error code rather than wrapping around. While this is technically safe (no silent underflow), the error is opaque — callers receive no descriptive error message. The code comment incorrectly describes this as an "underflow risk"; in 0.8.x it is an underflow *revert*, not a silent corruption. Any contract or script calling `decrement()` when `count == 0` will receive an unhelpful panic revert.

**Impact**: Integration contracts or frontends cannot distinguish a "count is zero" condition from other failures without parsing panic codes.

**Recommended Fix**:
```solidity
function decrement() external {
    require(count > 0, "Counter: count is already zero");
    count--;
    emit CountChanged(count);
}
```

---

### F-03 — Low: Missing Zero-Address Check in `setOwner()`

**File**: `src/Counter.sol:L33-34`
**Found by**: Slither (`missing-zero-check`, confidence: Medium), Aderyn (L-4: Address State Variable Set Without Checks)

**Description**:
```solidity
function setOwner(address newOwner) external onlyOwner {
    owner = newOwner;
    emit OwnerChanged(newOwner);
}
```
No validation prevents `setOwner(address(0))`. If the owner accidentally or maliciously sets `owner = address(0)`, the `onlyOwner` modifier will permanently reject all future calls (since `msg.sender` can never equal `address(0)`). The contract becomes bricked with no recovery path.

**Impact**: Permanent and irrecoverable loss of the owner role.

**Recommended Fix**:
```solidity
function setOwner(address newOwner) external onlyOwner {
    require(newOwner != address(0), "Counter: zero address");
    owner = newOwner;
    emit OwnerChanged(newOwner);
}
```

---

### F-04 — Low: Floating Pragma Allows Known-Buggy Compiler Versions

**File**: `src/Counter.sol:L2`
**Found by**: Slither (`solc-version`, confidence: High), Aderyn (L-3: PUSH0 Opcode, L-5: Unspecific Pragma)

**Description**:
```solidity
pragma solidity ^0.8.19;
```
The `^0.8.19` constraint allows compilation with any compiler from 0.8.19 onward. Slither identified three known bugs in the 0.8.19 range: `VerbatimInvalidDeduplication`, `FullInlinerNonExpressionSplitArgumentEvaluationOrder`, and `MissingSideEffectsOnSelectorAccess`. Additionally, versions ≥ 0.8.20 emit PUSH0 opcodes by default, which are not supported on some L2 EVM implementations.

**Impact**: Contract may be compiled with a compiler version containing known bugs; may fail to deploy on certain L2 networks.

**Recommended Fix**:
```solidity
// Pin to a specific, audited version
pragma solidity 0.8.28;
```

---

### F-05 — Low: `OwnerChanged` Event Has No Indexed Parameters

**File**: `src/Counter.sol:L10`
**Found by**: Slither (`unindexed-event-address`, confidence: High)

**Description**:
```solidity
event OwnerChanged(address newOwner);
```
The `newOwner` parameter is not marked `indexed`. This prevents efficient log filtering by owner address in off-chain tooling (ethers.js, web3.py, The Graph, etc.).

**Impact**: Off-chain monitoring and event filtering are impeded.

**Recommended Fix**:
```solidity
event OwnerChanged(address indexed oldOwner, address indexed newOwner);
```
Also emit the old owner address for a complete audit trail:
```solidity
emit OwnerChanged(owner, newOwner);
owner = newOwner;
```

---

### F-06 — Low: Centralization Risk — Single EOA Owner, No Timelock

**File**: `src/Counter.sol:L7,33`
**Found by**: Aderyn (L-1: Centralization Risk), Trail of Bits Code Maturity Assessor (Decentralization: Weak)

**Description**:
All administrative capability is concentrated in a single `owner` address with no timelock, no multisig requirement, and no time delay on privileged actions. A compromised owner key allows immediate, irreversible ownership transfer.

**Impact**: Single point of failure for all admin operations.

**Recommended Fix**:
- Implement two-step ownership transfer (OpenZeppelin `Ownable2Step` pattern)
- Consider requiring a multisig wallet as owner for production deployments
- Add a timelock if ownership changes should be observable before taking effect

---

### F-07 — Low: `OwnerChanged` Does Not Capture Previous Owner

**File**: `src/Counter.sol:L10,35`
**Found by**: Manual review, Trail of Bits Guidelines Advisor

**Description**:
```solidity
event OwnerChanged(address newOwner);
// ...
emit OwnerChanged(newOwner);
```
The event captures only the new owner. The previous owner address is not recorded, making it impossible to reconstruct the full ownership history from logs alone without correlating with prior events.

**Impact**: Incomplete audit trail for ownership transfers.

**Recommended Fix**:
```solidity
event OwnerChanged(address indexed oldOwner, address indexed newOwner);
// emit before state update:
emit OwnerChanged(owner, newOwner);
owner = newOwner;
```

---

### F-08 — Informational: Zero Branch Coverage in Test Suite

**File**: `test/Counter.t.sol`
**Found by**: Forge coverage (`coverage-summary.txt`)

**Description**:
```
| src/Counter.sol | 100.00% (16/16) | 100.00% (10/10) | 0.00% (0/2) | 100.00% (6/6) |
```
Despite 100% line and statement coverage, branch coverage is 0% (0/2 branches). The two uncovered branches are the false paths through conditional logic. Notably, `decrement()` when `count == 0` is never tested (tests always increment before decrementing). Similarly, the false branch of `onlyOwner` is tested via `test_RevertSetOwnerNotOwner` but may not register in branch instrumentation.

**Impact**: Logic errors in boundary conditions may go undetected.

**Recommended Fix**: Add tests for `decrement()` at `count == 0` and `setOwner(address(0))` behavior.

---

### F-09 — Informational: No Fuzz or Invariant Tests

**File**: `test/Counter.t.sol`
**Found by**: Halmos (no `check_`/`invariant_` functions), Forge (no `testFuzz_` functions)

**Description**:
The test suite contains only 6 deterministic unit tests. No property-based fuzz tests (`testFuzz_*`) or invariant tests (`invariant_*`) are present. Halmos found no symbolic test functions.

**Impact**: Emergent bugs from arbitrary input sequences may go undetected.

**Recommended Fix**: See `SUGGESTED-TESTS.sol` for concrete fuzz and invariant test implementations.

---

### F-10 — Informational: `onlyOwner` Modifier Used Only Once

**File**: `src/Counter.sol:L12`
**Found by**: Aderyn (L-2: Modifier Invoked Only Once)

**Description**:
```solidity
modifier onlyOwner() {
    require(msg.sender == owner, "not owner");
    _;
}
```
The `onlyOwner` modifier is defined as a 3-line modifier but applied to only one function (`setOwner`). Aderyn recommends inlining the logic directly.

**Impact**: Minor code overhead; not a security issue.

**Recommended Fix**:
Either inline the `require` directly in `setOwner`, or apply `onlyOwner` to `reset()` (which would also fix F-01).

---

## Slither Results

Slither analyzed 1 contract with 101 detectors. **3 findings**.

| Detector | Severity | Confidence | Location |
|----------|----------|------------|----------|
| `missing-zero-check` | Low | Medium | `Counter.setOwner` — `newOwner` at src/Counter.sol#L33 |
| `solc-version` | Informational | High | Pragma `^0.8.19` at src/Counter.sol#L2 |
| `unindexed-event-address` | Informational | High | `OwnerChanged(address)` at src/Counter.sol#L10 |

Summary: 0 High, 0 Medium, 1 Low, 2 Informational. Clean at high/medium severity.

---

## Aderyn Results

Aderyn analyzed 1 contract with 88 detectors. **5 Low findings, 0 High findings**.

| ID | Issue | Location |
|----|-------|----------|
| L-1 | Centralization Risk | src/Counter.sol#L33 |
| L-2 | Modifier Invoked Only Once | src/Counter.sol#L12 |
| L-3 | PUSH0 Opcode (compiler version risk) | src/Counter.sol#L2 |
| L-4 | Address State Variable Set Without Checks | src/Counter.sol#L34 |
| L-5 | Unspecific Solidity Pragma | src/Counter.sol#L2 |

---

## Other Tool Results

**Solhint**: No output generated. Linting report was empty (tool may not have run or found no issues with the `.solhintrc` present but unconfigured).

**Surya**: Confirmed contract structure:
```
Counter
  [Pub] constructor()     — writes owner
  [Ext] increment()       — writes count
  [Ext] decrement()       — writes count
  [Ext] setOwner()        — modifier: onlyOwner; writes owner
  [Ext] reset()           — writes count
```
No payable functions detected. No inheritance.

**Halmos**: No symbolic test functions (`check_` / `invariant_` prefix) found. Halmos exited without running any formal verification tests. Compiler linting notes flagged: unaliased plain imports and unwrapped modifier logic.

**Mythril**: "The analysis was completed successfully. No issues were detected." Symbolic execution found no exploitable vulnerabilities.

---

## Test Coverage Assessment

**Source**: `audit-reports/coverage-summary.txt`

| Metric | Coverage | Raw Count |
|--------|----------|-----------|
| Lines | 100.00% | 16/16 |
| Statements | 100.00% | 10/10 |
| **Branches** | **0.00%** | **0/2** |
| Functions | 100.00% | 6/6 |

**Uncovered areas**:
1. `decrement()` when `count == 0` — underflow/panic boundary not tested
2. `setOwner(address(0))` — zero-address lockout scenario not tested

**Test results**: 6/6 pass. No failures. All tests deterministic.

**Gas report highlights** (from gas-report.txt):
- `increment()`: avg 40,538 gas (SSTORE from 0→nonzero costs more; first call 44,813, cold)
- `reset()`: 22,820 gas (SSTORE nonzero→0 cheaper)
- `setOwner()`: avg 26,126 gas
- Deployment: 376,831 gas / 1,486 bytes

---

## Trail of Bits Assessment Summary

### Code Maturity Scorecard

| Category | Score | Rating |
|----------|-------|--------|
| Arithmetic | 2/4 | Moderate |
| Auditing / Events | 1/4 | Weak |
| Authentication / Access Control | 1/4 | Weak |
| Complexity Management | 4/4 | Strong |
| Decentralization | 1/4 | Weak |
| Documentation | 1/4 | Weak |
| Transaction Ordering Risks | 2/4 | Moderate |
| Low-Level Manipulation | 4/4 | Strong |
| Testing & Verification | 1/4 | Weak |
| **Overall** | **17/36** | **Weak–Moderate (1.9/4.0)** |

### Entry Points Mapped (Trail of Bits Entry Point Analyzer)

| Entry Point | Access Level | Risk |
|-------------|-------------|------|
| `increment()` | Public — unrestricted | Low (no financial impact) |
| `decrement()` | Public — unrestricted | Medium (panic at boundary) |
| `reset()` | Public — **unrestricted** | **HIGH** (wipes all state) |
| `setOwner(address)` | Owner-only | Medium (no zero-check) |

### Audit Readiness (Trail of Bits Audit Prep)

**Status: NOT READY FOR PRODUCTION AUDIT**

Critical blockers:
- 0% branch coverage
- No fuzz or invariant tests
- Two critical access control / validation issues unresolved

### Guidelines Compliance (Trail of Bits Guidelines Advisor)

| Guideline Area | Status |
|---------------|--------|
| Documentation | NON-COMPLIANT — minimal NatSpec |
| On-chain architecture | COMPLIANT — simple single contract |
| Upgradeability | N/A — immutable |
| Proxy pattern | N/A — not used |
| Function composition | MOSTLY COMPLIANT — missing guards |
| Inheritance | COMPLIANT — no inheritance |
| Events | NON-COMPLIANT — no indexed params, no old owner |
| Common pitfalls | NON-COMPLIANT — missing zero-check, unrestricted reset |
| Dependencies | COMPLIANT — minimal, forge-std only |
| Testing | NON-COMPLIANT — 0% branch, no fuzz |

---

## Access Control Assessment

The contract implements a minimal single-owner model:

```
OWNER (address) ──onlyOwner──► setOwner(address)
ANY CALLER ──────────────────► increment()
ANY CALLER ──────────────────► decrement()
ANY CALLER ──────────────────► reset()         ← HIGH RISK
```

**Finding**: `reset()` bypasses the ownership model entirely. This is the most significant access control gap. Three of the four state-changing external functions are completely unrestricted.

**Owner lockout path**:
```
Owner calls setOwner(address(0))
→ owner = address(0)
→ onlyOwner: require(msg.sender == address(0)) → always false
→ Contract is permanently bricked (no recovery)
```

---

## Attack Scenario Analysis

The following 10 attack vectors were modeled against this contract's actual functionality:

| # | Attack Vector | Applicable | Vulnerable? | Verdict |
|---|--------------|------------|-------------|---------|
| 1 | Reentrancy exploitation | No — no external calls or ETH | N/A | Not applicable |
| 2 | Access control bypass | Yes — `reset()` has no control | **YES** | Any caller can reset counter |
| 3 | Front-running / MEV | Minimal — no financial operations | Low risk | `setOwner` could be front-run; negligible impact |
| 4 | Replay attacks | No — no signatures used | N/A | Not applicable |
| 5 | Fund drainage | No — contract holds no ETH or tokens | N/A | Not applicable |
| 6 | Callback manipulation | No — no external calls or callbacks | N/A | Not applicable |
| 7 | Impersonation / spoofing | No — `msg.sender` used correctly | No | Not vulnerable |
| 8 | Denial of service | Yes — `reset()` griefing; `decrement()` panic | **PARTIAL** | Any actor can zero counter; decrement panics at 0 |
| 9 | Admin/privilege escalation | Yes — `setOwner(address(0))` lockout | **YES** | Owner can permanently revoke all admin capability |
| 10 | Input manipulation | Yes — `setOwner(address(0))` | **YES** | No zero-address guard on ownership transfer |

**Summary**: 3 of 10 attack vectors are exploitable in the current implementation, none involve fund loss (no ETH/tokens), but all represent meaningful operational risks.

---

## Appendix: Tool Availability

| Tool | Status | Version |
|------|--------|---------|
| Slither | Available — ran successfully | 101 detectors |
| Aderyn | Available — ran successfully | 88 detectors |
| Mythril | Available — ran successfully | No issues found |
| Solhint | Available — empty output | `.solhintrc` present |
| Surya | Available — ran successfully | Structure confirmed |
| Halmos | Available — no symbolic tests | No check_/invariant_ functions |
| Forge test | Available — 6/6 pass | All tests passing |
| Forge coverage | Available — ran successfully | 0% branches |
| Forge fuzz | Available — no fuzz tests | No testFuzz_ functions |
| Trail of Bits: secure-workflow-guide | Available — applied | Full 5-step workflow |
| Trail of Bits: entry-point-analyzer | Available — applied | 4 entry points mapped |
| Trail of Bits: code-maturity-assessor | Available — applied | 9-category, 1.9/4.0 |
| Trail of Bits: audit-prep-assistant | Available — applied | Readiness: Not Ready |
| Trail of Bits: guidelines-advisor | Available — applied | 11-area review |
| Manual Claude Review | Applied | Full source + test code |
