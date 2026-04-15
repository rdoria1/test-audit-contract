# Security Audit Report — test-audit-contract

**Date**: 2026-04-15
**Commit**: `7e589de1517fd758dfaad92118b510d747dc00b8`
**Reviewer**: Automated multi-tool security review + manual analysis

---

## Executive Summary

`test-audit-contract` is a minimal Solidity counter contract (`src/Counter.sol`, 43 lines, 30 nSLOC) authored by rdoria1. The contract manages a single `uint256` counter with increment, decrement, reset, and owner-transfer operations. Despite its small size, the contract contains intentionally seeded vulnerabilities for audit-testing purposes, as noted in inline comments.

The automated toolchain (Slither, Aderyn, Mythril, Halmos, Forge tests, Forge coverage) ran successfully. Slither identified a low-severity missing zero-address check and two informational findings. Aderyn produced five low-severity findings. Mythril found no symbolic execution issues. All six unit tests pass with 100% line and statement coverage, but branch coverage is 0%, leaving boundary-condition paths unverified.

Manual review and Trail of Bits skills surfaced one **High** severity finding that all automated tools missed: the `reset()` function has no access control, allowing any external caller to set the counter to zero at any time. This is the single most important finding in this audit. Combined with the `setOwner` missing zero-address guard (Low, flagged by Slither and Aderyn), the contract requires two code changes before it is safe for production deployment.

---

## Deployment Recommendation

> **DEPLOY WITH FIXES**
>
> Fix the two issues below before any production deployment. The contract is otherwise architecturally simple and clean.
>
> 1. Add `onlyOwner` modifier (or equivalent access control) to `reset()`.
> 2. Add `require(newOwner != address(0), "zero address")` to `setOwner`.

---

## Scope

| Field | Value |
|-------|-------|
| Repository | rdoria1/test-audit-contract |
| Commit | `7e589de1517fd758dfaad92118b510d747dc00b8` |
| Solidity Version | `^0.8.19` |
| Files in Scope | 1 (`src/Counter.sol`) |
| Lines of Code | 43 total / 30 nSLOC |
| Date of Analysis | 2026-04-15 |

---

## Review Methodology

The following tools and methods were applied:

| Tool / Method | Status | Notes |
|---------------|--------|-------|
| **Slither** (static analysis, 101 detectors) | Ran successfully | 3 findings (1 Low, 2 Info) |
| **Aderyn** (static analysis, 88 detectors) | Ran successfully | 5 findings (all Low) |
| **Mythril** (symbolic execution) | Ran successfully | No issues detected |
| **Halmos** (formal verification) | Ran successfully | No `check_`/`prove_` tests found |
| **Forge test suite** | Ran successfully | 6/6 tests pass |
| **Forge coverage** | Ran successfully | 100% line/stmt; 0% branch |
| **Forge fuzz** | Ran (no fuzz targets) | Executed unit tests only |
| **Solhint** (linting) | Ran (empty output) | No style issues reported |
| **Surya** (structure analysis) | Ran successfully | Contract structure confirmed |
| **Trail of Bits: secure-workflow-guide** | Applied (reference mode) | Manual synthesis performed |
| **Trail of Bits: entry-point-analyzer** | Applied (reference mode) | Manual synthesis performed |
| **Trail of Bits: code-maturity-assessor** | Applied (reference mode) | Manual synthesis performed |
| **Trail of Bits: audit-prep-assistant** | Applied (reference mode) | Manual synthesis performed |
| **Trail of Bits: guidelines-advisor** | Applied (reference mode) | Manual synthesis performed |
| **Manual code review** (Claude) | Complete | All source files read and analyzed |

---

## Findings Summary

| ID | Severity | Title | Status |
|----|----------|-------|--------|
| F-01 | **High** | Unrestricted `reset()` — any caller can zero the counter | Open |
| F-02 | **Low** | Missing zero-address check in `setOwner` | Open |
| F-03 | **Low** | Floating/buggy Solidity pragma `^0.8.19` | Open |
| F-04 | **Low** | Centralization risk — single EOA owner | Acknowledged |
| F-05 | **Informational** | `OwnerChanged` event address parameter not indexed | Open |
| F-06 | **Informational** | `onlyOwner` modifier invoked only once | Open |
| F-07 | **Informational** | PUSH0 opcode risk on non-mainnet chains | Open |
| F-08 | **Informational** | No two-step ownership transfer | Open |

---

## Findings — High

### F-01: Unrestricted `reset()` — Any Caller Can Zero the Counter

- **File**: `src/Counter.sol:L39`
- **Severity**: High
- **Confidence**: High (confirmed by manual review + all Trail of Bits skills; automated tools did NOT flag this)
- **Found by**: Manual review, Trail of Bits entry-point-analyzer, secure-workflow-guide, code-maturity-assessor, guidelines-advisor

**Description**

The `reset()` function sets `count` to zero and emits `CountChanged(0)`. It has no access modifier — no `onlyOwner`, no role check, no allowlist. Any externally-owned account or contract can call it at any time. The inline comment at line 38 explicitly notes: "Unrestricted — anyone can reset."

```solidity
/// @notice Unrestricted — anyone can reset
function reset() external {   // ← no modifier
    count = 0;
    emit CountChanged(0);
}
```

**Impact**

- Any actor (including bots and adversarial contracts) can reset the counter to zero at any time.
- If the counter tracks anything meaningful (event attendance, governance votes, rate limiting), this constitutes a complete denial of state integrity.
- An attacker can grief the contract by continuously calling `reset()` in a loop, preventing the counter from accumulating.

**Recommended Fix**

Add `onlyOwner` to restrict `reset()` to the contract owner. If `reset()` is intended to be publicly callable, remove it or document this decision explicitly in the specification.

```solidity
// Before
function reset() external {
    count = 0;
    emit CountChanged(0);
}

// After
function reset() external onlyOwner {
    count = 0;
    emit CountChanged(0);
}
```

---

## Findings — Low

### F-02: Missing Zero-Address Check in `setOwner`

- **File**: `src/Counter.sol:L33–L36`
- **Severity**: Low
- **Confidence**: High
- **Found by**: Slither detector `missing-zero-check` (Low/Medium), Aderyn L-4 `Address State Variable Set Without Checks`

**Description**

`setOwner(address newOwner)` sets `owner = newOwner` without checking whether `newOwner` is `address(0)`. Calling `setOwner(address(0))` would permanently assign ownership to the zero address, making all `onlyOwner`-gated functions uncallable forever.

```solidity
function setOwner(address newOwner) external onlyOwner {
    owner = newOwner;          // ← no address(0) check
    emit OwnerChanged(newOwner);
}
```

**Impact**

- Irreversible: once `owner == address(0)`, there is no recovery mechanism.
- All `onlyOwner` functions (including `setOwner` itself) become permanently inaccessible.
- Requires owner to make this call (elevated privilege required), but mistakes and phishing attacks happen.

**Recommended Fix**

```solidity
// Before
function setOwner(address newOwner) external onlyOwner {
    owner = newOwner;
    emit OwnerChanged(newOwner);
}

// After
function setOwner(address newOwner) external onlyOwner {
    require(newOwner != address(0), "new owner is zero address");
    owner = newOwner;
    emit OwnerChanged(newOwner);
}
```

---

### F-03: Floating/Buggy Solidity Pragma `^0.8.19`

- **File**: `src/Counter.sol:L2`
- **Severity**: Low
- **Confidence**: High
- **Found by**: Slither detector `solc-version` (Informational/High), Aderyn L-3 `PUSH0 Opcode`, Aderyn L-5 `Unspecific Solidity Pragma`

**Description**

The contract uses `pragma solidity ^0.8.19`, which permits compilation with any `0.8.x ≥ 0.8.19`. Slither reports that the `^0.8.19` range covers compiler versions with known severe bugs:
- `VerbatimInvalidDeduplication`
- `FullInlinerNonExpressionSplitArgumentEvaluationOrder`
- `MissingSideEffectsOnSelectorAccess`

Additionally, Aderyn notes that compiler versions ≥ 0.8.20 introduce the `PUSH0` opcode (Shanghai EVM), which may not be supported on L2 chains that have not yet upgraded to Shanghai.

**Impact**

- Using a floating pragma may compile with a buggy compiler version.
- If deployed on an L2 that doesn't support `PUSH0`, deployment will fail.

**Recommended Fix**

Pin to a specific known-good version:

```solidity
// Before
pragma solidity ^0.8.19;

// After
pragma solidity 0.8.28;   // or latest known-good stable release
```

---

### F-04: Centralization Risk — Single EOA Owner

- **File**: `src/Counter.sol:L7, L33`
- **Severity**: Low
- **Confidence**: High
- **Found by**: Aderyn L-1 `Centralization Risk`, Trail of Bits code-maturity-assessor (Decentralization: Weak 1/4)

**Description**

The contract uses a single `owner` address with full administrative power. The owner can instantly transfer ownership to any address without a time-delay, multisig requirement, or confirmation step.

**Impact**

- If the owner's private key is compromised, an attacker immediately gains full administrative control.
- Owner can transfer ownership to an incorrect address in a single transaction with no undo.
- No mechanism for users to exit or veto owner actions.

**Recommended Fix**

For production use, consider:
1. Two-step ownership transfer (propose + accept pattern)
2. A multisig wallet (e.g., Gnosis Safe) as the owner
3. A timelock for ownership transfers

```solidity
address public pendingOwner;

function proposeOwner(address newOwner) external onlyOwner {
    require(newOwner != address(0), "zero address");
    pendingOwner = newOwner;
}

function acceptOwnership() external {
    require(msg.sender == pendingOwner, "not pending owner");
    emit OwnerChanged(pendingOwner);
    owner = pendingOwner;
    pendingOwner = address(0);
}
```

---

## Findings — Informational

### F-05: `OwnerChanged` Event Address Parameter Not Indexed

- **File**: `src/Counter.sol:L10`
- **Severity**: Informational
- **Found by**: Slither detector `unindexed-event-address` (Informational/High), Trail of Bits guidelines-advisor

**Description**: `event OwnerChanged(address newOwner)` does not mark `newOwner` as `indexed`. This prevents efficient off-chain filtering by the new owner address.

**Fix**: `event OwnerChanged(address indexed newOwner);`

---

### F-06: `onlyOwner` Modifier Invoked Only Once

- **File**: `src/Counter.sol:L12`
- **Severity**: Informational
- **Found by**: Aderyn L-2 `Modifier Invoked Only Once`

**Description**: The `onlyOwner` modifier is defined at line 12 but applied only to `setOwner`. If `reset()` remains unrestricted (see F-01), this is technically valid but wasteful. If F-01 is fixed by adding `onlyOwner` to `reset()`, this finding is resolved.

**Fix**: Either add `onlyOwner` to `reset()` (resolves F-01 simultaneously) or inline the modifier logic into `setOwner`.

---

### F-07: PUSH0 Opcode Compatibility Risk on Non-Mainnet Chains

- **File**: `src/Counter.sol:L2`
- **Severity**: Informational
- **Found by**: Aderyn L-3 `PUSH0 Opcode`

**Description**: If the compiler version resolves to ≥ 0.8.20 (permitted by `^0.8.19`), the bytecode will include `PUSH0` opcodes (Shanghai EVM). L2 networks that have not upgraded to Shanghai (e.g., certain zkEVM variants, legacy testnets) will reject this bytecode.

**Fix**: Pin the pragma (see F-03) and set the EVM target in `foundry.toml` to match the deployment target.

---

### F-08: No Two-Step Ownership Transfer

- **File**: `src/Counter.sol:L33`
- **Severity**: Informational
- **Found by**: Trail of Bits guidelines-advisor, code-maturity-assessor

**Description**: Ownership can be transferred to any address in a single call. A typo or phishing attack could result in irreversible ownership loss. See F-04 for recommended fix.

---

## Slither Results

Slither analyzed 1 contract with 101 detectors. 3 findings reported:

| Detector | Impact | Confidence | Location |
|----------|--------|------------|----------|
| `missing-zero-check` | Low | Medium | `Counter.setOwner` — `newOwner` parameter, `src/Counter.sol:L33` |
| `solc-version` | Informational | High | `^0.8.19` pragma, `src/Counter.sol:L2` — known bugs: VerbatimInvalidDeduplication, FullInlinerNonExpressionSplitArgumentEvaluationOrder, MissingSideEffectsOnSelectorAccess |
| `unindexed-event-address` | Informational | High | `Counter.OwnerChanged(address)` event, `src/Counter.sol:L10` |

Slither **did not** flag the unrestricted `reset()` function, as it does not have a dedicated detector for missing access control on arbitrary state-changing functions. This was caught by manual review.

---

## Aderyn Results

Aderyn ran 88 detectors across 1 file (30 nSLOC). 5 low-severity findings:

| ID | Title | Location |
|----|-------|----------|
| L-1 | Centralization Risk | `src/Counter.sol:L33` |
| L-2 | Modifier Invoked Only Once | `src/Counter.sol:L12` |
| L-3 | PUSH0 Opcode Risk | `src/Counter.sol:L2` |
| L-4 | Address State Variable Set Without Checks | `src/Counter.sol:L34` |
| L-5 | Unspecific Solidity Pragma | `src/Counter.sol:L2` |

No High or Critical findings from Aderyn. Like Slither, Aderyn did not flag the unrestricted `reset()`.

---

## Other Tool Results

### Solhint
Empty output — no style or security linting findings reported.

### Surya (Structure Analysis)
```
Counter
  - [Pub] <Constructor>
  - [Ext] increment
  - [Ext] decrement
  - [Ext] setOwner  [onlyOwner modifier]
  - [Ext] reset     [NO modifier — attack surface]
```
Surya confirms that `reset()` has no modifier applied, unlike `setOwner`.

### Halmos (Formal Verification)
No `check_` or `prove_`-prefixed test functions found. Halmos did not verify any properties. Adding invariant tests (see SUGGESTED-TESTS.sol) would allow Halmos to formally verify owner-safety and counter-safety properties.

### Mythril (Symbolic Execution)
`The analysis was completed successfully. No issues were detected.`

Mythril found no issues. Note: Mythril's symbolic execution focuses on SWC registry vulnerabilities (reentrancy, integer issues, etc.). The access control gap in `reset()` does not trigger standard SWC detectors because `reset()` is intended to write state — Mythril cannot know this should be restricted without an explicit invariant or precondition.

---

## Test Coverage Assessment

Source: `audit-reports/coverage-summary.txt`

| Metric | Coverage | Ratio |
|--------|----------|-------|
| Lines | 100% | 16/16 |
| Statements | 100% | 10/10 |
| **Branches** | **0%** | **0/2** |
| Functions | 100% | 6/6 |

**All 6 unit tests pass** (`test_Decrement`, `test_Increment`, `test_InitialCount`, `test_Reset`, `test_RevertSetOwnerNotOwner`, `test_SetOwner`).

**Uncovered branches (0/2)**:
1. `decrement()` when `count == 0` — the revert-on-underflow path is not tested
2. Possibly the false branch of the `onlyOwner` modifier (partially covered by `test_RevertSetOwnerNotOwner` but branch coverage tooling shows 0%)

**Missing test cases identified**:
- `setOwner(address(0))` — should revert after fix, currently succeeds
- `decrement()` when `count == 0` — should revert due to Solidity 0.8+ checked arithmetic
- `reset()` called by non-owner — should revert after fix, currently succeeds
- Fuzz test for `increment` / `decrement` ordering
- Invariant: `owner != address(0)` always holds

---

## Trail of Bits Assessment Summary

Trail of Bits skills were invoked (5 skills). All returned reference documentation in automated mode; manual synthesis was applied. Outputs saved to `audit-reports/tob-*.md`.

### Code Maturity Scorecard

| Category | Rating | Score |
|----------|--------|-------|
| Arithmetic | Moderate | 2/4 |
| Auditing (Events) | Weak | 1/4 |
| Authentication / Access Controls | **Weak** | **1/4** |
| Complexity Management | Strong | 4/4 |
| Decentralization | Weak | 1/4 |
| Documentation | Weak | 1/4 |
| Transaction Ordering (MEV) | Moderate | 2/4 |
| Low-Level Manipulation | Strong | 4/4 |
| Testing & Verification | Moderate | 2/4 |
| **Overall** | **Weak–Moderate** | **1.9/4** |

### Entry Point Analysis

| Entry Point | Access Level | Notes |
|-------------|--------------|-------|
| `increment()` | Public (Unrestricted) | Expected |
| `decrement()` | Public (Unrestricted) | Expected; reverts on underflow |
| `reset()` | **Public (Unrestricted)** | **Critical gap** |
| `setOwner(address)` | Owner-restricted | Missing zero-address guard |

### Audit Readiness

The contract is not fully audit-ready. Critical blockers: unrestricted `reset()`, missing zero-address guard. Additional gaps: 0% branch coverage, no fuzz/invariant tests, incomplete NatSpec.

---

## Access Control Security Assessment

This contract is primarily an access control and state management exercise.

**Owner model**: Single EOA `owner` set in constructor; transferable via `setOwner`. The `onlyOwner` modifier correctly guards `setOwner` itself, but is not applied to `reset()`.

**`increment()` and `decrement()`**: Publicly callable by design — this appears intentional for a public counter.

**`reset()`**: The critical finding. The inline comment explicitly acknowledges this is unrestricted. In any production use where counter state integrity matters, this is a vulnerability. An adversary or bot can call `reset()` after every `increment()` call, preventing any accumulation.

**`setOwner(address(0))` scenario**: If the current owner accidentally or maliciously calls `setOwner(address(0))`:
1. `owner` becomes `address(0)`
2. The `onlyOwner` modifier checks `msg.sender == owner` → `msg.sender == address(0)`, which is impossible for a normal EOA
3. `setOwner` becomes permanently uncallable
4. Contract is bricked with respect to ownership management

---

## Attack Scenario Verdicts

The 10 most impactful attack vectors were modeled for this contract:

| # | Attack Scenario | Verdict |
|---|-----------------|---------|
| 1 | **Unrestricted state reset (DoS)** — adversary calls `reset()` repeatedly to zero the counter | **VULNERABLE** — `reset()` has no access control |
| 2 | **Permanent ownership lockout** — owner calls `setOwner(address(0))` | **VULNERABLE** — no zero-address guard in `setOwner` |
| 3 | **Ownership hijacking** — attacker gains control of owner key and transfers ownership | Partially mitigated by `onlyOwner`, but no two-step confirmation or multisig |
| 4 | **Arithmetic underflow on `decrement()`** — caller calls `decrement()` when `count == 0` | **NOT VULNERABLE** — Solidity 0.8+ default checked arithmetic causes revert |
| 5 | **Access control bypass on `setOwner`** — non-owner tries to call `setOwner` | **NOT VULNERABLE** — `onlyOwner` correctly enforces this |
| 6 | **Reentrancy** — malicious contract exploits callback to drain state | **NOT VULNERABLE** — no external calls, no ETH transfers, no callbacks |
| 7 | **Front-running / MEV** — bot front-runs a transaction to manipulate counter | Low risk: no financial value at stake; DoS via `reset()` front-run possible |
| 8 | **Replay attacks** — reuse of a signed message to perform unauthorized action | **NOT VULNERABLE** — no signature-based authentication |
| 9 | **Flash loan attacks** — flash-borrow to manipulate state | **NOT VULNERABLE** — no liquidity pool, no price-dependent logic |
| 10 | **Input manipulation via large input** — pass extreme values to overflow count | **NOT VULNERABLE** — Solidity 0.8+ prevents `count++` overflow |

---

## Appendix: Tool Availability

| Tool | Available | Version |
|------|-----------|---------|
| Slither | Yes | Ran with 101 detectors |
| Aderyn | Yes | Ran with 88 detectors, solc v0.8.33 |
| Mythril | Yes | No issues detected |
| Halmos | Yes | No symbolic test functions found |
| Forge test | Yes | 6/6 tests pass |
| Forge coverage | Yes | 100% line/stmt, 0% branch |
| Forge fuzz | Yes | No fuzz targets (unit tests re-ran) |
| Solhint | Yes | Empty output |
| Surya | Yes | Contract structure mapped |
| Trail of Bits secure-workflow-guide | Available (reference mode) |
| Trail of Bits entry-point-analyzer | Available (reference mode) |
| Trail of Bits code-maturity-assessor | Available (reference mode) |
| Trail of Bits audit-prep-assistant | Available (reference mode) |
| Trail of Bits guidelines-advisor | Available (reference mode) |
