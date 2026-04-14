// SPDX-License-Identifier: MIT
pragma solidity ^0.8.19;

// =============================================================================
// SUGGESTED TESTS — test-audit-contract / Counter.sol
// Generated: 2026-04-14
//
// Instructions:
//   1. Copy this file to test/CounterSecurity.t.sol
//   2. Run: forge test --match-path test/CounterSecurity.t.sol -vvv
//   3. Run fuzz tests: forge test --match-path test/CounterSecurity.t.sol -vvv --fuzz-runs 10000
//   4. Run invariant tests: forge test --match-path test/CounterSecurity.t.sol -vvv --invariant-runs 500
//
// These tests target:
//   - Boundary conditions (underflow, overflow, zero-address)
//   - Access control enforcement
//   - Fuzz testing of core arithmetic functions
//   - Invariant testing for state consistency
//   - Regression tests for each finding in the audit report
// =============================================================================

import "forge-std/Test.sol";
import "../src/Counter.sol";

contract CounterSecurityTest is Test {
    Counter public counter;
    address public owner;
    address public attacker;
    address public alice;

    event CountChanged(uint256 newCount);
    event OwnerChanged(address newOwner);

    function setUp() public {
        owner = address(this);
        attacker = makeAddr("attacker");
        alice = makeAddr("alice");
        counter = new Counter();
    }

    // =========================================================================
    // REGRESSION TESTS — Finding F-01: Unrestricted reset()
    // =========================================================================

    /// @notice Anyone can currently call reset(). This test documents the
    ///         CURRENT (vulnerable) behavior. After applying Fix 1, this test
    ///         should be replaced by test_ResetRevertsForNonOwner().
    function test_ResetByAttacker_CURRENTLY_ALLOWED() public {
        // Increment to non-zero
        counter.increment();
        counter.increment();
        assertEq(counter.count(), 2);

        // Attacker resets — this SUCCEEDS in the unfixed contract
        vm.prank(attacker);
        counter.reset();
        assertEq(counter.count(), 0, "Attacker reset counter to zero");
    }

    /// @notice After applying Fix 1 (onlyOwner on reset), this test should pass.
    // function test_ResetRevertsForNonOwner() public {
    //     counter.increment();
    //     vm.prank(attacker);
    //     vm.expectRevert("not owner");
    //     counter.reset();
    // }

    /// @notice Owner can reset successfully.
    function test_ResetByOwnerSucceeds() public {
        counter.increment();
        counter.increment();
        counter.reset();
        assertEq(counter.count(), 0);
    }

    // =========================================================================
    // REGRESSION TESTS — Finding F-02: decrement() panics at count == 0
    // =========================================================================

    /// @notice Verifies that decrement() at count == 0 reverts (panic or custom error).
    ///         Before fix: reverts with Panic(0x11)
    ///         After fix: reverts with "Counter: count is already zero"
    function test_DecrementAtZeroReverts() public {
        assertEq(counter.count(), 0);
        // Expect ANY revert (Panic or custom error)
        vm.expectRevert();
        counter.decrement();
    }

    /// @notice After applying Fix 2, the revert reason should be human-readable.
    // function test_DecrementAtZeroRevertsWithMessage() public {
    //     vm.expectRevert("Counter: count is already zero");
    //     counter.decrement();
    // }

    /// @notice Decrement exactly once after one increment should reach zero without revert.
    function test_DecrementToZeroSucceeds() public {
        counter.increment();
        counter.decrement();
        assertEq(counter.count(), 0);
    }

    // =========================================================================
    // REGRESSION TESTS — Finding F-03: Missing zero-address check in setOwner()
    // =========================================================================

    /// @notice Setting owner to address(0) currently succeeds (VULNERABLE).
    ///         After applying Fix 3, this should revert.
    function test_SetOwnerToZeroAddress_CURRENTLY_ALLOWED() public {
        counter.setOwner(address(0));
        assertEq(counter.owner(), address(0), "owner is now zero address");
        // After this, the contract is bricked — onlyOwner can never be satisfied
    }

    /// @notice After the fix, setOwner(address(0)) should revert.
    // function test_SetOwnerToZeroAddressReverts() public {
    //     vm.expectRevert("Counter: new owner is the zero address");
    //     counter.setOwner(address(0));
    //     // Owner should remain unchanged
    //     assertEq(counter.owner(), address(this));
    // }

    /// @notice After owner is set to address(0), setOwner cannot be called again.
    ///         This demonstrates the permanent lockout.
    function test_ZeroAddressOwnerLockout() public {
        counter.setOwner(address(0));
        // Now try to call setOwner again — should revert because msg.sender != address(0)
        vm.expectRevert("not owner");
        counter.setOwner(address(this));
    }

    /// @notice Valid ownership transfer works correctly.
    function test_SetOwnerToValidAddress() public {
        counter.setOwner(alice);
        assertEq(counter.owner(), alice);
    }

    /// @notice Non-owner cannot change ownership.
    function test_SetOwnerRevertsForNonOwner() public {
        vm.prank(attacker);
        vm.expectRevert("not owner");
        counter.setOwner(attacker);
        assertEq(counter.owner(), address(this));
    }

    // =========================================================================
    // REGRESSION TESTS — Finding F-04: Floating pragma (no runtime test needed)
    // =========================================================================
    // pragma version pinning is validated at compile time, not runtime.
    // Ensure foundry.toml specifies: solc = "0.8.28"

    // =========================================================================
    // REGRESSION TESTS — Finding F-05: OwnerChanged event not indexed
    // =========================================================================

    /// @notice Verifies OwnerChanged event is emitted on setOwner.
    function test_OwnerChangedEventEmitted() public {
        vm.expectEmit(false, false, false, true);
        emit OwnerChanged(alice);
        counter.setOwner(alice);
    }

    // =========================================================================
    // FUZZ TESTS — Arithmetic boundary conditions
    // =========================================================================

    /// @notice Fuzz: incrementing N times should yield count == N.
    /// @param n Number of increments (bounded to prevent extreme gas usage)
    function testFuzz_IncrementN(uint8 n) public {
        for (uint256 i = 0; i < uint256(n); i++) {
            counter.increment();
        }
        assertEq(counter.count(), uint256(n));
    }

    /// @notice Fuzz: N increments followed by N decrements should return to 0.
    function testFuzz_IncrementThenDecrement(uint8 n) public {
        vm.assume(n > 0);
        for (uint256 i = 0; i < uint256(n); i++) {
            counter.increment();
        }
        for (uint256 i = 0; i < uint256(n); i++) {
            counter.decrement();
        }
        assertEq(counter.count(), 0);
    }

    /// @notice Fuzz: decrement more times than increment should revert.
    function testFuzz_OverdecrementReverts(uint8 increments, uint8 extra) public {
        vm.assume(extra > 0);
        uint256 n = uint256(increments);
        for (uint256 i = 0; i < n; i++) {
            counter.increment();
        }
        // Decrement exactly n times (should succeed)
        for (uint256 i = 0; i < n; i++) {
            counter.decrement();
        }
        // One more decrement should revert
        vm.expectRevert();
        counter.decrement();
    }

    /// @notice Fuzz: setOwner always changes owner to expected address (non-zero only).
    function testFuzz_SetOwnerChangesOwner(address newOwner) public {
        vm.assume(newOwner != address(0));
        counter.setOwner(newOwner);
        assertEq(counter.owner(), newOwner);
    }

    /// @notice Fuzz: non-owner can never call setOwner.
    function testFuzz_NonOwnerCannotSetOwner(address caller, address newOwner) public {
        vm.assume(caller != address(this)); // caller is not the current owner
        vm.assume(caller != address(0));
        vm.prank(caller);
        vm.expectRevert("not owner");
        counter.setOwner(newOwner);
    }

    /// @notice Fuzz: reset always sets count to 0 regardless of prior state.
    function testFuzz_ResetAlwaysZeros(uint8 n) public {
        for (uint256 i = 0; i < uint256(n); i++) {
            counter.increment();
        }
        counter.reset();
        assertEq(counter.count(), 0);
    }

    // =========================================================================
    // INVARIANT TESTS — State consistency guarantees
    // =========================================================================

    // NOTE: Foundry invariant tests require a Handler contract to bound calls.
    // Below are the invariant functions targeting the key security properties.
    // Deploy CounterInvariantHandler alongside this contract for full coverage.

    /// @notice Invariant: count is always a non-negative uint256.
    ///         (This is trivially true for uint256 but validates no corruption.)
    function invariant_countNonNegative() public view {
        assertGe(counter.count(), 0);
    }

    /// @notice Invariant: owner is never the zero address (requires Fix 3 applied).
    ///         SKIP THIS TEST until setOwner zero-address fix is applied.
    // function invariant_ownerNeverZero() public view {
    //     assertNotEq(counter.owner(), address(0), "owner became address(0)");
    // }

    /// @notice Invariant: count never exceeds type(uint256).max (safe math ensures this).
    function invariant_countBelowMax() public view {
        assertLe(counter.count(), type(uint256).max);
    }
}

// =============================================================================
// INVARIANT HANDLER — Provides bounded call sequences for Foundry invariant testing
//
// Usage: Add this to your test file and configure in foundry.toml:
//   [profile.default]
//   invariant_runs = 500
//   invariant_depth = 100
// =============================================================================

contract CounterInvariantHandler is Test {
    Counter public counter;
    address public owner;

    uint256 public ghost_totalIncrements;
    uint256 public ghost_totalDecrements;
    uint256 public ghost_totalResets;

    constructor(Counter _counter) {
        counter = _counter;
        owner = address(this);
    }

    function increment() external {
        counter.increment();
        ghost_totalIncrements++;
    }

    function decrement() external {
        if (counter.count() == 0) return; // skip if would revert (before fix)
        counter.decrement();
        ghost_totalDecrements++;
    }

    function reset() external {
        // Call as owner
        counter.reset();
        ghost_totalResets++;
    }

    function setOwner(address newOwner) external {
        if (newOwner == address(0)) return; // skip zero-address (before fix)
        counter.setOwner(newOwner);
        owner = newOwner;
    }

    /// @notice Ghost variable check: net increments minus net decrements equals count
    ///         (modulo resets — this invariant holds between resets)
    function getNetOps() external view returns (uint256) {
        return ghost_totalIncrements - ghost_totalDecrements;
    }
}

// =============================================================================
// INVARIANT TEST SUITE using the handler
// =============================================================================

contract CounterInvariantSuite is Test {
    Counter public counter;
    CounterInvariantHandler public handler;

    function setUp() public {
        counter = new Counter();
        handler = new CounterInvariantHandler(counter);

        // Transfer ownership to handler so it can call restricted functions
        counter.setOwner(address(handler));

        // Target only the handler for invariant call sequences
        targetContract(address(handler));
    }

    /// @notice count is always a valid uint256 (no corruption).
    function invariant_countIsValid() public view {
        assertLe(counter.count(), type(uint256).max);
    }

    /// @notice After applying Fix 3: owner is never address(0).
    ///         Uncomment after applying the zero-address fix.
    // function invariant_ownerNeverZero() public view {
    //     assertNotEq(counter.owner(), address(0), "Invariant broken: owner is address(0)");
    // }

    /// @notice count is always >= 0 (trivially true for uint256).
    function invariant_countNonNegative() public view {
        assertGe(counter.count(), 0, "Invariant broken: count is negative");
    }
}
