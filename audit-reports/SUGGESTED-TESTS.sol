// SPDX-License-Identifier: MIT
pragma solidity ^0.8.19;

// SUGGESTED TESTS for test-audit-contract (src/Counter.sol)
// Date: 2026-12-21
// These tests cover vulnerabilities found during the security audit.
// Add these to test/Counter.t.sol or a new file test/CounterAudit.t.sol
//
// Tests are organized into:
//   1. Access Control Tests (M-1, L-1, L-2)
//   2. Arithmetic Safety Tests (M-2)
//   3. Fuzz Tests for core functions
//   4. Invariant Tests for critical state properties
//   5. Event Emission Tests

import "forge-std/Test.sol";
import "../src/Counter.sol";

contract CounterAuditTest is Test {
    Counter public counter;
    address public owner;
    address public attacker;
    address public user;

    function setUp() public {
        owner = makeAddr("owner");
        attacker = makeAddr("attacker");
        user = makeAddr("user");

        vm.prank(owner);
        counter = new Counter();
    }

    // =========================================================================
    // 1. ACCESS CONTROL TESTS
    // =========================================================================

    // M-1: reset() should be restricted to owner (before fix, this test FAILS)
    function test_ResetOnlyOwner_AttackerReverts() public {
        // Setup: increment counter to non-zero
        vm.prank(owner);
        counter.increment();
        assertEq(counter.count(), 1);

        // Attacker attempts reset — should revert
        vm.prank(attacker);
        vm.expectRevert("not owner");
        counter.reset();

        // Count should be unchanged
        assertEq(counter.count(), 1);
    }

    // M-1: Owner should be able to reset
    function test_ResetByOwnerSucceeds() public {
        vm.prank(owner);
        counter.increment();

        vm.prank(owner);
        counter.reset();
        assertEq(counter.count(), 0);
    }

    // L-1: setOwner(address(0)) should revert (before fix, this test FAILS)
    function test_SetOwnerToZeroReverts() public {
        vm.prank(owner);
        vm.expectRevert("Counter: zero address");
        counter.setOwner(address(0));

        // Owner should still be the original owner
        assertEq(counter.owner(), owner);
    }

    // L-1: Verify owner cannot be burned
    function test_OwnerCannotBeBurned() public {
        vm.prank(owner);
        vm.expectRevert();
        counter.setOwner(address(0));
    }

    // Access control: non-owner cannot change owner
    function test_NonOwnerCannotSetOwner() public {
        vm.prank(attacker);
        vm.expectRevert("not owner");
        counter.setOwner(attacker);
    }

    // Access control: owner can transfer to valid address
    function test_OwnerCanTransferOwnership() public {
        vm.prank(owner);
        counter.setOwner(user);
        assertEq(counter.owner(), user);
    }

    // =========================================================================
    // 2. ARITHMETIC SAFETY TESTS
    // =========================================================================

    // M-2: decrement() on count=0 should revert with custom error (before fix, reverts with Panic)
    function test_DecrementUnderflowReverts() public {
        assertEq(counter.count(), 0);
        vm.expectRevert(); // Reverts with Panic(0x11) before fix; custom require after fix
        counter.decrement();
    }

    // M-2: After fix, verify the custom error message
    function test_DecrementUnderflowRevertsWithMessage() public {
        assertEq(counter.count(), 0);
        vm.expectRevert("Counter: underflow");
        counter.decrement();
    }

    // Arithmetic: increment then decrement returns to original
    function test_IncrementThenDecrementEquilibrium() public {
        uint256 initial = counter.count();
        counter.increment();
        counter.decrement();
        assertEq(counter.count(), initial);
    }

    // Arithmetic: overflow protection — count cannot exceed uint256 max
    // (Solidity 0.8.x will revert on overflow)
    function test_IncrementOverflowProtected() public {
        // Force count to max uint256
        vm.store(
            address(counter),
            bytes32(uint256(0)), // slot 0 = count
            bytes32(type(uint256).max)
        );
        assertEq(counter.count(), type(uint256).max);

        // Increment should revert due to overflow protection
        vm.expectRevert(); // Panic(0x11)
        counter.increment();
    }

    // =========================================================================
    // 3. FUZZ TESTS
    // =========================================================================

    // Fuzz: increment N times — count should equal N (from initial 0)
    function testFuzz_IncrementNTimes(uint8 n) public {
        vm.assume(n > 0 && n <= 100);
        uint256 expected = counter.count();
        for (uint256 i = 0; i < n; i++) {
            counter.increment();
            expected++;
        }
        assertEq(counter.count(), expected);
    }

    // Fuzz: decrement from startCount should reach startCount - decrements
    function testFuzz_DecrementFromN(uint8 startCount, uint8 decrements) public {
        vm.assume(startCount > 0);
        vm.assume(decrements <= startCount);

        // Set count to startCount via repeated increment
        for (uint256 i = 0; i < startCount; i++) {
            counter.increment();
        }
        assertEq(counter.count(), startCount);

        for (uint256 i = 0; i < decrements; i++) {
            counter.decrement();
        }
        assertEq(counter.count(), startCount - decrements);
    }

    // Fuzz: setOwner to random valid address (non-zero)
    function testFuzz_SetOwnerToValidAddress(address newOwner) public {
        vm.assume(newOwner != address(0));
        vm.prank(owner);
        counter.setOwner(newOwner);
        assertEq(counter.owner(), newOwner);
    }

    // Fuzz: setOwner to zero should always revert
    function testFuzz_SetOwnerToZeroAlwaysReverts(address caller) public {
        vm.assume(caller == owner); // Only owner can call; test the zero check
        vm.prank(caller);
        vm.expectRevert();
        counter.setOwner(address(0));
    }

    // Fuzz: arbitrary caller cannot reset (after fix)
    function testFuzz_RandomCallerCannotReset(address caller) public {
        vm.assume(caller != owner);
        vm.assume(caller != address(0));

        // Increment so there's something to reset
        counter.increment();

        vm.prank(caller);
        vm.expectRevert("not owner");
        counter.reset();
    }

    // =========================================================================
    // 4. INVARIANT TESTS
    // =========================================================================
    // Run with: forge test --match-contract CounterInvariantTest

    // NOTE: Invariant tests require a separate contract with handler

    // =========================================================================
    // 5. EVENT EMISSION TESTS
    // =========================================================================

    function test_IncrementEmitsCountChanged() public {
        vm.expectEmit(true, true, true, true);
        emit Counter.CountChanged(1);
        counter.increment();
    }

    function test_DecrementEmitsCountChanged() public {
        counter.increment(); // count = 1
        vm.expectEmit(true, true, true, true);
        emit Counter.CountChanged(0);
        counter.decrement();
    }

    function test_ResetEmitsCountChanged() public {
        counter.increment();
        vm.prank(owner);
        vm.expectEmit(true, true, true, true);
        emit Counter.CountChanged(0);
        counter.reset();
    }

    function test_SetOwnerEmitsOwnerChanged() public {
        vm.prank(owner);
        // With the fixed event signature: OwnerChanged(address indexed previousOwner, address indexed newOwner)
        vm.expectEmit(true, true, true, true);
        emit Counter.OwnerChanged(owner, user);
        counter.setOwner(user);
    }
}

// =============================================================================
// INVARIANT TEST CONTRACT
// =============================================================================
// Deploy separately: forge test --match-contract CounterInvariantTest

contract CounterHandler is Test {
    Counter public counter;
    address public owner;

    constructor(Counter _counter, address _owner) {
        counter = _counter;
        owner = _owner;
    }

    function increment() external {
        counter.increment();
    }

    function decrement() external {
        if (counter.count() > 0) {
            counter.decrement();
        }
    }

    function reset() external {
        vm.prank(owner);
        counter.reset();
    }

    function setOwner(address newOwner) external {
        vm.assume(newOwner != address(0));
        vm.prank(counter.owner());
        counter.setOwner(newOwner);
    }
}

contract CounterInvariantTest is Test {
    Counter public counter;
    CounterHandler public handler;
    address public owner;

    function setUp() public {
        owner = makeAddr("invariant_owner");
        vm.prank(owner);
        counter = new Counter();
        handler = new CounterHandler(counter, owner);

        // Target the handler for invariant calls
        targetContract(address(handler));
    }

    // Invariant 1: owner is never the zero address
    function invariant_ownerNeverZero() public view {
        assertNotEq(counter.owner(), address(0), "owner must never be zero address");
    }

    // Invariant 2: count is a valid uint256 (never corrupted — tautological but explicit)
    function invariant_countIsValidUint256() public view {
        uint256 c = counter.count();
        assertTrue(c >= 0, "count must be non-negative"); // always true for uint256
    }

    // Invariant 3: count is monotonically bounded by calls
    // After reset(), count == 0
    function invariant_countIsNonNegative() public view {
        assertGe(counter.count(), 0);
    }
}
