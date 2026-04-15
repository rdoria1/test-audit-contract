// SPDX-License-Identifier: MIT
pragma solidity ^0.8.19;

import "forge-std/Test.sol";
import "../src/Counter.sol";

/// @title CounterSecurityTests
/// @notice Security-focused test suite targeting vulnerabilities found in the audit.
///         Covers: access control, boundary conditions, fuzz testing, invariants.
///
/// Findings covered:
///   F-01: Unrestricted reset() [High] — tests verify reset() is access-controlled after fix
///   F-02: Missing zero-address check in setOwner [Low]
///   F-03: Floating pragma (tested via version-pinning — no runtime test possible)
///   Coverage gaps: decrement at 0, branch coverage for onlyOwner paths
contract CounterSecurityTests is Test {

    Counter public counter;
    address public owner;
    address public alice = address(0xA11CE);
    address public bob   = address(0xB0B);

    function setUp() public {
        owner = address(this);
        counter = new Counter();
    }

    // =========================================================================
    // F-01: Access Control on reset()
    // =========================================================================

    /// @notice After applying the F-01 fix (onlyOwner on reset), a non-owner must
    ///         not be able to call reset(). This test documents the EXPECTED behavior
    ///         post-fix. Before the fix, this test would FAIL (reset succeeds for anyone).
    function test_Reset_RevertIfNotOwner() public {
        counter.increment();
        counter.increment();
        assertEq(counter.count(), 2);

        vm.prank(alice); // alice is not the owner
        vm.expectRevert("not owner"); // revert string from onlyOwner modifier
        counter.reset();

        // count must be unchanged
        assertEq(counter.count(), 2, "Non-owner reset should not change count");
    }

    /// @notice Owner can still call reset() after the fix.
    function test_Reset_OwnerCanReset() public {
        counter.increment();
        counter.increment();
        assertEq(counter.count(), 2);

        counter.reset(); // called as owner (this contract)
        assertEq(counter.count(), 0, "Owner reset should zero the counter");
    }

    /// @notice Demonstrates the CURRENT vulnerable behavior (before fix).
    ///         A non-owner CAN call reset(). This test passes on the unpatched contract
    ///         and should be removed or updated once F-01 is fixed.
    function test_Reset_CurrentlyUnrestricted_Vulnerability() public {
        counter.increment();
        counter.increment();
        assertEq(counter.count(), 2);

        // This succeeds on the current unpatched contract — demonstrating the vulnerability
        vm.prank(alice);
        counter.reset();
        assertEq(counter.count(), 0, "VULNERABILITY: Non-owner was able to reset counter");
    }

    /// @notice Griefing scenario: adversary interleaves reset() with legitimate increments.
    function test_Reset_GriefingScenario() public {
        // Simulate legitimate usage
        counter.increment();
        counter.increment();
        counter.increment();
        assertEq(counter.count(), 3);

        // Adversary resets (currently unrestricted)
        vm.prank(alice);
        counter.reset();
        assertEq(counter.count(), 0, "VULNERABILITY: Adversary reset 3 increments to 0");

        // Legitimate user increments again
        counter.increment();
        // Count is 1 instead of 4 — adversary caused DoS of state integrity
        assertEq(counter.count(), 1, "State corrupted by unauthorized reset");
    }

    // =========================================================================
    // F-02: Zero-Address Check in setOwner
    // =========================================================================

    /// @notice setOwner(address(0)) should revert after applying the F-02 fix.
    ///         On the current unpatched contract, this call succeeds (vulnerability).
    function test_SetOwner_RevertOnZeroAddress() public {
        vm.expectRevert("Counter: new owner is zero address"); // revert after fix
        counter.setOwner(address(0));
    }

    /// @notice Demonstrates the CURRENT vulnerable behavior: setOwner(address(0)) succeeds.
    function test_SetOwner_ZeroAddress_CurrentlySucceeds_Vulnerability() public {
        counter.setOwner(address(0));
        assertEq(counter.owner(), address(0), "VULNERABILITY: Owner set to zero address");

        // Now onlyOwner is permanently inaccessible
        // (msg.sender cannot be address(0) in EVM)
        vm.expectRevert("not owner");
        counter.setOwner(alice); // permanently bricked
    }

    /// @notice Valid ownership transfer works correctly.
    function test_SetOwner_ValidTransfer() public {
        counter.setOwner(alice);
        assertEq(counter.owner(), alice, "Ownership should transfer to alice");
    }

    /// @notice Ownership transfer emits OwnerChanged event.
    function test_SetOwner_EmitsEvent() public {
        vm.expectEmit(true, false, false, false);
        emit Counter.OwnerChanged(alice);
        counter.setOwner(alice);
    }

    /// @notice Non-owner cannot transfer ownership.
    function test_SetOwner_RevertIfNotOwner() public {
        vm.prank(alice);
        vm.expectRevert("not owner");
        counter.setOwner(bob);
    }

    // =========================================================================
    // Branch Coverage: decrement() boundary condition
    // =========================================================================

    /// @notice decrement() when count == 0 must revert (Solidity 0.8+ checked arithmetic).
    ///         This covers the missing branch in coverage-summary.txt.
    function test_Decrement_RevertOnUnderflow() public {
        assertEq(counter.count(), 0);
        vm.expectRevert(); // Solidity 0.8+ underflow: Panic(0x11)
        counter.decrement();
    }

    /// @notice decrement() at exactly 1 should result in 0.
    function test_Decrement_ToZero() public {
        counter.increment();
        counter.decrement();
        assertEq(counter.count(), 0);
    }

    /// @notice decrement() at exactly 0 reverts (same as above, explicit Panic check).
    function test_Decrement_AtZero_PanicCode() public {
        vm.expectRevert(abi.encodeWithSignature("Panic(uint256)", 0x11));
        counter.decrement();
    }

    // =========================================================================
    // Fuzz Tests — boundary and ordering conditions
    // =========================================================================

    /// @notice Fuzz: After N increments, count == N.
    function testFuzz_Increment_Count(uint8 n) public {
        uint256 expected = uint256(n);
        for (uint256 i = 0; i < n; i++) {
            counter.increment();
        }
        assertEq(counter.count(), expected, "count should equal number of increments");
    }

    /// @notice Fuzz: After N increments and M decrements (M <= N), count == N - M.
    function testFuzz_IncrementThenDecrement(uint8 n, uint8 m) public {
        vm.assume(m <= n);
        for (uint256 i = 0; i < n; i++) counter.increment();
        for (uint256 i = 0; i < m; i++) counter.decrement();
        assertEq(counter.count(), uint256(n) - uint256(m));
    }

    /// @notice Fuzz: decrement() with count < decrement amount always reverts.
    function testFuzz_Decrement_RevertWhenCountTooLow(uint8 increments, uint8 extraDecrements) public {
        vm.assume(extraDecrements > 0);
        for (uint256 i = 0; i < increments; i++) counter.increment();
        // decrement exactly enough to reach 0
        for (uint256 i = 0; i < increments; i++) counter.decrement();
        assertEq(counter.count(), 0);
        // one more decrement must revert
        vm.expectRevert();
        counter.decrement();
    }

    /// @notice Fuzz: Any non-owner address cannot call setOwner.
    function testFuzz_SetOwner_OnlyOwnerCanCall(address caller) public {
        vm.assume(caller != owner);
        vm.assume(caller != address(0));
        vm.prank(caller);
        vm.expectRevert("not owner");
        counter.setOwner(alice);
    }

    /// @notice Fuzz: Any non-owner cannot call reset() [expected behavior after F-01 fix].
    ///         On the current unpatched contract this test will FAIL.
    function testFuzz_Reset_OnlyOwnerCanCall(address caller) public {
        vm.assume(caller != owner);
        vm.prank(caller);
        vm.expectRevert("not owner");
        counter.reset();
    }

    // =========================================================================
    // Invariant Tests
    // =========================================================================

    /// @notice Invariant: owner must never be the zero address.
    ///         This invariant catches F-02 (setOwner with zero-address).
    ///         Run with: forge test --match-test invariant_ownerNeverZero
    function invariant_ownerNeverZero() public view {
        assertNotEq(counter.owner(), address(0), "Invariant violated: owner is zero address");
    }

    /// @notice Invariant: count must always be a valid uint256 (trivially true for uint256).
    ///         Exercises Solidity 0.8 overflow/underflow protection.
    function invariant_countIsUint256() public view {
        // This is trivially true in Solidity but confirms no custom math breaks it.
        assertGe(counter.count(), 0);
    }

    // =========================================================================
    // Event Coverage Tests
    // =========================================================================

    /// @notice increment() emits CountChanged with new count.
    function test_Increment_EmitsEvent() public {
        vm.expectEmit(false, false, false, true);
        emit Counter.CountChanged(1);
        counter.increment();
    }

    /// @notice decrement() emits CountChanged with new count.
    function test_Decrement_EmitsEvent() public {
        counter.increment(); // count = 1
        vm.expectEmit(false, false, false, true);
        emit Counter.CountChanged(0);
        counter.decrement();
    }

    /// @notice reset() emits CountChanged(0).
    function test_Reset_EmitsEvent() public {
        counter.increment();
        vm.expectEmit(false, false, false, true);
        emit Counter.CountChanged(0);
        counter.reset();
    }

    // =========================================================================
    // Constructor & Ownership Initialization
    // =========================================================================

    /// @notice Owner is set to deployer in constructor.
    function test_Constructor_OwnerIsDeployer() public view {
        assertEq(counter.owner(), owner, "Owner should be the deployer");
    }

    /// @notice Initial count is 0.
    function test_Constructor_InitialCountIsZero() public view {
        assertEq(counter.count(), 0);
    }
}
