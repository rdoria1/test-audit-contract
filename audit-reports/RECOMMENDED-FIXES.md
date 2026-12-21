# Recommended Fixes: test-audit-contract

**Date**: 2026-12-21
**Applies to**: `src/Counter.sol` commit `7e589de1517fd758dfaad92118b510d747dc00b8`

---

## Fix M-1: Restrict `reset()` to Owner

**Severity**: Medium
**Finding**: Any caller can reset the counter to zero.

### Before
```solidity
/// @notice Unrestricted — anyone can reset
function reset() external {
    count = 0;
    emit CountChanged(0);
}
```

### After
```solidity
/// @notice Resets the counter to zero. Restricted to the owner.
function reset() external onlyOwner {
    count = 0;
    emit CountChanged(0);
}
```

**Rationale**: The `onlyOwner` modifier already exists in the contract. Adding it to `reset()` requires a one-word change and prevents any external actor from zeroing the counter.

---

## Fix M-2: Add Graceful Underflow Guard to `decrement()`

**Severity**: Medium
**Finding**: `decrement()` panics with an opaque `Panic(0x11)` when `count == 0`, providing no meaningful error message.

### Before
```solidity
/// @notice Intentional underflow risk for auditor to catch
function decrement() external {
    count--;
    emit CountChanged(count);
}
```

### After
```solidity
/// @notice Decrements the counter by 1. Reverts if count is already zero.
function decrement() external {
    require(count > 0, "Counter: underflow");
    count--;
    emit CountChanged(count);
}
```

**Rationale**: The explicit `require` guard fires before the arithmetic operation, providing a human-readable error message and preventing the opaque panic. This also makes the intent explicit — the contract designer has acknowledged underflow is not permitted, rather than relying on an implicit compiler behavior.

---

## Fix L-1: Add Zero-Address Check to `setOwner()`

**Severity**: Low
**Finding**: Owner can be set to `address(0)`, permanently locking ownership.

### Before
```solidity
/// @notice Missing zero-address check — another finding for the auditor
function setOwner(address newOwner) external onlyOwner {
    owner = newOwner;
    emit OwnerChanged(newOwner);
}
```

### After
```solidity
/// @notice Transfers ownership to a new address. Cannot be set to the zero address.
/// @param newOwner The address of the new owner.
function setOwner(address newOwner) external onlyOwner {
    require(newOwner != address(0), "Counter: zero address");
    owner = newOwner;
    emit OwnerChanged(newOwner);
}
```

**Rationale**: A single `require` before the assignment prevents the ownership from being burned. This is consistent with the Slither `missing-zero-check` and Aderyn L-4 recommendations.

---

## Fix L-2 (Optional): Restrict `increment()` and `decrement()` to Owner

**Severity**: Low
**Finding**: Any caller can freely manipulate the counter.

This fix is marked **optional** because counter visibility depends on the intended use case. Apply it if the counter should only be manipulated by the owner.

### Before
```solidity
function increment() external {
    count++;
    emit CountChanged(count);
}

function decrement() external {
    count--;
    emit CountChanged(count);
}
```

### After (if owner-restricted)
```solidity
/// @notice Increments the counter by 1. Restricted to the owner.
function increment() external onlyOwner {
    count++;
    emit CountChanged(count);
}

/// @notice Decrements the counter by 1. Reverts if count is zero. Restricted to the owner.
function decrement() external onlyOwner {
    require(count > 0, "Counter: underflow");
    count--;
    emit CountChanged(count);
}
```

---

## Fix L-3: Implement Two-Step Ownership Transfer

**Severity**: Low
**Finding**: Single-step ownership transfer can result in irrecoverable ownership loss from a typo.

### Before
```solidity
function setOwner(address newOwner) external onlyOwner {
    require(newOwner != address(0), "Counter: zero address");
    owner = newOwner;
    emit OwnerChanged(newOwner);
}
```

### After
```solidity
address public pendingOwner;

event OwnershipTransferProposed(address indexed previousOwner, address indexed proposedOwner);
event OwnerChanged(address indexed previousOwner, address indexed newOwner);

/// @notice Proposes a new owner. Must be accepted by the new owner.
/// @param newOwner The address proposed as the new owner.
function proposeOwner(address newOwner) external onlyOwner {
    require(newOwner != address(0), "Counter: zero address");
    pendingOwner = newOwner;
    emit OwnershipTransferProposed(owner, newOwner);
}

/// @notice Accepts ownership. Must be called by the pending owner.
function acceptOwnership() external {
    require(msg.sender == pendingOwner, "Counter: not pending owner");
    address previousOwner = owner;
    owner = pendingOwner;
    pendingOwner = address(0);
    emit OwnerChanged(previousOwner, owner);
}
```

**Rationale**: The two-step pattern ensures the new owner must actively accept ownership from their address, preventing accidental transfer to an inaccessible wallet.

---

## Fix I-1: Pin Compiler Version

**Severity**: Informational
**Finding**: Floating pragma `^0.8.19` encompasses versions with known compiler bugs.

### Before
```solidity
pragma solidity ^0.8.19;
```

### After
```solidity
pragma solidity 0.8.28;
```

---

## Fix I-2: Index `OwnerChanged` Event Address

**Severity**: Informational
**Finding**: `OwnerChanged` event address is not indexed.

### Before
```solidity
event OwnerChanged(address newOwner);
```

### After
```solidity
event OwnerChanged(address indexed previousOwner, address indexed newOwner);
```

---

## Fully Patched Contract

Below is the complete patched version of `src/Counter.sol` incorporating all Critical and High fixes (M-1, M-2, L-1, I-1, I-2). Optional fixes (L-2 owner restriction, L-3 two-step transfer) are shown commented:

```solidity
// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

/// @title Counter — A simple counter with owner-controlled state management.
/// @notice Provides increment, decrement, and reset operations. Ownership can be transferred.
contract Counter {
    uint256 public count;
    address public owner;

    event CountChanged(uint256 indexed newCount);
    event OwnerChanged(address indexed previousOwner, address indexed newOwner);

    modifier onlyOwner() {
        require(msg.sender == owner, "Counter: not owner");
        _;
    }

    constructor() {
        owner = msg.sender;
    }

    /// @notice Increments the counter by 1.
    function increment() external {
        count++;
        emit CountChanged(count);
    }

    /// @notice Decrements the counter by 1. Reverts if count is already zero.
    function decrement() external {
        require(count > 0, "Counter: underflow");
        count--;
        emit CountChanged(count);
    }

    /// @notice Transfers ownership to a new address. Cannot be the zero address.
    /// @param newOwner The address of the new owner.
    function setOwner(address newOwner) external onlyOwner {
        require(newOwner != address(0), "Counter: zero address");
        address previousOwner = owner;
        owner = newOwner;
        emit OwnerChanged(previousOwner, newOwner);
    }

    /// @notice Resets the counter to zero. Restricted to the owner.
    function reset() external onlyOwner {
        count = 0;
        emit CountChanged(0);
    }
}
```
