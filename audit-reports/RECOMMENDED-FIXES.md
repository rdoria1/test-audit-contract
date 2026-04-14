# Recommended Fixes — test-audit-contract

*Solidity patches (before/after) for all Medium and Low findings*
*Generated: 2026-04-14*

---

## Fix 1 — F-01 (Medium): Add Access Control to `reset()`

**Finding**: `reset()` is completely unrestricted; any caller can zero the counter.

**Before** (`src/Counter.sol:L38-42`):
```solidity
/// @notice Unrestricted — anyone can reset
function reset() external {
    count = 0;
    emit CountChanged(0);
}
```

**After**:
```solidity
/// @notice Resets the counter to zero. Only callable by the owner.
function reset() external onlyOwner {
    count = 0;
    emit CountChanged(0);
}
```

**Rationale**: Applying the existing `onlyOwner` modifier prevents unauthorized actors from wiping accumulated state. This requires only one word change. If open access is genuinely intended (e.g., for a public reset mechanism), document it explicitly in a specification and add a test that asserts the permissionless behavior.

---

## Fix 2 — F-02 (Medium): Add Guard to `decrement()` for User-Friendly Error

**Finding**: `decrement()` panics with opaque error code `Panic(0x11)` when `count == 0`.

**Before** (`src/Counter.sol:L26-30`):
```solidity
/// @notice Intentional underflow risk for auditor to catch
function decrement() external {
    count--;
    emit CountChanged(count);
}
```

**After**:
```solidity
/// @notice Decrements the counter by 1. Reverts if count is already zero.
function decrement() external {
    require(count > 0, "Counter: count is already zero");
    count--;
    emit CountChanged(count);
}
```

**Rationale**: The Solidity 0.8.x safe math will revert on underflow anyway, but with an unhelpful `Panic(0x11)`. An explicit `require` provides a human-readable error message and makes the boundary condition clear. It also ensures any integrating contracts can catch and handle the specific error reason.

---

## Fix 3 — F-03 (Low): Add Zero-Address Check to `setOwner()`

**Finding**: `setOwner(address(0))` permanently bricks the contract by making `onlyOwner` unsatisfiable.

**Before** (`src/Counter.sol:L32-36`):
```solidity
/// @notice Missing zero-address check — another finding for the auditor
function setOwner(address newOwner) external onlyOwner {
    owner = newOwner;
    emit OwnerChanged(newOwner);
}
```

**After**:
```solidity
/// @notice Transfers ownership to a new address. Reverts if newOwner is the zero address.
/// @param newOwner The address of the new owner. Must not be address(0).
function setOwner(address newOwner) external onlyOwner {
    require(newOwner != address(0), "Counter: new owner is the zero address");
    emit OwnerChanged(owner, newOwner);
    owner = newOwner;
}
```

**Notes**:
- The `emit` is moved before the state update so that `owner` still holds the old value when the event is emitted, allowing the old owner address to be captured in the event.
- The event signature is updated (see Fix 5 below).

---

## Fix 4 — F-04 (Low): Pin Solidity Version

**Finding**: Floating pragma `^0.8.19` allows compilation with compiler versions containing known bugs.

**Before** (`src/Counter.sol:L2`):
```solidity
pragma solidity ^0.8.19;
```

**After**:
```solidity
pragma solidity 0.8.28;
```

**Rationale**: `0.8.28` is a stable release with fewer known bugs than `0.8.19`. Pinning ensures consistent compilation across environments and prevents accidental use of a buggy compiler. Update the `foundry.toml` `solc` field to match:

```toml
# foundry.toml
[profile.default]
solc = "0.8.28"
```

---

## Fix 5 — F-05 & F-07 (Low): Add Indexed Parameters and Old Owner to `OwnerChanged` Event

**Finding**: `OwnerChanged` lacks indexed parameters and does not capture the previous owner.

**Before** (`src/Counter.sol:L10`):
```solidity
event OwnerChanged(address newOwner);
```

**After**:
```solidity
event OwnerChanged(address indexed oldOwner, address indexed newOwner);
```

**And update the emit site** (in `setOwner`, shown in full fixed form):
```solidity
function setOwner(address newOwner) external onlyOwner {
    require(newOwner != address(0), "Counter: new owner is the zero address");
    emit OwnerChanged(owner, newOwner);  // old owner captured before update
    owner = newOwner;
}
```

**Rationale**: Indexed parameters allow efficient off-chain filtering. Including the old owner enables full ownership history reconstruction from logs without needing to correlate multiple events.

---

## Complete Fixed Contract

The following is the fully patched `src/Counter.sol` incorporating all fixes above:

```solidity
// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

/// @title Counter - A minimal on-chain counter with owner-controlled administration
/// @notice Provides increment, decrement, and reset operations with event emission.
/// @dev Owner is set to msg.sender at deployment. Use setOwner to transfer ownership.
contract Counter {
    uint256 public count;
    address public owner;

    event CountChanged(uint256 newCount);
    event OwnerChanged(address indexed oldOwner, address indexed newOwner);

    /// @dev Reverts if the caller is not the current owner.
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
        require(count > 0, "Counter: count is already zero");
        count--;
        emit CountChanged(count);
    }

    /// @notice Transfers ownership to a new address.
    /// @param newOwner The address of the new owner. Must not be address(0).
    function setOwner(address newOwner) external onlyOwner {
        require(newOwner != address(0), "Counter: new owner is the zero address");
        emit OwnerChanged(owner, newOwner);
        owner = newOwner;
    }

    /// @notice Resets the counter to zero. Only callable by the owner.
    function reset() external onlyOwner {
        count = 0;
        emit CountChanged(0);
    }
}
```

---

## Optional Improvement: Two-Step Ownership Transfer

For production deployments, consider implementing the two-step ownership transfer pattern (as in OpenZeppelin's `Ownable2Step`) to prevent accidental ownership loss:

```solidity
address public pendingOwner;

event OwnershipTransferStarted(address indexed previousOwner, address indexed newOwner);

/// @notice Initiates ownership transfer. New owner must call acceptOwnership().
function transferOwnership(address newOwner) external onlyOwner {
    require(newOwner != address(0), "Counter: zero address");
    pendingOwner = newOwner;
    emit OwnershipTransferStarted(owner, newOwner);
}

/// @notice Completes ownership transfer. Must be called by pendingOwner.
function acceptOwnership() external {
    require(msg.sender == pendingOwner, "Counter: caller is not pending owner");
    emit OwnerChanged(owner, pendingOwner);
    owner = pendingOwner;
    pendingOwner = address(0);
}
```
