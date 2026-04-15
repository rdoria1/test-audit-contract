# Recommended Fixes — test-audit-contract

**Date**: 2026-04-15
**Applies to**: `src/Counter.sol` (commit `7e589de1517fd758dfaad92118b510d747dc00b8`)

---

## F-01 (High): Add Access Control to `reset()`

**Finding**: `reset()` is callable by any address with no restriction.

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
/// @notice Resets the counter to zero. Only callable by the owner.
function reset() external onlyOwner {
    count = 0;
    emit CountChanged(0);
}
```

**Why**: Prevents any adversary from resetting accumulated counter state. The `onlyOwner` modifier at `src/Counter.sol:L12` is already defined and simply needs to be applied here. This also resolves F-06 (modifier now used twice, no longer a one-use concern).

---

## F-02 (Low): Add Zero-Address Guard to `setOwner`

**Finding**: `setOwner(address(0))` permanently bricks the `onlyOwner` access control.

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
/// @notice Transfers ownership to a new address. Cannot transfer to the zero address.
/// @param newOwner The address of the new owner. Must be non-zero.
function setOwner(address newOwner) external onlyOwner {
    require(newOwner != address(0), "Counter: new owner is zero address");
    owner = newOwner;
    emit OwnerChanged(newOwner);
}
```

**Why**: Prevents irreversible ownership lockout. Slither detector `missing-zero-check` and Aderyn L-4 both flagged this.

---

## F-03 (Low): Pin Solidity Version

**Finding**: `^0.8.19` is a floating pragma covering compiler versions with known bugs, and may produce `PUSH0`-containing bytecode incompatible with some L2 chains.

### Before

```solidity
pragma solidity ^0.8.19;
```

### After

```solidity
pragma solidity 0.8.28;
```

**Why**: Pinning to a specific version ensures deterministic compilation and avoids known compiler bugs. Choose a version that has been vetted for your target deployment chain. Update `foundry.toml` accordingly:

```toml
# foundry.toml
[profile.default]
solc_version = "0.8.28"
evm_version = "cancun"   # or "paris" for chains without PUSH0
```

---

## F-04 / F-08 (Low / Informational): Two-Step Ownership Transfer (Optional, Recommended for Production)

**Finding**: Ownership transfer is immediate and irreversible.

### Before

```solidity
function setOwner(address newOwner) external onlyOwner {
    require(newOwner != address(0), "Counter: new owner is zero address");
    owner = newOwner;
    emit OwnerChanged(newOwner);
}
```

### After (Two-Step Pattern)

```solidity
address public pendingOwner;
event OwnershipTransferProposed(address indexed currentOwner, address indexed proposedOwner);

/// @notice Proposes a new owner. The proposed owner must call acceptOwnership to complete the transfer.
/// @param newOwner The address to propose as the new owner.
function proposeOwner(address newOwner) external onlyOwner {
    require(newOwner != address(0), "Counter: new owner is zero address");
    require(newOwner != owner, "Counter: already owner");
    pendingOwner = newOwner;
    emit OwnershipTransferProposed(owner, newOwner);
}

/// @notice Completes the ownership transfer. Must be called by the pending owner.
function acceptOwnership() external {
    require(msg.sender == pendingOwner, "Counter: not pending owner");
    address oldOwner = owner;
    owner = pendingOwner;
    pendingOwner = address(0);
    emit OwnerChanged(owner);
}
```

**Why**: Prevents accidental transfers to wrong addresses. The new owner must actively accept, proving they control the account. This also makes phishing attacks significantly harder.

---

## F-05 (Informational): Index `OwnerChanged` Event Address

**Finding**: `OwnerChanged(address newOwner)` has an unindexed address parameter.

### Before

```solidity
event OwnerChanged(address newOwner);
```

### After

```solidity
event OwnerChanged(address indexed newOwner);
```

**Why**: Indexed parameters allow off-chain listeners and block explorers to efficiently filter events by the new owner address. Slither detector `unindexed-event-address` flagged this.

---

## Complete Fixed Contract

The following is the fully patched `src/Counter.sol` incorporating all critical and low fixes (F-01 through F-03, F-05):

```solidity
// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

/// @title Counter - A minimal audited counter contract
/// @notice Tracks a count value. Only the owner can reset or transfer ownership.
contract Counter {
    uint256 public count;
    address public owner;

    event CountChanged(uint256 indexed newCount);
    event OwnerChanged(address indexed newOwner);

    modifier onlyOwner() {
        require(msg.sender == owner, "Counter: not owner");
        _;
    }

    constructor() {
        owner = msg.sender;
        emit OwnerChanged(msg.sender);
    }

    /// @notice Increments the counter by 1.
    function increment() external {
        count++;
        emit CountChanged(count);
    }

    /// @notice Decrements the counter by 1. Reverts if count is 0.
    function decrement() external {
        count--;   // reverts on underflow via Solidity 0.8 checked arithmetic
        emit CountChanged(count);
    }

    /// @notice Transfers ownership to a new address. Only callable by the current owner.
    /// @param newOwner The new owner address. Must be non-zero.
    function setOwner(address newOwner) external onlyOwner {
        require(newOwner != address(0), "Counter: new owner is zero address");
        owner = newOwner;
        emit OwnerChanged(newOwner);
    }

    /// @notice Resets the counter to zero. Only callable by the owner.
    function reset() external onlyOwner {
        count = 0;
        emit CountChanged(0);
    }
}
```
