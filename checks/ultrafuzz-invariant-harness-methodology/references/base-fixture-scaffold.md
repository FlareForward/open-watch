# Base Fixture Scaffold

Illustrative Solidity pattern for a shared fixture that both Echidna and Medusa inherit. Adapt names and interfaces to the target repo.

```solidity
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import "forge-std/Test.sol";

interface ITargetVault {
    function deposit(uint256 assets, address receiver) external returns (uint256 shares);
    function withdraw(uint256 assets, address receiver, address owner) external returns (uint256 shares);
    function totalAssets() external view returns (uint256);
    function totalSupply() external view returns (uint256);
    function balanceOf(address account) external view returns (uint256);
}

contract MockToken {
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;

    function mint(address to, uint256 amount) external {
        balanceOf[to] += amount;
    }

    function approve(address spender, uint256 amount) external returns (bool) {
        allowance[msg.sender][spender] = amount;
        return true;
    }

    function transfer(address to, uint256 amount) external returns (bool) {
        require(balanceOf[msg.sender] >= amount, "insufficient");
        balanceOf[msg.sender] -= amount;
        balanceOf[to] += amount;
        return true;
    }
}

contract BaseSetup is Test {
    MockToken internal asset;
    ITargetVault internal vault;

    address[] internal actors;
    mapping(address => bool) internal isActor;

    // Ghost variables mirror expected accounting. Update only after successful calls.
    mapping(address => uint256) internal ghostDeposited;
    mapping(address => uint256) internal ghostWithdrawn;
    uint256 internal ghostTotalDeposited;
    uint256 internal ghostTotalWithdrawn;

    function _setUpBase() internal {
        asset = new MockToken();

        // Deploy the real target here. Keep constructor/init state shared.
        // vault = ITargetVault(address(new TargetVault(address(asset))));

        actors.push(address(0xA11CE));
        actors.push(address(0xB0B));
        actors.push(address(0xCA11));

        for (uint256 i = 0; i < actors.length; i++) {
            isActor[actors[i]] = true;
            asset.mint(actors[i], 1_000_000 ether);
            vm.prank(actors[i]);
            asset.approve(address(vault), type(uint256).max);
        }
    }

    function _actor(uint256 seed) internal view returns (address) {
        return actors[seed % actors.length];
    }

    function _boundAmount(uint256 amount, uint256 maxAmount) internal pure returns (uint256) {
        if (maxAmount == 0) return 0;
        return 1 + (amount % maxAmount);
    }
}

contract VaultHandler is BaseSetup {
    function handler_deposit(uint256 actorSeed, uint256 amountSeed) public {
        address actor = _actor(actorSeed);
        uint256 amount = _boundAmount(amountSeed, asset.balanceOf(actor));

        vm.prank(actor);
        (bool ok,) = address(vault).call(
            abi.encodeWithSelector(vault.deposit.selector, amount, actor)
        );

        if (ok) {
            ghostDeposited[actor] += amount;
            ghostTotalDeposited += amount;
        }
    }

    function handler_withdraw(uint256 actorSeed, uint256 amountSeed) public {
        address actor = _actor(actorSeed);
        uint256 maxAssets = ghostDeposited[actor] - ghostWithdrawn[actor];
        uint256 amount = _boundAmount(amountSeed, maxAssets);

        vm.prank(actor);
        (bool ok,) = address(vault).call(
            abi.encodeWithSelector(vault.withdraw.selector, amount, actor, actor)
        );

        if (ok) {
            ghostWithdrawn[actor] += amount;
            ghostTotalWithdrawn += amount;
        }
    }
}

// Echidna inheritance: expose echidna_* boolean invariants.
contract EchidnaVaultHarness is VaultHandler {
    constructor() {
        _setUpBase();
    }

    function echidna_assets_cover_net_deposits() public view returns (bool) {
        return vault.totalAssets() + ghostTotalWithdrawn >= ghostTotalDeposited;
    }
}

// Medusa inheritance: expose invariant_* assertions from the same setup and handler.
contract MedusaVaultHarness is VaultHandler {
    constructor() {
        _setUpBase();
    }

    function invariant_assets_cover_net_deposits() public view {
        assert(vault.totalAssets() + ghostTotalWithdrawn >= ghostTotalDeposited);
    }
}
```

Scaffold checklist:

- `BaseSetup` owns deployment, actor allowlist, approvals, and ghost variables.
- Handler methods represent user-level actions, not arbitrary low-level internals.
- Ghost variables update only when the target call succeeds.
- Echidna and Medusa inherit the same setup and handlers.
- Echidna wrappers return `bool`; Medusa invariant wrappers assert.
- Tool-specific configuration belongs outside the shared fixture.
