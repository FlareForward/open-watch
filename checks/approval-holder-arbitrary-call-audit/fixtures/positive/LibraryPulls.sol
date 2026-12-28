// SPDX-License-Identifier: MIT
// EXPECT: HelperNameNftMember.exec, LibImported.exec, FileConstantToken.exec, LibStateToken.exec, LibCastToken.exec, LibParamFrom.exec, LibLowerCase.exec, LibBareHelper.exec, SenderAlias.exec, SenderCast.exec, SenderAliasChain.exec, NftUpperVar.exec, Permit2Signature.swapWithPermit, Permit2Witness.swapWithPermit, Permit2Allowance.swapWithAllowance
// Pull evidence from library-form transferFrom (SafeTransferLib, TransferHelper, a lower-case library), a bare hand-rolled helper, msg.sender held in a local or cast, a 4-argument NFT transfer on an upper-case state variable, and Permit2.
pragma solidity ^0.8.20;

import {SafeERC20} from "openzeppelin/token/ERC20/utils/SafeERC20.sol";

interface IERC20 {
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function transfer(address to, uint256 amount) external returns (bool);
    function approve(address spender, uint256 amount) external returns (bool);
    function balanceOf(address who) external view returns (uint256);
}

interface IERC721 {
    function safeTransferFrom(address from, address to, uint256 id, bytes calldata data) external;
    function ownerOf(uint256 id) external view returns (address);
}

struct TokenPermissions {
    address token;
    uint256 amount;
}

struct PermitTransferFrom {
    TokenPermissions permitted;
    uint256 nonce;
    uint256 deadline;
}

struct SignatureTransferDetails {
    address to;
    uint256 requestedAmount;
}

interface IPermit2 {
    function permitTransferFrom(PermitTransferFrom calldata permit, SignatureTransferDetails calldata transferDetails, address owner, bytes calldata signature) external;
    function permitWitnessTransferFrom(PermitTransferFrom calldata permit, SignatureTransferDetails calldata transferDetails, address owner, bytes32 witness, string calldata witnessTypeString, bytes calldata signature) external;
    function transferFrom(address from, address to, uint160 amount, address token) external;
}

library SafeTransferLib {
    function safeTransferFrom(address token, address from, address to, uint256 amount) internal {
        (bool ok, ) = token.call(abi.encodeWithSelector(0x23b872dd, from, to, amount));
        require(ok);
    }
}

library TransferHelper {
    function safeTransferFrom(address token, address from, address to, uint256 value) internal {
        (bool ok, ) = token.call(abi.encodeWithSelector(0x23b872dd, from, to, value));
        require(ok);
    }
}

library contractxfer {
    function safeTransferFrom(address token, address from, address to, uint256 value) internal {
        (bool ok, ) = token.call(abi.encodeWithSelector(0x23b872dd, from, to, value));
        require(ok);
    }
}

// SafeTransferLib.safeTransferFrom(token, msg.sender, ...) with a state-variable token cast to address.
contract LibStateToken {
    IERC20 public immutable asset;

    constructor(IERC20 a) {
        asset = a;
    }

    function deposit(uint256 amt) external {
        SafeTransferLib.safeTransferFrom(address(asset), msg.sender, address(this), amt);
    }

    function exec(address target, bytes calldata data) external {
        (bool ok, ) = target.call(data);
        require(ok);
    }
}

// TransferHelper.safeTransferFrom(address(USDC), msg.sender, ...) with a constant token.
contract LibCastToken {
    address public constant USDC = 0x1111111111111111111111111111111111111111;

    function deposit(uint256 amt) external {
        TransferHelper.safeTransferFrom(address(USDC), msg.sender, address(this), amt);
    }

    function exec(address target, bytes calldata data) external {
        (bool ok, ) = target.call(data);
        require(ok);
    }
}

// Library-form pull whose `from` is a caller-supplied parameter and whose token is a parameter too.
contract LibParamFrom {
    function deposit(address token, address from, uint256 amt) external {
        SafeTransferLib.safeTransferFrom(token, from, address(this), amt);
    }

    function exec(address target, bytes calldata data) external {
        (bool ok, ) = target.call(data);
        require(ok);
    }
}

// A lower-case library name is still a library because it is declared in this file (its name even contains the word "contract").
contract LibLowerCase {
    address public immutable asset;

    constructor(address a) {
        asset = a;
    }

    function deposit(uint256 amt) external {
        contractxfer.safeTransferFrom(asset, msg.sender, address(this), amt);
    }

    function exec(address target, bytes calldata data) external {
        (bool ok, ) = target.call(data);
        require(ok);
    }
}

// Hand-rolled bare helper safeTransferFrom(token, from, to, amount): `from` is argument 1.
contract LibBareHelper {
    address public immutable asset;

    constructor(address a) {
        asset = a;
    }

    function safeTransferFrom(address token, address from, address to, uint256 value) internal {
        (bool ok, ) = token.call(abi.encodeWithSelector(0x23b872dd, from, to, value));
        require(ok);
    }

    function deposit(uint256 amt) external {
        safeTransferFrom(asset, msg.sender, address(this), amt);
    }

    function exec(address target, bytes calldata data) external {
        (bool ok, ) = target.call(data);
        require(ok);
    }
}

// msg.sender held in a local before the pull.
contract SenderAlias {
    function deposit(address token, uint256 amt) external {
        address payer = msg.sender;
        IERC20(token).transferFrom(payer, address(this), amt);
    }

    function exec(address target, bytes calldata data) external {
        (bool ok, ) = target.call(data);
        require(ok);
    }
}

// address(msg.sender) as the pull origin.
contract SenderCast {
    function deposit(address token, uint256 amt) external {
        IERC20(token).transferFrom(address(msg.sender), address(this), amt);
    }

    function exec(address target, bytes calldata data) external {
        (bool ok, ) = target.call(data);
        require(ok);
    }
}

// msg.sender copied through two locals.
contract SenderAliasChain {
    function deposit(address token, uint256 amt) external {
        address first = msg.sender;
        address second = first;
        IERC20(token).transferFrom(second, address(this), amt);
    }

    function exec(address target, bytes calldata data) external {
        (bool ok, ) = target.call(data);
        require(ok);
    }
}

// 4-argument NFT safeTransferFrom(from, to, id, data) on an upper-case state variable is a member call, not a library.
contract NftUpperVar {
    IERC721 public immutable NFT;

    constructor(IERC721 n) {
        NFT = n;
    }

    function deposit(uint256 id) external {
        NFT.safeTransferFrom(msg.sender, address(this), id, "");
    }

    function exec(address target, bytes calldata data) external {
        (bool ok, ) = target.call(data);
        require(ok);
    }
}

// Permit2 signature transfer: owner is argument 2.
contract Permit2Signature {
    IPermit2 public immutable permit2;

    constructor(IPermit2 p) {
        permit2 = p;
    }

    function swapWithPermit(PermitTransferFrom calldata permit, SignatureTransferDetails calldata details, bytes calldata sig, address target, bytes calldata data) external {
        permit2.permitTransferFrom(permit, details, msg.sender, sig);
        (bool ok, ) = target.call(data);
        require(ok);
    }
}

contract Permit2Witness {
    IPermit2 public immutable permit2;

    constructor(IPermit2 p) {
        permit2 = p;
    }

    function swapWithPermit(PermitTransferFrom calldata permit, SignatureTransferDetails calldata details, bytes32 witness, bytes calldata sig, address target, bytes calldata data) external {
        permit2.permitWitnessTransferFrom(permit, details, msg.sender, witness, "Swap witness", sig);
        (bool ok, ) = target.call(data);
        require(ok);
    }
}

// Permit2 allowance transfer: standing allowance, owner is argument 0 of a 4-argument member call.
contract Permit2Allowance {
    IPermit2 public immutable permit2;

    constructor(IPermit2 p) {
        permit2 = p;
    }

    function swapWithAllowance(address token, uint160 amt, address target, bytes calldata data) external {
        permit2.transferFrom(msg.sender, address(this), amt, token);
        (bool ok, ) = target.call(data);
        require(ok);
    }
}

// A file-level constant token: DAI is not a state variable of the contract, but DAI.transferFrom(...) is still a 3-argument member call, not a library call.
IERC20 constant DAI = IERC20(0x2222222222222222222222222222222222222222);

contract FileConstantToken {
    function deposit(uint256 amt) external {
        DAI.transferFrom(msg.sender, address(this), amt);
    }

    function exec(address target, bytes calldata data) external {
        (bool ok, ) = target.call(data);
        require(ok);
    }
}

// SafeERC20 is imported, not declared in this file: an upper-case bare receiver with four arguments is still a library call.
contract LibImported {
    IERC20 public immutable asset;

    constructor(IERC20 a) {
        asset = a;
    }

    function deposit(uint256 amt) external {
        SafeERC20.safeTransferFrom(asset, msg.sender, address(this), amt);
    }

    function exec(address target, bytes calldata data) external {
        (bool ok, ) = target.call(data);
        require(ok);
    }
}

// A member call on a state variable is not the library/helper form even if a helper with the same name and arity exists.
contract HelperNameNftMember {
    IERC721 public nft;

    function safeTransferFrom(address token, address from, address to, uint256 value) internal pure {
        token;
        from;
        to;
        value;
    }

    function deposit(uint256 id) external {
        nft.safeTransferFrom(msg.sender, address(this), id, "");
    }

    function exec(address target, bytes calldata data) external {
        (bool ok, ) = target.call(data);
        require(ok);
    }
}
