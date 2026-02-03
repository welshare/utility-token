// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {ERC20} from "@openzeppelin/contracts/token/ERC20/ERC20.sol";
import {ERC20Permit} from "@openzeppelin/contracts/token/ERC20/extensions/ERC20Permit.sol";
import {ERC20Pausable} from "@openzeppelin/contracts/token/ERC20/extensions/ERC20Pausable.sol";
import {ERC20Burnable} from "@openzeppelin/contracts/token/ERC20/extensions/ERC20Burnable.sol";
import {AccessControl} from "@openzeppelin/contracts/access/AccessControl.sol";
import {EIP712} from "@openzeppelin/contracts/utils/cryptography/EIP712.sol";
import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import {IERC165} from "@openzeppelin/contracts/utils/introspection/IERC165.sol";
import {ERC1363} from "@openzeppelin/contracts/token/ERC20/extensions/ERC1363.sol";

/**
 * @title ModernUtilityToken
 * @author Your Protocol Team
 * @notice A modern, compliance-ready utility token (single-chain version)
 * @dev This is the standalone version without LayerZero OFT integration.
 *      Use this if you don't need native cross-chain transfers, or plan to
 *      wrap this token with an OFTAdapter later.
 *
 * Implements:
 *      - ERC-2612 Permit (gasless approvals via EIP-712 signatures)
 *      - ERC-1363 Payable Token (transferAndCall / approveAndCall)
 *      - ERC-3009 Transfer With Authorization (institutional meta-transactions, also in USDC)
 *      - MiCA-compliant controls (pause, freeze accounts, role-based access)
 *      - Permit2 compatible (works out of the box)
 *      - ERC-4337 Account Abstraction ready
 */
contract ModernUtilityToken is ERC20, ERC20Burnable, ERC20Pausable, ERC1363, ERC20Permit, AccessControl {
    
    // ============ Errors ============

    error AccountFrozen(address account);
    error InvalidSignature();
    error AuthorizationAlreadyUsed(bytes32 nonce);
    error AuthorizationNotYetValid(uint256 validAfter);
    error AuthorizationExpired(uint256 validBefore);
    error CallerNotAuthorized();

    // ============ Events ============

    event AccountFreezeStatusChanged(address indexed account, bool frozen);
    event AuthorizationUsed(address indexed authorizer, bytes32 indexed nonce);

    // ============ Roles ============

    /// @notice Role for pausing/unpausing token transfers
    bytes32 public constant PAUSER_ROLE = keccak256("PAUSER_ROLE");

    /// @notice Role for freezing/unfreezing accounts (compliance)
    bytes32 public constant COMPLIANCE_ROLE = keccak256("COMPLIANCE_ROLE");

    /// @notice Role for minting new tokens
    bytes32 public constant MINTER_ROLE = keccak256("MINTER_ROLE");

    // ============ EIP-712 Type Hashes (ERC-3009) ============

    bytes32 private constant TRANSFER_WITH_AUTHORIZATION_TYPEHASH = keccak256(
        "TransferWithAuthorization(address from,address to,uint256 value,uint256 validAfter,uint256 validBefore,bytes32 nonce)"
    );

    bytes32 private constant RECEIVE_WITH_AUTHORIZATION_TYPEHASH = keccak256(
        "ReceiveWithAuthorization(address from,address to,uint256 value,uint256 validAfter,uint256 validBefore,bytes32 nonce)"
    );

    bytes32 private constant CANCEL_AUTHORIZATION_TYPEHASH =
        keccak256("CancelAuthorization(address authorizer,bytes32 nonce)");

    // ============ State Variables ============

    /// @notice Mapping of frozen accounts
    mapping(address => bool) private _frozenAccounts;

    /// @notice Mapping of used authorization nonces (ERC-3009)
    mapping(address => mapping(bytes32 => bool)) private _authorizationStates;

    // ============ Constructor ============

    /**
     * @notice Initialize the Modern Utility Token
     * @param _name Token name
     * @param _symbol Token symbol
     * @param _owner Contract owner
     * @param _initialSupply Initial supply (minted to owner)
     */
    constructor(string memory _name, string memory _symbol, address _owner, uint256 _initialSupply)
        ERC20(_name, _symbol)
        ERC20Permit(_name)
    {
        _grantRole(DEFAULT_ADMIN_ROLE, _owner);
        _grantRole(PAUSER_ROLE, _owner);
        _grantRole(COMPLIANCE_ROLE, _owner);
        _grantRole(MINTER_ROLE, _owner);

        if (_initialSupply > 0) {
            _mint(_owner, _initialSupply);
        }
    }

    // ============ ERC-165 Interface Detection ============

    function supportsInterface(bytes4 interfaceId) public view virtual override(AccessControl, ERC1363) returns (bool) {
        return super.supportsInterface(interfaceId);
    }

    // ============ ERC-3009 Transfer With Authorization ============
    // see https://docs.openzeppelin.com/defender/guide/meta-tx#3-erc-3009-transfer-with-authorization

    /**
     * @notice Execute a transfer with authorization (ERC-3009)
     * @dev Enables meta-transactions for institutional use cases
     */
    function transferWithAuthorization(
        address from,
        address to,
        uint256 value,
        uint256 validAfter,
        uint256 validBefore,
        bytes32 nonce,
        uint8 v,
        bytes32 r,
        bytes32 s
    ) external {
        _requireValidAuthorization(from, validAfter, validBefore, nonce);

        bytes32 structHash = keccak256(
            abi.encode(TRANSFER_WITH_AUTHORIZATION_TYPEHASH, from, to, value, validAfter, validBefore, nonce)
        );

        _validateSignature(from, structHash, v, r, s);
        _markAuthorizationAsUsed(from, nonce);
        _transfer(from, to, value);
    }

    /**
     * @notice Receive tokens with authorization (ERC-3009)
     * @dev Can only be called by the recipient
     */
    function receiveWithAuthorization(
        address from,
        address to,
        uint256 value,
        uint256 validAfter,
        uint256 validBefore,
        bytes32 nonce,
        uint8 v,
        bytes32 r,
        bytes32 s
    ) external {
        if (to != msg.sender) {
            revert CallerNotAuthorized();
        }

        _requireValidAuthorization(from, validAfter, validBefore, nonce);

        bytes32 structHash =
            keccak256(abi.encode(RECEIVE_WITH_AUTHORIZATION_TYPEHASH, from, to, value, validAfter, validBefore, nonce));

        _validateSignature(from, structHash, v, r, s);
        _markAuthorizationAsUsed(from, nonce);
        _transfer(from, to, value);
    }

    /**
     * @notice Cancel an authorization (ERC-3009)
     */
    function cancelAuthorization(address authorizer, bytes32 nonce, uint8 v, bytes32 r, bytes32 s) external {
        if (_authorizationStates[authorizer][nonce]) {
            revert AuthorizationAlreadyUsed(nonce);
        }

        bytes32 structHash = keccak256(abi.encode(CANCEL_AUTHORIZATION_TYPEHASH, authorizer, nonce));

        _validateSignature(authorizer, structHash, v, r, s);
        _markAuthorizationAsUsed(authorizer, nonce);
    }

    /**
     * @notice Check if authorization nonce has been used
     */
    function authorizationState(address authorizer, bytes32 nonce) external view returns (bool) {
        return _authorizationStates[authorizer][nonce];
    }

    // ============ Compliance Functions ============

    function pause() external onlyRole(PAUSER_ROLE) {
        _pause();
    }

    function unpause() external onlyRole(PAUSER_ROLE) {
        _unpause();
    }

    function freezeAccount(address account) external onlyRole(COMPLIANCE_ROLE) {
        _frozenAccounts[account] = true;
        emit AccountFreezeStatusChanged(account, true);
    }

    function unfreezeAccount(address account) external onlyRole(COMPLIANCE_ROLE) {
        _frozenAccounts[account] = false;
        emit AccountFreezeStatusChanged(account, false);
    }

    function isFrozen(address account) public view returns (bool) {
        return _frozenAccounts[account];
    }

    function batchFreezeAccounts(address[] calldata accounts) external onlyRole(COMPLIANCE_ROLE) {
        for (uint256 i = 0; i < accounts.length; ++i) {
            _frozenAccounts[accounts[i]] = true;
            emit AccountFreezeStatusChanged(accounts[i], true);
        }
    }

    function batchUnfreezeAccounts(address[] calldata accounts) external onlyRole(COMPLIANCE_ROLE) {
        for (uint256 i = 0; i < accounts.length; ++i) {
            _frozenAccounts[accounts[i]] = false;
            emit AccountFreezeStatusChanged(accounts[i], false);
        }
    }

    // ============ Minting ============

    function mint(address to, uint256 amount) external onlyRole(MINTER_ROLE) {
        _mint(to, amount);
    }

    // ============ Required Overrides ============

    /**
     * @dev Override required by Solidity for multiple inheritance
     */
    function _update(address from, address to, uint256 value) internal virtual override(ERC20, ERC20Pausable) {
        // Check frozen status
        if (from != address(0) && _frozenAccounts[from]) {
            revert AccountFrozen(from);
        }
        if (to != address(0) && _frozenAccounts[to]) {
            revert AccountFrozen(to);
        }

        super._update(from, to, value);
    }

    // ============ Internal Helpers ============

    function _requireValidAuthorization(address authorizer, uint256 validAfter, uint256 validBefore, bytes32 nonce)
        internal
        view
    {
        if (block.timestamp <= validAfter) {
            revert AuthorizationNotYetValid(validAfter);
        }
        if (block.timestamp >= validBefore) {
            revert AuthorizationExpired(validBefore);
        }
        if (_authorizationStates[authorizer][nonce]) {
            revert AuthorizationAlreadyUsed(nonce);
        }
    }

    function _validateSignature(address signer, bytes32 structHash, uint8 v, bytes32 r, bytes32 s) internal view {
        bytes32 hash = _hashTypedDataV4(structHash);
        address recoveredSigner = ECDSA.recover(hash, v, r, s);
        if (recoveredSigner != signer) {
            revert InvalidSignature();
        }
    }

    function _markAuthorizationAsUsed(address authorizer, bytes32 nonce) internal {
        _authorizationStates[authorizer][nonce] = true;
        emit AuthorizationUsed(authorizer, nonce);
    }
}
