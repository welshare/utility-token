// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import { OFT } from "@layerzerolabs/oft-evm/contracts/OFT.sol";
import { Ownable } from "@openzeppelin/contracts/access/Ownable.sol";
import { AccessControl } from "@openzeppelin/contracts/access/AccessControl.sol";
import { Pausable } from "@openzeppelin/contracts/utils/Pausable.sol";
import { EIP712 } from "@openzeppelin/contracts/utils/cryptography/EIP712.sol";
import { ECDSA } from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import { Nonces } from "@openzeppelin/contracts/utils/Nonces.sol";
import { IERC165 } from "@openzeppelin/contracts/utils/introspection/IERC165.sol";
import { IERC1363 } from "@openzeppelin/contracts/interfaces/IERC1363.sol";
import { IERC1363Receiver } from "@openzeppelin/contracts/interfaces/IERC1363Receiver.sol";
import { IERC1363Spender } from "@openzeppelin/contracts/interfaces/IERC1363Spender.sol";
import { IERC20Permit } from "@openzeppelin/contracts/token/ERC20/extensions/IERC20Permit.sol";

/**
 * @title ModernUtilityOFT
 * @author Your Protocol Team
 * @notice A modern, compliance-ready utility token with native cross-chain capabilities
 * @dev Implements:
 *      - LayerZero OFT (Omnichain Fungible Token) for native cross-chain transfers
 *      - ERC-2612 Permit (gasless approvals via EIP-712 signatures)
 *      - ERC-1363 Payable Token (transferAndCall / approveAndCall)
 *      - ERC-3009 Transfer With Authorization (institutional meta-transactions)
 *      - MiCA-compliant controls (pause, freeze accounts, role-based access)
 *      - Permit2 compatible (no changes needed - works out of the box)
 *      - ERC-4337 Account Abstraction ready
 * 
 * Architecture Notes:
 * - OFT base provides cross-chain mint/burn via LayerZero messaging
 * - AccessControl provides granular role-based permissions
 * - Compliance hooks allow for regulatory enforcement without DeFi breakage
 * - Transfer hooks are minimal to preserve gas efficiency and composability
 */
contract ModernUtilityOFT is 
    OFT, 
    AccessControl, 
    Pausable, 
    EIP712, 
    Nonces,
    IERC1363
{
    // ============ Errors ============
    
    error AccountFrozen(address account);
    error InvalidSignature();
    error ExpiredSignature(uint256 deadline);
    error InvalidNonce();
    error AuthorizationAlreadyUsed(bytes32 nonce);
    error AuthorizationNotYetValid(uint256 validAfter);
    error AuthorizationExpired(uint256 validBefore);
    error CallerNotAuthorized();
    error ERC1363TransferFailed(address receiver, uint256 value);
    error ERC1363TransferFromFailed(address sender, address receiver, uint256 value);
    error ERC1363ApproveFailed(address spender, uint256 value);

    // ============ Events ============
    
    event AccountFreezeStatusChanged(address indexed account, bool frozen);
    event AuthorizationUsed(address indexed authorizer, bytes32 indexed nonce);
    event ComplianceOfficerUpdated(address indexed oldOfficer, address indexed newOfficer);
    
    // ============ Roles ============
    
    /// @notice Role for pausing/unpausing token transfers
    bytes32 public constant PAUSER_ROLE = keccak256("PAUSER_ROLE");
    
    /// @notice Role for freezing/unfreezing accounts (compliance)
    bytes32 public constant COMPLIANCE_ROLE = keccak256("COMPLIANCE_ROLE");
    
    /// @notice Role for minting new tokens (if applicable)
    bytes32 public constant MINTER_ROLE = keccak256("MINTER_ROLE");

    // ============ EIP-712 Type Hashes ============
    
    /// @dev ERC-2612 Permit typehash
    bytes32 private constant PERMIT_TYPEHASH = keccak256(
        "Permit(address owner,address spender,uint256 value,uint256 nonce,uint256 deadline)"
    );
    
    /// @dev ERC-3009 TransferWithAuthorization typehash
    bytes32 private constant TRANSFER_WITH_AUTHORIZATION_TYPEHASH = keccak256(
        "TransferWithAuthorization(address from,address to,uint256 value,uint256 validAfter,uint256 validBefore,bytes32 nonce)"
    );
    
    /// @dev ERC-3009 ReceiveWithAuthorization typehash
    bytes32 private constant RECEIVE_WITH_AUTHORIZATION_TYPEHASH = keccak256(
        "ReceiveWithAuthorization(address from,address to,uint256 value,uint256 validAfter,uint256 validBefore,bytes32 nonce)"
    );
    
    /// @dev ERC-3009 CancelAuthorization typehash
    bytes32 private constant CANCEL_AUTHORIZATION_TYPEHASH = keccak256(
        "CancelAuthorization(address authorizer,bytes32 nonce)"
    );

    // ============ State Variables ============
    
    /// @notice Mapping of frozen accounts (cannot send or receive tokens)
    mapping(address => bool) private _frozenAccounts;
    
    /// @notice Mapping of used authorization nonces (ERC-3009)
    mapping(address => mapping(bytes32 => bool)) private _authorizationStates;

    // ============ Constructor ============
    
    /**
     * @notice Initialize the Modern Utility OFT
     * @param _name Token name (also used for EIP-712 domain)
     * @param _symbol Token symbol
     * @param _lzEndpoint LayerZero V2 Endpoint address for this chain
     * @param _owner Contract owner (receives all admin roles)
     * @param _initialSupply Initial token supply to mint to owner (0 for no initial mint)
     */
    constructor(
        string memory _name,
        string memory _symbol,
        address _lzEndpoint,
        address _owner,
        uint256 _initialSupply
    ) 
        OFT(_name, _symbol, _lzEndpoint, _owner) 
        Ownable(_owner) 
        EIP712(_name, "1")
    {
        // Setup roles
        _grantRole(DEFAULT_ADMIN_ROLE, _owner);
        _grantRole(PAUSER_ROLE, _owner);
        _grantRole(COMPLIANCE_ROLE, _owner);
        _grantRole(MINTER_ROLE, _owner);
        
        // Mint initial supply if specified
        if (_initialSupply > 0) {
            _mint(_owner, _initialSupply);
        }
    }

    // ============ ERC-165 Interface Detection ============
    
    /**
     * @notice Check if contract supports an interface
     * @dev Combines OFT and ERC-1363 interface detection
     */
    function supportsInterface(bytes4 interfaceId) 
        public 
        view 
        virtual 
        override(AccessControl, IERC165) 
        returns (bool) 
    {
        return 
            interfaceId == type(IERC1363).interfaceId ||
            interfaceId == type(IERC20Permit).interfaceId ||
            super.supportsInterface(interfaceId);
    }

    // ============ ERC-2612 Permit Implementation ============
    
    /**
     * @notice Approve via signature (ERC-2612)
     * @dev Enables gasless approvals for Permit2 and direct integrations
     * @param owner Token owner granting approval
     * @param spender Address being approved
     * @param value Amount to approve
     * @param deadline Signature expiration timestamp
     * @param v Signature component
     * @param r Signature component
     * @param s Signature component
     */
    function permit(
        address owner,
        address spender,
        uint256 value,
        uint256 deadline,
        uint8 v,
        bytes32 r,
        bytes32 s
    ) public virtual {
        if (block.timestamp > deadline) {
            revert ExpiredSignature(deadline);
        }
        
        bytes32 structHash = keccak256(
            abi.encode(PERMIT_TYPEHASH, owner, spender, value, _useNonce(owner), deadline)
        );
        
        bytes32 hash = _hashTypedDataV4(structHash);
        address signer = ECDSA.recover(hash, v, r, s);
        
        if (signer != owner) {
            revert InvalidSignature();
        }
        
        _approve(owner, spender, value);
    }
    
    /**
     * @notice Get current nonce for an account (ERC-2612)
     */
    function nonces(address owner) public view virtual override returns (uint256) {
        return super.nonces(owner);
    }
    
    /**
     * @notice Get EIP-712 domain separator
     */
    function DOMAIN_SEPARATOR() external view virtual returns (bytes32) {
        return _domainSeparatorV4();
    }

    // ============ ERC-3009 Transfer With Authorization ============
    
    /**
     * @notice Execute a transfer with authorization (ERC-3009)
     * @dev Enables meta-transactions for institutional use cases
     * @param from Token sender who signed authorization
     * @param to Token recipient
     * @param value Amount to transfer
     * @param validAfter Authorization valid after this timestamp
     * @param validBefore Authorization expires at this timestamp
     * @param nonce Unique nonce (can be random, not sequential)
     * @param v Signature component
     * @param r Signature component
     * @param s Signature component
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
            abi.encode(
                TRANSFER_WITH_AUTHORIZATION_TYPEHASH,
                from, to, value, validAfter, validBefore, nonce
            )
        );
        
        _validateSignature(from, structHash, v, r, s);
        _markAuthorizationAsUsed(from, nonce);
        _transfer(from, to, value);
    }
    
    /**
     * @notice Receive tokens with authorization (ERC-3009)
     * @dev Like transferWithAuthorization but can only be called by the recipient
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
        
        bytes32 structHash = keccak256(
            abi.encode(
                RECEIVE_WITH_AUTHORIZATION_TYPEHASH,
                from, to, value, validAfter, validBefore, nonce
            )
        );
        
        _validateSignature(from, structHash, v, r, s);
        _markAuthorizationAsUsed(from, nonce);
        _transfer(from, to, value);
    }
    
    /**
     * @notice Cancel an authorization before it's used (ERC-3009)
     * @param authorizer The original signer
     * @param nonce The nonce to cancel
     * @param v Signature component
     * @param r Signature component
     * @param s Signature component
     */
    function cancelAuthorization(
        address authorizer,
        bytes32 nonce,
        uint8 v,
        bytes32 r,
        bytes32 s
    ) external {
        if (_authorizationStates[authorizer][nonce]) {
            revert AuthorizationAlreadyUsed(nonce);
        }
        
        bytes32 structHash = keccak256(
            abi.encode(CANCEL_AUTHORIZATION_TYPEHASH, authorizer, nonce)
        );
        
        _validateSignature(authorizer, structHash, v, r, s);
        _markAuthorizationAsUsed(authorizer, nonce);
    }
    
    /**
     * @notice Check if an authorization nonce has been used
     */
    function authorizationState(address authorizer, bytes32 nonce) 
        external 
        view 
        returns (bool) 
    {
        return _authorizationStates[authorizer][nonce];
    }

    // ============ ERC-1363 Payable Token Implementation ============
    
    /**
     * @notice Transfer tokens and call receiver (ERC-1363)
     */
    function transferAndCall(address to, uint256 value) public virtual returns (bool) {
        return transferAndCall(to, value, "");
    }
    
    /**
     * @notice Transfer tokens and call receiver with data (ERC-1363)
     */
    function transferAndCall(address to, uint256 value, bytes memory data) 
        public 
        virtual 
        returns (bool) 
    {
        if (!transfer(to, value)) {
            revert ERC1363TransferFailed(to, value);
        }
        _checkOnTransferReceived(msg.sender, to, value, data);
        return true;
    }
    
    /**
     * @notice Transfer tokens from another account and call receiver (ERC-1363)
     */
    function transferFromAndCall(address from, address to, uint256 value) 
        public 
        virtual 
        returns (bool) 
    {
        return transferFromAndCall(from, to, value, "");
    }
    
    /**
     * @notice Transfer tokens from another account and call receiver with data (ERC-1363)
     */
    function transferFromAndCall(
        address from, 
        address to, 
        uint256 value, 
        bytes memory data
    ) public virtual returns (bool) {
        if (!transferFrom(from, to, value)) {
            revert ERC1363TransferFromFailed(from, to, value);
        }
        _checkOnTransferReceived(from, to, value, data);
        return true;
    }
    
    /**
     * @notice Approve spender and call (ERC-1363)
     */
    function approveAndCall(address spender, uint256 value) 
        public 
        virtual 
        returns (bool) 
    {
        return approveAndCall(spender, value, "");
    }
    
    /**
     * @notice Approve spender and call with data (ERC-1363)
     */
    function approveAndCall(address spender, uint256 value, bytes memory data) 
        public 
        virtual 
        returns (bool) 
    {
        if (!approve(spender, value)) {
            revert ERC1363ApproveFailed(spender, value);
        }
        _checkOnApprovalReceived(spender, value, data);
        return true;
    }

    // ============ Compliance Functions (MiCA Ready) ============
    
    /**
     * @notice Pause all token transfers
     * @dev Callable by PAUSER_ROLE, required for MiCA compliance
     */
    function pause() external onlyRole(PAUSER_ROLE) {
        _pause();
    }
    
    /**
     * @notice Unpause token transfers
     */
    function unpause() external onlyRole(PAUSER_ROLE) {
        _unpause();
    }
    
    /**
     * @notice Freeze an account (prevent sending/receiving)
     * @dev Callable by COMPLIANCE_ROLE for sanctions/AML compliance
     * @param account Address to freeze
     */
    function freezeAccount(address account) external onlyRole(COMPLIANCE_ROLE) {
        _frozenAccounts[account] = true;
        emit AccountFreezeStatusChanged(account, true);
    }
    
    /**
     * @notice Unfreeze an account
     * @param account Address to unfreeze
     */
    function unfreezeAccount(address account) external onlyRole(COMPLIANCE_ROLE) {
        _frozenAccounts[account] = false;
        emit AccountFreezeStatusChanged(account, false);
    }
    
    /**
     * @notice Check if an account is frozen
     */
    function isFrozen(address account) public view returns (bool) {
        return _frozenAccounts[account];
    }
    
    /**
     * @notice Batch freeze multiple accounts
     * @dev Gas efficient for large compliance actions
     */
    function batchFreezeAccounts(address[] calldata accounts) 
        external 
        onlyRole(COMPLIANCE_ROLE) 
    {
        for (uint256 i = 0; i < accounts.length; ++i) {
            _frozenAccounts[accounts[i]] = true;
            emit AccountFreezeStatusChanged(accounts[i], true);
        }
    }
    
    /**
     * @notice Batch unfreeze multiple accounts
     */
    function batchUnfreezeAccounts(address[] calldata accounts) 
        external 
        onlyRole(COMPLIANCE_ROLE) 
    {
        for (uint256 i = 0; i < accounts.length; ++i) {
            _frozenAccounts[accounts[i]] = false;
            emit AccountFreezeStatusChanged(accounts[i], false);
        }
    }

    // ============ Minting Functions ============
    
    /**
     * @notice Mint new tokens
     * @dev Callable by MINTER_ROLE. For controlled supply expansion.
     * @param to Recipient address
     * @param amount Amount to mint
     */
    function mint(address to, uint256 amount) external onlyRole(MINTER_ROLE) {
        _mint(to, amount);
    }
    
    /**
     * @notice Burn tokens from caller's balance
     * @dev Anyone can burn their own tokens
     */
    function burn(uint256 amount) external {
        _burn(msg.sender, amount);
    }
    
    /**
     * @notice Burn tokens from another account (requires approval)
     * @param account Account to burn from
     * @param amount Amount to burn
     */
    function burnFrom(address account, uint256 amount) external {
        _spendAllowance(account, msg.sender, amount);
        _burn(account, amount);
    }

    // ============ Internal Overrides ============
    
    /**
     * @notice Override _update to add pausable and freezable checks
     * @dev This is the central hook for all token movements
     */
    function _update(address from, address to, uint256 value) 
        internal 
        virtual 
        override 
    {
        // Check paused state (allow minting/burning when paused for compliance)
        if (from != address(0) && to != address(0)) {
            _requireNotPaused();
        }
        
        // Check frozen accounts
        if (from != address(0) && _frozenAccounts[from]) {
            revert AccountFrozen(from);
        }
        if (to != address(0) && _frozenAccounts[to]) {
            revert AccountFrozen(to);
        }
        
        super._update(from, to, value);
    }

    // ============ Internal Helper Functions ============
    
    function _requireValidAuthorization(
        address authorizer,
        uint256 validAfter,
        uint256 validBefore,
        bytes32 nonce
    ) internal view {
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
    
    function _validateSignature(
        address signer,
        bytes32 structHash,
        uint8 v,
        bytes32 r,
        bytes32 s
    ) internal view {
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
    
    function _checkOnTransferReceived(
        address from,
        address to,
        uint256 value,
        bytes memory data
    ) private {
        if (to.code.length > 0) {
            try IERC1363Receiver(to).onTransferReceived(msg.sender, from, value, data) returns (bytes4 retval) {
                if (retval != IERC1363Receiver.onTransferReceived.selector) {
                    revert ERC1363TransferFailed(to, value);
                }
            } catch {
                revert ERC1363TransferFailed(to, value);
            }
        }
    }
    
    function _checkOnApprovalReceived(
        address spender,
        uint256 value,
        bytes memory data
    ) private {
        if (spender.code.length > 0) {
            try IERC1363Spender(spender).onApprovalReceived(msg.sender, value, data) returns (bytes4 retval) {
                if (retval != IERC1363Spender.onApprovalReceived.selector) {
                    revert ERC1363ApproveFailed(spender, value);
                }
            } catch {
                revert ERC1363ApproveFailed(spender, value);
            }
        }
    }
}
