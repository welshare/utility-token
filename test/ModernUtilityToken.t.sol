// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import { Test, console } from "forge-std/Test.sol";
import { ModernUtilityToken } from "../src/ModernUtilityToken.sol";
import { IERC1363Receiver } from "@openzeppelin/contracts/interfaces/IERC1363Receiver.sol";

/**
 * @title ModernUtilityTokenTest
 * @notice Comprehensive tests for all token features
 */
contract ModernUtilityTokenTest is Test {
    ModernUtilityToken public token;
    
    address public owner;
    address public alice;
    address public bob;
    address public compliance;
    
    uint256 public ownerKey;
    uint256 public aliceKey;
    uint256 public bobKey;
    
    uint256 constant INITIAL_SUPPLY = 1_000_000 * 10**18;
    
    event AccountFreezeStatusChanged(address indexed account, bool frozen);
    event AuthorizationUsed(address indexed authorizer, bytes32 indexed nonce);
    
    function setUp() public {
        // Setup accounts with known private keys for signature testing
        ownerKey = 0x1;
        aliceKey = 0x2;
        bobKey = 0x3;
        
        owner = vm.addr(ownerKey);
        alice = vm.addr(aliceKey);
        bob = vm.addr(bobKey);
        compliance = makeAddr("compliance");
        
        // Deploy token
        vm.prank(owner);
        token = new ModernUtilityToken(
            "Test Token",
            "TEST",
            owner,
            INITIAL_SUPPLY
        );
        
        // Grant compliance role
        vm.prank(owner);
        token.grantRole(token.COMPLIANCE_ROLE(), compliance);
        
        // Distribute tokens for testing
        vm.prank(owner);
        token.transfer(alice, 10_000 * 10**18);
    }
    
    // ============ Basic ERC20 Tests ============
    
    function test_BasicMetadata() public view {
        assertEq(token.name(), "Test Token");
        assertEq(token.symbol(), "TEST");
        assertEq(token.decimals(), 18);
        assertEq(token.totalSupply(), INITIAL_SUPPLY);
    }
    
    function test_Transfer() public {
        uint256 amount = 100 * 10**18;
        
        vm.prank(alice);
        token.transfer(bob, amount);
        
        assertEq(token.balanceOf(bob), amount);
    }
    
    // ============ ERC-2612 Permit Tests ============
    
    function test_Permit() public {
        uint256 amount = 1000 * 10**18;
        uint256 deadline = block.timestamp + 1 hours;
        uint256 nonce = token.nonces(alice);
        
        // Create permit signature
        bytes32 permitHash = keccak256(
            abi.encode(
                keccak256("Permit(address owner,address spender,uint256 value,uint256 nonce,uint256 deadline)"),
                alice,
                bob,
                amount,
                nonce,
                deadline
            )
        );
        
        bytes32 digest = keccak256(
            abi.encodePacked(
                "\x19\x01",
                token.DOMAIN_SEPARATOR(),
                permitHash
            )
        );
        
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(aliceKey, digest);
        
        // Execute permit
        token.permit(alice, bob, amount, deadline, v, r, s);
        
        assertEq(token.allowance(alice, bob), amount);
    }
    
    function test_PermitExpired() public {
        uint256 deadline = block.timestamp - 1; // Already expired
        
        (uint8 v, bytes32 r, bytes32 s) = _signPermit(alice, bob, 1000, deadline, aliceKey);
        
        vm.expectRevert();
        token.permit(alice, bob, 1000, deadline, v, r, s);
    }
    
    // ============ ERC-3009 Authorization Tests ============
    
    function test_TransferWithAuthorization() public {
        uint256 amount = 500 * 10**18;
        uint256 validAfter = block.timestamp - 1;
        uint256 validBefore = block.timestamp + 1 hours;
        bytes32 nonce = keccak256("test-nonce-1");
        
        (uint8 v, bytes32 r, bytes32 s) = _signTransferAuth(
            alice, bob, amount, validAfter, validBefore, nonce, aliceKey
        );
        
        // Anyone can execute
        vm.prank(makeAddr("relayer"));
        token.transferWithAuthorization(
            alice, bob, amount,
            validAfter, validBefore, nonce,
            v, r, s
        );
        
        assertEq(token.balanceOf(bob), amount);
    }
    
    function test_AuthorizationCanOnlyBeUsedOnce() public {
        uint256 amount = 100 * 10**18;
        bytes32 nonce = keccak256("single-use-nonce");
        
        (uint8 v, bytes32 r, bytes32 s) = _signTransferAuth(
            alice, bob, amount,
            block.timestamp - 1,
            block.timestamp + 1 hours,
            nonce, aliceKey
        );
        
        // First use succeeds
        token.transferWithAuthorization(
            alice, bob, amount,
            block.timestamp - 1,
            block.timestamp + 1 hours,
            nonce, v, r, s
        );
        
        // Second use fails
        vm.expectRevert(abi.encodeWithSelector(
            ModernUtilityToken.AuthorizationAlreadyUsed.selector,
            nonce
        ));
        token.transferWithAuthorization(
            alice, bob, amount,
            block.timestamp - 1,
            block.timestamp + 1 hours,
            nonce, v, r, s
        );
    }
    
    function test_ReceiveWithAuthorization() public {
        uint256 amount = 200 * 10**18;
        bytes32 nonce = keccak256("receive-nonce");
        
        (uint8 v, bytes32 r, bytes32 s) = _signReceiveAuth(
            alice, bob, amount,
            block.timestamp - 1,
            block.timestamp + 1 hours,
            nonce, aliceKey
        );
        
        // Only recipient can call
        vm.prank(bob);
        token.receiveWithAuthorization(
            alice, bob, amount,
            block.timestamp - 1,
            block.timestamp + 1 hours,
            nonce, v, r, s
        );
        
        assertEq(token.balanceOf(bob), amount);
    }
    
    // ============ ERC-1363 Tests ============
    
    function test_TransferAndCall() public {
        MockReceiver receiver = new MockReceiver();
        uint256 amount = 100 * 10**18;
        
        vm.prank(alice);
        bool success = token.transferAndCall(address(receiver), amount, "test data");
        
        assertTrue(success);
        assertEq(token.balanceOf(address(receiver)), amount);
        assertTrue(receiver.received());
    }
    
    // ============ Compliance Tests ============
    
    function test_Pause() public {
        vm.prank(owner);
        token.pause();
        
        assertTrue(token.paused());
        
        // Transfers should fail
        vm.prank(alice);
        vm.expectRevert();
        token.transfer(bob, 100);
    }
    
    function test_FreezeAccount() public {
        vm.prank(compliance);
        vm.expectEmit(true, false, false, true);
        emit AccountFreezeStatusChanged(alice, true);
        token.freezeAccount(alice);
        
        assertTrue(token.isFrozen(alice));
        
        // Frozen account cannot send
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(
            ModernUtilityToken.AccountFrozen.selector,
            alice
        ));
        token.transfer(bob, 100);
    }
    
    function test_FrozenAccountCannotReceive() public {
        vm.prank(compliance);
        token.freezeAccount(bob);
        
        // Cannot receive tokens
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(
            ModernUtilityToken.AccountFrozen.selector,
            bob
        ));
        token.transfer(bob, 100);
    }
    
    function test_BatchFreeze() public {
        address[] memory accounts = new address[](2);
        accounts[0] = alice;
        accounts[1] = bob;
        
        vm.prank(compliance);
        token.batchFreezeAccounts(accounts);
        
        assertTrue(token.isFrozen(alice));
        assertTrue(token.isFrozen(bob));
    }
    
    function test_UnauthorizedCannotFreeze() public {
        vm.prank(alice); // Alice doesn't have COMPLIANCE_ROLE
        vm.expectRevert();
        token.freezeAccount(bob);
    }
    
    // ============ Minting Tests ============
    
    function test_Mint() public {
        uint256 mintAmount = 1000 * 10**18;
        uint256 supplyBefore = token.totalSupply();
        
        vm.prank(owner);
        token.mint(bob, mintAmount);
        
        assertEq(token.balanceOf(bob), mintAmount);
        assertEq(token.totalSupply(), supplyBefore + mintAmount);
    }
    
    function test_Burn() public {
        uint256 burnAmount = 100 * 10**18;
        uint256 balanceBefore = token.balanceOf(alice);
        
        vm.prank(alice);
        token.burn(burnAmount);
        
        assertEq(token.balanceOf(alice), balanceBefore - burnAmount);
    }
    
    // ============ Interface Detection Tests ============
    
    function test_SupportsInterfaces() public view {
        // ERC-165
        assertTrue(token.supportsInterface(0x01ffc9a7));
        // ERC-1363
        assertTrue(token.supportsInterface(type(IERC1363Receiver).interfaceId));
    }
    
    // ============ Helper Functions ============
    
    function _signPermit(
        address owner_,
        address spender,
        uint256 value,
        uint256 deadline,
        uint256 privateKey
    ) internal view returns (uint8 v, bytes32 r, bytes32 s) {
        bytes32 permitHash = keccak256(
            abi.encode(
                keccak256("Permit(address owner,address spender,uint256 value,uint256 nonce,uint256 deadline)"),
                owner_,
                spender,
                value,
                token.nonces(owner_),
                deadline
            )
        );
        
        bytes32 digest = keccak256(
            abi.encodePacked("\x19\x01", token.DOMAIN_SEPARATOR(), permitHash)
        );
        
        return vm.sign(privateKey, digest);
    }
    
    function _signTransferAuth(
        address from,
        address to,
        uint256 value,
        uint256 validAfter,
        uint256 validBefore,
        bytes32 nonce,
        uint256 privateKey
    ) internal view returns (uint8 v, bytes32 r, bytes32 s) {
        bytes32 structHash = keccak256(
            abi.encode(
                keccak256("TransferWithAuthorization(address from,address to,uint256 value,uint256 validAfter,uint256 validBefore,bytes32 nonce)"),
                from, to, value, validAfter, validBefore, nonce
            )
        );
        
        bytes32 digest = keccak256(
            abi.encodePacked("\x19\x01", token.DOMAIN_SEPARATOR(), structHash)
        );
        
        return vm.sign(privateKey, digest);
    }
    
    function _signReceiveAuth(
        address from,
        address to,
        uint256 value,
        uint256 validAfter,
        uint256 validBefore,
        bytes32 nonce,
        uint256 privateKey
    ) internal view returns (uint8 v, bytes32 r, bytes32 s) {
        bytes32 structHash = keccak256(
            abi.encode(
                keccak256("ReceiveWithAuthorization(address from,address to,uint256 value,uint256 validAfter,uint256 validBefore,bytes32 nonce)"),
                from, to, value, validAfter, validBefore, nonce
            )
        );
        
        bytes32 digest = keccak256(
            abi.encodePacked("\x19\x01", token.DOMAIN_SEPARATOR(), structHash)
        );
        
        return vm.sign(privateKey, digest);
    }
}

/**
 * @title MockReceiver
 * @notice Mock ERC-1363 receiver for testing
 */
contract MockReceiver is IERC1363Receiver {
    bool public received;
    
    function onTransferReceived(
        address,
        address,
        uint256,
        bytes calldata
    ) external override returns (bytes4) {
        received = true;
        return IERC1363Receiver.onTransferReceived.selector;
    }
}
