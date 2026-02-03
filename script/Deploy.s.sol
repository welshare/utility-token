// SPDX-License-Identifier: MIT
pragma solidity ^0.8.33;

import { Script, console } from "forge-std/Script.sol";
import { ModernUtilityToken } from "../src/ModernUtilityToken.sol";

/**
 * @title DeployModernUtilityToken
 * @notice Deployment script for single-chain token
 * @dev Run with: forge script script/Deploy.s.sol --rpc-url <RPC> --broadcast
 */
contract DeployModernUtilityToken is Script {
    // Configuration
    string constant TOKEN_NAME = "My Protocol Token";
    string constant TOKEN_SYMBOL = "MPT";
    uint256 constant INITIAL_SUPPLY = 1_000_000_000 * 10**18; // 1 billion tokens
    
    function run() external {
        // Load deployer from private key
        uint256 deployerPrivateKey = vm.envUint("PRIVATE_KEY");
        address deployer = vm.addr(deployerPrivateKey);
        
        console.log("Deploying ModernUtilityToken...");
        console.log("Deployer:", deployer);
        console.log("Initial Supply:", INITIAL_SUPPLY);
        
        vm.startBroadcast(deployerPrivateKey);
        
        ModernUtilityToken token = new ModernUtilityToken(
            TOKEN_NAME,
            TOKEN_SYMBOL,
            deployer,
            INITIAL_SUPPLY
        );
        
        vm.stopBroadcast();
        
        console.log("Token deployed to:", address(token));
        console.log("Name:", token.name());
        console.log("Symbol:", token.symbol());
        console.log("Total Supply:", token.totalSupply());
        
        // Verify roles
        console.log("\n=== Role Assignments ===");
        console.log("Admin:", token.hasRole(token.DEFAULT_ADMIN_ROLE(), deployer));
        console.log("Pauser:", token.hasRole(token.PAUSER_ROLE(), deployer));
        console.log("Compliance:", token.hasRole(token.COMPLIANCE_ROLE(), deployer));
        console.log("Minter:", token.hasRole(token.MINTER_ROLE(), deployer));
    }
}

/**
 * @title DeployModernUtilityOFT  
 * @notice Deployment script for omnichain token (requires LayerZero)
 * @dev For OFT deployment, use the LayerZero CLI for better tooling:
 *      npx hardhat lz:deploy
 */
// contract DeployModernUtilityOFT is Script {
//     // See LayerZero docs for endpoint addresses per chain
//     // https://docs.layerzero.network/v2/developers/evm/technical-reference/deployed-contracts
// }
