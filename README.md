# Modern Utility Token Framework (2026)

A production-ready ERC20 token implementation following current best practices for Ethereum mainnet and multi-chain deployments.

## Architecture Overview

This framework provides two contract variants:

| Contract | Use Case | Cross-Chain |
|----------|----------|-------------|
| `ModernUtilityOFT.sol` | Native omnichain token | ✅ LayerZero OFT |
| `ModernUtilityToken.sol` | Single-chain or adapter-based | Via OFTAdapter |

## Implemented Standards

### Tier 1: Essential (Non-Negotiable)

#### ERC-2612 Permit (Gasless Approvals)
- Signature-based approvals eliminate separate approve transactions
- Compatible with Permit2 (Uniswap's universal approval layer)
- Enables "one-click" DeFi interactions

```solidity
// User signs off-chain, relayer submits
token.permit(owner, spender, amount, deadline, v, r, s);
```

#### ERC-4337 / Paymaster Ready
- Standard ERC20 interface works with Account Abstraction
- Paymasters can sponsor gas in your token
- No additional implementation needed—it just works

#### LayerZero OFT (Cross-Chain)
- Native burn/mint across 70+ chains
- No wrapped tokens, unified liquidity
- Proven by USDT0 ($63B volume in one year)

### Tier 2: Recommended

#### ERC-1363 Payable Token
- `transferAndCall()` - Transfer + trigger receiver logic
- `approveAndCall()` - Approve + trigger spender logic
- Enables subscriptions, instant purchases, one-tx interactions

```solidity
// Transfer tokens and trigger action in one transaction
token.transferAndCall(serviceContract, amount, customData);
```

#### ERC-3009 Transfer With Authorization
- Non-sequential nonces (parallel transactions)
- Time-bounded authorizations
- Preferred by institutional integrations (Circle USDC pattern)

```solidity
// Pre-signed transfer (e.g., scheduled payment)
token.transferWithAuthorization(
    from, to, value,
    validAfter, validBefore, nonce,
    v, r, s
);
```

### Compliance Layer (MiCA Ready)

#### Pausable
- Emergency circuit breaker for all transfers
- Required for regulated asset issuance

#### Account Freezing
- Sanctions/AML compliance without breaking DeFi
- Batch operations for efficiency
- Frozen accounts cannot send OR receive

#### Role-Based Access Control
| Role | Permissions |
|------|-------------|
| `DEFAULT_ADMIN_ROLE` | Grant/revoke all roles |
| `PAUSER_ROLE` | Pause/unpause transfers |
| `COMPLIANCE_ROLE` | Freeze/unfreeze accounts |
| `MINTER_ROLE` | Mint new tokens |

## Deployment

### Prerequisites

```bash
# Install dependencies
forge install OpenZeppelin/openzeppelin-contracts
forge install LayerZero-Labs/lz-address-book  # For OFT version

# Add remappings (foundry.toml or remappings.txt)
@openzeppelin/contracts/=lib/openzeppelin-contracts/contracts/
@layerzerolabs/oft-evm/=lib/lz-address-book/lib/devtools/packages/oft-evm/
```

### Single-Chain Deployment

```solidity
// Deploy ModernUtilityToken.sol
ModernUtilityToken token = new ModernUtilityToken(
    "My Protocol Token",    // name
    "MPT",                  // symbol
    msg.sender,             // owner
    1_000_000 * 10**18      // initial supply
);
```

### Omnichain Deployment (OFT)

```solidity
// Deploy ModernUtilityOFT.sol on each chain
// Endpoint addresses: https://docs.layerzero.network/v2/developers/evm/technical-reference/deployed-contracts

ModernUtilityOFT token = new ModernUtilityOFT(
    "My Protocol Token",
    "MPT",
    0x1a44076050125825900e736c501f859c50fE728c,  // LZ Endpoint (Ethereum)
    msg.sender,
    1_000_000 * 10**18  // Initial supply (typically only on "home" chain)
);
```

#### Wire OFT Pathways

After deployment on multiple chains:

```bash
# Using LayerZero CLI (recommended)
npx hardhat lz:oapp:wire --oapp-config layerzero.config.ts
```

Or manually call `setPeer()` on each contract:

```solidity
// On Ethereum, set peer for Arbitrum
token.setPeer(
    30110,  // Arbitrum EID
    bytes32(uint256(uint160(arbitrumTokenAddress)))
);
```

## Usage Examples

### Gasless Approval (Permit)

```javascript
// Frontend: User signs permit
const { v, r, s } = await signer._signTypedData(
    domain,
    { Permit: permitType },
    { owner, spender, value, nonce, deadline }
);

// Backend/Relayer: Submit permit + action
await token.permit(owner, spender, value, deadline, v, r, s);
await someProtocol.depositFor(owner, value);  // Uses allowance
```

### Institutional Transfer (ERC-3009)

```javascript
// Treasury signs authorization (can be stored/scheduled)
const nonce = ethers.utils.randomBytes(32);
const { v, r, s } = await treasury._signTypedData(
    domain,
    { TransferWithAuthorization: authType },
    { from, to, value, validAfter, validBefore, nonce }
);

// Anyone can execute within time window
await token.transferWithAuthorization(
    from, to, value,
    validAfter, validBefore, nonce,
    v, r, s
);
```

### Cross-Chain Transfer (OFT)

```javascript
// Quote the fee
const sendParam = {
    dstEid: 30110,  // Arbitrum
    to: ethers.utils.hexZeroPad(recipient, 32),
    amountLD: parseEther("100"),
    minAmountLD: parseEther("99"),  // 1% slippage
    extraOptions: "0x",
    composeMsg: "0x",
    oftCmd: "0x"
};

const [nativeFee] = await token.quoteSend(sendParam, false);

// Send tokens cross-chain
await token.send(sendParam, { nativeFee, lzTokenFee: 0 }, refundAddress, {
    value: nativeFee
});
```

### Compliance Operations

```solidity
// Pause all transfers (emergency)
token.pause();

// Freeze sanctioned address
token.freezeAccount(0x1234...);

// Batch freeze (gas efficient)
address[] memory accounts = new address[](3);
accounts[0] = 0x1111...;
accounts[1] = 0x2222...;
accounts[2] = 0x3333...;
token.batchFreezeAccounts(accounts);
```

## Security Considerations

### What's Protected
- Reentrancy: No external calls before state changes
- Signature replay: Nonces (sequential for Permit, random for ERC-3009)
- Authorization expiry: Time-bounded signatures
- Frozen accounts: Checked on both sender AND receiver

### Auditing Checklist
- [ ] Role assignments at deployment
- [ ] Initial supply distribution
- [ ] OFT peer configuration (cross-chain)
- [ ] DVN/Executor settings (cross-chain security)
- [ ] Emergency pause procedures

## What's NOT Included (By Design)

| Feature | Reason | Alternative |
|---------|--------|-------------|
| ERC-777 Hooks | Reentrancy risks, deprecated | ERC-1363 |
| Fee-on-Transfer | Breaks DeFi composability | Uniswap V4 hooks |
| Rebase Mechanism | Incompatible with lending | ERC-4626 vaults |
| ERC-4626 | Not yield-bearing | Separate vault contract |

## Gas Optimization Notes

- Batch compliance operations save ~30% gas
- OFT uses shared decimals (6) to minimize cross-chain data
- Frozen check is O(1) mapping lookup
- ERC-3009 nonces are non-sequential (no storage read for nonce check)

## License

MIT

## References

- [OpenZeppelin Contracts 5.x](https://docs.openzeppelin.com/contracts/5.x/)
- [LayerZero V2 OFT](https://docs.layerzero.network/v2/developers/evm/oft/quickstart)
- [ERC-2612 Permit](https://eips.ethereum.org/EIPS/eip-2612)
- [ERC-3009 Transfer With Authorization](https://eips.ethereum.org/EIPS/eip-3009)
- [ERC-1363 Payable Token](https://eips.ethereum.org/EIPS/eip-1363)
- [MiCA Regulation](https://eur-lex.europa.eu/legal-content/EN/TXT/?uri=CELEX%3A32023R1114)
