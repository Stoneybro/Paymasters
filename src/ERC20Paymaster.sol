// SPDX-License-Identifier: MIT
pragma solidity ^0.8.19;

import {DeployPaymaster} from "script/deployPaymaster.s.sol";
import {PackedUserOperation} from "lib/account-abstraction/contracts/interfaces/PackedUserOperation.sol";
import {ECDSA} from "lib/openzeppelin-contracts/contracts/utils/cryptography/ECDSA.sol";
import {MessageHashUtils} from "lib/openzeppelin-contracts/contracts/utils/cryptography/MessageHashUtils.sol";
import {SafeTransferLib} from "lib/solady/src/utils/SafeTransferLib.sol";

/**
 * @title ERC20Paymaster
 * @author Zion Livngstone
 *
 * @notice Minimal example of an ERC-4337-like paymaster that charges a user
 *         in an ERC-20 token after sponsoring gas. The contract:
 *         - Verifies an off-chain signature authorizing the sponsorship window.
 *         - Computes a token cost using a fixed exchange rate.
 *         - Optionally pulls a pre-fund via `validatePaymasterUserOp` (encoded in paymasterAndData).
 *         - Settles the final token payment in `postOp`.
 *
 */
contract ERC20Paymaster {
    /*//////////////////////////////////////////////////////////////
                                 TYPES
    //////////////////////////////////////////////////////////////*/

    /*//////////////////////////////////////////////////////////////
                            STATE VARIABLES
    //////////////////////////////////////////////////////////////*/
    /// EntryPoint address allowed to call validate/post hooks.
    address immutable i_entryPoint;

    /// Owner allowed to manage signers and settings.
    address public owner;

    /// Exchange rate used to convert wei -> token units. Hard coded for now, would swap with pricefeed later.
    uint256 public constant EXCHANGE_RATE = 4000e18;

    /// Allowed signer addresses for off-chain authorization.
    mapping(address => bool) public signers;

    /// Treasury address to receive token payments.
    address public treasury;

    /*//////////////////////////////////////////////////////////////
                                 EVENTS
    //////////////////////////////////////////////////////////////*/
    event SignerAdded(address indexed signer);
    event SignerRemoved(address indexed signer);
    event UserOperationSponsored(bytes32 indexed userOpHash, address indexed sender, address token, uint256 costInTokens);

    /*//////////////////////////////////////////////////////////////
                                 ERRORS
    //////////////////////////////////////////////////////////////*/
    error ERC20Paymaster__NotEntryPoint();
    error ERC20Paymaster__InsufficientFunds();
    error ERC20Paymaster__NotOwner();
    error ERC20Paymaster__InvalidPaymasterData();
    error ERC20Paymaster__InvalidSignature();

    /*MODIFIER*/
    modifier onlyOwner() {
        if (msg.sender != owner) revert ERC20Paymaster__NotOwner();
        _;
    }

    /*CONSTRUCTOR*/
    constructor(address _entryPoint, address _treasury, address[] memory _signers) {
        i_entryPoint = _entryPoint;
        owner = msg.sender;
        treasury = _treasury;

        for (uint256 i = 0; i < _signers.length; ++i) {
            signers[_signers[i]] = true;
            emit SignerAdded(_signers[i]);
        }
    }

    /*//////////////////////////////////////////////////////////////
                               FUNCTIONS
    //////////////////////////////////////////////////////////////*/

    /// @notice Add an authorized signer
    function addSigner(address signer) external onlyOwner {
        signers[signer] = true;
        emit SignerAdded(signer);
    }

    /// @notice Remove an authorized signer
    function removeSigner(address signer) external onlyOwner {
        signers[signer] = false;
        emit SignerRemoved(signer);
    }

    /**
     * @notice Validate a single packed user operation for ERC-20 paymaster flow.
     *
     * @dev EntryPoint calls this before execution. It must:
     *      - ensure caller is EntryPoint,
     *      - verify the off-chain signature,
     *      - compute validationData, and
     *      - return a context that `postOp` will decode and use.
     *
     * @param userOp The packed user operation received from EntryPoint.
     * @param userOpHash A precomputed hash of the user operation (provided by EntryPoint).
     * @param requiredAmount The wei amount the EntryPoint expects the paymaster to pre-fund (pre-estimate).
     *
     * @return validationData Encoded validation bits and validity window.
     * @return context Encoded context for postOp: (sender, token, exchangeRate, preFundCharged)
     */
    function validatePaymasterUserOp(
        PackedUserOperation calldata userOp,
        bytes32 userOpHash,
        uint256 requiredAmount
    ) external view returns (uint256 validationData, bytes memory context) {
        // caller must be EntryPoint
        if (msg.sender != i_entryPoint) revert ERC20Paymaster__NotEntryPoint();

        // Ensure paymasterAndData contains the fields we expect:
        // layout assumed for this simple implementation:
        // 0..19   : paymaster address (ignored here)
        // 20..25  : validUntil (6 bytes)
        // 26..31  : validAfter (6 bytes)
        // 32..51  : token address (20 bytes)
        // 52..    : signature (remaining bytes)
        bytes calldata pm = userOp.paymasterAndData;

        // Minimal size: 52 bytes header + at least 64 bytes signature (EIP-2098 or 65)
        if (pm.length < 52 + 64) revert ERC20Paymaster__InvalidPaymasterData();

        // Parse validity window
        uint48 validUntil = uint48(bytes6(pm[20:26]));
        uint48 validAfter = uint48(bytes6(pm[26:32]));

        // Parse token address (20 bytes)
        address token = address(bytes20(pm[32:52]));

        // Signature is remainder
        bytes calldata signature = pm[52:];

        // Build the same hash the signer is expected to sign:
        // here we include userOpHash, validUntil, validAfter, chainId
        bytes32 hash = keccak256(abi.encode(userOpHash, validUntil, validAfter, block.chainid));

        // Prefix with Ethereum Signed Message header
        bytes32 ethSignedHash = MessageHashUtils.toEthSignedMessageHash(hash);

        // Recover and check signer
        address recovered = ECDSA.recover(ethSignedHash, signature);
        bool isValidSigner = signers[recovered];

        if (!isValidSigner) {
            // packValidationData marks signature failure; EntryPoint will reject execution.
            validationData = packValidationData(true, validUntil, validAfter);
            // still return a minimal context so postOp decoder is not surprised
            context = abi.encode(userOp.getSender(), token, EXCHANGE_RATE, uint256(0), userOpHash);
            return (validationData, context);
        }

        // Check paymaster has enough ETH to cover any required pre-fund that EntryPoint expects
        // (this is an example check; in many paymaster designs the paymaster must have balance >= required amount)
        if (address(this).balance < requiredAmount) revert ERC20Paymaster__InsufficientFunds();

        // Compute an estimated token amount that corresponds to requiredAmount (wei -> token)
        uint256 preFundInTokens = (requiredAmount * EXCHANGE_RATE) / 1e18;

        // Build context for postOp: we include sender, token, exchangeRate, preFundCharged, userOpHash
        context = abi.encode(userOp.getSender(), token, EXCHANGE_RATE, preFundInTokens, userOpHash);

        // Pack validationData indicating signature ok, and the validity window
        validationData = packValidationData(false, validUntil, validAfter);

        return (validationData, context);
    }

    /**
     * @notice Called by EntryPoint after the user operation executes.
     * @dev Decodes context produced in validatePaymasterUserOp and settles token transfers.
     *
     * @param context Encoded data from validatePaymasterUserOp.
     * @param actualGasCost Actual gas cost in wei (gasUsed * gasPrice) as reported by EntryPoint.
     */
    function postOp(bytes calldata context, uint256 actualGasCost) external {
        if (msg.sender != i_entryPoint) revert ERC20Paymaster__NotEntryPoint();

        // decode context: sender, token, exchangeRate, preFundCharged, userOpHash
        (address sender, address token, uint256 exchangeRate, uint256 preFundCharged, bytes32 userOpHash) =
            abi.decode(context, (address, address, uint256, uint256, bytes32));

        // Convert actual gas cost (wei) into token units using same exchange rate scaling
        // tokenCost = actualGasCost * exchangeRate / 1e18
        uint256 actualCostInTokens = (actualGasCost * exchangeRate) / 1e18;

        // Determine net settlement
        if (actualCostInTokens >= preFundCharged) {
            // user owes more than pre-funded amount -> pull difference from user to treasury
            uint256 delta = actualCostInTokens - preFundCharged;
            SafeTransferLib.safeTransferFrom(token, sender, treasury, delta);
        } else if (preFundCharged > actualCostInTokens) {
            // refund the excess pre-fund from treasury back to user
            uint256 refund = preFundCharged - actualCostInTokens;
            SafeTransferLib.safeTransferFrom(token, treasury, sender, refund);
        }

        emit UserOperationSponsored(userOpHash, sender, token, actualCostInTokens);
    }

    /**
     * @dev Pack validationData in the expected format:
     *      [ sigFailed (1 bit at LSB) | reserved | validUntil (48 bits) | validAfter (48 bits) | ... ]
     *      This is a simplified packing used for demo purposes.
     */
    function packValidationData(bool sigFailed, uint48 validUntil, uint48 validAfter) internal pure returns (uint256) {
        // Place validAfter at high bits to avoid collision with sigFailed bit.
        // Layout chosen for readability. Adjust if EntryPoint expects a different layout.
        return (uint256(validAfter) << 208) | (uint256(validUntil) << 160) | (sigFailed ? 1 : 0);
    }

    /// Allow this contract to receive native ETH for paymaster use.
    receive() external payable {}
}
