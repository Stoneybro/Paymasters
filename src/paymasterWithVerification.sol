// SPDX-License-Identifier: MIT
pragma solidity ^0.8.19;

import {PackedUserOperation} from "lib/account-abstraction/contracts/interfaces/PackedUserOperation.sol";
import {ECDSA} from "lib/openzeppelin-contracts/contracts/utils/cryptography/ECDSA.sol";
import {MessageHashUtils} from "lib/openzeppelin-contracts/contracts/utils/cryptography/MessageHashUtils.sol";

/**
 * @title PaymasterWithVerification
 * @notice Simple paymaster that authorises sponsorship windows via off-chain signatures.
 *         Minimal validation path only. Designed to be called by an EntryPoint-like contract.
 * @author Zion Livingstone
 */
contract PaymasterWithVerification {
    /*//////////////////////////////////////////////////////////////
                                 TYPES
    //////////////////////////////////////////////////////////////*/

    /*//////////////////////////////////////////////////////////////
                            STATE VARIABLES
    //////////////////////////////////////////////////////////////*/
    address immutable i_entryPoint;
    address public owner;
    mapping(address => bool) public signers;

    event SignerAdded(address indexed signer);
    event SignerRemoved(address indexed signer);

    /*//////////////////////////////////////////////////////////////
                                 EVENTS
    //////////////////////////////////////////////////////////////*/

    /*//////////////////////////////////////////////////////////////
                                 ERRORS
    //////////////////////////////////////////////////////////////*/
    error PaymasterWithVerification__NotEntryPoint();
    error PaymasterWithVerification__InsufficientFunds();
    error PaymasterWithVerification__NotOwner();
    error PaymasterWithVerification__InvalidPaymasterData();

    /*MODIFIER*/
    modifier onlyOwner() {
        if (msg.sender != owner) revert PaymasterWithVerification__NotOwner();
        _;
    }

    /*CONSTRUCTOR*/

    constructor(address _entrypoint, address[] memory _signers) {
        i_entryPoint = _entrypoint;
        owner = msg.sender;
        for (uint256 i = 0; i < _signers.length; i++) {
            signers[_signers[i]] = true;
            emit SignerAdded(_signers[i]);
        }
    }

    /*//////////////////////////////////////////////////////////////
                               FUNCTIONS
    //////////////////////////////////////////////////////////////*/

    function addSigner(address signer) external onlyOwner {
        signers[signer] = true;
        emit SignerAdded(signer);
    }

    function removeSigner(address signer) external onlyOwner {
        signers[signer] = false;
        emit SignerRemoved(signer);
    }

    /**
     * @notice Validate a packed user operation using an off-chain signature.
     * @param userOp Packed user operation (from EntryPoint).
     * @param userOpHash Hash of the user operation (provided by EntryPoint).
     * @param requiredAmount Wei amount EntryPoint expects the paymaster to cover/hold.
     * @return validationData Packed validation bits and validity window.
     * @return context Returned context for postOp (empty here).
     *
     * Expected paymasterAndData layout (this contract's simple convention):
     * - bytes 0..19   : paymaster address (ignored here)
     * - bytes 20..25  : validUntil (6 bytes)
     * - bytes 26..31  : validAfter (6 bytes)
     * - bytes 32..    : signature (64 or 65 bytes)
     *
     * Adjust parsing if you use a different encoding.
     */
    function validatePaymasterUserOp(
        PackedUserOperation calldata userOp,
        bytes32 userOpHash,
        uint256 requiredAmount
    ) external view returns (uint256 validationData, bytes memory context) {
        if (msg.sender != i_entryPoint) revert PaymasterWithVerification__NotEntryPoint();

        // Ensure paymaster has enough native balance to cover requiredAmount.
        // Revert if balance is insufficient.
        if (address(this).balance < requiredAmount) revert PaymasterWithVerification__InsufficientFunds();

        bytes calldata pm = userOp.paymasterAndData;

        // minimal length check: we need at least 32 (header) + 64 (compact signature) bytes.
        // we parse up to byte 32 so require pm.length >= 32 + 64
        if (pm.length < 52 + 64) revert PaymasterWithVerification__InvalidPaymasterData();

        // Parse validity window (6 bytes each)
        uint48 validUntil = uint48(bytes6(pm[20:26]));
        uint48 validAfter = uint48(bytes6(pm[26:32]));

        // Remaining bytes are signature
        bytes calldata signature = pm[32:];

        // Construct the hash the signer signed: include chainid to avoid cross-chain replay
        bytes32 hash = keccak256(abi.encode(userOpHash, validUntil, validAfter, block.chainid));

        // Prefix with Ethereum signed message header and recover signer
        bytes32 ethSignedHash = MessageHashUtils.toEthSignedMessageHash(hash);
        address recoveredSigner = ECDSA.recover(ethSignedHash, signature);
        bool isValidSigner = signers[recoveredSigner];

        validationData = packValidationData(!isValidSigner, validUntil, validAfter);

        // No postOp context required for verifying-only paymaster
        context = "";

        return (validationData, context);
    }

    function postOp(bytes calldata context, uint256 /* actualGasCost */) external {
        if (msg.sender != i_entryPoint) revert PaymasterWithVerification__NotEntryPoint();
        // No-op for verifying-mode paymaster in this minimal example.
        // If you later add ERC-20 settlement or logging, decode `context` and handle settlement here.
    }

    function packValidationData(
        bool sigFailed,
        uint48 validUntil,
        uint48 validAfter
    ) internal pure returns (uint256) {
        return (uint256(validAfter) << 208) | (uint256(validUntil) << 160) | (sigFailed ? 1 : 0);
    }

    receive() external payable {}
}
