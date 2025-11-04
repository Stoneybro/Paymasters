// SPDX-License-Identifier: MIT
pragma solidity ^0.8.19;

import {PackedUserOperation} from "lib/account-abstraction/contracts/interfaces/PackedUserOperation.sol";

/**
 * @title PaymasterWithWhiteList
 * @notice Simple paymaster that sponsors only whitelisted accounts.
 *         Only the owner can modify the whitelist. No signature verification.
 *         Intended for controlled testing or limited environments.
 */
contract PaymasterWithWhiteList {
    /*//////////////////////////////////////////////////////////////
                                 TYPES
    //////////////////////////////////////////////////////////////*/
    address immutable i_entryPoint;
    address immutable i_owner;
    mapping(address => bool) public whiteListed;

    /*//////////////////////////////////////////////////////////////
                            STATE VARIABLES
    //////////////////////////////////////////////////////////////*/

    /*//////////////////////////////////////////////////////////////
                                 EVENTS
    //////////////////////////////////////////////////////////////*/
    event AccountWhiteListed(address indexed user);
    event AccountRemoved(address indexed user);

    /*//////////////////////////////////////////////////////////////
                                 ERRORS
    //////////////////////////////////////////////////////////////*/
    error PaymasterWithWhiteList__NotEntryPoint();
    error PaymasterWithWhiteList__InsufficientFunds();
    error PaymasterWithWhiteList__NotOwner();

    /*CONSTRUCTOR*/
    constructor(address _entrypoint, address _owner) {
        i_entryPoint = _entrypoint;
        i_owner = _owner;
    }

    /*//////////////////////////////////////////////////////////////
                               FUNCTIONS
    //////////////////////////////////////////////////////////////*/

    /**
     * @notice Validate paymaster sponsorship for a whitelisted account.
     * @dev EntryPoint calls this before execution. Only whitelisted senders are accepted.
     * @param userOp Packed user operation.
     * @param userOpHash Hash of the user operation (unused).
     * @param requiredAmount Native amount required to cover gas.
     * @return validationData Packed validation bits.
     * @return context Context data for postOp (empty here).
     */
    function validatePaymasterUserOp(
        PackedUserOperation calldata userOp,
        bytes32 userOpHash,
        uint256 requiredAmount
    ) external view returns (uint256 validationData, bytes memory context) {
        if (msg.sender != i_entryPoint) revert PaymasterWithWhiteList__NotEntryPoint();

        // Only sponsor if the user is whitelisted.
        if (!whiteListed[userOp.sender]) return (1, "");

        // Ensure paymaster has enough funds.
        if (address(this).balance < requiredAmount) revert PaymasterWithWhiteList__InsufficientFunds();

        // 0 means validation passed.
        return (0, "");
    }

    /**
     * @notice Add an account to the whitelist.
     * @param user The account to whitelist.
     */
    function whiteListAccount(address user) external {
        if (msg.sender != i_owner) revert PaymasterWithWhiteList__NotOwner();
        whiteListed[user] = true;
        emit AccountWhiteListed(user);
    }

    /**
     * @notice Remove an account from the whitelist.
     * @param user The account to remove.
     */
    function removeAccount(address user) external {
        if (msg.sender != i_owner) revert PaymasterWithWhiteList__NotOwner();
        whiteListed[user] = false;
        emit AccountRemoved(user);
    }

    /**
     * @notice Called by EntryPoint after the operation is executed.
     * @dev Currently no post-operation logic.
     */
    function postOp(bytes calldata /* context */, uint256 /* actualGasCost */) external {
        if (msg.sender != i_entryPoint) revert PaymasterWithWhiteList__NotEntryPoint();
    }

    receive() external payable {}
}
