// SPDX-License-Identifier: MIT
pragma solidity ^0.8.19;

import {PackedUserOperation} from "lib/account-abstraction/contracts/interfaces/PackedUserOperation.sol";

/**
 * @title PaymasterWithNoValidation
 * @notice Minimal paymaster that unconditionally sponsors all user operations.
 *         Only ensures the EntryPoint is the caller and that the contract has funds.
 *         For testing and demo purposes only — not secure for production.
 */
contract PaymasterWithNoValidation {
    /*//////////////////////////////////////////////////////////////
                                 TYPES
    //////////////////////////////////////////////////////////////*/
    address immutable i_entryPoint;

    /*//////////////////////////////////////////////////////////////
                            STATE VARIABLES
    //////////////////////////////////////////////////////////////*/

    /*//////////////////////////////////////////////////////////////
                                 EVENTS
    //////////////////////////////////////////////////////////////*/

    /*//////////////////////////////////////////////////////////////
                                 ERRORS
    //////////////////////////////////////////////////////////////*/
    error PaymasterWithNoValidation__NotEntryPoint();
    error PaymasterWithNoValidation__InsufficientFunds();

    /*CONSTRUCTOR*/
    constructor(address _entrypoint) {
        i_entryPoint = _entrypoint;
    }

    /*//////////////////////////////////////////////////////////////
                               FUNCTIONS
    //////////////////////////////////////////////////////////////*/

    /**
     * @notice Validates user operation sponsorship. Performs no authentication.
     * @dev Used for unconditional gas sponsorship during testing.
     * @param userOp The packed user operation.
     * @param userOpHash The hash of the user operation (unused).
     * @param requiredAmount Minimum ETH required for gas prefunding.
     * @return validationData Always returns 0 (valid).
     * @return context Empty context since no follow-up is needed.
     */
    function validatePaymasterUserOp(
        PackedUserOperation calldata userOp,
        bytes32 userOpHash,
        uint256 requiredAmount
    ) external view returns (uint256 validationData, bytes memory context) {
        if (msg.sender != i_entryPoint) revert PaymasterWithNoValidation__NotEntryPoint();
        if (address(this).balance < requiredAmount) revert PaymasterWithNoValidation__InsufficientFunds();
        return (0, "");
    }

    /**
     * @notice Post-operation hook called by EntryPoint after execution.
     * @dev No refund or logging is implemented.
     */
    function postOp(bytes calldata /* context */, uint256 /* actualGasCost */) external {
        if (msg.sender != i_entryPoint) revert PaymasterWithNoValidation__NotEntryPoint();
    }

    receive() external payable {}
}
