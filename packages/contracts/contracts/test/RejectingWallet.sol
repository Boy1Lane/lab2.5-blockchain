// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

contract RejectingWallet {
    address public immutable owner;

    constructor() {
        owner = msg.sender;
    }

    receive() external payable {
        revert("reject ETH");
    }

    function execute(address target, bytes calldata data) external payable {
        require(msg.sender == owner, "not owner");
        (bool success, ) = target.call{value: msg.value}(data);
        require(success, "wallet call failed");
    }
}
