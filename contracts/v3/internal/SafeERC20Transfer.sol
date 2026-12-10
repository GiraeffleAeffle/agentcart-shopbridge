// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @notice Minimal ERC-20 transfer and EIP-3009 helper tolerating non-standard void returns.
library SafeERC20Transfer {
    error TokenTransferFailed();
    error TokenBalanceDeltaMismatch(uint256 expected, uint256 actual);

    function safeTransfer(address token, address to, uint256 amount) internal {
        if (!tryTransfer(token, to, amount)) revert TokenTransferFailed();
    }

    function tryTransfer(address token, address to, uint256 amount) internal returns (bool) {
        if (amount == 0) return true;
        (bool ok, bytes memory data) = token.call(abi.encodeWithSelector(0xa9059cbb, to, amount));
        return ok && (data.length == 0 || (data.length >= 32 && abi.decode(data, (bool))));
    }

    function safeTransferFromExact(address token, address from, address to, uint256 amount) internal {
        uint256 beforeBal = balanceOf(token, to);
        (bool ok, bytes memory data) = token.call(abi.encodeWithSelector(0x23b872dd, from, to, amount));
        if (!ok || !(data.length == 0 || (data.length >= 32 && abi.decode(data, (bool))))) {
            revert TokenTransferFailed();
        }
        uint256 delta = balanceOf(token, to) - beforeBal;
        if (delta != amount) revert TokenBalanceDeltaMismatch(amount, delta);
    }

    function receiveWithAuthorizationExact(
        address token,
        address from,
        address to,
        uint256 amount,
        uint256 validAfter,
        uint256 validBefore,
        bytes32 nonce,
        uint8 v,
        bytes32 r,
        bytes32 s
    ) internal {
        uint256 beforeBal = balanceOf(token, to);
        // EIP-3009 receiveWithAuthorization(address,address,uint256,uint256,uint256,bytes32,uint8,bytes32,bytes32)
        (bool ok, bytes memory data) = token.call(
            abi.encodeWithSelector(0xef55bec6, from, to, amount, validAfter, validBefore, nonce, v, r, s)
        );
        if (!ok || !(data.length == 0 || (data.length >= 32 && abi.decode(data, (bool))))) {
            revert TokenTransferFailed();
        }
        uint256 delta = balanceOf(token, to) - beforeBal;
        if (delta != amount) revert TokenBalanceDeltaMismatch(amount, delta);
    }

    function balanceOf(address token, address account) internal view returns (uint256) {
        (bool ok, bytes memory data) = token.staticcall(abi.encodeWithSelector(0x70a08231, account));
        if (!ok || data.length < 32) revert TokenTransferFailed();
        return abi.decode(data, (uint256));
    }
}
