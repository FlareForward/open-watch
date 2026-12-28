"""A small read-only Ethereum JSON-RPC client."""

from __future__ import annotations

import http.client
import json
import socket
from typing import Any, Callable, Dict, List, Optional
import urllib.error
import urllib.request

from . import __version__


Transport = Callable[[Dict[str, Any]], Dict[str, Any]]
READ_METHODS = {
    "eth_call",
    "eth_getStorageAt",
    "eth_getCode",
    "eth_blockNumber",
    "eth_chainId",
}
MAX_RESPONSE_BYTES = 4 * 1024 * 1024


class RpcError(Exception):
    """The chain did not return a usable JSON-RPC result."""

    def __init__(
        self,
        message: str,
        code: Optional[int] = None,
        data: Any = None,
    ):
        super().__init__(message)
        self.code = code
        self.message = message
        self.data = data


class Rpc:
    """Send the read-only calls used by Open Watch over HTTP."""

    def __init__(self, url: str, timeout: int = 20, transport: Optional[Transport] = None):
        self.url = url
        self.timeout = timeout
        self.transport = transport or self._http_transport
        self._next_id = 1
        self._block_tag = "latest"

    def _http_transport(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        request = urllib.request.Request(
            self.url,
            data=body,
            headers={
                "Content-Type": "application/json",
                "User-Agent": f"openwatch/{__version__}",
            },
            method="POST",
        )
        with urllib.request.urlopen(request, timeout=self.timeout) as response:
            raw = response.read(MAX_RESPONSE_BYTES + 1)
        if len(raw) > MAX_RESPONSE_BYTES:
            raise RpcError("The chain returned too much data.")
        return json.loads(raw.decode("utf-8"))

    def call(self, method: str, params: List[Any]) -> Any:
        if method not in READ_METHODS:
            raise RpcError("Open Watch only makes read-only chain calls.")
        payload = {
            "jsonrpc": "2.0",
            "id": self._next_id,
            "method": method,
            "params": params,
        }
        self._next_id += 1
        try:
            response = self.transport(payload)
        except RpcError:
            raise
        except (
            urllib.error.HTTPError,
            urllib.error.URLError,
            http.client.HTTPException,
            TimeoutError,
            socket.timeout,
            OSError,
        ):
            raise RpcError("Could not read the chain right now.") from None
        except (json.JSONDecodeError, UnicodeDecodeError, TypeError, ValueError):
            raise RpcError("The chain returned unreadable data.") from None

        if not isinstance(response, dict):
            raise RpcError("The chain returned unreadable data.")
        if response.get("error") is not None:
            error = response["error"]
            if not isinstance(error, dict):
                raise RpcError("The chain returned unreadable data.")
            code = error.get("code")
            message = error.get("message")
            if type(code) is not int or not isinstance(message, str):
                raise RpcError("The chain returned unreadable data.")
            raise RpcError(message, code=code, data=error.get("data"))
        if "result" not in response:
            raise RpcError("The chain returned unreadable data.")
        return response["result"]

    def get_code(self, addr: str) -> str:
        result = self.call("eth_getCode", [addr, self._block_tag])
        if not isinstance(result, str):
            raise RpcError("The chain returned unreadable contract code.")
        return result

    def get_storage(self, addr: str, slot: str) -> str:
        result = self.call("eth_getStorageAt", [addr, slot, self._block_tag])
        if not isinstance(result, str):
            raise RpcError("The chain returned unreadable contract storage.")
        return result

    def eth_call(self, to: str, data: str) -> str:
        result = self.call("eth_call", [{"to": to, "data": data}, self._block_tag])
        if not isinstance(result, str):
            raise RpcError("The chain returned unreadable call data.")
        return result

    def block_number(self) -> int:
        return self._hex_number("eth_blockNumber", [])

    def pin_block(self, block: int) -> None:
        """Use one block tag for every state read that follows."""
        if type(block) is not int or block < 0:
            raise RpcError("The chain returned an unreadable block number.")
        self._block_tag = hex(block)

    def chain_id(self) -> int:
        return self._hex_number("eth_chainId", [])

    def _hex_number(self, method: str, params: List[Any]) -> int:
        result = self.call(method, params)
        if (
            not isinstance(result, str)
            or not result.startswith("0x")
            or len(result) == 2
        ):
            raise RpcError("The chain returned an unreadable number.")
        try:
            return int(result, 16)
        except ValueError:
            raise RpcError("The chain returned an unreadable number.") from None
