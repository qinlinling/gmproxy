"""Python facade for the Go-core GM secure client adapter.

All SM2/SM3/SM4/HKDF operations are executed by the test-owned Go adapter,
which calls only the production wrappers under internal/gmcrypto.
"""

from .go_adapter import GoAdapterError, GoCoreClient
from .http_client import SecureGatewayClient, VirtualKey

__all__ = ["GoAdapterError", "GoCoreClient", "SecureGatewayClient", "VirtualKey"]
