"""Authentication abstractions for SAS RAM REST API requests."""

from typing import Protocol

from pydantic import SecretStr

from sas_ram_mcp.credentials import ChainedCredentialProvider
from sas_ram_mcp.errors import AuthenticationError


class AuthProvider(Protocol):
    """Protocol for supplying HTTP authentication headers to ``RAMClient``."""

    async def get_headers(self) -> dict[str, str]:
        """Return HTTP headers needed to authenticate an outgoing request."""
        ...


class NullAuthProvider:
    """No-op authentication provider used when no credentials are configured."""

    async def get_headers(self) -> dict[str, str]:
        return {}

    def __repr__(self) -> str:
        return "NullAuthProvider()"


class BearerTokenAuthProvider:
    """Bearer-token authentication provider backed by an in-memory ``SecretStr``."""

    def __init__(self, token: SecretStr | None) -> None:
        self._token = token

    async def get_headers(self) -> dict[str, str]:
        if self._token is None:
            return {}
        raw_token = self._token.get_secret_value().strip()
        if not raw_token:
            return {}
        return {"Authorization": f"Bearer {raw_token}"}

    def __repr__(self) -> str:
        configured = self._token is not None and bool(self._token.get_secret_value().strip())
        return f"BearerTokenAuthProvider(configured={configured})"


class RequestBearerAuthProvider:
    """AuthProvider holding exactly one caller's SAS Viya bearer token.

    Instances are created per MCP request for remote Streamable HTTP and are never
    shared across callers. The token is stored as ``SecretStr`` and never rendered.
    """

    def __init__(self, token: SecretStr) -> None:
        if not token.get_secret_value().strip():
            raise AuthenticationError("Caller bearer token is empty.")
        self._token = token

    async def get_headers(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {self._token.get_secret_value().strip()}"}

    def __repr__(self) -> str:
        return "RequestBearerAuthProvider(configured=True)"


class CredentialAuthProvider:
    """Request-time AuthProvider backed by a ``ChainedCredentialProvider``."""

    def __init__(
        self,
        chain: ChainedCredentialProvider,
        *,
        base_url: str | None = None,
    ) -> None:
        self._chain = chain
        self._base_url = base_url

    async def get_headers(self) -> dict[str, str]:
        result = self._chain.resolve_all(base_url=self._base_url)
        if result.credential is None:
            return {}
        raw_token = result.credential.access_token.get_secret_value().strip()
        if not raw_token:
            return {}
        return {"Authorization": f"{result.credential.token_type} {raw_token}"}

    def __repr__(self) -> str:
        return f"CredentialAuthProvider(chain={self._chain!r})"
