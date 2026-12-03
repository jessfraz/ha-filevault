"""Bounded, fixed-route HTTP client; no credential submission methods."""

import json

from aiohttp import ClientSession, ClientTimeout

from ._app_kit.origin import InvalidBackendURL as InvalidBackendURL
from ._app_kit.origin import normalize_backend_url as normalize_backend_url
from ._app_kit.transport import ResponseTooLarge, read_bounded
from ._app_kit.versions import ReleaseVersion
from .const import MAX_RESPONSE_BYTES, REQUEST_TIMEOUT_SECONDS
from .models import Status, parse_status


class InvalidAuth(ValueError):
    """Read-only service credential rejected."""


class FileVaultClient:
    def __init__(self, session: ClientSession, origin: str, token: str) -> None:
        self._session = session
        self._origin = normalize_backend_url(origin)
        self._token = token

    async def status(self) -> tuple[Status, ReleaseVersion | None]:
        data = await self._get_json("/v1/status")
        status = parse_status(data)
        try:
            version = ReleaseVersion.parse(data.get("version"))
        except ValueError:
            version = None
        return status, version

    async def system(self) -> dict[str, object]:
        return await self._get_json("/v1/system")

    async def _get_json(self, path: str) -> dict[str, object]:
        async with self._session.get(
            self._origin + path,
            headers={"Authorization": "Bearer " + self._token},
            timeout=ClientTimeout(total=REQUEST_TIMEOUT_SECONDS),
            allow_redirects=False,
        ) as response:
            if response.status in {401, 403}:
                raise InvalidAuth("Status credential rejected")
            if response.status != 200:
                raise ValueError("Status service unavailable")
            try:
                body = await read_bounded(
                    response.content, MAX_RESPONSE_BYTES, chunk_size=1024
                )
            except ResponseTooLarge as err:
                raise ValueError("Status response too large") from err
            data = json.loads(body)
            if not isinstance(data, dict):
                raise ValueError("Invalid service response")
            return data
