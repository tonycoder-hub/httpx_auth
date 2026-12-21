from typing import Generator

import pytest

import httpx
from pytest_httpx import HTTPXMock

import httpx_auth


class NewRequestApiKey(httpx.Auth, httpx_auth.SupportMultiAuth):
    """Authentication sending a new request instead of the provided one."""

    def auth_flow(
        self, request: httpx.Request
    ) -> Generator[httpx.Request, httpx.Response, None]:
        authenticated_request = httpx.Request(
            request.method, request.url, headers=request.headers
        )
        authenticated_request.headers["X-API-Key"] = "my_provided_api_key"
        yield authenticated_request


class ChallengeAuth(httpx.Auth, httpx_auth.SupportMultiAuth):
    """Authentication retrying the request once the server answers with a 401."""

    def auth_flow(
        self, request: httpx.Request
    ) -> Generator[httpx.Request, httpx.Response, None]:
        response = yield request
        if response.status_code == 401:
            request.headers["Authorization"] = "Challenge response"
            yield request


@pytest.mark.asyncio
async def test_request_yielded_by_authentication_is_sent(httpx_mock: HTTPXMock):
    auth = NewRequestApiKey() + httpx_auth.HeaderApiKey(
        "my_other_api_key", header_name="X-Api-Key2"
    )

    httpx_mock.add_response(
        url="https://authorized_only",
        method="GET",
        match_headers={
            "X-API-Key": "my_provided_api_key",
            "X-Api-Key2": "my_other_api_key",
        },
    )

    async with httpx.AsyncClient() as client:
        await client.get("https://authorized_only", auth=auth)


@pytest.mark.asyncio
async def test_authentication_challenge_is_answered(httpx_mock: HTTPXMock):
    auth = ChallengeAuth() + httpx_auth.HeaderApiKey("my_provided_api_key")

    httpx_mock.add_response(
        url="https://authorized_only",
        method="GET",
        match_headers={"X-API-Key": "my_provided_api_key"},
        status_code=401,
    )
    httpx_mock.add_response(
        url="https://authorized_only",
        method="GET",
        match_headers={
            "Authorization": "Challenge response",
            "X-API-Key": "my_provided_api_key",
        },
    )

    async with httpx.AsyncClient() as client:
        response = await client.get("https://authorized_only", auth=auth)

    assert response.status_code == 200
