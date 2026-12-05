"""Реестр провайдеров."""
from __future__ import annotations

from collections.abc import Mapping

from gatekeeper.server.providers.base import Provider, ProviderError
from gatekeeper.server.providers.bearer import Route
from gatekeeper.server.providers.cloudflare import CloudflareProvider
from gatekeeper.server.providers.custom import CustomProvider
from gatekeeper.server.providers.github import GitHubProvider
from gatekeeper.server.providers.openai import OpenAIProvider
from gatekeeper.server.providers.telegram import TelegramProvider
from gatekeeper.server.providers.vercel import VercelProvider

# Встроенные провайдеры (готовый код, фиксированные маршруты). "custom" — отдельный тип:
# маршруты и формат секрета для него задаются в config.toml, а не в коде (см. providers/custom.py).
KNOWN_PROVIDERS = ("telegram", "github", "openai", "vercel", "cloudflare")
CUSTOM_PROVIDER_TYPE = "custom"


def create_provider(
    kind: str, secret: str, host: str | None = None, port: int = 443, *,
    display_name: str | None = None, routes: Mapping[str, Route] | None = None,
) -> Provider:
    """`kind` — тип реализации (из KNOWN_PROVIDERS или "custom"); `display_name` —
    имя из config.toml (используется в сообщениях и для нескольких экземпляров одного
    типа); для "custom" обязательны `host` и непустой `routes`."""
    if kind == CUSTOM_PROVIDER_TYPE:
        if not routes:
            raise ProviderError(
                f"custom provider {display_name!r} requires at least one [providers."
                f"{display_name}.routes.<api_name>] entry")
        return CustomProvider(secret, routes, display_name=display_name or "custom",
                              host=host or "", port=port)
    if kind == "telegram":
        return TelegramProvider(secret, host=host or "api.telegram.org", port=port)
    if kind == "github":
        return GitHubProvider(secret, host=host or "api.github.com", port=port)
    if kind == "openai":
        return OpenAIProvider(secret, host=host, port=port)
    if kind == "vercel":
        return VercelProvider(secret, host=host, port=port)
    if kind == "cloudflare":
        return CloudflareProvider(secret, host=host, port=port)
    raise ProviderError(f"unknown provider: {kind}")
