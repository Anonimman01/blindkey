"""Универсальный провайдер для upstream-API вне списка встроенных (`type = "custom"`).

Та же модель, что у встроенных Bearer-провайдеров (GitHub, OpenAI, Vercel, Cloudflare):
клиент токена не видит, путь к upstream берётся из фиксированной таблицы по api_name,
а не из запроса клиента (только это и защищает от SSRF). Разница в том, что у custom
провайдера таблицу маршрутов (`[providers.<имя>.routes.<api_name>]`) и формат токена
задаёт оператор в config.toml, а не разработчик в коде — для self-hosted/внутренних API,
которых нет во встроенном списке (в т.ч. офлайн-окружения без доступа к публичным API).

Формат токена здесь обязательно общий (печатаемые ASCII без пробелов, 8..4096 символов):
никаких сведений о реальном формате секрета заранее нет, а эти рамки уже достаточно
строгие, чтобы токен нельзя было использовать для CRLF-инъекции в заголовок.
"""
from __future__ import annotations

import re
from collections.abc import Mapping

from gatekeeper.server.providers.base import ProviderError
from gatekeeper.server.providers.bearer import BearerProvider, Route

# Печатаемые ASCII без пробела/управляющих символов (0x21..0x7e) — безопасно для заголовка
# Authorization, не навязывает конкретный префикс/алфавит реального провайдера.
TOKEN_RE = re.compile(r"^[!-~]{8,4096}$")


class CustomProvider(BearerProvider):
    """`display_name`/`routes`/`host` приходят из config.toml, а не заданы в коде."""

    TOKEN_RE = TOKEN_RE

    def __init__(self, token: str, routes: Mapping[str, Route], *,
                display_name: str, host: str, port: int = 443) -> None:
        self.name = display_name
        # У встроенных Bearer-провайдеров ROUTES — ClassVar (таблица зашита в коде);
        # у custom она приходит из config.toml и поэтому обязана быть per-instance.
        self.ROUTES = routes  # type: ignore[misc]
        if not host:
            raise ProviderError(f"custom provider {display_name!r} requires upstream_host")
        if not isinstance(token, str) or not self.TOKEN_RE.fullmatch(token):
            raise ProviderError(f"invalid {self.name} token format")
        self._token = token
        self.host = host
        self.port = port
