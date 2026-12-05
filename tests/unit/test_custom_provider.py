"""Custom provider: произвольный upstream, описанный в config.toml, без кода.

Та же модель безопасности, что у встроенных Bearer-провайдеров: маршруты (api_name ->
метод+путь upstream) фиксированы в конфиге оператора, а не берутся из запроса клиента.
Разница только в том, что таблицу маршрутов и формат секрета задаёт не разработчик в коде,
а оператор в config.toml (`type = "custom"`) — для API вне встроенного списка, в т.ч.
внутренних/офлайн-сервисов.
"""
import pytest

from gatekeeper.cli.main import main
from gatekeeper.server.config import ConfigError, load_config
from gatekeeper.server.providers import create_provider
from gatekeeper.server.providers.base import ProviderError, UpstreamResponse
from gatekeeper.server.providers.bearer import Route
from gatekeeper.server.providers.custom import CustomProvider

TOKEN = "s3cr3t-token-0123456789"


def _cfg(tmp_path, text):
    f = tmp_path / "config.toml"
    f.write_text(text, "utf-8")
    return load_config(f)


_MINIMAL = '''
[providers.myservice]
type = "custom"
upstream_host = "internal.example.local"
secret_env = "TOK"

[providers.myservice.routes.listThings]
client_method = "GET"
path = "/v1/things"

[providers.myservice.routes.getThing]
client_method = "POST"
method = "GET"
path = "/v1/things/{id}"
params = ["id"]

[providers.myservice.routes.createThing]
client_method = "POST"
method = "POST"
path = "/v1/things"
body = true
'''


def test_config_parses_custom_provider(tmp_path):
    cfg = _cfg(tmp_path, _MINIMAL)
    (pc,) = cfg.effective_providers()
    assert pc.name == "myservice"
    assert pc.effective_type == "custom"
    routes = pc.routes_map()
    assert set(routes) == {"listThings", "getThing", "createThing"}
    assert routes["listThings"].method == "GET"
    # method по умолчанию = client_method, если не задан явно
    assert routes["createThing"].method == "POST"


def test_known_provider_type_defaults_to_its_name(tmp_path):
    """Старое поведение не меняется: [providers.github] без type == github."""
    cfg = _cfg(tmp_path, "[providers.github]\n")
    (pc,) = cfg.effective_providers()
    assert pc.effective_type == "github"
    assert pc.type is None


def test_known_provider_type_can_have_a_different_name(tmp_path):
    """Декорреляция name/type: два провайдера одного встроенного типа под разными именами."""
    cfg = _cfg(tmp_path, '[providers.bot_a]\ntype = "telegram"\nsecret_env = "A"\n'
                        '[providers.bot_b]\ntype = "telegram"\nsecret_env = "B"\n')
    a, b = cfg.effective_providers()
    assert (a.name, a.effective_type) == ("bot_a", "telegram")
    assert (b.name, b.effective_type) == ("bot_b", "telegram")


@pytest.mark.parametrize("text", [
    # routes отсутствуют
    '[providers.myservice]\ntype = "custom"\nupstream_host = "h"\n',
    # upstream_host отсутствует
    '[providers.myservice]\ntype = "custom"\n[providers.myservice.routes.x]\n'
    'client_method = "GET"\npath = "/x"\n',
    # routes задан не-table
    '[providers.myservice]\ntype = "custom"\nupstream_host = "h"\nroutes = 1\n',
    # routes у встроенного типа запрещён
    '[providers.github]\n[providers.github.routes.x]\nclient_method = "GET"\npath = "/x"\n',
    # неизвестный тип
    '[providers.myservice]\ntype = "ftp"\nupstream_host = "h"\n',
    # путь без ведущего "/"
    '[providers.m]\ntype = "custom"\nupstream_host = "h"\n'
    '[providers.m.routes.x]\nclient_method = "GET"\npath = "x"\n',
    # путь с ".."
    '[providers.m]\ntype = "custom"\nupstream_host = "h"\n'
    '[providers.m.routes.x]\nclient_method = "GET"\npath = "/../x"\n',
    # путь с query
    '[providers.m]\ntype = "custom"\nupstream_host = "h"\n'
    '[providers.m.routes.x]\nclient_method = "GET"\npath = "/x?y=1"\n',
    # путь с пробелом
    '[providers.m]\ntype = "custom"\nupstream_host = "h"\n'
    '[providers.m.routes.x]\nclient_method = "GET"\npath = "/x y"\n',
    # неизвестный ключ маршрута
    '[providers.m]\ntype = "custom"\nupstream_host = "h"\n'
    '[providers.m.routes.x]\nclient_method = "GET"\npath = "/x"\nbogus = 1\n',
    # client_method отсутствует
    '[providers.m]\ntype = "custom"\nupstream_host = "h"\n'
    '[providers.m.routes.x]\npath = "/x"\n',
    # параметр не в нижнем регистре
    '[providers.m]\ntype = "custom"\nupstream_host = "h"\n'
    '[providers.m.routes.x]\nclient_method = "POST"\npath = "/x/{ID}"\nparams = ["ID"]\n',
    # placeholder в пути не объявлен в params (ValueError из Route -> ConfigError)
    '[providers.m]\ntype = "custom"\nupstream_host = "h"\n'
    '[providers.m.routes.x]\nclient_method = "POST"\npath = "/x/{id}"\n',
    # невалидное имя api (ключ таблицы routes)
    '[providers.m]\ntype = "custom"\nupstream_host = "h"\n'
    '[providers.m.routes."bad name"]\nclient_method = "GET"\npath = "/x"\n',
])
def test_config_rejects_bad_custom_provider(tmp_path, text):
    with pytest.raises(ConfigError):
        _cfg(tmp_path, text)


def test_too_many_routes_rejected(tmp_path):
    routes = "\n".join(
        f'[providers.m.routes.r{i}]\nclient_method = "GET"\npath = "/r{i}"\n' for i in range(65)
    )
    text = '[providers.m]\ntype = "custom"\nupstream_host = "h"\n' + routes
    with pytest.raises(ConfigError, match="too many routes"):
        _cfg(tmp_path, text)


# ---- CustomProvider: поведение времени выполнения ----

@pytest.fixture()
def custom_provider(tmp_path):
    cfg = _cfg(tmp_path, _MINIMAL)
    (pc,) = cfg.effective_providers()
    return create_provider(pc.effective_type, TOKEN, pc.upstream_host, pc.upstream_port,
                           display_name=pc.name, routes=pc.routes_map())


def test_get_route_without_params(custom_provider):
    req = custom_provider.build_request("listThings", "GET", b"", None)
    assert req.method == "GET"
    assert req.path == "/v1/things"
    assert dict(req.headers)["Authorization"] == f"Bearer {TOKEN}"
    assert TOKEN not in req.path  # секрет только в заголовке


def test_post_route_with_path_param(custom_provider):
    req = custom_provider.build_request("getThing", "POST", b'{"id":"abc-1"}', "application/json")
    assert req.method == "GET"
    assert req.path == "/v1/things/abc-1"


def test_post_route_with_body(custom_provider):
    req = custom_provider.build_request("createThing", "POST", b'{"name":"x"}', "application/json")
    assert req.method == "POST"
    assert req.body == b'{"name":"x"}'


def test_unknown_api_name_rejected(custom_provider):
    with pytest.raises(ProviderError):
        custom_provider.build_request("deleteEverything", "GET", b"", None)


def test_wrong_client_method_rejected(custom_provider):
    with pytest.raises(ProviderError):
        custom_provider.build_request("listThings", "POST", b"", None)


def test_path_traversal_in_param_rejected(custom_provider):
    with pytest.raises(ProviderError):
        custom_provider.build_request("getThing", "POST", b'{"id":".."}', "application/json")


def test_response_leaking_token_is_blocked(custom_provider):
    leaked = UpstreamResponse(200, "application/json", ('{"x":"' + TOKEN + '"}').encode())
    assert custom_provider.filter_response(leaked) is None


def test_clean_response_passes_through(custom_provider):
    clean = UpstreamResponse(200, "application/json", b'{"x":"ok"}')
    assert custom_provider.filter_response(clean) is clean


@pytest.mark.parametrize("token", ["", "short", "has space", "has\ttab", "a" * 5000, "cr\rlf\n"])
def test_bad_token_format_rejected(token):
    with pytest.raises(ProviderError):
        CustomProvider(token, {"x": Route("GET", "GET", "/x")}, display_name="m", host="h")


def test_custom_without_host_rejected():
    with pytest.raises(ProviderError):
        CustomProvider(TOKEN, {"x": Route("GET", "GET", "/x")}, display_name="m", host="")


def test_create_provider_custom_requires_routes():
    with pytest.raises(ProviderError):
        create_provider("custom", TOKEN, "h", 443, display_name="m", routes={})


# ---- CLI: add-client --provider проверяется против реального config.toml ----

def test_add_client_accepts_configured_custom_provider_name(tmp_path, monkeypatch):
    monkeypatch.setenv("TOK", TOKEN)
    cfg_dir, data_dir, cakey = tmp_path / "cfg", tmp_path / "data", tmp_path / "off" / "ca.key"
    cakey.parent.mkdir()
    base = ["--config-dir", str(cfg_dir), "--data-dir", str(data_dir)]
    assert main([*base, "init", "--host", "gw.example", "--ca-key-out", str(cakey)]) == 0
    (cfg_dir / "config.toml").write_text(_MINIMAL, "utf-8")
    out = tmp_path / "bundle"
    assert main([*base, "add-client", "--id", "c1", "--ca-key", str(cakey), "--out", str(out),
                "--provider", "myservice"]) == 0


def test_add_client_rejects_unconfigured_provider_name(tmp_path, capsys):
    cfg_dir, data_dir, cakey = tmp_path / "cfg", tmp_path / "data", tmp_path / "off" / "ca.key"
    cakey.parent.mkdir()
    base = ["--config-dir", str(cfg_dir), "--data-dir", str(data_dir)]
    assert main([*base, "init", "--host", "gw.example", "--ca-key-out", str(cakey)]) == 0
    out = tmp_path / "bundle"
    assert main([*base, "add-client", "--id", "c1", "--ca-key", str(cakey), "--out", str(out),
                "--provider", "doesnotexist"]) == 1
    assert "unknown provider" in capsys.readouterr().err
