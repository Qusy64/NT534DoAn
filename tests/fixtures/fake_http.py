"""HTTP session gia lap de kiem thu cac client sandbox ma khong can mang."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable


@dataclass
class FakeResponse:
    status_code: int = 200
    payload: Any = None
    text: str = ""

    def json(self) -> Any:
        if self.payload is None:
            raise ValueError("khong phai JSON")
        return self.payload

    def raise_for_status(self) -> None:
        if self.status_code >= 400:
            raise RuntimeError(f"HTTP {self.status_code}")


@dataclass
class FakeSession:
    """Dinh tuyen theo tien to duong dan; ghi lai moi request de assert."""

    routes: dict[str, Callable[..., FakeResponse]] = field(default_factory=dict)
    calls: list[tuple[str, str, dict]] = field(default_factory=list)

    def _dispatch(self, method: str, url: str, **kwargs: Any) -> FakeResponse:
        self.calls.append((method, url, kwargs))
        for prefix, handler in self.routes.items():
            if prefix in url:
                return handler(url=url, **kwargs)
        return FakeResponse(status_code=404, text=f"khong co route cho {url}")

    def get(self, url: str, **kwargs: Any) -> FakeResponse:
        return self._dispatch("GET", url, **kwargs)

    def post(self, url: str, **kwargs: Any) -> FakeResponse:
        return self._dispatch("POST", url, **kwargs)
