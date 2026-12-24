"""Each page's ENFORCED Content-Security-Policy allows the server shared.js connects to.

The policy is read from the ``<meta>`` tag with an HTML parser, so a URL that only appears in
a comment does not count.
"""

from __future__ import annotations

import re
from html.parser import HTMLParser
from pathlib import Path

_STATIC = Path(__file__).resolve().parents[2] / "docs" / "inspect_static"
_SHARED = _STATIC / "inspect" / "shared.js"

#: Pages that load shared.js for its boot code only. The reason is checked below, not assumed.
_BOOT_ONLY = {"playground"}


class _Page(HTMLParser):
    def __init__(self, path: Path) -> None:
        super().__init__()
        self.policies: list[str] = []
        self.scripts: list[Path] = []
        self._dir = path.parent
        self.feed(path.read_text(encoding="utf-8"))

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        a = dict(attrs)
        if tag == "meta" and (a.get("http-equiv") or "").lower() == "content-security-policy":
            self.policies.append(a.get("content") or "")
        src = a.get("src") or ""
        if tag == "script" and src and "://" not in src:
            self.scripts.append((self._dir / src).resolve())


def _pages_loading_shared() -> dict[str, _Page]:
    pages = {p.parent.name: _Page(p) for p in sorted(_STATIC.rglob("index.html"))}
    return {name: page for name, page in pages.items() if _SHARED in page.scripts}


def _endpoint() -> str:
    found = re.findall(r'^const ELECTRUMX_WSS_URL = "([^"]+)";', _SHARED.read_text(encoding="utf-8"), re.M)
    assert len(found) == 1, f"expected one ELECTRUMX_WSS_URL constant in shared.js, found {found}"
    return found[0]


def _wss_sources(name: str, page: _Page) -> set[str]:
    assert len(page.policies) == 1, f"{name}: expected one CSP meta tag, found {len(page.policies)}"
    directives = [c.split() for c in page.policies[0].split(";") if c.split()]
    connect = [d[1:] for d in directives if d[0] == "connect-src"]
    assert len(connect) == 1, f"{name}: expected one connect-src directive, found {len(connect)}"
    return {source for source in connect[0] if source.startswith("wss:")}


def test_every_connecting_page_allows_exactly_the_endpoint() -> None:
    pages = _pages_loading_shared()
    connecting = sorted(set(pages) - _BOOT_ONLY)
    assert {"inspect", "verify"} <= set(connecting), f"the page scan is broken: {connecting}"
    endpoint = _endpoint()
    allowed = {name: _wss_sources(name, pages[name]) for name in connecting}
    assert allowed == {name: {endpoint} for name in connecting}


def test_the_boot_only_pages_really_do_not_connect() -> None:
    """The exemption's reason: no script of theirs names anything in shared.js that reaches the server."""
    source = _SHARED.read_text(encoding="utf-8")
    # Top-level functions only, each ending at its own closing brace, with line comments dropped.
    functions = re.findall(r"^(?:async )?function (\w+)(.*?)^}", source, re.M | re.S)
    bodies = {name: re.sub(r"^\s*//.*$", "", body, flags=re.M) for name, body in functions}
    reaching = {"ELECTRUMX_WSS_URL", "WebSocket"}
    while True:
        more = {n for n, body in bodies.items() if any(re.search(rf"\b{r}\b", body) for r in reaching)}
        if more <= reaching:
            break
        reaching |= more
    assert "electrumxRpc" in reaching, "the scan of shared.js is broken"

    pages = _pages_loading_shared()
    assert set(pages) >= _BOOT_ONLY, "an exempted page no longer loads shared.js; drop the exemption"
    for name in sorted(_BOOT_ONLY):
        assert _wss_sources(name, pages[name]) == set()
        own = [s for s in pages[name].scripts if s != _SHARED]
        assert own, f"{name}: no scripts of its own found"
        for script in own:
            text = re.sub(r"^\s*//.*$", "", script.read_text(encoding="utf-8"), flags=re.M)
            used = sorted(r for r in reaching if re.search(rf"\b{r}\b", text))
            assert not used, f"{name}/{script.name} can reach the server through {used}"
