"""Bounded, same-origin HTTP reconnaissance over the safe request stack.

The engine is a service-layer capability, not an HTTP route. It requests only
GETs through ``RedirectController`` and therefore inherits target validation,
DNS/IP pinning, TLS verification, redirect restrictions, response-size limits,
and process-local pacing. It performs passive extraction only: status metadata,
response headers, HTML title, literal server/meta fingerprints, and same-origin
anchors. No payloads are submitted and no content is executed.
"""

from __future__ import annotations

from collections import deque
from collections.abc import Callable
from dataclasses import dataclass
from html.parser import HTMLParser
import math
import re
import time
from urllib.parse import urljoin

from fastapi import HTTPException

from app.core.config import Settings, settings
from app.core.security import TargetPolicy
from app.services.rate_limiter import RateLimitExceededError
from app.services.redirect_controller import RedirectController, RedirectControllerError
from app.services.safe_http_client import (
    ResponseBodyTooLargeError,
    ResponseHeadersTooLargeError,
    SafeHttpClient,
    SafeHttpClientError,
    SafeHttpConnectionError,
    SafeHttpReadTimeout,
    SafeHttpResponse,
)


STOP_COMPLETED = "completed"
STOP_PAGE_LIMIT = "page_limit"
STOP_TIME_BUDGET = "time_budget"

ISSUE_TARGET_REJECTED = "target_rejected"
ISSUE_REDIRECT_REJECTED = "redirect_rejected"
ISSUE_REDIRECT_SCOPE_ESCAPE = "redirect_scope_escape"
ISSUE_RATE_LIMITED = "rate_limited"
ISSUE_READ_TIMEOUT = "read_timeout"
ISSUE_CONNECTION_FAILED = "connection_failed"
ISSUE_RESPONSE_TOO_LARGE = "response_too_large"
ISSUE_REQUEST_FAILED = "request_failed"
ISSUE_TIME_BUDGET = "time_budget"

_MAX_RECON_PAGES = 50
_MAX_LINKS_PER_PAGE = 500
_MAX_TOTAL_LINKS = 5_000
_MAX_DEPTH = 5
_MAX_TIME_BUDGET_SECONDS = 300.0
_MAX_RAW_LINKS = 1_000
_MAX_LINK_LENGTH = 2_048
_MAX_TITLE_LENGTH = 300
_MAX_GENERATOR_LENGTH = 200
_MAX_SERVER_LENGTH = 200
_MAX_CONTENT_TYPE_LENGTH = 256
_MAX_REASON_LENGTH = 128

_REDACTED_HEADER_MARKERS = (
    "authorization",
    "cookie",
    "token",
    "secret",
    "api-key",
    "apikey",
    "session",
    "csrf",
)
_CHARSET_PATTERN = re.compile(r"charset\s*=\s*[\"']?([A-Za-z0-9._:+-]+)", re.IGNORECASE)

_HEADER_TECHNOLOGIES: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("Apache HTTP Server", ("apache",)),
    ("ASP.NET", ("asp.net",)),
    ("Caddy", ("caddy",)),
    ("Cloudflare", ("cloudflare",)),
    ("Express", ("express",)),
    ("Gunicorn", ("gunicorn",)),
    ("Java Servlet", ("servlet", "jsp")),
    ("LiteSpeed", ("litespeed",)),
    ("Microsoft IIS", ("microsoft-iis", "iis")),
    ("Next.js", ("next.js",)),
    ("Nginx", ("nginx",)),
    ("OpenResty", ("openresty",)),
    ("PHP", ("php",)),
    ("Uvicorn", ("uvicorn",)),
)

_GENERATOR_TECHNOLOGIES: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("Drupal", ("drupal",)),
    ("Gatsby", ("gatsby",)),
    ("Ghost", ("ghost",)),
    ("Hugo", ("hugo",)),
    ("Jekyll", ("jekyll",)),
    ("Joomla", ("joomla",)),
    ("Next.js", ("next.js",)),
    ("Nuxt", ("nuxt",)),
    ("Shopify", ("shopify",)),
    ("Squarespace", ("squarespace",)),
    ("Wix", ("wix",)),
    ("WordPress", ("wordpress",)),
)


class _TimeBudgetExceeded(RuntimeError):
    """The scan cannot wait for another outbound request within its budget."""


@dataclass(frozen=True)
class ReconHeader:
    """One response header, with cookie values redacted from stored results."""

    name: str
    value: str

    def as_dict(self) -> dict[str, str]:
        return {"name": self.name, "value": self.value}


@dataclass(frozen=True)
class ReconLink:
    """A unique same-origin link and the depth at which it was first found."""

    url: str
    depth: int

    def as_dict(self) -> dict[str, object]:
        return {"url": self.url, "depth": self.depth}


@dataclass(frozen=True)
class ReconIssue:
    """A controlled, detail-minimized failure for one requested page."""

    url: str
    code: str
    depth: int

    def as_dict(self) -> dict[str, object]:
        return {"url": self.url, "code": self.code, "depth": self.depth}


@dataclass(frozen=True)
class ReconPage:
    """Passive observations from one successfully retrieved, in-scope page."""

    url: str
    final_url: str
    depth: int
    status_code: int
    reason: str
    content_type: str | None
    server: str | None
    title: str | None
    technologies: tuple[str, ...]
    headers: tuple[ReconHeader, ...]
    links: tuple[str, ...]
    redirect_chain: tuple[str, ...]

    def as_dict(self) -> dict[str, object]:
        return {
            "url": self.url,
            "final_url": self.final_url,
            "depth": self.depth,
            "status_code": self.status_code,
            "reason": self.reason,
            "content_type": self.content_type,
            "server": self.server,
            "title": self.title,
            "technologies": list(self.technologies),
            "headers": [header.as_dict() for header in self.headers],
            "links": list(self.links),
            "redirect_chain": list(self.redirect_chain),
        }


@dataclass(frozen=True)
class ReconResult:
    """A bounded reconnaissance result for one authorized origin."""

    target_url: str
    origin: str
    pages: tuple[ReconPage, ...]
    links: tuple[ReconLink, ...]
    issues: tuple[ReconIssue, ...]
    stop_reason: str
    links_truncated: bool

    def as_dict(self) -> dict[str, object]:
        return {
            "target_url": self.target_url,
            "origin": self.origin,
            "pages": [page.as_dict() for page in self.pages],
            "links": [link.as_dict() for link in self.links],
            "issues": [issue.as_dict() for issue in self.issues],
            "stop_reason": self.stop_reason,
            "links_truncated": self.links_truncated,
        }


@dataclass(frozen=True)
class _ParsedDocument:
    title: str | None
    generator: str | None
    links: tuple[str, ...]
    links_truncated: bool


class _DocumentParser(HTMLParser):
    """Collect a title, the first generator meta tag, and bounded anchors."""

    def __init__(self, raw_link_limit: int) -> None:
        super().__init__(convert_charrefs=True)
        self.generator: str | None = None
        self.links: list[str] = []
        self.links_truncated = False
        self._raw_link_limit = raw_link_limit
        self._title_parts: list[str] = []
        self._title_length = 0
        self._in_title = False
        self._title_finished = False

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attributes = {name.lower(): value for name, value in attrs if name}
        if tag == "title" and not self._title_finished:
            self._in_title = True
            return
        if tag == "meta":
            if self.generator is None and (attributes.get("name") or "").strip().lower() == "generator":
                content = (attributes.get("content") or "").strip()
                if content:
                    self.generator = _compact(content, _MAX_GENERATOR_LENGTH)
            return
        if tag in {"a", "area"}:
            href = attributes.get("href")
            if not href:
                return
            if len(self.links) >= self._raw_link_limit:
                self.links_truncated = True
                return
            self.links.append(href)

    def handle_endtag(self, tag: str) -> None:
        if tag == "title" and self._in_title:
            self._in_title = False
            self._title_finished = True

    def handle_data(self, data: str) -> None:
        if not self._in_title or self._title_finished:
            return
        remaining = _MAX_TITLE_LENGTH - self._title_length
        if remaining <= 0:
            return
        piece = data[:remaining]
        self._title_parts.append(piece)
        self._title_length += len(piece)

    @property
    def title(self) -> str | None:
        normalized = " ".join("".join(self._title_parts).split())
        return normalized or None


def _compact(value: str | None, limit: int) -> str | None:
    if value is None:
        return None
    normalized = " ".join(value.split())
    return normalized[:limit] or None


def _first_header(headers: tuple[tuple[str, str], ...], name: str) -> str | None:
    target = name.lower()
    for header_name, value in headers:
        if header_name.lower() == target:
            return value
    return None


def _decode_body(body: bytes, content_type: str | None) -> str:
    charset = "utf-8"
    if content_type:
        match = _CHARSET_PATTERN.search(content_type)
        if match:
            charset = match.group(1)
    try:
        return body.decode(charset, errors="replace")
    except LookupError:
        return body.decode("utf-8", errors="replace")


def _looks_like_html(content_type: str | None, text: str) -> bool:
    if content_type:
        media_type = content_type.split(";", maxsplit=1)[0].strip().lower()
        return media_type in {"text/html", "application/xhtml+xml"}
    prefix = text.lstrip()[:512].lower()
    return prefix.startswith(("<!doctype html", "<html", "<head", "<title"))


def _parse_document(text: str) -> _ParsedDocument:
    parser = _DocumentParser(_MAX_RAW_LINKS)
    try:
        parser.feed(text)
        parser.close()
    except (AssertionError, ValueError):
        # Untrusted markup must not abort the page; retain partial observations.
        pass
    return _ParsedDocument(
        title=parser.title,
        generator=parser.generator,
        links=tuple(parser.links),
        links_truncated=parser.links_truncated,
    )


def _technologies(headers: tuple[tuple[str, str], ...], generator: str | None) -> tuple[str, ...]:
    """Match only literal server, powered-by, and generator values.

    This deliberately does not inspect the body, cookies, paths, or guessed
    versions, so a technology label is never inferred from active behavior.
    """
    header_text = " ".join(
        value
        for value in (
            _first_header(headers, "server"),
            _first_header(headers, "x-powered-by"),
        )
        if value
    ).lower()
    found: list[str] = []
    for name, tokens in _HEADER_TECHNOLOGIES:
        if any(token in header_text for token in tokens):
            found.append(name)
    if generator:
        generator_text = generator.lower()
        for name, tokens in _GENERATOR_TECHNOLOGIES:
            if any(token in generator_text for token in tokens):
                found.append(name)
    return tuple(dict.fromkeys(found))


def _should_redact_header(name: str) -> bool:
    lowered = name.lower()
    return any(marker in lowered for marker in _REDACTED_HEADER_MARKERS)


def _output_headers(headers: tuple[tuple[str, str], ...]) -> tuple[ReconHeader, ...]:
    return tuple(
        ReconHeader(
            name=name,
            value="[redacted]" if _should_redact_header(name) else value,
        )
        for name, value in headers
    )


class ReconnaissanceEngine:
    """Perform a bounded, same-origin, passive HTTP reconnaissance pass.

    One engine instance may be reused, but each ``run`` owns its deadline and
    redirect controller. Concurrent runs would therefore consume separate
    budgets but still share the process-wide outbound limiter through
    ``SafeHttpClient``.
    """

    def __init__(
        self,
        target_policy: TargetPolicy,
        safe_http_client: SafeHttpClient,
        app_settings: Settings = settings,
        *,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self._target_policy = target_policy
        self._safe_http_client = safe_http_client
        self._settings = app_settings
        self._clock = clock
        self._sleep = sleep
        self._validate_settings()

    def run(self, target_url: str) -> ReconResult:
        """Reconnoitre one authorized target without raising on page failures.

        The initial target is validated by ``TargetPolicy`` and invalid or
        prohibited input raises its ``HTTPException``. After that, individual
        page failures become detail-minimized ``ReconIssue`` entries so one
        broken link cannot abort the bounded pass.
        """
        initial = self._target_policy.validate(target_url)
        deadline = self._clock() + self._settings.recon_time_budget_seconds
        controller = RedirectController(
            self._target_policy,
            self._safe_http_client,
            self._settings,
            rate_limit_waiter=lambda seconds: self._wait_for_rate_limit(seconds, deadline),
        )

        queue: deque[tuple[str, int]] = deque([(initial.url, 0)])
        queued_urls = {initial.url}
        pages: list[ReconPage] = []
        links: list[ReconLink] = []
        issues: list[ReconIssue] = []
        discovered_urls: set[str] = set()
        attempts = 0
        links_truncated = False
        stop_reason = STOP_COMPLETED

        while queue:
            if attempts >= self._settings.recon_max_pages:
                stop_reason = STOP_PAGE_LIMIT
                break
            if self._clock() >= deadline:
                stop_reason = STOP_TIME_BUDGET
                break

            requested_url, depth = queue.popleft()
            attempts += 1

            try:
                redirect_result = controller.request(requested_url)
                response = redirect_result.final_response
                if response.origin != initial.origin:
                    issues.append(ReconIssue(requested_url, ISSUE_REDIRECT_SCOPE_ESCAPE, depth))
                    continue

                page, page_links, page_links_truncated = self._analyze_page(
                    response,
                    requested_url=requested_url,
                    depth=depth,
                    redirect_chain=tuple(
                        hop.resolved_destination
                        for hop in redirect_result.hops
                        if hop.resolved_destination is not None
                    ),
                )
            except _TimeBudgetExceeded:
                issues.append(ReconIssue(requested_url, ISSUE_TIME_BUDGET, depth))
                stop_reason = STOP_TIME_BUDGET
                break
            except HTTPException:
                issues.append(ReconIssue(requested_url, ISSUE_TARGET_REJECTED, depth))
                continue
            except RedirectControllerError:
                issues.append(ReconIssue(requested_url, ISSUE_REDIRECT_REJECTED, depth))
                continue
            except RateLimitExceededError:
                issues.append(ReconIssue(requested_url, ISSUE_RATE_LIMITED, depth))
                continue
            except (ResponseBodyTooLargeError, ResponseHeadersTooLargeError):
                issues.append(ReconIssue(requested_url, ISSUE_RESPONSE_TOO_LARGE, depth))
                continue
            except SafeHttpReadTimeout:
                issues.append(ReconIssue(requested_url, ISSUE_READ_TIMEOUT, depth))
                continue
            except SafeHttpConnectionError:
                issues.append(ReconIssue(requested_url, ISSUE_CONNECTION_FAILED, depth))
                continue
            except SafeHttpClientError:
                issues.append(ReconIssue(requested_url, ISSUE_REQUEST_FAILED, depth))
                continue
            except UnicodeError:
                # http.client encodes the request line as ASCII; a non-ASCII
                # discovered URL is a controlled per-page failure, not a crash.
                issues.append(ReconIssue(requested_url, ISSUE_REQUEST_FAILED, depth))
                continue

            pages.append(page)
            links_truncated = links_truncated or page_links_truncated

            for candidate in page_links:
                if len(links) >= self._settings.recon_max_total_links:
                    links_truncated = True
                    break
                if candidate not in discovered_urls:
                    discovered_urls.add(candidate)
                    links.append(ReconLink(candidate, depth + 1))
                if depth < self._settings.recon_max_depth and candidate not in queued_urls:
                    queued_urls.add(candidate)
                    queue.append((candidate, depth + 1))

        return ReconResult(
            target_url=initial.url,
            origin=initial.origin,
            pages=tuple(pages),
            links=tuple(links),
            issues=tuple(issues),
            stop_reason=stop_reason,
            links_truncated=links_truncated,
        )

    def _analyze_page(
        self,
        response: SafeHttpResponse,
        *,
        requested_url: str,
        depth: int,
        redirect_chain: tuple[str, ...],
    ) -> tuple[ReconPage, tuple[str, ...], bool]:
        content_type = _compact(_first_header(response.headers, "content-type"), _MAX_CONTENT_TYPE_LENGTH)
        text = _decode_body(response.body, content_type)
        if _looks_like_html(content_type, text):
            document = _parse_document(text)
        else:
            document = _ParsedDocument(title=None, generator=None, links=(), links_truncated=False)

        page_links, links_truncated = self._same_origin_links(
            response.url,
            response.origin,
            document.links,
        )
        page = ReconPage(
            url=requested_url,
            final_url=response.url,
            depth=depth,
            status_code=response.status_code,
            reason=_compact(response.reason, _MAX_REASON_LENGTH) or "",
            content_type=content_type,
            server=_compact(_first_header(response.headers, "server"), _MAX_SERVER_LENGTH),
            title=document.title,
            technologies=_technologies(response.headers, document.generator),
            headers=_output_headers(response.headers),
            links=page_links,
            redirect_chain=redirect_chain,
        )
        return page, page_links, links_truncated or document.links_truncated

    def _same_origin_links(
        self,
        base_url: str,
        origin: str,
        raw_links: tuple[str, ...],
    ) -> tuple[tuple[str, ...], bool]:
        links: list[str] = []
        seen: set[str] = set()
        truncated = False

        for href in raw_links:
            href = href.strip()
            if not href or len(href) > _MAX_LINK_LENGTH:
                continue
            try:
                resolved = urljoin(base_url, href)
                target = self._target_policy.canonicalize_syntax(resolved)
            except (HTTPException, ValueError):
                continue
            if target.origin != origin or len(target.url) > _MAX_LINK_LENGTH:
                continue
            if target.url in seen:
                continue
            if len(links) >= self._settings.recon_max_links_per_page:
                truncated = True
                break
            seen.add(target.url)
            links.append(target.url)

        return tuple(links), truncated

    def _wait_for_rate_limit(self, seconds: float, deadline: float) -> None:
        if not math.isfinite(seconds) or seconds < 0:
            raise _TimeBudgetExceeded("Invalid rate-limit wait.")
        if seconds >= deadline - self._clock():
            raise _TimeBudgetExceeded("Rate-limit wait would exceed the reconnaissance budget.")
        self._sleep(seconds)

    def _validate_settings(self) -> None:
        if not 1 <= self._settings.recon_max_pages <= _MAX_RECON_PAGES:
            raise ValueError(
                f"recon_max_pages must be between 1 and {_MAX_RECON_PAGES}."
            )
        if not 0 <= self._settings.recon_max_links_per_page <= _MAX_LINKS_PER_PAGE:
            raise ValueError(
                f"recon_max_links_per_page must be between 0 and {_MAX_LINKS_PER_PAGE}."
            )
        if not 0 <= self._settings.recon_max_total_links <= _MAX_TOTAL_LINKS:
            raise ValueError(
                f"recon_max_total_links must be between 0 and {_MAX_TOTAL_LINKS}."
            )
        if not 0 <= self._settings.recon_max_depth <= _MAX_DEPTH:
            raise ValueError(f"recon_max_depth must be between 0 and {_MAX_DEPTH}.")
        budget = self._settings.recon_time_budget_seconds
        if (
            not isinstance(budget, (int, float))
            or not math.isfinite(budget)
            or budget <= 0
            or budget > _MAX_TIME_BUDGET_SECONDS
        ):
            raise ValueError(
                "recon_time_budget_seconds must be finite, positive, and at most "
                f"{_MAX_TIME_BUDGET_SECONDS:g}."
            )
