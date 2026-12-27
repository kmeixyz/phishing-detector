"""Scan orchestration.

Sub-collectors run concurrently and are isolated from each other: each is
wrapped so that an exception, a hang or a hard timeout produces a failed
result rather than propagating. Half of these lookups time out on any given
run against real phishing infrastructure, and the scan still has to finish.

`scan_events` yields progress as each collector lands, which is what the
interface streams. `scan` is the blocking convenience wrapper.
"""

from __future__ import annotations

import logging
from concurrent.futures import FIRST_COMPLETED, Future, ThreadPoolExecutor, wait
from functools import partial
from time import monotonic
from typing import Callable, Iterator

from ..config import (ENVELOPE, HostScanRefused, containerised, host_scanning_allowed,
                      refuse_host_scan_message, shared_instance)
from ..urls import parse
from . import asn, ctlog, dns_records, favicon, http_chain, rdap, render, tls
from .base import (FAILED, SKIPPED, TIMEOUT, CollectorResult, EvidenceBundle,
                   load_cached, new_bundle)

# Display order, which is also the order the interface lists them in.
COLLECTOR_ORDER = (
    "HTTP chain", "TLS certificate", "DNS A / AAAA", "DNS MX / NS",
    "RDAP", "WHOIS fallback", "ASN / geo", "CT log history", "Favicon", "JS render",
)

_log = logging.getLogger("phishing_detector.collector")

# "auto" renders only when the plain fetch came back looking client-rendered,
# which is the only case where rendering buys anything. "off" never renders;
# "force" always does. All three are still subject to PHISHING_DETECTOR_ALLOW_JS.
RENDER_OFF, RENDER_AUTO, RENDER_FORCE = "off", "auto", "force"

# The collectors that need nothing but the URL, and so can all start at once.
# Everything else in COLLECTOR_ORDER depends on one of these having landed.
INDEPENDENT: tuple[tuple[str, Callable[[str], CollectorResult]], ...] = (
    ("HTTP chain", http_chain.collect),
    ("TLS certificate", tls.collect),
    ("DNS A / AAAA", dns_records.collect_addresses),
    ("DNS MX / NS", dns_records.collect_mail_and_ns),
    ("RDAP", rdap.collect_rdap),
    ("CT log history", ctlog.collect),
)


# The end of the scan budget kept for the steps that need the collectors'
# answers first: ASN needs an address, the icon needs the page, WHOIS needs
# RDAP to have failed. Capped at a quarter of the budget for short budgets.
DEPENDENT_RESERVE_S = 12.0
BUDGET_SPENT = "the scan budget was spent"
NOT_NEEDED = "not needed, RDAP answered"
# How long the registry has the question to itself. Most answer in under two
# seconds; past this WHOIS is asked as well and the first record wins, instead
# of the check sitting through the registry's whole timeout first.
WHOIS_HEDGE_S = 4.0


def _about(detail: str, where: str) -> str:
    """A status line, saying so when it is about where a redirect led."""
    return f"{detail} (for {where}, where the address leads)" if where else detail


def _guard(name: str, fn: Callable[[], CollectorResult]) -> CollectorResult:
    """No sub-collector may take the run down with it.

    A collector's own failures (a timeout, a refused connection) are written
    as evidence and never get here. What does is a fault, and its message can
    carry paths and internal names, so a shared instance shows the visitor the
    exception's type only and keeps the rest for the log.
    """
    try:
        result = fn()
        if not isinstance(result, CollectorResult):
            raise TypeError(f"returned {type(result).__name__}, not a CollectorResult")
        return result
    except Exception as exc:  # noqa: BLE001 - deliberate: hostile input, unknown failure modes
        _log.warning("collector %s failed", name, exc_info=True)
        detail = type(exc).__name__ if shared_instance() else f"{type(exc).__name__}: {exc}"
        return CollectorResult(name=name, status=FAILED, detail=detail)


def _should_render(bundle: EvidenceBundle, mode: str) -> bool:
    """Whether rendering is worth the risk for this particular page.

    RENDER_FORCE has been earned upstream: `web/app.py::_render_permitted` only
    grants it after a scan without JavaScript already came back inconclusive.

    RENDER_AUTO has not. It decides from the fetched HTML -- content the scanned
    page controls -- so a page shaped as a script-heavy empty shell authorises
    its own execution on the very first scan. That is the shape a client-side
    kit has, which is exactly why auto-render is useful and exactly why it
    cannot be trusted to the page. It is therefore allowed only where execution
    is contained: inside the container, where the evidence lives in a volume and
    nothing reaches the host. On the host, an unearned render is refused.
    """
    if mode == RENDER_OFF:
        return False
    if not render.available()[0]:
        return False
    if mode == RENDER_FORCE:
        return True
    if not containerised():
        return False

    http = bundle.data("HTTP chain")
    html = http.get("html", "")
    if not html:
        return False
    # Cheap proxy for "the body is a shell that JavaScript fills in": very
    # little text, but scripts present to produce it.
    from bs4 import BeautifulSoup
    soup = BeautifulSoup(html, "lxml")
    return len(soup.get_text(strip=True)) < 200 and soup.find("script") is not None


def scan_events(url: str, use_cache: bool = True,
                render_mode: str = RENDER_AUTO) -> Iterator[tuple[str, object]]:
    """Yield ('collector', CollectorResult) then ('bundle', EvidenceBundle)."""
    if use_cache:
        cached = load_cached(url)
        # A bundle collected without rendering cannot answer a request that
        # wants it, so fall through to a fresh scan instead of serving one that
        # is missing the evidence being asked for.
        stale = (render_mode == RENDER_FORCE
                 and render.available()[0]
                 and cached is not None
                 and not cached.get("JS render").ok)
        if cached is not None and not stale:
            for name in COLLECTOR_ORDER:
                if name in cached.results:
                    yield "collector", cached.results[name]
            yield "bundle", cached
            return

    # Only a fresh fetch writes a live page to disk, so the containment guard
    # belongs here rather than above the cache check — otherwise a cache hit
    # for an already-scanned URL refuses too, even though it stores nothing.
    if not host_scanning_allowed():
        raise HostScanRefused(refuse_host_scan_message())

    bundle = new_bundle(url)
    p = parse(url)

    # Not a `with` block: leaving one waits for every worker, including the
    # ones the budget below has already given up on. A collector that is still
    # inside a socket call when the deadline passes is reported as timed out
    # and then left to finish on its own thread; the scan moves on without it.
    # Room for every lookup twice over: after a cross-domain redirect the
    # second set starts while the first may still hold its workers.
    pool = ThreadPoolExecutor(max_workers=2 * len(INDEPENDENT))
    # The dependent steps get their own workers: collectors the budget gave
    # up on can still be holding every one of `pool`'s.
    tail = ThreadPoolExecutor(max_workers=3)
    try:
        started = monotonic()
        waiting = {pool.submit(_guard, name, partial(fn, url)): name for name, fn in INDEPENDENT}
        budget = ENVELOPE.total_scan_timeout_s
        # The budget is the whole check's, and the scan page says so. The
        # collectors stop at `deadline`; what is left after it is a reserve
        # for ASN, the icon and WHOIS, which need a collector's answer first
        # and are each given only what remains.
        finish_by = started + budget
        deadline = finish_by - min(DEPENDENT_RESERVE_S, budget / 4)

        subject = url      # the address the lookups describe
        where = ""         # its hostname, once a redirect has moved it
        settled = False    # whether the page fetch has said which address that is
        tail_waiting: dict[Future, str] = {}
        tail_started: set[str] = set()

        def finished(result: CollectorResult) -> tuple[str, object]:
            bundle.results[result.name] = result
            return "collector", result

        def start_tail(name: str, fn: Callable[[], CollectorResult],
                       minimum: float = 0.25) -> CollectorResult | None:
            """Start a dependent step, or return why it was not started."""
            tail_started.add(name)
            if finish_by - monotonic() < minimum:
                return CollectorResult(name, SKIPPED, BUDGET_SPENT)
            tail_waiting[tail.submit(_guard, name, fn)] = name
            return None

        def dependents() -> Iterator[CollectorResult]:
            """Start each dependent step as soon as what it needs is known.

            Each needs one collector, not all of them: the icon needs the
            page, ASN an address, WHOIS a registry that failed. Waiting for
            the slowest source first put all three on the end of every check.
            """
            if not settled:
                return
            outstanding = set(waiting.values())
            http_data = bundle.data("HTTP chain")
            if "Favicon" not in tail_started:
                if http_data:
                    skipped = start_tail("Favicon", lambda: favicon.collect(
                        http_data.get("final_url") or url, http_data.get("html", ""),
                        deadline_s=max(0, finish_by - monotonic())))
                else:
                    tail_started.add("Favicon")
                    skipped = CollectorResult("Favicon", SKIPPED, "page was not fetched")
                if skipped:
                    yield skipped
            if "ASN / geo" not in tail_started and "DNS A / AAAA" not in outstanding:
                addresses = bundle.data("DNS A / AAAA").get("a_records") or []
                if addresses:
                    skipped = start_tail("ASN / geo", lambda: asn.collect(
                        addresses[0], lifetime=max(0, finish_by - monotonic())))
                else:
                    tail_started.add("ASN / geo")
                    skipped = CollectorResult("ASN / geo", FAILED, "no address resolved")
                if skipped:
                    yield skipped
            if "WHOIS fallback" not in tail_started:
                skipped = None
                if "RDAP" not in outstanding and bundle.get("RDAP").ok:
                    tail_started.add("WHOIS fallback")
                    skipped = CollectorResult("WHOIS fallback", SKIPPED, NOT_NEEDED)
                elif "RDAP" not in outstanding or monotonic() >= hedge_at:
                    if parse(subject).is_ip_host:
                        tail_started.add("WHOIS fallback")
                        skipped = CollectorResult("WHOIS fallback", SKIPPED,
                                                  "hostname is an IP literal")
                    else:
                        skipped = start_tail("WHOIS fallback",
                                             partial(rdap.collect_whois, subject), minimum=2)
                if skipped:
                    yield skipped

        rdap_started, hedge_at = started, started + WHOIS_HEDGE_S
        while waiting or tail_waiting:
            now = monotonic()
            wake = [deadline] if waiting else []
            if tail_waiting:
                wake.append(finish_by)
            if settled and "WHOIS fallback" not in tail_started:
                wake.append(hedge_at)
            done, _ = wait([*waiting, *tail_waiting], timeout=max(0, min(wake) - now),
                           return_when=FIRST_COMPLETED)

            # The page first: where it leads decides whether the other answers
            # that arrived with it are kept.
            for fut in sorted(done, key=lambda f: waiting.get(f) != "HTTP chain"):
                if fut in tail_waiting:
                    name = tail_waiting.pop(fut)
                    result = fut.result()
                    yield finished(result)
                    # The registry was slow enough for WHOIS to be asked as
                    # well, and WHOIS has the record. Stop waiting for it.
                    if name == "WHOIS fallback" and result.ok:
                        for late in [f for f, n in waiting.items() if n == "RDAP"]:
                            del waiting[late]
                            late.cancel()
                            waited = monotonic() - rdap_started
                            yield finished(CollectorResult(
                                "RDAP", TIMEOUT, _about(f"timeout after {waited:.0f}s", where),
                                elapsed_s=round(waited, 3)))
                    continue
                if fut not in waiting:   # replaced by a lookup of the destination
                    continue
                name = waiting.pop(fut)
                result = fut.result()
                if name != "HTTP chain":
                    result.detail = _about(result.detail, where)
                yield finished(result)

                if name == "RDAP" and result.ok:
                    # WHOIS was asked in case, and is not needed after all.
                    for spare in [f for f, n in tail_waiting.items() if n == "WHOIS fallback"]:
                        del tail_waiting[spare]
                        spare.cancel()
                        yield finished(CollectorResult("WHOIS fallback", SKIPPED, NOT_NEEDED))

                if name == "HTTP chain":
                    settled = True
                    # --- the page is somewhere else ------------------------
                    # After a redirect to another domain the page belongs to
                    # the destination, but registration, certificate, DNS and
                    # CT were all looked up for the address submitted -- the
                    # shortener, the open redirect, the aged domain someone
                    # bought to front a kit. So they are looked up again for
                    # the destination, inside what is left of the budget, and
                    # replace the first answers. `evidence_follows_final` on
                    # the chain tells the rules that registration now
                    # describes the page.
                    #
                    # Every first answer is replaced: one the destination gave,
                    # or a timeout recorded against the destination. A bundle
                    # holding the destination's DNS beside the redirector's
                    # registration would describe neither site, and the
                    # destination decides how long its own DNS and port 443
                    # take, so a kit could stall one and be judged on the aged
                    # redirector. That is also why first answers still on their
                    # way are dropped here rather than waited for.
                    final = result.data.get("final_url", "") if result.ok else ""
                    final_reg = parse(final).registrable if final else ""
                    if (final_reg and final_reg != p.registrable
                            and not result.data.get("destination_unreached")
                            and deadline - monotonic() > 2):
                        for first in waiting:
                            first.cancel()
                        waiting = {pool.submit(_guard, other, partial(fn, final)): other
                                   for other, fn in INDEPENDENT if other != "HTTP chain"}
                        for other in waiting.values():
                            bundle.results.pop(other, None)
                        result.data["evidence_follows_final"] = True
                        subject, where = final, parse(final).hostname
                        rdap_started = monotonic()
                        hedge_at = rdap_started + WHOIS_HEDGE_S

            now = monotonic()
            if waiting and now >= deadline:
                # A collector that answered while the last batch was being
                # reported is taken on the next pass, not called a timeout.
                for fut in [f for f in waiting if not f.done()]:
                    name = waiting.pop(fut)
                    fut.cancel()
                    yield finished(CollectorResult(
                        name=name, status=TIMEOUT,
                        detail=(f"no answer in time (for {where}, where the address leads)"
                                if where else f"exceeded {budget:.0f}s scan budget")))
                    settled = settled or name == "HTTP chain"
            if tail_waiting and now >= finish_by:
                for fut in [f for f in tail_waiting if not f.done()]:
                    name = tail_waiting.pop(fut)
                    fut.cancel()
                    yield finished(CollectorResult(name, TIMEOUT, BUDGET_SPENT))
            for result in dependents():
                yield finished(result)

        # Rendering last, and only when it adds something. It is the one step
        # that executes attacker-controlled code, so it never runs speculatively.
        if _should_render(bundle, render_mode):
            render_result = _guard("JS render", lambda: render.collect(url))
        else:
            usable, why = render.available()
            if not usable:
                why_not = why
            elif render_mode == RENDER_AUTO:
                why_not = "not needed, the page returned real markup"
            else:
                why_not = "rendering disabled for this scan"
            render_result = CollectorResult(name="JS render", status=SKIPPED, detail=why_not)
        bundle.results["JS render"] = render_result
        bundle.envelope = dict(ENVELOPE.with_javascript(render_result.ok).as_rows())
        yield "collector", render_result
    finally:
        pool.shutdown(wait=False, cancel_futures=True)
        tail.shutdown(wait=False, cancel_futures=True)

    bundle.save()
    yield "bundle", bundle


def scan(url: str, use_cache: bool = True,
         render_mode: str = RENDER_AUTO) -> EvidenceBundle:
    bundle: EvidenceBundle | None = None
    for kind, payload in scan_events(url, use_cache=use_cache, render_mode=render_mode):
        if kind == "bundle":
            bundle = payload  # type: ignore[assignment]
    if bundle is None:   # scan_events always ends with its bundle; not an assert, which -O strips
        raise RuntimeError("scan finished without an evidence bundle")
    return bundle


def registration(bundle: EvidenceBundle) -> dict:
    """Whichever of RDAP or WHOIS answered, or {} if neither did."""
    for name in ("RDAP", "WHOIS fallback"):
        r = bundle.results.get(name)
        if r and r.ok and r.data.get("domain_age_days") is not None:
            return r.data
    return {}
