"""Preset `Network` configurations composed on `spectre.core.system.Network`."""

from __future__ import annotations

from ..core.system import Network


def clean() -> Network:
    """Reliable per-link FIFO network with no faults (`Network()`)."""
    return Network()


def flaky() -> Network:
    """Flaky asynchronous network: 5% drop, 2% duplicate, out-of-order delivery."""
    return Network().drop(0.05).duplicate(0.02).reorder(True)


def chaos() -> Network:
    """Full chaos network: 5% drop, 2% duplicate, reordering, 1% crash, 2% partition."""
    return (
        Network()
        .drop(0.05)
        .duplicate(0.02)
        .reorder(True)
        .crash(0.01)
        .partition(0.02)
    )


class _UtilNetwork:
    """Preset `Network` configurations for common testing profiles."""

    clean = staticmethod(clean)
    flaky = staticmethod(flaky)
    chaos = staticmethod(chaos)


__all__ = ["_UtilNetwork", "chaos", "clean", "flaky"]
