"""Token prices (USD per million tokens) used for spend accounting/guards.

Cache writes (5 min TTL) cost 1.25x input, cache reads 0.05x input. The
Batch API halves everything.
"""

PRICES = {
    # model: (input, output)
    "claude-opus-5-5": (4.0, 20.0),
    "claude-opus-5": (5.0, 25.0),
    "claude-opus-4-8": (5.0, 25.0),
    "claude-sonnet-5-5": (2.0, 10.0),
    "claude-sonnet-5": (2.0, 10.0),
    "claude-haiku-5-5": (0.10, 0.50),
    "claude-fable-5-2": (8.0, 40.0),
}
DEFAULT = (8.0, 40.0)  # unknown model (e.g. a fallback): assume expensive


def cost_usd(model: str, usage: dict, batch: bool) -> float:
    inp, out = PRICES.get(model, DEFAULT)
    c = (
        usage.get("input_tokens", 0) * inp
        + usage.get("cache_creation_input_tokens", 0) * inp * 1.25
        + usage.get("cache_read_input_tokens", 0) * inp * 0.05
        + usage.get("output_tokens", 0) * out
    ) / 1_000_000
    return c * (0.5 if batch else 1.0)


def estimate_usd(model: str, request_chars: int, pdf_bytes: int, expected_output: int, batch: bool) -> float:
    """Conservative pre-flight estimate for budget checks."""
    inp, out = PRICES.get(model, DEFAULT)
    pages = (pdf_bytes // 60_000) + (1 if pdf_bytes else 0)
    in_tokens = request_chars / 3 + pages * 2500
    out_tokens = expected_output
    return (in_tokens * inp + out_tokens * out) / 1_000_000 * (0.5 if batch else 1.0)
