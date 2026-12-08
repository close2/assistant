"""JSON schemas for structured outputs.

Mirrored by gatekeeper/src/extraction.rs, which re-validates everything
strictly: the gatekeeper never trusts this process.
"""

KINDS = [
    "order_confirmation",
    "shipping_notice",
    "delivery_notice",
    "invoice",
    "payment_confirmation",
    "payment_reminder",
    "domain_renewal",
    "medical_invoice",
    "insurance_correspondence",
    "other",
]


def _nullable(t: str) -> dict:
    return {"type": [t, "null"]}


# The API limits union-typed (nullable) parameters, so optional strings use ""
# for "not present". The gatekeeper treats empty strings as absent.
_STR = {"type": "string"}


TRIAGE_SCHEMA = {
    "type": "object",
    "properties": {
        "relevant": {"type": "boolean"},
        "kinds": {"type": "array", "items": {"type": "string", "enum": KINDS}},
        "reason": {"type": "string"},
    },
    "required": ["relevant", "kinds", "reason"],
    "additionalProperties": False,
}

_DOMAIN = {
    "type": "object",
    "properties": {"name": {"type": "string"}, "paid_until": _STR},
    "required": ["name", "paid_until"],
    "additionalProperties": False,
}

_MEDICAL = {
    "type": "object",
    "properties": {
        "provider": _STR,
        "patient": _STR,
        "treatment_date": _STR,
    },
    "required": ["provider", "patient", "treatment_date"],
    "additionalProperties": False,
}

_DOC = {
    "type": "object",
    "properties": {
        "kind": {"type": "string", "enum": KINDS},
        "vendor_name": _STR,
        "vendor_domain": _STR,
        "order_number": _STR,
        "invoice_number": _STR,
        "document_date": _STR,
        "due_date": _STR,
        "amount_total": _nullable("number"),
        "currency": _STR,
        "payment_status": {"type": "string", "enum": ["paid", "unpaid", "unknown"]},
        "payment_method": _STR,
        "iban": _STR,
        "payment_reference": _STR,
        "carrier": _STR,
        "tracking_number": _STR,
        "tracking_url": _STR,
        "expected_delivery": _STR,
        "items": {"type": "array", "items": {"type": "string"}},
        "tax_category": {"type": "string", "enum": ["computer", "other"]},
        "tax_category_reason": {"type": "string"},
        "domains": {"type": "array", "items": _DOMAIN},
        "medical": {"anyOf": [_MEDICAL, {"type": "null"}]},
        "attachment_filename": _STR,
        "confidence": {"type": "number"},
    },
    "required": [
        "kind", "vendor_name", "vendor_domain", "order_number", "invoice_number", "document_date",
        "due_date", "amount_total", "currency", "payment_status", "payment_method", "iban",
        "payment_reference", "carrier", "tracking_number", "tracking_url", "expected_delivery",
        "items", "tax_category", "tax_category_reason", "domains", "medical", "attachment_filename",
        "confidence",
    ],
    "additionalProperties": False,
}

EXTRACTION_SCHEMA = {
    "type": "object",
    "properties": {
        "summary": {"type": "string"},
        "documents": {"type": "array", "items": _DOC},
    },
    "required": ["summary", "documents"],
    "additionalProperties": False,
}
