"""Read what a tool says it does from its name and description, conservatively.

Used to check behavior annotations against the tool's own words. A tool is
classified only when its leading verb is unambiguous; anything else is
"unknown", because a false accusation of inconsistency is worse than a miss.
"""

from enum import StrEnum
import re

from mcp_types import Tool


class ToolIntent(StrEnum):
    READ = "read"
    DESTRUCTIVE = "destructive"
    UNKNOWN = "unknown"


_DESTRUCTIVE_VERBS = frozenset({"delete", "destroy", "erase"})
# Destructive only as a name verb ("drop_table"); in prose "drop a file in" or "wipe the filters" is milder.
_DESTRUCTIVE_NAME_ONLY = frozenset({"drop", "wipe"})
_READ_VERBS = frozenset(
    {
        "count",
        "describe",
        "fetch",
        "find",
        "get",
        "list",
        "lookup",
        "query",
        "read",
        "retrieve",
        "search",
        "show",
        "view",
    }
)
# Any of these in a read-named tool means it may also change something ("get_or_create").
_CHANGE_WORDS = frozenset(
    {
        "add",
        "apply",
        "approve",
        "archive",
        "assign",
        "cancel",
        "clear",
        "close",
        "copy",
        "create",
        "disable",
        "edit",
        "enable",
        "end",
        "execute",
        "generate",
        "hide",
        "import",
        "insert",
        "invite",
        "merge",
        "modify",
        "move",
        "post",
        "publish",
        "put",
        "reject",
        "remove",
        "rename",
        "replace",
        "reset",
        "restore",
        "run",
        "save",
        "send",
        "set",
        "start",
        "stop",
        "submit",
        "sync",
        "update",
        "upload",
        "upsert",
        "write",
    }
    | _DESTRUCTIVE_VERBS
    | _DESTRUCTIVE_NAME_ONLY
)
_ALL_VERBS = _READ_VERBS | _CHANGE_WORDS
_LEAD_ADVERBS = frozenset({"permanently", "irreversibly", "completely", "safely"})
# A tool that previews, simulates or plans an action does not perform it.
_NON_MUTATING_QUALIFIERS = frozenset({"dry", "estimate", "plan", "preview", "simulate", "validate"})
_CAMEL_BOUNDARY = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")
_SEPARATORS = re.compile(r"[^A-Za-z0-9]+")
_WORD = re.compile(r"[A-Za-z]+")


def _name_tokens(name: str) -> list[str]:
    return [token.lower() for token in _SEPARATORS.split(_CAMEL_BOUNDARY.sub(" ", name)) if token]


def _base_verb(word: str) -> str:
    """Map "deletes"/"lists"/"retrieves" to the verb; leave other words alone."""
    for suffix in ("es", "s"):
        stem = word[: -len(suffix)]
        if word.endswith(suffix) and stem in _ALL_VERBS:
            return stem
    return word


def _name_verb(name: str) -> str | None:
    # The verb leads the name, or follows one namespace token ("github_delete_repo").
    for token in _name_tokens(name)[:2]:
        if token in _ALL_VERBS:
            return token
    return None


def _description_verb(description: str | None) -> str | None:
    words = [word.lower() for word in _WORD.findall(description or "")[:3]]
    while words and words[0] in _LEAD_ADVERBS:
        words.pop(0)
    if not words:
        return None
    verb = _base_verb(words[0])
    return verb if verb in _ALL_VERBS else None


def _description_words(description: str | None) -> list[str]:
    return [word.lower() for word in _WORD.findall(description or "")]


def _mentions_change(words: list[str]) -> bool:
    """Whether any word of the description names a changing action ("…and, if absent, create it")."""
    return any(_base_verb(word) in _CHANGE_WORDS for word in words)


def tool_intent(tool: Tool) -> ToolIntent:
    """Classify a tool as clearly reading, clearly destructive, or unknown.

    A description that opens with a verb decides over the name: "delete_person_preview" described as
    "Create a non-mutating snapshot" is not a delete. A preview or dry run of a delete is not one either.
    """
    name_tokens = _name_tokens(tool.name)
    name_verb = _name_verb(tool.name)
    description_verb = _description_verb(tool.description)
    words = _description_words(tool.description)
    # An explicit "Delete…" description wins over a qualifier that may be a noun ("delete_plan").
    if description_verb in _DESTRUCTIVE_VERBS:
        return ToolIntent.DESTRUCTIVE
    if (set(name_tokens) | set(words[:1])) & _NON_MUTATING_QUALIFIERS:
        return ToolIntent.UNKNOWN
    if description_verb is not None:
        # A description repeating the name's verb ("drop_table": "Drop a table.") keeps the name's evidence.
        destructive = description_verb in _DESTRUCTIVE_VERBS or (
            description_verb == name_verb and name_verb in _DESTRUCTIVE_NAME_ONLY
        )
    else:
        destructive = name_verb in _DESTRUCTIVE_VERBS | _DESTRUCTIVE_NAME_ONLY
    if destructive:
        return ToolIntent.DESTRUCTIVE
    if name_verb in _READ_VERBS:
        changes = set(name_tokens) & _CHANGE_WORDS
        if not changes and not _mentions_change(words):
            return ToolIntent.READ
    return ToolIntent.UNKNOWN


# Money-moving and outbound-send intent, read from the tool name only. A tool is money-moving when its leading verb
# releases a payment and its name says what moves: "charge_card", "refund_payment", "create_payout". Preparing one
# ("draft_payment", "quote_transfer") moves nothing, and neither does a noun phrase ("payment_link", "pay_period").
_MONEY_NOUNS = frozenset(
    {
        "cash",
        "charge",
        "charges",
        "disbursement",
        "disbursements",
        "funds",
        "money",
        "payment",
        "payments",
        "payout",
        "payouts",
        "refund",
        "refunds",
        "remittance",
        "wire",
        "wires",
    }
)
# Verbs that move money on their own, with no money noun: "charge_card", "pay_invoice", "refund".
_MONEY_VERBS = frozenset({"charge", "disburse", "pay", "payout", "refund", "remit"})
# Who or what such a verb acts on. Anything else after it is a noun phrase: "pay_period", "charge_history".
_MONEY_VERB_OBJECTS = frozenset(
    {
        "bill",
        "bills",
        "beneficiary",
        "card",
        "contractor",
        "customer",
        "employee",
        "invoice",
        "invoices",
        "merchant",
        "order",
        "recipient",
        "supplier",
        "user",
        "vendor",
    }
)
# Verbs that move money only with a money noun: "capture_payment", not "capture_screenshot".
_RELEASE_VERBS = _MONEY_VERBS | frozenset(
    {
        "approve",
        "capture",
        "create",
        "execute",
        "initiate",
        "issue",
        "make",
        "process",
        "release",
        "send",
        "submit",
        "transfer",
        "withdraw",
    }
)
# A money noun names the payment only at the end of the name or before one of these: "submit_payment_order",
# "send_money_to_user". Anything else makes it a noun phrase for another thing: "payment_link", "cash_account".
_MONEY_NOUN_CONTINUATIONS = frozenset(
    {"batch", "for", "from", "now", "on", "order", "orders", "to", "using", "via", "with"}
)
# One word that may stand between the verb and the money noun: "create_instant_payout", "send_bulk_payments".
_MONEY_NOUN_MODIFIERS = frozenset(
    {"ach", "bulk", "domestic", "instant", "international", "new", "outbound", "outgoing", "recurring", "scheduled"}
)
# Preparing, quoting or simulating a payment changes data at most; releasing it is a separate step.
_PREPARE_WORDS = _NON_MUTATING_QUALIFIERS | frozenset({"calculate", "draft", "drafts", "prepare", "quote", "stage"})
_SEND_VERBS = frozenset({"forward", "publish", "reply", "send"})
# Prepared documents that a send verb delivers: "send_draft", "send_quote", "send_estimate".
_SENT_DOCUMENTS = frozenset({"draft", "drafts", "estimate", "estimates", "quote", "quotes"})
_FORWARDED_OBJECTS = frozenset(
    {"document", "documents", "email", "emails", "file", "files", "mail", "message", "messages", "thread", "threads"}
)
# Verbs that start a signature request ("create_signature_request"); reading or cancelling one sends nothing.
_SIGNATURE_REQUEST_VERBS = frozenset({"create", "send", "submit"})
_LEAD_VERBS = _ALL_VERBS | _RELEASE_VERBS | _SEND_VERBS | frozenset({"request"})


def _ends_or_continues(after: list[str]) -> bool:
    """Whether the object phrase ends here or goes on only with a continuation ("_to_user", "_order")."""
    return not after or after[0] in _MONEY_NOUN_CONTINUATIONS


def _lead(tokens: list[str]) -> tuple[str, list[str]] | None:
    """Return the leading verb and the tokens after it; the verb may follow one namespace token."""
    for position, token in enumerate(tokens[:2]):
        if token in _LEAD_VERBS:
            return token, tokens[position + 1 :]
    return None


def moves_money(tool: Tool) -> bool:
    """Whether the tool's name says it releases a payment: charges, pays, refunds, transfers funds or pays out."""
    tokens = _name_tokens(tool.name)
    lead = _lead(tokens)
    if lead is None or set(tokens) & _PREPARE_WORDS:
        return False
    verb, rest = lead
    if verb not in _RELEASE_VERBS:
        return False
    # A money verb with its object decides first: "charge_card_with_payment_method" charges a card.
    if verb in _MONEY_VERBS and (not rest or rest[0] in _MONEY_VERB_OBJECTS):
        return True
    # Otherwise the money noun must be the verb's object, after at most one modifier ("create_instant_payout"):
    # "create_report_for_payments" creates a report.
    start = 1 if rest[:1] and rest[0] in _MONEY_NOUN_MODIFIERS else 0
    if len(rest) <= start or rest[start] not in _MONEY_NOUNS:
        return False
    return _ends_or_continues(rest[start + 1 :])


def sends_outbound(tool: Tool) -> bool:
    """Whether the tool's name says it sends something that cannot be unsent: a message, a post, a signature request."""
    tokens = _name_tokens(tool.name)
    lead = _lead(tokens)
    if lead is None:
        return False
    verb, rest = lead
    # A draft or quote after a send verb is what gets sent ("send_draft", "send_quote"); anywhere else the tool
    # only prepares it ("draft_reply", "create_draft_signature_request").
    before = tokens[: len(tokens) - len(rest) - 1]
    sent = _SENT_DOCUMENTS if verb in _SEND_VERBS else frozenset()
    if (set(before) | {verb}) & _PREPARE_WORDS or (set(rest) - sent) & _PREPARE_WORDS:
        return False
    if verb == "forward":
        # "forward" also names computations ("forward_geocode", "forward_pass"); only forwarding mail counts.
        return not rest or rest[0] in _FORWARDED_OBJECTS
    if verb in _SEND_VERBS:
        return True
    # A signature request must be the object: "create_signature_request", not "create_signature_request_template".
    if not rest or rest[0] not in {"signature", "signatures"}:
        return False
    if verb == "request":
        return _ends_or_continues(rest[1:])
    requested = verb in _SIGNATURE_REQUEST_VERBS and rest[1:2] in (["request"], ["requests"])
    return requested and _ends_or_continues(rest[2:])
