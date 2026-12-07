import base64
import binascii
import json
from datetime import (
    datetime,
    timezone,
)
from typing import Callable, TypeVar

T = TypeVar("T")
SortValue = datetime | int | None

DEFAULT_LIST_LIMIT = 50
MAX_LIST_LIMIT = 200


class InvalidCursor(ValueError):
    pass


def as_utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)

    return value.astimezone(timezone.utc)


def encode_cursor(
    sort_value: SortValue,
    tiebreaker: str,
) -> str:
    payload = json.dumps(
        [
            as_utc(sort_value).isoformat() if isinstance(sort_value, datetime) else sort_value,
            tiebreaker,
        ]
    )

    return base64.urlsafe_b64encode(
        payload.encode("utf-8")
    ).decode("ascii")


def decode_cursor(
    cursor: str,
) -> tuple[SortValue, str]:
    try:
        raw = base64.urlsafe_b64decode(
            cursor.encode("ascii")
        )
        sort_text, tiebreaker = json.loads(raw)

        if not isinstance(tiebreaker, str):
            raise ValueError

        sort_value = (
            None
            if sort_text is None
            else sort_text
            if type(sort_text) is int
            else as_utc(
                datetime.fromisoformat(sort_text)
            )
        )
    except (
        ValueError,
        TypeError,
        binascii.Error,
        UnicodeError,
    ) as exc:
        raise InvalidCursor(
            "Cursor is not valid."
        ) from exc

    return sort_value, tiebreaker


def paginate(
    items: list[T],
    *,
    sort_key: Callable[[T], SortValue],
    id_key: Callable[[T], str],
    limit: int,
    cursor: str | None,
    newest_first: bool = True,
) -> tuple[list[T], str | None]:
    """Keyset-paginate items already ordered in the requested direction.

    Time and identity use the same direction. Undated items sort last.
    The cursor is the position of the last item returned, so inserts
    between requests do not shift later pages.
    """

    remaining = items

    if cursor is not None:
        after_time, after_id = decode_cursor(cursor)

        def is_after(item: T) -> bool:
            item_time = sort_key(item)
            item_id = id_key(item)

            if item_time is None or after_time is None:
                if item_time is None and after_time is None:
                    return item_id < after_id if newest_first else item_id > after_id

                return item_time is None

            item_value = as_utc(item_time) if isinstance(item_time, datetime) else item_time
            if type(item_value) is not type(after_time):
                raise InvalidCursor("Cursor does not match the requested order.")
            item_key = (item_value, item_id)
            cursor_key = (after_time, after_id)
            return item_key < cursor_key if newest_first else item_key > cursor_key

        remaining = [
            item for item in items if is_after(item)
        ]

    page = remaining[:limit]

    next_cursor = None

    if len(remaining) > limit and page:
        last = page[-1]
        next_cursor = encode_cursor(
            sort_key(last),
            id_key(last),
        )

    return page, next_cursor
