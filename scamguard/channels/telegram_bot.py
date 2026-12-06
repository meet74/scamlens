"""Telegram adapter.

Uses long polling: the bot asks Telegram "anything new?" in a loop, so it
runs from a laptop with no public web address.

Handles: text, forwarded messages, photos and image files (screenshots, QR
codes), commands (/start /help /privacy /delete), and taps on the follow-up
buttons (Telegram calls these callback queries).

Run:  TELEGRAM_BOT_TOKEN=... python -m scamguard.channels.telegram_bot
"""

from __future__ import annotations

import logging
import os

from telegram import InlineKeyboardButton, InlineKeyboardMarkup, LinkPreviewOptions, Update
from telegram.ext import (
    Application,
    CallbackQueryHandler,
    CommandHandler,
    ContextTypes,
    MessageHandler,
    filters,
)

from ..ai_judge import MAX_IMAGE_BYTES
from ..config import build_service
from ..models import IncomingMessage, Reply
from ..pipeline import ScamGuardService
from ..reply import detect_language, service_text
from ..envfile import load as load_env

log = logging.getLogger(__name__)

# Never show a preview of a link we are warning about.
NO_PREVIEW = LinkPreviewOptions(is_disabled=True)


def _user_id(message) -> str:
    return str(message.from_user.id) if message.from_user else str(message.chat_id)


def to_incoming(message, image: bytes | None = None) -> IncomingMessage | None:
    """Telegram message -> our common shape. None if there is nothing we can check."""
    text = message.text or message.caption or ""
    if not text and not image:
        return None
    return IncomingMessage(
        channel="telegram",
        user_id=_user_id(message),
        text=text,
        message_id=str(message.message_id),
        forwarded=getattr(message, "forward_origin", None) is not None,
        image=image,
    )


def image_file_of(message):
    """The best image attached to a message, or None."""
    if message.photo:
        return message.photo[-1]  # Telegram lists sizes small -> large
    document = message.document
    if document and (document.mime_type or "").startswith("image/"):
        return document
    return None


def keyboard(reply: Reply) -> InlineKeyboardMarkup | None:
    """Follow-ups one per row, then "Was this right?" as one row of two."""
    rows = [[InlineKeyboardButton(label, callback_data=key)] for key, label in reply.buttons]
    if reply.feedback:
        rows.append([InlineKeyboardButton(label, callback_data=key) for key, label in reply.feedback])
    return InlineKeyboardMarkup(rows) if rows else None


def build_application(service: ScamGuardService, token: str) -> Application:
    async def send(message, reply: Reply) -> None:
        text = f"{reply.text}\n\n{reply.feedback_ask}" if reply.feedback and reply.feedback_ask else reply.text
        await message.reply_text(text, reply_markup=keyboard(reply), link_preview_options=NO_PREVIEW)

    async def on_command(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        message = update.effective_message
        if message is None or not message.text:
            return
        words = message.text.split()
        command = words[0].split("@")[0].lower()  # "/start@MyBot" -> "/start"
        text = " ".join([command, *words[1:]])  # keep arguments, e.g. "/country GB"
        await send(message, await service.handle(IncomingMessage("telegram", _user_id(message), text)))

    async def on_myid(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        message = update.effective_message
        if message is not None:
            await message.reply_text(
                f"Your chat ID is {message.chat_id}.\n\nTo get Inbox Guard alerts here, set "
                f"TELEGRAM_ALERT_CHAT_ID={message.chat_id}"
            )

    async def on_message(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        message = update.effective_message
        if message is None:
            return
        image = None
        attached = image_file_of(message)
        if attached is not None:
            if (attached.file_size or 0) > MAX_IMAGE_BYTES:
                await send(message, Reply(service_text("image_unreadable")))
                return
            telegram_file = await attached.get_file()
            image = bytes(await telegram_file.download_as_bytearray())
        incoming = to_incoming(message, image)
        if incoming is None:  # voice, sticker, video... with no caption
            await send(message, service.unsupported_reply())
            return
        try:
            reply = await service.handle(incoming)
        except Exception:
            log.exception("check failed")  # no message text in this log line
            reply = Reply(service_text("empty", detect_language(incoming.text)))
        await send(message, reply)

    async def on_button(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        query = update.callback_query
        if query is None or query.message is None:
            return
        await query.answer()  # stops the button's loading spinner
        user = str(query.from_user.id) if query.from_user else str(query.message.chat_id)
        data = query.data or ""
        reply = await service.handle(IncomingMessage("telegram", user, "", button=data))
        if data.startswith("fb:"):  # answered: take the two buttons off the verdict, keep the follow-ups
            rows = [row for row in (query.message.reply_markup.inline_keyboard if query.message.reply_markup else ())
                    if not any((b.callback_data or "").startswith("fb:") for b in row)]
            try:
                await query.message.edit_reply_markup(InlineKeyboardMarkup(rows) if rows else None)
            except Exception as exc:  # message too old to edit: the thanks below is still sent
                log.info("feedback buttons not removed: %s", type(exc).__name__)
        # A follow-up answer carries no feedback buttons here: the verdict above still has them.
        await query.message.reply_text(reply.text, link_preview_options=NO_PREVIEW)

    app = Application.builder().token(token).build()
    app.add_handler(CommandHandler("myid", on_myid))
    app.add_handler(CommandHandler(["start", "help", "privacy", "delete", "country"], on_command))
    app.add_handler(CallbackQueryHandler(on_button, pattern=r"^(fu|fb):"))
    app.add_handler(MessageHandler(filters.ALL & ~filters.COMMAND, on_message))
    return app


def main() -> None:
    load_env()  # fill unset settings from .env when run outside Docker
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    logging.getLogger("httpx").setLevel(logging.WARNING)  # its INFO lines include the bot token
    token = os.environ.get("TELEGRAM_BOT_TOKEN")
    if not token:
        raise SystemExit("Set TELEGRAM_BOT_TOKEN (get one from @BotFather on Telegram).")
    build_application(build_service(), token).run_polling(allowed_updates=["message", "callback_query"])


if __name__ == "__main__":
    main()
