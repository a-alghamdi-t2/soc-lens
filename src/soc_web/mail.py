"""Emails in the soc-lens look (flat and dark, like the web app), sent through the SMTP server in .env.

Every email has an HTML part and a plain-text part, for mail apps that do not show HTML.
Email apps ignore most modern CSS, so the HTML uses tables and inline styles only.
"""

import base64
import html
import smtplib
import ssl
from email.message import EmailMessage
from email.utils import make_msgid

import certifi

from .settings import WebSettings


class MailError(RuntimeError):
    pass


# The soc-lens mark as a small PNG, sent inside the email (many mail apps do not show SVG or remote images).
MARK_CID = "soc-lens-mark"
MARK_PNG = base64.b64decode(
    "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")

# Colours of the web app: near-black, thin borders, one indigo accent.
BG, PANEL, BORDER, TEXT, SOFT, MUTED, FAINT, ACCENT = "#0A0B0F", "#111319", "#23262F", "#E8EAF0", "#B8BCCB", "#8D92A3", "#6E7387", "#7C8CFF"
FONT = "-apple-system,'Segoe UI',Inter,Arial,Helvetica,sans-serif"


def _layout(title: str, intro: str, button_text: str | None, button_url: str | None, after: str, body: str = "",
            width: int = 520) -> str:
    e = html.escape
    button = ""
    if button_text and button_url:
        button = f"""
<tr><td style="padding:4px 0 20px">
<table role="presentation" cellspacing="0" cellpadding="0"><tr>
<td style="border-radius:8px;background:{TEXT}">
<a href="{e(button_url)}" style="display:inline-block;padding:10px 18px;font:600 14px {FONT};color:{BG};text-decoration:none;border-radius:8px">{e(button_text)}</a>
</td></tr></table>
</td></tr>
<tr><td style="padding:0 0 18px;font:12px/1.55 {FONT};color:{FAINT}">Button not working? Copy this address into your browser:<br>
<a href="{e(button_url)}" style="color:{ACCENT};word-break:break-all">{e(button_url)}</a></td></tr>"""
    return f"""<!doctype html>
<html><head><meta charset="utf-8"><meta name="color-scheme" content="dark"><meta name="supported-color-schemes" content="dark"><title>{e(title)}</title></head>
<body style="margin:0;padding:0;background:{BG}">
<table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="background:{BG}">
<tr><td align="center" style="padding:28px 12px">
<table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="max-width:{width}px">
<tr><td style="padding:0 2px 16px">
<table role="presentation" cellspacing="0" cellpadding="0"><tr>
<td style="width:22px;height:22px;vertical-align:middle"><img src="cid:{MARK_CID}" width="22" height="22" alt="" style="display:block;border:0"></td>
<td style="padding-left:9px;font:600 15px {FONT};color:{TEXT};letter-spacing:-0.2px;vertical-align:middle">soc-lens</td>
</tr></table>
</td></tr>
<tr><td style="background:{PANEL};border:1px solid {BORDER};border-radius:12px;padding:24px 24px 6px">
<table role="presentation" width="100%" cellspacing="0" cellpadding="0">
<tr><td style="padding:0 0 8px;font:600 19px/1.35 {FONT};color:{TEXT};letter-spacing:-0.3px">{e(title)}</td></tr>
<tr><td style="padding:0 0 20px;font:14px/1.6 {FONT};color:{SOFT}">{intro}</td></tr>
{body}
{button}
<tr><td style="border-top:1px solid {BORDER};padding:14px 0 18px;font:12px/1.6 {FONT};color:{MUTED}">{after}</td></tr>
</table>
</td></tr>
<tr><td style="padding:14px 2px 0;font:11.5px/1.5 {FONT};color:{FAINT}">Sent by soc-lens. You get this because an admin added your email.</td></tr>
</table>
</td></tr></table>
</body></html>"""


def link_email(kind: str, url: str, invited_by: str, hours: int) -> tuple[str, str, str]:
    """Subject, plain text and HTML for an invite or a password reset."""
    e = html.escape
    if kind == "invite":
        subject = "You're invited to soc-lens"
        intro = (f"<b style=\"color:{TEXT}\">{e(invited_by)}</b> invited you to soc-lens, "
                 "where Kaspersky events, our rules and the AI agent's reviews come together. "
                 "Set your password to get started.")
        button = "Set your password"
        text_intro = f"{invited_by} invited you to soc-lens. Open this link to set your password:"
    else:
        subject = "Reset your soc-lens password"
        intro = "Someone (hopefully you or your admin) asked to reset your soc-lens password. Choose a new one below."
        button = "Choose a new password"
        text_intro = "Open this link to choose a new soc-lens password:"
    after = (f"The link works once and expires in {hours} hours. "
             "If you did not expect this email, you can ignore it; nothing changes until the link is used.")
    text = f"{text_intro}\n\n{url}\n\nThe link works once and expires in {hours} hours. If you did not expect this email, ignore it.\n"
    return subject, text, _layout(subject.replace("You're", "You are"), intro, button, url, after)


def test_email(name: str) -> tuple[str, str, str]:
    subject = "soc-lens test email"
    intro = f"Hello {html.escape(name or 'there')}, the mail settings work. Invites and incident emails will look like this."
    text = f"Hello {name or 'there'}, the mail settings work. Invites and incident emails will look like this.\n"
    return subject, text, _layout(subject, intro, None, None, "No action needed.")


def send(settings: WebSettings, to: str, subject: str, text: str, html_body: str) -> None:
    """Send one email. Raises MailError with a short reason (never the password)."""
    if not settings.mail_ready:
        raise MailError("Mail is not set up (SMTP_HOST and SMTP_FROM in .env).")
    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = settings.smtp_from
    msg["To"] = to
    msg["Message-ID"] = make_msgid(domain=settings.smtp_from.split("@")[-1].strip("> "))
    msg.set_content(text)
    msg.add_alternative(html_body, subtype="html")
    if f"cid:{MARK_CID}" in html_body:
        msg.get_payload()[1].add_related(MARK_PNG, "image", "png", cid=f"<{MARK_CID}>", filename="soc-lens.png")
    context = ssl.create_default_context(cafile=certifi.where())
    context.load_default_certs()
    try:
        if settings.smtp_security == "ssl":
            server = smtplib.SMTP_SSL(settings.smtp_host, settings.smtp_port, context=context, timeout=20)
        else:
            server = smtplib.SMTP(settings.smtp_host, settings.smtp_port, timeout=20)
        with server:
            if settings.smtp_security == "starttls":
                server.starttls(context=context)
            if settings.smtp_username:
                server.login(settings.smtp_username, settings.smtp_password.get_secret_value() if settings.smtp_password else "")
            server.send_message(msg)
    except smtplib.SMTPAuthenticationError:
        raise MailError("The mail server refused the username or password (SMTP_USERNAME / SMTP_PASSWORD).") from None
    except (smtplib.SMTPException, OSError) as exc:
        raise MailError(f"Could not send the email: {type(exc).__name__}: {str(exc)[:200]}") from None
