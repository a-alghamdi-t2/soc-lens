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


# The soc-lens mark (a viewfinder: four corners and a dot) as a small PNG, sent inside the email (many mail apps do not show SVG or remote images).
MARK_CID = "soc-lens-mark"
MARK_PNG = base64.b64decode(
    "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")

# Colours of the web app's dark theme: flat panels, thin borders, one dark indigo accent (no gradients).
BG, PANEL, BORDER, TEXT, SOFT, MUTED, FAINT = "#15171c", "#1b1e24", "#2a2e36", "#e7e9ed", "#c3c8d0", "#8d94a0", "#656c78"
ACCENT, ACCENT_TEXT = "#4f5fc9", "#a3adf2"   # buttons; links and the mark
FONT = "'IBM Plex Sans',-apple-system,'Segoe UI',Arial,Helvetica,sans-serif"


def _layout(title: str, intro: str, button_text: str | None, button_url: str | None, after: str, body: str = "",
            width: int = 520) -> str:
    e = html.escape
    button = ""
    if button_text and button_url:
        button = f"""
<tr><td style="padding:4px 0 20px">
<table role="presentation" cellspacing="0" cellpadding="0"><tr>
<td style="border-radius:8px;background:{ACCENT}">
<a href="{e(button_url)}" style="display:inline-block;padding:10px 18px;font:600 14px {FONT};color:#ffffff;text-decoration:none;border-radius:8px">{e(button_text)}</a>
</td></tr></table>
</td></tr>
<tr><td style="padding:0 0 18px;font:12px/1.55 {FONT};color:{FAINT}">Button not working? Copy this address into your browser:<br>
<a href="{e(button_url)}" style="color:{ACCENT_TEXT};word-break:break-all">{e(button_url)}</a></td></tr>"""
    return f"""<!doctype html>
<html><head><meta charset="utf-8"><meta name="color-scheme" content="dark"><meta name="supported-color-schemes" content="dark"><title>{e(title)}</title></head>
<body style="margin:0;padding:0;background:{BG}">
<table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="background:{BG}">
<tr><td align="center" style="padding:28px 12px">
<table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="max-width:{width}px">
<tr><td style="padding:0 2px 16px">
<table role="presentation" cellspacing="0" cellpadding="0"><tr>
<td style="width:22px;height:22px;vertical-align:middle"><img src="cid:{MARK_CID}" width="22" height="22" alt="" style="display:block;border:0"></td>
<td style="padding-left:9px;font:600 15px {FONT};color:{TEXT};vertical-align:middle">soc-lens</td>
</tr></table>
</td></tr>
<tr><td style="background:{PANEL};border:1px solid {BORDER};border-radius:10px;padding:24px 24px 6px">
<table role="presentation" width="100%" cellspacing="0" cellpadding="0">
<tr><td style="padding:0 0 8px;font:600 19px/1.35 {FONT};color:{TEXT}">{e(title)}</td></tr>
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
