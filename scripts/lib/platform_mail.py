"""SMTP primitives for the platform mail relay (ADR 0029).

The relay's certificate is always verified. Errors name the failing step and
the SMTP reply code only, never the credentials or the server's reply text.
"""
import smtplib
import ssl


class MailError(RuntimeError):
    """An operator-facing relay failure without credentials."""


def default_port(tls):
    return 465 if tls == "ssl" else 587


def _validate_relay_config(relay):
    tls_mode = relay.get("tls")
    if tls_mode not in ("ssl", "starttls"):
        raise MailError(f"unsupported relay TLS mode {tls_mode!r}; expected 'ssl' or 'starttls'")
    host = str(relay.get("host") or "").strip()
    if not host or any(c.isspace() or ord(c) < 32 for c in host):
        raise MailError("invalid relay host")
    raw_port = relay.get("port")
    if isinstance(raw_port, bool):
        raise MailError("invalid relay port")
    try:
        port = int(raw_port)
    except (TypeError, ValueError):
        raise MailError("invalid relay port") from None
    if port < 1 or port > 65535:
        raise MailError("relay port out of range (1..65535)")
    sender = str(relay.get("sender") or "")
    if any(c in sender for c in ("\r", "\n")):
        raise MailError("invalid relay sender address")
    return tls_mode, host, port, sender


def _open_smtp_client(tls_mode, host, port, domain, timeout, context):
    if tls_mode == "ssl":
        return smtplib.SMTP_SSL(host, port, local_hostname=domain, timeout=timeout, context=context)
    client = smtplib.SMTP(host, port, local_hostname=domain, timeout=timeout)
    client.starttls(context=context)
    client.ehlo()
    return client


def _close_quietly(client):
    if client is not None:
        try:
            client.close()
        except OSError:
            pass


def session(relay, password, timeout=20):
    """Open an authenticated session to relay (host, port, tls, username, sender)."""
    tls_mode, host, port, sender = _validate_relay_config(relay)
    context = ssl.create_default_context()
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    domain = sender.partition("@")[2] or None
    client = None
    try:
        client = _open_smtp_client(tls_mode, host, port, domain, timeout, context)
        client.login(relay["username"], password)
        return client
    except smtplib.SMTPAuthenticationError as error:
        failure = f"the relay refused the username or password (SMTP {error.smtp_code})"
    except smtplib.SMTPNotSupportedError:
        failure = "the relay does not offer STARTTLS on this port; use ssl or another port"
    except (ssl.SSLError, ssl.CertificateError):
        failure = "the TLS handshake or the relay's certificate check failed"
    except smtplib.SMTPException as error:
        failure = f"the relay answered with an error (SMTP {getattr(error, 'smtp_code', 'protocol error')})"
    except OSError:
        failure = f"{host}:{port} could not be reached"
    _close_quietly(client)
    raise MailError(failure)


def close(client):
    try:
        client.quit()
    except (smtplib.SMTPException, OSError):
        pass


def check(relay, password):
    """Log in and offer the sender without sending anything."""
    client = session(relay, password)
    try:
        code, _reply = client.mail(relay["sender"])
        client.rset()
    except (smtplib.SMTPException, OSError):
        code = None
    finally:
        close(client)
    if code != 250:
        raise MailError(f"the relay refused {relay['sender']} as the sender")


def send(relay, password, message):
    client = session(relay, password)
    try:
        client.send_message(message)
    except (smtplib.SMTPException, OSError) as error:
        raise MailError(f"the relay did not accept the message (SMTP {getattr(error, 'smtp_code', 'error')})") from None
    finally:
        close(client)
