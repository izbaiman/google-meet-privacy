import win32ts
import smtplib
import time
import socket
import os
from datetime import datetime
from email.message import EmailMessage

# ==========================================
# 1. CONFIGURATION
# ==========================================
SENDER_EMAIL = "izbatet@gmail.com"
SENDER_PASSWORD = "pixa fjqy fyif ftpl"  # Make sure this is still valid
RECEIVER_EMAIL = "izbatet@gmail.com"
MACHINE_NAME = socket.gethostname()
LOG_FILE = os.path.join(os.getcwd(), "login_debug_log.txt")


def log_event(message):
    """Logs events to a file with UTF-8 encoding and plain text."""
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    clean_message = f"[{timestamp}] {message}"

    # Print to console (ignoring errors if console doesn't support some chars)
    print(clean_message.encode('ascii', 'ignore').decode('ascii'))

    # Write to file using UTF-8 to prevent charmap errors
    try:
        with open(LOG_FILE, "a", encoding="utf-8") as f:
            f.write(clean_message + "\n")
    except:
        pass


def send_email_alert(username, session_id):
    msg = EmailMessage()
    msg["Subject"] = f"LOGIN ALERT: {username} on {MACHINE_NAME}"
    msg["From"] = f"Security Monitor <{SENDER_EMAIL}>"
    msg["To"] = RECEIVER_EMAIL

    content = (f"System Security Alert\n"
               f"---------------------\n"
               f"User Account: {username}\n"
               f"Session ID:   {session_id}\n"
               f"System:       {MACHINE_NAME}\n"
               f"Time:         {datetime.now().strftime('%Y-%m-%d %I:%M:%S %p')}")
    msg.set_content(content)

    try:
        with smtplib.SMTP_SSL("smtp.gmail.com", 465) as server:
            server.login(SENDER_EMAIL, SENDER_PASSWORD)
            server.send_message(msg)
        log_event(f"SUCCESS: Email notification sent for {username}")
    except Exception as e:
        log_event(f"ERROR: Email failed: {e}")


def get_active_users():
    """Queries the Windows Kernel for all currently active sessions."""
    active_sessions = {}
    try:
        # State 0 = WTSActive
        sessions = win32ts.WTSEnumerateSessions(0)
        for session in sessions:
            if session['State'] == 0:
                user = win32ts.WTSQuerySessionInformation(0, session['SessionId'], win32ts.WTSUserName)
                if user:
                    active_sessions[session['SessionId']] = user
    except Exception as e:
        log_event(f"WMI Error: {e}")
    return active_sessions


def start_monitor():
    log_event("--- MONITOR ACTIVE: System-wide login detection started ---")

    # Start by knowing who is already here
    known_sessions = get_active_users()
    log_event(f"Current logged-in users: {list(known_sessions.values())}")

    while True:
        try:
            current_sessions = get_active_users()

            # Check for new Session IDs appearing in the Active list
            for sid, user in current_sessions.items():
                if sid not in known_sessions:
                    log_event(f"EVENT: New session detected for user: {user}")
                    send_email_alert(user, sid)

            known_sessions = current_sessions

        except Exception as e:
            log_event(f"RUNTIME ERROR: {e}")

        time.sleep(3)  # Check every 3 seconds


if __name__ == "__main__":
    # Remember: Run as Administrator to see other users!
    start_monitor()