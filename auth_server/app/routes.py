from flask import Blueprint, render_template, request, redirect, url_for, session, jsonify, current_app, flash
from flask_login import login_user, logout_user, login_required, current_user
from werkzeug.security import check_password_hash, generate_password_hash
from .models import User, RefreshToken, ClientApplication, DataScope, UserAuthorization, PasskeyCredential, MFASecret, MFABackupCode, MFATrustedDevice
from .forms import LoginForm, RegisterForm, ForgotPasswordForm, ForgotUsernameForm, ProfileForm, ChangePasswordForm, ProfileCompletionForm, ChangeEmailForm, validate_password_strength
from flask_wtf import FlaskForm
from flask_wtf.csrf import validate_csrf
from wtforms import PasswordField, SubmitField
from wtforms.validators import DataRequired, EqualTo, Length, ValidationError
from urllib.parse import urlsplit, urlunsplit, parse_qsl, urlencode
from . import db, login_manager, csrf
import hashlib
import hmac
from .security_utils import (
    get_real_ip, generate_device_fingerprint, is_ip_banned, is_device_banned,
    log_login_attempt, is_rate_limited, ban_ip, ban_device, unban_ip, unban_device,
    verify_turnstile, check_rate_limit, log_rate_limit_attempt, validate_redirect_url,
    sanitize_string
)
from .auth_utils import admin_required, send_admin_action_email, send_announcement_email
from .oauth_utils import ScopeManager, ClientManager, AuthorizationManager
import jwt
import datetime
import secrets
import os
import json
import uuid
import logging
from .passkey_utils import (
    start_registration as pk_start_registration,
    finish_registration as pk_finish_registration,
    start_authentication as pk_start_authentication,
    finish_authentication as pk_finish_authentication,
    b64url_encode,
    serialize_registration_options,
    serialize_authentication_options
)

# Get audit logger for security events
audit_logger = logging.getLogger('audit')

auth_bp = Blueprint("auth", __name__)

@login_manager.user_loader
def load_user(user_id):
    return User.query.get(int(user_id))

def _append_query_params(url, params):
    """Safely append query parameters to a validated redirect URL."""
    parts = urlsplit(url)
    existing = parse_qsl(parts.query, keep_blank_values=True)
    merged = existing + [(k, v) for k, v in params.items() if v is not None]
    return urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(merged), parts.fragment))


def _password_fingerprint(password_hash):
    """Short fingerprint of current password hash to invalidate reset tokens after password change."""
    return hashlib.sha256((password_hash or '').encode('utf-8')).hexdigest()[:16]


def _is_allowed_client_domain(client_domain):
    """Validate client_domain against configured ALLOWED_REDIRECT_DOMAINS and ALLOWED_ORIGINS."""
    if not client_domain or not isinstance(client_domain, str):
        return False
    parsed = urlsplit(client_domain.strip())
    if parsed.scheme not in ('http', 'https') or not parsed.netloc:
        return False

    configured = list(current_app.config.get('ALLOWED_REDIRECT_DOMAINS', []) or []) + list(current_app.config.get('ALLOWED_ORIGINS', []) or [])
    for entry in configured:
        entry = (entry or '').strip()
        if not entry:
            continue
        allowed = urlsplit(entry)
        if allowed.scheme in ('http', 'https') and allowed.netloc:
            if parsed.scheme == allowed.scheme and parsed.netloc == allowed.netloc:
                return True
    return False


def get_post_auth_redirect(user, redirect_url=None):
    """Return the destination after login/verification, preserving profile completion."""
    redirect_url = validate_redirect_url(redirect_url)
    if user.needs_profile_completion():
        if redirect_url:
            return url_for("auth.complete_profile", redirect=redirect_url)
        return url_for("auth.complete_profile")
    return redirect_url or url_for("auth.profile")

@auth_bp.route("/login", methods=["GET", "POST"])
def login():
    # Get real IP and device fingerprint
    ip_address = get_real_ip()
    device_fingerprint = generate_device_fingerprint()
    
    # Check if IP or device is banned
    if is_ip_banned(ip_address):
        return jsonify({"error": "Your IP address has been banned"}), 403
    
    if is_device_banned(device_fingerprint):
        return jsonify({"error": "Your device has been banned"}), 403
    
    # Check rate limiting
    if is_rate_limited(ip_address):
        return jsonify({"error": "Too many failed login attempts. Please try again later."}), 429
    
    form = LoginForm()
    if form.validate_on_submit():
        # Cloudflare Turnstile verification if enabled
        if current_app.config.get('TURNSTILE_ENABLED', False):
            token = request.form.get('cf-turnstile-response')
            ok, err = verify_turnstile(token, ip_address)
            if not ok:
                form.username.errors.append('Human verification failed. Please try again.')
                return render_template("login.html", form=form)
        username_or_email = form.username.data
        password = form.password.data
        
        # Try to find user by username or email
        user = User.query.filter(
            (User.username == username_or_email) | (User.email == username_or_email)
        ).first()
        
        if user and check_password_hash(user.password_hash, password):
            if not user.is_verified:
                # Log failed attempt for unverified user
                log_login_attempt(ip_address, device_fingerprint, username_or_email, False)
                audit_logger.warning(f"Login attempt by unverified user: user_id={user.id}, username={user.username}, ip={ip_address}")
                form.username.errors.append("Please verify your email first.")
                return render_template("login.html", form=form)
            
            # Log successful password verification
            log_login_attempt(ip_address, device_fingerprint, username_or_email, True, user.id)
            audit_logger.info(f"Password verified: user_id={user.id}, username={user.username}, ip={ip_address}")
            
            # Check if MFA is enabled
            if user.has_mfa_enabled():
                # Check if device is trusted
                if is_device_trusted(user, device_fingerprint):
                    audit_logger.info(f"Trusted device, skipping MFA: user_id={user.id}, fingerprint={device_fingerprint[:16]}...")
                else:
                    # Require MFA verification
                    session['mfa_pending_user_id'] = user.id
                    session['mfa_failed_attempts'] = 0
                    # Store redirect URL if provided
                    redirect_url = validate_redirect_url(request.args.get("redirect"))
                    if redirect_url:
                        session['mfa_redirect_after_login'] = redirect_url
                    return redirect(url_for('auth.mfa_verify'))
            
            # No MFA or trusted device - proceed with login
            # Update user's last login
            user.last_login = datetime.datetime.utcnow()
            db.session.commit()

            # Regenerate session to prevent session fixation attacks
            # Store any data we need to preserve
            oauth_redirect = session.get('oauth_redirect_after_login')

            # Clear and regenerate session
            session.clear()

            # Restore preserved data if any
            if oauth_redirect:
                session['oauth_redirect_after_login'] = oauth_redirect

            login_user(user, remember=True)  # Enable remember me

            session["token"] = generate_access_token(user.id)
            session["refresh_token"] = generate_refresh_token(user.id)
            session.permanent = True  # Make session permanent
            
            # Determine redirect destination (with validation)
            redirect_url = validate_redirect_url(request.args.get("redirect"))
            
            if not redirect_url and user.needs_profile_completion():
                flash("Welcome back! Consider completing your profile for a better experience.", "info")

            return redirect(get_post_auth_redirect(user, redirect_url))
        
        # Log failed login attempt
        log_login_attempt(ip_address, device_fingerprint, username_or_email, False)
        audit_logger.warning(f"Login failed: username_or_email={username_or_email}, ip={ip_address}")
        form.username.errors.append("Invalid username/email or password")
    
    return render_template("login.html", form=form)

@auth_bp.route("/logout", methods=["GET", "POST"])
@csrf.exempt
def logout():
    # Check if user is logged in
    if current_user.is_authenticated:
        # Revoke all refresh tokens for user
        RefreshToken.query.filter_by(user_id=current_user.id).update({ "revoked": True })
        db.session.commit()
        
        logout_user()
    
    # Clear session regardless of login status
    session.clear()

    # Prepare response to clear cookies
    from flask import make_response
    if request.method == "GET":
        # Check for redirect parameter (like from demo client) and validate it
        redirect_url = validate_redirect_url(request.args.get("redirect"))
        if redirect_url:
            from config import Config
            allowed_domains = Config.ALLOWED_REDIRECT_DOMAINS

            if any(redirect_url.startswith(domain) for domain in allowed_domains):
                response = make_response(redirect(redirect_url))
                # Delete cookies for .bynolo.ca and current domain
                response.delete_cookie('keyn_session', domain='.bynolo.ca', path='/')
                response.delete_cookie('remember_token', domain='.bynolo.ca', path='/')
                response.delete_cookie('keyn_session', domain=request.host, path='/')
                response.delete_cookie('remember_token', domain=request.host, path='/')
                response.delete_cookie('keyn_session', path='/')
                response.delete_cookie('remember_token', path='/')
                return response
        # Default: redirect to login page
        response = make_response(redirect(url_for("auth.login")))
        response.delete_cookie('keyn_session', domain='.bynolo.ca', path='/')
        response.delete_cookie('remember_token', domain='.bynolo.ca', path='/')
        response.delete_cookie('keyn_session', domain=request.host, path='/')
        response.delete_cookie('remember_token', domain=request.host, path='/')
        response.delete_cookie('keyn_session', path='/')
        response.delete_cookie('remember_token', path='/')
        return response
    else:
        response = make_response(jsonify({"status": "logged out"}))
        response.delete_cookie('keyn_session', domain='.bynolo.ca', path='/')
        response.delete_cookie('remember_token', domain='.bynolo.ca', path='/')
        response.delete_cookie('keyn_session', domain=request.host, path='/')
        response.delete_cookie('remember_token', domain=request.host, path='/')
        response.delete_cookie('keyn_session', path='/')
        response.delete_cookie('remember_token', path='/')
        return response

@auth_bp.route("/api/validate-token", methods=["GET"])
def validate_token():
    token = request.args.get("token") or session.get("token")
    try:
        decoded = jwt.decode(token, current_app.config["SECRET_KEY"], algorithms=["HS256"])
        return jsonify({"valid": True, "user_id": decoded["user_id"]})
    except jwt.ExpiredSignatureError:
        return jsonify({"valid": False, "error": "Token expired"}), 401
    except jwt.InvalidTokenError:
        return jsonify({"valid": False, "error": "Invalid token"}), 401

@auth_bp.route("/api/user", methods=["GET"])
def user_info():
    """Get user info - supports both session-based and token-based auth"""
    user = None

    # Try session-based authentication first (for same-domain)
    if current_user and current_user.is_authenticated:
        user = current_user
    else:
        # Try Bearer token authentication (for cross-domain)
        auth_header = request.headers.get('Authorization')
        if auth_header and auth_header.startswith('Bearer '):
            token = auth_header.split(' ')[1]
            try:
                decoded = jwt.decode(token, current_app.config["SECRET_KEY"], algorithms=["HS256"])
                user = User.query.get(decoded["user_id"])
            except jwt.ExpiredSignatureError:
                return jsonify({"error": "Token expired"}), 401
            except jwt.InvalidTokenError:
                return jsonify({"error": "Invalid token"}), 401
    
    if user:
        return jsonify({
            "user_id": user.id,
            "username": user.username
        })
    else:
        return jsonify({"error": "Not authenticated"}), 401

def generate_access_token(user_id):
    return jwt.encode({
        "user_id": user_id,
        "exp": datetime.datetime.utcnow() + datetime.timedelta(minutes=15)
    }, current_app.config["SECRET_KEY"], algorithm="HS256")

def generate_refresh_token(user_id):
    raw_token = secrets.token_urlsafe(64)
    expires = datetime.datetime.utcnow() + datetime.timedelta(days=7)

    ip = get_real_ip()  # Use the real IP function
    ua = request.headers.get("User-Agent", "unknown")

    db_token = RefreshToken(
        token=raw_token,
        user_id=user_id,
        expires_at=expires,
        ip_address=ip,
        user_agent=ua
    )
    db.session.add(db_token)
    db.session.commit()

    return raw_token

@auth_bp.route("/api/refresh-token", methods=["POST"])
@csrf.exempt
def refresh_token():
    raw_token = request.json.get("refresh_token") or session.get("refresh_token")
    if not raw_token:
        return jsonify({"error": "Missing refresh token"}), 400

    token_record = RefreshToken.query.filter_by(token=raw_token).first()

    if not token_record:
        return jsonify({"error": "Invalid token"}), 401
    if token_record.revoked:
        return jsonify({"error": "Token revoked"}), 401
    if token_record.expires_at < datetime.datetime.utcnow():
        return jsonify({"error": "Token expired"}), 401

    # Rotate: revoke old and create new
    token_record.revoked = True
    db.session.commit()

    new_token = generate_refresh_token(token_record.user_id)
    new_access_token = generate_access_token(token_record.user_id)

    # Save to session (optional)
    session["token"] = new_access_token
    session["refresh_token"] = new_token

    return jsonify({
        "access_token": new_access_token,
        "refresh_token": new_token
    })

@auth_bp.route("/api/sessions", methods=["GET"])
@login_required
def list_sessions():
    tokens = RefreshToken.query.filter_by(user_id=current_user.id, revoked=False).all()
    sessions = [{
        "id": t.id,
        "issued_at": t.issued_at.isoformat(),
        "expires_at": t.expires_at.isoformat(),
        "ip_address": t.ip_address,
        "user_agent": t.user_agent
    } for t in tokens]

    return jsonify(sessions)

@auth_bp.route("/api/sessions/<int:session_id>/revoke", methods=["DELETE"])
@login_required
def revoke_session(session_id):
    token = RefreshToken.query.filter_by(id=session_id, user_id=current_user.id).first()
    if not token:
        return jsonify({"error": "Not found"}), 404

    token.revoked = True
    db.session.commit()
    return jsonify({"status": "revoked"})

from .auth_utils import decode_email_token, send_verification_email
from . import BRAND_PRODUCT, BRAND_OWNER, BRAND_LOCKUP
from itsdangerous import URLSafeTimedSerializer, SignatureExpired, BadSignature
from flask_mail import Message
def get_serializer():
    return URLSafeTimedSerializer(current_app.config["SECRET_KEY"])

# --------- Legal / Policy Pages ---------
@auth_bp.route('/terms')
def terms_of_use():
    return render_template('terms.html')

@auth_bp.route('/privacy')
def privacy_policy():
    return render_template('privacy.html')

# Forgot Password
@auth_bp.route("/forgot-password", methods=["GET", "POST"])
def forgot_password():
    ip_address = get_real_ip()
    redirect_url = validate_redirect_url(request.args.get("redirect"))
    
    # Rate limit password reset requests (3 per hour per IP)
    if check_rate_limit(ip_address, 'password_reset', max_attempts=3, window_minutes=60):
        flash("Too many password reset requests. Please try again later.", "error")
        return render_template("forgot_password.html", form=ForgotPasswordForm(), redirect_url=redirect_url)
    
    form = ForgotPasswordForm()
    if form.validate_on_submit():
        if current_app.config.get('TURNSTILE_ENABLED', False):
            token = request.form.get('cf-turnstile-response')
            ok, err = verify_turnstile(token, ip_address)
            if not ok:
                form.email.errors.append('Human verification failed. Please try again.')
                return render_template("forgot_password.html", form=form, redirect_url=redirect_url)
        
        user = User.query.filter_by(email=form.email.data).first()
        
        # Log the attempt
        log_rate_limit_attempt(ip_address, 'password_reset', success=True)
        
        if user:
            serializer = get_serializer()
            token_payload = {
                "email": user.email,
                "pw_fp": _password_fingerprint(user.password_hash)
            }
            if redirect_url:
                token_payload["redirect"] = redirect_url
            token = serializer.dumps(token_payload, salt="password-reset-salt")
            reset_url = url_for("auth.reset_password", token=token, _external=True)
            msg = Message(f"{BRAND_PRODUCT} Password Reset – {BRAND_OWNER}", recipients=[user.email])
            msg.html = render_template("email/password_reset.html", username=user.username, link=reset_url)
            # Attach logo.png as inline image
            try:
                with current_app.open_resource("static/logos/logo.png") as f:
                    logo_data = f.read()
                    msg.attach(
                        "logo.png", "image/png", logo_data,
                        disposition='inline',
                        headers={"Content-ID": "<logo_image>"}
                    )
            except Exception as e:
                print(f"[EMAIL] Warning: Could not attach logo.png: {e}")
            # Attach favicon.png as inline image
            try:
                with current_app.open_resource("static/logos/favicon.png") as f:
                    favicon_data = f.read()
                    msg.attach(
                        "favicon.png", "image/png", favicon_data,
                        disposition='inline',
                        headers={"Content-ID": "<favicon_image>"}
                    )
            except Exception as e:
                print(f"[EMAIL] Warning: Could not attach favicon.png: {e}")
            mail.send(msg)
        return render_template("forgot_password_sent.html", redirect_url=redirect_url)
    return render_template("forgot_password.html", form=form, redirect_url=redirect_url)

# Reset Password
@auth_bp.route("/reset-password/<token>", methods=["GET", "POST"])
def reset_password(token):
    serializer = get_serializer()
    try:
        token_data = serializer.loads(token, salt="password-reset-salt", max_age=3600)
    except (SignatureExpired, BadSignature):
        return "Invalid or expired token."
    if isinstance(token_data, dict):
        email = token_data.get("email")
        pw_fp = token_data.get("pw_fp")
        redirect_url = validate_redirect_url(token_data.get("redirect"))
    else:
        email = token_data
        pw_fp = None
        redirect_url = None
    user = User.query.filter_by(email=email).first()
    if not user:
        return "User not found.", 404
    if pw_fp is not None and not hmac.compare_digest(pw_fp, _password_fingerprint(user.password_hash)):
        return "Invalid or expired token.", 400
    class ResetPasswordForm(FlaskForm):
        password = PasswordField("New Password", validators=[DataRequired(), Length(min=8, max=128), validate_password_strength])
        confirm = PasswordField("Confirm Password", validators=[DataRequired(), EqualTo("password")])
        submit = SubmitField("Reset Password")
    form = ResetPasswordForm()
    if form.validate_on_submit():
        user.password_hash = generate_password_hash(form.password.data)
        user.updated_at = datetime.datetime.utcnow()
        RefreshToken.query.filter_by(user_id=user.id, revoked=False).update({"revoked": True})
        db.session.commit()
        audit_logger.info(f"Password reset via token: user_id={user.id}, username={user.username}, sessions_revoked=True")
        flash("Password reset successful. You may now log in.", "success")
        if redirect_url:
            return redirect(url_for("auth.login", redirect=redirect_url))
        return redirect(url_for("auth.login"))
    return render_template("reset_password.html", form=form, redirect_url=redirect_url)

# Forgot Username
@auth_bp.route("/forgot-username", methods=["GET", "POST"])
def forgot_username():
    ip_address = get_real_ip()
    
    # Rate limit username recovery requests (3 per hour per IP)
    if check_rate_limit(ip_address, 'username_recovery', max_attempts=3, window_minutes=60):
        flash("Too many username recovery requests. Please try again later.", "error")
        return render_template("forgot_username.html", form=ForgotUsernameForm())
    
    form = ForgotUsernameForm()
    if form.validate_on_submit():
        if current_app.config.get('TURNSTILE_ENABLED', False):
            token = request.form.get('cf-turnstile-response')
            ok, err = verify_turnstile(token, ip_address)
            if not ok:
                form.email.errors.append('Human verification failed. Please try again.')
                return render_template("forgot_username.html", form=form)
        
        user = User.query.filter_by(email=form.email.data).first()
        
        # Log the attempt
        log_rate_limit_attempt(ip_address, 'username_recovery', success=True)
        
        if user:
            msg = Message(f"{BRAND_PRODUCT} Username Recovery – {BRAND_OWNER}", recipients=[user.email])
            msg.html = render_template("email/username_reminder.html", username=user.username)
            # Attach logo.png as inline image
            try:
                with current_app.open_resource("static/logos/logo.png") as f:
                    logo_data = f.read()
                    msg.attach(
                        "logo.png", "image/png", logo_data,
                        disposition='inline',
                        headers={"Content-ID": "<logo_image>"}
                    )
            except Exception as e:
                print(f"[EMAIL] Warning: Could not attach logo.png: {e}")
            # Attach favicon.png as inline image
            try:
                with current_app.open_resource("static/logos/favicon.png") as f:
                    favicon_data = f.read()
                    msg.attach(
                        "favicon.png", "image/png", favicon_data,
                        disposition='inline',
                        headers={"Content-ID": "<favicon_image>"}
                    )
            except Exception as e:
                print(f"[EMAIL] Warning: Could not attach favicon.png: {e}")
            mail.send(msg)
        return render_template("forgot_username_sent.html")
    return render_template("forgot_username.html", form=form)
from . import mail

@auth_bp.route("/register", methods=["GET", "POST"])
def register():
    ip_address = get_real_ip()
    redirect_url = validate_redirect_url(request.args.get("redirect"))
    
    # Rate limit registration requests (5 per hour per IP)
    if check_rate_limit(ip_address, 'registration', max_attempts=5, window_minutes=60):
        flash("Too many registration requests. Please try again later.", "error")
        return render_template("register.html", form=RegisterForm(), redirect_url=redirect_url)
    
    form = RegisterForm()
    if form.validate_on_submit():
        if current_app.config.get('TURNSTILE_ENABLED', False):
            token = request.form.get('cf-turnstile-response')
            ok, err = verify_turnstile(token, ip_address)
            if not ok:
                form.username.errors.append('Human verification failed. Please try again.')
                return render_template("register.html", form=form, redirect_url=redirect_url)
        if User.query.filter_by(username=form.username.data).first():
            form.username.errors.append("Username already exists")
        elif User.query.filter_by(email=form.email.data).first():
            form.email.errors.append("Email already in use")
        else:
            # Log successful registration attempt
            log_rate_limit_attempt(ip_address, 'registration', success=True)
            
            new_user = User(
                username=form.username.data,
                email=form.email.data,
                password_hash=generate_password_hash(form.password.data),
                is_verified=False
            )
            db.session.add(new_user)
            db.session.commit()
            
            audit_logger.info(f"New user registered: user_id={new_user.id}, username={new_user.username}, email={new_user.email}, ip={ip_address}")
            
            send_verification_email(new_user, current_app, mail, redirect_url=redirect_url)
            # Store user_id in session to allow email changes before verification
            session['pending_verification_user_id'] = new_user.id
            return render_template("email_verification_sent.html", redirect_url=redirect_url, email=new_user.email)
    return render_template("register.html", form=form, redirect_url=redirect_url)

@auth_bp.route("/change-email-verification", methods=["GET", "POST"])
def change_email_verification():
    """Allow unverified users to change their email address"""
    from .forms import ChangeEmailForm
    
    # Check if user has a pending verification (from session)
    user_id = session.get('pending_verification_user_id')
    if not user_id:
        flash("No pending email verification found.", "error")
        return redirect(url_for('auth.login'))
    
    user = User.query.get(user_id)
    if not user:
        session.pop('pending_verification_user_id', None)
        flash("User not found.", "error")
        return redirect(url_for('auth.register'))
    
    if user.is_verified:
        session.pop('pending_verification_user_id', None)
        flash("Your email is already verified.", "info")
        return redirect(url_for('auth.login'))
    
    form = ChangeEmailForm()
    redirect_url = validate_redirect_url(request.args.get("redirect"))
    
    if form.validate_on_submit():
        new_email = form.new_email.data
        
        # Check if email is already in use by another user
        existing_user = User.query.filter_by(email=new_email).first()
        if existing_user and existing_user.id != user.id:
            form.new_email.errors.append("This email is already in use")
        else:
            # Update the email
            old_email = user.email
            user.email = new_email
            db.session.commit()
            
            audit_logger.info(f"Email changed for unverified user: user_id={user.id}, old_email={old_email}, new_email={new_email}")
            
            # Send verification email to new address
            send_verification_email(user, current_app, mail, redirect_url=redirect_url)
            flash(f"Verification email sent to {new_email}", "success")
            return render_template("email_verification_sent.html", redirect_url=redirect_url, email=new_email)
    
    return render_template("change_email_verification.html", form=form, current_email=user.email, redirect_url=redirect_url)

@auth_bp.route("/verify-email/<token>")
def verify_email(token):
    token_data = decode_email_token(token, current_app)
    user_id = token_data.get("user_id") if token_data else None
    redirect_url = validate_redirect_url(token_data.get("redirect")) if token_data else None
    if user_id:
        user = User.query.get(user_id)
        if user and not user.is_verified:
            user.is_verified = True
            db.session.commit()
            
            # Clear pending verification session if it exists
            session.pop('pending_verification_user_id', None)
            
            audit_logger.info(f"Email verified: user_id={user.id}, username={user.username}")
            
            # Log the user in automatically after email verification
            login_user(user, remember=True)
            
            # Check if user needs to complete profile
            if user.needs_profile_completion():
                # Redirect to profile completion with a message
                flash("Welcome to KeyN! Let's complete your profile to get started.", "info")
                return redirect(get_post_auth_redirect(user, redirect_url))
            else:
                if redirect_url:
                    return redirect(redirect_url)
                # User already has some profile info, go to regular verified page
                return render_template("email_verified.html")
        else:
            return "Email already verified or user not found."
    else:
        return "Invalid or expired verification token. Please request a new verification email."
        return "Invalid or expired token."

# Admin routes for managing bans
@auth_bp.route("/admin/ban-ip", methods=["POST"])
@admin_required
def admin_ban_ip():
    """Admin endpoint to ban an IP address"""
    data = request.get_json()
    ip_address = data.get('ip_address')
    reason = data.get('reason', 'Manual admin ban')
    duration_hours = data.get('duration_hours')  # None for permanent
    
    if not ip_address:
        return jsonify({"error": "IP address required"}), 400
    
    expires_at = None
    if duration_hours:
        expires_at = datetime.datetime.utcnow() + datetime.timedelta(hours=duration_hours)
    
    ban_ip(ip_address, reason, current_user.id, expires_at)
    
    audit_logger.warning(f"IP banned: ip={ip_address}, reason={reason}, by_user={current_user.id}, expires={expires_at}")
    
    return jsonify({
        "success": True, 
        "message": f"IP {ip_address} has been banned",
        "expires_at": expires_at.isoformat() if expires_at else None
    })

@auth_bp.route("/admin/ban-device", methods=["POST"])
@admin_required
def admin_ban_device():
    """Admin endpoint to ban a device fingerprint"""
    data = request.get_json()
    device_fingerprint = data.get('device_fingerprint')
    reason = data.get('reason', 'Manual admin ban')
    duration_hours = data.get('duration_hours')  # None for permanent
    
    if not device_fingerprint:
        return jsonify({"error": "Device fingerprint required"}), 400
    
    expires_at = None
    if duration_hours:
        expires_at = datetime.datetime.utcnow() + datetime.timedelta(hours=duration_hours)
    
    ban_device(device_fingerprint, reason, current_user.id, expires_at)
    
    return jsonify({
        "success": True, 
        "message": f"Device has been banned",
        "expires_at": expires_at.isoformat() if expires_at else None
    })

@auth_bp.route("/admin/unban-ip", methods=["POST"])
@admin_required
def admin_unban_ip():
    """Admin endpoint to unban an IP address"""
    data = request.get_json()
    ip_address = data.get('ip_address')
    
    if not ip_address:
        return jsonify({"error": "IP address required"}), 400
    
    unban_ip(ip_address)
    return jsonify({"success": True, "message": f"IP {ip_address} has been unbanned"})

@auth_bp.route("/admin/unban-device", methods=["POST"])
@admin_required
def admin_unban_device():
    """Admin endpoint to unban a device"""
    data = request.get_json()
    device_fingerprint = data.get('device_fingerprint')
    
    if not device_fingerprint:
        return jsonify({"error": "Device fingerprint required"}), 400
    
    unban_device(device_fingerprint)
    return jsonify({"success": True, "message": "Device has been unbanned"})

@auth_bp.route("/admin/login-attempts", methods=["GET"])
@admin_required
def admin_login_attempts():
    """Admin endpoint to view recent login attempts"""
    from .models import LoginAttempt
    
    page = request.args.get('page', 1, type=int)
    per_page = request.args.get('per_page', 50, type=int)
    
    attempts = LoginAttempt.query.order_by(LoginAttempt.timestamp.desc()).paginate(
        page=page, per_page=per_page, error_out=False
    )
    
    return jsonify({
        "attempts": [
            {
                "id": attempt.id,
                "ip_address": attempt.ip_address,
                "device_fingerprint": attempt.device_fingerprint,
                "username_attempted": attempt.username_attempted,
                "success": attempt.success,
                "timestamp": attempt.timestamp.isoformat(),
                "user_agent": attempt.user_agent
            }
            for attempt in attempts.items
        ],
        "total": attempts.total,
        "pages": attempts.pages,
        "current_page": page
    })

@auth_bp.route("/admin/bans", methods=["GET"])
@admin_required
def admin_view_bans():
    """Admin endpoint to view active bans"""
    from .models import IPBan, DeviceBan
    
    ip_bans = IPBan.query.filter_by(is_active=True).all()
    device_bans = DeviceBan.query.filter_by(is_active=True).all()
    
    return jsonify({
        "ip_bans": [
            {
                "id": ban.id,
                "ip_address": ban.ip_address,
                "reason": ban.reason,
                "banned_at": ban.banned_at.isoformat(),
                "expires_at": ban.expires_at.isoformat() if ban.expires_at else None
            }
            for ban in ip_bans
        ],
        "device_bans": [
            {
                "id": ban.id,
                "device_fingerprint": ban.device_fingerprint,
                "reason": ban.reason,
                "banned_at": ban.banned_at.isoformat(),
                "expires_at": ban.expires_at.isoformat() if ban.expires_at else None
            }
            for ban in device_bans
        ]
    })

@auth_bp.route("/admin")
@admin_required
def admin_interface():
    """Admin interface for managing security"""
    return render_template("admin.html")

# =============================
# Admin Client Management (Secure)
# =============================

from .models import AdminActionToken
from .oauth_utils import ClientManager

def _create_admin_action(user_id, action_type, payload_dict):
    token = uuid.uuid4().hex
    expires = datetime.datetime.utcnow() + datetime.timedelta(minutes=15)
    a = AdminActionToken(
        token=token,
        user_id=user_id,
        action_type=action_type,
        payload=json.dumps(payload_dict),
        expires_at=expires
    )
    db.session.add(a)
    db.session.commit()
    return a

def _send_admin_action_email(user, action_token):
    # Delegate to unified email sender using base template
    send_admin_action_email(user, action_token, current_app, mail)

@auth_bp.route('/admin/clients', methods=['GET'])
@admin_required
def admin_list_clients():
    clients = ClientApplication.query.order_by(ClientApplication.created_at.desc()).all()
    return render_template('admin_clients.html', clients=clients)

@auth_bp.route('/admin/clients/new', methods=['POST'])
@admin_required
def admin_create_client_request():
    if not current_user.is_verified:
        return jsonify({'error': 'Admin email must be verified'}), 403
    data = request.get_json() or {}
    name = data.get('name')
    website = data.get('website_url')
    redirect_uris = data.get('redirect_uris', [])
    description = data.get('description')
    if not name or not redirect_uris:
        return jsonify({'error': 'Name and at least one redirect URI required'}), 400
    action = _create_admin_action(current_user.id, 'create_client', {
        'name': name,
        'website_url': website,
        'redirect_uris': redirect_uris,
        'description': description
    })
    _send_admin_action_email(current_user, action)
    return jsonify({'pending': True, 'token': action.token, 'expires_at': action.expires_at.isoformat()})

@auth_bp.route('/admin/clients/<client_id>/update', methods=['POST'])
@admin_required
def admin_update_client_request(client_id):
    if not current_user.is_verified:
        return jsonify({'error': 'Admin email must be verified'}), 403
    client = ClientApplication.query.filter_by(client_id=client_id).first_or_404()
    data = request.get_json() or {}
    fields = {k: data.get(k) for k in ['name', 'website_url', 'description', 'redirect_uris'] if k in data}
    if 'redirect_uris' in fields and not fields['redirect_uris']:
        return jsonify({'error': 'redirect_uris cannot be empty'}), 400
    action = _create_admin_action(current_user.id, 'update_client', {
        'client_id': client_id,
        'fields': fields
    })
    _send_admin_action_email(current_user, action)
    return jsonify({'pending': True, 'token': action.token})

@auth_bp.route('/admin/clients/<client_id>/rotate-secret', methods=['POST'])
@admin_required
def admin_rotate_client_secret_request(client_id):
    if not current_user.is_verified:
        return jsonify({'error': 'Admin email must be verified'}), 403
    client = ClientApplication.query.filter_by(client_id=client_id).first_or_404()
    action = _create_admin_action(current_user.id, 'rotate_secret', {'client_id': client_id})
    _send_admin_action_email(current_user, action)
    return jsonify({'pending': True, 'token': action.token})

@auth_bp.route('/admin/clients/<client_id>/delete', methods=['POST'])
@admin_required
def admin_delete_client_request(client_id):
    if not current_user.is_verified:
        return jsonify({'error': 'Admin email must be verified'}), 403
    client = ClientApplication.query.filter_by(client_id=client_id).first_or_404()
    action = _create_admin_action(current_user.id, 'delete_client', {'client_id': client_id})
    _send_admin_action_email(current_user, action)
    return jsonify({'pending': True, 'token': action.token})

@auth_bp.route('/admin/clients/confirm/<token>', methods=['GET'])
@admin_required
def admin_confirm_action(token):
    action = AdminActionToken.query.filter_by(token=token).first_or_404()
    if not action.is_valid() or action.user_id != current_user.id:
        return render_template('oauth_error.html', heading='Invalid or Expired Action', message='This admin confirmation link is invalid or has expired.', error_code='400'), 400
    payload = json.loads(action.payload)
    result_info = {}
    if action.action_type == 'create_client':
        client_id, client_secret = ClientManager.generate_client_credentials()
        client = ClientApplication(
            client_id=client_id,
            client_secret=client_secret,
            name=payload['name'],
            description=payload.get('description'),
            website_url=payload.get('website_url'),
            created_by=current_user.id
        )
        client.set_redirect_uris(payload.get('redirect_uris', []))
        db.session.add(client)
        result_info = {'client_id': client_id, 'client_secret': client_secret}
    elif action.action_type == 'update_client':
        client = ClientApplication.query.filter_by(client_id=payload['client_id']).first_or_404()
        for k, v in payload['fields'].items():
            if k == 'redirect_uris' and v is not None:
                client.set_redirect_uris(v)
            elif v is not None:
                setattr(client, k, v)
    elif action.action_type == 'rotate_secret':
        client = ClientApplication.query.filter_by(client_id=payload['client_id']).first_or_404()
        _, new_secret = ClientManager.generate_client_credentials()
        client.client_secret = new_secret
        result_info = {'client_id': client.client_id, 'client_secret': new_secret}
    elif action.action_type == 'delete_client':
        client = ClientApplication.query.filter_by(client_id=payload['client_id']).first_or_404()
        db.session.delete(client)
    else:
        return render_template('oauth_error.html', heading='Unsupported Action', message='Unknown admin action type.', error_code='400'), 400
    action.used = True
    action.used_at = datetime.datetime.utcnow()
    db.session.commit()
    return render_template('admin_action_complete.html', action=action, result=result_info)

@auth_bp.route("/api/cross-domain-auth", methods=["POST"])
@csrf.exempt
@login_required
def cross_domain_auth():
    """Provide tokens for cross-domain authentication"""
    data = request.get_json(silent=True) or {}
    client_domain = (data.get('client_domain') or '').strip()

    if not _is_allowed_client_domain(client_domain):
        audit_logger.warning(f"Blocked cross-domain-auth for unauthorized domain: domain={client_domain}, user_id={current_user.id}")
        return jsonify({'error': 'Unauthorized client domain'}), 403

    # Generate a temporary token for the client app
    access_token = generate_access_token(current_user.id)

    return jsonify({
        'access_token': access_token,
        'user_id': current_user.id,
        'username': current_user.username,
        'expires_in': 900  # 15 minutes
    })

# ===============================
# OAuth-like Scoped Authorization
# ===============================

@auth_bp.route("/oauth/authorize", methods=["GET", "POST"])
def oauth_authorize():
    """OAuth-like authorization endpoint"""
    # Check if user is authenticated - if not, redirect to login with OAuth parameters preserved
    if not current_user.is_authenticated:
        # Preserve OAuth parameters in the redirect URL
        from urllib.parse import urlencode
        oauth_params = {
            'client_id': request.args.get('client_id') or request.form.get('client_id'),
            'redirect_uri': request.args.get('redirect_uri') or request.form.get('redirect_uri'),
            'scope': request.args.get('scope') or request.form.get('scope'),
            'state': request.args.get('state') or request.form.get('state'),
        }
        # Remove None values
        oauth_params = {k: v for k, v in oauth_params.items() if v is not None}
        
        # Create the complete OAuth authorize URL to redirect back to after login
        oauth_url = url_for('auth.oauth_authorize', **oauth_params)
        login_url = url_for('auth.login', redirect=oauth_url)
        return redirect(login_url)
    
    # Security checks - verify IP and device are not banned
    ip_address = get_real_ip()
    device_fingerprint = generate_device_fingerprint()
    
    if is_ip_banned(ip_address):
        return jsonify({"error": "Your IP address has been banned"}), 403
    
    if is_device_banned(device_fingerprint):
        return jsonify({"error": "Your device has been banned"}), 403
    
    if request.method == "GET":
        # Parse authorization request
        client_id = request.args.get('client_id')
        redirect_uri = request.args.get('redirect_uri')
        scope = request.args.get('scope', '')
        state = request.args.get('state', '')
        
        if not client_id or not redirect_uri:
            return jsonify({"error": "Missing required parameters"}), 400
        
        # Validate client
        client = ClientManager.get_client(client_id)
        if not client:
            return jsonify({"error": "Invalid client"}), 400
        
        # Validate redirect URI
        if not ClientManager.is_redirect_uri_valid(client, redirect_uri):
            # Show a friendly error page instead of raw JSON
            return render_template(
                'oauth_error.html',
                title='Invalid Redirect URI',
                error_code='400',
                heading='Invalid Redirect URI',
                message='The redirect_uri provided does not match any of the registered URLs for this application.',
                detail_list=[
                    'Requested: ' + (redirect_uri or 'None provided'),
                    'Registered Redirect URIs for this client are shown below.'
                ],
                client=client,
                suggested_fix='Update the application configuration to use an allowed redirect URI or add the new URI in the KeyN admin interface.',
                docs_url=url_for('auth.oauth_authorize', client_id=client_id),
                allowed_uris=client.get_redirect_uris() if hasattr(client, 'get_redirect_uris') else []
            ), 400
        
        # Parse and validate scopes
        scope_names = [s.strip() for s in scope.split(',') if s.strip()]
        valid, scopes = ScopeManager.validate_scopes(scope_names)
        if not valid:
            return jsonify({"error": f"Invalid scopes: {scopes}"}), 400
        
        # Check if user has already authorized this client with these scopes
        existing_auth = AuthorizationManager.get_user_authorization(current_user.id, client_id)
        if existing_auth:
            authorized_scopes = set(AuthorizationManager.get_authorized_scopes(current_user.id, client_id))
            requested_scopes = set(scope_names)
            
            if requested_scopes.issubset(authorized_scopes):
                # Auto-approve if user has already granted these scopes
                auth_code, error = AuthorizationManager.create_authorization_code(
                    current_user.id, client_id, scope_names, redirect_uri
                )
                if error:
                    return jsonify({"error": error}), 400
                
                # Redirect back to client with code
                params = {'code': auth_code.code}
                if state:
                    params['state'] = state
                return redirect(_append_query_params(redirect_uri, params))
        
        # Show consent screen
        return render_template('oauth_consent.html',
                             client=client,
                             scopes=scopes,
                             client_id=client_id,
                             redirect_uri=redirect_uri,
                             scope=scope,
                             state=state)
    
    elif request.method == "POST":
        # Validate CSRF token on consent submission
        try:
            validate_csrf(request.form.get('csrf_token'))
        except ValidationError:
            return render_template(
                'oauth_error.html',
                title='Invalid Request',
                error_code='400',
                heading='Invalid or Expired Session',
                message='Your authorization session expired or failed CSRF validation. Please restart the sign-in flow from the application.'
            ), 400

        # Handle user consent — always re-validate client_id and redirect_uri
        client_id = request.form.get('client_id')
        redirect_uri = request.form.get('redirect_uri')
        scope = request.form.get('scope', '')
        state = request.form.get('state')
        action = request.form.get('action')

        if not client_id or not redirect_uri:
            return render_template(
                'oauth_error.html',
                title='Invalid Request',
                error_code='400',
                heading='Missing Parameters',
                message='Required authorization parameters were missing from the request.'
            ), 400

        client = ClientManager.get_client(client_id)
        if not client:
            return render_template(
                'oauth_error.html',
                title='Invalid Client',
                error_code='400',
                heading='Unknown Application',
                message='The client application could not be verified.'
            ), 400

        if not ClientManager.is_redirect_uri_valid(client, redirect_uri):
            return render_template(
                'oauth_error.html',
                title='Invalid Redirect URI',
                error_code='400',
                heading='Invalid Redirect URI',
                message='The redirect_uri provided does not match any of the registered URLs for this application.',
                allowed_uris=client.get_redirect_uris() if hasattr(client, 'get_redirect_uris') else []
            ), 400
        
        if action == 'deny':
            params = {'error': 'access_denied'}
            if state:
                params['state'] = state
            return redirect(_append_query_params(redirect_uri, params))

        if action != 'approve':
            return render_template(
                'oauth_error.html',
                title='Invalid Action',
                error_code='400',
                heading='Invalid Authorization Action',
                message='Unsupported authorization action.'
            ), 400
        
        # Validate requested scopes on POST as well
        scope_names = [s.strip() for s in scope.split(',') if s.strip()]
        valid, _ = ScopeManager.validate_scopes(scope_names)
        if not valid:
            params = {'error': 'invalid_scope'}
            if state:
                params['state'] = state
            return redirect(_append_query_params(redirect_uri, params))
        
        # Create authorization code
        auth_code, error = AuthorizationManager.create_authorization_code(
            current_user.id, client_id, scope_names, redirect_uri
        )
        if error:
            params = {'error': 'server_error'}
            if state:
                params['state'] = state
            return redirect(_append_query_params(redirect_uri, params))
        
        # Redirect back to client with code
        params = {'code': auth_code.code}
        if state:
            params['state'] = state
        return redirect(_append_query_params(redirect_uri, params))

@auth_bp.route("/oauth/token", methods=["POST"])
@csrf.exempt
def oauth_token():
    """OAuth token endpoint - exchange authorization code for access token"""
    # Security checks - verify IP and device are not banned
    ip_address = get_real_ip()
    device_fingerprint = generate_device_fingerprint()
    
    if is_ip_banned(ip_address):
        return jsonify({"error": "access_denied", "error_description": "IP address banned"}), 403
    
    if is_device_banned(device_fingerprint):
        return jsonify({"error": "access_denied", "error_description": "Device banned"}), 403
    
    grant_type = request.form.get('grant_type')
    if grant_type != 'authorization_code':
        return jsonify({"error": "unsupported_grant_type"}), 400
    
    code = request.form.get('code')
    client_id = request.form.get('client_id')
    client_secret = request.form.get('client_secret')
    redirect_uri = request.form.get('redirect_uri')
    
    if not all([code, client_id, client_secret, redirect_uri]):
        return jsonify({"error": "invalid_request"}), 400
    
    # Verify client credentials
    client = ClientManager.verify_client(client_id, client_secret)
    if not client:
        return jsonify({"error": "invalid_client"}), 401
    
    # Exchange code for authorization
    authorization, error = AuthorizationManager.exchange_code_for_authorization(
        code, client_id, redirect_uri
    )
    if error:
        return jsonify({"error": "invalid_grant", "error_description": error}), 400
    
    # Generate access token with scopes
    scope_names = AuthorizationManager.get_authorized_scopes(authorization.user_id, client_id)
    token_payload = {
        "user_id": authorization.user_id,
        "client_id": client_id,
        "scopes": scope_names,
        "exp": datetime.datetime.utcnow() + datetime.timedelta(hours=1),
        "iat": datetime.datetime.utcnow()
    }
    
    access_token = jwt.encode(token_payload, current_app.config["SECRET_KEY"], algorithm="HS256")
    
    return jsonify({
        "access_token": access_token,
        "token_type": "Bearer",
        "expires_in": 3600,
        "scope": ','.join(scope_names)
    })

@auth_bp.route("/api/user-scoped", methods=["GET"])
def user_scoped_info():
    """Get user info based on scoped access token"""
    auth_header = request.headers.get('Authorization')
    if not auth_header or not auth_header.startswith('Bearer '):
        return jsonify({"error": "Missing or invalid authorization header"}), 401
    
    token = auth_header.split(' ')[1]
    
    try:
        decoded = jwt.decode(token, current_app.config["SECRET_KEY"], algorithms=["HS256"])
        user_id = decoded.get("user_id")
        client_id = decoded.get("client_id")
        scopes = decoded.get("scopes", [])
        
        if not user_id or not client_id or not scopes:
            return jsonify({"error": "Invalid token payload"}), 401
        
        # Get user
        user = User.query.get(user_id)
        if not user:
            return jsonify({"error": "User not found"}), 404
        
        # Verify authorization is still active
        authorization = AuthorizationManager.get_user_authorization(user_id, client_id)
        if not authorization:
            return jsonify({"error": "Authorization revoked"}), 401
        
        # Update last used
        AuthorizationManager.update_last_used(user_id, client_id)
        
        # Return scoped user data
        user_data = user.get_scoped_data(scopes)
        return jsonify(user_data)
        
    except jwt.ExpiredSignatureError:
        return jsonify({"error": "Token expired"}), 401
    except jwt.InvalidTokenError:
        return jsonify({"error": "Invalid token"}), 401

@auth_bp.route("/api/client/register", methods=["POST"])
@admin_required
def register_client():
    """Register a new OAuth client application"""
    # Security checks - verify IP and device are not banned
    ip_address = get_real_ip()
    device_fingerprint = generate_device_fingerprint()
    
    if is_ip_banned(ip_address):
        return jsonify({"error": "Your IP address has been banned"}), 403
    
    if is_device_banned(device_fingerprint):
        return jsonify({"error": "Your device has been banned"}), 403
    
    data = request.get_json()
    
    name = data.get('name')
    description = data.get('description', '')
    website_url = data.get('website_url', '')
    redirect_uris = data.get('redirect_uris', [])
    
    if not name or not redirect_uris:
        return jsonify({"error": "Name and redirect URIs are required"}), 400
    
    if not isinstance(redirect_uris, list):
        return jsonify({"error": "Redirect URIs must be a list"}), 400
    
    try:
        client = ClientManager.create_client(
            name=name,
            description=description,
            website_url=website_url,
            redirect_uris=redirect_uris,
            created_by_user_id=current_user.id
        )
        
        return jsonify({
            "client_id": client.client_id,
            "client_secret": client.client_secret,
            "name": client.name,
            "created_at": client.created_at.isoformat()
        })
        
    except Exception as e:
        return jsonify({"error": "Failed to create client"}), 500

@auth_bp.route("/api/scopes", methods=["GET"])
def list_scopes():
    """List available data scopes"""
    scopes = DataScope.query.filter_by(is_active=True).all()
    return jsonify([{
        "name": scope.name,
        "display_name": scope.display_name,
        "description": scope.description
    } for scope in scopes])

@auth_bp.route("/api/user/authorizations", methods=["GET"])
@login_required
def user_authorizations():
    """List user's active authorizations"""
    authorizations = UserAuthorization.query.filter_by(
        user_id=current_user.id,
        is_active=True
    ).all()
    
    result = []
    for auth in authorizations:
        client = ClientManager.get_client(auth.client_id)
        if client:
            scope_names = AuthorizationManager.get_authorized_scopes(auth.user_id, auth.client_id)
            scopes = ScopeManager.get_scopes_by_names(scope_names)
            
            result.append({
                "client_id": auth.client_id,
                "client_name": client.name,
                "client_description": client.description,
                "granted_at": auth.granted_at.isoformat(),
                "last_used": auth.last_used.isoformat() if auth.last_used else None,
                "scopes": [{
                    "name": scope.name,
                    "display_name": scope.display_name,
                    "description": scope.description
                } for scope in scopes]
            })
    
    return jsonify(result)

@auth_bp.route("/api/user/authorizations/<client_id>", methods=["DELETE"])
@login_required
def revoke_authorization(client_id):
    """Revoke authorization for a client"""
    success = AuthorizationManager.revoke_authorization(current_user.id, client_id)
    if success:
        return jsonify({"message": "Authorization revoked"})
    else:
        return jsonify({"error": "Authorization not found"}), 404

@auth_bp.route('/api/user/passkeys', methods=['GET'])
@login_required
def list_user_passkeys():
    return jsonify([p.to_dict() for p in current_user.passkeys])

@auth_bp.route('/api/user/passkeys/<int:pk_id>', methods=['DELETE'])
@login_required
def delete_user_passkey(pk_id):
    cred = PasskeyCredential.query.filter_by(id=pk_id, user_id=current_user.id).first()
    if not cred:
        return jsonify({'error': 'Not found'}), 404
    # Prevent deleting last credential if user also has no password? (not implemented here)
    from .models import db as _db
    _db.session.delete(cred)
    _db.session.commit()
    return jsonify({'success': True})

@auth_bp.route('/api/user/passkeys/<int:pk_id>', methods=['PATCH'])
@login_required
def rename_user_passkey(pk_id):
    """Update friendly_name for a user's passkey."""
    data = request.get_json() or {}
    name = (data.get('friendly_name') or '').strip()
    if not name:
        return jsonify({'error': 'friendly_name required'}), 400
    if len(name) > 60:
        name = name[:60]
    cred = PasskeyCredential.query.filter_by(id=pk_id, user_id=current_user.id).first()
    if not cred:
        return jsonify({'error': 'Not found'}), 404
    cred.friendly_name = name
    db.session.commit()
    return jsonify({'success': True, 'credential': cred.to_dict()})

@auth_bp.route("/authorizations")
@login_required
def authorizations_page():
    """Page for managing user authorizations"""
    return render_template("authorizations.html")

@auth_bp.route("/sessions")
@login_required
def sessions_page():
    """Page for managing user sessions"""
    tokens = RefreshToken.query.filter_by(user_id=current_user.id, revoked=False).all()
    sessions = [{
        "id": t.id,
        "issued_at": t.issued_at.strftime("%Y-%m-%d %H:%M:%S"),
        "expires_at": t.expires_at.strftime("%Y-%m-%d %H:%M:%S"),
        "ip_address": t.ip_address,
        "user_agent": t.user_agent
    } for t in tokens]
    return render_template("sessions.html", sessions=sessions)

@auth_bp.route('/passkeys', methods=['GET'])
@login_required
def passkeys_page():
    """Dedicated page for managing / adding WebAuthn passkeys."""
    # Provide existing credentials to template
    existing = [p.to_dict() for p in current_user.passkeys]
    return render_template('passkeys.html', passkeys=existing)

@auth_bp.route("/sessions/<int:session_id>/revoke", methods=["POST"])
@login_required
def revoke_session_ui(session_id):
    """Revoke a session from the UI"""
    token = RefreshToken.query.filter_by(id=session_id, user_id=current_user.id).first()
    if not token:
        flash("Session not found", "error")
        return redirect(url_for("auth.sessions_page"))

    token.revoked = True
    db.session.commit()
    flash("Session revoked successfully", "success")
    return redirect(url_for("auth.sessions_page"))

@auth_bp.route("/unauthorized")
def unauthorized():
    """Unauthorized access page"""
    return render_template("unauthorized.html")

@auth_bp.route("/profile")
@login_required
def profile():
    """User profile page"""
    return render_template("profile.html", user=current_user)

@auth_bp.route("/profile/complete", methods=["GET", "POST"])
@login_required
def complete_profile():
    """Complete user profile after registration"""
    form = ProfileCompletionForm()
    redirect_url = validate_redirect_url(request.args.get("redirect"))
    
    if form.validate_on_submit():
        if form.skip.data:
            # User chose to skip profile completion
            if redirect_url:
                return redirect(redirect_url)
            return redirect(url_for("auth.profile"))
        
        # User submitted profile information - sanitize inputs
        if form.first_name.data:
            current_user.first_name = sanitize_string(form.first_name.data, 100)
        if form.last_name.data:
            current_user.last_name = sanitize_string(form.last_name.data, 100)
        if form.display_name.data:
            current_user.display_name = sanitize_string(form.display_name.data, 200)
        if form.bio.data:
            current_user.bio = sanitize_string(form.bio.data, 500, allow_newlines=True)
        if form.location.data:
            current_user.location = sanitize_string(form.location.data, 200)
        if form.date_of_birth.data:
            current_user.date_of_birth = form.date_of_birth.data
        if form.website.data:
            current_user.website = sanitize_string(form.website.data, 500)
        
        current_user.updated_at = datetime.datetime.utcnow()
        db.session.commit()
        
        flash("Profile completed successfully! Welcome to KeyN!", "success")
        
        if redirect_url:
            return redirect(redirect_url)
        return redirect(url_for("auth.profile"))
    
    return render_template("complete_profile.html", form=form, redirect_url=redirect_url)

@auth_bp.route("/profile/edit", methods=["GET", "POST"])
@login_required
def edit_profile():
    """Edit user profile"""
    form = ProfileForm()
    
    if form.validate_on_submit():
        # Check if email is being changed and if it's already taken
        if form.email.data != current_user.email:
            existing_user = User.query.filter_by(email=form.email.data).first()
            if existing_user:
                flash("Email address is already in use", "error")
                return render_template("edit_profile.html", form=form)
        
        # Update user profile - sanitize all inputs
        current_user.first_name = sanitize_string(form.first_name.data, 100)
        current_user.last_name = sanitize_string(form.last_name.data, 100)
        current_user.display_name = sanitize_string(form.display_name.data, 200)
        current_user.email = form.email.data
        current_user.bio = sanitize_string(form.bio.data, 500, allow_newlines=True)
        current_user.website = sanitize_string(form.website.data, 500)
        current_user.location = sanitize_string(form.location.data, 200)
        current_user.date_of_birth = form.date_of_birth.data
        current_user.updated_at = datetime.datetime.utcnow()
        
        db.session.commit()
        flash("Profile updated successfully", "success")
        return redirect(url_for("auth.profile"))
    
    # Pre-populate form with current user data
    if request.method == "GET":
        form.first_name.data = current_user.first_name
        form.last_name.data = current_user.last_name
        form.display_name.data = current_user.display_name
        form.email.data = current_user.email
        form.bio.data = current_user.bio
        form.website.data = current_user.website
        form.location.data = current_user.location
        form.date_of_birth.data = current_user.date_of_birth
    
    return render_template("edit_profile.html", form=form)

@auth_bp.route("/profile/change-password", methods=["GET", "POST"])
@login_required
def change_password():
    """Change user password"""
    form = ChangePasswordForm()
    
    if form.validate_on_submit():
        # Verify current password
        if not check_password_hash(current_user.password_hash, form.current_password.data):
            flash("Current password is incorrect", "error")
            return render_template("change_password.html", form=form)
        
        # Update password and revoke existing refresh tokens across other sessions
        current_user.password_hash = generate_password_hash(form.new_password.data)
        current_user.updated_at = datetime.datetime.utcnow()
        RefreshToken.query.filter_by(user_id=current_user.id, revoked=False).update({"revoked": True})
        db.session.commit()

        # Keep the active browser session usable with a fresh token pair
        session["token"] = generate_access_token(current_user.id)
        session["refresh_token"] = generate_refresh_token(current_user.id)

        audit_logger.info(f"Password changed: user_id={current_user.id}, username={current_user.username}, prior_sessions_revoked=True")
        
        flash("Password changed successfully", "success")
        return redirect(url_for("auth.profile"))
    
    return render_template("change_password.html", form=form)

@auth_bp.route("/health")
def health_check():
    """Health check endpoint for monitoring service status"""
    try:
        # Check database connectivity
        db_status = "healthy"
        try:
            from sqlalchemy import text
            db.session.execute(text("SELECT 1"))
            user_count = User.query.count()
        except Exception as e:
            db_status = f"error: {str(e)}"
            user_count = -1
        
        # Check email configuration
        email_status = "configured" if current_app.config.get("MAIL_USERNAME") else "not_configured"
        
        # Check database file size
        db_path = current_app.config.get("SQLALCHEMY_DATABASE_URI", "").replace("sqlite:///", "")
        db_size = 0
        if os.path.exists(db_path):
            db_size = os.path.getsize(db_path)
        
        # Get service uptime (approximate)
        import time
        uptime = time.time()
        
        health_data = {
            "status": "healthy" if db_status == "healthy" else "degraded",
            "timestamp": datetime.datetime.utcnow().isoformat(),
            "services": {
                "database": {
                    "status": db_status,
                    "user_count": user_count,
                    "size_bytes": db_size
                },
                "email": {
                    "status": email_status
                },
                "auth": {
                    "status": "healthy"
                }
            },
            "version": "1.0.0",
            "uptime_seconds": int(uptime % 86400)  # Rough uptime within day
        }
        
        status_code = 200 if health_data["status"] == "healthy" else 503
        return jsonify(health_data), status_code
        
    except Exception as e:
        return jsonify({
            "status": "error",
            "timestamp": datetime.datetime.utcnow().isoformat(),
            "error": str(e)
        }), 500

# --------------------
# Passkey / WebAuthn APIs (placed at end to avoid blueprint order issues)
# --------------------
@auth_bp.route('/api/passkeys/options/register', methods=['POST'])
@login_required
def passkeys_registration_options():
    options = pk_start_registration(current_user)
    # Store both raw and encoded for flexibility
    session['webauthn_reg_challenge'] = b64url_encode(options.challenge)
    # Store raw bytes base64 as well for strict comparison
    session['webauthn_reg_challenge_b64'] = b64url_encode(options.challenge)
    return jsonify(serialize_registration_options(options))

@auth_bp.route('/api/passkeys/register', methods=['POST'])
@login_required
def passkeys_register():
    data = request.get_json()
    challenge = session.get('webauthn_reg_challenge_b64') or session.get('webauthn_reg_challenge')
    if not challenge:
        return jsonify({'error': 'Missing registration challenge'}), 400
    try:
        cred = pk_finish_registration(current_user, data, challenge)
        session.pop('webauthn_reg_challenge', None)
        session.pop('webauthn_reg_challenge_b64', None)
        # Optional friendly name
        friendly_name = (data.get('friendly_name') or '').strip() if isinstance(data, dict) else ''
        if friendly_name:
            # sanitize length
            if len(friendly_name) > 60:
                friendly_name = friendly_name[:60]
            cred.friendly_name = friendly_name
            db.session.commit()
        return jsonify({'success': True, 'credential': cred.to_dict()})
    except Exception as e:
        if current_app.config.get('PASSKEY_DEBUG'):
            return jsonify({'error': str(e)}), 400
        return jsonify({'error': 'Passkey registration failed'}), 400

@auth_bp.route('/api/passkeys/options/authenticate', methods=['POST'])
def passkeys_authentication_options():
    # Safely parse JSON body (may be empty)
    data = {}
    if request.is_json:
        try:
            data = request.get_json(silent=True) or {}
        except Exception:
            data = {}
    username = data.get('username') if isinstance(data, dict) else None
    user = User.query.filter_by(username=username).first() if username else None
    try:
        options = pk_start_authentication(user)
        session['webauthn_auth_challenge'] = b64url_encode(options.challenge)
        session['webauthn_auth_challenge_b64'] = b64url_encode(options.challenge)
        if user:
            session['webauthn_auth_user_id'] = user.id
        return jsonify(serialize_authentication_options(options))
    except Exception as e:
        current_app.logger.exception('Failed generating passkey auth options')
        if current_app.config.get('PASSKEY_DEBUG'):
            return jsonify({'error': str(e)}), 400
        return jsonify({'error': 'Could not prepare passkey authentication'}), 400

@auth_bp.route('/api/passkeys/debug/challenge', methods=['GET'])
@login_required
def passkeys_debug_challenge():
    """Return current stored WebAuthn challenges (debug only)."""
    if not current_app.config.get('PASSKEY_DEBUG'):
        return jsonify({'error': 'Not found'}), 404
    return jsonify({
        'reg_challenge_encoded': session.get('webauthn_reg_challenge'),
        'reg_challenge_raw_len': len(session.get('webauthn_reg_challenge_raw') or '') if session.get('webauthn_reg_challenge_raw') else None,
        'auth_challenge_encoded': session.get('webauthn_auth_challenge'),
        'auth_challenge_raw_len': len(session.get('webauthn_auth_challenge_raw') or '') if session.get('webauthn_auth_challenge_raw') else None
    })

@auth_bp.route('/api/passkeys/authenticate', methods=['POST'])
def passkeys_authenticate():
    ip_address = get_real_ip()
    device_fingerprint = generate_device_fingerprint()

    if is_ip_banned(ip_address):
        return jsonify({'error': 'Your IP address has been banned'}), 403

    if is_device_banned(device_fingerprint):
        return jsonify({'error': 'Your device has been banned'}), 403

    if is_rate_limited(ip_address):
        return jsonify({'error': 'Too many failed login attempts. Please try again later.'}), 429

    data = request.get_json(silent=True) or {}
    challenge = session.get('webauthn_auth_challenge_b64') or session.get('webauthn_auth_challenge')
    if not challenge:
        return jsonify({'error': 'Missing authentication challenge'}), 400
    try:
        cred_id = data.get('rawId') or data.get('id')
        if not cred_id:
            return jsonify({'error': 'No credential id supplied'}), 400
        cred_model = PasskeyCredential.query.filter_by(credential_id=cred_id).first()
        if not cred_model:
            log_login_attempt(ip_address, device_fingerprint, 'passkey', False)
            return jsonify({'error': 'Credential not found'}), 404
        user = User.query.get(cred_model.user_id)
        if not user:
            return jsonify({'error': 'Credential not found'}), 404
        expected_uid = session.get('webauthn_auth_user_id')
        if expected_uid and expected_uid != user.id:
            log_login_attempt(ip_address, device_fingerprint, user.username, False, user.id)
            return jsonify({'error': 'Passkey does not match selected user'}), 403
        if not user.is_verified:
            log_login_attempt(ip_address, device_fingerprint, user.username, False, user.id)
            return jsonify({'error': 'Please verify your email first.'}), 403

        cred_model, err = pk_finish_authentication(data, challenge, user)
        if err:
            log_login_attempt(ip_address, device_fingerprint, user.username, False, user.id)
            audit_logger.warning(f"Passkey auth failed: user_id={user.id}, username={user.username}, ip={ip_address}")
            return jsonify({'error': err}), 400

        log_login_attempt(ip_address, device_fingerprint, user.username, True, user.id)
        audit_logger.info(f"Passkey auth succeeded: user_id={user.id}, username={user.username}, ip={ip_address}")
        user.last_login = datetime.datetime.utcnow()
        db.session.commit()

        login_user(user, remember=True)
        session['token'] = generate_access_token(user.id)
        session['refresh_token'] = generate_refresh_token(user.id)
        session.permanent = True
        session.pop('webauthn_auth_challenge', None)
        session.pop('webauthn_auth_challenge_b64', None)
        session.pop('webauthn_auth_user_id', None)
        redirect_url = validate_redirect_url(data.get('redirect')) if isinstance(data, dict) else None
        return jsonify({
            'success': True,
            'redirect_url': get_post_auth_redirect(user, redirect_url),
            'user': {'id': user.id, 'username': user.username}
        })
    except Exception as e:
        if current_app.config.get('PASSKEY_DEBUG'):
            return jsonify({'error': str(e)}), 400
        return jsonify({'error': 'Passkey authentication failed'}), 400

# =====================================================
# Multi-Factor Authentication (MFA) System
# =====================================================

from .mfa_utils import (
    create_mfa_for_user, enable_mfa_for_user, disable_mfa_for_user,
    verify_mfa_code, trust_device, is_device_trusted, revoke_trusted_device,
    get_trusted_devices, regenerate_backup_codes, decrypt_secret, verify_totp
)

@auth_bp.route('/mfa/setup', methods=['GET', 'POST'])
@login_required
def mfa_setup():
    """MFA enrollment page"""
    if request.method == 'GET':
        # Check if user already has MFA enabled
        if current_user.has_mfa_enabled():
            flash("MFA is already enabled for your account. Disable it first to set up again.", "info")
            return redirect(url_for('auth.mfa_manage'))
        
        # Generate new MFA secret and QR code
        secret, qr_code, backup_codes = create_mfa_for_user(current_user)
        
        # Store codes in session temporarily for display
        session['mfa_setup_backup_codes'] = backup_codes
        session['mfa_setup_secret'] = secret  # For verification
        
        return render_template('mfa_setup.html', 
                             qr_code=qr_code, 
                             secret=secret,
                             backup_codes=backup_codes)
    
    elif request.method == 'POST':
        # Verify the code to confirm setup
        verification_code = request.form.get('verification_code', '').strip()
        
        if not verification_code:
            flash("Please enter the verification code from your authenticator app.", "error")
            return redirect(url_for('auth.mfa_setup'))
        
        # Get secret from session
        secret = session.get('mfa_setup_secret')
        if not secret:
            flash("Setup session expired. Please start again.", "error")
            return redirect(url_for('auth.mfa_setup'))
        
        # Verify the code
        if not verify_totp(secret, verification_code):
            flash("Invalid verification code. Please try again.", "error")
            return redirect(url_for('auth.mfa_setup'))
        
        # Enable MFA
        enable_mfa_for_user(current_user)
        
        # Clear setup session
        session.pop('mfa_setup_secret', None)
        backup_codes = session.pop('mfa_setup_backup_codes', None)
        
        audit_logger.info(f"MFA enabled: user_id={current_user.id}, username={current_user.username}")
        
        flash("Multi-factor authentication has been successfully enabled!", "success")
        
        # Show backup codes one final time if available
        if backup_codes:
            return render_template('mfa_setup_complete.html', backup_codes=backup_codes)
        
        return redirect(url_for('auth.mfa_manage'))


@auth_bp.route('/mfa/manage', methods=['GET'])
@login_required
def mfa_manage():
    """MFA management page"""
    if not current_user.has_mfa_enabled():
        flash("MFA is not enabled for your account.", "info")
        return redirect(url_for('auth.profile'))
    
    # Get trusted devices
    trusted_devices = get_trusted_devices(current_user)
    
    # Get backup codes count
    unused_codes_count = current_user.get_unused_backup_codes_count()
    
    return render_template('mfa_manage.html',
                         trusted_devices=trusted_devices,
                         unused_codes_count=unused_codes_count)


@auth_bp.route('/mfa/disable', methods=['POST'])
@login_required
def mfa_disable():
    """Disable MFA for user account"""
    # Require password confirmation
    password = request.form.get('password')
    
    if not password:
        flash("Password is required to disable MFA.", "error")
        return redirect(url_for('auth.mfa_manage'))
    
    if not check_password_hash(current_user.password_hash, password):
        flash("Incorrect password.", "error")
        return redirect(url_for('auth.mfa_manage'))
    
    # Disable MFA
    if disable_mfa_for_user(current_user):
        audit_logger.warning(f"MFA disabled: user_id={current_user.id}, username={current_user.username}")
        flash("Multi-factor authentication has been disabled.", "success")
    else:
        flash("Failed to disable MFA.", "error")
    
    return redirect(url_for('auth.profile'))


@auth_bp.route('/mfa/regenerate-codes', methods=['POST'])
@login_required
def mfa_regenerate_codes():
    """Regenerate backup codes"""
    if not current_user.has_mfa_enabled():
        return jsonify({"error": "MFA is not enabled"}), 400
    
    # Require password confirmation
    password = request.form.get('password') or request.json.get('password') if request.is_json else None
    
    if not password:
        return jsonify({"error": "Password is required"}), 400
    
    if not check_password_hash(current_user.password_hash, password):
        return jsonify({"error": "Incorrect password"}), 401
    
    # Regenerate codes
    new_codes = regenerate_backup_codes(current_user)
    
    audit_logger.info(f"MFA backup codes regenerated: user_id={current_user.id}, username={current_user.username}")
    
    return jsonify({
        "success": True,
        "backup_codes": new_codes
    })


@auth_bp.route('/mfa/verify', methods=['GET', 'POST'])
def mfa_verify():
    """MFA verification page during login"""
    # Check if user is in MFA pending state
    user_id = session.get('mfa_pending_user_id')
    if not user_id:
        flash("No MFA verification pending.", "error")
        return redirect(url_for('auth.login'))
    
    user = User.query.get(user_id)
    if not user or not user.has_mfa_enabled():
        session.pop('mfa_pending_user_id', None)
        flash("Invalid MFA state.", "error")
        return redirect(url_for('auth.login'))
    
    if request.method == 'GET':
        # Show MFA verification form
        return render_template('mfa_verify.html', 
                             user=user,
                             unused_codes_count=user.get_unused_backup_codes_count())
    
    elif request.method == 'POST':
        try:
            validate_csrf(request.form.get('csrf_token'))
        except ValidationError:
            flash("Invalid or expired session. Please try again.", "error")
            return redirect(url_for('auth.mfa_verify'))

        ip_address = get_real_ip()
        device_fingerprint = generate_device_fingerprint()

        if is_ip_banned(ip_address):
            session.pop('mfa_pending_user_id', None)
            session.pop('mfa_failed_attempts', None)
            return jsonify({"error": "Your IP address has been banned"}), 403

        if is_device_banned(device_fingerprint):
            session.pop('mfa_pending_user_id', None)
            session.pop('mfa_failed_attempts', None)
            return jsonify({"error": "Your device has been banned"}), 403

        if check_rate_limit(ip_address, 'mfa_verify', max_attempts=10, window_minutes=15):
            audit_logger.warning(f"MFA verify rate limit exceeded: user_id={user.id}, ip={ip_address}")
            session.pop('mfa_pending_user_id', None)
            session.pop('mfa_failed_attempts', None)
            session.pop('mfa_redirect_after_login', None)
            flash("Too many failed verification attempts. Please try again later.", "error")
            return redirect(url_for('auth.login'))

        code = request.form.get('code', '').strip()
        remember_device = request.form.get('remember_device') == 'on'
        
        if not code:
            flash("Please enter your verification code.", "error")
            return render_template('mfa_verify.html', user=user,
                                 unused_codes_count=user.get_unused_backup_codes_count())
        
        # Verify the code
        if not verify_mfa_code(user, code):
            attempts = session.get('mfa_failed_attempts', 0) + 1
            session['mfa_failed_attempts'] = attempts
            log_rate_limit_attempt(ip_address, 'mfa_verify', success=True)
            audit_logger.warning(f"MFA verification failed ({attempts}/5): user_id={user.id}, username={user.username}, ip={ip_address}")
            if attempts >= 5:
                session.pop('mfa_pending_user_id', None)
                session.pop('mfa_failed_attempts', None)
                session.pop('mfa_redirect_after_login', None)
                flash("Too many failed verification attempts. Please sign in again.", "error")
                return redirect(url_for('auth.login'))
            flash("Invalid verification code. Please try again.", "error")
            return render_template('mfa_verify.html', user=user,
                                 unused_codes_count=user.get_unused_backup_codes_count())
        
        # MFA verification successful
        audit_logger.info(f"MFA verification successful: user_id={user.id}, username={user.username}, ip={ip_address}")
        
        # Complete login
        login_user(user, remember=True)
        user.last_login = datetime.datetime.utcnow()
        db.session.commit()
        
        session['token'] = generate_access_token(user.id)
        session['refresh_token'] = generate_refresh_token(user.id)
        session.permanent = True
        
        # Handle device trust
        if remember_device:
            user_agent = request.headers.get('User-Agent', '')
            trust_device(user, device_fingerprint, 
                        device_name=f"Device from {ip_address}",
                        ip_address=ip_address,
                        user_agent=user_agent)
            audit_logger.info(f"Device trusted: user_id={user.id}, fingerprint={device_fingerprint[:16]}...")
        
        # Clear MFA pending state
        session.pop('mfa_pending_user_id', None)
        session.pop('mfa_failed_attempts', None)
        
        # Redirect to intended destination
        redirect_url = validate_redirect_url(session.pop('mfa_redirect_after_login', None))
        if not redirect_url:
            redirect_url = validate_redirect_url(request.args.get("redirect"))

        return redirect(get_post_auth_redirect(user, redirect_url))


@auth_bp.route('/mfa/revoke-device/<int:device_id>', methods=['POST'])
@login_required
def mfa_revoke_device(device_id):
    """Revoke a trusted device"""
    if not current_user.has_mfa_enabled():
        return jsonify({"error": "MFA is not enabled"}), 400
    
    if revoke_trusted_device(current_user, device_id):
        audit_logger.info(f"Trusted device revoked: user_id={current_user.id}, device_id={device_id}")
        flash("Device trust has been revoked.", "success")
    else:
        flash("Device not found.", "error")
    
    return redirect(url_for('auth.mfa_manage'))


# =====================================================
# Admin Announcement System
# =====================================================

@auth_bp.route('/admin/announcements', methods=['GET'])
@admin_required
def admin_announcements():
    """Admin page for sending announcements"""
    users_count = User.query.filter_by(is_verified=True).count()
    return render_template('admin_announcements.html', users_count=users_count)


@auth_bp.route('/admin/announcements/send', methods=['POST'])
@admin_required
def admin_send_announcement():
    """Send announcement email to all verified users"""
    data = request.get_json()
    
    # Validate required fields
    required_fields = ['title', 'subtitle', 'content', 'benefits']
    for field in required_fields:
        if not data.get(field):
            return jsonify({'error': f'Missing required field: {field}'}), 400
    
    # Get all verified users
    users = User.query.filter_by(is_verified=True).all()
    
    if not users:
        return jsonify({'error': 'No verified users found'}), 400
    
    # Prepare announcement data
    announcement_data = {
        'title': data['title'],
        'subtitle': data['subtitle'],
        'content': data['content'],
        'benefits': data['benefits'],
        'cta_text': data.get('cta_text'),
        'cta_link': data.get('cta_link')
    }
    
    # Send to all users
    success_count = 0
    failed_count = 0
    
    for user in users:
        try:
            if send_announcement_email(user, announcement_data, current_app, mail):
                success_count += 1
            else:
                failed_count += 1
        except Exception as e:
            current_app.logger.error(f"Failed to send announcement to {user.email}: {e}")
            failed_count += 1
    
    # Log the announcement in audit log
    audit_logger.info(f"Announcement sent by admin user_id={current_user.id}: '{data['title']}' - {success_count} sent, {failed_count} failed")
    
    return jsonify({
        'success': True,
        'sent': success_count,
        'failed': failed_count,
        'total': len(users)
    })


@auth_bp.route('/admin/announcements/preview', methods=['POST'])
@admin_required
def admin_preview_announcement():
    """Send preview announcement email to admin only"""
    data = request.get_json()
    
    # Validate required fields
    required_fields = ['title', 'subtitle', 'content', 'benefits']
    for field in required_fields:
        if not data.get(field):
            return jsonify({'error': f'Missing required field: {field}'}), 400
    
    # Prepare announcement data
    announcement_data = {
        'title': data['title'],
        'subtitle': data['subtitle'],
        'content': data['content'],
        'benefits': data['benefits'],
        'cta_text': data.get('cta_text'),
        'cta_link': data.get('cta_link')
    }
    
    # Send to current admin user
    try:
        if send_announcement_email(current_user, announcement_data, current_app, mail):
            audit_logger.info(f"Preview announcement sent to admin user_id={current_user.id}")
            return jsonify({'success': True, 'message': f'Preview sent to {current_user.email}'})
        else:
            return jsonify({'error': 'Failed to send preview'}), 500
    except Exception as e:
        current_app.logger.error(f"Failed to send preview: {e}")
        return jsonify({'error': str(e)}), 500
