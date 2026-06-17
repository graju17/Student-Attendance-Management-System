import json
import secrets
from datetime import timedelta

from django.conf import settings
from django.core.exceptions import ObjectDoesNotExist
from django.core.mail import send_mail
from django.db import IntegrityError, transaction
from django.http import JsonResponse
from django.utils import timezone
from django.utils.dateparse import parse_date, parse_datetime
from django.views.decorators.csrf import csrf_exempt
from rest_framework_simplejwt.tokens import AccessToken, RefreshToken, TokenError

from .models import Attendance, AuditLog, Batch, Center, PasswordResetOTP, SessionHistory, Student, User

try:
    import holidays as pyholidays
except Exception:
    pyholidays = None


def _json_body(request):
    if not request.body:
        return {}
    return json.loads(request.body.decode("utf-8"))


def _pick(data, allowed_keys):
    return {k: v for k, v in data.items() if k in allowed_keys}


def _serialize_user(user):
    student = None
    if user and str(user.role or "").lower() == "student":
        student = Student.objects.filter(email__iexact=user.email).first()

    return {
        "id": user.id,
        "fullName": student.fullName if student and student.fullName else user.fullName,
        "studentName": student.studentName if student else "",
        "name": student.name if student and student.name else (student.studentName if student else user.fullName),
        "email": user.email,
        "mobile": student.mobile if student and student.mobile else user.mobile,
        "gender": user.gender,
        "centerName": student.centerName if student and student.centerName else user.centerName,
        "center": student.center if student and student.center else user.centerName,
        "role": user.role,
        "profileImage": (
            student.profileImage if student and student.profileImage else user.profileImage
        ),
        "image": (
            student.image if student and student.image else (
                student.profileImage if student and student.profileImage else user.profileImage
            )
        ),
        "imagePath": student.imagePath if student else "",
        "captureImage": student.captureImage if student else "",
        "course": student.course if student else "",
        "batch": student.batch if student else "",
        "attendance": student.attendance if student else {},
        "lastAttendance": student.lastAttendance if student else None,
    }


OTP_EXPIRY_MINUTES = 10


def _serialize_user_public(user):
    return _serialize_user(user).copy()


def _normalize_role_value(role):
    normalized = str(role or "").strip().lower()
    mapping = {
        "admin": "Admin",
        "analyst": "Analyst",
        "counsellor": "Counsellor",
        "counselor": "Counsellor",
        "student": "Student",
    }
    return mapping.get(normalized, str(role or "").strip())


def _build_auth_token(user):
    refresh = RefreshToken.for_user(user)
    refresh["role"] = user.role or ""
    refresh["email"] = user.email or ""
    refresh["full_name"] = user.fullName or user.username or ""

    access = refresh.access_token
    access["role"] = user.role or ""
    access["email"] = user.email or ""
    access["full_name"] = user.fullName or user.username or ""
    return str(access), str(refresh)


def _user_from_bearer_token(request):
    auth_header = request.headers.get("Authorization", "")
    if not auth_header.startswith("Bearer "):
        return None

    token = auth_header.split(" ", 1)[1].strip()
    if not token:
        return None

    try:
        payload = AccessToken(token)
    except TokenError:
        return None

    user_id = str(payload.get("user_id") or "").strip()
    if not user_id:
        return None
    return User.objects.filter(id=user_id).first()


def _is_admin(user):
    return bool(user and str(user.role).lower() == "admin")


def _verify_user_password(user, raw_password):
    if not user or not raw_password:
        return False

    # Preferred check for hashed passwords.
    if user.check_password(raw_password):
        return True

    # One-time migration path for legacy plain-text rows.
    if user.password == raw_password:
        user.set_password(raw_password)
        user.save(update_fields=["password"])
        return True

    return False


def _serialize_center(center):
    return {
        "id": center.id,
        "center_name": center.center_name,
        "address": center.address,
        "latitude": center.latitude,
        "longitude": center.longitude,
        "radius": center.radius,
    }


def _serialize_batch(batch):
    return {
        "id": batch.id,
        "batchName": batch.batchName,
        "startDate": batch.startDate,
        "endDate": batch.endDate,
        "course": batch.course,
        "center": batch.center,
        "analystId": batch.analystId,
        "analystEmail": batch.analystEmail,
    }


def _serialize_student(student):
    return {
        "id": student.id,
        "studentName": student.studentName,
        "fullName": student.fullName,
        "name": student.name,
        "email": student.email,
        "course": student.course,
        "batch": student.batch,
        "mobile": student.mobile,
        "center": student.center,
        "centerName": student.centerName,
        "password": student.password,
        "imagePath": student.imagePath,
        "profileImage": student.profileImage,
        "image": student.image,
        "captureImage": student.captureImage,
        "counsellorId": student.counsellorId,
        "counsellorEmail": student.counsellorEmail,
        "role": student.role,
        "attendance": student.attendance,
        "lastAttendance": student.lastAttendance,
    }


def _serialize_audit(log):
    return {
        "id": log.id,
        "userId": log.user_id,
        "userName": log.user.fullName if log.user else "",
        "userEmail": log.user.email if log.user else "",
        "userRole": log.user.role if log.user else "",
        "action": log.action,
        "modelName": log.model_name,
        "timestamp": log.timestamp,
    }


def _serialize_session_history(row):
    return {
        "id": row.id,
        "role": row.role,
        "userId": row.user_ref_id,
        "name": row.full_name,
        "email": row.email,
        "center": row.center_name,
        "loginTime": row.login_time,
        "logoutTime": row.logout_time,
        "spentMinutes": row.spent_minutes,
        "spentTime": _minutes_to_text(row.spent_minutes),
    }


def _minutes_to_text(minutes):
    minutes = int(minutes or 0)
    hours = minutes // 60
    rem = minutes % 60
    return f"{hours}h {rem}m"


def _create_audit_log(request, action, model_name, actor=None):
    try:
        user = actor if actor is not None else _user_from_bearer_token(request)
        AuditLog.objects.create(
            user=user,
            action=str(action or "")[:255],
            model_name=str(model_name or "")[:100],
        )
    except Exception:
        # Do not break primary request flow due to audit logging failure.
        pass


def _validate_student_email_for_user_sync(email, exclude_user_id=None):
    email = (email or "").strip()
    if not email:
        return None
    qs = User.objects.filter(email=email)
    if exclude_user_id:
        qs = qs.exclude(id=exclude_user_id)
    conflict = qs.exclude(role__iexact="Student").first()
    if conflict:
        return conflict
    return None


def _sync_user_from_student(student, raw_password=None):
    email = (student.email or "").strip()
    if not email:
        return None

    user = User.objects.filter(email=email).first()
    if not user:
        username = email
        if User.objects.filter(username=username).exists():
            username = f"{email}_{User.objects.count() + 1}"
        user = User(username=username, email=email)

    user.email = email
    user.fullName = student.fullName or student.studentName or student.name or ""
    user.mobile = student.mobile or ""
    user.centerName = student.centerName or student.center or ""
    user.profileImage = student.profileImage or student.imagePath or student.image or ""
    user.role = "Student"
    user.username = email

    password_to_set = raw_password if raw_password is not None else (student.password or "")
    if password_to_set:
        user.set_password(password_to_set)
    elif not user.pk:
        user.set_unusable_password()

    user.save()
    return user


def _delete_student_user(email):
    email = (email or "").strip()
    if not email:
        return
    user = User.objects.filter(email=email, role__iexact="Student").first()
    if user:
        user.delete()


def _find_account_by_email(email):
    email = (email or "").strip()
    if not email:
        return None, None

    user = User.objects.filter(email__iexact=email).first()
    if user:
        return "user", user

    student = Student.objects.filter(email__iexact=email).first()
    if student:
        return "student", student

    return None, None


def _generate_otp():
    return f"{secrets.randbelow(1000000):06d}"


def _latest_active_otp(email, account_type):
    return (
        PasswordResetOTP.objects.filter(
            email=email,
            account_type=account_type,
            used=False,
            expires_at__gt=timezone.now(),
        )
        .order_by("-created_at")
        .first()
    )


def _sync_attendance_rows(student, attendance_payload):
    history = []
    if isinstance(attendance_payload, dict):
        history = attendance_payload.get("history") or []
    if not isinstance(history, list):
        return

    for entry in history:
        if not isinstance(entry, dict):
            continue

        date_value = parse_date(str(entry.get("date") or ""))
        if not date_value:
            continue

        check_in_iso = parse_datetime(str(entry.get("checkInIso") or "")) if entry.get("checkInIso") else None
        check_out_iso = parse_datetime(str(entry.get("checkOutIso") or "")) if entry.get("checkOutIso") else None

        Attendance.objects.update_or_create(
            student=student,
            date=date_value,
            defaults={
                "checkIn": entry.get("checkIn", "") or "",
                "checkInIso": check_in_iso,
                "checkInTs": entry.get("checkInTs") if entry.get("checkInTs") is not None else None,
                "checkOut": entry.get("checkOut", "") or "",
                "checkOutIso": check_out_iso,
                "timeSpent": entry.get("timeSpent", "") or "",
                "spentMinutes": int(entry.get("spentMinutes") or 0),
                "status": entry.get("status", "Absent") or "Absent",
            },
        )


def get_data(request):
    return JsonResponse(
        {
            "message": "Backend is running.",
            "routes": [
                "/users",
                "/centers",
                "/batches",
                "/holidays",
                "/api/students",
                "/admin",
            ],
        }
    )


def holidays_collection(request):
    if request.method != "GET":
        return JsonResponse({"error": "Method not allowed"}, status=405)

    country = (request.GET.get("country") or "IN").strip().upper()
    start_date = parse_date(request.GET.get("start") or "") or timezone.now().date().replace(month=1, day=1)
    end_date = parse_date(request.GET.get("end") or "") or timezone.now().date().replace(month=12, day=31)
    if end_date < start_date:
        start_date, end_date = end_date, start_date

    dates = []
    if pyholidays:
        years = range(start_date.year, end_date.year + 1)
        try:
            holiday_map = pyholidays.country_holidays(country, years=years)
            cursor = start_date
            while cursor <= end_date:
                if cursor in holiday_map:
                    dates.append(cursor.isoformat())
                cursor += timedelta(days=1)
        except Exception:
            dates = []
    else:
        # Fallback if dependency is not installed.
        fallback = {
            "01-26",
            "08-15",
            "10-02",
        }
        cursor = start_date
        while cursor <= end_date:
            if f"{cursor.month:02d}-{cursor.day:02d}" in fallback:
                dates.append(cursor.isoformat())
            cursor += timedelta(days=1)

    return JsonResponse(
        {
            "country": country,
            "start": start_date.isoformat(),
            "end": end_date.isoformat(),
            "dates": dates,
        }
    )


@csrf_exempt
def users_login(request):
    if request.method != "POST":
        return JsonResponse({"error": "Method not allowed"}, status=405)

    body = _json_body(request)
    email = (body.get("email") or "").strip()
    password = body.get("password") or ""

    if not email or not password:
        return JsonResponse({"error": "Email and password are required"}, status=400)

    user = User.objects.filter(email__iexact=email).first()
    if not user and "@" not in email:
        user = User.objects.filter(username=email).first()

    if not user:
        student = Student.objects.filter(email__iexact=email).first()
        if student and student.password == password:
            user = _sync_user_from_student(student, raw_password=student.password)

    if not _verify_user_password(user, password):
        return JsonResponse({"error": "Invalid credentials"}, status=401)

    access_token, refresh_token = _build_auth_token(user)
    return JsonResponse(
        {
            "token": access_token,
            "refreshToken": refresh_token,
            "user": _serialize_user_public(user),
        }
    )


def users_me(request):
    if request.method != "GET":
        return JsonResponse({"error": "Method not allowed"}, status=405)

    user = _user_from_bearer_token(request)
    if not user:
        return JsonResponse({"error": "Unauthorized"}, status=401)

    return JsonResponse(_serialize_user_public(user))


@csrf_exempt
def session_history_start(request):
    if request.method != "POST":
        return JsonResponse({"error": "Method not allowed"}, status=405)

    body = _json_body(request)
    role = _normalize_role_value(body.get("role"))
    user_ref_id = str(body.get("userId") or body.get("id") or "").strip()
    email = str(body.get("email") or "").strip()
    full_name = str(body.get("name") or body.get("fullName") or "").strip()
    center_name = str(body.get("center") or body.get("centerName") or "").strip()

    user_obj = None
    if user_ref_id.isdigit():
        user_obj = User.objects.filter(id=int(user_ref_id)).first()
    if not user_obj and email:
        user_obj = User.objects.filter(email__iexact=email).first()

    if not role and user_obj:
        role = _normalize_role_value(user_obj.role)
    if not full_name and user_obj:
        full_name = user_obj.fullName or user_obj.username or ""
    if not center_name and user_obj:
        center_name = user_obj.centerName or ""
    if not email and user_obj:
        email = user_obj.email or ""
    if not user_ref_id and user_obj:
        user_ref_id = str(user_obj.id)

    if not role:
        return JsonResponse({"error": "Role is required"}, status=400)

    row = SessionHistory.objects.create(
        user=user_obj,
        role=role,
        user_ref_id=user_ref_id,
        full_name=full_name,
        email=email,
        center_name=center_name,
    )
    return JsonResponse(_serialize_session_history(row), status=201)


@csrf_exempt
def session_history_end(request):
    if request.method != "POST":
        return JsonResponse({"error": "Method not allowed"}, status=405)

    body = _json_body(request)
    session_id = body.get("sessionId")
    email = str(body.get("email") or "").strip()
    role = str(body.get("role") or "").strip()
    user_ref_id = str(body.get("userId") or "").strip()

    row = None
    if session_id:
        row = SessionHistory.objects.filter(id=session_id).first()
    if not row:
        qs = SessionHistory.objects.filter(logout_time__isnull=True).order_by("-login_time", "-id")
        if email:
            qs = qs.filter(email__iexact=email)
        if role:
            qs = qs.filter(role__iexact=role)
        if user_ref_id:
            qs = qs.filter(user_ref_id=user_ref_id)
        row = qs.first()

    if not row:
        return JsonResponse({"error": "Active session not found"}, status=404)

    if row.logout_time is None:
        row.logout_time = timezone.now()
        delta = row.logout_time - row.login_time
        row.spent_minutes = max(int(delta.total_seconds() // 60), 0)
        row.save(update_fields=["logout_time", "spent_minutes"])

    return JsonResponse(_serialize_session_history(row))


def session_history_collection(request):
    if request.method != "GET":
        return JsonResponse({"error": "Method not allowed"}, status=405)

    auth_user = _user_from_bearer_token(request)
    if not _is_admin(auth_user):
        return JsonResponse({"error": "Forbidden"}, status=403)

    rows = SessionHistory.objects.exclude(role__iexact="Admin").order_by("-login_time", "-id")
    return JsonResponse([_serialize_session_history(row) for row in rows], safe=False)


def auditlogs_collection(request):
    if request.method != "GET":
        return JsonResponse({"error": "Method not allowed"}, status=405)

    auth_user = _user_from_bearer_token(request)
    if not _is_admin(auth_user):
        return JsonResponse({"error": "Forbidden"}, status=403)

    rows = AuditLog.objects.select_related("user").all().order_by("-timestamp", "-id")
    return JsonResponse([_serialize_audit(r) for r in rows], safe=False)


@csrf_exempt
def forgot_password_request(request):
    if request.method != "POST":
        return JsonResponse({"error": "Method not allowed"}, status=405)

    body = _json_body(request)
    email = (body.get("email") or "").strip()
    if not email:
        return JsonResponse({"error": "Email is required"}, status=400)

    account_type, account = _find_account_by_email(email)
    if not account:
        return JsonResponse({"error": "Email is not registered"}, status=404)

    otp = _generate_otp()
    expires_at = timezone.now() + timedelta(minutes=OTP_EXPIRY_MINUTES)
    try:
        PasswordResetOTP.objects.create(
            email=email,
            account_type=account_type,
            otp_code=otp,
            expires_at=expires_at,
        )
    except Exception:
        return JsonResponse(
            {
                "error": "OTP storage failed. Run database migrations and check DB connection.",
            },
            status=500,
        )

    subject = "OTP for Password Reset"
    message = (
        f"Hello,\n\nYour OTP for password reset is: {otp}\n"
        f"This OTP expires in {OTP_EXPIRY_MINUTES} minutes.\n\n"
        "If you did not request this, please ignore this email."
    )

    if not getattr(settings, "EMAIL_HOST_USER", "") or not getattr(settings, "EMAIL_HOST_PASSWORD", ""):
        return JsonResponse({"error": "Failed to send OTP email. Configure EMAIL_HOST_USER and EMAIL_HOST_PASSWORD."}, status=500)

    try:
        send_mail(subject, message, settings.DEFAULT_FROM_EMAIL, [account.email], fail_silently=False)
    except Exception as exc:
        if settings.DEBUG:
            # Development fallback: allow OTP flow even when local SMTP/TLS is misconfigured.
            return JsonResponse(
                {
                    "success": True,
                    "message": f"Email send failed in DEBUG mode. Use this OTP: {otp}",
                    "debugOtp": otp,
                    "emailError": str(exc),
                },
                status=200,
            )
        return JsonResponse({"error": "Failed to send OTP email. Check SMTP configuration."}, status=500)

    return JsonResponse({"success": True, "message": "OTP sent to email"})


@csrf_exempt
def forgot_password_verify(request):
    if request.method != "POST":
        return JsonResponse({"error": "Method not allowed"}, status=405)

    body = _json_body(request)
    email = (body.get("email") or "").strip()
    otp = (body.get("otp") or "").strip()
    if not email or not otp:
        return JsonResponse({"error": "Email and OTP are required"}, status=400)

    account_type, account = _find_account_by_email(email)
    if not account:
        return JsonResponse({"error": "Email is not registered"}, status=404)

    latest = _latest_active_otp(email, account_type)
    if not latest or latest.otp_code != otp:
        return JsonResponse({"error": "Invalid or expired OTP"}, status=400)

    return JsonResponse({"success": True, "message": "OTP verified"})


@csrf_exempt
def forgot_password_reset(request):
    if request.method != "POST":
        return JsonResponse({"error": "Method not allowed"}, status=405)

    body = _json_body(request)
    email = (body.get("email") or "").strip()
    otp = (body.get("otp") or "").strip()
    new_password = body.get("newPassword") or ""
    confirm_password = body.get("confirmPassword") or ""
    if not email or not otp or not new_password or not confirm_password:
        return JsonResponse({"error": "All fields are required"}, status=400)
    if new_password != confirm_password:
        return JsonResponse({"error": "Passwords do not match"}, status=400)

    account_type, account = _find_account_by_email(email)
    if not account:
        return JsonResponse({"error": "Email is not registered"}, status=404)

    latest = _latest_active_otp(email, account_type)
    if not latest or latest.otp_code != otp:
        return JsonResponse({"error": "Invalid or expired OTP"}, status=400)

    if account_type == "user":
        account.set_password(new_password)
        account.save(update_fields=["password"])
        _create_audit_log(
            request,
            action=f"Password reset for user {account.email}",
            model_name="User",
            actor=account,
        )
    else:
        account.password = new_password
        account.save(update_fields=["password"])
        actor = User.objects.filter(email=account.email, role__iexact="Student").first()
        _create_audit_log(
            request,
            action=f"Password reset for student {account.email}",
            model_name="Student",
            actor=actor,
        )

    latest.used = True
    latest.save(update_fields=["used"])
    return JsonResponse({"success": True, "message": "Password updated successfully"})


@csrf_exempt
def users_collection(request):
    auth_user = _user_from_bearer_token(request)

    if request.method == "GET":
        if not _is_admin(auth_user):
            return JsonResponse({"error": "Forbidden"}, status=403)
        qs = User.objects.all().order_by("id")
        role = request.GET.get("role")
        if role:
            qs = qs.filter(role__iexact=role)
        return JsonResponse([_serialize_user_public(u) for u in qs], safe=False)

    if request.method == "POST":
        # Allow bootstrap account creation when table is empty; otherwise require admin.
        if User.objects.exists() and not _is_admin(auth_user):
            return JsonResponse({"error": "Forbidden"}, status=403)

        body = _json_body(request)
        allowed = {
            "fullName",
            "email",
            "mobile",
            "gender",
            "centerName",
            "password",
            "role",
            "profileImage",
        }
        payload = _pick(body, allowed)
        raw_password = payload.pop("password", "")
        email = payload.get("email", "")
        username = email or f"user_{User.objects.count() + 1}"
        if User.objects.filter(username=username).exists():
            username = f"{username}_{User.objects.count() + 1}"
        user = User(username=username, **payload)
        if raw_password:
            user.set_password(raw_password)
        else:
            user.set_unusable_password()
        user.save()
        _create_audit_log(
            request,
            action=f"Created user {user.email} ({user.role})",
            model_name="User",
        )
        return JsonResponse(_serialize_user_public(user), status=201)

    return JsonResponse({"error": "Method not allowed"}, status=405)


@csrf_exempt
def users_item(request, item_id):
    auth_user = _user_from_bearer_token(request)
    if not auth_user:
        return JsonResponse({"error": "Unauthorized"}, status=401)

    try:
        user = User.objects.get(id=item_id)
    except ObjectDoesNotExist:
        return JsonResponse({"error": "User not found"}, status=404)

    is_self = auth_user.id == user.id
    is_admin = _is_admin(auth_user)
    if not is_self and not is_admin:
        return JsonResponse({"error": "Forbidden"}, status=403)

    if request.method == "GET":
        return JsonResponse(_serialize_user_public(user))

    if request.method == "PUT":
        body = _json_body(request)
        old_role = user.role
        old_email = user.email
        password_changed = bool(body.get("password"))
        editable = [
            "fullName",
            "email",
            "mobile",
            "gender",
            "centerName",
            "profileImage",
        ]
        if is_admin:
            editable.append("role")

        for key in editable:
            if key in body:
                setattr(user, key, body[key])
        if "password" in body and body["password"]:
            user.set_password(body["password"])
        if "email" in body and body["email"]:
            user.username = body["email"]
        user.save()
        if password_changed:
            _create_audit_log(
                request,
                action=f"Updated user {user.email} ({old_role}) including password",
                model_name="User",
                actor=auth_user,
            )
        else:
            _create_audit_log(
                request,
                action=f"Updated user {old_email} -> {user.email} ({user.role})",
                model_name="User",
                actor=auth_user,
            )
        return JsonResponse(_serialize_user_public(user))

    if request.method == "DELETE":
        if not is_admin:
            return JsonResponse({"error": "Forbidden"}, status=403)
        deleted_email = user.email
        deleted_role = user.role
        user.delete()
        _create_audit_log(
            request,
            action=f"Deleted user {deleted_email} ({deleted_role})",
            model_name="User",
            actor=auth_user,
        )
        return JsonResponse({"success": True})

    return JsonResponse({"error": "Method not allowed"}, status=405)


@csrf_exempt
def centers_collection(request):
    if request.method == "GET":
        rows = Center.objects.all().order_by("id")
        return JsonResponse([_serialize_center(r) for r in rows], safe=False)

    if request.method == "POST":
        body = _json_body(request)
        center = Center.objects.create(
            center_name=body.get("center_name", ""),
            address=body.get("address", ""),
            latitude=body.get("latitude") or None,
            longitude=body.get("longitude") or None,
            radius=body.get("radius") or 0,
        )
        _create_audit_log(
            request,
            action=f"Created center {center.address}",
            model_name="Center",
        )
        return JsonResponse(_serialize_center(center), status=201)

    return JsonResponse({"error": "Method not allowed"}, status=405)


@csrf_exempt
def centers_item(request, item_id):
    try:
        center = Center.objects.get(id=item_id)
    except ObjectDoesNotExist:
        return JsonResponse({"error": "Center not found"}, status=404)

    if request.method == "GET":
        return JsonResponse(_serialize_center(center))

    if request.method == "PUT":
        body = _json_body(request)
        old_address = center.address
        for key in ["center_name", "address", "latitude", "longitude", "radius"]:
            if key in body:
                setattr(center, key, body[key])
        center.save()
        _create_audit_log(
            request,
            action=f"Updated center {old_address} -> {center.address}",
            model_name="Center",
        )
        return JsonResponse(_serialize_center(center))

    if request.method == "DELETE":
        deleted_address = center.address
        center.delete()
        _create_audit_log(
            request,
            action=f"Deleted center {deleted_address}",
            model_name="Center",
        )
        return JsonResponse({"success": True})

    return JsonResponse({"error": "Method not allowed"}, status=405)


@csrf_exempt
def batches_collection(request):
    if request.method == "GET":
        rows = Batch.objects.all().order_by("id")
        return JsonResponse([_serialize_batch(r) for r in rows], safe=False)

    if request.method == "POST":
        body = _json_body(request)
        batch = Batch.objects.create(
            batchName=body.get("batchName", ""),
            startDate=body.get("startDate") or None,
            endDate=body.get("endDate") or None,
            course=body.get("course", ""),
            center=body.get("center", ""),
            analystId=body.get("analystId", ""),
            analystEmail=body.get("analystEmail", ""),
        )
        _create_audit_log(
            request,
            action=f"Created batch {batch.batchName}",
            model_name="Batch",
        )
        return JsonResponse(_serialize_batch(batch), status=201)

    return JsonResponse({"error": "Method not allowed"}, status=405)


@csrf_exempt
def batches_item(request, item_id):
    try:
        batch = Batch.objects.get(id=item_id)
    except ObjectDoesNotExist:
        return JsonResponse({"error": "Batch not found"}, status=404)

    if request.method == "GET":
        return JsonResponse(_serialize_batch(batch))

    if request.method == "PUT":
        body = _json_body(request)
        old_name = batch.batchName
        for key in ["batchName", "startDate", "endDate", "course", "center", "analystId", "analystEmail"]:
            if key in body:
                setattr(batch, key, body[key])
        batch.save()
        _create_audit_log(
            request,
            action=f"Updated batch {old_name} -> {batch.batchName}",
            model_name="Batch",
        )
        return JsonResponse(_serialize_batch(batch))

    if request.method == "DELETE":
        deleted_name = batch.batchName
        batch.delete()
        _create_audit_log(
            request,
            action=f"Deleted batch {deleted_name}",
            model_name="Batch",
        )
        return JsonResponse({"success": True})

    return JsonResponse({"error": "Method not allowed"}, status=405)


@csrf_exempt
def students_collection(request):
    if request.method == "GET":
        rows = Student.objects.all().order_by("id")
        return JsonResponse([_serialize_student(r) for r in rows], safe=False)

    if request.method == "POST":
        body = _json_body(request)
        email = (body.get("email") or "").strip()
        student_name = (body.get("studentName") or body.get("fullName") or body.get("name") or "").strip()
        if _validate_student_email_for_user_sync(email):
            return JsonResponse(
                {"error": "Email already belongs to a non-student user account"},
                status=400,
            )
        if not student_name:
            return JsonResponse({"error": "Student name is required"}, status=400)
        if not email:
            return JsonResponse({"error": "Email is required"}, status=400)

        try:
            with transaction.atomic():
                student = Student.objects.create(
                    studentName=student_name,
                    fullName=body.get("fullName", student_name),
                    name=body.get("name", student_name),
                    email=email,
                    course=body.get("course", ""),
                    batch=body.get("batch", ""),
                    mobile=body.get("mobile", ""),
                    center=body.get("center", ""),
                    centerName=body.get("centerName", body.get("center", "")),
                    password=body.get("password", ""),
                    imagePath=body.get("imagePath", ""),
                    profileImage=body.get("profileImage", body.get("imagePath", "")),
                    image=body.get("image", body.get("imagePath", "")),
                    captureImage=body.get("captureImage", ""),
                    counsellorId=str(body.get("counsellorId", "") or ""),
                    counsellorEmail=body.get("counsellorEmail", ""),
                    role=body.get("role", "Student"),
                    attendance=body.get("attendance", {}),
                    lastAttendance=body.get("lastAttendance") or None,
                )
                _sync_user_from_student(student, raw_password=body.get("password", ""))
        except IntegrityError:
            return JsonResponse({"error": "Student email already exists"}, status=400)

        _sync_attendance_rows(student, body.get("attendance", {}))
        _create_audit_log(
            request,
            action=f"Created student {student.email}",
            model_name="Student",
        )
        return JsonResponse(_serialize_student(student), status=201)

    return JsonResponse({"error": "Method not allowed"}, status=405)


@csrf_exempt
def students_item(request, item_id):
    try:
        student = Student.objects.get(id=item_id)
    except ObjectDoesNotExist:
        return JsonResponse({"error": "Student not found"}, status=404)

    if request.method == "GET":
        return JsonResponse(_serialize_student(student))

    if request.method == "PUT":
        body = _json_body(request)
        old_email = student.email
        old_name = student.studentName or student.fullName or student.email
        password_changed = bool(body.get("password"))
        user_to_update = User.objects.filter(email=old_email, role__iexact="Student").first()
        new_email = (body.get("email", student.email) or "").strip()
        conflict = _validate_student_email_for_user_sync(
            new_email, exclude_user_id=(user_to_update.id if user_to_update else None)
        )
        if conflict:
            return JsonResponse(
                {"error": "Email already belongs to a non-student user account"},
                status=400,
            )

        fields = [
            "studentName",
            "fullName",
            "name",
            "email",
            "course",
            "batch",
            "mobile",
            "center",
            "centerName",
            "password",
            "imagePath",
            "profileImage",
            "image",
            "captureImage",
            "counsellorId",
            "counsellorEmail",
            "role",
            "attendance",
            "lastAttendance",
        ]
        for key in fields:
            if key in body:
                setattr(student, key, body[key])
        student.save()
        _sync_user_from_student(student, raw_password=body.get("password") if "password" in body else None)
        if old_email and old_email != student.email:
            _delete_student_user(old_email)
        if "attendance" in body:
            _sync_attendance_rows(student, body.get("attendance", {}))
        if password_changed:
            _create_audit_log(
                request,
                action=f"Updated student {old_name} including password",
                model_name="Student",
            )
        else:
            _create_audit_log(
                request,
                action=f"Updated student {old_name}",
                model_name="Student",
            )
        return JsonResponse(_serialize_student(student))

    if request.method == "DELETE":
        deleted_name = student.studentName or student.fullName or student.email
        _delete_student_user(student.email)
        student.delete()
        _create_audit_log(
            request,
            action=f"Deleted student {deleted_name}",
            model_name="Student",
        )
        return JsonResponse({"success": True})

    return JsonResponse({"error": "Method not allowed"}, status=405)
