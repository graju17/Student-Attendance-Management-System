from django.db import models
from django.contrib.auth.models import AbstractUser
from django.conf import settings
from django.utils import timezone


class User(AbstractUser):
    ROLE_CHOICES = (
        ("Admin", "Admin"),
        ("Analyst", "Analyst"),
        ("Counsellor", "Counsellor"),
        ("Student", "Student"),
    )
    GENDER_CHOICES = (
        ("Male", "Male"),
        ("Female", "Female"),
        ("Other", "Other"),
    )

    fullName = models.CharField(max_length=150, blank=True, default="")
    mobile = models.CharField(max_length=20, blank=True, default="")
    gender = models.CharField(max_length=20, choices=GENDER_CHOICES, blank=True, default="")
    centerName = models.CharField(max_length=200, blank=True, default="")
    profileImage = models.CharField(max_length=500, blank=True, default="")
    role = models.CharField(max_length=20, choices=ROLE_CHOICES, default="Counsellor")

    def __str__(self):
        return self.fullName or self.username or self.email


class Center(models.Model):
    center_name = models.CharField(max_length=150, default="")
    address = models.CharField(max_length=255, unique=True, default="")
    latitude = models.DecimalField(max_digits=10, decimal_places=7, null=True, blank=True)
    longitude = models.DecimalField(max_digits=10, decimal_places=7, null=True, blank=True)
    radius = models.PositiveIntegerField(default=0)

    def __str__(self):
        return self.address


class Batch(models.Model):
    batchName = models.CharField(max_length=150, default="")
    startDate = models.DateField(null=True, blank=True)
    endDate = models.DateField(null=True, blank=True)
    course = models.CharField(max_length=150, default="")
    center = models.CharField(max_length=255, default="")
    analystId = models.CharField(max_length=64, blank=True, default="")
    analystEmail = models.EmailField(blank=True, default="")

    def __str__(self):
        return self.batchName


class Student(models.Model):
    studentName = models.CharField(max_length=150, default="")
    fullName = models.CharField(max_length=150, blank=True, default="")
    name = models.CharField(max_length=150, blank=True, default="")
    email = models.EmailField(unique=True)
    course = models.CharField(max_length=150, default="")
    batch = models.CharField(max_length=150, default="")
    mobile = models.CharField(max_length=20, default="")
    center = models.CharField(max_length=255, default="")
    centerName = models.CharField(max_length=255, blank=True, default="")
    password = models.CharField(max_length=128, default="")
    imagePath = models.CharField(max_length=500, blank=True, default="")
    profileImage = models.CharField(max_length=500, blank=True, default="")
    image = models.CharField(max_length=500, blank=True, default="")
    captureImage = models.TextField(blank=True, default="")
    counsellorId = models.CharField(max_length=64, blank=True, default="")
    counsellorEmail = models.EmailField(blank=True, default="")
    role = models.CharField(max_length=20, default="Student")
    attendance = models.JSONField(default=dict, blank=True)
    lastAttendance = models.DateTimeField(null=True, blank=True)

    def __str__(self):
        return self.studentName or self.fullName or self.email


class Attendance(models.Model):
    STATUS_CHOICES = (
        ("Present", "Present"),
        ("Absent", "Absent"),
        ("Holiday", "Holiday"),
    )

    student = models.ForeignKey(Student, on_delete=models.CASCADE, related_name="attendance_records")
    date = models.DateField()
    checkIn = models.CharField(max_length=20, blank=True, default="")
    checkInIso = models.DateTimeField(null=True, blank=True)
    checkInTs = models.BigIntegerField(null=True, blank=True)
    checkOut = models.CharField(max_length=20, blank=True, default="")
    checkOutIso = models.DateTimeField(null=True, blank=True)
    timeSpent = models.CharField(max_length=20, blank=True, default="")
    spentMinutes = models.PositiveIntegerField(default=0)
    status = models.CharField(max_length=10, choices=STATUS_CHOICES, default="Absent")

    def __str__(self):
        return f"{self.student.studentName} - {self.date}"


class AuditLog(models.Model):
    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True)
    action = models.CharField(max_length=255)
    model_name = models.CharField(max_length=100)
    timestamp = models.DateTimeField(auto_now_add=True)

    def __str__(self):
        return f"{self.user} - {self.action}"


class PasswordResetOTP(models.Model):
    ACCOUNT_TYPE_CHOICES = (
        ("user", "User"),
        ("student", "Student"),
    )

    email = models.EmailField(db_index=True)
    account_type = models.CharField(max_length=20, choices=ACCOUNT_TYPE_CHOICES, default="user")
    otp_code = models.CharField(max_length=6)
    expires_at = models.DateTimeField()
    used = models.BooleanField(default=False)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        indexes = [
            models.Index(fields=["email", "account_type", "used"]),
        ]

    @property
    def is_expired(self):
        return timezone.now() > self.expires_at


class SessionHistory(models.Model):
    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True, blank=True)
    role = models.CharField(max_length=20, default="")
    user_ref_id = models.CharField(max_length=64, blank=True, default="")
    full_name = models.CharField(max_length=150, blank=True, default="")
    email = models.EmailField(blank=True, default="")
    center_name = models.CharField(max_length=200, blank=True, default="")
    login_time = models.DateTimeField(auto_now_add=True)
    logout_time = models.DateTimeField(null=True, blank=True)
    spent_minutes = models.PositiveIntegerField(default=0)

    class Meta:
        indexes = [
            models.Index(fields=["role", "login_time"]),
            models.Index(fields=["email", "login_time"]),
        ]

    def __str__(self):
        return f"{self.full_name or self.email} ({self.role}) - {self.login_time}"
